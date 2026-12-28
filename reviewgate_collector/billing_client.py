"""Zero-copy-paste Agentic Stripe Checkout & local credential vault client (stdlib only).

Security & durability invariants (Round 2 hardened):
  - Multi-key, mode-separated (`live` vs `sandbox`), issuer-origin-bound vault (`version: 2`
    with transparent `v1` upgrade) stored at `~/.reviewgate/credentials.json` (`0600` in a `0700` dir).
  - Ancestor validation (rejects user-owned symlinks and non-sticky writable directories while
    permitting root-owned OS aliases like macOS `/var -> /private/var`, `/tmp -> /private/tmp`).
  - Stable `dir_fd`-relative opens (`O_NOFOLLOW`), exclusive `fcntl.flock(LOCK_EX)` on
    `credentials.lock`, atomic temp file + `os.fsync(tmp_fd)` + `os.replace(..., dir_fd)`
    + `os.fsync(dir_fd)` durability, and automatic temp cleanup on failure.
  - Strict HTTPS issuer origin enforcement (loopback `http://localhost` / `127.0.0.1` / `[::1]`
    only for local testing) and cross-origin redirect rejection on all credential-bearing calls.
  - Pre-network durable checkout intent (`pending_intents`) with `Idempotency-Key` retry safety,
    non-evicting pending checkout cap (`MAX_PENDING_CHECKOUTS = 5`), strict terminal error code
    pruning only, `Retry-After` backoff on `429`, and zero raw/reflected secret leakage.
"""

from __future__ import annotations

import contextlib
import email.utils
import errno
import fcntl
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import __version__

DEFAULT_REVIEWGATE_API_URL = "https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev"
DEFAULT_CREDENTIALS_PATH = "~/.reviewgate/credentials.json"
ENV_CREDENTIALS_PATH = "REVIEWGATE_CREDENTIALS_PATH"
ENV_API_KEY = "REVIEWGATE_API_KEY"
ENV_API_URL = "REVIEWGATE_API_URL"

MAX_PENDING_CHECKOUTS = 5
MAX_WAIT_SECONDS = 120
DEFAULT_POLL_INTERVAL_SECONDS = 2.0
DEFAULT_HTTP_TIMEOUT = 15.0
MAX_PENDING_AGE_SECONDS = 86400
PENDING_INTENT_TTL_SECONDS = 300
RENEWABLE_RECHECK_FALLBACK_SECONDS = 60
VALID_PLANS = ("single_run", "indie_pro")
DEFAULT_ALLOWED_CHECKOUT_HOSTS: Tuple[str, ...] = ("checkout.stripe.com", "pay.stripe.com")
_CHECKOUT_SESSION_ID_RE = re.compile(r"^cs_(?:live|test)_[A-Za-z0-9_]{8,200}$")
_SAFE_SLUG_FIELD_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
_SAFE_CURRENCY_RE = re.compile(r"^[a-zA-Z]{3}$")
_MAX_IN_FLIGHT_SECRETS = 64
_in_flight_local = threading.local()

# B1 residual: ONLY permanently irreversible states are terminal!
# Reversible states (`subscription_temporarily_inactive`, `entitlement_temporarily_inactive`,
# and `async_payment_failed` until Stripe marks the Checkout Session `expired`) MUST retain the
# pending checkout nonce so payment recovery / async_payment_succeeded / invoice.paid restores access.
TERMINAL_REDEEM_ERROR_CODES = frozenset(
    {
        "checkout_session_expired",
        "redemption_window_expired",
        "subscription_terminal_canceled",
    }
)

KNOWN_UPSTREAM_ERROR_CODES = frozenset(
    {
        "invalid_plan",
        "invalid_nonce",
        "invalid_origin",
        "invalid_idempotency_key",
        "idempotency_parameter_mismatch",
        "invalid_json",
        "invalid_session_id",
        "invalid_request",
        "sandbox_flag_required",
        "sandbox_not_available_in_live_mode",
        "mode_mismatch",
        "billing_not_configured",
        "billing_storage_error",
        "rate_limit_exceeded",
        "trial_key_already_issued",
        "invalid_redemption_credentials",
        "checkout_session_expired",
        "redemption_window_expired",
        "subscription_terminal_canceled",
        "subscription_temporarily_inactive",
        "entitlement_temporarily_inactive",
        "async_payment_failed",
        "api_key_revoked",
        "stripe_reconciliation_unavailable",
        "stripe_checkout_failed",
        "provisioning_failed",
        "key_derivation_unavailable",
        "quota_exceeded",
        "unauthorized",
        "forbidden",
        "forbidden_browser_origin",
        "sandbox_key_not_allowed_for_live_vlm",
        "run_in_progress",
        "vlm_evaluation_failed",
        "rescue_evaluation_failed",
        "subscription_inactive",
        "subscription_expired",
        "payload_too_large",
        "reservation_expired",
        "network_error",
        "cross_origin_redirect",
        "too_many_pending_checkouts",
        "invalid_checkout_url",
        "malformed_upstream_response",
        "upstream_request_failed",
        "cloud_verdict_failed",
    }
)

AGENT_UPGRADE_HINT = (
    "Available upgrade plans: single_run ($3.90, 1 credit) or indie_pro ($29/mo, 500 monthly credits) "
    "via create_payment_link(plan='single_run' | 'indie_pro') or https://reviewgate-4in.pages.dev/#pricing. "
    "Paid keys activate into ~/.reviewgate/credentials.json automatically after Stripe Checkout completes."
)

SAFE_ERROR_MESSAGES: Dict[str, str] = {
    "invalid_plan": "Invalid plan; expected one of: single_run, indie_pro.",
    "invalid_nonce": "Invalid checkout verification nonce.",
    "invalid_origin": "Checkout redirect origin is not allowed.",
    "invalid_idempotency_key": "Invalid checkout idempotency key.",
    "idempotency_parameter_mismatch": "Idempotency-Key was already used with different checkout parameters.",
    "sandbox_flag_required": "Billing server is in sandbox mode; pass sandbox=True for test checkout.",
    "sandbox_not_available_in_live_mode": "Sandbox checkout is not available on a live-configured server.",
    "mode_mismatch": "Billing server returned a checkout mode that does not match the requested mode.",
    "billing_not_configured": "Stripe billing is not configured on this server.",
    "billing_storage_error": "Temporary billing storage error; retry shortly.",
    "rate_limit_exceeded": "Too many billing requests from this IP; retry after the backoff interval.",
    "trial_key_already_issued": (
        "A free trial key has already been issued for this IP. "
        "If you already generated a key in your browser or another terminal, export REVIEWGATE_API_KEY=<your-key>, "
        "use '--local-only' for free local scans, or upgrade with 'reviewgate billing checkout'."
    ),
    "trial_exhausted": (
        "Your 3 free trial runs have been used (0 of 3 remaining). "
        "Local checks remain free with '--local-only', or upgrade with "
        "'reviewgate billing checkout --plan single_run' ($3.90) / '--plan indie_pro' ($29/mo)."
    ),
    "invalid_redemption_credentials": "Invalid session or redemption credentials.",
    "checkout_session_expired": "This Stripe Checkout session has expired.",
    "redemption_window_expired": "The redemption window for this checkout session has expired.",
    "subscription_terminal_canceled": "The subscription for this checkout session has been permanently canceled.",
    "subscription_temporarily_inactive": "The subscription for this checkout session is temporarily inactive; retry once billing completes.",
    "entitlement_temporarily_inactive": "The API key entitlement for this checkout session is temporarily inactive; retry shortly.",
    "async_payment_failed": "The asynchronous payment for this checkout session failed.",
    "api_key_revoked": "This API key has been deactivated due to cancellation or failed payment.",
    "stripe_reconciliation_unavailable": "Unable to verify payment status with Stripe right now; retry shortly.",
    "stripe_checkout_failed": "Unable to start Stripe Checkout session right now; retry shortly.",
    "provisioning_failed": "Unable to provision API key for this checkout session right now.",
    "key_derivation_unavailable": "Unable to re-derive API key for this checkout session.",
    "quota_exceeded": "Cloud Verdict quota exceeded. Purchase additional runs or upgrade to Indie Pro.",
    "unauthorized": "Missing or invalid ReviewGate API key.",
    "sandbox_key_not_allowed_for_live_vlm": "Sandbox API keys cannot invoke live Cloud Verdict runs.",
    "network_error": "Network error contacting ReviewGate API.",
    "cross_origin_redirect": "Refused cross-origin redirect on credential-bearing request.",
    "too_many_pending_checkouts": (
        "Too many unpaid checkout links already pending (5); complete payment on an existing link or wait for it to expire."
    ),
    "forbidden_browser_origin": "Request rejected by billing origin guard.",
    "invalid_session_id": "Invalid Stripe Checkout session_id.",
    "invalid_checkout_url": "Billing server returned an untrusted or invalid Stripe Checkout URL.",
    "malformed_upstream_response": "Upstream billing service returned a malformed response.",
    "rescue_evaluation_failed": "Cloud Rescue evaluation failed (quota refunded). Retry shortly.",
    "subscription_inactive": "This subscription API key is currently inactive.",
    "subscription_expired": "This subscription billing period has expired. Please renew to continue.",
    "payload_too_large": "Request payload exceeded the maximum allowed size.",
    "reservation_expired": "Run reservation expired before completion; please retry.",
    "upstream_request_failed": "ReviewGate billing request failed.",
    "cloud_verdict_failed": "The cloud verdict didn't finish. Try again in a few minutes.",
}

_SECRET_TOKEN_RE = re.compile(
    r"(?:(?<![A-Za-z0-9])(?:(?:sk|rk|pk|whsec)_[A-Za-z0-9_-]{4,}|rg_(?:(?:trial|live|paid|test|pro|payg|sbx|sandbox|single)_[A-Za-z0-9_-]{10,}|[A-Za-z0-9]{24,}))\b|Bearer\s+[A-Za-z0-9._~+/=-]{6,})",
    re.IGNORECASE,
)
_MASKED_KEY_PREVIEW_RE = re.compile(
    r"^(?:[a-z0-9]{1,16}_[a-z0-9]{1,16}_(?:[A-Za-z0-9_-]{4}\.\.\.[A-Za-z0-9_-]{4}|\*\*\*\*)|[A-Za-z0-9_-]{6}\.\.\.[A-Za-z0-9_-]{4}|\*\*\*\*)$",
    re.IGNORECASE,
)
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_TRUSTED_ROOT_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})


def safe_error_message(error_code: str, fallback: str = "ReviewGate billing request failed.") -> str:
    return SAFE_ERROR_MESSAGES.get(str(error_code or "").strip(), fallback)


def _is_safe_masked_key_preview(value: Any, secrets_tuple: Sequence[str]) -> bool:
    if not isinstance(value, str) or not _MASKED_KEY_PREVIEW_RE.fullmatch(value):
        return False
    return not any(sec and len(sec) >= 8 and sec in value for sec in secrets_tuple)


def redact_sensitive_text(text: Any, extra_secrets: Iterable[Optional[str]] = ()) -> str:
    out = str(text or "")
    secrets_list = sorted(
        {s.strip() for s in extra_secrets if isinstance(s, str) and len(s.strip()) >= 8},
        key=len,
        reverse=True,
    )
    for sec in secrets_list:
        if sec in out:
            out = out.replace(sec, "[REDACTED]")
    return _SECRET_TOKEN_RE.sub("[REDACTED]", out)


def redact_sensitive_payload(value: Any, extra_secrets: Iterable[Optional[str]] = ()) -> Any:
    """Recursively redact BOTH dictionary keys and string values against known secrets & token patterns (M1)."""
    secrets_tuple = tuple(s.strip() for s in extra_secrets if isinstance(s, str) and s.strip())
    if isinstance(value, str):
        return redact_sensitive_text(value, secrets_tuple)
    if isinstance(value, list):
        return [redact_sensitive_payload(item, secrets_tuple) for item in value]
    if isinstance(value, dict):
        out: Dict[str, Any] = {}
        for k, v in value.items():
            rk = redact_sensitive_text(str(k), secrets_tuple)
            if rk == "key_preview" and _is_safe_masked_key_preview(v, secrets_tuple):
                out[rk] = v
            else:
                out[rk] = redact_sensitive_payload(v, secrets_tuple)
        return out
    return value


class BillingApiError(RuntimeError):
    """Structured error from the ReviewGate Verdict / Billing API with safe non-secret messages."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 0,
        error_code: str = "billing_error",
        detail: Optional[Dict[str, Any]] = None,
        retry_after: Optional[int] = None,
    ) -> None:
        safe_msg = redact_sensitive_text(message)
        super().__init__(safe_msg)
        self.status_code = status_code
        self.error_code = str(error_code or "billing_error")
        self.detail = detail or {}
        self.retry_after = retry_after
        self.local_report: Optional[Dict[str, Any]] = None


def normalize_issuer_origin(url: str) -> str:
    """Validate and normalize an API issuer origin (`scheme://host[:port]`).

    Requires `https://` for all remote hosts; permits `http://` ONLY for explicit loopback
    hosts (`127.0.0.1`, `localhost`, `::1`). Rejects userinfo, queries, and fragments.
    """
    raw = str(url or "").strip()
    if not raw:
        raise ValueError("API URL must be a non-empty https:// URL.")
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("API URL must not contain credentials or userinfo.")
    if parsed.query or parsed.fragment:
        raise ValueError("API URL must not contain query parameters or fragments.")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise ValueError("API URL must include a valid hostname.")
    if scheme == "https":
        pass
    elif scheme == "http":
        if hostname not in _LOOPBACK_HOSTS:
            raise ValueError("Non-loopback API URLs must use https:// (http:// is allowed only for localhost/127.0.0.1/::1).")
    else:
        raise ValueError("API URL must use https:// (or loopback http:// for local testing).")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("API URL contains an invalid port.") from exc

    host_fmt = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    port_fmt = f":{port}" if (port is not None and port != default_port) else ""
    return f"{scheme}://{host_fmt}{port_fmt}"


def _record_in_flight_secret(secret: Optional[str]) -> None:
    """Record a transient in-flight nonce/key on the current thread so post-redemption redaction still scrubs it."""
    if not isinstance(secret, str):
        return
    clean = secret.strip()
    if len(clean) < 8:
        return
    buf: List[str] = getattr(_in_flight_local, "secrets", None)
    if buf is None:
        buf = []
        _in_flight_local.secrets = buf
    if clean in buf:
        buf.remove(clean)
    buf.append(clean)
    if len(buf) > _MAX_IN_FLIGHT_SECRETS:
        del buf[: len(buf) - _MAX_IN_FLIGHT_SECRETS]


def _get_in_flight_secrets() -> List[str]:
    buf: Optional[List[str]] = getattr(_in_flight_local, "secrets", None)
    return list(buf) if buf else []


def _validate_wait_seconds(wait_seconds: Any) -> int:
    """Validate `wait_seconds` strictly as an int (rejecting bool/str/float) and clamp to `0..MAX_WAIT_SECONDS`."""
    if isinstance(wait_seconds, bool) or not isinstance(wait_seconds, int):
        raise ValueError(f"Invalid wait_seconds; expected an integer between 0 and {MAX_WAIT_SECONDS}.")
    return max(0, min(wait_seconds, MAX_WAIT_SECONDS))


def validate_checkout_session_id(session_id: Any, *, expected_mode: Optional[str] = None) -> Optional[str]:
    """Validate a canonical non-empty Stripe Checkout Session ID (`cs_live_...` / `cs_test_...`)."""
    if not isinstance(session_id, str):
        return None
    clean = session_id.strip()
    if not clean or not _CHECKOUT_SESSION_ID_RE.fullmatch(clean):
        return None
    if expected_mode == "live" and not clean.startswith("cs_live_"):
        return None
    if expected_mode == "sandbox" and not clean.startswith("cs_test_"):
        return None
    return clean


def _compute_trusted_auto_open_origins(
    default_api_url: str = DEFAULT_REVIEWGATE_API_URL,
    env_url_name: str = ENV_API_URL,
) -> frozenset[str]:
    """Return issuer origins trusted for automatic OS browser launch (built-in default + local env override)."""
    origins = {normalize_issuer_origin(default_api_url)}
    env_url = (os.environ.get(env_url_name) or "").strip()
    if env_url:
        try:
            origins.add(normalize_issuer_origin(env_url))
        except ValueError:
            pass
    return frozenset(origins)


def validate_checkout_url(
    checkout_url: Any,
    *,
    expected_session_id: Optional[str] = None,
    allowed_checkout_hosts: Sequence[str] = DEFAULT_ALLOWED_CHECKOUT_HOSTS,
    allow_loopback_http_checkout_for_tests: bool = False,
) -> Tuple[bool, str]:
    """Strictly validate a Stripe Checkout URL (and optional exact `session_id` path binding) before returning or opening."""
    if not isinstance(checkout_url, str) or not checkout_url:
        return False, "blocked_untrusted_checkout_url"
    if checkout_url.startswith("-"):
        return False, "blocked_untrusted_checkout_url"
    if "\\" in checkout_url:
        return False, "blocked_untrusted_checkout_url"
    for ch in checkout_url:
        code = ord(ch)
        if code < 33 or code == 127 or ch.isspace():
            return False, "blocked_untrusted_checkout_url"

    try:
        parsed = urllib.parse.urlsplit(checkout_url)
        port = parsed.port
    except ValueError:
        return False, "malformed_checkout_url"

    scheme = (parsed.scheme or "").lower()
    if parsed.username is not None or parsed.password is not None or "@" in (parsed.netloc or ""):
        return False, "blocked_untrusted_checkout_url"
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        return False, "blocked_untrusted_checkout_url"
    if not parsed.path or not parsed.path.startswith("/"):
        return False, "blocked_untrusted_checkout_url"

    allowed_hosts = {
        str(h).strip().lower()
        for h in (allowed_checkout_hosts or ())
        if isinstance(h, str) and str(h).strip()
    }
    if allow_loopback_http_checkout_for_tests and hostname in _LOOPBACK_HOSTS:
        if scheme not in ("http", "https"):
            return False, "blocked_untrusted_checkout_url"
    else:
        if scheme != "https" or port is not None or hostname not in allowed_hosts:
            return False, "blocked_untrusted_checkout_url"

    if expected_session_id is not None:
        valid_sid = validate_checkout_session_id(expected_session_id)
        if not valid_sid:
            return False, "blocked_untrusted_checkout_url"
        path_segments = [seg for seg in parsed.path.split("/") if seg]
        if valid_sid not in path_segments:
            return False, "blocked_untrusted_checkout_url"
        if hostname in ("checkout.stripe.com", "pay.stripe.com"):
            if len(path_segments) < 2 or path_segments[-1] != valid_sid or path_segments[-2] != "pay":
                return False, "blocked_untrusted_checkout_url"

    return True, "ok"


def _is_truthy_env(value: Optional[str]) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def open_checkout_url_safely(
    checkout_url: Any,
    *,
    expected_session_id: Optional[str] = None,
    browser_opener: Optional[Callable[[str], bool]] = None,
    allowed_checkout_hosts: Sequence[str] = DEFAULT_ALLOWED_CHECKOUT_HOSTS,
    allow_loopback_http_checkout_for_tests: bool = False,
) -> Tuple[bool, str]:
    """Open a strictly validated Stripe Checkout URL in the local interactive browser.

    - Always validates `checkout_url` against `allowed_checkout_hosts` (and optional `expected_session_id`)
      BEFORE invoking `browser_opener` or any OS subprocess.
    - Blocks real OS launches automatically under `PYTEST_CURRENT_TEST`, `CI`, or SSH sessions.
    - Invokes `/usr/bin/open -- <url>` on macOS and `xdg-open <url>` on Linux (`shell=False`, `timeout=5`).
    """
    ok, reason = validate_checkout_url(
        checkout_url,
        expected_session_id=expected_session_id,
        allowed_checkout_hosts=allowed_checkout_hosts,
        allow_loopback_http_checkout_for_tests=allow_loopback_http_checkout_for_tests,
    )
    if not ok:
        return False, reason

    if browser_opener is not None:
        try:
            opened = bool(browser_opener(checkout_url))
            return (True, "opened") if opened else (False, "opener_failed")
        except Exception:
            return False, "opener_failed"

    if (os.environ.get("PYTEST_CURRENT_TEST") or "").strip() or _is_truthy_env(os.environ.get("CI")):
        return False, "blocked_in_ci_or_test"
    if (os.environ.get("SSH_CONNECTION") or "").strip() or (os.environ.get("SSH_TTY") or "").strip():
        return False, "headless_ssh_session"

    try:
        if sys.platform == "darwin":
            opener_path = "/usr/bin/open"
            if not (os.path.isfile(opener_path) and os.access(opener_path, os.X_OK)):
                return False, "opener_unavailable"
            proc = subprocess.run(
                [opener_path, "--", checkout_url],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                close_fds=True,
            )
            return (True, "opened") if proc.returncode == 0 else (False, "opener_failed")

        if sys.platform.startswith("linux"):
            if not ((os.environ.get("DISPLAY") or "").strip() or (os.environ.get("WAYLAND_DISPLAY") or "").strip()):
                return False, "no_display"
            xdg_open = shutil.which("xdg-open")
            if not xdg_open:
                return False, "opener_unavailable"
            proc = subprocess.run(
                [xdg_open, checkout_url],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
                close_fds=True,
            )
            return (True, "opened") if proc.returncode == 0 else (False, "opener_failed")
    except (subprocess.TimeoutExpired, OSError):
        return False, "opener_failed"

    return False, "unsupported_platform"


def resolve_credentials_path(credentials_path: Optional[Path | str] = None) -> Path:
    """Resolve the local credentials vault path (without following symlinks)."""
    raw = str(credentials_path) if credentials_path is not None else (
        os.environ.get(ENV_CREDENTIALS_PATH) or DEFAULT_CREDENTIALS_PATH
    )
    return Path(os.path.expanduser(raw))


def mask_api_key(api_key: Optional[str]) -> Optional[str]:
    """Return a non-secret preview such as `rg_paid_a1b2...9f0e`."""
    if not api_key or not isinstance(api_key, str):
        return None
    key = api_key.strip()
    if not key:
        return None
    parts = key.split("_", 2)
    if len(parts) == 3 and parts[0] and parts[1]:
        prefix = f"{parts[0]}_{parts[1]}_"
        tail = parts[2]
        if len(tail) >= 10:
            return f"{prefix}{tail[:4]}...{tail[-4:]}"
        return f"{prefix}****"
    if len(key) >= 12:
        return f"{key[:6]}...{key[-4:]}"
    return "****"


def is_trial_api_key(api_key: Optional[str]) -> bool:
    return bool(api_key and api_key.strip().startswith("rg_trial_"))


def is_sandbox_api_key(api_key: Optional[str]) -> bool:
    return bool(api_key and api_key.strip().startswith("rg_sbx_"))


def is_paid_live_api_key(api_key: Optional[str], tier: Optional[str] = None) -> bool:
    """Return True if the key represents an active paid live key (`rg_live_*`, `rg_paid_*`, `rg_pro_*`)."""
    if not api_key or not isinstance(api_key, str):
        return False
    key = api_key.strip()
    if not key or is_trial_api_key(key) or is_sandbox_api_key(key):
        return False
    if key.startswith(("rg_live_", "rg_paid_", "rg_pro_")):
        return True
    norm_tier = str(tier or "").strip().lower()
    if norm_tier and norm_tier != "trial" and not norm_tier.startswith("sandbox_"):
        return True
    return False


def _key_id_for_secret(api_key: str) -> str:
    return f"key_{hashlib.sha256(api_key.encode('utf-8')).hexdigest()[:16]}"


def _default_vault(api_url: str = DEFAULT_REVIEWGATE_API_URL) -> Dict[str, Any]:
    origin = normalize_issuer_origin(api_url)
    return {
        "version": 2,
        "api_url": origin,
        "active_api_key": None,
        "tier": None,
        "activated_at": None,
        "keys": [],
        "legacy_unbound_keys": [],
        "pending_checkouts": [],
        "pending_intents": [],
    }


def _collect_vault_secrets(vault: Optional[Dict[str, Any]]) -> List[str]:
    if not isinstance(vault, dict):
        return []
    found: List[str] = []
    if isinstance(vault.get("active_api_key"), str) and vault["active_api_key"].strip():
        found.append(vault["active_api_key"].strip())
    for rec in vault.get("keys") or []:
        if isinstance(rec, dict) and isinstance(rec.get("api_key"), str) and rec["api_key"].strip():
            found.append(rec["api_key"].strip())
    for rec in vault.get("legacy_unbound_keys") or []:
        if isinstance(rec, dict) and isinstance(rec.get("api_key"), str) and rec["api_key"].strip():
            found.append(rec["api_key"].strip())
    for p in vault.get("pending_checkouts") or []:
        if isinstance(p, dict) and isinstance(p.get("nonce"), str) and p["nonce"].strip():
            found.append(p["nonce"].strip())
    for intent in vault.get("pending_intents") or []:
        if isinstance(intent, dict) and isinstance(intent.get("nonce"), str) and intent["nonce"].strip():
            found.append(intent["nonce"].strip())
    return found


def is_renewable_key_record(rec: Dict[str, Any]) -> bool:
    """Return True if a stored vault key record is a monthly renewable subscription key (`indie_pro` / `pro`)."""
    if not isinstance(rec, dict):
        return False
    if str(rec.get("mode") or "live").strip().lower() != "live":
        return False
    if rec.get("is_renewable") is True:
        return True
    tier = str(rec.get("tier") or "").strip().lower()
    plan = str(rec.get("plan") or "").strip().lower()
    api_key = str(rec.get("api_key") or "").strip()
    if plan == "indie_pro" or tier in ("indie_pro", "pro"):
        return True
    return api_key.startswith("rg_pro_")


def _is_key_currently_exhausted(rec: Dict[str, Any], now_sec: Optional[int] = None) -> bool:
    """Evaluate exhaustion status: one-time keys use permanent `exhausted_at`; renewable keys use bounded `exhausted_until`."""
    now = int(time.time()) if now_sec is None else int(now_sec)
    if is_renewable_key_record(rec):
        until = rec.get("exhausted_until")
        if isinstance(until, (int, float)) and now < int(until):
            return True
        return False
    return rec.get("exhausted_at") is not None


def _select_ordered_keys(
    vault: Dict[str, Any],
    issuer_origin: str,
    *,
    mode: str = "live",
    include_exhausted: bool = False,
    now_sec: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Return matching keys for `(issuer_origin, mode)` in selection priority order:
    1) Subscription (`indie_pro`/`pro`) newest-first
    2) One-time paid (`single_run`) FIFO (oldest-first to preserve every unspent purchase)
    3) Trial keys newest-first
    """
    norm_origin = normalize_issuer_origin(issuer_origin)
    now = int(time.time()) if now_sec is None else int(now_sec)
    matches = [
        k
        for k in vault.get("keys") or []
        if isinstance(k, dict)
        and k.get("issuer_origin") == norm_origin
        and k.get("mode") == mode
        and isinstance(k.get("api_key"), str)
        and k["api_key"].strip()
        and (include_exhausted or not _is_key_currently_exhausted(k, now))
    ]

    subs: List[Dict[str, Any]] = []
    singles: List[Dict[str, Any]] = []
    trials: List[Dict[str, Any]] = []
    for k in matches:
        tier = str(k.get("tier") or "").lower()
        plan = str(k.get("plan") or "").lower()
        api_key = k["api_key"]
        if tier == "trial" or is_trial_api_key(api_key):
            trials.append(k)
        elif plan == "single_run" or tier == "single_run":
            singles.append(k)
        else:
            subs.append(k)

    subs.sort(key=lambda x: int(x.get("activated_at") or 0), reverse=True)
    singles.sort(key=lambda x: int(x.get("activated_at") or 0))  # FIFO
    trials.sort(key=lambda x: int(x.get("activated_at") or 0), reverse=True)
    return [*subs, *singles, *trials]


def _sync_v1_compat_fields(vault: Dict[str, Any]) -> Dict[str, Any]:
    """Maintain computed top-level `active_api_key`/`tier`/`activated_at` for backwards-compatible readers."""
    origin = vault.get("api_url") or DEFAULT_REVIEWGATE_API_URL
    ordered = _select_ordered_keys(vault, origin, mode="live", include_exhausted=False)
    if not ordered:
        ordered = _select_ordered_keys(vault, origin, mode="live", include_exhausted=True)
    if ordered:
        top = ordered[0]
        vault["active_api_key"] = top["api_key"]
        vault["tier"] = top.get("tier")
        vault["activated_at"] = top.get("activated_at")
    else:
        vault["active_api_key"] = None
        vault["tier"] = None
        vault["activated_at"] = None
    return vault


def _normalize_vault(raw: Any) -> Dict[str, Any]:
    out = _default_vault()
    if not isinstance(raw, dict):
        return out

    raw_version = int(raw.get("version") or 1) if isinstance(raw.get("version"), (int, float)) else 1
    is_legacy_v1 = raw_version < 2 and not isinstance(raw.get("keys"), list)

    default_origin = DEFAULT_REVIEWGATE_API_URL
    if isinstance(raw.get("api_url"), str) and raw["api_url"].strip():
        try:
            default_origin = normalize_issuer_origin(raw["api_url"])
        except ValueError:
            default_origin = DEFAULT_REVIEWGATE_API_URL
    out["api_url"] = default_origin

    keys: List[Dict[str, Any]] = []
    seen_key_ids: set[str] = set()
    now_sec = int(time.time())

    def _add_key_record(rec: Dict[str, Any]) -> None:
        api_key = str(rec.get("api_key") or "").strip()
        if not api_key:
            return
        # Strict provenance: every bound v2 key MUST carry its own valid issuer_origin (or per-record api_url)
        raw_origin = str(rec.get("issuer_origin") or rec.get("api_url") or "").strip()
        if not raw_origin:
            return
        try:
            origin = normalize_issuer_origin(raw_origin)
        except ValueError:
            return
        tier = str(rec.get("tier") or ("trial" if is_trial_api_key(api_key) else "single_run")).strip()
        plan = str(rec.get("plan") or tier).strip()
        mode = str(rec.get("mode") or ("sandbox" if (is_sandbox_api_key(api_key) or tier.startswith("sandbox_")) else "live")).strip()
        if mode not in ("live", "sandbox"):
            mode = "sandbox" if is_sandbox_api_key(api_key) else "live"
        key_id = str(rec.get("key_id") or _key_id_for_secret(api_key))
        if key_id in seen_key_ids:
            return
        seen_key_ids.add(key_id)
        renewable = mode == "live" and (
            plan == "indie_pro"
            or tier in ("indie_pro", "pro")
            or api_key.startswith("rg_pro_")
            or rec.get("is_renewable") is True
        )
        exhausted_at = (
            None
            if renewable
            else (int(rec["exhausted_at"]) if isinstance(rec.get("exhausted_at"), (int, float)) else None)
        )
        exhausted_until = (
            int(rec["exhausted_until"])
            if renewable and isinstance(rec.get("exhausted_until"), (int, float)) and int(rec["exhausted_until"]) > now_sec
            else None
        )
        period_end_hint = int(rec["period_end_hint"]) if isinstance(rec.get("period_end_hint"), (int, float)) else None
        q_hint = int(rec["quota_remaining_hint"]) if isinstance(rec.get("quota_remaining_hint"), (int, float)) else None
        activated_at = int(rec.get("activated_at") or 0)
        keys.append(
            {
                "key_id": key_id,
                "api_key": api_key,
                "tier": tier,
                "plan": plan,
                "mode": mode,
                "is_renewable": renewable,
                "issuer_origin": origin,
                "session_id": str(rec.get("session_id") or "").strip() or None,
                "quota_remaining_hint": q_hint,
                "exhausted_at": exhausted_at,
                "exhausted_until": exhausted_until,
                "period_end_hint": period_end_hint,
                "activated_at": activated_at,
            }
        )

    if isinstance(raw.get("keys"), list):
        for item in raw["keys"]:
            if isinstance(item, dict):
                _add_key_record(item)

    legacy_unbound: List[Dict[str, Any]] = []
    seen_legacy_ids: set[str] = set()

    def _add_legacy_unbound(api_key: str, tier: Any, activated_at: Any, migrated_at: Any) -> None:
        clean = str(api_key or "").strip()
        if not clean:
            return
        kid = _key_id_for_secret(clean)
        if kid in seen_key_ids or kid in seen_legacy_ids:
            return
        seen_legacy_ids.add(kid)
        norm_tier = str(tier or ("trial" if is_trial_api_key(clean) else "unknown")).strip()
        legacy_unbound.append(
            {
                "key_id": kid,
                "key_preview": mask_api_key(clean),
                "api_key": clean,
                "tier": norm_tier,
                "activated_at": int(activated_at or 0),
                "migrated_at": int(migrated_at or now_sec),
                "reason": "legacy_v1_unverified_issuer",
            }
        )

    if isinstance(raw.get("legacy_unbound_keys"), list):
        for item in raw["legacy_unbound_keys"]:
            if isinstance(item, dict) and isinstance(item.get("api_key"), str):
                _add_legacy_unbound(
                    item["api_key"],
                    item.get("tier"),
                    item.get("activated_at"),
                    item.get("migrated_at"),
                )

    # H3 residual: In v1 vaults, global `api_url` could be overwritten by a checkout to another issuer
    # without recording the active key's true issuer. Quarantine legacy v1 `active_api_key` into
    # `legacy_unbound_keys` so it is NEVER automatically sent to any origin without verified provenance!
    if is_legacy_v1 and isinstance(raw.get("active_api_key"), str) and raw["active_api_key"].strip():
        _add_legacy_unbound(raw["active_api_key"], raw.get("tier"), raw.get("activated_at"), now_sec)

    pending: List[Dict[str, Any]] = []
    seen_origin_sids: set[Tuple[str, str]] = set()
    if isinstance(raw.get("pending_checkouts"), list):
        for item in raw["pending_checkouts"]:
            if (
                isinstance(item, dict)
                and isinstance(item.get("session_id"), str)
                and item["session_id"].strip()
                and isinstance(item.get("nonce"), str)
                and item["nonce"].strip()
            ):
                sid = item["session_id"].strip()
                # H3 residual: Require explicit per-checkout issuer_origin / api_url (never fall back to global api_url!)
                raw_origin = str(item.get("issuer_origin") or item.get("api_url") or "").strip()
                if not raw_origin:
                    continue
                try:
                    origin = normalize_issuer_origin(raw_origin)
                except ValueError:
                    continue
                key_pair = (origin, sid)
                if key_pair in seen_origin_sids:
                    continue
                seen_origin_sids.add(key_pair)
                mode = str(item.get("mode") or ("sandbox" if sid.startswith("cs_test_") else "live"))
                if mode not in ("live", "sandbox"):
                    mode = "live"
                pending.append(
                    {
                        "session_id": sid,
                        "plan": str(item.get("plan") or "single_run"),
                        "mode": mode,
                        "nonce": item["nonce"].strip(),
                        "issuer_origin": origin,
                        "api_url": origin,
                        "created_at": int(item.get("created_at") or 0),
                        "stripe_expires_at": int(item.get("stripe_expires_at") or 0),
                        "expires_at": int(item.get("expires_at") or 0),
                    }
                )
    pending.sort(key=lambda x: x.get("created_at", 0), reverse=True)

    intents: List[Dict[str, Any]] = []
    seen_intent_ids: set[str] = set()
    if isinstance(raw.get("pending_intents"), list):
        for item in raw["pending_intents"]:
            if (
                isinstance(item, dict)
                and isinstance(item.get("intent_id"), str)
                and item["intent_id"].strip()
                and isinstance(item.get("nonce"), str)
                and item["nonce"].strip()
            ):
                iid = item["intent_id"].strip()
                if iid in seen_intent_ids:
                    continue
                created_at = int(item.get("created_at") or 0)
                if created_at > 0 and (now_sec - created_at) > PENDING_INTENT_TTL_SECONDS:
                    continue
                raw_origin = str(item.get("issuer_origin") or "").strip()
                if not raw_origin:
                    continue
                try:
                    origin = normalize_issuer_origin(raw_origin)
                except ValueError:
                    continue
                seen_intent_ids.add(iid)
                mode = str(item.get("mode") or "live")
                if mode not in ("live", "sandbox"):
                    mode = "live"
                intents.append(
                    {
                        "intent_id": iid,
                        "plan": str(item.get("plan") or "single_run"),
                        "mode": mode,
                        "issuer_origin": origin,
                        "nonce": item["nonce"].strip(),
                        "created_at": created_at,
                    }
                )

    out["keys"] = keys
    out["legacy_unbound_keys"] = legacy_unbound
    out["pending_checkouts"] = pending
    out["pending_intents"] = intents[:MAX_PENDING_CHECKOUTS]
    return _sync_v1_compat_fields(out)


def _walk_vault_dir_fd(vault_dir: Path, *, create: bool, stop_at_missing: bool = False) -> Optional[int]:
    """M3: Descriptor-based walk from `/` to `vault_dir` with zero full-path re-open TOCTOU.

    - Rejects any directory owned by a foreign non-root UID (`st_uid not in (0, os.getuid())`).
    - Rejects non-sticky group/world-writable ancestors (`(mode & 0o022) != 0` unless root + sticky).
    - Allows symlinks ONLY for known root-owned OS platform aliases (`/var`, `/tmp`, `/etc`) with bounded depth.
    - Enforces current-user ownership and `0700` permissions on the leaf `vault_dir` itself.
    """
    uid = os.getuid()
    abs_path = os.path.abspath(str(vault_dir))
    pending = [p for p in abs_path.split(os.sep) if p and p != "."]
    if not pending:
        raise PermissionError("Refusing to use filesystem root as credentials directory.")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = os.open(os.sep, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    cur_path = os.sep
    symlink_depth = 0
    try:
        while pending:
            comp = pending.pop(0)
            if comp == "..":
                raise PermissionError("Path traversal '..' is not permitted in credentials path.")
            is_leaf = len(pending) == 0
            cand_path = f"/{comp}" if cur_path == os.sep else f"{cur_path}/{comp}"

            try:
                st = os.lstat(comp, dir_fd=cur_fd)
            except FileNotFoundError:
                if stop_at_missing:
                    os.close(cur_fd)
                    return None
                if not create:
                    raise
                try:
                    os.mkdir(comp, 0o700, dir_fd=cur_fd)
                except FileExistsError:
                    pass
                st = os.lstat(comp, dir_fd=cur_fd)

            if stat.S_ISLNK(st.st_mode):
                if is_leaf:
                    raise PermissionError(f"Credentials directory '{cand_path}' must be a real directory, not a symlink.")
                if st.st_uid != 0 or cand_path not in _TRUSTED_ROOT_SYMLINKS:
                    raise PermissionError(f"Credentials ancestor '{cand_path}' must not be a symlink.")
                symlink_depth += 1
                if symlink_depth > 8:
                    raise PermissionError("Exceeded maximum symlink depth while validating credentials path.")
                target = os.readlink(comp, dir_fd=cur_fd)
                target_parts = [p for p in target.split(os.sep) if p and p != "."]
                if target.startswith(os.sep):
                    os.close(cur_fd)
                    cur_fd = os.open(os.sep, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
                    cur_path = os.sep
                pending = target_parts + pending
                continue

            try:
                next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise PermissionError(f"Credentials path component '{cand_path}' must be a real directory, not a symlink.") from exc
                raise

            try:
                fst = os.fstat(next_fd)
                if not stat.S_ISDIR(fst.st_mode):
                    raise PermissionError(f"Credentials path component '{cand_path}' must be a directory.")
                if is_leaf:
                    if fst.st_uid != uid:
                        raise PermissionError(f"Credentials directory '{cand_path}' is not owned by current user (uid={uid}).")
                    if (fst.st_mode & 0o077) != 0:
                        os.fchmod(next_fd, 0o700)
                else:
                    if fst.st_uid not in (0, uid):
                        raise PermissionError(f"Credentials ancestor '{cand_path}' is owned by untrusted uid={fst.st_uid}.")
                    if (fst.st_mode & 0o022) != 0:
                        if not (fst.st_uid == 0 and (fst.st_mode & stat.S_ISVTX)):
                            raise PermissionError(f"Credentials ancestor '{cand_path}' has unsafe group/world-writable permissions.")
            except Exception:
                os.close(next_fd)
                raise

            os.close(cur_fd)
            cur_fd = next_fd
            cur_path = cand_path

        return cur_fd
    except Exception:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _validate_ancestors(vault_dir: Path) -> None:
    """Validate all existing ancestors of `vault_dir` using descriptor-walk verification from `/`."""
    fd = _walk_vault_dir_fd(vault_dir, create=False, stop_at_missing=True)
    if fd is not None:
        os.close(fd)


def _open_vault_dir_fd(vault_dir: Path, *, create: bool) -> int:
    """Walk from `/` via descriptors, validate every ancestor and leaf, and return the stable leaf `dir_fd`."""
    fd = _walk_vault_dir_fd(vault_dir, create=create, stop_at_missing=False)
    if fd is None:
        raise FileNotFoundError(str(vault_dir))
    return fd


@contextlib.contextmanager
def _vault_lock(cred_path: Path) -> Iterator[Tuple[int, str]]:
    """Acquire exclusive flock on `credentials.lock` relative to a validated, stable `dir_fd`."""
    dir_fd = _open_vault_dir_fd(cred_path.parent, create=True)
    lock_fd = -1
    try:
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            lock_fd = os.open("credentials.lock", flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PermissionError("Lock file 'credentials.lock' must not be a symlink.") from exc
            raise
        st = os.fstat(lock_fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Lock file 'credentials.lock' must be a regular file.")
        if st.st_uid != os.getuid():
            raise PermissionError("Lock file 'credentials.lock' must be owned by current user.")
        if (st.st_mode & 0o077) != 0:
            os.fchmod(lock_fd, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        try:
            yield dir_fd, cred_path.name
        finally:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
    finally:
        if lock_fd >= 0:
            os.close(lock_fd)
        os.close(dir_fd)


def _read_vault_unlocked(dir_fd: int, cred_name: str) -> Dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(cred_name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return _default_vault()
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PermissionError(f"Credentials file '{cred_name}' must not be a symlink.") from exc
        raise

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Credentials file '{cred_name}' must be a regular file.")
        if st.st_uid != os.getuid():
            raise PermissionError(f"Credentials file '{cred_name}' must be owned by current user.")
        if (st.st_mode & 0o077) != 0:
            os.fchmod(fd, 0o600)
        chunks: List[bytes] = []
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        os.close(fd)

    raw_bytes = b"".join(chunks)
    if not raw_bytes.strip():
        return _default_vault()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return _default_vault()
    return _normalize_vault(parsed)


def _write_vault_unlocked(dir_fd: int, cred_name: str, vault: Dict[str, Any]) -> None:
    try:
        st = os.lstat(cred_name, dir_fd=dir_fd)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"Credentials file '{cred_name}' must be a regular file, not a symlink.")
        if st.st_uid != os.getuid():
            raise PermissionError(f"Credentials file '{cred_name}' must be owned by current user.")
    except FileNotFoundError:
        pass

    normalized = _normalize_vault(vault)
    payload = (json.dumps(normalized, indent=2, sort_keys=False) + "\n").encode("utf-8")

    tmp_name = f".{cred_name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    tmp_fd = os.open(tmp_name, flags, 0o600, dir_fd=dir_fd)
    try:
        os.fchmod(tmp_fd, 0o600)
        view = memoryview(payload)
        written = 0
        while written < len(payload):
            n = os.write(tmp_fd, view[written:])
            if n <= 0:
                raise OSError("Short write while saving credentials vault.")
            written += n
        os.fsync(tmp_fd)
    except Exception:
        os.close(tmp_fd)
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.close(tmp_fd)

    try:
        os.replace(tmp_name, cred_name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    except Exception:
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.fsync(dir_fd)


def read_vault(credentials_path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Read the local credentials vault under exclusive lock (returns empty v2 schema if missing)."""
    cred_path = resolve_credentials_path(credentials_path)
    if not os.path.lexists(cred_path) and not os.path.lexists(cred_path.parent):
        _validate_ancestors(cred_path.parent)
        return _default_vault()
    with _vault_lock(cred_path) as (dir_fd, cred_name):
        return _read_vault_unlocked(dir_fd, cred_name)


def _resolve_target_issuer(api_url: Optional[str] = None, vault: Optional[Dict[str, Any]] = None) -> str:
    explicit = (api_url or os.environ.get(ENV_API_URL) or "").strip()
    if explicit:
        return normalize_issuer_origin(explicit)
    if vault and isinstance(vault.get("api_url"), str) and vault["api_url"].strip():
        return normalize_issuer_origin(vault["api_url"])
    return normalize_issuer_origin(DEFAULT_REVIEWGATE_API_URL)


class _SameOriginRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse any redirect that changes scheme, host, or port (eliminating cross-origin credential leaks)."""

    def __init__(self, expected_origin: str) -> None:
        super().__init__()
        self._expected_origin = expected_origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved_url = urllib.parse.urljoin(req.full_url, newurl)
        try:
            target_origin = normalize_issuer_origin(resolved_url)
        except ValueError as exc:
            raise BillingApiError(
                safe_error_message("cross_origin_redirect"),
                status_code=0,
                error_code="cross_origin_redirect",
            ) from exc
        if target_origin != self._expected_origin:
            raise BillingApiError(
                safe_error_message("cross_origin_redirect"),
                status_code=0,
                error_code="cross_origin_redirect",
            )
        return super().redirect_request(req, fp, code, msg, headers, resolved_url)


def _parse_retry_after(headers: Dict[str, str]) -> Optional[int]:
    """Parse Retry-After header (integer seconds OR RFC 7231 HTTP-date) without truncating reported delay (L1)."""
    raw = headers.get("retry-after", "").strip()
    if not raw:
        return None
    try:
        val = int(math.ceil(float(raw)))
        return max(1, val)
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        delta = math.ceil((dt - datetime.now(timezone.utc)).total_seconds())
        return max(1, delta)
    except Exception:
        return None


def _http_json(
    method: str,
    url: str,
    *,
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 20.0,
) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
    expected_origin = normalize_issuer_origin(url)
    req_headers: Dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": f"reviewgate-collector/{__version__}",
    }
    if headers:
        req_headers.update(headers)
    data_bytes: Optional[bytes] = None
    if payload is not None:
        data_bytes = json.dumps(payload).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data_bytes, headers=req_headers, method=method.upper())
    opener = urllib.request.build_opener(_SameOriginRedirectHandler(expected_origin))
    resp_headers: Dict[str, str] = {}
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(resp.status)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw = resp.read().decode("utf-8", errors="replace")
    except BillingApiError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            status = int(exc.code)
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            raw = exc.read().decode("utf-8", errors="replace")
        finally:
            exc.close()
    except urllib.error.URLError as exc:
        raise BillingApiError(
            safe_error_message("network_error"),
            status_code=0,
            error_code="network_error",
        ) from exc

    parsed: Dict[str, Any] = {}
    if raw.strip():
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                parsed = obj
        except json.JSONDecodeError:
            parsed = {}
    return status, resp_headers, parsed


def _extract_error_code(data: Dict[str, Any], status: int) -> str:
    """Validate upstream error codes strictly against KNOWN_UPSTREAM_ERROR_CODES (M1)."""
    detail = data.get("detail") if isinstance(data.get("detail"), dict) else {}
    raw_code = detail.get("error") if isinstance(detail.get("error"), str) else ""
    clean = raw_code.strip()
    if clean in KNOWN_UPSTREAM_ERROR_CODES:
        return clean
    if clean:
        return "upstream_request_failed"
    return f"http_{status}"


def _format_amount_display(plan: str, amount_cents: int, currency: str) -> str:
    cur = (currency or "usd").upper()
    base = f"${amount_cents / 100:.2f}" if cur == "USD" else f"{amount_cents / 100:.2f} {cur}"
    return f"{base}/month" if plan == "indie_pro" else base


def _upsert_key_record(vault: Dict[str, Any], record: Dict[str, Any]) -> None:
    """Append or update a key record in `vault['keys']` without overwriting other distinct purchases."""
    key_id = record["key_id"]
    sid = record.get("session_id")
    origin = record.get("issuer_origin")
    updated = False
    new_keys: List[Dict[str, Any]] = []
    for existing in vault.get("keys") or []:
        if not isinstance(existing, dict):
            continue
        same_id = existing.get("key_id") == key_id
        same_sid = bool(sid and existing.get("session_id") == sid and existing.get("issuer_origin") == origin)
        if same_id or same_sid:
            new_keys.append(record)
            updated = True
        else:
            new_keys.append(existing)
    if not updated:
        new_keys.append(record)
    vault["keys"] = new_keys
    _sync_v1_compat_fields(vault)


def mark_vault_key_exhausted(
    api_key: str,
    issuer_origin: str,
    *,
    current_period_end: Optional[int] = None,
    credentials_path: Optional[Path | str] = None,
) -> bool:
    """Mark a specific stored vault key exhausted so subsequent requests roll over cleanly.

    - One-time credits (`single_run`, `trial`) are marked permanently exhausted (`exhausted_at`).
    - Renewable subscription keys (`indie_pro` / `pro`) are NEVER permanently excluded: they set a bounded
      `exhausted_until` (`current_period_end` when supplied and in the future, else `now + 60s`) so any
      unspent `single_run` top-up is used immediately, and once the period rolls over (or `/v1/quota` reports
      remaining runs) the subscription key automatically re-activates with zero manual vault edits!
    """
    clean_key = (api_key or "").strip()
    if not clean_key:
        return False
    norm_origin = normalize_issuer_origin(issuer_origin)
    cred_path = resolve_credentials_path(credentials_path)
    if not os.path.lexists(cred_path):
        return False
    key_id = _key_id_for_secret(clean_key)
    changed = False
    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        now_sec = int(time.time())
        for rec in vault.get("keys") or []:
            if rec.get("key_id") == key_id and rec.get("issuer_origin") == norm_origin:
                if is_renewable_key_record(rec):
                    rec["exhausted_at"] = None
                    if isinstance(current_period_end, (int, float)) and int(current_period_end) > now_sec:
                        rec["exhausted_until"] = int(current_period_end)
                        rec["period_end_hint"] = int(current_period_end)
                    else:
                        rec["exhausted_until"] = now_sec + RENEWABLE_RECHECK_FALLBACK_SECONDS
                else:
                    rec["exhausted_at"] = now_sec
                rec["quota_remaining_hint"] = 0
                changed = True
        if changed:
            _sync_v1_compat_fields(vault)
            _write_vault_unlocked(dir_fd, cred_name, vault)
    return changed


def update_vault_key_quota_hint(
    api_key: str,
    issuer_origin: str,
    quota_remaining: int,
    *,
    credentials_path: Optional[Path | str] = None,
) -> bool:
    """Update cached `quota_remaining_hint` after a 200 OK cloud run (never alters exhaustion state)."""
    clean_key = (api_key or "").strip()
    if not clean_key or type(quota_remaining) is not int or quota_remaining < 0:
        return False
    norm_origin = normalize_issuer_origin(issuer_origin)
    cred_path = resolve_credentials_path(credentials_path)
    if not os.path.lexists(cred_path):
        return False
    key_id = _key_id_for_secret(clean_key)
    changed = False
    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        for rec in vault.get("keys") or []:
            if rec.get("key_id") == key_id and rec.get("issuer_origin") == norm_origin:
                if rec.get("quota_remaining_hint") != quota_remaining:
                    rec["quota_remaining_hint"] = quota_remaining
                    changed = True
        if changed:
            _write_vault_unlocked(dir_fd, cred_name, vault)
    return changed


def clear_vault_key_exhaustion(
    api_key: str,
    issuer_origin: str,
    *,
    quota_remaining: Optional[int] = None,
    current_period_end: Optional[int] = None,
    credentials_path: Optional[Path | str] = None,
) -> bool:
    """Clear temporary exhaustion on a renewable subscription key once renewed quota is observed."""
    clean_key = (api_key or "").strip()
    if not clean_key:
        return False
    norm_origin = normalize_issuer_origin(issuer_origin)
    cred_path = resolve_credentials_path(credentials_path)
    if not os.path.lexists(cred_path):
        return False
    key_id = _key_id_for_secret(clean_key)
    changed = False
    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        for rec in vault.get("keys") or []:
            if rec.get("key_id") == key_id and rec.get("issuer_origin") == norm_origin and is_renewable_key_record(rec):
                if rec.get("exhausted_until") is not None or rec.get("exhausted_at") is not None:
                    rec["exhausted_until"] = None
                    rec["exhausted_at"] = None
                    changed = True
                if isinstance(quota_remaining, int):
                    rec["quota_remaining_hint"] = quota_remaining
                    changed = True
                if isinstance(current_period_end, int) and current_period_end > 0:
                    rec["period_end_hint"] = current_period_end
                    changed = True
        if changed:
            _sync_v1_compat_fields(vault)
            _write_vault_unlocked(dir_fd, cred_name, vault)
    return changed


def _is_trial_record(rec: Dict[str, Any]) -> bool:
    if not isinstance(rec, dict):
        return False
    tier = str(rec.get("tier") or "").strip().lower()
    plan = str(rec.get("plan") or "").strip().lower()
    return tier == "trial" or plan == "trial" or is_trial_api_key(rec.get("api_key"))


def summarize_vault_trial_state(
    vault: Dict[str, Any],
    issuer_origin: str,
    *,
    has_active_key: Optional[bool] = None,
    now_sec: Optional[int] = None,
) -> Dict[str, Any]:
    """Derive trial_available vs trial_exhausted cleanly from stored vault records for issuer_origin."""
    norm_origin = normalize_issuer_origin(issuer_origin)
    now = int(time.time()) if now_sec is None else int(now_sec)
    active_keys = _select_ordered_keys(vault, norm_origin, mode="live", include_exhausted=False, now_sec=now)
    all_keys = _select_ordered_keys(vault, norm_origin, mode="live", include_exhausted=True, now_sec=now)

    active_trial_keys = [k for k in active_keys if _is_trial_record(k)]
    exhausted_trial_keys = [
        k for k in all_keys if _is_trial_record(k) and _is_key_currently_exhausted(k, now)
    ]

    effective_active = bool(active_keys) if has_active_key is None else bool(has_active_key)
    trial_exhausted = (not effective_active) and bool(exhausted_trial_keys)
    trial_available = (not effective_active) and (not bool(exhausted_trial_keys))
    exhausted_preview = mask_api_key(exhausted_trial_keys[0].get("api_key")) if exhausted_trial_keys else None

    return {
        "trial_available": trial_available,
        "trial_exhausted": trial_exhausted,
        "active_trial_keys": active_trial_keys,
        "exhausted_trial_keys": exhausted_trial_keys,
        "exhausted_trial_key_preview": exhausted_preview,
    }


def extract_sanitized_quota(body: Any) -> Optional[Dict[str, Any]]:
    """Extract and allowlist quota info from either top-level `quota` or `detail.quota` (e.g. HTTP 200 or 402)."""
    if not isinstance(body, dict):
        return None
    raw_quota = body.get("quota")
    if not isinstance(raw_quota, dict):
        detail = body.get("detail")
        if isinstance(detail, dict) and isinstance(detail.get("quota"), dict):
            raw_quota = detail["quota"]
    if not isinstance(raw_quota, dict):
        return None
    return _allowlist_quota_payload(raw_quota)


def format_quota_summary(quota: Any) -> Optional[str]:
    """Format a concise human-friendly Cloud Credits summary line from a sanitized quota payload."""
    safe = _allowlist_quota_payload(quota) if isinstance(quota, dict) else None
    if not safe:
        return None
    remaining = safe["remaining"]
    limit = safe["free_quota_limit"]
    tier = safe["api_key_tier"]
    if tier == "trial":
        if limit <= 0:
            limit = 3
        if remaining <= 0:
            return (
                f"0 of {limit} free trial runs remaining — upgrade anytime with "
                "`reviewgate billing checkout --plan single_run` ($3.90) or `--plan indie_pro` ($29/mo)"
            )
        noun = "run" if limit == 1 else "runs"
        return f"{remaining} of {limit} free trial {noun} remaining"
    if limit > 0:
        if remaining <= 0:
            return (
                f"0 of {limit} {tier} runs remaining — upgrade or top up with "
                "`reviewgate billing checkout`"
            )
        noun = "run" if limit == 1 else "runs"
        return f"{remaining} of {limit} {tier} {noun} remaining"
    return f"{remaining} {tier} run(s) remaining"


def claim_trial_key(
    owner: str = "mcp-agent",
    api_url: Optional[str] = None,
    *,
    force: bool = False,
    credentials_path: Optional[Path | str] = None,
    timeout: float = 20.0,
) -> Dict[str, Any]:
    """Claim a 3-run free trial key via `POST /v1/trial-keys` and store it in the local vault.

    Checks local vault first (unless `force=True`):
      - Preserves an active paid live key (`existing_paid_key_preserved`).
      - Returns idempotently if an active trial key is already stored (`existing_trial_key_active`).
      - Fails fast without hitting the server if the local trial key is already exhausted (`trial_exhausted`).
    Never returns raw API keys or reflected upstream text.
    """
    cred_path = resolve_credentials_path(credentials_path)
    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        target_origin = _resolve_target_issuer(api_url, vault)
        live_keys = _select_ordered_keys(vault, target_origin, mode="live", include_exhausted=False)
        paid_live = [k for k in live_keys if is_paid_live_api_key(k.get("api_key"), k.get("tier"))]
        if not force and paid_live:
            top = paid_live[0]
            return {
                "status": "existing_paid_key_preserved",
                "stored": False,
                "tier": top.get("tier"),
                "key_preview": mask_api_key(top.get("api_key")),
                "api_url": target_origin,
                "message": "An active paid key is already stored in ~/.reviewgate/credentials.json; keeping it intact.",
            }
        if not force:
            trial_state = summarize_vault_trial_state(vault, target_origin, has_active_key=bool(live_keys))
            active_trials = [
                k
                for k in trial_state["active_trial_keys"]
                if k.get("quota_remaining_hint") is None or int(k.get("quota_remaining_hint") or 0) > 0
            ]
            if active_trials:
                top_trial = active_trials[0]
                preview = mask_api_key(top_trial.get("api_key")) or "rg_trial_****"
                rem_hint = top_trial.get("quota_remaining_hint")
                rem_desc = f"{rem_hint}/3 runs remaining" if isinstance(rem_hint, int) else "active"
                return {
                    "status": "existing_trial_key_active",
                    "stored": False,
                    "tier": "trial",
                    "key_preview": preview,
                    "quota_limit": 3,
                    "quota_remaining": rem_hint if isinstance(rem_hint, int) else 3,
                    "api_url": target_origin,
                    "credentials_path": str(cred_path),
                    "message": (
                        f"You already have an active free trial key ({preview}) configured ({rem_desc}). "
                        "Run `reviewgate check <App.app>` to use it."
                    ),
                }
            if trial_state["trial_exhausted"] or (
                trial_state["active_trial_keys"]
                and all(k.get("quota_remaining_hint") == 0 for k in trial_state["active_trial_keys"])
            ):
                ex_preview = trial_state["exhausted_trial_key_preview"] or (
                    mask_api_key(trial_state["active_trial_keys"][0].get("api_key"))
                    if trial_state["active_trial_keys"]
                    else None
                )
                return {
                    "status": "trial_exhausted",
                    "stored": False,
                    "error": "trial_exhausted",
                    "tier": "trial",
                    "key_preview": ex_preview,
                    "quota_limit": 3,
                    "quota_remaining": 0,
                    "api_url": target_origin,
                    "credentials_path": str(cred_path),
                    "message": safe_error_message("trial_exhausted"),
                    "agent_upgrade_hint": AGENT_UPGRADE_HINT,
                }

    status, resp_headers, data = _http_json(
        "POST",
        f"{target_origin}/v1/trial-keys",
        payload={"owner": str(owner or "mcp-agent")[:64]},
        timeout=timeout,
    )

    if status in (409, 429):
        code = _extract_error_code(data, status)
        if code == "rate_limit_exceeded":
            return {
                "status": "rate_limited",
                "stored": False,
                "error": "rate_limit_exceeded",
                "message": safe_error_message("rate_limit_exceeded"),
                "retry_after_seconds": _parse_retry_after(resp_headers),
            }
        return {
            "status": "trial_already_issued",
            "stored": False,
            "error": code if code in SAFE_ERROR_MESSAGES else "trial_key_already_issued",
            "message": safe_error_message("trial_key_already_issued"),
            "retry_after_seconds": _parse_retry_after(resp_headers),
            "agent_upgrade_hint": AGENT_UPGRADE_HINT,
        }

    raw_key = data.get("api_key").strip() if isinstance(data.get("api_key"), str) else ""
    if status not in (200, 201) or not raw_key:
        code = _extract_error_code(data, status)
        raise BillingApiError(
            safe_error_message(code, f"Failed to claim free trial key (HTTP {status})."),
            status_code=status,
            error_code=code,
            retry_after=_parse_retry_after(resp_headers),
        )

    quota = data.get("quota") if isinstance(data.get("quota"), dict) else {}
    quota_limit = int(quota.get("free_quota_limit", 3)) if isinstance(quota.get("free_quota_limit"), (int, float)) else 3
    quota_remaining = int(quota.get("remaining", quota_limit)) if isinstance(quota.get("remaining"), (int, float)) else quota_limit
    now_sec = int(time.time())

    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        live_keys = _select_ordered_keys(vault, target_origin, mode="live", include_exhausted=False)
        paid_live = [k for k in live_keys if is_paid_live_api_key(k.get("api_key"), k.get("tier"))]
        if not force and paid_live:
            top = paid_live[0]
            return {
                "status": "existing_paid_key_preserved",
                "stored": False,
                "tier": top.get("tier"),
                "key_preview": mask_api_key(top.get("api_key")),
                "api_url": target_origin,
                "message": "An active paid key is already stored; kept existing paid key intact.",
            }
        _upsert_key_record(
            vault,
            {
                "key_id": _key_id_for_secret(raw_key),
                "api_key": raw_key,
                "tier": "trial",
                "plan": "trial",
                "mode": "live",
                "issuer_origin": target_origin,
                "session_id": None,
                "quota_remaining_hint": quota_remaining,
                "exhausted_at": None,
                "activated_at": now_sec,
            },
        )
        vault["api_url"] = target_origin
        _write_vault_unlocked(dir_fd, cred_name, vault)

    return {
        "status": "activated",
        "stored": True,
        "tier": "trial",
        "key_preview": mask_api_key(raw_key),
        "quota_limit": quota_limit,
        "quota_remaining": quota_remaining,
        "api_url": target_origin,
        "credentials_path": str(cred_path),
    }


def _validate_optional_positive_strict_int(
    data: Dict[str, Any],
    key: str,
    *,
    max_value: Optional[int] = None,
) -> Optional[int]:
    if key not in data or data[key] is None:
        return None
    val = data[key]
    if type(val) is not int or val <= 0 or (max_value is not None and val > max_value):
        raise BillingApiError(
            safe_error_message("malformed_upstream_response"),
            status_code=502,
            error_code="malformed_upstream_response",
        )
    return val


def _validate_optional_nonneg_strict_int(data: Dict[str, Any], key: str) -> Optional[int]:
    if key not in data or data[key] is None:
        return None
    val = data[key]
    if type(val) is not int or val < 0:
        raise BillingApiError(
            safe_error_message("malformed_upstream_response"),
            status_code=502,
            error_code="malformed_upstream_response",
        )
    return val


def _validate_slug_field(val: Any, active_secrets: Sequence[str]) -> str:
    if not isinstance(val, str) or not _SAFE_SLUG_FIELD_RE.fullmatch(val):
        raise BillingApiError(
            safe_error_message("malformed_upstream_response"),
            status_code=502,
            error_code="malformed_upstream_response",
        )
    for sec in active_secrets:
        if sec and (val == sec or sec in val):
            raise BillingApiError(
                safe_error_message("malformed_upstream_response"),
                status_code=502,
                error_code="malformed_upstream_response",
            )
    return val


def create_agent_payment_link(
    plan: str = "single_run",
    api_url: Optional[str] = None,
    *,
    sandbox: bool = False,
    open_browser: bool = True,
    wait_seconds: int = 90,
    poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
    wait_only_if_browser_opened: bool = True,
    allow_untrusted_issuer_auto_open: bool = False,
    browser_opener: Optional[Callable[[str], bool]] = None,
    allowed_checkout_hosts: Sequence[str] = DEFAULT_ALLOWED_CHECKOUT_HOSTS,
    allow_loopback_http_checkout_for_tests: bool = False,
    credentials_path: Optional[Path | str] = None,
    timeout: float = 20.0,
) -> Dict[str, Any]:
    """Generate a Stripe / Apple Pay Checkout link bound to a local high-entropy nonce, optionally auto-open
    it in the user's browser (for trusted local-config issuers only), and poll for same-turn activation
    when `browser_opened` is True.

    - Strictly validates `wait_seconds` (`int`, rejecting `bool`, clamped `0..120`) and `open_browser` (`bool`).
    - Enforces a non-evicting cap (`MAX_PENDING_CHECKOUTS = 5`) after running a bounded prune sweep (`<=5s`).
    - Persists a durable `pending_intent` BEFORE the network POST and preserves it on malformed/untrusted
      upstream responses so retries keep exact `Idempotency-Key` + `nonce` identity.
    - Strictly validates upstream response schema (`session_id`, `mode`, `amount_cents`, `currency`, `plan`,
      timestamps) and binds `checkout_url` to the exact canonical `session_id` & Stripe allowlist host.
    - Trusted-Issuer Auto-Open Gate: suppresses automatic browser launch when `target_origin` is not in
      `{DEFAULT_REVIEWGATE_API_URL, REVIEWGATE_API_URL}` unless `allow_untrusted_issuer_auto_open=True`.
    - Zero-Blind-Block Rule: when `wait_only_if_browser_opened=True` (default), NEVER sleeps/polls
      unless `browser_opened is True`; immediately returns `status="pending_payment"` + `checkout_url`.
    """
    norm_plan = str(plan or "").strip()
    if norm_plan not in VALID_PLANS:
        raise ValueError("Invalid plan; expected one of: single_run, indie_pro.")
    if not isinstance(open_browser, bool):
        raise ValueError("Invalid open_browser; expected a boolean.")
    clamped_wait = _validate_wait_seconds(wait_seconds)

    requested_mode = "sandbox" if sandbox else "live"
    cred_path = resolve_credentials_path(credentials_path)
    vault_snapshot = read_vault(cred_path)
    target_origin = _resolve_target_issuer(api_url, vault_snapshot)

    # H4 + Finding #7: Non-evicting cap — run a tightly bounded prune sweep (<=3s/req, <=5s total)
    initial_pending_count = len(vault_snapshot.get("pending_checkouts") or []) + len(vault_snapshot.get("pending_intents") or [])
    if initial_pending_count >= MAX_PENDING_CHECKOUTS:
        try:
            redeem_pending_checkouts(
                wait_seconds=0,
                api_url=target_origin,
                credentials_path=cred_path,
                timeout=min(timeout, 3.0),
                max_total_seconds=5.0,
            )
        except Exception:
            pass

    now_sec = int(time.time())
    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        active_pending = [
            p
            for p in vault.get("pending_checkouts") or []
            if not p.get("created_at") or (now_sec - int(p["created_at"])) <= MAX_PENDING_AGE_SECONDS
        ]
        active_intents = [
            i
            for i in vault.get("pending_intents") or []
            if not i.get("created_at") or (now_sec - int(i["created_at"])) <= PENDING_INTENT_TTL_SECONDS
        ]
        vault["pending_checkouts"] = active_pending
        vault["pending_intents"] = active_intents

        # M4: Reuse recent matching pending_intent if a prior create call had an ambiguous response
        intent: Optional[Dict[str, Any]] = None
        for existing in active_intents:
            if (
                existing.get("plan") == norm_plan
                and existing.get("mode") == requested_mode
                and existing.get("issuer_origin") == target_origin
            ):
                intent = existing
                break

        # H4 partial: Reserve capacity across pending_checkouts + distinct active pending_intents!
        other_intents_count = len([i for i in active_intents if intent is None or i.get("intent_id") != intent.get("intent_id")])
        needed_slots = len(active_pending) + other_intents_count + 1
        if needed_slots > MAX_PENDING_CHECKOUTS:
            raise BillingApiError(
                safe_error_message("too_many_pending_checkouts"),
                status_code=409,
                error_code="too_many_pending_checkouts",
            )

        if intent is None:
            intent = {
                "intent_id": secrets.token_hex(16),
                "plan": norm_plan,
                "mode": requested_mode,
                "issuer_origin": target_origin,
                "nonce": secrets.token_urlsafe(32),
                "created_at": now_sec,
            }
            vault["pending_intents"] = [intent, *active_intents][:MAX_PENDING_CHECKOUTS]
            _write_vault_unlocked(dir_fd, cred_name, vault)

    intent_id = intent["intent_id"]
    nonce = intent["nonce"]
    _record_in_flight_secret(nonce)
    active_secrets = [nonce, *_get_in_flight_secrets(), *_collect_vault_secrets(vault_snapshot)]
    nonce_sha256 = hashlib.sha256(nonce.encode("utf-8")).hexdigest()

    req_body: Dict[str, Any] = {
        "plan": norm_plan,
        "nonce_sha256": nonce_sha256,
    }
    if sandbox:
        req_body["sandbox"] = True

    status, resp_headers, data = _http_json(
        "POST",
        f"{target_origin}/v1/billing/agent-checkout",
        payload=req_body,
        headers={"Idempotency-Key": f"rg-agent-{intent_id}"},
        timeout=timeout,
    )

    if status in (400, 403, 409):
        # Permanent client/mode/parameter rejection: remove failed pending_intent cleanly
        with _vault_lock(cred_path) as (dir_fd, cred_name):
            vault = _read_vault_unlocked(dir_fd, cred_name)
            vault["pending_intents"] = [
                i for i in vault.get("pending_intents") or [] if i.get("intent_id") != intent_id
            ]
            _write_vault_unlocked(dir_fd, cred_name, vault)

    if status not in (200, 201):
        code = _extract_error_code(data, status)
        raise BillingApiError(
            safe_error_message(code, f"Failed to create payment link (HTTP {status})."),
            status_code=status,
            error_code=code,
            retry_after=_parse_retry_after(resp_headers),
        )

    # Finding #4: From here on, ANY malformed/untrusted response preserves `pending_intent` intact!
    # H5: Verify returned server mode strictly matches requested sandbox/live intent!
    returned_mode_raw = data.get("mode")
    returned_mode = returned_mode_raw.strip().lower() if isinstance(returned_mode_raw, str) else ""
    if returned_mode not in ("live", "sandbox") or returned_mode != requested_mode:
        raise BillingApiError(
            safe_error_message("mode_mismatch"),
            status_code=400,
            error_code="mode_mismatch",
        )

    # Finding #1 & #5: Require canonical non-empty session_id matching expected mode
    session_id = validate_checkout_session_id(data.get("session_id"), expected_mode=returned_mode)
    if not session_id or any(sec and (session_id == sec or sec in session_id) for sec in active_secrets):
        raise BillingApiError(
            safe_error_message("malformed_upstream_response"),
            status_code=502,
            error_code="malformed_upstream_response",
        )

    # Finding #3: Strict upstream schema validation (never interpolate raw offending values!)
    raw_amount = data.get("amount_cents")
    if type(raw_amount) is not int or not (0 < raw_amount <= 100_000_000):
        raise BillingApiError(
            safe_error_message("malformed_upstream_response"),
            status_code=502,
            error_code="malformed_upstream_response",
        )
    amount_cents = raw_amount

    raw_currency = data.get("currency")
    if not isinstance(raw_currency, str) or not _SAFE_CURRENCY_RE.fullmatch(raw_currency):
        raise BillingApiError(
            safe_error_message("malformed_upstream_response"),
            status_code=502,
            error_code="malformed_upstream_response",
        )
    currency = raw_currency.lower()

    if "plan" in data and data["plan"] is not None:
        returned_plan = _validate_slug_field(data["plan"], active_secrets)
        if returned_plan != norm_plan:
            raise BillingApiError(
                safe_error_message("malformed_upstream_response"),
                status_code=502,
                error_code="malformed_upstream_response",
            )

    expires_in_opt = _validate_optional_positive_strict_int(data, "expires_in_seconds", max_value=86400 * 30)
    expires_in_seconds = expires_in_opt if expires_in_opt is not None else 3600
    persist_now = int(time.time())
    srv_created_opt = _validate_optional_positive_strict_int(data, "created_at")
    srv_created = srv_created_opt if srv_created_opt is not None else persist_now
    srv_stripe_exp_opt = _validate_optional_positive_strict_int(data, "stripe_expires_at")
    srv_exp_opt = _validate_optional_positive_strict_int(data, "expires_at")
    srv_stripe_exp = (
        srv_stripe_exp_opt
        if srv_stripe_exp_opt is not None
        else (srv_exp_opt if srv_exp_opt is not None else srv_created + expires_in_seconds)
    )
    srv_redeem_exp_opt = _validate_optional_positive_strict_int(data, "redeem_expires_at")
    srv_redeem_exp = srv_redeem_exp_opt if srv_redeem_exp_opt is not None else srv_created + 5400

    # Finding #1, #4, #6: Strictly bind checkout_url to allowlist host AND exact session_id; preserve pending_intent on reject!
    raw_checkout_url = data.get("checkout_url")
    url_ok, _url_reason = validate_checkout_url(
        raw_checkout_url,
        expected_session_id=session_id,
        allowed_checkout_hosts=allowed_checkout_hosts,
        allow_loopback_http_checkout_for_tests=allow_loopback_http_checkout_for_tests,
    )
    if not url_ok:
        raise BillingApiError(
            safe_error_message("invalid_checkout_url"),
            status_code=502,
            error_code="invalid_checkout_url",
        )
    checkout_url = str(raw_checkout_url)

    entry = {
        "session_id": session_id,
        "plan": norm_plan,
        "mode": returned_mode,
        "nonce": nonce,
        "issuer_origin": target_origin,
        "api_url": target_origin,
        "created_at": srv_created,
        "stripe_expires_at": srv_stripe_exp,
        "expires_at": srv_redeem_exp,
    }

    # Finding #5: Atomically promote pending_intent -> pending_checkouts deduped by (issuer_origin, session_id)
    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        vault["pending_intents"] = [
            i for i in vault.get("pending_intents") or [] if i.get("intent_id") != intent_id
        ]
        existing_others = [
            p
            for p in vault.get("pending_checkouts") or []
            if (p.get("issuer_origin"), p.get("session_id")) != (target_origin, session_id)
        ]
        if len(existing_others) >= MAX_PENDING_CHECKOUTS:
            raise BillingApiError(
                safe_error_message("too_many_pending_checkouts"),
                status_code=409,
                error_code="too_many_pending_checkouts",
            )
        vault["pending_checkouts"] = [entry, *existing_others]
        if returned_mode == "live":
            vault["api_url"] = target_origin
        _write_vault_unlocked(dir_fd, cred_name, vault)

    amount_display = _format_amount_display(norm_plan, amount_cents, currency)

    # Finding #1: Trusted-Issuer Auto-Open Gate (default + local env override only unless explicitly opted in)
    trusted_origins = _compute_trusted_auto_open_origins(DEFAULT_REVIEWGATE_API_URL, ENV_API_URL)
    issuer_trusted_for_auto_open = (target_origin in trusted_origins) or bool(allow_untrusted_issuer_auto_open)

    browser_opened = False
    if open_browser and issuer_trusted_for_auto_open:
        browser_opened, _open_reason = open_checkout_url_safely(
            checkout_url,
            expected_session_id=session_id,
            browser_opener=browser_opener,
            allowed_checkout_hosts=allowed_checkout_hosts,
            allow_loopback_http_checkout_for_tests=allow_loopback_http_checkout_for_tests,
        )

    should_poll = clamped_wait > 0 and (browser_opened or not wait_only_if_browser_opened)
    if should_poll:
        redeem_res = redeem_pending_checkouts(
            session_id=session_id,
            wait_seconds=clamped_wait,
            poll_interval=poll_interval,
            api_url=target_origin,
            credentials_path=cred_path,
            timeout=min(timeout, DEFAULT_HTTP_TIMEOUT),
        )
        r_status = str(redeem_res.get("status") or "")
        redaction_secrets = [nonce, *_get_in_flight_secrets()]
        if r_status == "activated":
            return redact_sensitive_payload(
                {
                    "status": "activated",
                    "browser_opened": browser_opened,
                    "session_id": session_id,
                    "plan": redeem_res.get("plan") or norm_plan,
                    "tier": redeem_res.get("tier") or norm_plan,
                    "mode": redeem_res.get("mode") or returned_mode,
                    "livemode": redeem_res.get("livemode", returned_mode == "live"),
                    "amount_cents": amount_cents,
                    "currency": currency,
                    "amount_display": amount_display,
                    "quota_limit": redeem_res.get("quota_limit"),
                    "quota_remaining": redeem_res.get("quota_remaining"),
                    "key_preview": redeem_res.get("key_preview"),
                    "credentials_path": redeem_res.get("credentials_path", str(cred_path)),
                    "next_action": (
                        "Payment completed and paid API key saved to ~/.reviewgate/credentials.json (0600). "
                        "The blocked audit or rescue call can resume automatically in the same turn."
                    ),
                },
                redaction_secrets,
            )
        if r_status in ("pending_payment", "rate_limited"):
            pending_out: Dict[str, Any] = {
                "status": r_status,
                "browser_opened": browser_opened,
                "checkout_url": checkout_url,
                "session_id": session_id,
                "plan": norm_plan,
                "amount_cents": amount_cents,
                "currency": currency,
                "amount_display": amount_display,
                "mode": returned_mode,
                "created_at": srv_created,
                "stripe_expires_at": srv_stripe_exp,
                "redeem_expires_at": srv_redeem_exp,
                "expires_in_seconds": expires_in_seconds,
                "next_action": (
                    "Browser checkout opened, still awaiting payment completion. "
                    "Share checkout_url as backup; once the user finishes paying, call activate_paid_key or re-run the audit."
                ),
            }
            if r_status == "rate_limited":
                pending_out["retry_after_seconds"] = redeem_res.get("retry_after_seconds")
                pending_out["message"] = redeem_res.get("message") or safe_error_message("rate_limit_exceeded")
            if redeem_res.get("last_error_code"):
                pending_out["last_error_code"] = redeem_res["last_error_code"]
                pending_out["last_error"] = redeem_res.get("last_error")
            return redact_sensitive_payload(pending_out, redaction_secrets)

        term_status = (
            r_status
            if (r_status in TERMINAL_REDEEM_ERROR_CODES or r_status in ("expired", "no_pending_checkouts"))
            else "checkout_session_expired"
        )
        return redact_sensitive_payload(
            {
                "status": term_status,
                "browser_opened": browser_opened,
                "session_id": session_id,
                "plan": norm_plan,
                "amount_cents": amount_cents,
                "currency": currency,
                "amount_display": amount_display,
                "mode": returned_mode,
                "message": safe_error_message(term_status, "This checkout session is no longer active."),
                "next_action": (
                    "Checkout session expired or was canceled. Call create_payment_link again if the user wants a fresh Stripe Checkout link."
                ),
            },
            redaction_secrets,
        )

    return redact_sensitive_payload(
        {
            "status": "pending_payment",
            "browser_opened": browser_opened,
            "checkout_url": checkout_url,
            "session_id": session_id,
            "plan": norm_plan,
            "amount_cents": amount_cents,
            "currency": currency,
            "amount_display": amount_display,
            "mode": returned_mode,
            "created_at": srv_created,
            "stripe_expires_at": srv_stripe_exp,
            "redeem_expires_at": srv_redeem_exp,
            "expires_in_seconds": expires_in_seconds,
            "next_action": (
                "Stripe Checkout opened in the local browser. Once payment completes, activate_paid_key() or the next audit call activates the paid key automatically."
                if browser_opened
                else "Stripe Checkout URL is ready. Once payment completes at checkout_url, activate_paid_key() or the next audit call activates the paid key automatically."
            ),
            "instructions": (
                f"Stripe Checkout link ({amount_display}): {checkout_url}\n"
                "Once payment completes, activate_paid_key() or the next audit/rescue run activates the paid key automatically into ~/.reviewgate/credentials.json."
            ),
        },
        [nonce, *_get_in_flight_secrets()],
    )


def _prune_pending_sessions(cred_path: Path, session_pairs: Sequence[Tuple[str, str]]) -> int:
    if not session_pairs:
        return 0
    drop = set(session_pairs)
    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        vault["pending_checkouts"] = [
            p
            for p in vault.get("pending_checkouts") or []
            if (p.get("issuer_origin"), p.get("session_id")) not in drop
        ]
        _write_vault_unlocked(dir_fd, cred_name, vault)
        return len(vault["pending_checkouts"])


def redeem_pending_checkouts(
    session_id: Optional[str] = None,
    wait_seconds: int = 0,
    poll_interval: float = DEFAULT_POLL_INTERVAL_SECONDS,
    *,
    api_url: Optional[str] = None,
    credentials_path: Optional[Path | str] = None,
    timeout: float = DEFAULT_HTTP_TIMEOUT,
    max_total_seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """Redeem pending agent checkouts strictly against each entry's bound HTTPS `issuer_origin`.

    - `session_id=None` polls across matching pending checkouts; any explicit non-None `session_id`
      must be a canonical Stripe Checkout session ID (`cs_live_...` / `cs_test_...`) or raises `ValueError`.
    - Never sends a nonce to an origin other than the entry's stored `issuer_origin` (`H3`).
    - Strictly validates upstream `tier`, `plan`, `quota_limit`, `quota_remaining`, `livemode` and tracks
      in-flight nonces/keys for post-redemption redaction.
    - Bounds each poll HTTP timeout by remaining wait budget (`deadline - time.monotonic()`).
    - Commits activated key + `(issuer_origin, session_id)` pending removal atomically (`0600`).
    """
    cred_path = resolve_credentials_path(credentials_path)
    clamped_wait = _validate_wait_seconds(wait_seconds)
    interval = max(0.05, float(poll_interval))
    start_mono = time.monotonic()
    deadline = start_mono + clamped_wait
    sweep_deadline = (start_mono + float(max_total_seconds)) if max_total_seconds is not None else None

    target_sid: Optional[str] = None
    if session_id is not None:
        valid_target = validate_checkout_session_id(session_id)
        if not valid_target:
            raise ValueError("Invalid session_id; expected a canonical Stripe Checkout session_id.")
        target_sid = valid_target

    filter_origin = normalize_issuer_origin(api_url) if (api_url and api_url.strip()) else None

    last_terminal_status: Optional[str] = None
    last_error_code: Optional[str] = None
    last_retry_after: Optional[int] = None
    in_flight_secrets: List[str] = list(_get_in_flight_secrets())

    while True:
        now_sec = int(time.time())
        with _vault_lock(cred_path) as (dir_fd, cred_name):
            vault = _read_vault_unlocked(dir_fd, cred_name)
            fresh_pending = [
                p
                for p in vault.get("pending_checkouts") or []
                if not p.get("created_at") or (now_sec - int(p["created_at"])) <= MAX_PENDING_AGE_SECONDS
            ]
            if len(fresh_pending) != len(vault.get("pending_checkouts") or []):
                vault["pending_checkouts"] = fresh_pending
                _write_vault_unlocked(dir_fd, cred_name, vault)

            candidates = list(fresh_pending)
            if filter_origin is not None:
                candidates = [p for p in candidates if p.get("issuer_origin") == filter_origin]
            if target_sid is not None:
                candidates = [p for p in candidates if p.get("session_id") == target_sid]

        if not candidates:
            return {
                "status": last_terminal_status or "no_pending_checkouts",
                "pending_count": 0,
                "session_id": target_sid,
            }

        terminal_pairs: List[Tuple[str, str]] = []
        still_pending: List[Dict[str, Any]] = []
        saw_rate_limit = False

        for idx, entry in enumerate(candidates):
            # Finding #7: Bound per-poll HTTP timeout by remaining wait / sweep budget
            req_timeout = float(timeout)
            if clamped_wait > 0:
                rem_wait = deadline - time.monotonic()
                if rem_wait <= 0:
                    still_pending.extend(candidates[idx:])
                    break
                req_timeout = min(req_timeout, max(1.0, rem_wait))
            if sweep_deadline is not None:
                rem_sweep = sweep_deadline - time.monotonic()
                if rem_sweep <= 0:
                    still_pending.extend(candidates[idx:])
                    break
                req_timeout = min(req_timeout, max(0.5, rem_sweep))

            sid = entry["session_id"]
            nonce = entry["nonce"]
            _record_in_flight_secret(nonce)
            if nonce not in in_flight_secrets:
                in_flight_secrets.append(nonce)
            # H3: ALWAYS redeem against the checkout's own stored issuer_origin!
            entry_origin = entry["issuer_origin"]
            try:
                status, resp_headers, data = _http_json(
                    "POST",
                    f"{entry_origin}/v1/billing/agent-redeem",
                    payload={"session_id": sid, "nonce": nonce},
                    timeout=req_timeout,
                )
            except BillingApiError as exc:
                last_error_code = exc.error_code
                still_pending.append(entry)
                continue

            raw_key = data.get("api_key").strip() if isinstance(data.get("api_key"), str) else ""
            if status == 200 and raw_key:
                _record_in_flight_secret(raw_key)
                if raw_key not in in_flight_secrets:
                    in_flight_secrets.append(raw_key)

                # Finding #3: Strictly validate upstream fields before persisting or returning!
                raw_tier = data.get("tier")
                raw_plan = data.get("plan")
                tier = (
                    _validate_slug_field(raw_tier, in_flight_secrets)
                    if raw_tier is not None
                    else _validate_slug_field(str(entry.get("plan") or "single_run"), in_flight_secrets)
                )
                plan = (
                    _validate_slug_field(raw_plan, in_flight_secrets)
                    if raw_plan is not None
                    else _validate_slug_field(str(entry.get("plan") or tier), in_flight_secrets)
                )
                raw_livemode = data.get("livemode")
                if raw_livemode is not None and not isinstance(raw_livemode, bool):
                    raise BillingApiError(
                        safe_error_message("malformed_upstream_response"),
                        status_code=502,
                        error_code="malformed_upstream_response",
                    )
                livemode = raw_livemode if isinstance(raw_livemode, bool) else (not is_sandbox_api_key(raw_key))
                mode = "live" if livemode and not is_sandbox_api_key(raw_key) else "sandbox"
                quota_limit = _validate_optional_nonneg_strict_int(data, "quota_limit")
                quota_remaining_opt = _validate_optional_nonneg_strict_int(data, "quota_remaining")
                quota_remaining = quota_remaining_opt if quota_remaining_opt is not None else quota_limit
                activated_at = int(time.time())

                # B1 + H4 + M3 + Finding #5: Commit key record AND remove (entry_origin, sid) in ONE atomic write!
                with _vault_lock(cred_path) as (dir_fd, cred_name):
                    vault = _read_vault_unlocked(dir_fd, cred_name)
                    _upsert_key_record(
                        vault,
                        {
                            "key_id": _key_id_for_secret(raw_key),
                            "api_key": raw_key,
                            "tier": tier,
                            "plan": plan,
                            "mode": mode,
                            "issuer_origin": entry_origin,
                            "session_id": sid,
                            "quota_remaining_hint": quota_remaining,
                            "exhausted_at": None,
                            "activated_at": activated_at,
                        },
                    )
                    drop_pairs = set(terminal_pairs) | {(entry_origin, sid)}
                    vault["pending_checkouts"] = [
                        p
                        for p in vault.get("pending_checkouts") or []
                        if (p.get("issuer_origin"), p.get("session_id")) not in drop_pairs
                    ]
                    if mode == "live":
                        vault["api_url"] = entry_origin
                    _write_vault_unlocked(dir_fd, cred_name, vault)

                return redact_sensitive_payload(
                    {
                        "status": "activated",
                        "session_id": sid,
                        "tier": tier,
                        "plan": plan,
                        "mode": mode,
                        "quota_limit": quota_limit,
                        "quota_remaining": quota_remaining,
                        "livemode": mode == "live",
                        "key_preview": mask_api_key(raw_key),
                        "credentials_path": str(cred_path),
                    },
                    in_flight_secrets,
                )

            if status == 202:
                still_pending.append(entry)
                continue

            if status == 429:
                saw_rate_limit = True
                last_error_code = "rate_limit_exceeded"
                ra = _parse_retry_after(resp_headers) or int(interval)
                last_retry_after = max(last_retry_after or 0, ra)
                still_pending.append(entry)
                still_pending.extend(candidates[idx + 1 :])
                break  # Respect IP rate limit immediately rather than hammering other sessions

            code = _extract_error_code(data, status)
            if code in TERMINAL_REDEEM_ERROR_CODES:
                last_terminal_status = code
                terminal_pairs.append((entry_origin, sid))
                continue

            # Non-terminal / ambiguous error (409, 5xx, etc.): NEVER discard the pending checkout!
            last_error_code = code
            still_pending.append(entry)

        remaining_count = _prune_pending_sessions(cred_path, terminal_pairs) if terminal_pairs else len(still_pending)
        if not still_pending:
            return {
                "status": last_terminal_status or "expired",
                "pending_count": remaining_count,
                "session_id": target_sid or candidates[0]["session_id"],
            }

        remaining_time = deadline - time.monotonic()
        if saw_rate_limit and (remaining_time <= 0 or (last_retry_after is not None and float(last_retry_after) > remaining_time)):
            return redact_sensitive_payload(
                {
                    "status": "rate_limited",
                    "retry_after_seconds": last_retry_after or 1,
                    "pending_count": len(still_pending),
                    "session_id": still_pending[0]["session_id"],
                    "plan": still_pending[0].get("plan"),
                    "message": safe_error_message("rate_limit_exceeded"),
                },
                in_flight_secrets,
            )
        if remaining_time <= 0 or (sweep_deadline is not None and (sweep_deadline - time.monotonic()) <= 0):
            res: Dict[str, Any] = {
                "status": "pending_payment",
                "pending_count": len(still_pending),
                "session_id": still_pending[0]["session_id"],
                "plan": still_pending[0].get("plan"),
            }
            if last_error_code:
                res["last_error_code"] = last_error_code
                res["last_error"] = safe_error_message(last_error_code, "Temporary error verifying payment status.")
            return redact_sensitive_payload(res, in_flight_secrets)

        sleep_for = float(last_retry_after) if (saw_rate_limit and last_retry_after) else min(interval, remaining_time)
        time.sleep(max(0.01, sleep_for))


def resolve_api_key_for_verdict(
    explicit_api_key: Optional[str] = None,
    explicit_api_url: Optional[str] = None,
    *,
    include_cloud_verdict: Optional[bool] = None,
    credentials_path: Optional[Path | str] = None,
    auto_redeem: bool = True,
) -> Tuple[Optional[str], Optional[str], Optional[str], Dict[str, Any]]:
    """Resolve `(primary_key, fallback_key, effective_api_url, meta)` strictly bound to `issuer_origin`.

    Privacy & isolation invariants:
    - `include_cloud_verdict=False` returns `(None, None, None, {"mode": "local_only"})` with zero I/O.
    - Selects ONLY stored live keys bound to `normalize_issuer_origin(target_url)` (`H3`/`H4`).
    - Ambient `REVIEWGATE_API_KEY` env var is bound strictly to `ambient_origin = normalize_issuer_origin(ENV_API_URL or DEFAULT)`;
      a per-tool `explicit_api_url` targeting a different origin NEVER receives the ambient env key (`H3 residual`).
    - Auto-redeems pending checkouts ONLY for the target issuer origin (`H3`).
    - Prefers active paid live vault keys over an `rg_trial_*` env var; provides FIFO next-key fallback on `402`.
    """
    if include_cloud_verdict is False:
        return None, None, None, {
            "mode": "local_only",
            "auto_redeemed": False,
            "trial_available": False,
            "trial_exhausted": False,
        }

    cred_path = resolve_credentials_path(credentials_path)
    _validate_ancestors(cred_path.parent)
    if os.path.lexists(cred_path.parent):
        parent_st = os.lstat(cred_path.parent)
        if stat.S_ISLNK(parent_st.st_mode) or not stat.S_ISDIR(parent_st.st_mode):
            raise PermissionError(f"Credentials directory '{cred_path.parent}' must be a real directory, not a symlink.")

    vault = _default_vault()
    if os.path.lexists(cred_path):
        vault = read_vault(cred_path)

    env_url_raw = (os.environ.get(ENV_API_URL) or "").strip()
    ambient_origin = normalize_issuer_origin(env_url_raw or DEFAULT_REVIEWGATE_API_URL)
    explicit_url_clean = (explicit_api_url or "").strip()
    explicit_url_raw = explicit_url_clean or env_url_raw
    raw_env_key = (os.environ.get(ENV_API_KEY) or "").strip() or None
    if explicit_url_raw:
        target_origin = normalize_issuer_origin(explicit_url_raw)
    else:
        vault_origin = _resolve_target_issuer(None, vault)
        vault_has_active_or_pending = bool(
            _select_ordered_keys(vault, vault_origin, mode="live", include_exhausted=False)
            or [p for p in vault.get("pending_checkouts") or [] if p.get("issuer_origin") == vault_origin]
        )
        # H3 residual: Never let an unrelated custom vault default pull an ambient env key onto the wrong origin!
        if raw_env_key and vault_origin != ambient_origin and not vault_has_active_or_pending:
            target_origin = ambient_origin
        else:
            target_origin = vault_origin

    auto_redeemed_info: Optional[Dict[str, Any]] = None
    matching_pending = [p for p in vault.get("pending_checkouts") or [] if p.get("issuer_origin") == target_origin]
    if auto_redeem and matching_pending:
        try:
            res = redeem_pending_checkouts(
                wait_seconds=0,
                api_url=target_origin,
                credentials_path=cred_path,
                timeout=8.0,
            )
            if res.get("status") == "activated":
                auto_redeemed_info = res
            vault = read_vault(cred_path)
        except PermissionError:
            raise
        except Exception:
            pass

    clean_explicit_key = (explicit_api_key or "").strip() or None
    # H3 residual: Unconditionally require target_origin == ambient_origin whenever considering ENV_API_KEY,
    # regardless of whether target_origin came from an explicit per-call api_url OR a custom vault default!
    env_key = raw_env_key if target_origin == ambient_origin else None

    # H3 + H4: Select ONLY live keys bound to target_origin (never cross-origin, never sandbox,
    # never unbound legacy v1 keys; expired renewable `exhausted_until` automatically re-activates!)
    ordered_vault_live = _select_ordered_keys(vault, target_origin, mode="live", include_exhausted=False)
    vault_primary_rec = ordered_vault_live[0] if ordered_vault_live else None
    vault_primary_key = vault_primary_rec["api_key"] if vault_primary_rec else None
    vault_primary_tier = vault_primary_rec.get("tier") if vault_primary_rec else None
    vault_secondary_key = ordered_vault_live[1]["api_key"] if len(ordered_vault_live) > 1 else None

    primary_key: Optional[str] = None
    fallback_key: Optional[str] = None
    source = "none"

    if clean_explicit_key:
        primary_key = clean_explicit_key
        source = "explicit"
        if vault_primary_key and vault_primary_key != clean_explicit_key:
            fallback_key = vault_primary_key
    elif env_key and is_trial_api_key(env_key) and vault_primary_key and is_paid_live_api_key(vault_primary_key, vault_primary_tier):
        primary_key = vault_primary_key
        fallback_key = vault_secondary_key or env_key
        source = "vault_paid_over_env_trial"
    elif env_key:
        primary_key = env_key
        source = "env"
        if vault_primary_key and vault_primary_key != env_key:
            fallback_key = vault_primary_key
    elif vault_primary_key:
        primary_key = vault_primary_key
        fallback_key = vault_secondary_key
        source = "vault"

    effective_url: Optional[str] = None
    if explicit_url_raw:
        effective_url = target_origin
    elif primary_key or include_cloud_verdict is True:
        effective_url = target_origin

    trial_state = summarize_vault_trial_state(vault, target_origin, has_active_key=bool(primary_key))
    meta: Dict[str, Any] = {
        "mode": "cloud" if effective_url else "local_only",
        "key_source": source,
        "key_preview": mask_api_key(primary_key),
        "issuer_origin": effective_url,
        "auto_redeemed": bool(auto_redeemed_info),
        "trial_available": trial_state["trial_available"],
        "trial_exhausted": trial_state["trial_exhausted"],
    }
    if trial_state["trial_exhausted"] and trial_state["exhausted_trial_key_preview"]:
        meta["exhausted_trial_key_preview"] = trial_state["exhausted_trial_key_preview"]
    if auto_redeemed_info:
        meta["auto_redeemed_checkout"] = {
            "session_id": auto_redeemed_info.get("session_id"),
            "tier": auto_redeemed_info.get("tier"),
            "plan": auto_redeemed_info.get("plan"),
            "key_preview": auto_redeemed_info.get("key_preview"),
        }

    return primary_key, fallback_key, effective_url, meta


def _allowlist_quota_payload(raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Strictly allowlist quota response fields so arbitrary upstream keys can never reflect secrets."""
    if not isinstance(raw, dict):
        return None
    tier_raw = raw.get("api_key_tier") or raw.get("tier")
    tier = str(tier_raw).strip() if isinstance(tier_raw, str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", tier_raw.strip()) else "unknown"
    runs_used = int(raw["runs_used"]) if isinstance(raw.get("runs_used"), (int, float)) else 0
    free_limit = int(raw["free_quota_limit"]) if isinstance(raw.get("free_quota_limit"), (int, float)) else 0
    remaining = int(raw["remaining"]) if isinstance(raw.get("remaining"), (int, float)) else max(0, free_limit - runs_used)
    period_end = (
        int(raw["current_period_end"])
        if isinstance(raw.get("current_period_end"), (int, float)) and int(raw["current_period_end"]) > 0
        else None
    )
    is_renewable = bool(raw.get("is_renewable", tier in ("indie_pro", "pro")))
    return {
        "api_key_tier": tier,
        "tier": tier,
        "is_renewable": is_renewable,
        "current_period_end": period_end,
        "runs_used": runs_used,
        "free_quota_limit": free_limit,
        "remaining": remaining,
    }


_API_KEY_FORMAT_RE = re.compile(r"^rg_[A-Za-z0-9_]{8,128}$")


def set_api_key_in_vault(
    raw_key: str,
    api_url: Optional[str] = None,
    *,
    verify_remote: bool = True,
    credentials_path: Optional[Path | str] = None,
    timeout: float = 15.0,
) -> Dict[str, Any]:
    """Validate and store a ReviewGate `rg_...` API key into `~/.reviewgate/credentials.json` (`0600`).

    Never returns the raw key in its response dict or error messages.
    """
    if not isinstance(raw_key, str):
        raise ValueError("Invalid API key; expected a non-empty rg_... string.")
    clean_key = raw_key
    if clean_key.endswith("\r\n"):
        clean_key = clean_key[:-2]
    elif clean_key.endswith("\n"):
        clean_key = clean_key[:-1]
    clean_key = clean_key.strip()
    if not _API_KEY_FORMAT_RE.fullmatch(clean_key):
        raise ValueError("Invalid API key format; expected an rg_... key with no whitespace.")

    _record_in_flight_secret(clean_key)
    cred_path = resolve_credentials_path(credentials_path)
    vault_snapshot = read_vault(cred_path)
    target_origin = _resolve_target_issuer(api_url, vault_snapshot)

    if is_sandbox_api_key(clean_key):
        inferred_mode = "sandbox"
        inferred_tier = "sandbox_pro" if "pro" in clean_key.lower() else "sandbox_single"
    elif clean_key.startswith("rg_pro_"):
        inferred_mode = "live"
        inferred_tier = "indie_pro"
    elif clean_key.startswith("rg_paid_"):
        inferred_mode = "live"
        inferred_tier = "single_run"
    elif is_trial_api_key(clean_key):
        inferred_mode = "live"
        inferred_tier = "trial"
    else:
        inferred_mode = "live"
        inferred_tier = "single_run"

    verified_quota: Optional[Dict[str, Any]] = None
    verification_status = "skipped"
    if verify_remote:
        try:
            q_status, _hdrs, q_data = _http_json(
                "GET",
                f"{target_origin}/v1/quota",
                headers={"X-API-Key": clean_key},
                timeout=timeout,
            )
            if q_status == 200:
                verified_quota = _allowlist_quota_payload(q_data)
                verification_status = "verified"
                if verified_quota and verified_quota.get("api_key_tier") and verified_quota["api_key_tier"] != "unknown":
                    inferred_tier = str(verified_quota["api_key_tier"])
            elif q_status in (401, 403):
                code = _extract_error_code(q_data, q_status)
                raise BillingApiError(
                    safe_error_message(code, f"API key rejected by server (HTTP {q_status})."),
                    status_code=q_status,
                    error_code=code,
                )
            else:
                verification_status = f"unverified_http_{q_status}"
        except BillingApiError as exc:
            if exc.status_code in (401, 403):
                raise
            verification_status = "unverified_network"

    inferred_plan = "indie_pro" if inferred_tier in ("indie_pro", "pro") else ("trial" if inferred_tier == "trial" else "single_run")
    rem_hint = verified_quota["remaining"] if verified_quota else None
    period_end_hint = verified_quota.get("current_period_end") if verified_quota else None
    now_sec = int(time.time())

    with _vault_lock(cred_path) as (dir_fd, cred_name):
        vault = _read_vault_unlocked(dir_fd, cred_name)
        _upsert_key_record(
            vault,
            {
                "key_id": _key_id_for_secret(clean_key),
                "api_key": clean_key,
                "tier": inferred_tier,
                "plan": inferred_plan,
                "mode": inferred_mode,
                "issuer_origin": target_origin,
                "session_id": None,
                "quota_remaining_hint": rem_hint,
                "period_end_hint": period_end_hint,
                "exhausted_at": now_sec if (rem_hint == 0 and inferred_plan != "indie_pro") else None,
                "exhausted_until": None,
                "activated_at": now_sec,
            },
        )
        if inferred_mode == "live":
            vault["api_url"] = target_origin
        _write_vault_unlocked(dir_fd, cred_name, vault)

    out: Dict[str, Any] = {
        "status": "stored",
        "stored": True,
        "tier": inferred_tier,
        "plan": inferred_plan,
        "mode": inferred_mode,
        "key_preview": mask_api_key(clean_key),
        "api_url": target_origin,
        "credentials_path": str(cred_path),
        "verification": verification_status,
    }
    if verified_quota is not None:
        out["quota"] = verified_quota
        out["quota_remaining"] = verified_quota["remaining"]
        out["quota_limit"] = verified_quota["free_quota_limit"]
    return redact_sensitive_payload(out, [clean_key, *_get_in_flight_secrets()])


def get_billing_status(
    api_url: Optional[str] = None,
    *,
    reveal_key: bool = False,
    check_remote_quota: bool = True,
    credentials_path: Optional[Path | str] = None,
    timeout: float = 10.0,
) -> Dict[str, Any]:
    """Inspect local vault & active quota status (masks API key unless `reveal_key=True`)."""
    cred_path = resolve_credentials_path(credentials_path)
    primary_key, _fallback_key, resolved_url, meta = resolve_api_key_for_verdict(
        explicit_api_url=api_url,
        include_cloud_verdict=None,
        credentials_path=cred_path,
        auto_redeem=True,
    )
    vault = read_vault(cred_path)
    target_origin = resolved_url or _resolve_target_issuer(api_url, vault)

    # H4 residual: If a renewable key is temporarily parked (`exhausted_until`) and remote quota check
    # is enabled, probe `/v1/quota` to re-activate it immediately if Stripe already renewed its quota!
    if check_remote_quota:
        now_sec = int(time.time())
        for rec in vault.get("keys") or []:
            if (
                rec.get("issuer_origin") == target_origin
                and is_renewable_key_record(rec)
                and isinstance(rec.get("exhausted_until"), (int, float))
                and now_sec < int(rec["exhausted_until"])
            ):
                try:
                    rq_st, _rq_h, rq_data = _http_json(
                        "GET",
                        f"{target_origin}/v1/quota",
                        headers={"X-API-Key": rec["api_key"]},
                        timeout=timeout,
                    )
                    if rq_st == 200:
                        safe_rq = _allowlist_quota_payload(rq_data)
                        if safe_rq and safe_rq["remaining"] > 0:
                            clear_vault_key_exhaustion(
                                rec["api_key"],
                                target_origin,
                                quota_remaining=safe_rq["remaining"],
                                current_period_end=safe_rq["current_period_end"],
                                credentials_path=cred_path,
                            )
                            primary_key, _fallback_key, resolved_url, meta = resolve_api_key_for_verdict(
                                explicit_api_url=api_url,
                                include_cloud_verdict=None,
                                credentials_path=cred_path,
                                auto_redeem=False,
                            )
                            vault = read_vault(cred_path)
                except Exception:
                    pass

    pending_summary = [
        {
            "session_id": p["session_id"],
            "plan": p["plan"],
            "mode": p.get("mode", "live"),
            "issuer_origin": p.get("issuer_origin"),
            "created_at": p["created_at"],
            "expires_at": p["expires_at"],
        }
        for p in vault.get("pending_checkouts") or []
        if p.get("issuer_origin") == target_origin
    ]

    now_sec = int(time.time())
    stored_keys_summary = [
        {
            "key_id": k["key_id"],
            "tier": k.get("tier"),
            "plan": k.get("plan"),
            "mode": k.get("mode"),
            "is_renewable": is_renewable_key_record(k),
            "key_preview": mask_api_key(k.get("api_key")),
            "exhausted": _is_key_currently_exhausted(k, now_sec),
            "exhausted_until": k.get("exhausted_until"),
        }
        for k in vault.get("keys") or []
        if k.get("issuer_origin") == target_origin
    ]

    legacy_unbound_summary = [
        {
            "key_id": k.get("key_id"),
            "key_preview": k.get("key_preview") or mask_api_key(k.get("api_key")),
            "tier": k.get("tier"),
            "reason": k.get("reason", "legacy_v1_unverified_issuer"),
        }
        for k in vault.get("legacy_unbound_keys") or []
    ]

    trial_state = summarize_vault_trial_state(vault, target_origin, has_active_key=bool(primary_key), now_sec=now_sec)
    trial_exhausted = trial_state["trial_exhausted"]
    trial_available = trial_state["trial_available"]

    result: Dict[str, Any] = {
        "status": "active" if primary_key else ("trial_exhausted" if trial_exhausted else "not_configured"),
        "configured": bool(primary_key),
        "key_source": meta.get("key_source", "none"),
        "tier": vault.get("tier") if meta.get("key_source") in ("vault", "vault_paid_over_env_trial") else None,
        "key_preview": mask_api_key(primary_key),
        "trial_available": trial_available,
        "trial_exhausted": trial_exhausted,
        "api_url": target_origin,
        "credentials_path": str(cred_path),
        "stored_keys_count": len(stored_keys_summary),
        "stored_keys": stored_keys_summary,
        "legacy_unbound_keys_count": len(legacy_unbound_summary),
        "pending_checkouts_count": len(pending_summary),
        "pending_checkouts": pending_summary,
        "auto_redeemed": meta.get("auto_redeemed", False),
    }
    if trial_exhausted:
        result["quota_remaining"] = 0
        result["quota_limit"] = 3
        if trial_state["exhausted_trial_key_preview"]:
            result["exhausted_trial_key_preview"] = trial_state["exhausted_trial_key_preview"]
        result["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
    if reveal_key and primary_key:
        result["api_key"] = primary_key

    if primary_key and check_remote_quota:
        try:
            q_status, _hdrs, q_data = _http_json(
                "GET",
                f"{target_origin}/v1/quota",
                headers={"X-API-Key": primary_key},
                timeout=timeout,
            )
            if q_status == 200:
                safe_quota = _allowlist_quota_payload(q_data)
                if safe_quota is not None:
                    result["quota"] = safe_quota
                    result["quota_remaining"] = safe_quota["remaining"]
                    if safe_quota.get("api_key_tier") and safe_quota["api_key_tier"] != "unknown":
                        result["tier"] = safe_quota["api_key_tier"]
                    if safe_quota["remaining"] > 0:
                        clear_vault_key_exhaustion(
                            primary_key,
                            target_origin,
                            quota_remaining=safe_quota["remaining"],
                            current_period_end=safe_quota["current_period_end"],
                            credentials_path=cred_path,
                        )
                    elif safe_quota["api_key_tier"] == "trial":
                        result["status"] = "trial_exhausted"
                        result["trial_exhausted"] = True
                        result["trial_available"] = False
                        result["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
            else:
                code = _extract_error_code(q_data, q_status)
                result["quota_error"] = {
                    "status_code": q_status,
                    "error": code,
                    "message": safe_error_message(code, f"Quota lookup failed (HTTP {q_status})."),
                }
        except BillingApiError as exc:
            result["quota_error"] = {
                "status_code": exc.status_code,
                "error": exc.error_code,
                "message": safe_error_message(exc.error_code),
            }

    return result
