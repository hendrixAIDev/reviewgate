"""Zero-friction scrubbed feedback & error telemetry client for ReviewGate CLI & MCP (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Iterable, List, Optional, Tuple

from . import DEFAULT_REVIEWGATE_API_URL, __version__
from .billing_client import (
    ENV_API_URL,
    _collect_vault_secrets,
    _get_in_flight_secrets,
    read_vault,
    redact_sensitive_text,
)

VALID_FEEDBACK_KINDS: Tuple[str, ...] = (
    "general",
    "feature",
    "ux",
    "bug",
    "error",
    "error_report",
    "praise",
)
VALID_FEEDBACK_CATEGORIES: Tuple[str, ...] = VALID_FEEDBACK_KINDS
VALID_FEEDBACK_SURFACES: Tuple[str, ...] = ("web", "cli", "mcp", "connector")

INVALID_FEEDBACK_PAYLOAD_MESSAGE = "Please provide a descriptive feedback message (at least 8 characters)."

MAX_FEEDBACK_MESSAGE_CHARS = 2000
MAX_FEEDBACK_RAW_MESSAGE_CHARS = 4096
MAX_FEEDBACK_SHORT_FIELD_CHARS = 64
MAX_FEEDBACK_CONTEXT_DEPTH = 3
MAX_FEEDBACK_CONTEXT_KEYS = 20
MAX_FEEDBACK_CONTEXT_ARRAY_ITEMS = 20
MAX_FEEDBACK_CONTEXT_NODES = 64
MAX_FEEDBACK_CONTEXT_STRING_CHARS = 1000
MAX_FEEDBACK_CONTEXT_RAW_CHARS = 4096
MAX_FEEDBACK_CONTEXT_SERIALIZED_CHARS = 2000
MAX_FEEDBACK_IDEMPOTENCY_KEY_CHARS = 80
FEEDBACK_HTTP_TIMEOUT_SECONDS = 10.0

_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9_:-]{1,80}$")
_SENSITIVE_CONTEXT_KEY_RE = re.compile(
    r"token|secret|api_?key|password|authorization|cookie|session|email|phone|mobile",
    re.IGNORECASE,
)
_REDACTED_KEY_MARKER_RE = re.compile(r"\[(?:KEY_)?REDACTED\]|\[EMAIL_REDACTED\]|\[PHONE_REDACTED\]")
_MCP_KEY_PATH_RE = re.compile(r"/mcp/k/[^/\s\"'?#]+")
_QUERY_SECRET_RE = re.compile(
    r"([?&](?:api_?key|token|secret|password|code|sig)=)[^&\s\"']+",
    re.IGNORECASE,
)
_BEARER_RE = re.compile(r"Bearer\s+[A-Za-z0-9._~+/-]+=*", re.IGNORECASE)
_PREFIX_KEY_RE = re.compile(r"\b(?:rgo|rg|cs|lr|sk|pk|rk)_(?:live|test|[A-Za-z0-9])[A-Za-z0-9_-]{10,}\b")
_HYPHEN_SK_NAMED_RE = re.compile(r"\bsk-(?:proj|ant|svcacct|live|test)-[A-Za-z0-9_-]{10,}\b")
_HYPHEN_SK_GENERIC_RE = re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")
_AIZA_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b")
_GH_KEY_RE = re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_E164_FMT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])\+[1-9]\d{0,2}[\s.-]?\(?\d{1,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}\b"
)
_PHONE_E164_COMPACT_RE = re.compile(r"(?<![A-Za-z0-9_-])\+[1-9]\d{7,14}\b")
_PHONE_US_RE = re.compile(r"(?<![A-Za-z0-9_./-])(?:\([2-9]\d{2}\)\s?|[2-9]\d{2}[\s.-])[2-9]\d{2}[\s.-]\d{4}\b")
_PHONE_CN_RE = re.compile(r"(?<![A-Za-z0-9_./-])1[3-9]\d[\s-]?\d{4}[\s-]?\d{4}(?![A-Za-z0-9_-])")
_HOME_PATH_SLASH_RE = re.compile(r"/(?:Users|home)/[^/\s\"'`\\]+/")
_HOME_PATH_END_RE = re.compile(r"/(?:Users|home)/[^/\s\"'`\\]+(?=$|[\s\"'`])")

# Anti-fuzz / anti-scanner local validation patterns (mirrors edge feedback.ts)
_DISALLOWED_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]")
_CJK_CHAR_RE = re.compile(r"[\u4e00-\u9fff]")
_REPEATED_CHAR_10_RE = re.compile(r"(.)\1{9,}")
_PRINTF_PROBE_RE = re.compile(r"(%[0-9.*$-]*[sdnxXpu]){2,}|%[0-9$]*n\b")
_BARE_FUZZ_TOKENS = frozenset(
    {
        "0",
        "1",
        "-1",
        "true",
        "false",
        "null",
        "undefined",
        "nan",
        "[]",
        "{}",
        "test",
        "testing",
        "ping",
        "probe",
        "fuzz",
    }
)
_SCANNER_PROBE_SUBSTRINGS: Tuple[str, ...] = (
    "/tmp/pp-fuzz",
    "pp-fuzz",
    "__proto__",
    "constructor.prototype",
    "${jndi:",
    "<script",
    "javascript:",
    "../../etc/",
    "/etc/passwd",
    "sqlmap",
)


def _contains_disallowed_control_chars(val: Any, depth: int = 0, state: Optional[List[int]] = None) -> bool:
    counter = state if state is not None else [0]
    counter[0] += 1
    if counter[0] > MAX_FEEDBACK_CONTEXT_NODES * 2 or depth > MAX_FEEDBACK_CONTEXT_DEPTH + 2:
        return False
    if isinstance(val, str):
        return bool(_DISALLOWED_CONTROL_CHAR_RE.search(val))
    if isinstance(val, list):
        return any(_contains_disallowed_control_chars(item, depth + 1, counter) for item in val)
    if isinstance(val, dict):
        for k, v in val.items():
            if isinstance(k, str) and _DISALLOWED_CONTROL_CHAR_RE.search(k):
                return True
            if _contains_disallowed_control_chars(v, depth + 1, counter):
                return True
    return False


def is_fuzz_or_scanner_message(raw_message: str) -> bool:
    """Return True if raw_message looks like automated fuzzer or security-scanner noise."""
    if not isinstance(raw_message, str):
        return True
    if _DISALLOWED_CONTROL_CHAR_RE.search(raw_message):
        return True
    trimmed = raw_message.strip()
    if not trimmed:
        return True

    cjk_count = len(_CJK_CHAR_RE.findall(trimmed))
    if len(trimmed) < 8 and cjk_count < 4:
        return True

    lower = trimmed.lower()
    if lower in _BARE_FUZZ_TOKENS:
        return True

    alpha_or_cjk_count = sum(1 for ch in trimmed if ch.isalpha() or ("\u4e00" <= ch <= "\u9fff"))
    if alpha_or_cjk_count < 2:
        return True

    if _REPEATED_CHAR_10_RE.search(trimmed):
        return True
    if _PRINTF_PROBE_RE.search(trimmed):
        return True

    for needle in _SCANNER_PROBE_SUBSTRINGS:
        if needle in lower:
            return True

    return False


def validate_feedback_payload(
    message: Any,
    *,
    kind: Optional[str] = None,
    category: Optional[str] = None,
    surface: Optional[str] = None,
    author_alias: Optional[str] = None,
    contact: Optional[str] = None,
    version: Optional[str] = None,
    idempotency_key: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
    metadata: Optional[Dict[str, Any]] = None,
) -> None:
    """Validate feedback strings against control-char injection and automated fuzz/scanner payloads."""
    for candidate in (
        message,
        kind,
        category,
        surface,
        author_alias,
        contact,
        version,
        idempotency_key,
        context,
        metadata,
    ):
        if _contains_disallowed_control_chars(candidate):
            raise FeedbackValidationError("invalid_feedback_payload", INVALID_FEEDBACK_PAYLOAD_MESSAGE)

    if not isinstance(message, str):
        raise FeedbackValidationError("invalid_feedback_payload", INVALID_FEEDBACK_PAYLOAD_MESSAGE)
    if len(message) > MAX_FEEDBACK_RAW_MESSAGE_CHARS:
        raise FeedbackValidationError(
            "message_too_long",
            f"message must be <= {MAX_FEEDBACK_MESSAGE_CHARS} characters.",
        )
    trimmed = message.strip()
    if not trimmed:
        raise FeedbackValidationError("invalid_message", "message must be a non-empty string.")
    if len(trimmed) > MAX_FEEDBACK_MESSAGE_CHARS:
        raise FeedbackValidationError(
            "message_too_long",
            f"message must be <= {MAX_FEEDBACK_MESSAGE_CHARS} characters.",
        )
    if is_fuzz_or_scanner_message(message):
        raise FeedbackValidationError("invalid_feedback_payload", INVALID_FEEDBACK_PAYLOAD_MESSAGE)


class FeedbackValidationError(ValueError):
    """Raised when feedback input fails local validation before network transmission."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class FeedbackApiError(RuntimeError):
    """Raised when POST /v1/feedback fails or is rate-limited."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status_code: int = 0,
        retry_after_seconds: Optional[int] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.retry_after_seconds = retry_after_seconds


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        raise FeedbackApiError(
            "unexpected_redirect",
            "Feedback endpoint returned an unexpected redirect.",
            status_code=int(code or 0),
        )


def _known_local_secrets() -> List[str]:
    secrets_list = list(_get_in_flight_secrets())
    try:
        secrets_list.extend(_collect_vault_secrets(read_vault()))
    except Exception:
        pass
    env_key = (os.environ.get("REVIEWGATE_API_KEY") or "").strip()
    if env_key:
        secrets_list.append(env_key)
    return secrets_list


def scrub_feedback_text(text: str, extra_secrets: Optional[Iterable[str]] = None) -> str:
    """Scrub secrets, API keys, emails, phone numbers, and local username paths before network send."""
    out = str(text or "")
    if not out:
        return out

    known = list(extra_secrets) if extra_secrets is not None else _known_local_secrets()

    out = _MCP_KEY_PATH_RE.sub("/mcp/k/[REDACTED]", out)
    out = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    out = _BEARER_RE.sub("Bearer [REDACTED]", out)
    out = _PREFIX_KEY_RE.sub("[KEY_REDACTED]", out)
    out = _HYPHEN_SK_NAMED_RE.sub("[KEY_REDACTED]", out)
    out = _HYPHEN_SK_GENERIC_RE.sub("[KEY_REDACTED]", out)
    out = _AIZA_KEY_RE.sub("[KEY_REDACTED]", out)
    out = _GH_KEY_RE.sub("[KEY_REDACTED]", out)
    if known:
        out = redact_sensitive_text(out, known)
    out = _EMAIL_RE.sub("[EMAIL_REDACTED]", out)
    out = _PHONE_E164_FMT_RE.sub("[PHONE_REDACTED]", out)
    out = _PHONE_E164_COMPACT_RE.sub("[PHONE_REDACTED]", out)
    out = _PHONE_US_RE.sub("[PHONE_REDACTED]", out)
    out = _PHONE_CN_RE.sub("[PHONE_REDACTED]", out)
    out = _HOME_PATH_SLASH_RE.sub("~/", out)
    out = _HOME_PATH_END_RE.sub("~", out)
    return out


def sanitize_feedback_context(
    raw_context: Optional[Dict[str, Any]],
    extra_secrets: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Validate and recursively scrub context dict (depth <= 3, <= 20 keys, serialized <= 2000 chars)."""
    if raw_context is None:
        return {}
    if not isinstance(raw_context, dict):
        raise FeedbackValidationError("invalid_context", "context must be a JSON object.")

    try:
        raw_serialized = json.dumps(raw_context, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        raise FeedbackValidationError("invalid_context", "context must be JSON-serializable.") from None
    if len(raw_serialized) > MAX_FEEDBACK_CONTEXT_RAW_CHARS:
        raise FeedbackValidationError(
            "invalid_context",
            f"context exceeds maximum raw size of {MAX_FEEDBACK_CONTEXT_RAW_CHARS} characters.",
        )

    known = list(extra_secrets) if extra_secrets is not None else _known_local_secrets()
    total_keys = 0
    total_nodes = 0

    def _walk(node: Any, depth: int) -> Any:
        nonlocal total_keys, total_nodes
        total_nodes += 1
        if total_nodes > MAX_FEEDBACK_CONTEXT_NODES:
            raise FeedbackValidationError(
                "invalid_context",
                f"context exceeds maximum of {MAX_FEEDBACK_CONTEXT_NODES} items.",
            )
        if node is None or isinstance(node, bool):
            return node
        if isinstance(node, (int, float)):
            return node
        if isinstance(node, str):
            if len(node) > MAX_FEEDBACK_CONTEXT_STRING_CHARS:
                raise FeedbackValidationError(
                    "invalid_context",
                    f"context string values must be <= {MAX_FEEDBACK_CONTEXT_STRING_CHARS} characters.",
                )
            return scrub_feedback_text(node, known)
        if isinstance(node, list):
            if depth >= MAX_FEEDBACK_CONTEXT_DEPTH:
                raise FeedbackValidationError(
                    "invalid_context",
                    f"context exceeds maximum nesting depth of {MAX_FEEDBACK_CONTEXT_DEPTH}.",
                )
            if len(node) > MAX_FEEDBACK_CONTEXT_ARRAY_ITEMS:
                raise FeedbackValidationError(
                    "invalid_context",
                    f"context arrays must have <= {MAX_FEEDBACK_CONTEXT_ARRAY_ITEMS} elements.",
                )
            return [_walk(item, depth + 1) for item in node]
        if isinstance(node, dict):
            if depth >= MAX_FEEDBACK_CONTEXT_DEPTH:
                raise FeedbackValidationError(
                    "invalid_context",
                    f"context exceeds maximum nesting depth of {MAX_FEEDBACK_CONTEXT_DEPTH}.",
                )
            out: Dict[str, Any] = {}
            for raw_key, raw_val in node.items():
                if not isinstance(raw_key, str):
                    raise FeedbackValidationError("invalid_context", "context keys must be strings.")
                if raw_key in ("__proto__", "constructor", "prototype"):
                    continue
                total_keys += 1
                if total_keys > MAX_FEEDBACK_CONTEXT_KEYS:
                    raise FeedbackValidationError(
                        "invalid_context",
                        f"context exceeds maximum of {MAX_FEEDBACK_CONTEXT_KEYS} keys.",
                    )
                if len(raw_key) > 256:
                    raise FeedbackValidationError("invalid_context", "context key length exceeds 256 characters.")
                safe_key = scrub_feedback_text(raw_key, known)[:64]
                if (
                    _SENSITIVE_CONTEXT_KEY_RE.search(raw_key)
                    or _SENSITIVE_CONTEXT_KEY_RE.search(safe_key)
                    or _REDACTED_KEY_MARKER_RE.search(safe_key)
                ):
                    out[safe_key] = "[REDACTED]"
                else:
                    out[safe_key] = _walk(raw_val, depth + 1)
            return out
        raise FeedbackValidationError("invalid_context", "context contains unsupported value types.")

    sanitized = _walk(raw_context, 0)
    serialized = json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"))
    if len(serialized) > MAX_FEEDBACK_CONTEXT_SERIALIZED_CHARS:
        raise FeedbackValidationError(
            "invalid_context",
            f"context exceeds serialized limit of {MAX_FEEDBACK_CONTEXT_SERIALIZED_CHARS} characters.",
        )
    return sanitized


def resolve_feedback_api_url(explicit_api_url: Optional[str] = None) -> str:
    raw = (explicit_api_url or os.environ.get(ENV_API_URL) or DEFAULT_REVIEWGATE_API_URL).strip()
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if parsed.username or parsed.password or not host:
        raise FeedbackValidationError(
            "invalid_api_url",
            "Invalid API URL; must be an https:// URL (or loopback http:// for local testing).",
        )
    if scheme == "https":
        pass
    elif scheme == "http" and host in ("localhost", "127.0.0.1", "::1"):
        pass
    else:
        raise FeedbackValidationError(
            "invalid_api_url",
            "Invalid API URL; must be an https:// URL (or loopback http:// for local testing).",
        )
    return raw.rstrip("/")


def submit_feedback(
    message: str,
    *,
    kind: Optional[str] = None,
    category: Optional[str] = None,
    surface: str = "cli",
    author_alias: Optional[str] = None,
    contact: Optional[str] = None,
    context: Optional[Dict[str, Any]] = None,
    idempotency_key: Optional[str] = None,
    api_url: Optional[str] = None,
    version: Optional[str] = None,
    timeout: float = FEEDBACK_HTTP_TIMEOUT_SECONDS,
) -> Dict[str, Any]:
    """Validate, scrub locally, and POST feedback to `<api_url>/v1/feedback` ($0, no auth header sent)."""
    if (
        _contains_disallowed_control_chars(kind)
        or _contains_disallowed_control_chars(category)
        or _contains_disallowed_control_chars(surface)
        or _contains_disallowed_control_chars(author_alias)
        or _contains_disallowed_control_chars(contact)
        or _contains_disallowed_control_chars(version)
        or _contains_disallowed_control_chars(idempotency_key)
        or _contains_disallowed_control_chars(context)
        or _contains_disallowed_control_chars(message)
    ):
        raise FeedbackValidationError("invalid_feedback_payload", INVALID_FEEDBACK_PAYLOAD_MESSAGE)

    resolved_kind: Optional[str] = None
    if kind is not None and kind != "":
        if not isinstance(kind, str) or kind.strip().lower() not in VALID_FEEDBACK_KINDS:
            raise FeedbackValidationError(
                "invalid_kind",
                f"kind must be one of: {', '.join(VALID_FEEDBACK_KINDS)}.",
            )
        resolved_kind = kind.strip().lower()

    resolved_category: Optional[str] = None
    if category is not None and category != "":
        if not isinstance(category, str) or category.strip().lower() not in VALID_FEEDBACK_CATEGORIES:
            raise FeedbackValidationError(
                "invalid_category",
                f"category must be one of: {', '.join(VALID_FEEDBACK_CATEGORIES)}.",
            )
        resolved_category = category.strip().lower()

    final_kind = resolved_kind or resolved_category or "general"
    final_category = resolved_category or ("error" if resolved_kind == "error_report" else resolved_kind) or "general"

    if not isinstance(surface, str) or surface not in VALID_FEEDBACK_SURFACES:
        raise FeedbackValidationError(
            "invalid_surface",
            f"surface must be one of: {', '.join(VALID_FEEDBACK_SURFACES)}.",
        )

    validate_feedback_payload(
        message,
        kind=final_kind,
        category=final_category,
        surface=surface,
        author_alias=author_alias,
        contact=contact,
        version=version,
        idempotency_key=idempotency_key,
        context=context,
    )
    trimmed_msg = message.strip()

    known_secrets = _known_local_secrets()
    clean_message = scrub_feedback_text(trimmed_msg, known_secrets)[:MAX_FEEDBACK_MESSAGE_CHARS]

    clean_alias: Optional[str] = None
    if author_alias is not None and author_alias != "":
        if not isinstance(author_alias, str) or len(author_alias) > 256 or len(author_alias.strip()) > MAX_FEEDBACK_SHORT_FIELD_CHARS:
            raise FeedbackValidationError(
                "invalid_author_alias",
                f"author_alias must be <= {MAX_FEEDBACK_SHORT_FIELD_CHARS} characters.",
            )
        clean_alias = scrub_feedback_text(author_alias.strip(), known_secrets)[:MAX_FEEDBACK_SHORT_FIELD_CHARS] or None

    clean_contact: Optional[str] = None
    if contact is not None and contact != "":
        if not isinstance(contact, str) or len(contact) > 256 or len(contact.strip()) > MAX_FEEDBACK_SHORT_FIELD_CHARS:
            raise FeedbackValidationError("invalid_feedback_payload", INVALID_FEEDBACK_PAYLOAD_MESSAGE)
        clean_contact = scrub_feedback_text(contact.strip(), known_secrets)[:MAX_FEEDBACK_SHORT_FIELD_CHARS] or None

    clean_version = scrub_feedback_text(str(version or __version__).strip(), known_secrets)[:MAX_FEEDBACK_SHORT_FIELD_CHARS]

    clean_idem: Optional[str] = None
    if idempotency_key is not None and idempotency_key != "":
        if (
            not isinstance(idempotency_key, str)
            or len(idempotency_key) > MAX_FEEDBACK_IDEMPOTENCY_KEY_CHARS
            or not _IDEMPOTENCY_KEY_RE.match(idempotency_key)
        ):
            raise FeedbackValidationError(
                "invalid_idempotency_key",
                "idempotency_key must be 1..80 alphanumeric, '-', '_', or ':' characters.",
            )
        if scrub_feedback_text(idempotency_key, known_secrets) != idempotency_key:
            digest = hashlib.sha256(idempotency_key.encode("utf-8")).hexdigest()[:24]
            clean_idem = f"redacted_{digest}"
        else:
            clean_idem = idempotency_key

    base_context: Dict[str, Any] = {}
    if surface in ("cli", "mcp"):
        base_context["os"] = platform.system()
        base_context["arch"] = platform.machine()
    if context is not None:
        if not isinstance(context, dict):
            raise FeedbackValidationError("invalid_context", "context must be a JSON object.")
        base_context.update(context)

    sanitized_context = sanitize_feedback_context(base_context, known_secrets)
    resolved_base = resolve_feedback_api_url(api_url)

    payload: Dict[str, Any] = {
        "kind": final_kind,
        "category": final_category,
        "surface": surface,
        "version": clean_version,
        "message": clean_message,
        "context": sanitized_context,
    }
    if clean_alias is not None:
        payload["author_alias"] = clean_alias
    if clean_contact is not None:
        payload["contact"] = clean_contact
    if clean_idem is not None:
        payload["idempotency_key"] = clean_idem

    body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        f"{resolved_base}/v1/feedback",
        data=body_bytes,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"reviewgate-collector/{__version__}",
        },
    )

    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_resp = resp.read(65_536).decode("utf-8", errors="replace")
            data = json.loads(raw_resp) if raw_resp.strip() else {}
            if not isinstance(data, dict) or not data.get("ok"):
                raise FeedbackApiError(
                    "malformed_upstream_response",
                    "Feedback server returned an unexpected response.",
                    status_code=int(getattr(resp, "status", 200)),
                )
            return {
                "ok": True,
                "id": str(data.get("id") or ""),
                "status": str(data.get("status") or "received"),
                "credits_charged": 0,
            }
    except FeedbackApiError:
        raise
    except urllib.error.HTTPError as exc:
        status = int(getattr(exc, "code", 0) or 0)
        raw_err = ""
        try:
            raw_err = exc.read(16_384).decode("utf-8", errors="replace")
        except Exception:
            raw_err = ""
        parsed_err: Dict[str, Any] = {}
        try:
            obj = json.loads(raw_err)
            if isinstance(obj, dict):
                parsed_err = obj
        except Exception:
            parsed_err = {}
        err_code = str(parsed_err.get("error") or f"http_{status or 'error'}")
        err_msg = scrub_feedback_text(
            str(parsed_err.get("message") or f"Feedback submission failed (HTTP {status})."),
            known_secrets,
        )
        retry_after: Optional[int] = None
        if isinstance(parsed_err.get("retry_after_seconds"), (int, float)):
            retry_after = int(parsed_err["retry_after_seconds"])
        else:
            hdr_ra = exc.headers.get("Retry-After") if exc.headers else None
            if hdr_ra and hdr_ra.strip().isdigit():
                retry_after = int(hdr_ra.strip())
        raise FeedbackApiError(
            err_code,
            err_msg,
            status_code=status,
            retry_after_seconds=retry_after,
        ) from None
    except (urllib.error.URLError, TimeoutError, OSError):
        raise FeedbackApiError(
            "network_error",
            "Could not reach ReviewGate feedback endpoint. Check your connection and try again.",
            status_code=0,
        ) from None
