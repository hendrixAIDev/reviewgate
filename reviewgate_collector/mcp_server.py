"""ReviewGate MCP Server exposing audit tools and zero-copy-paste Agentic Stripe Checkout tools."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import StrictBool, StrictInt

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    from mcp.server.mcpserver import MCPServer as FastMCP  # type: ignore

from .billing_client import (
    AGENT_UPGRADE_HINT,
    BillingApiError,
    _collect_vault_secrets,
    _get_in_flight_secrets,
    claim_trial_key,
    create_agent_payment_link,
    get_billing_status as _get_billing_status,
    read_vault,
    redact_sensitive_payload,
    redact_sensitive_text,
    redeem_pending_checkouts,
    resolve_api_key_for_verdict,
    safe_error_message,
)
from .environment_doctor import EnvironmentSetupError, inspect_environment
from .privacy_storekit_rules import run_static_bundle_audit
from .simulator_runner import run_bundle_audit

mcp = FastMCP("reviewgate-mcp")

_VERDICT_ALLOWLIST_KEYS = (
    "verdict_id",
    "rulebook_version",
    "app_name",
    "bundle_id",
    "audit_mode",
    "overall_status",
    "provider_used",
    "model_version",
    "hard_rejection_risks",
    "quality_warnings",
    "build_environment_errors",
    "audit_completeness_errors",
    "observed_content_domains",
    "vlm_summary",
    "agent_fix_prompt",
    "quota",
    "latency_ms",
)

_FINDING_ALLOWLIST_KEYS = (
    "guideline",
    "category",
    "severity",
    "title",
    "evidence",
    "affected_viewports",
    "source",
    "fix_hint",
)

_QUOTA_ALLOWLIST_KEYS = (
    "api_key_tier",
    "tier",
    "is_renewable",
    "current_period_end",
    "runs_used",
    "free_quota_limit",
    "remaining",
)


def _known_secrets_for_redaction(extra: List[Optional[str]] | None = None) -> List[str]:
    secrets_list: List[str] = [s for s in (extra or []) if isinstance(s, str) and s.strip()]
    secrets_list.extend(_get_in_flight_secrets())
    try:
        secrets_list.extend(_collect_vault_secrets(read_vault()))
    except Exception:
        pass
    return secrets_list


def _redact_recursive(value: Any, known_secrets: List[str]) -> Any:
    """Recursively redact BOTH dictionary keys and string values against known secrets & token patterns (M1)."""
    return redact_sensitive_payload(value, known_secrets)


def _sanitize_finding_list(items: Any, known_secrets: List[str]) -> List[Dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        clean: Dict[str, Any] = {}
        for fk in _FINDING_ALLOWLIST_KEYS:
            if fk in item:
                clean[fk] = _redact_recursive(item[fk], known_secrets)
        out.append(clean)
    return out


def _sanitize_verdict_for_mcp(verdict: Any, known_secrets: List[str]) -> Any:
    if not isinstance(verdict, dict):
        return None
    filtered: Dict[str, Any] = {}
    for k in _VERDICT_ALLOWLIST_KEYS:
        if k not in verdict:
            continue
        if k in ("hard_rejection_risks", "quality_warnings", "build_environment_errors", "audit_completeness_errors"):
            filtered[k] = _sanitize_finding_list(verdict[k], known_secrets)
        elif k == "quota" and isinstance(verdict[k], dict):
            filtered[k] = {
                qk: _redact_recursive(verdict[k][qk], known_secrets)
                for qk in _QUOTA_ALLOWLIST_KEYS
                if qk in verdict[k]
            }
        else:
            filtered[k] = _redact_recursive(verdict[k], known_secrets)
    return filtered


@mcp.tool()
def check_environment(create_missing_devices: StrictBool = False) -> str:
    """
    Inspect whether this machine is ready for ReviewGate live iOS Simulator and static Mach-O audits.

    Call `check_environment` FIRST if you are unsure whether the user's machine has macOS, full Xcode,
    an iOS Simulator runtime, and all 3 required form-factor simulator devices (small iPhone, large iPhone, iPad),
    or whenever `live_simulator_audit` returns `status: "environment_not_ready"`.

    Returns a clean, secret-free JSON report with `platform`, `ready_for_live_simulator_audit`,
    `ready_for_static_macho_audit`, `xcode`, `ios_simulator`, `macho_tools`, `mitm_proxy`, and
    ordered `remediation_steps` (empty `[]` when everything is ready).

    When an iOS Simulator runtime is installed but a required device slot (e.g., iPad) is missing,
    ask the user for permission and call `check_environment(create_missing_devices=True)` to safely
    create the missing standard simulator device(s) via `xcrun simctl create` (~1s).
    """
    known_secrets = _known_secrets_for_redaction()
    if type(create_missing_devices) is not bool:
        return json.dumps(
            {
                "status": "error",
                "error": "invalid_create_missing_devices",
                "status_code": 400,
                "message": "Invalid create_missing_devices; expected a boolean.",
            },
            indent=2,
            ensure_ascii=False,
        )
    res = inspect_environment(create_missing_devices=create_missing_devices)
    return json.dumps(_redact_recursive(res, known_secrets), indent=2, ensure_ascii=False)


@mcp.tool()
def static_manifest_audit(app_bundle_path: str, repo_path: Optional[str] = None) -> str:
    """
    Precision static audit of a pre-built `.app` bundle (and optional source repo):
    inspects PrivacyInfo.xcprivacy, Info.plist, Mach-O Required-Reason API symbols,
    tracking SDK fingerprints, StoreKit 2 / Paywall compliance, and private API refs.
    """
    known_secrets = _known_secrets_for_redaction()
    try:
        res = run_static_bundle_audit(
            app_bundle=Path(app_bundle_path),
            repo_root=Path(repo_path) if repo_path else None,
        )
    except EnvironmentSetupError as exc:
        return json.dumps(_redact_recursive(exc.to_mcp_payload(), known_secrets), indent=2, ensure_ascii=False)
    except OSError:
        return json.dumps(
            {
                "status": "error",
                "error": "static_audit_io_error",
                "message": "Static bundle audit failed due to a filesystem or tool I/O error.",
            },
            indent=2,
            ensure_ascii=False,
        )
    except Exception:
        return json.dumps(
            {
                "status": "error",
                "error": "static_audit_failed",
                "message": "Static bundle audit failed due to an unexpected error.",
            },
            indent=2,
            ensure_ascii=False,
        )
    return json.dumps(res, indent=2, ensure_ascii=False)


@mcp.tool()
def live_simulator_audit(
    app_bundle_path: str,
    app_name: Optional[str] = None,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    include_cloud_verdict: Optional[StrictBool] = None,
    explore_tabs: StrictBool = True,
    mitm_seconds: StrictInt = 20,
    repo_path: Optional[str] = None,
    output_dir: Optional[str] = None,
) -> str:
    """
    Run the full ReviewGate Live iOS Simulator Audit on a pre-built `.app` bundle:
      1) Pre-ATT MITM outbound network & PrivacyInfo.xcprivacy diff (Guideline 5.1.1 / 5.1.2)
      2) 3-device (iPhone SE, iPhone 16 Pro Max, iPad Air) x Light/Dark x 200% Dynamic Type capture
      3) Optional shallow TabBar/Settings/Paywall exploration (<=35s)
      4) Optional Cloud Verdict API call returning Guideline-indexed REJECTION_RISK vs QUALITY_WARNING + agent_fix_prompt.

    Environment readiness:
      - Call `check_environment()` first if unsure whether macOS, Xcode, and iOS Simulators are ready.
      - If prerequisites are missing, returns structured JSON with `status: "environment_not_ready"`,
        `code`, `message`, `agent_hint`, and `remediation_steps` instead of a raw traceback.

    Zero-copy-paste billing:
      - Automatically redeems any newly paid checkout from ~/.reviewgate/credentials.json before calling Cloud Verdict.
      - Set include_cloud_verdict=False to guarantee 100% local-only execution even if a key is stored.
      - If Cloud Verdict returns 402 quota_exceeded, call create_payment_link(plan='single_run' or 'indie_pro'),
        share the clickable Stripe/Apple Pay link in chat, and re-run live_simulator_audit once paid.
    """
    try:
        primary_key, fallback_key, effective_api_url, key_meta = resolve_api_key_for_verdict(
            explicit_api_key=api_key,
            explicit_api_url=api_url,
            include_cloud_verdict=include_cloud_verdict,
        )
    except ValueError:
        return json.dumps(
            {
                "error": "invalid_api_url",
                "status_code": 400,
                "message": "Invalid API URL; must be an https:// URL (or loopback http:// for local testing).",
            },
            indent=2,
            ensure_ascii=False,
        )

    known_secrets = _known_secrets_for_redaction([api_key, primary_key, fallback_key])
    try:
        res = run_bundle_audit(
            app_bundle=Path(app_bundle_path),
            app_name=app_name,
            output_dir=Path(output_dir) if output_dir else None,
            repo_root=Path(repo_path) if repo_path else None,
            mitm_seconds=mitm_seconds,
            explore_tabs=explore_tabs,
            api_url=effective_api_url,
            api_key=primary_key,
            fallback_api_key=fallback_key,
        )
    except EnvironmentSetupError as exc:
        return json.dumps(
            _redact_recursive(exc.to_mcp_payload(), known_secrets),
            indent=2,
            ensure_ascii=False,
        )
    except BillingApiError as exc:
        return json.dumps(
            {
                "error": exc.error_code,
                "status_code": exc.status_code,
                "message": redact_sensitive_text(
                    safe_error_message(exc.error_code, "Cloud Verdict request failed."),
                    known_secrets,
                ),
                "agent_upgrade_hint": AGENT_UPGRADE_HINT,
                "billing_meta": key_meta,
            },
            indent=2,
            ensure_ascii=False,
        )

    out = {
        "app_name": res["app_name"],
        "bundle_id": res["bundle_id"],
        "elapsed_sec": res["elapsed_sec"],
        "artifact_dir": res["artifact_dir"],
        "contact_sheet": res["visual_matrix"].get("contact_sheet"),
        "explored_screens": res["visual_matrix"].get("exploration", {}).get("discovered_screens", []),
        "undeclared_tracker_hosts": res["mitm_privacy"].get("undeclared_tracker_hosts", []),
        "observed_content_domains": res["mitm_privacy"].get("observed_content_domains", []),
        "static_summary_findings": res["static_manifest"].get("summary_findings", []),
        "verdict": _sanitize_verdict_for_mcp(res.get("verdict"), known_secrets),
    }
    if key_meta.get("auto_redeemed"):
        out["billing_auto_activated"] = key_meta.get("auto_redeemed_checkout")
    return json.dumps(out, indent=2, ensure_ascii=False)


@mcp.tool()
def get_saved_audit(app_name: str, output_dir: Optional[str] = None) -> str:
    """Return the saved JSON audit report for a previously audited app."""
    base = Path(output_dir) if output_dir else (Path.cwd() / "artifacts_out")
    p = base / app_name / "report.json"
    if not p.exists():
        return json.dumps({"error": f"No report found at {p}"})
    return p.read_text(encoding="utf-8")


@mcp.tool()
def claim_free_trial(owner: str = "mcp-agent") -> str:
    """
    Claim a 3-run free ReviewGate Cloud Verdict trial key (no credit card required) and save it
    securely into ~/.reviewgate/credentials.json (0600). Never overwrites an active paid key and
    never exposes the raw API key in chat logs.
    """
    known_secrets = _known_secrets_for_redaction()
    try:
        res = claim_trial_key(owner=owner)
    except ValueError:
        res = {
            "status": "error",
            "error": "invalid_api_url",
            "status_code": 400,
            "message": "Invalid API URL; must be an https:// URL (or loopback http:// for local testing).",
        }
    except BillingApiError as exc:
        res = {
            "status": "error",
            "error": exc.error_code,
            "status_code": exc.status_code,
            "message": redact_sensitive_text(safe_error_message(exc.error_code), known_secrets),
            "agent_upgrade_hint": AGENT_UPGRADE_HINT,
        }
    known_secrets = _known_secrets_for_redaction(known_secrets)
    return json.dumps(_redact_recursive(res, known_secrets), indent=2, ensure_ascii=False)


@mcp.tool()
def create_payment_link(
    plan: str = "single_run",
    open_browser: StrictBool = True,
    wait_seconds: StrictInt = 90,
) -> str:
    """
    Create a Stripe / Apple Pay Checkout session with zero API-key copy-paste and optional
    auto-open browser + same-turn automatic activation.

    Plans:
      - 'single_run': $3.90 one-time credit (1 Cloud Verdict run)
      - 'indie_pro': $29.00/month subscription (500 monthly Cloud Verdict runs)

    Agent UX guidance:
      1. Ask or confirm which plan the user wants (`single_run` $3.90 or `indie_pro` $29/mo)
         BEFORE calling with `open_browser=True` so the browser opens with user consent.
      2. By default (`open_browser=True, wait_seconds=90`), opens the official Stripe Checkout page
         in the user's local browser and automatically polls up to `90s` (bounded `0..120`) for
         Apple Pay / card completion.
      3. If the returned JSON has `"status": "activated"`, IMMEDIATELY continue the user's audit/task
         in this same turn without asking the user to type or confirm payment.
      4. If `"status": "pending_payment"` (e.g., headless/SSH where `browser_opened` is `false`, or
         payment took longer than `wait_seconds`), display `checkout_url` to the user; once paid,
         `activate_paid_key()` or the next `live_simulator_audit()` activates it automatically.
    """
    known_secrets = _known_secrets_for_redaction()
    try:
        res = create_agent_payment_link(
            plan=plan,
            open_browser=open_browser,
            wait_seconds=wait_seconds,
        )
    except ValueError as exc:
        err_lower = str(exc).lower()
        if "wait_seconds" in err_lower:
            err_code = "invalid_wait_seconds"
            msg = "Invalid wait_seconds; expected an integer between 0 and 120."
        elif "open_browser" in err_lower:
            err_code = "invalid_open_browser"
            msg = "Invalid open_browser; expected a boolean."
        elif "plan" in err_lower:
            err_code = "invalid_plan"
            msg = "Invalid plan; expected one of: single_run, indie_pro."
        else:
            err_code = "invalid_api_url"
            msg = "Invalid API URL; must be an https:// URL (or loopback http:// for local testing)."
        res = {
            "status": "error",
            "error": err_code,
            "status_code": 400,
            "message": msg,
        }
    except BillingApiError as exc:
        res = {
            "status": "error",
            "error": exc.error_code,
            "status_code": exc.status_code,
            "message": redact_sensitive_text(safe_error_message(exc.error_code), known_secrets),
        }
        if exc.retry_after is not None:
            res["retry_after_seconds"] = exc.retry_after
    known_secrets = _known_secrets_for_redaction(known_secrets)
    return json.dumps(_redact_recursive(res, known_secrets), indent=2, ensure_ascii=False)


@mcp.tool()
def activate_paid_key(
    session_id: Optional[str] = None,
    wait_seconds: StrictInt = 45,
) -> str:
    """
    Poll and redeem a paid agent checkout session created by `create_payment_link()`.
    Saves the paid API key directly into ~/.reviewgate/credentials.json (0600) and returns ONLY
    a masked preview + quota info (never leaks raw API keys into chat transcripts).
    """
    known_secrets = _known_secrets_for_redaction()
    try:
        res = redeem_pending_checkouts(
            session_id=session_id,
            wait_seconds=wait_seconds,
        )
    except ValueError as exc:
        err_lower = str(exc).lower()
        if "wait_seconds" in err_lower:
            res = {
                "status": "error",
                "error": "invalid_wait_seconds",
                "status_code": 400,
                "message": "Invalid wait_seconds; expected an integer between 0 and 120.",
            }
        elif "session_id" in err_lower:
            res = {
                "status": "error",
                "error": "invalid_session_id",
                "status_code": 400,
                "message": safe_error_message("invalid_session_id"),
            }
        else:
            res = {
                "status": "error",
                "error": "invalid_api_url",
                "status_code": 400,
                "message": "Invalid API URL; must be an https:// URL (or loopback http:// for local testing).",
            }
    except BillingApiError as exc:
        res = {
            "status": "error",
            "error": exc.error_code,
            "status_code": exc.status_code,
            "message": redact_sensitive_text(safe_error_message(exc.error_code), known_secrets),
        }
    known_secrets = _known_secrets_for_redaction(known_secrets)
    return json.dumps(_redact_recursive(res, known_secrets), indent=2, ensure_ascii=False)


@mcp.tool()
def get_billing_status() -> str:
    """
    Inspect current ReviewGate billing tier, remaining cloud verdict quota, and pending checkouts.
    Automatically activates any paid pending checkout first; always masks API keys.
    """
    known_secrets = _known_secrets_for_redaction()
    try:
        res = _get_billing_status(reveal_key=False)
    except ValueError:
        res = {
            "status": "error",
            "error": "invalid_api_url",
            "status_code": 400,
            "message": "Invalid API URL; must be an https:// URL (or loopback http:// for local testing).",
        }
    known_secrets = _known_secrets_for_redaction(known_secrets)
    return json.dumps(_redact_recursive(res, known_secrets), indent=2, ensure_ascii=False)


def run_mcp_server() -> None:
    mcp.run()


if __name__ == "__main__":
    run_mcp_server()
