"""ReviewGate MCP Server exposing audit tools and zero-copy-paste Agentic Stripe Checkout tools."""

from __future__ import annotations

import asyncio
import contextvars
import inspect
import json
from pathlib import Path
from typing import Annotated, Any, Callable, Dict, List, Literal, Optional

from pydantic import StrictBool, StrictInt, StrictStr, StringConstraints

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    from mcp.server.mcpserver import MCPServer as FastMCP  # type: ignore

from mcp.types import CallToolResult, TextContent, ToolAnnotations

from . import __version__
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
from .feedback_client import (
    VALID_FEEDBACK_CATEGORIES,
    VALID_FEEDBACK_KINDS,
    FeedbackApiError,
    FeedbackValidationError,
    submit_feedback as _submit_feedback_api,
    validate_feedback_payload as _validate_feedback_payload,
)
from .macos_notarization import (
    VALID_DISTRIBUTION_CHANNELS,
    MacOSBundleSecurityError,
    audit_macos_bundle,
)
from .local_result import headline_for_verdict, summarize_local_result, validate_verdict_payload
from .privacy_storekit_rules import run_static_bundle_audit
from .rejection_rescue import (
    VALID_RESCUE_FRAMEWORKS,
    VALID_RESCUE_PLATFORMS,
    RejectionRescueValidationError,
    run_rejection_rescue,
)
from .simulator_runner import (
    UNEXPECTED_ERROR_HINT,
    XCODEBUILD_SIM_RECIPE,
    AppBundleError,
    SimulatorRunError,
    run_bundle_audit,
    unexpected_error_message,
)

try:
    mcp = FastMCP("reviewgate-mcp", version=__version__)
except TypeError:
    mcp = FastMCP("reviewgate-mcp")
    for _srv_attr in ("_mcp_server", "_lowlevel_server"):
        _inner = getattr(mcp, _srv_attr, None)
        if _inner is not None and hasattr(_inner, "version"):
            _inner.version = __version__


class _McpErrorJson(str):
    """String subclass carrying JSON error payloads that stay str for Python callers and emit isError=True over MCP."""


_ACTIVE_MCP_PROGRESS_CB: contextvars.ContextVar[Optional[Callable[[int, int, str], None]]] = contextvars.ContextVar(
    "reviewgate_mcp_progress_cb",
    default=None,
)


def _make_error_tool_result(text: str) -> Any:
    try:
        return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)
    except TypeError:
        return CallToolResult(content=[TextContent(type="text", text=text)], isError=True)


def _error_json(payload: Dict[str, Any]) -> str:
    return _McpErrorJson(json.dumps(payload, indent=2, ensure_ascii=False))


def _install_mcp_tool_bridge() -> None:
    tm = getattr(mcp, "_tool_manager", None)
    if tm is None or not hasattr(tm, "call_tool"):
        return
    orig_call = tm.call_tool

    async def _bridged_call_tool(
        name: str,
        arguments: Dict[str, Any],
        context: Any = None,
        convert_result: bool = False,
    ) -> Any:
        token = None
        if name == "live_simulator_audit" and context is not None and hasattr(context, "report_progress"):
            try:
                loop = asyncio.get_running_loop()

                def _forward_progress(step: int, total: int, message: str) -> None:
                    try:
                        fut = asyncio.run_coroutine_threadsafe(
                            context.report_progress(float(step), float(total), message),
                            loop,
                        )
                        fut.add_done_callback(lambda f: f.exception() if not f.cancelled() else None)
                    except Exception:
                        pass

                token = _ACTIVE_MCP_PROGRESS_CB.set(_forward_progress)
            except Exception:
                token = None
        try:
            raw = await orig_call(name, arguments, context, convert_result=False)
        finally:
            if token is not None:
                _ACTIVE_MCP_PROGRESS_CB.reset(token)

        if isinstance(raw, _McpErrorJson):
            return _make_error_tool_result(str(raw))
        if convert_result:
            tool = tm.get_tool(name) if hasattr(tm, "get_tool") else None
            if tool is not None and hasattr(tool, "_convert_result"):
                return tool._convert_result(raw)
            return CallToolResult(content=[TextContent(type="text", text=str(raw))])
        return raw

    tm.call_tool = _bridged_call_tool


_install_mcp_tool_bridge()


_LOCAL_TOOL_ANNOTATIONS: Dict[str, ToolAnnotations] = {
    "check_environment": ToolAnnotations(
        title="Check macOS & Xcode Environment",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    "static_manifest_audit": ToolAnnotations(
        title="Static iOS Bundle & Privacy Manifest Audit",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    "live_simulator_audit": ToolAnnotations(
        title="Live iOS Simulator & Cloud Verdict Audit",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
    "get_saved_audit": ToolAnnotations(
        title="Read Saved Audit Report",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    "claim_free_trial": ToolAnnotations(
        title="Claim 3 Free ReviewGate Cloud Credits",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
    "create_payment_link": ToolAnnotations(
        title="Create Stripe Payment Link",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
    "activate_paid_key": ToolAnnotations(
        title="Activate Paid ReviewGate API Key",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
    "get_billing_status": ToolAnnotations(
        title="Check ReviewGate Billing & Quota Status",
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
    "macos_notarization_audit": ToolAnnotations(
        title="macOS Signing & Notarization Audit",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
    "rescue_rejection": ToolAnnotations(
        title="Rescue App Store & macOS Notary Rejection",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=True,
    ),
    "submit_feedback": ToolAnnotations(
        title="Submit Product Feedback or Error Report",
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=True,
    ),
}


def _rg_tool(fn: Callable[..., Any]) -> Callable[..., Any]:
    """Register tool with cleaned docstring indentation, explicit MCP ToolAnnotations, and without 2x structuredContent duplication."""
    if fn.__doc__:
        fn.__doc__ = inspect.cleandoc(fn.__doc__)
    sig = inspect.signature(mcp.tool)
    kwargs: Dict[str, Any] = {}
    if "structured_output" in sig.parameters:
        kwargs["structured_output"] = False
    ann = _LOCAL_TOOL_ANNOTATIONS.get(fn.__name__)
    if ann is not None and "annotations" in sig.parameters:
        kwargs["annotations"] = ann
    return mcp.tool(**kwargs)(fn)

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


@_rg_tool
def check_environment(create_missing_devices: StrictBool = False) -> str:
    """
    Inspects whether this machine is ready for ReviewGate live iOS Simulator and static Mach-O audits.

    Returns a secret-free JSON report with `platform`, `ready_for_live_simulator_audit`,
    `ready_for_static_macho_audit`, `xcode`, `ios_simulator`, `macho_tools`, `mitm_proxy`, and
    ordered `remediation_steps` (empty `[]` when everything is ready).

    When `create_missing_devices=True` and an iOS Simulator runtime is installed, creates any missing
    standard simulator form-factor devices via `xcrun simctl create`.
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


@_rg_tool
def static_manifest_audit(app_bundle_path: str, repo_path: Optional[str] = None) -> str:
    """
    Runs a static audit on a pre-built `.app` bundle (and optional Swift/ObjC source repository in `repo_path`).
    Inspects PrivacyInfo.xcprivacy, Info.plist, Mach-O Required-Reason API symbols, tracking SDK fingerprints,
    StoreKit 2 / paywall compliance, and private API references, returning structured JSON findings.
    """
    known_secrets = _known_secrets_for_redaction()
    bundle = Path(app_bundle_path).expanduser()
    if not bundle.exists():
        return _error_json(
            _redact_recursive(
                {
                    "status": "error",
                    "error": "app_not_found",
                    "message": f"There is no .app bundle at {bundle}.",
                    "agent_hint": f"{XCODEBUILD_SIM_RECIPE}\nPass the built `.app` in `app_bundle_path` (and optional source directory in `repo_path`).",
                },
                known_secrets,
            )
        )
    if bundle.suffix != ".app" or not bundle.is_dir():
        return _error_json(
            _redact_recursive(
                {
                    "status": "error",
                    "error": "not_an_app",
                    "message": f"static_manifest_audit requires a pre-built `.app` bundle, and {bundle} is not one.",
                    "agent_hint": (
                        f"{XCODEBUILD_SIM_RECIPE}\n"
                        "Pass the built `.app` bundle in `app_bundle_path`, and pass the source repository separately in `repo_path`."
                    ),
                },
                known_secrets,
            )
        )
    if not (bundle / "Info.plist").is_file():
        hint = (
            f"For a macOS app bundle, call `macos_notarization_audit(bundle_path='{bundle}')` instead."
            if (bundle / "Contents").is_dir()
            else XCODEBUILD_SIM_RECIPE
        )
        return _error_json(
            _redact_recursive(
                {
                    "status": "error",
                    "error": "missing_info_plist",
                    "message": f"{bundle} is missing Info.plist, so it is not a valid iOS `.app` bundle.",
                    "agent_hint": hint,
                },
                known_secrets,
            )
        )
    try:
        res = run_static_bundle_audit(
            app_bundle=bundle,
            repo_root=Path(repo_path) if repo_path else None,
        )
    except EnvironmentSetupError as exc:
        return _error_json(_redact_recursive(exc.to_mcp_payload(), known_secrets))
    except OSError:
        return _error_json(
            {
                "status": "error",
                "error": "static_audit_io_error",
                "message": "Static bundle audit failed due to a filesystem or tool I/O error.",
            }
        )
    except Exception:
        return _error_json(
            {
                "status": "error",
                "error": "static_audit_failed",
                "message": "Static bundle audit failed due to an unexpected error.",
            }
        )
    return json.dumps(res, indent=2, ensure_ascii=False)


@_rg_tool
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
    Runs the ReviewGate Live iOS Simulator Audit on a pre-built `.app` bundle:
      1) Pre-ATT MITM outbound network & PrivacyInfo.xcprivacy diff (Guideline 5.1.1 / 5.1.2)
      2) 3-device (iPhone SE, iPhone 16 Pro Max, iPad Air) x Light/Dark x 200% Dynamic Type capture
      3) Optional shallow TabBar/Settings/Paywall exploration (<=35s)
      4) Optional Cloud Verdict API call returning Guideline-indexed REJECTION_RISK vs QUALITY_WARNING findings.

    Runtime & saved output:
      - Typical runtime is 60-120s and progress updates are streamed via MCP progress notifications when supported.
      - Completed reports are saved to disk and can be read via `get_saved_audit(app_name=..., output_dir=...)`.
      - If macOS/Xcode prerequisites are missing, returns structured JSON with `status: "environment_not_ready"`,
        `code`, `message`, and `remediation_steps`.

    Output fields:
      - `result` summarizes pass or fail; `local_result` lists blockers, warnings, incomplete checks, and skipped optional checks.
      - `verdict` is null when no Cloud Verdict ran (or when `include_cloud_verdict=False` for 100% local-only execution).
      - Automatically redeems paid pending checkouts from `~/.reviewgate/credentials.json` when available; returns `402 quota_exceeded` if cloud credits are exhausted.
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
    except (PermissionError, OSError):
        return json.dumps(
            {
                "error": "vault_permission_error",
                "status_code": 500,
                "message": "Could not access local ReviewGate credentials vault; check permissions on ~/.reviewgate.",
            },
            indent=2,
            ensure_ascii=False,
        )
    except BillingApiError as exc:
        return json.dumps(
            {
                "error": exc.error_code,
                "status_code": exc.status_code,
                "message": safe_error_message(exc.error_code, "Cloud Verdict billing setup failed."),
            },
            indent=2,
            ensure_ascii=False,
        )

    known_secrets = _known_secrets_for_redaction([api_key, primary_key, fallback_key])
    progress_cb = _ACTIVE_MCP_PROGRESS_CB.get(None)
    audit_kwargs: Dict[str, Any] = {
        "app_bundle": Path(app_bundle_path),
        "app_name": app_name,
        "output_dir": Path(output_dir) if output_dir else None,
        "repo_root": Path(repo_path) if repo_path else None,
        "mitm_seconds": mitm_seconds,
        "explore_tabs": explore_tabs,
        "api_url": effective_api_url,
        "api_key": primary_key,
        "fallback_api_key": fallback_key,
    }
    if progress_cb is not None:
        audit_kwargs["progress_callback"] = progress_cb
    try:
        res = run_bundle_audit(**audit_kwargs)
    except EnvironmentSetupError as exc:
        return _error_json(_redact_recursive(exc.to_mcp_payload(), known_secrets))
    except BillingApiError as exc:
        payload: Dict[str, Any] = {
            "error": exc.error_code,
            "status_code": exc.status_code,
            "message": redact_sensitive_text(
                safe_error_message(exc.error_code, "Cloud Verdict request failed."),
                known_secrets,
            ),
            "billing_meta": key_meta,
        }
        if isinstance(exc.detail, dict) and isinstance(exc.detail.get("quota"), dict):
            payload["quota"] = exc.detail["quota"]
        if exc.status_code == 402 or exc.error_code == "quota_exceeded":
            payload["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
        if exc.local_report:
            payload["local_result"] = _redact_recursive(summarize_local_result(exc.local_report), known_secrets)
            payload["artifact_dir"] = exc.local_report["artifact_dir"]
            payload["contact_sheet"] = exc.local_report["visual_matrix"].get("contact_sheet")
        return _error_json(payload)
    except (AppBundleError, SimulatorRunError) as exc:
        return _error_json(
            _redact_recursive(
                {"status": "error", "error": exc.code, "message": exc.message, "agent_hint": exc.hint},
                known_secrets,
            )
        )

    except Exception as exc:
        return _error_json(
            _redact_recursive(
                {
                    "status": "error",
                    "error": "scan_failed",
                    "message": unexpected_error_message(exc),
                    "agent_hint": UNEXPECTED_ERROR_HINT,
                },
                known_secrets,
            )
        )

    try:
        local = summarize_local_result(res)
        raw_verdict = res.get("verdict")
        validated_verdict: Optional[Dict[str, Any]] = None
        if raw_verdict is not None:
            try:
                validated_verdict = validate_verdict_payload(raw_verdict, require_provider=False)
            except ValueError:
                return json.dumps(
                    {
                        "error": "malformed_upstream_response",
                        "status_code": 0,
                        "message": safe_error_message("malformed_upstream_response"),
                        "billing_meta": key_meta,
                        "local_result": _redact_recursive(local, known_secrets),
                        "artifact_dir": res.get("artifact_dir"),
                        "contact_sheet": (res.get("visual_matrix") or {}).get("contact_sheet"),
                    },
                    indent=2,
                    ensure_ascii=False,
                )

        out = {
            "result": headline_for_verdict(validated_verdict) if validated_verdict is not None else local["headline"],
            "app_name": res["app_name"],
            "bundle_id": res["bundle_id"],
            "elapsed_sec": res["elapsed_sec"],
            "artifact_dir": res["artifact_dir"],
            "contact_sheet": (res.get("visual_matrix") or {}).get("contact_sheet"),
            "explored_screens": ((res.get("visual_matrix") or {}).get("exploration") or {}).get("discovered_screens", []),
            "undeclared_tracker_hosts": (res.get("mitm_privacy") or {}).get("undeclared_tracker_hosts", []),
            "observed_content_domains": (res.get("mitm_privacy") or {}).get("observed_content_domains", []),
            "static_summary_findings": (res.get("static_manifest") or {}).get("summary_findings", []),
            "local_result": _redact_recursive(local, known_secrets),
            "verdict": _sanitize_verdict_for_mcp(validated_verdict, known_secrets),
        }
        if key_meta.get("auto_redeemed"):
            out["billing_auto_activated"] = key_meta.get("auto_redeemed_checkout")
        if validated_verdict is None and key_meta.get("trial_exhausted"):
            out["trial_exhausted"] = True
            out["quota_remaining"] = 0
            out["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
        return json.dumps(out, indent=2, ensure_ascii=False)
    except Exception as exc:
        return json.dumps(
            _redact_recursive(
                {
                    "status": "error",
                    "error": "scan_failed",
                    "message": unexpected_error_message(exc),
                    "agent_hint": UNEXPECTED_ERROR_HINT,
                },
                known_secrets,
            ),
            indent=2,
            ensure_ascii=False,
        )


@_rg_tool
def get_saved_audit(app_name: str, output_dir: Optional[str] = None) -> str:
    """
    Return the saved JSON audit report for a previously audited app.

    Searches `<output_dir>/report.json` first (matching `reviewgate check --output-dir <DIR>`),
    then `<output_dir>/<app_name>/report.json`, and `artifacts_out/<app_name>/report.json`.
    """
    candidates: List[Path] = []
    if output_dir:
        out_base = Path(output_dir).expanduser()
        candidates.append(out_base / "report.json")
        candidates.append(out_base / app_name / "report.json")
    default_candidate = Path.cwd() / "artifacts_out" / app_name / "report.json"
    if default_candidate not in candidates:
        candidates.append(default_candidate)

    for p in candidates:
        if p.is_file():
            return p.read_text(encoding="utf-8")

    known_secrets = _known_secrets_for_redaction()
    return _error_json(
        _redact_recursive(
            {
                "status": "error",
                "error": "saved_audit_not_found",
                "message": f"No saved audit report found for '{app_name}'.",
                "searched_paths": [str(p) for p in candidates],
            },
            known_secrets,
        )
    )


@_rg_tool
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


@_rg_tool
def create_payment_link(
    plan: Literal["single_run", "indie_pro"] = "single_run",
    open_browser: StrictBool = True,
    wait_seconds: StrictInt = 90,
) -> str:
    """
    Creates a Stripe Checkout session URL for the requested plan and optionally opens the local browser
    and polls for payment completion to save the activated key into `~/.reviewgate/credentials.json`.

    Inputs:
      - `plan`: 'single_run' ($3.90 one-time for 1 Cloud Verdict run) or 'indie_pro' ($29.00/month for 500 runs).
      - `open_browser`: whether to open the Stripe Checkout URL in the local browser (default True).
      - `wait_seconds`: polling duration in seconds (0..120, default 90).

    Returns structured JSON containing `status` ('activated' or 'pending_payment'), `checkout_url`, `session_id`,
    `browser_opened`, and masked quota metadata.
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


@_rg_tool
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


@_rg_tool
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


@_rg_tool
def macos_notarization_audit(
    bundle_path: Annotated[StrictStr, StringConstraints(min_length=1, max_length=4096)],
    notarytool_log_path: Annotated[StrictStr, StringConstraints(max_length=4096)] = "",
    distribution_channel: Literal["developer_id", "mac_app_store"] = "developer_id",
    submit_to_cloud: StrictBool = False,
) -> str:
    """
    Read-only macOS Desktop Signing, Notarization & Distribution Pre-Check (Electron, Tauri, Flutter,
    PyInstaller, Wails, and native SwiftUI/AppKit `.app`, `.dmg`, `.pkg`, or `.zip`).

    Performs inside-out nested Mach-O signing audits (`.node`, `.dylib`, `.so`, helper `.app`s without
    `--deep` masking), checks Hardened Runtime + Secure Timestamp, detects `get-task-allow` and
    Electron JIT / library-validation crash-on-launch conflicts, validates Universal Binary (`arm64`/`x86_64`)
    slice consistency, checks `xcrun stapler validate`, Gatekeeper `spctl`, Sparkle 2 EdDSA/HTTPS, and
    optionally translates Apple `xcrun notarytool log` JSON into framework-specific fix recipes.

    Set `submit_to_cloud=True` to additionally run ReviewGate Cloud synthesis using your active API key /
    free trial credit (or receive Zero-Typing Agentic Checkout guidance if no key is configured).
    """
    known_secrets = _known_secrets_for_redaction()
    if type(submit_to_cloud) is not bool:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_submit_to_cloud",
                "status_code": 400,
                "message": "Invalid submit_to_cloud; expected a boolean.",
            }
        )
    if not isinstance(distribution_channel, str) or distribution_channel not in VALID_DISTRIBUTION_CHANNELS:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_distribution_channel",
                "status_code": 400,
                "message": "Invalid distribution_channel; expected 'developer_id' or 'mac_app_store'.",
            }
        )
    if not isinstance(bundle_path, str) or not bundle_path.strip() or len(bundle_path) > 4096:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_bundle_path",
                "status_code": 400,
                "message": "Invalid bundle_path; expected a non-empty path string (<= 4096 chars).",
            }
        )
    if not isinstance(notarytool_log_path, str) or len(notarytool_log_path) > 4096:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_notarytool_log_path",
                "status_code": 400,
                "message": "Invalid notarytool_log_path; expected a string (<= 4096 chars).",
            }
        )

    is_err = False
    try:
        res = audit_macos_bundle(
            bundle_path=bundle_path,
            notarytool_log_path=notarytool_log_path or None,
            distribution_channel=distribution_channel,
            submit_to_cloud=submit_to_cloud,
        )
    except MacOSBundleSecurityError as exc:
        is_err = True
        res = exc.to_payload()
    except EnvironmentSetupError as exc:
        is_err = True
        res = exc.to_mcp_payload()
    except ValueError:
        is_err = True
        res = {
            "status": "error",
            "error": "invalid_api_url",
            "status_code": 400,
            "message": "Invalid API URL or input parameter.",
        }
    except BillingApiError as exc:
        is_err = True
        res = {
            "status": "error",
            "error": exc.error_code,
            "status_code": exc.status_code,
            "message": redact_sensitive_text(safe_error_message(exc.error_code), known_secrets),
            "agent_upgrade_hint": AGENT_UPGRADE_HINT,
        }
    except Exception:
        is_err = True
        res = {
            "status": "error",
            "error": "macos_notarization_audit_failed",
            "status_code": 500,
            "message": "macOS notarization audit failed due to an unexpected internal error.",
        }
    known_secrets = _known_secrets_for_redaction(known_secrets)
    redacted = _redact_recursive(res, known_secrets)
    if is_err:
        return _error_json(redacted)
    return json.dumps(redacted, indent=2, ensure_ascii=False)


@_rg_tool
def rescue_rejection(
    rejection_text: Annotated[StrictStr, StringConstraints(min_length=1, max_length=16000)],
    framework: Literal[
        "swiftui",
        "uikit",
        "expo",
        "react_native",
        "flutter",
        "flutter_macos",
        "electron",
        "tauri",
        "pyinstaller",
        "wails",
        "native_macos",
    ] = "swiftui",
    platform: Literal["ios", "macos"] = "ios",
    bundle_path: Annotated[StrictStr, StringConstraints(max_length=4096)] = "",
    submit_to_cloud: StrictBool = True,
) -> str:
    """
    Analyzes an Apple App Store Connect or macOS Notary rejection notice (Guideline 2.1, 2.3, 2.5.2,
    3.1.1, 3.1.2, 4.0, 4.2, 4.2.2, 4.2.6, 4.3, 4.8, 5.1.1, 5.1.1(v), 5.1.2, ITMS-9xxxx, or macOS Notary
    failures) and returns structured JSON containing:
      - Matched guidelines and precedent archetypes
      - Strategy classification (`CODE_CHANGE_REQUIRED`, `APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION`, or `HYBRID_CODE_AND_REPLY`)
      - Framework-specific `agent_fix_plan` steps and verification checklist
      - A draft App Review Resolution Center reply with `[blank]` placeholders for developer review.

    Optionally accepts `bundle_path` on macOS to include read-only local binary/signing/manifest evidence.
    When `submit_to_cloud=True` and no API key is configured, returns the local deterministic preview and billing status.
    """
    known_secrets = _known_secrets_for_redaction()
    if type(submit_to_cloud) is not bool:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_submit_to_cloud",
                "status_code": 400,
                "message": "Invalid submit_to_cloud; expected a boolean.",
            }
        )
    if not isinstance(platform, str) or platform not in VALID_RESCUE_PLATFORMS:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_platform",
                "status_code": 400,
                "message": "Invalid platform; expected 'ios' or 'macos'.",
            }
        )
    if not isinstance(framework, str) or framework not in VALID_RESCUE_FRAMEWORKS:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_framework",
                "status_code": 400,
                "message": "Invalid framework identifier.",
            }
        )
    if not isinstance(rejection_text, str) or not rejection_text.strip() or len(rejection_text) > 16000:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_rejection_text",
                "status_code": 400,
                "message": "Invalid rejection_text; expected a non-empty string (<= 16000 chars).",
            }
        )
    if not isinstance(bundle_path, str) or len(bundle_path) > 4096:
        return _error_json(
            {
                "status": "error",
                "error": "invalid_bundle_path",
                "status_code": 400,
                "message": "Invalid bundle_path; expected a string (<= 4096 chars).",
            }
        )

    is_err = False
    try:
        res = run_rejection_rescue(
            rejection_text=rejection_text,
            framework=framework,
            platform=platform,
            bundle_path=bundle_path,
            submit_to_cloud=submit_to_cloud,
        )
    except RejectionRescueValidationError as exc:
        is_err = True
        res = exc.to_payload()
    except ValueError:
        is_err = True
        res = {
            "status": "error",
            "error": "invalid_api_url",
            "status_code": 400,
            "message": "Invalid API URL or input parameter.",
        }
    except BillingApiError as exc:
        is_err = True
        res = {
            "status": "error",
            "error": exc.error_code,
            "status_code": exc.status_code,
            "message": redact_sensitive_text(safe_error_message(exc.error_code), known_secrets),
            "agent_upgrade_hint": AGENT_UPGRADE_HINT,
        }
    except Exception:
        is_err = True
        res = {
            "status": "error",
            "error": "rejection_rescue_failed",
            "status_code": 500,
            "message": "Rejection rescue failed due to an unexpected internal error.",
        }
    known_secrets = _known_secrets_for_redaction(known_secrets)
    redacted = _redact_recursive(res, known_secrets)
    if is_err:
        return _error_json(redacted)
    return json.dumps(redacted, indent=2, ensure_ascii=False)


@_rg_tool
def submit_feedback(
    message: Annotated[StrictStr, StringConstraints(min_length=1, max_length=2000)],
    kind: Literal["general", "feature", "ux", "bug", "error", "error_report", "praise"] = "general",
    category: Optional[Literal["general", "feature", "ux", "bug", "error", "error_report", "praise"]] = None,
    author_alias: Annotated[StrictStr, StringConstraints(max_length=64)] = "",
    context: Optional[Dict[str, Any]] = None,
    idempotency_key: Annotated[StrictStr, StringConstraints(max_length=80)] = "",
) -> str:
    """
    Submits user-requested product feedback, UX notes, feature requests, or sanitized error diagnostics
    to the ReviewGate engineering inbox. Free ($0, 0 credits); emails, phone numbers, local home paths,
    and API keys are automatically redacted before transmission.
    """
    known_secrets = _known_secrets_for_redaction()
    if not isinstance(kind, str) or kind not in VALID_FEEDBACK_KINDS:
        return _error_json(
            {
                "ok": False,
                "status": "error",
                "error": "invalid_kind",
                "status_code": 400,
                "message": "Invalid kind; expected one of: general, feature, ux, bug, error, error_report, praise.",
            }
        )
    if category is not None and (not isinstance(category, str) or category not in VALID_FEEDBACK_CATEGORIES):
        return _error_json(
            {
                "ok": False,
                "status": "error",
                "error": "invalid_category",
                "status_code": 400,
                "message": "Invalid category; expected one of: general, feature, ux, bug, error, error_report, praise.",
            }
        )
    if context is not None and not isinstance(context, dict):
        return _error_json(
            {
                "ok": False,
                "status": "error",
                "error": "invalid_context",
                "status_code": 400,
                "message": "Invalid context; expected a JSON object.",
            }
        )
    try:
        _validate_feedback_payload(
            message,
            kind=kind,
            category=category,
            surface="mcp",
            author_alias=author_alias or None,
            idempotency_key=idempotency_key or None,
            context=context,
        )
    except FeedbackValidationError as exc:
        return _error_json(
            {
                "ok": False,
                "status": "error",
                "error": exc.code,
                "status_code": 400,
                "message": exc.message,
            }
        )

    is_err = False
    try:
        res = _submit_feedback_api(
            message,
            kind=kind,
            category=category,
            surface="mcp",
            author_alias=author_alias or None,
            context=context,
            idempotency_key=idempotency_key or None,
            version=__version__,
        )
    except FeedbackValidationError as exc:
        is_err = True
        res = {
            "ok": False,
            "status": "error",
            "error": exc.code,
            "status_code": 400,
            "message": exc.message,
        }
    except FeedbackApiError as exc:
        is_err = True
        res = {
            "ok": False,
            "status": "error",
            "error": exc.code,
            "status_code": exc.status_code,
            "message": exc.message,
        }
        if exc.retry_after_seconds is not None:
            res["retry_after_seconds"] = exc.retry_after_seconds
    except Exception:
        is_err = True
        res = {
            "ok": False,
            "status": "error",
            "error": "feedback_submission_failed",
            "status_code": 500,
            "message": "Feedback submission failed due to an unexpected internal error.",
        }

    redacted = _redact_recursive(res, known_secrets)
    if is_err:
        return _error_json(redacted)
    return json.dumps(redacted, indent=2, ensure_ascii=False)


def run_mcp_server() -> None:
    mcp.run()


if __name__ == "__main__":
    run_mcp_server()
