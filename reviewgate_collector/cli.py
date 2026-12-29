"""ReviewGate CLI (`reviewgate doctor`, `reviewgate check`, `reviewgate check-mac`, `reviewgate rescue`, `reviewgate billing ...`, `reviewgate mcp`, `reviewgate build-hook`)."""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Sequence, Tuple

from . import DEFAULT_REVIEWGATE_API_URL, __version__
from .billing_client import (
    DEFAULT_POLL_INTERVAL_SECONDS,
    BillingApiError,
    _collect_vault_secrets,
    _compute_trusted_auto_open_origins,
    _get_in_flight_secrets,
    _resolve_target_issuer,
    _validate_wait_seconds,
    claim_trial_key,
    create_agent_payment_link,
    format_quota_summary,
    get_billing_status,
    open_checkout_url_safely,
    read_vault,
    redact_sensitive_payload,
    redact_sensitive_text,
    redeem_pending_checkouts,
    resolve_api_key_for_verdict,
    safe_error_message,
    set_api_key_in_vault,
)
from .environment_doctor import EnvironmentSetupError, inspect_environment
from .feedback_client import (
    VALID_FEEDBACK_KINDS,
    FeedbackApiError,
    FeedbackValidationError,
    submit_feedback as _submit_feedback,
)
from .macos_notarization import (
    VALID_DISTRIBUTION_CHANNELS,
    MacOSBundleSecurityError,
    _read_regular_file_bounded_nofollow,
    _validate_user_path_syntax,
    audit_macos_bundle,
)
from .local_result import EXIT_CODES, headline_for_verdict, summarize_local_result, validate_verdict_payload
from .proxy_hook.builder import ensure_proxy_hook_dylib
from .rejection_rescue import (
    VALID_RESCUE_FRAMEWORKS,
    VALID_RESCUE_PLATFORMS,
    RejectionRescueValidationError,
    _is_safe_tailored_reply_draft,
    run_rejection_rescue,
    submit_rescue_to_cloud,
)
from .simulator_runner import (
    UNEXPECTED_ERROR_HINT,
    AppBundleError,
    SimulatorRunError,
    run_bundle_audit,
    submit_to_verdict_api,
    unexpected_error_message,
)


def _print_environment_setup_error(exc: EnvironmentSetupError) -> None:
    payload = redact_sensitive_payload(exc.to_mcp_payload(), _cli_known_secrets())
    print(f"\n[ReviewGate Environment Not Ready ({payload.get('code', 'setup_error')})]: {payload.get('message', '')}", file=sys.stderr)
    steps = payload.get("remediation_steps") or []
    if steps:
        print("\nRemediation steps:", file=sys.stderr)
        for idx, step in enumerate(steps, start=1):
            print(f"  {idx}. {step.get('summary')}", file=sys.stderr)
            if step.get("command"):
                print(f"     Command: {step['command']}", file=sys.stderr)


def _cmd_doctor(args: argparse.Namespace) -> int:
    report = inspect_environment(create_missing_devices=bool(args.create_missing_devices))
    report = redact_sensitive_payload(report, _cli_known_secrets())
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        plat = report["platform"]
        xc = report["xcode"]
        sim = report["ios_simulator"]
        macho = report["macho_tools"]
        mitm = report["mitm_proxy"]

        print("=== ReviewGate Environment Doctor ===")
        print(f"[{'OK' if plat['is_macos'] else 'FAIL'}] Platform: {plat['os']} ({plat['arch']})")
        if xc["installed"]:
            print(f"[OK] Xcode: {xc['developer_dir']}")
            if xc.get("xcode_select_dir") and xc["xcode_select_dir"] != xc["developer_dir"]:
                print(f"     (auto-detected full Xcode; active xcode-select is {xc['xcode_select_dir']})")
            elif xc.get("xcode_select_status") in ("untrusted_or_invalid", "unavailable"):
                print(f"     (auto-detected full Xcode; xcode-select status: {xc['xcode_select_status']})")
        else:
            clt_note = " (Command Line Tools only)" if xc.get("command_line_tools_only") else ""
            print(f"[FAIL] Xcode: not found{clt_note}")

        runtimes = sim.get("available_runtimes") or []
        if runtimes:
            rt_names = ", ".join(rt.get("name") or rt.get("identifier") or "iOS" for rt in runtimes)
            print(f"[OK] iOS Simulator Runtimes: {rt_names}")
        else:
            print("[FAIL] iOS Simulator Runtimes: none installed")

        sel = sim.get("selected_devices") or {}
        for slot in ("iphone_small", "iphone_large", "ipad"):
            dev = sel.get(slot)
            if isinstance(dev, dict) and dev.get("name"):
                print(f"[OK] Simulator ({slot}): {dev['name']} [{dev.get('udid', '')}]")
            else:
                print(f"[FAIL] Simulator ({slot}): missing")

        if sim.get("created_devices"):
            print("[OK] Created missing simulator device(s):")
            for cdev in sim["created_devices"]:
                print(f"     - {cdev['slot']}: {cdev['name']} [{cdev.get('udid', '')}]")

        if sim.get("error_code"):
            print(f"[FAIL] Simulator Diagnostic Error: {sim['error_code']}")
        if sim.get("provisioning_errors"):
            for perr in sim["provisioning_errors"]:
                print(f"[FAIL] Simulator Provisioning ({perr.get('slot')}): {perr.get('code')}")

        macho_ok = report["ready_for_static_macho_audit"]
        macho_status = ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in macho.items())
        print(f"[{'OK' if macho_ok else 'FAIL'}] Mach-O Tools: {macho_status}")

        mac_sign = report.get("macos_signing_tools") or {}
        if mac_sign:
            mac_sign_ok = all(mac_sign.values())
            mac_sign_status = ", ".join(f"{k}={'yes' if v else 'no'}" for k, v in mac_sign.items())
            print(f"[{'OK' if mac_sign_ok else 'OPTIONAL'}] macOS Signing Tools: {mac_sign_status}")

        mitm_tag = "OK" if mitm.get("mitmdump_installed") else "OPTIONAL"
        print(f"[{mitm_tag}] mitmdump: {'installed' if mitm.get('mitmdump_installed') else 'not installed'} ({mitm.get('note')})")

        print(
            f"\nReady for live_simulator_audit: {'YES' if report['ready_for_live_simulator_audit'] else 'NO'} | "
            f"Ready for static Mach-O audit: {'YES' if report['ready_for_static_macho_audit'] else 'NO'}"
        )

        steps = report.get("remediation_steps") or []
        if steps:
            print("\nRemediation steps:")
            for idx, step in enumerate(steps, start=1):
                print(f"  {idx}. [{step.get('code')}] {step.get('summary')}")
                if step.get("command"):
                    print(f"     Command: {step['command']}")

    return 0 if report["ready_for_live_simulator_audit"] else 1


_RAW_LUMA_MATH_RE = re.compile(r"\s*\(body std_luma=[^)]*\)")
_GUIDELINE_PREFIX_RE = re.compile(r"^guideline\s+", re.IGNORECASE)
_EXPLORATION_STATUS_LABELS = {
    "no_verifiable_transitions": "no extra tabs found",
    "disabled": "tab exploration disabled",
    "completed": "explored",
}


def _format_guideline_tag(raw_guideline: Any) -> str:
    clean = _GUIDELINE_PREFIX_RE.sub("", str(raw_guideline or "").strip())
    return f"Guideline {clean}" if clean else "Guideline"


def _humanize_local_finding(text: Any) -> str:
    out = _RAW_LUMA_MATH_RE.sub("", str(text or ""))
    out = out.replace("Blank or near-solid screen detected", "Completely blank or near-solid screen detected")
    return out


def _humanize_exploration_status(status: Any) -> str:
    key = str(status or "disabled").strip()
    return _EXPLORATION_STATUS_LABELS.get(key, key.replace("_", " "))


def _print_local_result(local: dict) -> None:
    for title, items in (
        ("Fix before you submit", local["blockers"]),
        ("Worth a look", local["warnings"]),
        ("Didn't finish", local["incomplete_checks"]),
        ("Skipped (optional)", local["skipped_optional_checks"]),
    ):
        if items:
            print(f"\n{title}:")
            for item in items:
                print(f"  - {_humanize_local_finding(item)}")


def _print_check_error(args: argparse.Namespace, code: str, message: str, hint: str = "") -> None:
    known = _cli_known_secrets()
    message, hint = redact_sensitive_text(message, known), redact_sensitive_text(hint, known)
    if args.json:
        print(json.dumps({"status": "error", "error": code, "message": message, "hint": hint}, indent=2, ensure_ascii=False))
        return
    print(f"\n[ReviewGate Error ({code})]: {message}", file=sys.stderr)
    if hint:
        print(f"\n{hint}", file=sys.stderr)


def _prompt_or_select_upgrade_plan(explicit_plan: Optional[str], *, is_json: bool) -> Optional[str]:
    """Select an upgrade plan from `--auto-upgrade` or an interactive TTY prompt (Zero-Blind-Block in CI)."""
    if explicit_plan in ("single_run", "indie_pro"):
        return explicit_plan
    if is_json or os.environ.get("CI"):
        return None
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        return None
    print(
        "\nCloud credits are exhausted (0 remaining). Upgrade now and auto-resume in this turn (zero copy-paste)?\n"
        "  [1] Single-Run ($3.90 one-time, 1 Cloud Credit)\n"
        "  [2] Indie Pro ($29/mo, 500 monthly Cloud Credits)\n"
        "  [n] Skip (keep local results only)",
        file=sys.stderr,
        flush=True,
    )
    try:
        sys.stderr.write("Select [1/2/n]: ")
        sys.stderr.flush()
        choice = sys.stdin.readline().strip().lower()
    except (EOFError, KeyboardInterrupt, OSError):
        return None
    if choice in ("1", "single", "single_run"):
        return "single_run"
    if choice in ("2", "pro", "indie", "indie_pro"):
        return "indie_pro"
    return None


def _run_same_turn_checkout_and_activate(
    plan: str,
    *,
    api_url: Optional[str],
    open_browser: bool,
    wait_seconds: int,
    explicit_wait: bool,
    is_json: bool,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Create a nonce-bound Stripe Checkout session, open browser if requested, poll & save paid key (0600).

    Returns `(activated_dict, pending_checkout_dict)`:
      - Always writes the clickable `checkout_url` to stderr (even in `--json` mode, keeping stdout pure JSON).
      - Enforces the Zero-Blind-Block rule: when `browser_opened is False` and `--upgrade-wait-seconds` was
        NOT explicitly specified (or `wait_seconds == 0`), returns `pending_payment` immediately (<1s) without polling.
    """
    wait_sec = _validate_wait_seconds(wait_seconds)
    res = create_agent_payment_link(
        plan=plan,
        api_url=api_url,
        sandbox=False,
        open_browser=False,
        wait_seconds=0,
    )
    res = redact_sensitive_payload(res, _cli_known_secrets())
    # Always emit actionable checkout_url to stderr (stdout remains 100% pure JSON when --json is set)
    print(f"\n[ReviewGate Upgrade] Plan: {res['plan']} ({res['amount_display']})", file=sys.stderr, flush=True)
    print(f"[ReviewGate Upgrade] Checkout URL: {res['checkout_url']}", file=sys.stderr, flush=True)

    browser_opened = False
    if open_browser:
        try:
            target_origin = _resolve_target_issuer(api_url, read_vault())
        except Exception:
            target_origin = ""
        if target_origin in _compute_trusted_auto_open_origins():
            browser_opened, _reason = open_checkout_url_safely(
                res["checkout_url"],
                expected_session_id=res["session_id"],
            )
            if browser_opened:
                print("[ReviewGate Upgrade] Opened Stripe Checkout in your browser...", file=sys.stderr, flush=True)

    pending_info = {
        "status": "pending_payment",
        "browser_opened": browser_opened,
        "plan": res["plan"],
        "amount_display": res["amount_display"],
        "checkout_url": res["checkout_url"],
        "session_id": res["session_id"],
    }

    # Zero-Blind-Block: only poll when browser actually opened OR caller explicitly requested --upgrade-wait-seconds > 0
    should_poll = wait_sec > 0 and (browser_opened or explicit_wait)
    if not should_poll:
        print(
            "[ReviewGate Upgrade] Browser did not open (or wait=0); skipping poll. Complete payment at Checkout URL above, "
            "then run `reviewgate billing activate --wait 60` or `--resume-from <artifact_dir>`.",
            file=sys.stderr,
            flush=True,
        )
        return None, pending_info

    print(
        f"[ReviewGate Upgrade] Waiting up to {wait_sec}s for payment confirmation to auto-resume...",
        file=sys.stderr,
        flush=True,
    )
    act = redeem_pending_checkouts(
        session_id=res["session_id"],
        wait_seconds=wait_sec,
        poll_interval=DEFAULT_POLL_INTERVAL_SECONDS,
        api_url=api_url,
    )
    act = redact_sensitive_payload(act, _cli_known_secrets())
    if act.get("status") == "activated":
        if not is_json:
            print(
                f"[ReviewGate Upgrade] Payment confirmed! Activated {act.get('tier', plan)} key "
                f"({act.get('key_preview', '****')}, quota={act.get('quota_remaining')}/{act.get('quota_limit')}) "
                "into ~/.reviewgate/credentials.json — resuming automatically...",
                file=sys.stderr,
                flush=True,
            )
        return act, None
    pending_info["status"] = str(act.get("status") or "pending_payment")
    print(
        f"[ReviewGate Upgrade] Status: {pending_info['status']} — once payment completes, run "
        "`reviewgate billing activate --wait 60` or resume with `--resume-from <artifact_dir>`.",
        file=sys.stderr,
        flush=True,
    )
    return None, pending_info


def _key_for_activated_session(session_id: Optional[str]) -> Optional[str]:
    if not session_id:
        return None
    try:
        vault = read_vault()
        for rec in vault.get("keys") or []:
            if isinstance(rec, dict) and rec.get("session_id") == session_id and isinstance(rec.get("api_key"), str):
                return rec["api_key"]
    except Exception:
        pass
    return None


def _load_saved_local_report(resume_path: str) -> Dict[str, Any]:
    p = Path(resume_path).expanduser().resolve()
    report_file = p / "report.json" if p.is_dir() else p
    if not report_file.is_file():
        raise AppBundleError(
            "saved_report_not_found",
            f"No saved report.json found at {report_file}.",
            "Pass the artifact directory printed by `reviewgate check` (e.g. --resume-from ./artifacts_out/MyApp).",
        )
    try:
        loaded = json.loads(report_file.read_text(encoding="utf-8"))
    except Exception as exc:
        raise AppBundleError("invalid_saved_report", f"Could not parse {report_file}: {exc}") from exc
    if not isinstance(loaded, dict) or not loaded.get("bundle_id") or not loaded.get("visual_matrix"):
        raise AppBundleError("invalid_saved_report", f"{report_file} is not a valid ReviewGate local audit report.")
    loaded.setdefault("artifact_dir", str(report_file.parent))
    return loaded


def _cmd_check(args: argparse.Namespace) -> int:
    include_cloud = False if args.local_only else None
    resume_from = getattr(args, "resume_from", None)
    auto_upgrade_plan = getattr(args, "auto_upgrade", None)
    upgrade_open_browser = bool(getattr(args, "open_browser", True))
    raw_upgrade_wait = getattr(args, "upgrade_wait_seconds", None)
    upgrade_wait_seconds = 90 if raw_upgrade_wait is None else int(raw_upgrade_wait)
    explicit_upgrade_wait = bool(getattr(args, "_upgrade_wait_explicit", False))

    if not resume_from and not args.app_bundle:
        _print_check_error(
            args,
            "missing_app_bundle",
            "Provide an iOS Simulator .app bundle path or --resume-from <artifact_dir>.",
        )
        return 2

    try:
        primary_key, fallback_key, effective_api_url, key_meta = resolve_api_key_for_verdict(
            explicit_api_key=args.api_key,
            explicit_api_url=args.api_url,
            include_cloud_verdict=include_cloud,
        )
    except (ValueError, BillingApiError, PermissionError, OSError) as exc:
        _print_check_error(args, *_cli_safe_error(exc))
        return 4
    if key_meta.get("auto_redeemed") and not args.json:
        info = key_meta.get("auto_redeemed_checkout") or {}
        print(
            f"[ReviewGate] Automatically activated paid {info.get('plan', 'paid')} key "
            f"({info.get('key_preview', '****')}) from ~/.reviewgate/credentials.json"
        )

    if (
        key_meta.get("trial_exhausted")
        and not args.local_only
        and not args.api_key
        and not args.json
    ):
        print(
            "Note: Free trial cloud credits are exhausted (0 of 3 remaining) — running free local checks only. "
            "Pass '--local-only' to silence this notice, or run 'reviewgate billing checkout' for Cloud Verdict.",
            file=sys.stderr,
            flush=True,
        )

    def _stderr_progress(step: int, total: int, message: str) -> None:
        print(f"[{step}/{total}] {message}", file=sys.stderr, flush=True)

    def _resume_cloud_verdict_in_place(
        local_report: Dict[str, Any], chosen_plan: str
    ) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
        act, pending = _run_same_turn_checkout_and_activate(
            chosen_plan,
            api_url=args.api_url,
            open_browser=upgrade_open_browser,
            wait_seconds=upgrade_wait_seconds,
            explicit_wait=explicit_upgrade_wait,
            is_json=bool(args.json),
        )
        if not act:
            return None, pending
        new_primary, new_fallback, new_api_url, _new_meta = resolve_api_key_for_verdict(
            explicit_api_key=_key_for_activated_session(act.get("session_id")),
            explicit_api_url=args.api_url,
            include_cloud_verdict=True,
            auto_redeem=False,
        )
        if not new_primary or not new_api_url:
            err = BillingApiError(
                "Paid key was activated, but no usable Cloud Verdict key could be resolved from the local vault.",
                status_code=500,
                error_code="vault_resolution_failed",
                detail={"error": "vault_resolution_failed"},
            )
            err.local_report = local_report
            setattr(err, "_post_payment_failed", True)
            setattr(err, "_activated_info", act)
            raise err
        try:
            resumed_verdict = submit_to_verdict_api(
                api_url=new_api_url,
                report=local_report,
                api_key=new_primary,
                fallback_api_key=new_fallback,
                provider_override=args.provider,
            )
        except BillingApiError as post_exc:
            post_exc.local_report = local_report
            setattr(post_exc, "_post_payment_failed", True)
            setattr(post_exc, "_activated_info", act)
            raise
        local_report["verdict"] = resumed_verdict
        local_report["billing_auto_activated"] = {
            "session_id": act.get("session_id"),
            "plan": act.get("plan"),
            "tier": act.get("tier"),
            "key_preview": act.get("key_preview"),
        }
        art_dir = local_report.get("artifact_dir")
        if art_dir:
            try:
                Path(str(art_dir)).joinpath("report.json").write_text(
                    json.dumps(local_report, indent=2, ensure_ascii=False),
                    encoding="utf-8",
                )
            except OSError:
                pass
        return local_report, None

    try:
        if resume_from:
            report = _load_saved_local_report(resume_from)
            if not args.local_only:
                if primary_key and effective_api_url:
                    try:
                        report["verdict"] = submit_to_verdict_api(
                            api_url=effective_api_url,
                            report=report,
                            api_key=primary_key,
                            fallback_api_key=fallback_key,
                            provider_override=args.provider,
                        )
                        art_dir = report.get("artifact_dir")
                        if art_dir:
                            Path(str(art_dir)).joinpath("report.json").write_text(
                                json.dumps(report, indent=2, ensure_ascii=False),
                                encoding="utf-8",
                            )
                    except BillingApiError as exc:
                        exc.local_report = report
                        raise
                elif key_meta.get("trial_exhausted"):
                    err = BillingApiError(
                        safe_error_message("quota_exceeded"),
                        status_code=402,
                        error_code="quota_exceeded",
                        detail={"error": "quota_exceeded"},
                    )
                    err.local_report = report
                    raise err
        else:
            report = run_bundle_audit(
                app_bundle=Path(args.app_bundle),
                app_name=args.name,
                output_dir=Path(args.output_dir) if args.output_dir else None,
                repo_root=Path(args.repo) if args.repo else None,
                mitm_seconds=args.mitm_seconds,
                explore_tabs=args.explore_tabs,
                api_url=effective_api_url,
                api_key=primary_key,
                fallback_api_key=fallback_key,
                provider_override=args.provider,
                progress_callback=None if args.json else _stderr_progress,
            )
            # If local vault already knew trial was exhausted (0/3) and user opted into --auto-upgrade
            # (or interactive upgrade), preserve the freshly computed `report` and submit Cloud Verdict directly!
            if report.get("verdict") is None and not args.local_only and key_meta.get("trial_exhausted"):
                chosen_plan = _prompt_or_select_upgrade_plan(auto_upgrade_plan, is_json=bool(args.json))
                if chosen_plan:
                    resumed, pending_checkout = _resume_cloud_verdict_in_place(report, chosen_plan)
                    if resumed is not None:
                        report = resumed
                    elif pending_checkout is not None:
                        report["upgrade_checkout"] = pending_checkout
    except EnvironmentSetupError as exc:
        payload = redact_sensitive_payload(exc.to_mcp_payload(), _cli_known_secrets())
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            _print_environment_setup_error(exc)
        return 3
    except (AppBundleError, SimulatorRunError) as exc:
        _print_check_error(args, exc.code, exc.message, exc.hint)
        return 3 if isinstance(exc, SimulatorRunError) else 1
    except subprocess.TimeoutExpired:
        _print_check_error(
            args,
            "simulator_timeout",
            "The simulator took too long to answer.",
            "Close the Simulator app, run `reviewgate doctor`, then scan again.",
        )
        return 3
    except BillingApiError as exc:
        local_report = exc.local_report
        post_payment_failed = bool(getattr(exc, "_post_payment_failed", False))
        activated_info = getattr(exc, "_activated_info", None)
        pending_checkout: Optional[Dict[str, Any]] = None
        resumed_ok = False

        # Same-turn zero-typing auto-resume preserving ALL pre-402 local simulator findings!
        # Never re-prompt if payment already succeeded and the resumed Cloud Verdict failed.
        if (
            not post_payment_failed
            and (exc.status_code == 402 or exc.error_code == "quota_exceeded")
            and local_report is not None
            and not args.local_only
        ):
            chosen_plan = _prompt_or_select_upgrade_plan(auto_upgrade_plan, is_json=bool(args.json))
            if chosen_plan:
                try:
                    resumed, pending_checkout = _resume_cloud_verdict_in_place(local_report, chosen_plan)
                    if resumed is not None:
                        report = resumed
                        resumed_ok = True
                except (ValueError, BillingApiError) as resume_exc:
                    exc = resume_exc if isinstance(resume_exc, BillingApiError) else BillingApiError(
                        _cli_safe_error(resume_exc)[1], status_code=400, error_code=_cli_safe_error(resume_exc)[0]
                    )
                    exc.local_report = local_report
                    post_payment_failed = bool(getattr(resume_exc, "_post_payment_failed", post_payment_failed))
                    activated_info = getattr(resume_exc, "_activated_info", activated_info)

        if not resumed_ok:
            local = summarize_local_result(local_report) if local_report else None
            if args.json:
                payload = {
                    "error": exc.error_code,
                    "status_code": exc.status_code,
                    "message": str(exc),
                    "detail": exc.detail,
                }
                if local_report and local:
                    payload["local_result"] = local
                    payload["artifact_dir"] = local_report["artifact_dir"]
                if post_payment_failed:
                    payload["post_payment_cloud_error"] = True
                if isinstance(activated_info, dict):
                    payload["billing_auto_activated"] = {
                        "session_id": activated_info.get("session_id"),
                        "plan": activated_info.get("plan"),
                        "tier": activated_info.get("tier"),
                        "key_preview": activated_info.get("key_preview"),
                    }
                if pending_checkout is not None:
                    payload["upgrade_checkout"] = pending_checkout
                print(json.dumps(redact_sensitive_payload(payload, _cli_known_secrets()), indent=2, ensure_ascii=False))
            else:
                if local_report and local:
                    print(f"\n=== ReviewGate Audit: {local_report['app_name']} ({local_report['bundle_id']}) ===")
                    print(f"Artifacts:     {local_report['artifact_dir']}")
                    print("\nThe local scan finished. Only the cloud verdict is missing.", flush=True)
                    _print_local_result(local)
                    print(f"\nLocal result: {local['headline']}", flush=True)
                status = f" (HTTP {exc.status_code})" if exc.status_code else ""
                if post_payment_failed:
                    print(
                        f"\n[ReviewGate Cloud Verdict Error After Payment{status}]: {exc}",
                        file=sys.stderr,
                    )
                    if local_report and local_report.get("artifact_dir"):
                        print(
                            f"Your paid key is saved in ~/.reviewgate/credentials.json. Retry Cloud Verdict without re-running simulators via:\n"
                            f"  reviewgate check --resume-from \"{local_report['artifact_dir']}\"",
                            file=sys.stderr,
                        )
                else:
                    print(f"\n[ReviewGate Cloud Verdict Error{status}]: {exc}", file=sys.stderr)
                    q_line = format_quota_summary(exc.detail.get("quota") if isinstance(exc.detail, dict) else None)
                    if q_line:
                        print(f"Cloud Credits: {q_line}", file=sys.stderr)
                    if exc.error_code == "quota_exceeded" or exc.status_code == 402:
                        art_hint = (
                            f" Then resume without re-running simulators via `reviewgate check --resume-from \"{local_report['artifact_dir']}\"`."
                            if local_report and local_report.get("artifact_dir")
                            else ""
                        )
                        print(
                            "Run `reviewgate billing checkout --plan single_run` (or `--plan indie_pro`) to pay via Stripe / Apple Pay\n"
                            f"and automatically activate your paid key with zero copy-paste.{art_hint}",
                            file=sys.stderr,
                        )
            return 4

    except Exception as exc:
        _print_check_error(args, "scan_failed", unexpected_error_message(exc), UNEXPECTED_ERROR_HINT)
        return 1

    local = summarize_local_result(report)
    report["local_result"] = local

    raw_verdict = report.get("verdict")
    verdict: dict | None = None
    if raw_verdict is not None:
        try:
            verdict = validate_verdict_payload(raw_verdict, require_provider=False)
        except ValueError:
            err_msg = safe_error_message("malformed_upstream_response")
            if args.json:
                print(
                    json.dumps(
                        {
                            "error": "malformed_upstream_response",
                            "status_code": 0,
                            "message": err_msg,
                            "detail": {},
                            "local_result": local,
                            "artifact_dir": report.get("artifact_dir"),
                        },
                        indent=2,
                        ensure_ascii=False,
                    )
                )
            else:
                print(f"\n=== ReviewGate Audit: {report['app_name']} ({report['bundle_id']}) ===")
                print(f"Artifacts:     {report['artifact_dir']}")
                print("\nThe local scan finished. Only the cloud verdict is missing.", flush=True)
                _print_local_result(local)
                print(f"\nLocal result: {local['headline']}", flush=True)
                print(f"\n[ReviewGate Cloud Verdict Error]: {err_msg}", file=sys.stderr)
            return 4

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"\n=== ReviewGate Audit: {report['app_name']} ({report['bundle_id']}) ===")
        print(f"Artifacts:     {report['artifact_dir']}")
        print(f"Contact Sheet: {report['visual_matrix'].get('contact_sheet')}")
        exp = report["visual_matrix"].get("exploration", {})
        print(
            f"Explored UI:   {exp.get('discovered_count', 0)} additional unique screen(s) "
            f"({_humanize_exploration_status(exp.get('status', 'disabled'))})"
        )
        net = report.get("mitm_privacy") or {}
        if str(net.get("network_coverage") or "").upper() == "SKIPPED":
            print("Network Check: Skipped (optional — install mitmproxy for pre-ATT capture)")
        else:
            print(f"MITM Trackers: {net.get('undeclared_tracker_hosts', [])}")
            print(f"Content Hosts: {net.get('observed_content_domains', [])}")

        if verdict is not None:
            print(f"\nVerdict Status: {verdict['overall_status']}")
            print(f"Hard Rejection Risks ({len(verdict['hard_rejection_risks'])}):")
            for r in verdict["hard_rejection_risks"]:
                print(f"  - [{_format_guideline_tag(r['guideline'])}] {r['title']}: {r['evidence']}")
            print(f"Quality Warnings ({len(verdict['quality_warnings'])}):")
            for w in verdict["quality_warnings"]:
                print(f"  - [{_format_guideline_tag(w['guideline'])}] {w['title']}: {w['evidence']}")
            if verdict.get("build_environment_errors"):
                print(f"Build Entitlement Errors ({len(verdict['build_environment_errors'])}):")
                for b in verdict["build_environment_errors"]:
                    print(f"  - [{b['guideline']}] {b['title']}: {b['evidence']}")
            if verdict.get("audit_completeness_errors"):
                print(f"Audit Completeness Errors ({len(verdict['audit_completeness_errors'])}):")
                for c in verdict["audit_completeness_errors"]:
                    print(f"  - [{c['guideline']}] {c['title']}: {c['evidence']}")
            if verdict.get("agent_fix_prompt"):
                print(f"\n--- Agent Fix Prompt ---\n{verdict['agent_fix_prompt']}")
            cloud_has_skip = any(
                w.get("category") == "network_check_skipped" for w in verdict["quality_warnings"]
            )
            if local["skipped_optional_checks"] and not cloud_has_skip:
                print("\nSkipped (optional):")
                for item in local["skipped_optional_checks"]:
                    print(f"  - {item}")
            q_line = format_quota_summary(verdict.get("quota"))
            if q_line:
                print(f"\nCloud Credits: {q_line}")
            print(f"\nResult: {headline_for_verdict(verdict)}")
        else:
            _print_local_result(local)
            print(f"\nResult: {local['headline']}")
            if not args.local_only:
                if key_meta.get("trial_exhausted"):
                    print(
                        "Cloud Verdict skipped (0 of 3 free trial runs remaining; "
                        "upgrade with `reviewgate billing checkout --plan single_run` ($3.90) or `--plan indie_pro` ($29/mo))."
                    )
                else:
                    print(
                        "This covers the local checks. The cloud verdict also reads your screenshots against Apple's guidelines: "
                        "run `reviewgate billing trial` for 3 free runs."
                    )

    if verdict is not None:
        return EXIT_CODES.get(str(verdict.get("overall_status")), 3)
    return local["exit_code"]


def _cli_known_secrets() -> list[str]:
    secrets_list = list(_get_in_flight_secrets())
    try:
        secrets_list.extend(_collect_vault_secrets(read_vault()))
    except Exception:
        pass
    return secrets_list


def _cli_safe_error(exc: Exception) -> tuple[str, str]:
    known = _cli_known_secrets()
    if isinstance(exc, BillingApiError):
        return exc.error_code, redact_sensitive_text(safe_error_message(exc.error_code), known)
    if isinstance(exc, (PermissionError, OSError)):
        return "vault_permission_error", "Could not access local ReviewGate credentials vault; check permissions on ~/.reviewgate."
    err_lower = str(exc).lower()
    if "wait_seconds" in err_lower:
        return "invalid_wait_seconds", "Invalid wait_seconds; expected an integer between 0 and 120."
    if "open_browser" in err_lower:
        return "invalid_open_browser", "Invalid open_browser; expected a boolean."
    if "session_id" in err_lower:
        return "invalid_session_id", safe_error_message("invalid_session_id")
    if "plan" in err_lower:
        return "invalid_plan", safe_error_message("invalid_plan")
    if "api url" in err_lower or "https://" in err_lower:
        return "invalid_api_url", "Invalid API URL; must be an https:// URL (or loopback http:// for local testing)."
    return "billing_error", redact_sensitive_text("Billing command failed due to invalid input or response.", known)


def _cmd_billing_trial(args: argparse.Namespace) -> int:
    try:
        res = claim_trial_key(owner=args.owner, api_url=args.api_url, force=args.force)
    except (ValueError, BillingApiError) as exc:
        err_code, msg = _cli_safe_error(exc)
        if args.json:
            print(json.dumps({"status": "error", "error": err_code, "message": msg}, indent=2))
        else:
            print(f"Error claiming free trial: {msg}", file=sys.stderr)
        return 1

    res = redact_sensitive_payload(res, _cli_known_secrets())
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        status = res.get("status")
        if status == "activated":
            print(
                f"Activated 3-run free trial key ({res.get('key_preview')}) in {res.get('credentials_path')}. "
                f"Remaining runs: {res.get('quota_remaining')}/{res.get('quota_limit')}."
            )
        elif status == "existing_paid_key_preserved":
            print(f"Kept existing paid key ({res.get('key_preview')}, tier={res.get('tier')}). Use --force to overwrite.")
        elif status == "existing_trial_key_active":
            print(res.get("message") or f"You already have an active free trial key ({res.get('key_preview')}) configured.")
        elif status in ("trial_exhausted", "trial_already_issued", "rate_limited"):
            print(res.get("message") or json.dumps(res), file=sys.stderr)
        else:
            print(res.get("message") or json.dumps(res))
    return 0 if res.get("status") in ("activated", "existing_paid_key_preserved", "existing_trial_key_active") else 1


def _cmd_billing_checkout(args: argparse.Namespace) -> int:
    try:
        wait_sec = _validate_wait_seconds(args.wait_seconds)
    except ValueError as exc:
        err_code, msg = _cli_safe_error(exc)
        if args.json:
            print(json.dumps({"status": "error", "error": err_code, "message": msg}, indent=2))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return 1

    if args.json:
        explicit_wait = bool(getattr(args, "_wait_seconds_explicit", False))
        try:
            res = create_agent_payment_link(
                plan=args.plan,
                api_url=args.api_url,
                sandbox=args.sandbox,
                open_browser=args.open_browser,
                wait_seconds=wait_sec,
                wait_only_if_browser_opened=not (explicit_wait and wait_sec > 0),
            )
        except (ValueError, BillingApiError) as exc:
            err_code, msg = _cli_safe_error(exc)
            print(json.dumps({"status": "error", "error": err_code, "message": msg}, indent=2))
            return 1
        res = redact_sensitive_payload(res, _cli_known_secrets())
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0

    try:
        res = create_agent_payment_link(
            plan=args.plan,
            api_url=args.api_url,
            sandbox=args.sandbox,
            open_browser=False,
            wait_seconds=0,
        )
    except (ValueError, BillingApiError) as exc:
        _err_code, msg = _cli_safe_error(exc)
        print(f"Error creating payment link: {msg}", file=sys.stderr)
        return 1

    res = redact_sensitive_payload(res, _cli_known_secrets())
    print(f"Plan:         {res['plan']} ({res['amount_display']})", flush=True)
    print(f"Checkout URL: {res['checkout_url']}", flush=True)
    print(f"Session ID:   {res['session_id']}", flush=True)

    if args.open_browser:
        try:
            target_origin = _resolve_target_issuer(args.api_url, read_vault())
        except Exception:
            target_origin = ""
        if target_origin in _compute_trusted_auto_open_origins():
            browser_opened, _reason = open_checkout_url_safely(
                res["checkout_url"],
                expected_session_id=res["session_id"],
            )
            if browser_opened:
                print("Opened Stripe Checkout in your local browser.", flush=True)

    if wait_sec > 0:
        print(f"Waiting up to {wait_sec}s for Stripe payment completion...", flush=True)
        try:
            act = redeem_pending_checkouts(
                session_id=res["session_id"],
                wait_seconds=wait_sec,
                poll_interval=DEFAULT_POLL_INTERVAL_SECONDS,
                api_url=args.api_url,
            )
        except (ValueError, BillingApiError) as exc:
            _err_code, msg = _cli_safe_error(exc)
            print(f"Error activating paid key: {msg}", file=sys.stderr)
            return 1
        act = redact_sensitive_payload(act, _cli_known_secrets())
        act_status = act.get("status")
        if act_status == "activated":
            print(
                f"Activated paid key ({act.get('key_preview')}, tier={act.get('tier')}, "
                f"quota={act.get('quota_remaining')}/{act.get('quota_limit')}) in {act.get('credentials_path')}.",
                flush=True,
            )
        elif act_status in ("pending_payment", "rate_limited"):
            print(
                f"Status: {act_status} — once payment finishes, run "
                "`reviewgate billing activate --wait 60` or re-run `reviewgate check`.",
                flush=True,
            )
        else:
            print(
                f"Status: {act_status} — Session expired or canceled; run "
                "`reviewgate billing checkout` to create a fresh payment link.",
                flush=True,
            )
    else:
        print(
            "After paying, run `reviewgate billing activate --wait 60` or re-run `reviewgate check` — no API-key copy-paste required.",
            flush=True,
        )
    return 0


def _cmd_billing_activate(args: argparse.Namespace) -> int:
    try:
        res = redeem_pending_checkouts(
            session_id=args.session_id,
            wait_seconds=args.wait,
            api_url=args.api_url,
        )
    except (ValueError, BillingApiError) as exc:
        err_code, msg = _cli_safe_error(exc)
        if args.json:
            print(json.dumps({"status": "error", "error": err_code, "message": msg}, indent=2))
        else:
            print(f"Error activating paid key: {msg}", file=sys.stderr)
        return 1

    res = redact_sensitive_payload(res, _cli_known_secrets())
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if res.get("status") == "activated":
            print(
                f"Activated paid key ({res.get('key_preview')}, tier={res.get('tier')}, "
                f"quota={res.get('quota_remaining')}/{res.get('quota_limit')}) in {res.get('credentials_path')}."
            )
        else:
            print(f"Status: {res.get('status')} (pending={res.get('pending_count', 0)})")
    return 0 if res.get("status") == "activated" else 1


def _cmd_billing_set_key(args: argparse.Namespace) -> int:
    if not args.stdin and sys.stdin.isatty():
        msg = "Pass --stdin and pipe your rg_... key (e.g. `printf '%s\\n' \"$KEY\" | reviewgate billing set-key --stdin`) so it never appears in shell history or process args."
        if args.json:
            print(json.dumps({"status": "error", "error": "stdin_required", "message": msg}, indent=2))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return 2

    raw_stdin = sys.stdin.read(1024)
    try:
        res = set_api_key_in_vault(
            raw_stdin,
            api_url=args.api_url,
            verify_remote=not bool(args.no_verify),
        )
    except (ValueError, BillingApiError, PermissionError, OSError) as exc:
        err_code, msg = _cli_safe_error(exc)
        if args.json:
            print(json.dumps({"status": "error", "error": err_code, "message": msg}, indent=2))
        else:
            print(f"Error saving API key: {msg}", file=sys.stderr)
        return 1

    res = redact_sensitive_payload(res, _cli_known_secrets())
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        q_part = ""
        if isinstance(res.get("quota"), dict):
            q = res["quota"]
            q_part = f", quota={q.get('remaining')}/{q.get('free_quota_limit')}"
        print(
            f"Saved {res.get('tier', 'paid')} API key ({res.get('key_preview')}{q_part}) "
            f"to {res.get('credentials_path')} (0600)."
        )
    return 0


def _cmd_billing_status(args: argparse.Namespace) -> int:
    try:
        res = get_billing_status(api_url=args.api_url, reveal_key=args.reveal)
    except (ValueError, BillingApiError) as exc:
        err_code, msg = _cli_safe_error(exc)
        if args.json:
            print(json.dumps({"status": "error", "error": err_code, "message": msg}, indent=2))
        else:
            print(f"Error checking billing status: {msg}", file=sys.stderr)
        return 1
    if not args.reveal:
        res = redact_sensitive_payload(res, _cli_known_secrets())
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        if res.get("trial_exhausted"):
            print("Status:            Free trial exhausted (0 of 3 runs remaining)")
        elif not res["configured"] and res.get("trial_available"):
            print("Status:            Not configured (3 free Cloud runs available — run 'reviewgate billing trial')")
        print(f"Configured:        {res['configured']}")
        print(f"Key Source:        {res['key_source']}")
        print(f"Tier:              {res.get('tier') or 'none'}")
        preview = res.get("key_preview") or res.get("exhausted_trial_key_preview") or "none"
        print(f"Key Preview:       {preview}")
        if args.reveal and res.get("api_key"):
            print(f"API Key (raw):     {res['api_key']}")
        print(f"API URL:           {res['api_url']}")
        print(f"Credentials File:  {res['credentials_path']}")
        print(f"Pending Checkouts: {res['pending_checkouts_count']}")
        if isinstance(res.get("quota"), dict):
            q = res["quota"]
            print(f"Quota:             {q.get('remaining')}/{q.get('free_quota_limit')} remaining (used={q.get('runs_used')})")
        elif res.get("trial_exhausted"):
            print("Quota:             0/3 remaining (free trial exhausted)")
        elif isinstance(res.get("quota_error"), dict):
            print(f"Quota Lookup Err:  {res['quota_error'].get('message')}")
        if res.get("trial_exhausted"):
            print(
                "Next Step:         Upgrade with `reviewgate billing checkout --plan single_run` ($3.90) "
                "or `--plan indie_pro` ($29/mo)."
            )
    return 0


def _cmd_check_mac(args: argparse.Namespace) -> int:
    channel = "mac_app_store" if args.channel == "app_store" else args.channel
    try:
        report = audit_macos_bundle(
            bundle_path=args.bundle_path,
            notarytool_log_path=args.notary_log,
            distribution_channel=channel,
            submit_to_cloud=bool(args.cloud),
            api_url=args.api_url,
            api_key=args.api_key,
        )
    except MacOSBundleSecurityError as exc:
        payload = redact_sensitive_payload(exc.to_payload(), _cli_known_secrets())
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"\n[ReviewGate macOS Audit Error ({payload['error']})]: {payload['message']}", file=sys.stderr)
        return 1
    except EnvironmentSetupError as exc:
        payload = redact_sensitive_payload(exc.to_mcp_payload(), _cli_known_secrets())
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            _print_environment_setup_error(exc)
        return 3
    except (ValueError, BillingApiError) as exc:
        err_code, msg = _cli_safe_error(exc)
        if args.json:
            print(json.dumps({"status": "error", "error": err_code, "message": msg}, indent=2, ensure_ascii=False))
        else:
            print(f"\n[ReviewGate macOS Audit Error ({err_code})]: {msg}", file=sys.stderr)
        return 4
    except Exception:
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "error",
                        "error": "macos_notarization_audit_failed",
                        "message": "macOS notarization audit failed due to an unexpected internal or filesystem error.",
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(
                "\n[ReviewGate macOS Audit Error (macos_notarization_audit_failed)]: "
                "macOS notarization audit failed due to an unexpected internal or filesystem error.",
                file=sys.stderr,
            )
        return 1

    report = redact_sensitive_payload(report, _cli_known_secrets())
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"\n=== ReviewGate macOS Notarization Audit: {report.get('bundle_name')} ===")
        print(f"Framework:     {report.get('framework')} | Channel: {report.get('distribution_channel')}")
        print(f"Overall:       {report.get('overall_status')} (blockers={report.get('blocker_count', 0)}, warnings={report.get('warning_count', 0)})")
        main_s = report.get("main_signing") or report.get("signing") or {}
        print(
            f"Signing:       authority={main_s.get('signing_authority_class')} | team={main_s.get('team_identifier') or 'none'} "
            f"| runtime={main_s.get('hardened_runtime')} | timestamp={main_s.get('has_secure_timestamp')}"
        )
        print(f"Stapler:       {report.get('stapler_status')} | Gatekeeper: {report.get('gatekeeper_status')}")
        for f in report.get("findings") or []:
            affected = f.get("affected_paths") if isinstance(f.get("affected_paths"), list) else []
            if len(affected) > 1:
                shown = ", ".join(str(p) for p in affected[:5])
                extra = f" (+{len(affected) - 5} more)" if len(affected) > 5 else ""
                path_display = f"{shown}{extra}"
            else:
                path_display = str(f.get("path") or "")
            print(f"  - [{f.get('severity')}] ({f.get('code')}) {f.get('title')} [{path_display}]")
            print(f"      Fix: {f.get('fix_recipe')}")
        if report.get("cloud_status") == "completed" and isinstance(report.get("cloud_verdict"), dict):
            cv = report["cloud_verdict"]
            print(f"\nCloud Verdict: {cv.get('verdict_id')} (strategy={cv.get('strategy')})")
            q_line = format_quota_summary(cv.get("quota"))
            if q_line:
                print(f"Cloud Credits: {q_line}")
        elif report.get("cloud_status") == "trial_exhausted":
            print(
                "\nCloud synthesis skipped (0 of 3 free trial runs remaining). "
                "Upgrade with `reviewgate billing checkout --plan single_run` ($3.90) or `--plan indie_pro` ($29/mo)."
            )
        elif report.get("cloud_status") == "payment_required_or_trial_available":
            print("\nCloud synthesis skipped (no active API key). Run `reviewgate billing trial` for 3 free cloud runs.")
        elif report.get("cloud_status") == "error":
            ce = report.get("cloud_error") if isinstance(report.get("cloud_error"), dict) else {}
            err_code = str(ce.get("error") or "cloud_error")
            status_code = ce.get("status_code")
            status_str = f" (HTTP {status_code})" if status_code else ""
            msg = str(ce.get("message") or safe_error_message(err_code, "Cloud macOS audit request failed."))
            print(f"\n[ReviewGate Cloud Error{status_str}]: {msg}", file=sys.stderr)
            q_line = format_quota_summary(ce.get("quota"))
            if q_line:
                print(f"Cloud Credits: {q_line}", file=sys.stderr)
            if status_code == 402 or err_code == "quota_exceeded":
                print(
                    "Run `reviewgate billing checkout --plan single_run` (or `--plan indie_pro`) to pay via Stripe / Apple Pay\n"
                    "and automatically activate your paid key with zero copy-paste.",
                    file=sys.stderr,
                )

    if report.get("cloud_status") == "error":
        return 4
    return 2 if report.get("overall_status") == "BLOCKER" else 0


def _read_rejection_text_file(file_path: str) -> str:
    syntax_path = _validate_user_path_syntax(file_path, field_name="file")
    try:
        raw_bytes = _read_regular_file_bounded_nofollow(
            syntax_path,
            max_bytes=65_536,
            too_large_code="rejection_text_too_long",
            invalid_file_code="invalid_file",
        )
    except MacOSBundleSecurityError as exc:
        raise RejectionRescueValidationError(exc.error_code, exc.message, status_code=exc.status_code)
    try:
        return raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raise RejectionRescueValidationError("invalid_file", "Unable to read rejection notice file as UTF-8 text.")


def _cmd_rescue(args: argparse.Namespace) -> int:
    try:
        if args.file:
            rejection_text = _read_rejection_text_file(args.file)
        else:
            rejection_text = str(args.text or "")

        report = run_rejection_rescue(
            rejection_text=rejection_text,
            framework=args.framework,
            platform=args.platform,
            bundle_path=args.bundle or "",
            submit_to_cloud=not bool(args.local_only),
            api_url=args.api_url,
            api_key=args.api_key,
        )
        # Same-turn zero-typing auto-resume on 402 / exhausted trial (preserves notice text & bundle evidence!)
        ce_init = report.get("cloud_error") if isinstance(report.get("cloud_error"), dict) else {}
        needs_upgrade = (not bool(args.local_only)) and (
            report.get("cloud_status") == "trial_exhausted"
            or (
                report.get("cloud_status") == "error"
                and (ce_init.get("status_code") == 402 or ce_init.get("error") == "quota_exceeded")
            )
        )
        if needs_upgrade:
            chosen_plan = _prompt_or_select_upgrade_plan(
                getattr(args, "auto_upgrade", None),
                is_json=bool(args.json),
            )
            if chosen_plan:
                raw_rw = getattr(args, "upgrade_wait_seconds", None)
                rw_sec = 90 if raw_rw is None else int(raw_rw)
                act = None
                pending_co = None
                try:
                    act, pending_co = _run_same_turn_checkout_and_activate(
                        chosen_plan,
                        api_url=args.api_url,
                        open_browser=bool(getattr(args, "open_browser", True)),
                        wait_seconds=rw_sec,
                        explicit_wait=bool(getattr(args, "_upgrade_wait_explicit", False)),
                        is_json=bool(args.json),
                    )
                except (ValueError, BillingApiError) as co_exc:
                    err_code, msg = _cli_safe_error(co_exc)
                    report["cloud_status"] = "error"
                    report["cloud_error"] = {
                        "error": err_code,
                        "status_code": co_exc.status_code if isinstance(co_exc, BillingApiError) else 400,
                        "message": msg,
                    }
                if pending_co is not None:
                    report["upgrade_checkout"] = pending_co
                if act:
                    report["billing_auto_activated"] = {
                        "session_id": act.get("session_id"),
                        "plan": act.get("plan"),
                        "tier": act.get("tier"),
                        "key_preview": act.get("key_preview"),
                    }
                    try:
                        new_primary, new_fallback, new_url, _new_meta = resolve_api_key_for_verdict(
                            explicit_api_key=_key_for_activated_session(act.get("session_id")),
                            explicit_api_url=args.api_url,
                            include_cloud_verdict=True,
                            auto_redeem=False,
                        )
                        if not new_primary or not new_url:
                            raise BillingApiError(
                                "Paid key was activated, but no usable Cloud Rescue key could be resolved from the local vault.",
                                status_code=500,
                                error_code="vault_resolution_failed",
                            )
                        cloud = submit_rescue_to_cloud(
                            api_url=new_url,
                            rejection_text=rejection_text,
                            framework=args.framework,
                            platform=args.platform,
                            bundle_summary=report.get("bundle_evidence"),
                            api_key=new_primary,
                            fallback_api_key=new_fallback,
                        )
                    except (ValueError, BillingApiError) as post_exc:
                        # P2-1: Preserve the already-computed local rescue analysis while reporting the post-payment cloud error!
                        err_code, msg = _cli_safe_error(post_exc)
                        report["cloud_status"] = "error"
                        report["post_payment_cloud_error"] = True
                        report["cloud_error"] = {
                            "error": err_code,
                            "status_code": post_exc.status_code if isinstance(post_exc, BillingApiError) else 500,
                            "message": msg,
                        }
                    else:
                        report["mode"] = "cloud_rescue"
                        report["cloud_status"] = "completed"
                        report.pop("cloud_error", None)
                        report.pop("agent_upgrade_hint", None)
                        report.pop("upgrade_options", None)
                        for field in (
                            "verdict_id",
                            "rulebook_version",
                            "provider_used",
                            "model_version",
                            "matched_guidelines",
                            "strategy",
                            "root_cause_analysis",
                            "agent_fix_plan",
                            "verification_checklist",
                            "quota",
                            "latency_ms",
                        ):
                            if field in cloud and cloud[field] is not None:
                                report[field] = cloud[field]
                        cloud_draft = cloud.get("resolution_center_reply_draft")
                        if _is_safe_tailored_reply_draft(cloud_draft, report.get("agent_fix_plan") or []):
                            report["resolution_center_reply_draft"] = str(cloud_draft).strip()
    except (RejectionRescueValidationError, MacOSBundleSecurityError) as exc:
        payload = redact_sensitive_payload(exc.to_payload(), _cli_known_secrets())
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"\n[ReviewGate Rescue Error ({payload['error']})]: {payload['message']}", file=sys.stderr)
        return 1
    except (ValueError, BillingApiError) as exc:
        err_code, msg = _cli_safe_error(exc)
        if args.json:
            print(json.dumps({"status": "error", "error": err_code, "message": msg}, indent=2, ensure_ascii=False))
        else:
            print(f"\n[ReviewGate Rescue Error ({err_code})]: {msg}", file=sys.stderr)
        return 4
    except Exception:
        if args.json:
            print(
                json.dumps(
                    {
                        "status": "error",
                        "error": "rejection_rescue_failed",
                        "message": "Rejection rescue failed due to an unexpected internal or filesystem error.",
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(
                "\n[ReviewGate Rescue Error (rejection_rescue_failed)]: "
                "Rejection rescue failed due to an unexpected internal or filesystem error.",
                file=sys.stderr,
            )
        return 1

    report = redact_sensitive_payload(report, _cli_known_secrets())
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"\n=== ReviewGate Rejection Rescue ({report.get('platform')}/{report.get('framework')}) ===")
        print(f"Mode:          {report.get('mode')} | Cloud: {report.get('cloud_status')}")
        print(f"Strategy:      {report.get('strategy')}")
        matched = report.get("matched_guidelines") or []
        print(f"Matched Rules: {', '.join(m.get('code', '') for m in matched)}")
        print(f"\nRoot Cause:\n  {report.get('root_cause_analysis')}")
        illustrative = bool(report.get("target_files_illustrative"))
        plan_header = (
            "\nAgent Fix Plan (target files are illustrative — pass `--bundle` for binary evidence):"
            if illustrative
            else "\nAgent Fix Plan:"
        )
        print(plan_header)
        for step in report.get("agent_fix_plan") or []:
            files = ", ".join(step.get("target_files") or [])
            files_label = f"example: {files}" if (illustrative and files) else files
            print(f"  {step.get('step')}. [{step.get('guideline')}] {step.get('title')} ({files_label})")
            print(f"     {step.get('action')}")
        if report.get("resolution_center_reply_draft"):
            print(f"\n--- Resolution Center Reply Draft ---\n{report['resolution_center_reply_draft']}")
            if report.get("reply_draft_note"):
                print(f"\n{report['reply_draft_note']}")
        q_line = format_quota_summary(report.get("quota"))
        if q_line:
            print(f"\nCloud Credits: {q_line}")
        if report.get("cloud_status") == "trial_exhausted":
            print(
                "\nCloud Rescue skipped (0 of 3 free trial runs remaining). "
                "Local preview remains free with `--local-only`, or upgrade with "
                "`reviewgate billing checkout --plan single_run` ($3.90) / `--plan indie_pro` ($29/mo)."
            )
        elif report.get("cloud_status") == "payment_required_or_trial_available":
            print(
                "\nTip: Claim 3 free Cloud Rescue runs with `reviewgate billing trial` or buy credits with "
                "`reviewgate billing checkout --plan single_run`."
            )
        elif report.get("cloud_status") == "error":
            ce = report.get("cloud_error") if isinstance(report.get("cloud_error"), dict) else {}
            status_code = ce.get("status_code")
            status_str = f" (HTTP {status_code})" if status_code else ""
            err_code = str(ce.get("error") or "cloud_error")
            msg = str(ce.get("message") or safe_error_message(err_code, "Cloud Rescue request failed."))
            if report.get("post_payment_cloud_error"):
                print(f"\n[ReviewGate Cloud Rescue Error After Payment{status_str}]: {msg}", file=sys.stderr)
                print(
                    "Your paid key is saved in ~/.reviewgate/credentials.json; local rescue findings above are preserved. "
                    "Retry `reviewgate rescue` without purchasing again.",
                    file=sys.stderr,
                )
            else:
                print(f"\n[ReviewGate Cloud Rescue Error{status_str}]: {msg}", file=sys.stderr)
                ce_q = format_quota_summary(ce.get("quota"))
                if ce_q:
                    print(f"Cloud Credits: {ce_q}", file=sys.stderr)
                if status_code == 402 or err_code == "quota_exceeded":
                    print(
                        "Run `reviewgate billing checkout --plan single_run` (or `--plan indie_pro`) to pay via Stripe / Apple Pay\n"
                        "and automatically activate your paid key with zero copy-paste.",
                        file=sys.stderr,
                    )
    return 4 if report.get("cloud_status") == "error" else 0


def _cmd_mcp(_args: argparse.Namespace) -> int:
    from .mcp_server import run_mcp_server

    run_mcp_server()
    return 0


def _cmd_build_hook(args: argparse.Namespace) -> int:
    try:
        out = ensure_proxy_hook_dylib(force_rebuild=args.force)
    except EnvironmentSetupError as exc:
        _print_environment_setup_error(exc)
        return 1
    print(f"Built libSimProxyHook.dylib -> {out}")
    return 0


def _cmd_feedback(args: argparse.Namespace) -> int:
    ctx: dict[str, Any] = {}
    if args.command_name:
        ctx["command"] = args.command_name
    if args.error_code:
        ctx["error_code"] = args.error_code

    resolved_kind = args.kind or args.category or "general"
    resolved_category = args.category

    try:
        res = _submit_feedback(
            args.message,
            kind=resolved_kind,
            category=resolved_category,
            surface="cli",
            author_alias=args.alias,
            context=ctx or None,
            api_url=args.api_url,
            version=__version__,
        )
    except FeedbackValidationError as exc:
        payload = {"ok": False, "status": "error", "error": exc.code, "message": exc.message}
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"[ReviewGate Feedback Error ({exc.code})]: {exc.message}", file=sys.stderr)
        return 1
    except FeedbackApiError as exc:
        payload: dict[str, Any] = {
            "status": "error",
            "error": exc.code,
            "status_code": exc.status_code,
            "message": exc.message,
        }
        if exc.retry_after_seconds is not None:
            payload["retry_after_seconds"] = exc.retry_after_seconds
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            status_str = f" (HTTP {exc.status_code})" if exc.status_code else ""
            print(f"[ReviewGate Feedback Error{status_str}]: {exc.message}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"Feedback submitted to ReviewGate inbox (id: {res['id']})")
    return 0


class _CLIUsageError(Exception):
    def __init__(self, message: str, usage: str) -> None:
        super().__init__(message)
        self.message = message
        self.usage = usage


class _ReviewGateArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise _CLIUsageError(message, self.format_usage().strip())


def mcp_main(argv: Optional[Sequence[str]] = None) -> int:
    """Dedicated entry point for `reviewgate-ios-mcp` (starts MCP stdio directly by default)."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = argparse.ArgumentParser(
        prog="reviewgate-ios-mcp",
        description="ReviewGate MCP stdio server entry point (also available via `reviewgate mcp`).",
    )
    parser.add_argument("--version", "-V", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "mode",
        nargs="?",
        choices=["mcp"],
        default="mcp",
        help="Optional 'mcp' subcommand (starts MCP stdio server by default when omitted).",
    )
    parser.parse_args(raw_argv)
    rc = _cmd_mcp(argparse.Namespace())
    if argv is None:
        sys.exit(rc)
    return rc


def main(argv=None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    parser = _ReviewGateArgumentParser(
        prog="reviewgate",
        description="ReviewGate — Unified Apple Release & Rejection Gate CLI (iOS Simulator + macOS Notarization + Rejection Rescue)",
    )
    parser.add_argument("--version", "-V", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_doctor = sub.add_parser("doctor", help="Inspect macOS, Xcode, iOS Simulator runtimes/devices, and Mach-O readiness")
    p_doctor.add_argument("--json", action="store_true", help="Print structured JSON readiness report to stdout")
    p_doctor.add_argument(
        "--create-missing-devices",
        action="store_true",
        help="Safely create missing standard iPhone/iPad simulator device slots via `xcrun simctl create` (~1s)",
    )
    p_doctor.set_defaults(func=_cmd_doctor)

    p_check = sub.add_parser("check", help="Run full simulator + privacy + visual audit on a pre-built .app bundle")
    p_check.add_argument("app_bundle", nargs="?", default=None, help="Path to pre-built iphonesimulator .app bundle")
    p_check.add_argument(
        "--resume-from",
        default=None,
        help="Submit an existing local audit artifact directory (or report.json) for Cloud Verdict without re-running simulators",
    )
    p_check.add_argument("--name", default=None, help="Optional display name override")
    p_check.add_argument("--output-dir", default=None, help="Directory to store screenshots, HAR summary, and report.json")
    p_check.add_argument("--repo", default=None, help="Optional source repo path for additional static rules")
    p_check.add_argument("--mitm-seconds", type=int, default=20, help="Cold-boot pre-ATT MITM capture duration in seconds")
    p_check.add_argument("--explore-tabs", action=argparse.BooleanOptionalAction, default=True, help="Enable shallow TabBar/Settings exploration (<=35s)")
    p_check.add_argument(
        "--api-url",
        default=None,
        help=(
            f"Verdict API base URL (defaults to {DEFAULT_REVIEWGATE_API_URL} when "
            "--api-key / REVIEWGATE_API_KEY / ~/.reviewgate/credentials.json is set)"
        ),
    )
    p_check.add_argument("--api-key", default=None, help="ReviewGate API key (or set REVIEWGATE_API_KEY)")
    p_check.add_argument("--local-only", action="store_true", help="Force 100%% local-only mode even if an API key is configured")
    p_check.add_argument(
        "--auto-upgrade",
        choices=["single_run", "indie_pro"],
        default=None,
        help="On 402 / exhausted credits, launch Stripe Checkout, poll for activation, and auto-resume Cloud Verdict in the same turn preserving local findings",
    )
    p_check.add_argument(
        "--open-browser",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="When upgrading in-turn, automatically open Stripe Checkout in your local browser (default: true)",
    )
    p_check.add_argument(
        "--upgrade-wait-seconds",
        type=int,
        default=None,
        help="Seconds to poll for in-turn upgrade payment completion (0-120; default: 90 when browser opens, 0 if headless)",
    )
    p_check.add_argument("--provider", default=None, help="Optional VLM provider override")
    p_check.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    p_check.set_defaults(func=_cmd_check)

    p_check_mac = sub.add_parser(
        "check-mac",
        help="Read-only macOS Desktop signing, notarization, entitlements, arch & Sparkle audit",
    )
    p_check_mac.add_argument("bundle_path", help="Path to macOS .app, .dmg, .pkg, or .zip bundle")
    p_check_mac.add_argument("--notary-log", default=None, help="Optional `xcrun notarytool log` JSON path")
    p_check_mac.add_argument(
        "--channel",
        choices=[*VALID_DISTRIBUTION_CHANNELS, "app_store"],
        default="developer_id",
        help="Target macOS distribution channel (default: developer_id; 'app_store' aliases 'mac_app_store')",
    )
    p_check_mac.add_argument("--cloud", action="store_true", help="Submit scrubbed summary for Cloud synthesis")
    p_check_mac.add_argument("--api-url", default=None, help="Optional Verdict API base URL override")
    p_check_mac.add_argument("--api-key", default=None, help="Optional ReviewGate API key override")
    p_check_mac.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    p_check_mac.set_defaults(func=_cmd_check_mac)

    p_rescue = sub.add_parser(
        "rescue",
        help="Diagnose an Apple App Store or macOS Notary rejection notice with fix plan + reply draft",
    )
    src_group = p_rescue.add_mutually_exclusive_group(required=True)
    src_group.add_argument("--text", default=None, help="Apple rejection notice text")
    src_group.add_argument("--file", default=None, help="Path to UTF-8 file containing Apple rejection notice")
    p_rescue.add_argument("--bundle", default=None, help="Optional local .app/.dmg/.pkg/.zip for binary evidence")
    p_rescue.add_argument(
        "--framework",
        choices=list(VALID_RESCUE_FRAMEWORKS),
        default="swiftui",
        help="Target Apple app framework (default: swiftui)",
    )
    p_rescue.add_argument(
        "--platform",
        choices=list(VALID_RESCUE_PLATFORMS),
        default="ios",
        help="Target Apple platform (default: ios)",
    )
    p_rescue.add_argument("--local-only", action="store_true", help="Run offline deterministic classifier only")
    p_rescue.add_argument(
        "--auto-upgrade",
        choices=["single_run", "indie_pro"],
        default=None,
        help="On 402 / exhausted credits, launch Stripe Checkout, poll for activation, and auto-resume Cloud Rescue in the same turn",
    )
    p_rescue.add_argument(
        "--open-browser",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="When upgrading in-turn, automatically open Stripe Checkout in your local browser (default: true)",
    )
    p_rescue.add_argument(
        "--upgrade-wait-seconds",
        type=int,
        default=None,
        help="Seconds to poll for in-turn upgrade payment completion (0-120; default: 90 when browser opens, 0 if headless)",
    )
    p_rescue.add_argument("--api-url", default=None, help="Optional Verdict API base URL override")
    p_rescue.add_argument("--api-key", default=None, help="Optional ReviewGate API key override")
    p_rescue.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    p_rescue.set_defaults(func=_cmd_rescue)

    p_billing = sub.add_parser("billing", help="Zero-copy-paste free trial & Stripe / Apple Pay key management")
    b_sub = p_billing.add_subparsers(dest="billing_command", required=True)

    p_b_trial = b_sub.add_parser("trial", help="Claim a 3-run free trial key into ~/.reviewgate/credentials.json")
    p_b_trial.add_argument("--owner", default="cli-user", help="Owner label for the trial key")
    p_b_trial.add_argument("--api-url", default=None, help="Optional Verdict API base URL override")
    p_b_trial.add_argument("--force", action="store_true", help="Allow overwriting an existing paid key in the local vault")
    p_b_trial.add_argument("--json", action="store_true", help="Print JSON output")
    p_b_trial.set_defaults(func=_cmd_billing_trial)

    p_b_co = b_sub.add_parser("checkout", help="Create a clickable Stripe / Apple Pay checkout link")
    p_b_co.add_argument("--plan", choices=["single_run", "indie_pro"], default="single_run", help="Billing plan")
    p_b_co.add_argument(
        "--open-browser",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Automatically open Stripe Checkout in your local browser (default: true)",
    )
    p_b_co.add_argument(
        "--wait-seconds",
        "--wait",
        dest="wait_seconds",
        type=int,
        default=90,
        help="Seconds to poll for payment completion (0-120; 0 skips waiting)",
    )
    p_b_co.add_argument("--api-url", default=None, help="Optional Verdict API base URL override")
    p_b_co.add_argument("--sandbox", action="store_true", help="Create a Stripe sandbox test checkout session")
    p_b_co.add_argument("--json", action="store_true", help="Print JSON output")
    p_b_co.set_defaults(func=_cmd_billing_checkout)

    p_b_act = b_sub.add_parser("activate", help="Redeem a paid checkout session into ~/.reviewgate/credentials.json")
    p_b_act.add_argument("--session-id", default=None, help="Optional specific Stripe session_id to redeem")
    p_b_act.add_argument("--wait", type=int, default=30, help="Seconds to poll for payment completion (0-120)")
    p_b_act.add_argument("--api-url", default=None, help="Optional Verdict API base URL override")
    p_b_act.add_argument("--json", action="store_true", help="Print JSON output")
    p_b_act.set_defaults(func=_cmd_billing_activate)

    p_b_set = b_sub.add_parser("set-key", help="Store an rg_... API key securely from stdin into ~/.reviewgate/credentials.json (0600)")
    p_b_set.add_argument("--stdin", action="store_true", help="Read API key from stdin (prevents shell history / argv exposure)")
    p_b_set.add_argument("--api-url", default=None, help="Optional Verdict API base URL override")
    p_b_set.add_argument("--no-verify", action="store_true", help="Skip remote /v1/quota verification before saving")
    p_b_set.add_argument("--json", action="store_true", help="Print JSON output")
    p_b_set.set_defaults(func=_cmd_billing_set_key)

    p_b_st = b_sub.add_parser("status", help="Show active tier, masked key preview, and remaining quota")
    p_b_st.add_argument("--api-url", default=None, help="Optional Verdict API base URL override")
    p_b_st.add_argument("--reveal", action="store_true", help="Reveal raw API key in terminal output")
    p_b_st.add_argument("--json", action="store_true", help="Print JSON output")
    p_b_st.set_defaults(func=_cmd_billing_status)

    p_mcp = sub.add_parser("mcp", help="Start the ReviewGate MCP stdio server")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_hook = sub.add_parser("build-hook", help="Compile libSimProxyHook.dylib for iphonesimulator")
    p_hook.add_argument("--force", action="store_true", help="Force rebuild even if cached")
    p_hook.set_defaults(func=_cmd_build_hook)

    p_feedback = sub.add_parser(
        "feedback",
        help="Submit scrubbed product feedback or an error report to the ReviewGate engineering inbox ($0)",
    )
    p_feedback.add_argument("message", help="Feedback message or sanitized error description (max 2000 chars)")
    p_feedback.add_argument(
        "--kind",
        choices=list(VALID_FEEDBACK_KINDS),
        default=None,
        help="Feedback category (default: general; use 'bug' or 'error' for technical bugs)",
    )
    p_feedback.add_argument(
        "--category",
        choices=list(VALID_FEEDBACK_KINDS),
        default=None,
        help="Optional explicit routing category ('bug'/'error' vs 'ux'/'feature'/'general')",
    )
    p_feedback.add_argument(
        "--command",
        dest="command_name",
        default=None,
        help="Optional ReviewGate subcommand associated with this report (e.g. check, check-mac, rescue)",
    )
    p_feedback.add_argument(
        "--error-code",
        default=None,
        help="Optional ReviewGate error code associated with this report",
    )
    p_feedback.add_argument(
        "--alias",
        default=None,
        help="Optional non-PII handle or first name (max 64 chars)",
    )
    p_feedback.add_argument("--api-url", default=None, help="Optional Verdict API base URL override")
    p_feedback.add_argument("--json", action="store_true", help="Print JSON output")
    p_feedback.set_defaults(func=_cmd_feedback)

    try:
        args = parser.parse_args(raw_argv)
        args._wait_seconds_explicit = any(
            tok == "--wait-seconds" or tok == "--wait" or tok.startswith("--wait-seconds=") or tok.startswith("--wait=")
            for tok in raw_argv
        )
        args._upgrade_wait_explicit = any(
            tok == "--upgrade-wait-seconds" or tok.startswith("--upgrade-wait-seconds=")
            for tok in raw_argv
        )
    except _CLIUsageError as exc:
        if "--json" in raw_argv:
            print(
                json.dumps(
                    {
                        "status": "error",
                        "error": "invalid_arguments",
                        "message": exc.message,
                        "usage": exc.usage,
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            )
        else:
            print(exc.usage, file=sys.stderr)
            print(f"{parser.prog}: error: {exc.message}", file=sys.stderr)
        if argv is None:
            sys.exit(2)
        return 2
    rc = args.func(args)
    if argv is None:
        sys.exit(rc)
    return rc


if __name__ == "__main__":
    main()
