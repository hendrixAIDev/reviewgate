"""Plain pass/fail summary of the checks that run on the user's own machine."""

from __future__ import annotations

from typing import Any, Dict, List

_RISK = "REJECTION_RISK"
_BLANK_SCREENS_FOR_BLOCKER = 4  # Same threshold as the Cloud Verdict rules.

EXIT_CODES = {
    "PASS": 0,
    "QUALITY_WARNING": 0,
    "REJECTION_RISK": 2,
    "INCOMPLETE_AUDIT": 3,
    "BUILD_ENTITLEMENT_ERROR": 3,
}

VALID_VERDICT_STATUSES = frozenset(EXIT_CODES.keys())


def _is_valid_finding_list(items: Any) -> bool:
    if not isinstance(items, list):
        return False
    for entry in items:
        if not isinstance(entry, dict):
            return False
        for key in ("guideline", "title", "evidence"):
            val = entry.get(key)
            if not isinstance(val, str):
                return False
    return True


def validate_verdict_payload(data: Any, *, require_provider: bool = True) -> Dict[str, Any]:
    """Validate a Cloud Verdict payload; raise ValueError if malformed or incomplete."""
    if not isinstance(data, dict):
        raise ValueError("Cloud Verdict response must be a JSON object.")
    status = data.get("overall_status")
    if not isinstance(status, str) or status not in VALID_VERDICT_STATUSES:
        raise ValueError("Cloud Verdict response has an invalid or missing overall_status.")
    if require_provider:
        provider = data.get("provider_used")
        if not isinstance(provider, str) or not provider.strip():
            raise ValueError("Cloud Verdict response is missing provider_used.")
    elif "provider_used" in data and data["provider_used"] is not None:
        if not isinstance(data["provider_used"], str) or not data["provider_used"].strip():
            raise ValueError("Cloud Verdict response has an invalid provider_used.")
    for req_list in ("hard_rejection_risks", "quality_warnings"):
        if req_list not in data or not _is_valid_finding_list(data[req_list]):
            raise ValueError(f"Cloud Verdict response has an invalid or missing {req_list} list.")
    for opt_list in (
        "build_environment_errors",
        "build_entitlement_errors",
        "audit_completeness_errors",
        "incomplete_checks",
    ):
        if opt_list in data and data[opt_list] is not None and not _is_valid_finding_list(data[opt_list]):
            raise ValueError(f"Cloud Verdict response has an invalid {opt_list} list.")
    if "agent_fix_prompt" in data and data["agent_fix_prompt"] is not None and not isinstance(data["agent_fix_prompt"], str):
        raise ValueError("Cloud Verdict response has an invalid agent_fix_prompt.")

    hard_risks = data["hard_rejection_risks"]
    warnings = data["quality_warnings"]
    build_errors = (data.get("build_environment_errors") or []) + (data.get("build_entitlement_errors") or [])
    completeness_errors = (data.get("audit_completeness_errors") or []) + (data.get("incomplete_checks") or [])

    if hard_risks:
        expected_status = "REJECTION_RISK"
    elif build_errors:
        expected_status = "BUILD_ENTITLEMENT_ERROR"
    elif completeness_errors:
        expected_status = "INCOMPLETE_AUDIT"
    elif warnings:
        expected_status = "QUALITY_WARNING"
    else:
        expected_status = "PASS"

    if status != expected_status:
        raise ValueError(
            f"Cloud Verdict overall_status ({status}) contradicts findings (expected {expected_status})."
        )
    return data


def _plural(count: int, noun: str) -> str:
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def summarize_local_result(report: Dict[str, Any]) -> Dict[str, Any]:
    """Sort local findings into blockers, warnings, incomplete checks and skipped optional checks."""
    static = report.get("static_manifest") or {}
    network = report.get("mitm_privacy") or {}
    crash = report.get("crash_and_logs") or {}
    visual = report.get("visual_matrix") or {}
    heuristics = visual.get("heuristics") or {}
    completeness = visual.get("visual_completeness") or {}

    blockers: List[str] = []
    warnings: List[str] = []
    incomplete: List[str] = []
    skipped: List[str] = []

    findings = list(static.get("summary_findings") or [])
    findings += [f for f in network.get("findings") or [] if not str(f).startswith("INCOMPLETE_AUDIT")]
    for finding in findings:
        (blockers if str(finding).startswith(_RISK) else warnings).append(str(finding))

    if (
        crash.get("crashed_during_mitm")
        or crash.get("survived_5s") is False
        or crash.get("diagnostic_crash_files")
    ):
        blockers.append(
            "REJECTION_RISK (2.1): The app closed during the first launch check. If this build has no simulator "
            "entitlements (for example CloudKit or app groups), rebuild it with them and scan again."
        )

    per_shot = heuristics.get("per_screenshot") or {}
    blank = [key for key, shot in per_shot.items() if isinstance(shot, dict) and shot.get("blank_or_solid")]
    if len(blank) >= _BLANK_SCREENS_FOR_BLOCKER:
        blockers.append(f"REJECTION_RISK (2.1): {len(blank)} of {len(per_shot)} screens are blank ({', '.join(blank)}).")
    for finding in heuristics.get("heuristic_findings") or []:
        already_counted = len(blank) >= _BLANK_SCREENS_FOR_BLOCKER and "Blank or near-solid" in str(finding)
        if not already_counted:
            warnings.append(str(finding))

    coverage = str(network.get("network_coverage") or "").upper()
    if coverage == "SKIPPED":
        skipped.append(
            "Network check before tracking consent: needs mitmproxy, which is optional. "
            "To add it, run `brew install mitmproxy` and scan again."
        )
    elif coverage == "UNKNOWN":
        incomplete.append(f"Network check before tracking consent: {network.get('coverage_reason') or 'no traffic was captured'}.")

    if completeness.get("is_complete") is False:
        problems = [str(x) for x in completeness.get("launch_failures") or []]
        problems += [f"{vp}: no screenshot" for vp in completeness.get("missing_viewports") or []]
        problems += [
            f"{vp}: couldn't confirm the app was running"
            for vp in completeness.get("unverified_process_liveness_viewports") or []
        ]
        incomplete.append("Screens: " + ("; ".join(dict.fromkeys(problems)) or "some screens weren't captured") + ".")

    warning_count = len(warnings) + len(skipped)

    if blockers:
        status = "REJECTION_RISK"
        headline = f"FAIL: {_plural(len(blockers), 'problem')} to fix before you submit."
    elif incomplete:
        status = "INCOMPLETE_AUDIT"
        headline = "INCOMPLETE: some checks didn't finish, so this isn't a pass yet."
    elif warning_count:
        status = "QUALITY_WARNING"
        headline = f"PASS WITH WARNINGS: no blockers found, {_plural(warning_count, 'thing')} to look at."
    else:
        status = "PASS"
        headline = "PASS: no blockers found."

    return {
        "status": status,
        "headline": headline,
        "blockers": blockers,
        "warnings": warnings,
        "incomplete_checks": incomplete,
        "skipped_optional_checks": skipped,
        "exit_code": EXIT_CODES[status],
    }


def headline_for_verdict(verdict: Dict[str, Any]) -> str:
    """Same plain headline for a Cloud Verdict."""
    status = str(verdict.get("overall_status") or "")
    if status == "REJECTION_RISK":
        return f"FAIL: {_plural(len(verdict.get('hard_rejection_risks') or []), 'problem')} to fix before you submit."
    if status == "QUALITY_WARNING":
        return f"PASS WITH WARNINGS: no blockers found, {_plural(len(verdict.get('quality_warnings') or []), 'thing')} to look at."
    if status == "PASS":
        return "PASS: no blockers found."
    if status == "BUILD_ENTITLEMENT_ERROR":
        return "INCOMPLETE: this build is missing entitlements it needs, so rebuild it and scan again."
    return "INCOMPLETE: some checks didn't finish, so this isn't a pass yet."
