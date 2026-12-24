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

    if blockers:
        status = "REJECTION_RISK"
        headline = f"FAIL: {_plural(len(blockers), 'problem')} to fix before you submit."
    elif incomplete:
        status = "INCOMPLETE_AUDIT"
        headline = "INCOMPLETE: some checks didn't finish, so this isn't a pass yet."
    elif warnings:
        status = "QUALITY_WARNING"
        headline = f"PASS WITH WARNINGS: no blockers found, {_plural(len(warnings), 'thing')} to look at."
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
