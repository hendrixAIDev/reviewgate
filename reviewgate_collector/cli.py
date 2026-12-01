"""ReviewGate CLI (`reviewgate check <path-to-.app>`, `reviewgate mcp`, `reviewgate build-hook`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import DEFAULT_REVIEWGATE_API_URL, resolve_api_url
from .proxy_hook.builder import ensure_proxy_hook_dylib
from .simulator_runner import run_bundle_audit


def _cmd_check(args: argparse.Namespace) -> int:
    effective_api_key = args.api_key or os.environ.get("REVIEWGATE_API_KEY")
    effective_api_url = resolve_api_url(args.api_url, effective_api_key)
    report = run_bundle_audit(
        app_bundle=Path(args.app_bundle),
        app_name=args.name,
        output_dir=Path(args.output_dir) if args.output_dir else None,
        repo_root=Path(args.repo) if args.repo else None,
        mitm_seconds=args.mitm_seconds,
        explore_tabs=args.explore_tabs,
        api_url=effective_api_url,
        api_key=effective_api_key,
        provider_override=args.provider,
    )

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"\n=== ReviewGate Audit: {report['app_name']} ({report['bundle_id']}) ===")
        print(f"Artifacts:     {report['artifact_dir']}")
        print(f"Contact Sheet: {report['visual_matrix'].get('contact_sheet')}")
        exp = report["visual_matrix"].get("exploration", {})
        print(f"Explored UI:   {exp.get('discovered_count', 0)} additional unique screen(s) ({exp.get('status', 'disabled')})")
        print(f"MITM Trackers: {report['mitm_privacy'].get('undeclared_tracker_hosts', [])}")
        print(f"Content Hosts: {report['mitm_privacy'].get('observed_content_domains', [])}")

        verdict = report.get("verdict")
        if verdict:
            print(f"\nVerdict Status: {verdict['overall_status']} (provider={verdict['provider_used']})")
            print(f"Hard Rejection Risks ({len(verdict['hard_rejection_risks'])}):")
            for r in verdict["hard_rejection_risks"]:
                print(f"  - [Guideline {r['guideline']}] {r['title']}: {r['evidence']}")
            print(f"Quality Warnings ({len(verdict['quality_warnings'])}):")
            for w in verdict["quality_warnings"]:
                print(f"  - [Guideline {w['guideline']}] {w['title']}: {w['evidence']}")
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
        else:
            print(
                f"\nLocal static/MITM/heuristic summary (set REVIEWGATE_API_KEY or pass --api-url "
                f"to run Cloud Verdict API at {DEFAULT_REVIEWGATE_API_URL}):"
            )
            for f in report["static_manifest"].get("summary_findings", []):
                print(f"  - {f}")
            for f in report["mitm_privacy"].get("findings", []):
                print(f"  - {f}")
            for f in report["visual_matrix"].get("heuristics", {}).get("heuristic_findings", []):
                print(f"  - {f}")

    verdict = report.get("verdict")
    if verdict:
        if verdict.get("overall_status") == "REJECTION_RISK":
            return 2
        if verdict.get("overall_status") in ("INCOMPLETE_AUDIT", "BUILD_ENTITLEMENT_ERROR"):
            return 3
    else:
        vis_comp = report.get("visual_matrix", {}).get("visual_completeness", {})
        net_cov = str(report.get("mitm_privacy", {}).get("network_coverage") or "").upper()
        if vis_comp.get("is_complete") is False or net_cov == "UNKNOWN":
            return 3
    return 0


def _cmd_mcp(_args: argparse.Namespace) -> int:
    from .mcp_server import run_mcp_server

    run_mcp_server()
    return 0


def _cmd_build_hook(args: argparse.Namespace) -> int:
    out = ensure_proxy_hook_dylib(force_rebuild=args.force)
    print(f"Built libSimProxyHook.dylib -> {out}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="reviewgate",
        description="ReviewGate — AI App Store Pre-Submission Simulator & Verdict CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_check = sub.add_parser("check", help="Run full simulator + privacy + visual audit on a pre-built .app bundle")
    p_check.add_argument("app_bundle", help="Path to pre-built iphonesimulator .app bundle")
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
            "--api-key / REVIEWGATE_API_KEY is set; omit key for local-only mode)"
        ),
    )
    p_check.add_argument("--api-key", default=None, help="ReviewGate API key (or set REVIEWGATE_API_KEY)")
    p_check.add_argument("--provider", default=None, help="Optional VLM provider override")
    p_check.add_argument("--json", action="store_true", help="Print full JSON report to stdout")
    p_check.set_defaults(func=_cmd_check)

    p_mcp = sub.add_parser("mcp", help="Start the ReviewGate MCP stdio server")
    p_mcp.set_defaults(func=_cmd_mcp)

    p_hook = sub.add_parser("build-hook", help="Compile libSimProxyHook.dylib for iphonesimulator")
    p_hook.add_argument("--force", action="store_true", help="Force rebuild even if cached")
    p_hook.set_defaults(func=_cmd_build_hook)

    args = parser.parse_args(argv)
    rc = args.func(args)
    if argv is None:
        sys.exit(rc)
    return rc


if __name__ == "__main__":
    main()
