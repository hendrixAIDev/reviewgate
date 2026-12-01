"""ReviewGate MCP Server exposing `static_manifest_audit`, `live_simulator_audit`, and `get_saved_audit`."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

try:
    from mcp.server.fastmcp import FastMCP
except ImportError:
    from mcp.server.mcpserver import MCPServer as FastMCP  # type: ignore

from . import resolve_api_url
from .privacy_storekit_rules import run_static_bundle_audit
from .simulator_runner import run_bundle_audit

mcp = FastMCP("reviewgate-mcp")


@mcp.tool()
def static_manifest_audit(app_bundle_path: str, repo_path: Optional[str] = None) -> str:
    """
    Precision static audit of a pre-built `.app` bundle (and optional source repo):
    inspects PrivacyInfo.xcprivacy, Info.plist, Mach-O Required-Reason API symbols,
    tracking SDK fingerprints, StoreKit 2 / Paywall compliance, and private API refs.
    """
    res = run_static_bundle_audit(
        app_bundle=Path(app_bundle_path),
        repo_root=Path(repo_path) if repo_path else None,
    )
    return json.dumps(res, indent=2, ensure_ascii=False)


@mcp.tool()
def live_simulator_audit(
    app_bundle_path: str,
    app_name: Optional[str] = None,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    explore_tabs: bool = True,
    mitm_seconds: int = 20,
    repo_path: Optional[str] = None,
    output_dir: Optional[str] = None,
) -> str:
    """
    Run the full ReviewGate Live iOS Simulator Audit on a pre-built `.app` bundle:
      1) Pre-ATT MITM outbound network & PrivacyInfo.xcprivacy diff (Guideline 5.1.1 / 5.1.2)
      2) 3-device (iPhone SE, iPhone 16 Pro Max, iPad Air) x Light/Dark x 200% Dynamic Type capture
      3) Optional shallow TabBar/Settings/Paywall exploration (<=35s)
      4) Optional Cloud Verdict API call returning Guideline-indexed REJECTION_RISK vs QUALITY_WARNING + agent_fix_prompt
    """
    effective_api_key = api_key or os.environ.get("REVIEWGATE_API_KEY")
    effective_api_url = resolve_api_url(api_url, effective_api_key)
    res = run_bundle_audit(
        app_bundle=Path(app_bundle_path),
        app_name=app_name,
        output_dir=Path(output_dir) if output_dir else None,
        repo_root=Path(repo_path) if repo_path else None,
        mitm_seconds=mitm_seconds,
        explore_tabs=explore_tabs,
        api_url=effective_api_url,
        api_key=effective_api_key,
    )
    return json.dumps({
        "app_name": res["app_name"],
        "bundle_id": res["bundle_id"],
        "elapsed_sec": res["elapsed_sec"],
        "artifact_dir": res["artifact_dir"],
        "contact_sheet": res["visual_matrix"].get("contact_sheet"),
        "explored_screens": res["visual_matrix"].get("exploration", {}).get("discovered_screens", []),
        "undeclared_tracker_hosts": res["mitm_privacy"].get("undeclared_tracker_hosts", []),
        "observed_content_domains": res["mitm_privacy"].get("observed_content_domains", []),
        "static_summary_findings": res["static_manifest"].get("summary_findings", []),
        "verdict": res.get("verdict"),
    }, indent=2, ensure_ascii=False)


@mcp.tool()
def get_saved_audit(app_name: str, output_dir: Optional[str] = None) -> str:
    """Return the saved JSON audit report for a previously audited app."""
    base = Path(output_dir) if output_dir else (Path.cwd() / "artifacts_out")
    p = base / app_name / "report.json"
    if not p.exists():
        return json.dumps({"error": f"No report found at {p}"})
    return p.read_text(encoding="utf-8")


def run_mcp_server() -> None:
    mcp.run()


if __name__ == "__main__":
    run_mcp_server()
