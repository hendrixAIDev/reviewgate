"""ReviewGate iOS Simulator Runner (strictly consumes pre-built `.app` bundles).

Executes:
  1. Static bundle audit (PrivacyInfo.xcprivacy, Info.plist, Mach-O Required-Reason API & StoreKit symbols)
  2. Cold-boot pre-ATT MITM privacy & network audit via auto-built `libSimProxyHook.dylib` + `mitmdump`
  3. Crash report & simulator error log inspection (distinguishing unsigned entitlement crashes)
  4. 3-device (`iPhone SE 3rd gen`, `iPhone 16 Pro Max`, `iPad Air 11-inch (M3)`) x Light/Dark x 200% Font visual matrix
  5. Optional shallow multi-screen exploration (`--explore-tabs`, default enabled, <=35s)
  6. Optional submission to `verdict-api` (`POST /v1/verdict`)
"""

from __future__ import annotations

import base64
import json
import os
import plistlib
import shutil
import socket
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import httpx

from .billing_client import (
    AGENT_UPGRADE_HINT,
    BillingApiError,
    mark_vault_key_exhausted,
    normalize_issuer_origin,
    redact_sensitive_text,
    safe_error_message,
)
from .navigator import explore_additional_screens
from .privacy_storekit_rules import evaluate_live_network_privacy, run_static_bundle_audit
from .proxy_hook.builder import detect_developer_dir, ensure_proxy_hook_dylib
from .visual_heuristics import analyze_screenshot_set, build_contact_sheet

MITM_ADDON_PATH = Path(__file__).parent / "mitm_addon.py"
MITM_CA_PEM = Path.home() / ".mitmproxy" / "mitmproxy-ca-cert.pem"

SIM_NOISE_SUBSTRINGS = (
    "libxpc.dylib",
    "load_eligibility_plist",
    "com.apple.app_launch_measurement",
    "Failed to send CA Event",
    "CoreAnalytics",
    "RBSServiceErrorDomain",
)


def find_mitmdump_bin() -> Optional[str]:
    for candidate in (
        shutil.which("mitmdump"),
        str(Path.home() / ".local" / "bin" / "mitmdump"),
        "/opt/homebrew/bin/mitmdump",
    ):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def xcode_env(developer_dir: Optional[str] = None) -> Dict[str, str]:
    env = os.environ.copy()
    env["DEVELOPER_DIR"] = developer_dir or detect_developer_dir()
    return env


def run_cmd(
    cmd: List[str],
    env: Optional[Dict[str, str]] = None,
    timeout: int = 180,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        env=env or xcode_env(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def detect_host_upstream_proxy() -> Optional[str]:
    try:
        r = subprocess.run(["networksetup", "-getwebproxy", "Wi-Fi"], capture_output=True, text=True, timeout=5)
        enabled = False
        server = ""
        port = ""
        for line in r.stdout.splitlines():
            if line.startswith("Enabled:"):
                enabled = "Yes" in line
            elif line.startswith("Server:"):
                server = line.split(":", 1)[1].strip()
            elif line.startswith("Port:"):
                port = line.split(":", 1)[1].strip()
        if enabled and server and port and port != "0":
            return f"http://{server}:{port}"
    except Exception:
        pass
    return None


def validate_app_bundle(app_bundle: Path) -> Tuple[str, str, str]:
    """Ensure the input is a valid pre-built `.app` bundle (never raw git source)."""
    if not app_bundle.exists() or not app_bundle.is_dir():
        raise ValueError(f"App bundle not found: {app_bundle}")
    if app_bundle.suffix != ".app":
        raise ValueError(f"ReviewGate strictly consumes pre-built `.app` bundles (got: {app_bundle})")
    plist_path = app_bundle / "Info.plist"
    if not plist_path.exists():
        raise ValueError(f"Invalid .app bundle (missing Info.plist): {app_bundle}")
    with open(plist_path, "rb") as f:
        data = plistlib.load(f)
    bundle_id = str(data.get("CFBundleIdentifier") or "")
    exe_name = str(data.get("CFBundleExecutable") or app_bundle.stem)
    app_display_name = str(data.get("CFBundleDisplayName") or data.get("CFBundleName") or app_bundle.stem)
    if not bundle_id:
        raise ValueError(f"Missing CFBundleIdentifier in {plist_path}")
    return bundle_id, exe_name, app_display_name


def select_simulator_devices() -> Dict[str, Dict[str, str]]:
    """Select iPhone SE (3rd gen), iPhone 16 Pro Max, and iPad Air 11-inch (M3) with fallbacks."""
    r = run_cmd(["xcrun", "simctl", "list", "devices", "available", "--json"])
    if r.returncode != 0:
        raise RuntimeError(f"simctl list devices failed: {r.stderr}")
    data = json.loads(r.stdout)
    ios_devices = []
    for runtime_id, devs in data.get("devices", {}).items():
        if "SimRuntime.iOS" not in runtime_id:
            continue
        for d in devs:
            if d.get("isAvailable"):
                dc = dict(d)
                dc["runtime"] = runtime_id
                ios_devices.append(dc)
    if not ios_devices:
        raise RuntimeError("No available iOS Simulator runtimes/devices found.")

    def pick(preferred: List[str], prefix: str) -> Dict[str, str]:
        for sub in preferred:
            for d in ios_devices:
                if sub.lower() in d["name"].lower():
                    return d
        for d in ios_devices:
            if d["name"].startswith(prefix):
                return d
        return ios_devices[0]

    return {
        "iphone_small": pick(["iPhone SE (3rd generation)", "iPhone SE", "iPhone 16e", "iPhone 16"], "iPhone"),
        "iphone_large": pick(["iPhone 16 Pro Max", "iPhone 15 Pro Max", "iPhone 16 Plus"], "iPhone"),
        "ipad": pick(["iPad Air 11-inch (M3)", "iPad Air 11-inch", "iPad Pro 11-inch", "iPad (A16)", "iPad"], "iPad"),
    }


def ensure_booted(udid: str, wait_sec: int = 90) -> None:
    r = run_cmd(["xcrun", "simctl", "boot", udid])
    if r.returncode not in (0, 149) and "Unable to boot device in current state: Booted" not in r.stderr:
        raise RuntimeError(f"Failed to boot simulator {udid}: {r.stderr}")
    run_cmd(["xcrun", "simctl", "bootstatus", udid, "-b"], timeout=wait_sec)
    if MITM_CA_PEM.exists():
        run_cmd(["xcrun", "simctl", "keychain", udid, "add-root-cert", str(MITM_CA_PEM)], timeout=30)


def shutdown_device(udid: str) -> None:
    run_cmd(["xcrun", "simctl", "shutdown", udid], timeout=30)


def check_process_running(udid: str, exe_name: str, bundle_id: str = "") -> bool:
    """Check exact target app process liveness via `launchctl list` (excludes widget/appex extension labels)."""
    r = run_cmd(["xcrun", "simctl", "spawn", udid, "launchctl", "list"], timeout=15)
    if r.returncode != 0:
        return False
    for line in r.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            parts = line.split()
        if len(parts) < 3:
            continue
        pid_str, _status, label = parts[0].strip(), parts[1].strip(), parts[2].strip()
        if not pid_str.isdigit():
            continue
        if bundle_id:
            # Exact UIKitApplication:<bundle_id>[...] or exact bundle_id match (excludes <bundle_id>.WidgetExtension)
            if label == bundle_id or label.startswith(f"UIKitApplication:{bundle_id}[") or label == f"UIKitApplication:{bundle_id}":
                return True
        if exe_name and label == exe_name:
            return True
    return False


def collect_crash_reports(exe_name: str, since_ts: float) -> List[str]:
    diag_dir = Path.home() / "Library" / "Logs" / "DiagnosticReports"
    hits = []
    if diag_dir.exists():
        for p in diag_dir.iterdir():
            if p.suffix in (".ips", ".crash") and exe_name.lower() in p.name.lower():
                if p.stat().st_mtime >= since_ts - 5:
                    hits.append(str(p))
    return sorted(hits)


def collect_sim_error_logs(udid: str, exe_name: str) -> Dict[str, Any]:
    pred = f'process == "{exe_name}" AND (messageType == error OR messageType == fault)'
    r = run_cmd(
        ["xcrun", "simctl", "spawn", udid, "log", "show", "--last", "2m", "--style", "compact", "--predicate", pred],
        timeout=30,
    )
    raw_lines: List[str] = []
    app_lines: List[str] = []
    for ln in r.stdout.splitlines():
        ln_s = ln.strip()
        if not ln_s or ln_s.startswith("Timestamp") or ln_s.startswith("Filtering"):
            continue
        raw_lines.append(ln_s[:240])
        if not any(noise in ln_s for noise in SIM_NOISE_SUBSTRINGS):
            app_lines.append(ln_s[:240])

    def dedup(arr: List[str]) -> List[str]:
        seen = set()
        out = []
        for l in arr:
            key = l[32:] if len(l) > 32 else l
            if key not in seen:
                seen.add(key)
                out.append(l)
        return out

    uniq_raw = dedup(raw_lines)
    uniq_app = dedup(app_lines)
    return {
        "raw_error_count": len(uniq_raw),
        "app_specific_error_count": len(uniq_app),
        "app_specific_error_logs_sample": uniq_app[:15],
        "raw_error_sample": uniq_raw[:10],
    }


def run_mitm_privacy_probe(
    udid: str,
    bundle_id: str,
    exe_name: str,
    static_report: Dict[str, Any],
    artifact_dir: Path,
    duration_sec: int = 25,
) -> Dict[str, Any]:
    """Cold-boot pre-ATT MITM capture via auto-compiled libSimProxyHook.dylib + mitmdump."""
    t0 = time.time()
    mitmdump = find_mitmdump_bin()
    if not mitmdump:
        return {
            "duration_sec": duration_sec,
            "network_coverage": "UNKNOWN",
            "coverage_reason": "mitmdump not installed; live pre-ATT outbound network traffic was not observed",
            "hook_loaded": False,
            "crashed_during_mitm": None,
            "survived_5s": None,
            "total_events": 0,
            "hosts": {},
            "observed_content_domains": [],
            "undeclared_tracker_hosts": [],
            "dual_use_analytics_hosts": [],
            "plaintext_http_count": 0,
            "findings": ["INCOMPLETE_AUDIT: mitmdump not installed; pre-ATT network coverage is UNKNOWN"],
            "elapsed_sec": round(time.time() - t0, 2),
        }

    proxy_dylib = ensure_proxy_hook_dylib()
    port = find_free_port()
    mitm_jsonl = artifact_dir / "mitm_flows.jsonl"
    mitm_log = artifact_dir / "mitmdump.log"
    upstream = detect_host_upstream_proxy()

    run_cmd(["xcrun", "simctl", "privacy", udid, "reset", "all", bundle_id], timeout=20)
    run_cmd(["xcrun", "simctl", "terminate", udid, bundle_id], timeout=15)

    mitm_cmd = [
        mitmdump,
        "-p", str(port),
        "--set", f"confdir={Path.home() / '.mitmproxy'}",
        "--set", "ssl_insecure=true",
        "-s", str(MITM_ADDON_PATH),
    ]
    if upstream:
        mitm_cmd.extend(["--mode", f"upstream:{upstream}"])

    mitm_env = os.environ.copy()
    mitm_env["REVIEWGATE_MITM_OUT"] = str(mitm_jsonl)

    with open(mitm_log, "w", encoding="utf-8") as logf:
        mitm_proc = subprocess.Popen(mitm_cmd, env=mitm_env, stdout=logf, stderr=subprocess.STDOUT)

    hook_loaded = False
    survived_5s = False
    crashed_during_mitm = False
    try:
        time.sleep(2.0)
        launch_env = xcode_env()
        launch_env["SIMCTL_CHILD_DYLD_INSERT_LIBRARIES"] = str(proxy_dylib)
        launch_env["SIMCTL_CHILD_REVIEWGATE_PROXY_HOST"] = "127.0.0.1"
        launch_env["SIMCTL_CHILD_REVIEWGATE_PROXY_PORT"] = str(port)
        launch_env["SIMCTL_CHILD_REVIEWGATE_PROXY_ENABLED"] = "1"

        run_cmd(["xcrun", "simctl", "launch", udid, bundle_id], env=launch_env, timeout=30)
        first_wait = min(5, duration_sec)
        time.sleep(first_wait)
        survived_5s = check_process_running(udid, exe_name, bundle_id)
        rem = max(0, duration_sec - first_wait)
        if rem > 0 and survived_5s:
            time.sleep(rem)
        alive_end = check_process_running(udid, exe_name, bundle_id)
        crashed_during_mitm = not alive_end

        log_chk = run_cmd(
            ["xcrun", "simctl", "spawn", udid, "log", "show", "--last", "2m", "--style", "compact",
             "--predicate", 'eventMessage CONTAINS "[ReviewGateHook]"'],
            timeout=20,
        )
        hook_loaded = "[ReviewGateHook]" in log_chk.stdout
        run_cmd(["xcrun", "simctl", "terminate", udid, bundle_id], timeout=15)
    finally:
        mitm_proc.terminate()
        try:
            mitm_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mitm_proc.kill()

    flows = []
    if mitm_jsonl.exists():
        for line in mitm_jsonl.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                flows.append(json.loads(line))
            except Exception:
                pass

    all_hosts: Dict[str, Any] = {}
    plaintext_http_urls: List[str] = []
    tls_pinned_hosts = set()

    for fl in flows:
        host = (fl.get("host") or "").lower().strip(".")
        if not host:
            continue
        info = all_hosts.setdefault(host, {
            "requests": 0,
            "methods": set(),
            "status_codes": set(),
            "is_apple_system": bool(fl.get("is_apple_system", False)),
            "tracker_categories": set(),
            "sensitive_signals": set(),
            "sample_paths": [],
        })
        ev = fl.get("event")
        if ev == "http_flow":
            info["requests"] += 1
            info["methods"].add(fl.get("method", ""))
            if fl.get("status_code") is not None:
                info["status_codes"].add(fl["status_code"])
            if len(info["sample_paths"]) < 5:
                info["sample_paths"].append(fl.get("path", "")[:120])
            if fl.get("is_plaintext_http"):
                plaintext_http_urls.append(fl.get("url", ""))
        elif ev == "tls_failed_client":
            tls_pinned_hosts.add(host)

        for tc in fl.get("tracker_categories", []):
            info["tracker_categories"].add(tc)
        for sig in fl.get("sensitive_signals", []):
            info["sensitive_signals"].add(sig)

    declared_domains = static_report.get("privacy_manifest", {}).get("declared_tracking_domains", [])
    hosts_summary: Dict[str, Any] = {}
    for h, v in sorted(all_hosts.items()):
        hosts_summary[h] = {
            "requests": v["requests"],
            "methods": sorted(v["methods"]),
            "status_codes": sorted(v["status_codes"]),
            "is_apple_system": v["is_apple_system"],
            "tracker_categories": sorted(v["tracker_categories"]),
            "sensitive_signals": sorted(v["sensitive_signals"]),
            "sample_paths": v["sample_paths"],
            "declared_in_privacy_manifest": any(h == d or h.endswith("." + d) for d in declared_domains),
        }

    # Gate 2 precision privacy diff — NEVER flags ordinary content/image CDNs!
    privacy_eval = evaluate_live_network_privacy(hosts_summary, declared_domains)
    findings = [f["message"] for f in privacy_eval["rejection_findings"]]
    findings.extend([w["message"] for w in privacy_eval.get("verification_warnings", [])])
    if plaintext_http_urls:
        findings.append(f"QUALITY_WARNING (ATS): {len(plaintext_http_urls)} plaintext HTTP request(s) observed")

    har_summary = {
        "duration_sec": duration_sec,
        "network_coverage": "CAPTURED",
        "upstream_proxy": upstream,
        "hook_loaded": hook_loaded,
        "survived_5s": survived_5s,
        "crashed_during_mitm": crashed_during_mitm,
        "total_events": len(flows),
        "hosts": hosts_summary,
        "tracker_hosts": privacy_eval["tracker_hosts"],
        "undeclared_tracker_hosts": privacy_eval["undeclared_tracker_hosts"],
        "dual_use_analytics_hosts": privacy_eval.get("dual_use_analytics_hosts", []),
        "observed_content_domains": privacy_eval["observed_content_domains"],
        "plaintext_http_count": len(plaintext_http_urls),
        "tls_pinned_hosts": sorted(tls_pinned_hosts),
        "findings": findings,
        "elapsed_sec": round(time.time() - t0, 2),
    }
    (artifact_dir / "har_summary.json").write_text(json.dumps(har_summary, indent=2, ensure_ascii=False), encoding="utf-8")
    return har_summary


def capture_viewport_matrix(
    devices: Dict[str, Dict[str, str]],
    app_name: str,
    app_bundle: Path,
    bundle_id: str,
    artifact_dir: Path,
    exe_name: str = "",
    explore_tabs: bool = True,
    explore_budget_sec: float = 35.0,
) -> Dict[str, Any]:
    """Capture 3-device x Light/Dark x Default/200% matrix + optional Gate 3 shallow screen exploration."""
    t0 = time.time()
    shots_dir = artifact_dir / "screenshots"
    shots_dir.mkdir(parents=True, exist_ok=True)
    screenshots: Dict[str, str] = {}
    device_names: Dict[str, str] = {}
    exploration_result: Dict[str, Any] = {"enabled": explore_tabs, "discovered_screens": []}
    dev_dir = detect_developer_dir()

    expected_viewports = [
        "iphone_small_light_default",
        "iphone_small_dark_default",
        "iphone_small_light_a11y200",
        "iphone_large_light_default",
        "ipad_light_default",
        "ipad_dark_a11y200",
    ]
    launch_failures: List[str] = []
    viewport_liveness: Dict[str, bool] = {}

    def capture_one(udid: str, appearance: str, content_size: str, key: str, settle_sec: float = 4.0, keep_running: bool = False):
        run_cmd(["xcrun", "simctl", "terminate", udid, bundle_id], timeout=15)
        run_cmd(["xcrun", "simctl", "ui", udid, "appearance", appearance], timeout=15)
        run_cmd(["xcrun", "simctl", "ui", udid, "content_size", content_size], timeout=15)
        run_cmd(
            ["xcrun", "simctl", "status_bar", udid, "override", "--time", "9:41", "--batteryState", "charged", "--batteryLevel", "100"],
            timeout=15,
        )
        launch_res = run_cmd(["xcrun", "simctl", "launch", udid, bundle_id], timeout=25)
        if launch_res.returncode != 0:
            launch_failures.append(f"{key}: launch_failed ({launch_res.stderr.strip()[:120]})")
            viewport_liveness[key] = False
            return
        time.sleep(settle_sec)
        # Verify target bundle process is alive in simulator before capturing screenshot
        viewport_liveness[key] = check_process_running(udid, exe_name, bundle_id)
        out_png = shots_dir / f"{key}.png"
        r = run_cmd(["xcrun", "simctl", "io", udid, "screenshot", str(out_png)], timeout=25)
        if r.returncode == 0 and out_png.exists():
            screenshots[key] = str(out_png)
        else:
            launch_failures.append(f"{key}: screenshot_failed ({r.stderr.strip()[:120]})")
        if not keep_running:
            run_cmd(["xcrun", "simctl", "terminate", udid, bundle_id], timeout=15)

    # 1) Small iPhone (iPhone SE 3rd gen)
    d_small = devices["iphone_small"]
    device_names["iphone_small"] = d_small["name"]
    try:
        ensure_booted(d_small["udid"])
        ins_s = run_cmd(["xcrun", "simctl", "install", d_small["udid"], str(app_bundle)], timeout=60)
        if ins_s.returncode != 0:
            launch_failures.append(f"iphone_small: install_failed ({ins_s.stderr.strip()[:120]})")
        else:
            capture_one(d_small["udid"], "light", "large", "iphone_small_light_default", settle_sec=4.5, keep_running=False)

            # Gate 3: Shallow TabBar / SegmentedControl exploration (safe read-only, monotonic deadline <=35s)
            if explore_tabs and "iphone_small_light_default" in screenshots:
                exploration_result = explore_additional_screens(
                    udid=d_small["udid"],
                    bundle_id=bundle_id,
                    baseline_screenshot=Path(screenshots["iphone_small_light_default"]),
                    out_dir=artifact_dir / "explored_screens",
                    developer_dir=dev_dir,
                    max_extra_screens=2,
                    max_duration_sec=explore_budget_sec,
                )

            capture_one(d_small["udid"], "dark", "large", "iphone_small_dark_default", settle_sec=3.5)
            capture_one(d_small["udid"], "light", "accessibility-extra-extra-extra-large", "iphone_small_light_a11y200", settle_sec=3.5)
            run_cmd(["xcrun", "simctl", "ui", d_small["udid"], "content_size", "large"], timeout=10)
    finally:
        shutdown_device(d_small["udid"])

    # 2) Large iPhone (iPhone 16 Pro Max)
    d_large = devices["iphone_large"]
    device_names["iphone_large"] = d_large["name"]
    try:
        ensure_booted(d_large["udid"])
        ins_l = run_cmd(["xcrun", "simctl", "install", d_large["udid"], str(app_bundle)], timeout=60)
        if ins_l.returncode != 0:
            launch_failures.append(f"iphone_large: install_failed ({ins_l.stderr.strip()[:120]})")
        else:
            capture_one(d_large["udid"], "light", "large", "iphone_large_light_default", settle_sec=4.5)
    finally:
        shutdown_device(d_large["udid"])

    # 3) iPad (iPad Air 11-inch (M3))
    d_ipad = devices["ipad"]
    device_names["ipad"] = d_ipad["name"]
    try:
        ensure_booted(d_ipad["udid"])
        ins_p = run_cmd(["xcrun", "simctl", "install", d_ipad["udid"], str(app_bundle)], timeout=60)
        if ins_p.returncode != 0:
            launch_failures.append(f"ipad: install_failed ({ins_p.stderr.strip()[:120]})")
        else:
            capture_one(d_ipad["udid"], "light", "large", "ipad_light_default", settle_sec=4.5)
            capture_one(d_ipad["udid"], "dark", "accessibility-extra-extra-extra-large", "ipad_dark_a11y200", settle_sec=3.5)
            run_cmd(["xcrun", "simctl", "ui", d_ipad["udid"], "content_size", "large"], timeout=10)
    finally:
        shutdown_device(d_ipad["udid"])

    heuristics = analyze_screenshot_set(screenshots)
    contact_sheet = build_contact_sheet(app_name, screenshots, artifact_dir / "contact_sheet.png")
    missing_viewports = [vp for vp in expected_viewports if vp not in screenshots]
    unverified_liveness = [vp for vp in expected_viewports if not viewport_liveness.get(vp, False)]

    return {
        "devices": device_names,
        "screenshots": screenshots,
        "contact_sheet": contact_sheet,
        "heuristics": heuristics,
        "visual_completeness": {
            "expected_viewports": expected_viewports,
            "captured_viewports": sorted(screenshots.keys()),
            "missing_viewports": missing_viewports,
            "launch_failures": launch_failures,
            "viewport_liveness": viewport_liveness,
            "unverified_process_liveness_viewports": unverified_liveness,
            "is_complete": len(missing_viewports) == 0 and len(launch_failures) == 0 and len(unverified_liveness) == 0 and contact_sheet is not None,
        },
        "exploration": exploration_result,
        "elapsed_sec": round(time.time() - t0, 2),
    }


def submit_to_verdict_api(
    api_url: str,
    report: Dict[str, Any],
    api_key: Optional[str] = None,
    fallback_api_key: Optional[str] = None,
    provider_override: Optional[str] = None,
    timeout_sec: float = 300.0,
) -> Dict[str, Any]:
    """POST collected contact sheet + network + static + crash telemetry to verdict-api.

    Automatically retries with `fallback_api_key` if the primary key hits a `402` or `429` quota error.
    """
    contact_sheet_path = report.get("visual_matrix", {}).get("contact_sheet")
    contact_sheet_b64 = None
    if contact_sheet_path and Path(contact_sheet_path).exists():
        contact_sheet_b64 = base64.b64encode(Path(contact_sheet_path).read_bytes()).decode("ascii")

    extra_screens_b64: Dict[str, str] = {}
    explored_meta = report.get("visual_matrix", {}).get("exploration", {}).get("discovered_screens", [])
    for scr in explored_meta:
        p = Path(scr.get("path", ""))
        if p.exists():
            extra_screens_b64[scr["screen_id"]] = base64.b64encode(p.read_bytes()).decode("ascii")

    payload = {
        "audit_mode": "full_visual",
        "app_metadata": {
            "app_name": report["app_name"],
            "bundle_id": report["bundle_id"],
            "executable": report["executable"],
            "min_os_version": report.get("static_manifest", {}).get("info_plist", {}).get("min_os_version"),
            "supports_ipad_native": report.get("static_manifest", {}).get("info_plist", {}).get("supports_ipad_native"),
        },
        "contact_sheet_b64": contact_sheet_b64,
        "extra_screens_b64": extra_screens_b64,
        "network_summary": report.get("mitm_privacy", {}),
        "static_manifest": report.get("static_manifest", {}),
        "crash_summary": report.get("crash_and_logs", {}),
        "visual_heuristics": report.get("visual_matrix", {}).get("heuristics", {}),
        "visual_completeness": report.get("visual_matrix", {}).get("visual_completeness", {}),
        "explored_screens_meta": explored_meta,
        "provider_override": provider_override,
    }

    issuer_origin = normalize_issuer_origin(api_url)
    endpoint = f"{issuer_origin}/v1/verdict"

    def _post_with_key(client: httpx.Client, key: Optional[str]) -> httpx.Response:
        headers = {"Content-Type": "application/json"}
        if key:
            headers["X-API-Key"] = key
        return client.post(endpoint, headers=headers, json=payload)

    def _extract_period_end(response: httpx.Response) -> Optional[int]:
        try:
            body = response.json()
        except Exception:
            return None
        if not isinstance(body, dict):
            return None
        detail = body.get("detail") if isinstance(body.get("detail"), dict) else {}
        quota = detail.get("quota") if isinstance(detail.get("quota"), dict) else {}
        cand = detail.get("current_period_end")
        if cand is None:
            cand = quota.get("current_period_end")
        return int(cand) if isinstance(cand, (int, float)) and int(cand) > 0 else None

    # H3: Disable automatic redirects so X-API-Key can NEVER be forwarded to a different origin!
    with httpx.Client(timeout=timeout_sec, follow_redirects=False) as client:
        resp = _post_with_key(client, api_key)
        if 300 <= resp.status_code < 400:
            raise BillingApiError(
                safe_error_message("cross_origin_redirect"),
                status_code=resp.status_code,
                error_code="cross_origin_redirect",
            )
        if resp.status_code in (402, 429):
            if api_key and resp.status_code == 402:
                try:
                    mark_vault_key_exhausted(
                        api_key,
                        issuer_origin,
                        current_period_end=_extract_period_end(resp),
                    )
                except Exception:
                    pass
            if fallback_api_key and fallback_api_key != api_key:
                resp = _post_with_key(client, fallback_api_key)
                if 300 <= resp.status_code < 400:
                    raise BillingApiError(
                        safe_error_message("cross_origin_redirect"),
                        status_code=resp.status_code,
                        error_code="cross_origin_redirect",
                    )
                if resp.status_code == 402:
                    try:
                        mark_vault_key_exhausted(
                            fallback_api_key,
                            issuer_origin,
                            current_period_end=_extract_period_end(resp),
                        )
                    except Exception:
                        pass

        if resp.status_code in (401, 402, 403, 429):
            try:
                body = resp.json()
            except Exception:
                body = {}
            detail = body.get("detail") if isinstance(body, dict) and isinstance(body.get("detail"), dict) else {}
            raw_code = str(detail.get("error") or "").strip()
            err_code = raw_code if raw_code in (
                "unauthorized",
                "quota_exceeded",
                "api_key_revoked",
                "sandbox_key_not_allowed_for_live_vlm",
                "rate_limit_exceeded",
            ) else f"http_{resp.status_code}"
            msg = f"{safe_error_message(err_code, f'Verdict API rejected request (HTTP {resp.status_code}).')} {AGENT_UPGRADE_HINT}"
            raise BillingApiError(
                redact_sensitive_text(msg, extra_secrets=(api_key, fallback_api_key)),
                status_code=resp.status_code,
                error_code=err_code,
                detail={"error": err_code, "agent_upgrade_hint": AGENT_UPGRADE_HINT},
            )

        resp.raise_for_status()
        return resp.json()


def run_bundle_audit(
    app_bundle: Path,
    app_name: Optional[str] = None,
    output_dir: Optional[Path] = None,
    repo_root: Optional[Path] = None,
    mitm_seconds: int = 25,
    explore_tabs: bool = True,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    fallback_api_key: Optional[str] = None,
    provider_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Run full local ReviewGate collector pipeline against a pre-built `.app` bundle."""
    total_t0 = time.time()
    app_bundle = Path(app_bundle).expanduser().resolve()
    bundle_id, exe_name, display_name = validate_app_bundle(app_bundle)
    resolved_name = app_name or display_name or app_bundle.stem

    artifact_dir = Path(output_dir or (Path.cwd() / "artifacts_out" / resolved_name)).resolve()
    artifact_dir.mkdir(parents=True, exist_ok=True)

    # 1) Static bundle audit
    static_report = run_static_bundle_audit(app_bundle, repo_root)

    # 2) Select simulators & run pre-ATT MITM + crash check on small iPhone
    devices = select_simulator_devices()
    small_udid = devices["iphone_small"]["udid"]

    mitm_report: Dict[str, Any] = {}
    crash_and_logs: Dict[str, Any] = {}
    try:
        ensure_booted(small_udid)
        run_cmd(["xcrun", "simctl", "uninstall", small_udid, bundle_id], timeout=30)
        ins = run_cmd(["xcrun", "simctl", "install", small_udid, str(app_bundle)], timeout=60)
        if ins.returncode != 0:
            raise RuntimeError(f"Failed to install {app_bundle}: {ins.stderr}")

        probe_start_ts = time.time()
        mitm_report = run_mitm_privacy_probe(
            udid=small_udid,
            bundle_id=bundle_id,
            exe_name=exe_name,
            static_report=static_report,
            artifact_dir=artifact_dir,
            duration_sec=mitm_seconds,
        )
        crash_reports = collect_crash_reports(exe_name, probe_start_ts)
        sim_errors = collect_sim_error_logs(small_udid, exe_name)
        crash_and_logs = {
            "survived_5s": mitm_report.get("survived_5s"),
            "crashed_during_mitm": mitm_report.get("crashed_during_mitm", False),
            "diagnostic_crash_files": crash_reports,
            **sim_errors,
        }
    except Exception:
        shutdown_device(small_udid)
        raise

    # 3) 3-device visual matrix + optional Gate 3 exploration (shuts down all 3 devices when done)
    visual_report = capture_viewport_matrix(
        devices=devices,
        app_name=resolved_name,
        app_bundle=app_bundle,
        bundle_id=bundle_id,
        artifact_dir=artifact_dir,
        exe_name=exe_name,
        explore_tabs=explore_tabs,
    )

    full_report: Dict[str, Any] = {
        "app_name": resolved_name,
        "bundle_id": bundle_id,
        "executable": exe_name,
        "app_bundle": str(app_bundle),
        "artifact_dir": str(artifact_dir),
        "static_manifest": static_report,
        "mitm_privacy": mitm_report,
        "crash_and_logs": crash_and_logs,
        "visual_matrix": visual_report,
        "verdict": None,
        "elapsed_sec": round(time.time() - total_t0, 2),
    }

    report_path = artifact_dir / "report.json"
    report_path.write_text(json.dumps(full_report, indent=2, ensure_ascii=False), encoding="utf-8")

    if api_url:
        full_report["verdict"] = submit_to_verdict_api(
            api_url=api_url,
            report=full_report,
            api_key=api_key,
            fallback_api_key=fallback_api_key,
            provider_override=provider_override,
        )
        full_report["elapsed_sec"] = round(time.time() - total_t0, 2)
        report_path.write_text(json.dumps(full_report, indent=2, ensure_ascii=False), encoding="utf-8")

    return full_report
