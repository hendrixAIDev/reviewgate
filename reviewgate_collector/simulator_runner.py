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
import re
import shutil
import socket
import struct
import subprocess
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import httpx

from .billing_client import (
    AGENT_UPGRADE_HINT,
    DEFAULT_REVIEWGATE_API_URL,
    BillingApiError,
    extract_sanitized_quota,
    mark_vault_key_exhausted,
    normalize_issuer_origin,
    redact_sensitive_text,
    safe_error_message,
    update_vault_key_quota_hint,
)
from .environment_doctor import (
    NETWORKSETUP_BIN,
    XCRUN_BIN,
    _is_trusted_system_executable,
    build_minimal_apple_env,
    find_mitmdump_bin,
    require_trusted_apple_tool,
    select_simulator_devices as _doctor_select_simulator_devices,
)
from .local_result import summarize_local_result, validate_verdict_payload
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


def xcode_env(developer_dir: Optional[str] = None) -> Dict[str, str]:
    return build_minimal_apple_env(developer_dir=developer_dir or detect_developer_dir())


def run_cmd(
    cmd: List[str],
    env: Optional[Dict[str, str]] = None,
    timeout: int = 180,
) -> subprocess.CompletedProcess:
    exec_cmd = list(cmd)
    if exec_cmd and exec_cmd[0] in ("xcrun", XCRUN_BIN):
        exec_cmd[0] = require_trusted_apple_tool(XCRUN_BIN, "xcrun") if sys.platform == "darwin" else XCRUN_BIN
    return subprocess.run(
        exec_cmd,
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
    if sys.platform != "darwin" or not _is_trusted_system_executable(NETWORKSETUP_BIN):
        return None
    try:
        r = subprocess.run(
            [NETWORKSETUP_BIN, "-getwebproxy", "Wi-Fi"],
            env=build_minimal_apple_env(),
            capture_output=True,
            text=True,
            timeout=5,
        )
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


class AppBundleError(ValueError):
    """The path given isn't a simulator `.app` that can be scanned."""

    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


class SimulatorRunError(RuntimeError):
    """The simulator couldn't start or install the app."""

    def __init__(self, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.hint = hint


def unexpected_error_message(exc: BaseException) -> str:
    return f"The scan stopped because of an unexpected error ({type(exc).__name__}): {_last_line(exc)}"


UNEXPECTED_ERROR_HINT = "Run `reviewgate doctor`, then scan again. If it keeps happening, open an issue on GitHub with this message."


def _recent_simulator_builds(limit: int = 3) -> List[str]:
    """Newest simulator builds in Xcode's default DerivedData folder."""
    root = Path.home() / "Library" / "Developer" / "Xcode" / "DerivedData"
    try:
        builds = [
            (p.stat().st_mtime, str(p))
            for p in root.glob("*/Build/Products/*-iphonesimulator/*.app")
            if p.is_dir() and not p.name.endswith("-Runner.app")
        ]
    except OSError:
        return []
    return [path for _mtime, path in sorted(builds, reverse=True)[:limit]]


XCODEBUILD_SIM_RECIPE = (
    "Build for the iOS Simulator first:\n"
    "  xcodebuild -scheme <YourScheme> -destination 'generic/platform=iOS Simulator' -derivedDataPath ./build build\n"
    "  reviewgate check ./build/Build/Products/Debug-iphonesimulator/<YourApp>.app"
)

_MACHO_MH_MAGIC = 0xFEEDFACE
_MACHO_MH_CIGAM = 0xCEFAEDFE
_MACHO_MH_MAGIC_64 = 0xFEEDFACF
_MACHO_MH_CIGAM_64 = 0xCFFAEDFE
_MACHO_FAT_MAGIC = 0xCAFEBABE
_MACHO_FAT_CIGAM = 0xBEBAFECA
_MACHO_FAT_MAGIC_64 = 0xCAFEBABF
_MACHO_FAT_CIGAM_64 = 0xBFBAFECA
_LC_VERSION_MIN_MACOSX = 0x24
_LC_VERSION_MIN_IPHONEOS = 0x25
_LC_BUILD_VERSION = 0x32
_CPU_TYPE_ARM64 = 0x0100000C
_PLATFORM_MACOS = 1
_PLATFORM_IOS = 2
_PLATFORM_IOSSIMULATOR = 7


def _parse_macho_slice_platforms(buf: bytes, offset: int) -> Set[int]:
    platforms: Set[int] = set()
    if offset < 0 or offset + 28 > len(buf):
        return platforms
    magic = struct.unpack_from(">I", buf, offset)[0]
    if magic in (_MACHO_MH_MAGIC_64, _MACHO_MH_MAGIC):
        endian = ">"
        is_64 = magic == _MACHO_MH_MAGIC_64
    elif magic in (_MACHO_MH_CIGAM_64, _MACHO_MH_CIGAM):
        endian = "<"
        is_64 = magic == _MACHO_MH_CIGAM_64
    else:
        return platforms
    header_size = 32 if is_64 else 28
    if offset + header_size > len(buf):
        return platforms
    _m, cputype, _cpusub, _ft, ncmds, _sizeofcmds, _flags = struct.unpack_from(f"{endian}7I", buf, offset)
    pos = offset + header_size
    for _ in range(min(ncmds, 512)):
        if pos + 8 > len(buf):
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}2I", buf, pos)
        if cmdsize < 8 or pos + cmdsize > len(buf):
            break
        if cmd == _LC_BUILD_VERSION and cmdsize >= 24:
            plat = struct.unpack_from(f"{endian}I", buf, pos + 8)[0]
            platforms.add(plat)
        elif cmd == _LC_VERSION_MIN_IPHONEOS:
            # Legacy load command: ARM64 without LC_BUILD_VERSION indicates physical iOS device
            if cputype == _CPU_TYPE_ARM64:
                platforms.add(_PLATFORM_IOS)
        elif cmd == _LC_VERSION_MIN_MACOSX:
            platforms.add(_PLATFORM_MACOS)
        pos += cmdsize
    return platforms


def _detect_macho_platforms(binary_path: Path) -> Set[int]:
    """Read Mach-O platform IDs (1=MACOS, 2=IOS, 7=IOSSIMULATOR) directly from binary headers (<1ms)."""
    try:
        with open(binary_path, "rb") as f:
            head = f.read(262_144)
    except OSError:
        return set()
    if len(head) < 8:
        return set()
    magic = struct.unpack_from(">I", head, 0)[0]
    if magic in (_MACHO_FAT_MAGIC, _MACHO_FAT_CIGAM, _MACHO_FAT_MAGIC_64, _MACHO_FAT_CIGAM_64):
        endian = ">" if magic in (_MACHO_FAT_MAGIC, _MACHO_FAT_MAGIC_64) else "<"
        is_fat64 = magic in (_MACHO_FAT_MAGIC_64, _MACHO_FAT_CIGAM_64)
        nfat = struct.unpack_from(f"{endian}I", head, 4)[0]
        entry_size = 32 if is_fat64 else 20
        out: Set[int] = set()
        for idx in range(min(nfat, 16)):
            epos = 8 + idx * entry_size
            if epos + entry_size > len(head):
                break
            if is_fat64:
                _ct, _cs, slice_off, _sz, _al, _res = struct.unpack_from(f"{endian}IIQQII", head, epos)
            else:
                _ct, _cs, slice_off, _sz, _al = struct.unpack_from(f"{endian}5I", head, epos)
            if slice_off + 65_536 <= len(head):
                out.update(_parse_macho_slice_platforms(head, slice_off))
            else:
                try:
                    with open(binary_path, "rb") as f:
                        f.seek(slice_off)
                        slice_buf = f.read(131_072)
                    out.update(_parse_macho_slice_platforms(slice_buf, 0))
                except OSError:
                    pass
        return out
    return _parse_macho_slice_platforms(head, 0)


def _find_build_hint() -> str:
    builds = _recent_simulator_builds()
    if builds:
        return "Recent simulator builds on this Mac:\n" + "\n".join(f'  "{b}"' for b in builds) + "\n\n" + XCODEBUILD_SIM_RECIPE
    return (
        f"{XCODEBUILD_SIM_RECIPE}\n\n"
        "Or build in Xcode for an iOS Simulator destination — the .app is under "
        "~/Library/Developer/Xcode/DerivedData/<YourApp>/Build/Products/Debug-iphonesimulator/."
    )


def _last_line(text: Any, limit: int = 240) -> str:
    lines = [ln.strip() for ln in str(text or "").splitlines() if ln.strip()]
    return lines[-1][:limit] if lines else "no details given"


def validate_app_bundle(app_bundle: Path) -> Tuple[str, str, str]:
    """Ensure the input is a valid pre-built iOS Simulator `.app` bundle (never raw git source or device archive)."""
    if not app_bundle.exists():
        raise AppBundleError("app_not_found", f"There's no app at {app_bundle}.", _find_build_hint())
    if app_bundle.suffix != ".app" or not app_bundle.is_dir():
        raise AppBundleError(
            "not_an_app",
            f"ReviewGate scans pre-built `.app` bundles, and {app_bundle} isn't one.",
            _find_build_hint(),
        )
    plist_path = app_bundle / "Info.plist"
    if not plist_path.exists():
        raise AppBundleError(
            "missing_info_plist",
            f"{app_bundle} has no Info.plist, so it isn't an iOS simulator build.",
            f"For a Mac app, run `reviewgate check-mac \"{app_bundle}\"` instead." if (app_bundle / "Contents").is_dir() else _find_build_hint(),
        )
    try:
        with open(plist_path, "rb") as f:
            data = plistlib.load(f)
    except Exception:
        raise AppBundleError("unreadable_info_plist", f"The Info.plist in {app_bundle} can't be read. Build the app again.")
    if not isinstance(data, dict):
        raise AppBundleError("unreadable_info_plist", f"The Info.plist in {app_bundle} can't be read. Build the app again.")
    bundle_id = str(data.get("CFBundleIdentifier") or "")
    raw_exe = str(data.get("CFBundleExecutable") or "").strip()
    exe_name = raw_exe or app_bundle.stem
    app_display_name = str(data.get("CFBundleDisplayName") or data.get("CFBundleName") or app_bundle.stem)
    if not bundle_id:
        raise AppBundleError("missing_bundle_id", f"The Info.plist in {app_bundle} has no bundle identifier. Set one in Xcode and build again.")

    # Fast-fail (<0.5s) on macOS bundles or physical-device (iphoneos) builds before booting any simulator
    dt_platform = str(data.get("DTPlatformName") or "").strip().lower()
    supported_platforms = [
        str(p).strip().lower()
        for p in (data.get("CFBundleSupportedPlatforms") or [])
        if isinstance(p, str) and p.strip()
    ]
    if dt_platform == "macosx" or ("macosx" in supported_platforms and "iphonesimulator" not in supported_platforms):
        raise AppBundleError(
            "macos_bundle_not_ios",
            f"{app_bundle.name} was built for macOS, not the iOS Simulator.",
            f"Run `reviewgate check-mac \"{app_bundle}\"` for macOS notarization and signing checks.",
        )
    if dt_platform == "iphoneos" or ("iphoneos" in supported_platforms and "iphonesimulator" not in supported_platforms):
        raise AppBundleError(
            "device_build_not_simulator",
            f"{app_bundle.name} was built for physical iOS devices (iphoneos), not the iOS Simulator.",
            XCODEBUILD_SIM_RECIPE,
        )

    exe_path = app_bundle / exe_name
    if raw_exe and not exe_path.is_file():
        raise AppBundleError(
            "missing_executable",
            f"{app_bundle.name} is missing its executable '{raw_exe}' declared in Info.plist.",
            XCODEBUILD_SIM_RECIPE,
        )

    if exe_path.is_file():
        macho_platforms = _detect_macho_platforms(exe_path)
        if _PLATFORM_IOS in macho_platforms and _PLATFORM_IOSSIMULATOR not in macho_platforms:
            raise AppBundleError(
                "device_build_not_simulator",
                f"{app_bundle.name} contains a physical-device iOS binary (iphoneos), not an iOS Simulator binary.",
                XCODEBUILD_SIM_RECIPE,
            )
        if _PLATFORM_MACOS in macho_platforms and _PLATFORM_IOSSIMULATOR not in macho_platforms:
            raise AppBundleError(
                "macos_bundle_not_ios",
                f"{app_bundle.name} contains a macOS binary, not an iOS Simulator binary.",
                f"Run `reviewgate check-mac \"{app_bundle}\"` instead.",
            )

    return bundle_id, exe_name, app_display_name


def select_simulator_devices(create_missing_devices: bool = False) -> Dict[str, Dict[str, Any]]:
    """Select iPhone SE (3rd gen), iPhone 16 Pro Max, and iPad Air 11-inch (M3) with strict form-factor checks."""
    return _doctor_select_simulator_devices(
        developer_dir=detect_developer_dir(),
        create_missing_devices=create_missing_devices,
    )


def ensure_booted(udid: str, wait_sec: int = 90) -> None:
    r = run_cmd(["xcrun", "simctl", "boot", udid])
    if r.returncode not in (0, 149) and "Unable to boot device in current state: Booted" not in r.stderr:
        raise SimulatorRunError(
            "simulator_boot_failed",
            f"The simulator didn't start: {_last_line(r.stderr)}",
            "Close the Simulator app, run `reviewgate doctor`, then scan again.",
        )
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


def _parse_launched_pid(stdout: str) -> Optional[int]:
    """Parse PID from `xcrun simctl launch` output (e.g. `com.example.app: 12345`)."""
    m = re.search(r":\s*(\d+)\s*$", (stdout or "").strip())
    return int(m.group(1)) if m else None


def _verify_hook_log_ndjson(
    stdout: str,
    *,
    expected_prefix: str,
    launched_pid: Optional[int] = None,
) -> bool:
    """Verify a genuine structured `log show --style ndjson` entry from the hooked app process.

    Rejects compact/text lines and `/usr/bin/log`'s own diagnostic argument echoes (e.g.
    `log run noninteractively ... '--predicate' 'eventMessage CONTAINS ...'`).
    """
    for raw_line in (stdout or "").splitlines():
        line = raw_line.strip()
        if not line or not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except Exception:
            continue
        if not isinstance(entry, dict):
            continue
        ev_type = entry.get("eventType")
        if ev_type is not None and ev_type != "logEvent":
            continue
        proc_path = str(entry.get("processImagePath") or "")
        if proc_path == "/usr/bin/log" or proc_path.endswith("/log"):
            continue
        msg = entry.get("eventMessage")
        if not isinstance(msg, str) or not msg.startswith(expected_prefix):
            continue
        if "--predicate" in msg or "log run noninteractively" in msg:
            continue
        if launched_pid is not None:
            pid_val = entry.get("processID")
            if pid_val is not None:
                if pid_val != launched_pid:
                    continue
            elif f"pid={launched_pid}" not in msg:
                continue
        return True
    return False


def _emit_progress(
    progress_callback: Optional[Callable[[int, int, str], None]],
    step: int,
    total: int,
    message: str,
    started_at: Optional[float] = None,
) -> None:
    if progress_callback is None:
        return
    try:
        suffix = f" (+{int(max(0.0, time.time() - started_at))}s)" if started_at is not None else ""
        progress_callback(step, total, f"{message}{suffix}")
    except Exception:
        pass


def run_mitm_privacy_probe(
    udid: str,
    bundle_id: str,
    exe_name: str,
    static_report: Dict[str, Any],
    artifact_dir: Path,
    duration_sec: int = 25,
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
    progress_step: int = 3,
    progress_total: int = 13,
    started_at: Optional[float] = None,
) -> Dict[str, Any]:
    """Cold-boot pre-ATT MITM capture via auto-compiled libSimProxyHook.dylib + mitmdump."""
    t0 = time.time()
    mitmdump = find_mitmdump_bin()
    if not mitmdump:
        _emit_progress(
            progress_callback,
            progress_step,
            progress_total,
            "Pre-ATT network probe: skipped — mitmproxy not installed (optional)",
            started_at,
        )
        return {
            "duration_sec": duration_sec,
            "network_coverage": "SKIPPED",
            "coverage_reason": "mitmproxy isn't installed (optional), so network traffic before tracking consent wasn't checked",
            "hook_loaded": False,
            "crashed_during_mitm": None,
            "survived_5s": None,
            "total_events": 0,
            "hosts": {},
            "observed_content_domains": [],
            "undeclared_tracker_hosts": [],
            "dual_use_analytics_hosts": [],
            "plaintext_http_count": 0,
            "findings": [],
            "elapsed_sec": round(time.time() - t0, 2),
        }

    _emit_progress(
        progress_callback,
        progress_step,
        progress_total,
        "Preparing SimProxyHook dylib (compiling if not cached)...",
        started_at,
    )
    proxy_dylib = ensure_proxy_hook_dylib()
    _emit_progress(
        progress_callback,
        progress_step,
        progress_total,
        f"Running pre-ATT network & cold-launch probe ({duration_sec}s capture)...",
        started_at,
    )
    port = find_free_port()
    run_id = uuid.uuid4().hex
    mitm_jsonl = artifact_dir / "mitm_flows.jsonl"
    mitm_ready_file = artifact_dir / "mitm_ready.json"
    mitm_log = artifact_dir / "mitmdump.log"
    for stale_path in (mitm_ready_file, mitm_jsonl):
        if stale_path.exists():
            try:
                stale_path.unlink()
            except OSError:
                pass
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

    mitm_env = build_minimal_apple_env()
    mitm_env["REVIEWGATE_MITM_OUT"] = str(mitm_jsonl)
    mitm_env["REVIEWGATE_MITM_READY"] = str(mitm_ready_file)
    mitm_env["REVIEWGATE_MITM_RUN_ID"] = run_id

    with open(mitm_log, "w", encoding="utf-8") as logf:
        mitm_proc = subprocess.Popen(mitm_cmd, env=mitm_env, stdout=logf, stderr=subprocess.STDOUT)

    hook_loaded = False
    survived_5s = False
    crashed_during_mitm = False
    mitm_startup_rc: Optional[int] = None
    mitm_pre_term_rc: Optional[int] = None
    launched_pid: Optional[int] = None
    expected_hook_prefix = f"[ReviewGateHook] Active -> 127.0.0.1:{port} run={run_id}"
    try:
        time.sleep(2.0)
        mitm_startup_rc = mitm_proc.poll()
        launch_env = xcode_env()
        launch_env["SIMCTL_CHILD_DYLD_INSERT_LIBRARIES"] = str(proxy_dylib)
        launch_env["SIMCTL_CHILD_REVIEWGATE_PROXY_HOST"] = "127.0.0.1"
        launch_env["SIMCTL_CHILD_REVIEWGATE_PROXY_PORT"] = str(port)
        launch_env["SIMCTL_CHILD_REVIEWGATE_PROXY_ENABLED"] = "1"
        launch_env["SIMCTL_CHILD_REVIEWGATE_RUN_ID"] = run_id

        launch_res = run_cmd(["xcrun", "simctl", "launch", udid, bundle_id], env=launch_env, timeout=30)
        launched_pid = _parse_launched_pid(launch_res.stdout)
        first_wait = min(5, duration_sec)
        time.sleep(first_wait)
        survived_5s = check_process_running(udid, exe_name, bundle_id)
        rem = max(0, duration_sec - first_wait)
        if rem > 0 and survived_5s:
            time.sleep(rem)
        alive_end = check_process_running(udid, exe_name, bundle_id)
        crashed_during_mitm = not alive_end

        log_chk = run_cmd(
            ["xcrun", "simctl", "spawn", udid, "log", "show", "--last", "2m", "--style", "ndjson",
             "--predicate", f'eventMessage BEGINSWITH "{expected_hook_prefix}"'],
            timeout=20,
        )
        hook_loaded = _verify_hook_log_ndjson(
            log_chk.stdout or "",
            expected_prefix=expected_hook_prefix,
            launched_pid=launched_pid,
        )
        run_cmd(["xcrun", "simctl", "terminate", udid, bundle_id], timeout=15)
        mitm_pre_term_rc = mitm_proc.poll()
    finally:
        mitm_proc.terminate()
        try:
            mitm_proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            mitm_proc.kill()

    addon_ready = False
    if mitm_ready_file.exists():
        try:
            ready_data = json.loads(mitm_ready_file.read_text(encoding="utf-8"))
            addon_ready = (
                isinstance(ready_data, dict)
                and ready_data.get("ready") is True
                and ready_data.get("run_id") == run_id
            )
        except Exception:
            addon_ready = False

    flow_file_exists = mitm_jsonl.exists()
    flows = []
    if flow_file_exists:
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

    coverage_reason: Optional[str] = None
    if mitm_startup_rc is not None:
        network_coverage = "UNKNOWN"
        coverage_reason = f"mitmdump exited during startup (code {mitm_startup_rc})"
    elif mitm_pre_term_rc is not None:
        network_coverage = "UNKNOWN"
        coverage_reason = f"mitmdump exited before capture finished (code {mitm_pre_term_rc})"
    elif not addon_ready:
        network_coverage = "UNKNOWN"
        coverage_reason = "mitmproxy addon did not confirm listener readiness for this run"
    elif len(flows) > 0:
        network_coverage = "CAPTURED"
    elif hook_loaded:
        network_coverage = "CAPTURED"
    else:
        network_coverage = "UNKNOWN"
        coverage_reason = "proxy hook did not confirm active interception for this launch"

    if network_coverage == "UNKNOWN" and coverage_reason:
        findings.append(f"INCOMPLETE_AUDIT (5.1.2): Pre-ATT network capture failed ({coverage_reason})")

    har_summary = {
        "duration_sec": duration_sec,
        "network_coverage": network_coverage,
        "coverage_reason": coverage_reason,
        "upstream_proxy": upstream,
        "addon_ready": addon_ready,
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
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
    progress_offset: int = 4,
    progress_total: int = 13,
    started_at: Optional[float] = None,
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
    viewport_labels = {
        "iphone_small_light_default": (1, "iPhone Small (Light, Default)"),
        "iphone_small_dark_default": (2, "iPhone Small (Dark, Default)"),
        "iphone_small_light_a11y200": (3, "iPhone Small (Light, 200% Font)"),
        "iphone_large_light_default": (4, "iPhone Large (Light, Default)"),
        "ipad_light_default": (5, "iPad (Light, Default)"),
        "ipad_dark_a11y200": (6, "iPad (Dark, 200% Font)"),
    }
    launch_failures: List[str] = []
    viewport_liveness: Dict[str, bool] = {}

    def capture_one(
        udid: str,
        appearance: str,
        content_size: str,
        key: str,
        settle_sec: float = 4.0,
        keep_running: bool = False,
        step_num: Optional[int] = None,
    ):
        vp_idx, vp_label = viewport_labels.get(key, (1, key))
        _emit_progress(
            progress_callback,
            step_num if step_num is not None else (progress_offset + vp_idx - 1),
            progress_total,
            f"Capturing viewport {vp_idx}/6: {vp_label}...",
            started_at,
        )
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
    explore_shift = 1 if explore_tabs else 0
    try:
        ensure_booted(d_small["udid"])
        ins_s = run_cmd(["xcrun", "simctl", "install", d_small["udid"], str(app_bundle)], timeout=60)
        if ins_s.returncode != 0:
            launch_failures.append(f"iphone_small: install_failed ({ins_s.stderr.strip()[:120]})")
        else:
            capture_one(
                d_small["udid"],
                "light",
                "large",
                "iphone_small_light_default",
                settle_sec=4.5,
                keep_running=False,
                step_num=progress_offset,
            )

            # Gate 3: Shallow TabBar / SegmentedControl exploration (safe read-only, monotonic deadline <=35s)
            if explore_tabs and "iphone_small_light_default" in screenshots:
                _emit_progress(
                    progress_callback,
                    progress_offset + 1,
                    progress_total,
                    f"Exploring additional tabs & settings on {d_small['name']} (<={int(explore_budget_sec)}s)...",
                    started_at,
                )
                exploration_result = explore_additional_screens(
                    udid=d_small["udid"],
                    bundle_id=bundle_id,
                    baseline_screenshot=Path(screenshots["iphone_small_light_default"]),
                    out_dir=artifact_dir / "explored_screens",
                    developer_dir=dev_dir,
                    max_extra_screens=2,
                    max_duration_sec=explore_budget_sec,
                )

            capture_one(
                d_small["udid"],
                "dark",
                "large",
                "iphone_small_dark_default",
                settle_sec=3.5,
                step_num=progress_offset + 1 + explore_shift,
            )
            capture_one(
                d_small["udid"],
                "light",
                "accessibility-extra-extra-extra-large",
                "iphone_small_light_a11y200",
                settle_sec=3.5,
                step_num=progress_offset + 2 + explore_shift,
            )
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
            capture_one(
                d_large["udid"],
                "light",
                "large",
                "iphone_large_light_default",
                settle_sec=4.5,
                step_num=progress_offset + 3 + explore_shift,
            )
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
            capture_one(
                d_ipad["udid"],
                "light",
                "large",
                "ipad_light_default",
                settle_sec=4.5,
                step_num=progress_offset + 4 + explore_shift,
            )
            capture_one(
                d_ipad["udid"],
                "dark",
                "accessibility-extra-extra-extra-large",
                "ipad_dark_a11y200",
                settle_sec=3.5,
                step_num=progress_offset + 5 + explore_shift,
            )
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
    issuer_origin = normalize_issuer_origin(api_url)
    # Guard official hosted origin before reading/uploading artifacts when unauthenticated
    if not api_key and not fallback_api_key and issuer_origin == normalize_issuer_origin(DEFAULT_REVIEWGATE_API_URL):
        raise BillingApiError(
            safe_error_message("unauthorized"),
            status_code=401,
            error_code="unauthorized",
            detail={"error": "unauthorized"},
        )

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
        used_key = api_key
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
                used_key = fallback_api_key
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
            base_msg = safe_error_message(err_code, f"Verdict API rejected request (HTTP {resp.status_code}).")
            is_quota = resp.status_code == 402 or err_code == "quota_exceeded"
            msg = f"{base_msg} {AGENT_UPGRADE_HINT}" if is_quota else base_msg
            detail_payload: Dict[str, Any] = {"error": err_code}
            safe_quota = extract_sanitized_quota(body)
            if safe_quota is not None:
                detail_payload["quota"] = safe_quota
            if is_quota:
                detail_payload["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
            raise BillingApiError(
                redact_sensitive_text(msg, extra_secrets=(api_key, fallback_api_key)),
                status_code=resp.status_code,
                error_code=err_code,
                detail=detail_payload,
            )

        resp.raise_for_status()
        try:
            raw_verdict = resp.json()
        except Exception as exc:
            raise BillingApiError(
                safe_error_message("malformed_upstream_response"),
                status_code=resp.status_code,
                error_code="malformed_upstream_response",
            ) from exc
        try:
            validated = validate_verdict_payload(raw_verdict, require_provider=True)
        except ValueError as exc:
            raise BillingApiError(
                safe_error_message("malformed_upstream_response"),
                status_code=resp.status_code,
                error_code="malformed_upstream_response",
            ) from exc
        if used_key:
            safe_q = extract_sanitized_quota(validated)
            if safe_q is not None:
                try:
                    update_vault_key_quota_hint(used_key, issuer_origin, int(safe_q["remaining"]))
                except Exception:
                    pass
        return validated


def _cloud_error_from(exc: Exception) -> BillingApiError:
    if isinstance(exc, httpx.HTTPStatusError):
        code, status = "cloud_verdict_failed", exc.response.status_code
    elif isinstance(exc, httpx.HTTPError):
        code, status = "network_error", 0
    else:
        code, status = "malformed_upstream_response", 0
    return BillingApiError(safe_error_message(code), status_code=status, error_code=code)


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
    progress_callback: Optional[Callable[[int, int, str], None]] = None,
) -> Dict[str, Any]:
    """Run full local ReviewGate collector pipeline against a pre-built `.app` bundle."""
    total_t0 = time.time()
    explore_step = 1 if explore_tabs else 0
    save_step = 10 + explore_step
    cloud_step = save_step + 1
    total_steps = cloud_step if api_url else save_step
    # Fail fast with structured EnvironmentSetupError on non-macOS or missing Xcode
    dev_dir = detect_developer_dir()
    app_bundle = Path(app_bundle).expanduser().resolve()
    bundle_id, exe_name, display_name = validate_app_bundle(app_bundle)
    resolved_name = app_name or display_name or app_bundle.stem

    # Verify iOS Simulator runtime & all 3 required form-factor devices before creating artifacts
    devices = select_simulator_devices()
    dev_names = ", ".join(
        str((devices.get(slot) or {}).get("name") or slot)
        for slot in ("iphone_small", "iphone_large", "ipad")
    )
    _emit_progress(
        progress_callback,
        1,
        total_steps,
        f"Validated {app_bundle.name} ({bundle_id}) | Xcode: {dev_dir} | Simulators: {dev_names} "
        "(temporary appearance/app launch probes will run on these simulators)",
        total_t0,
    )

    artifact_dir = Path(output_dir or (Path.cwd() / "artifacts_out" / resolved_name)).resolve()
    artifact_dir.mkdir(parents=True, exist_ok=True)

    # 1) Static bundle audit
    _emit_progress(
        progress_callback,
        2,
        total_steps,
        "Running static Info.plist, PrivacyInfo.xcprivacy & Mach-O analysis...",
        total_t0,
    )
    static_report = run_static_bundle_audit(app_bundle, repo_root)

    # 2) Run pre-ATT MITM + crash check on small iPhone
    small_udid = devices["iphone_small"]["udid"]

    mitm_report: Dict[str, Any] = {}
    crash_and_logs: Dict[str, Any] = {}
    try:
        ensure_booted(small_udid)
        run_cmd(["xcrun", "simctl", "uninstall", small_udid, bundle_id], timeout=30)
        ins = run_cmd(["xcrun", "simctl", "install", small_udid, str(app_bundle)], timeout=60)
        if ins.returncode != 0:
            raise SimulatorRunError(
                "app_install_failed",
                f"The simulator couldn't install {app_bundle.name}: {_last_line(ins.stderr)}",
                "Check that this is a simulator build (its folder name ends in -iphonesimulator) and that its "
                "minimum iOS version isn't newer than your simulator.",
            )

        probe_start_ts = time.time()
        mitm_report = run_mitm_privacy_probe(
            udid=small_udid,
            bundle_id=bundle_id,
            exe_name=exe_name,
            static_report=static_report,
            artifact_dir=artifact_dir,
            duration_sec=mitm_seconds,
            progress_callback=progress_callback,
            progress_step=3,
            progress_total=total_steps,
            started_at=total_t0,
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
        progress_callback=progress_callback,
        progress_offset=4,
        progress_total=total_steps,
        started_at=total_t0,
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

    full_report["local_result"] = summarize_local_result(full_report)

    report_path = artifact_dir / "report.json"
    report_path.write_text(json.dumps(full_report, indent=2, ensure_ascii=False), encoding="utf-8")
    _emit_progress(
        progress_callback,
        save_step,
        total_steps,
        f"Saved local report & contact_sheet.png -> {artifact_dir}",
        total_t0,
    )

    if api_url:
        _emit_progress(
            progress_callback,
            cloud_step,
            total_steps,
            "Submitting contact sheet for Cloud Verdict...",
            total_t0,
        )
        try:
            full_report["verdict"] = submit_to_verdict_api(
                api_url=api_url,
                report=full_report,
                api_key=api_key,
                fallback_api_key=fallback_api_key,
                provider_override=provider_override,
            )
        except (BillingApiError, httpx.HTTPError, ValueError) as exc:
            # The local scan already finished, so hand its report over with the cloud error.
            err = exc if isinstance(exc, BillingApiError) else _cloud_error_from(exc)
            err.local_report = full_report
            raise err from None
        full_report["elapsed_sec"] = round(time.time() - total_t0, 2)
        report_path.write_text(json.dumps(full_report, indent=2, ensure_ascii=False), encoding="utf-8")

    return full_report


run_simulator_audit = run_bundle_audit
