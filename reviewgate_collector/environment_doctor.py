"""ReviewGate macOS Environment Doctor & Zero-Friction Xcode/Simulator Onboarding.

Provides:
  - Smart Xcode.app detection (`DEVELOPER_DIR` -> `/usr/bin/xcode-select -p` -> `/Applications/Xcode*.app` -> `~/Applications/Xcode*.app`)
    with strict full-ancestry trust validation (rejecting temp paths, symlinks into untrusted/temp dirs,
    and world-writable or untrusted group-writable directory chains) that automatically bypasses
    CommandLineTools-only paths when a full Xcode.app exists on disk.
  - Pinned `/usr/bin/*` Apple system tool dispatch with a minimal allowlisted subprocess environment.
  - Curated, secret-free `EnvironmentSetupError` and `inspect_environment()` outputs that never forward
    raw subprocess stdout/stderr, rejected path strings, or raw Python exception strings, and cleanly
    handle non-UTF-8 subprocess output (`UnicodeDecodeError`).
  - Strictly mutually exclusive authoritative simulator family classification (`iphone` vs `ipad`) and
    two-pass explicit-first multi-runtime per-slot provisioning search with explicit fallback remediation.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

XCODE_APP_STORE_URL = "https://apps.apple.com/app/xcode/id497799835"
APPLE_CLT_DIR = "/Library/Developer/CommandLineTools"
XCODE_SELECT_SWITCH_CMD = "sudo xcode-select -s /Applications/Xcode.app/Contents/Developer"
SIMULATOR_RUNTIME_DOWNLOAD_CMD = "xcodebuild -downloadPlatform iOS"
SIMULATOR_RUNTIME_GUI_HINT = "Xcode -> Settings -> Components -> iOS -> Get"
MITM_OPTIONAL_NOTE = "Optional — used for cold-launch pre-ATT network capture (install optional pre-ATT capture with: brew install mitmproxy)"

# Pinned macOS Apple system tool entry points (never resolved via arbitrary PATH)
XCODE_SELECT_BIN = "/usr/bin/xcode-select"
XCRUN_BIN = "/usr/bin/xcrun"
CODESIGN_BIN = "/usr/bin/codesign"
SPCTL_BIN = "/usr/sbin/spctl"
LIPO_BIN = "/usr/bin/lipo"
PKGUTIL_BIN = "/usr/sbin/pkgutil"
HDIUTIL_BIN = "/usr/bin/hdiutil"
DISKUTIL_BIN = "/usr/sbin/diskutil"
OTOOL_BIN = "/usr/bin/otool"
NM_BIN = "/usr/bin/nm"
STRINGS_BIN = "/usr/bin/strings"
NETWORKSETUP_BIN = "/usr/sbin/networksetup"

_SAFE_SUBPROCESS_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
_SAFE_ENV_PASSTHROUGH_KEYS: Tuple[str, ...] = (
    "HOME",
    "TMPDIR",
    "LANG",
    "LC_ALL",
    "USER",
    "LOGNAME",
)

REQUIRED_SIMULATOR_SLOTS: Tuple[str, ...] = ("iphone_small", "iphone_large", "ipad")
_VALID_XCODE_SELECT_STATUSES: Tuple[str, ...] = (
    "valid_xcode",
    "command_line_tools",
    "untrusted_or_invalid",
    "unavailable",
)
_VALID_APPLE_TOOL_NAMES: Tuple[str, ...] = (
    "xcode-select",
    "xcrun",
    "codesign",
    "spctl",
    "lipo",
    "pkgutil",
    "hdiutil",
    "diskutil",
    "otool",
    "nm",
    "strings",
    "networksetup",
)

SLOT_PREFERRED_MODELS: Dict[str, List[str]] = {
    "iphone_small": [
        "iPhone SE (3rd generation)",
        "iPhone SE",
        "iPhone 16e",
        "iPhone 16",
        "iPhone 15",
    ],
    "iphone_large": [
        "iPhone 16 Pro Max",
        "iPhone 15 Pro Max",
        "iPhone 16 Plus",
        "iPhone 15 Plus",
        "iPhone 16 Pro",
    ],
    "ipad": [
        "iPad Air 11-inch (M3)",
        "iPad Air 11-inch (M2)",
        "iPad Air 11-inch",
        "iPad Pro 11-inch (M4)",
        "iPad Pro 11-inch",
        "iPad (A16)",
        "iPad",
    ],
}

_DEVICETYPE_ID_RE = re.compile(r"^com\.apple\.CoreSimulator\.SimDeviceType\.[A-Za-z0-9._-]+$")
_IOS_RUNTIME_ID_RE = re.compile(r"^com\.apple\.CoreSimulator\.SimRuntime\.iOS-[A-Za-z0-9._-]+$")
_SIM_UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$")
_SAFE_STATE_RE = re.compile(r"^[A-Za-z0-9 _-]{1,32}$")


def _is_valid_rfc4122_uuid(value: Any) -> bool:
    """Return True iff `value` is a canonical 8-4-4-4-12 hyphenated RFC 4122 UUID."""
    if not isinstance(value, str):
        return False
    s = value.strip()
    if not _SIM_UUID_RE.match(s):
        return False
    try:
        return uuid.UUID(s).variant == uuid.RFC_4122
    except ValueError:
        return False
_SAFE_PLATFORM_TOKEN_RE = re.compile(r"^[A-Za-z0-9._-]{1,32}$")
_SAFE_DEVICE_NAME_RE = re.compile(r"^[A-Za-z0-9 .()\-]{1,120}$")
_SYSTEM_TMP_PREFIXES: Tuple[str, ...] = ("/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp")

_CURATED_SIMCTL_SUMMARIES: Dict[str, str] = {
    "simctl_timeout": "Timed out while querying iOS Simulators via /usr/bin/xcrun simctl.",
    "simctl_exec_error": "Unable to execute /usr/bin/xcrun simctl on this Mac.",
    "simctl_failed": "xcrun simctl exited with a non-zero status while listing iOS Simulators.",
    "simctl_invalid_json": "xcrun simctl returned malformed JSON output while listing iOS Simulators.",
    "simctl_decode_error": "xcrun simctl returned non-UTF-8 output while querying or creating iOS Simulators.",
    "simctl_create_failed": "Unable to create one or more missing iOS Simulator devices via xcrun simctl create.",
    "simctl_create_timeout": "Timed out while creating missing iOS Simulator device(s) via /usr/bin/xcrun simctl create.",
    "simctl_create_exec_error": "Unable to execute /usr/bin/xcrun simctl create on this Mac.",
    "xcode_select_decode_error": "/usr/bin/xcode-select returned non-UTF-8 output.",
    "apple_tool_missing": "Required Apple system developer binary is missing or untrusted under /usr/bin.",
}

_KNOWN_ERROR_CODES = frozenset(
    {
        "unsupported_os",
        "xcode_missing",
        "ios_simulator_runtime_missing",
        "ios_simulator_devices_missing",
        "macho_tools_missing",
        "environment_setup_error",
        *_CURATED_SIMCTL_SUMMARIES.keys(),
    }
)


def _decode_subprocess_stdout(raw: Any) -> Tuple[Optional[str], bool]:
    """Decode bytes/str subprocess stdout as strict UTF-8 without leaking raw decode exceptions."""
    if raw is None:
        return "", True
    if isinstance(raw, bytes):
        try:
            return raw.decode("utf-8"), True
        except UnicodeDecodeError:
            return None, False
    if isinstance(raw, str):
        try:
            raw.encode("utf-8")
            return raw, True
        except UnicodeEncodeError:
            return None, False
    return None, False


def _sanitize_plan_list(raw_plans: Optional[Sequence[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    clean: List[Dict[str, Any]] = []
    if not raw_plans:
        return clean
    for item in raw_plans:
        if not isinstance(item, dict):
            continue
        slot = item.get("slot")
        name = item.get("name")
        dt_id = item.get("device_type")
        rt_id = item.get("runtime")
        verified = item.get("verified", True)
        if (
            slot in REQUIRED_SIMULATOR_SLOTS
            and isinstance(name, str)
            and _SAFE_DEVICE_NAME_RE.match(name)
            and isinstance(dt_id, str)
            and _DEVICETYPE_ID_RE.match(dt_id)
            and isinstance(rt_id, str)
            and _IOS_RUNTIME_ID_RE.match(rt_id)
            and type(verified) is bool
        ):
            clean.append(
                {
                    "slot": slot,
                    "name": name,
                    "device_type": dt_id,
                    "runtime": rt_id,
                    "verified": verified,
                }
            )
    return clean


def _sanitize_error_details(raw_details: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Strictly type-check and allowlist every error detail field (never passes raw arbitrary text)."""
    if not isinstance(raw_details, dict):
        return {}
    clean: Dict[str, Any] = {}

    if "os" in raw_details and isinstance(raw_details["os"], str) and _SAFE_PLATFORM_TOKEN_RE.match(raw_details["os"]):
        clean["os"] = raw_details["os"]
    if "arch" in raw_details and isinstance(raw_details["arch"], str) and _SAFE_PLATFORM_TOKEN_RE.match(raw_details["arch"]):
        clean["arch"] = raw_details["arch"]

    if "returncode" in raw_details and type(raw_details["returncode"]) is int:
        clean["returncode"] = raw_details["returncode"]

    if "command_line_tools_only" in raw_details and type(raw_details["command_line_tools_only"]) is bool:
        clean["command_line_tools_only"] = raw_details["command_line_tools_only"]

    if "xcode_select_status" in raw_details and raw_details["xcode_select_status"] in _VALID_XCODE_SELECT_STATUSES:
        clean["xcode_select_status"] = raw_details["xcode_select_status"]

    if "developer_dir" in raw_details and isinstance(raw_details["developer_dir"], str):
        cand = Path(raw_details["developer_dir"])
        if _is_valid_xcode_developer_dir(cand):
            clean["developer_dir"] = str(cand.resolve())

    if "xcode_select_dir" in raw_details:
        xs_val = raw_details["xcode_select_dir"]
        if xs_val is None:
            clean["xcode_select_dir"] = None
        elif isinstance(xs_val, str):
            if os.path.normpath(xs_val) == APPLE_CLT_DIR:
                clean["xcode_select_dir"] = APPLE_CLT_DIR
            elif "developer_dir" in clean and _is_valid_xcode_developer_dir(Path(xs_val)) and str(Path(xs_val).resolve()) == clean["developer_dir"]:
                clean["xcode_select_dir"] = clean["developer_dir"]
            else:
                clean["xcode_select_dir"] = None

    if "app_store_url" in raw_details and raw_details["app_store_url"] == XCODE_APP_STORE_URL:
        clean["app_store_url"] = XCODE_APP_STORE_URL

    if "gui_alternative" in raw_details and raw_details["gui_alternative"] == SIMULATOR_RUNTIME_GUI_HINT:
        clean["gui_alternative"] = SIMULATOR_RUNTIME_GUI_HINT

    if "tool" in raw_details and raw_details["tool"] in _VALID_APPLE_TOOL_NAMES:
        clean["tool"] = raw_details["tool"]

    for slot_key in ("missing_slots", "unresolved_slots", "unverified_slots"):
        if slot_key in raw_details and isinstance(raw_details[slot_key], list):
            valid_slots = [s for s in raw_details[slot_key] if s in REQUIRED_SIMULATOR_SLOTS]
            if valid_slots:
                clean[slot_key] = valid_slots

    if "available_runtimes" in raw_details and isinstance(raw_details["available_runtimes"], list):
        valid_rts = [
            rt for rt in raw_details["available_runtimes"]
            if isinstance(rt, str) and _IOS_RUNTIME_ID_RE.match(rt)
        ]
        clean["available_runtimes"] = valid_rts

    for err_key in ("error_code", "runtimes_error_code", "devicetypes_error_code"):
        if err_key in raw_details and raw_details[err_key] in _CURATED_SIMCTL_SUMMARIES:
            clean[err_key] = raw_details[err_key]

    if "provisioning_errors" in raw_details and isinstance(raw_details["provisioning_errors"], list):
        clean_prov: List[Dict[str, Any]] = []
        for item in raw_details["provisioning_errors"]:
            if not isinstance(item, dict):
                continue
            slot = item.get("slot")
            err_code = item.get("code")
            if slot in REQUIRED_SIMULATOR_SLOTS and err_code in _CURATED_SIMCTL_SUMMARIES:
                entry: Dict[str, Any] = {"slot": slot, "code": err_code}
                rc = item.get("returncode")
                if type(rc) is int:
                    entry["returncode"] = rc
                clean_prov.append(entry)
        if clean_prov:
            clean["provisioning_errors"] = clean_prov

    return clean


def _make_curated_simctl_step(
    err_code: str,
    developer_dir: Optional[str],
    xcode_select_dir: Optional[str],
) -> Dict[str, Optional[str]]:
    safe_code = err_code if err_code in _CURATED_SIMCTL_SUMMARIES else "simctl_failed"
    summary = _CURATED_SIMCTL_SUMMARIES[safe_code]
    cmd = _format_developer_cmd("xcrun simctl list devices available", developer_dir, xcode_select_dir)
    agent_inst = (
        "Check that Xcode's first-launch license has been accepted (`sudo xcodebuild -license accept`) "
        "and CoreSimulator is healthy, then re-run `check_environment`."
    )
    return {
        "code": safe_code,
        "summary": summary,
        "command": cmd,
        "agent_instruction": agent_inst,
    }


def _render_curated_error_fields(
    code: str,
    details: Dict[str, Any],
    plans: Sequence[Dict[str, Any]],
) -> Tuple[str, str, Optional[str], List[Dict[str, Optional[str]]]]:
    """Deterministically render `(code, message, agent_hint, remediation_steps)` strictly from curated templates."""
    safe_code = code if code in _KNOWN_ERROR_CODES else "environment_setup_error"
    dev_dir = details.get("developer_dir")
    xs_dir = details.get("xcode_select_dir")

    if safe_code == "unsupported_os":
        os_name = details.get("os") or sys.platform
        summary = (
            f"Apple's iOS Simulator and Mach-O tools require macOS with Xcode (detected platform: {os_name}). "
            "Run ReviewGate on a local Mac (inside Claude Code, Codex, or Cursor) or a macOS CI runner. "
            "Static Info.plist/PrivacyInfo.xcprivacy checks and `get_billing_status` remain available on this OS."
        )
        agent_inst = (
            "Inform the user that ReviewGate's live iOS Simulator and Mach-O binary audits require macOS with Xcode. "
            "Suggest running ReviewGate inside Claude Code, Codex, or Cursor on a local Mac. "
            "Note that `get_billing_status` and static Info.plist / PrivacyInfo.xcprivacy checks still work here."
        )
        step = {"code": "unsupported_os", "summary": summary, "command": None, "agent_instruction": agent_inst}
        return safe_code, summary, agent_inst, [step]

    if safe_code == "xcode_missing":
        clt_only = bool(details.get("command_line_tools_only", False))
        if clt_only:
            intro = (
                "Only Xcode Command Line Tools were found (no full Xcode.app with iPhoneSimulator SDK). "
                "Apple's `simctl` and `iphonesimulator` SDK require full Xcode."
            )
        else:
            intro = "No full Xcode.app installation was found on this Mac."
        summary = (
            f"{intro} Install Xcode from the Mac App Store ({XCODE_APP_STORE_URL}), open it once to finish "
            f"first-launch setup, then switch `xcode-select` to Xcode.app."
        )
        message = (
            f"{intro} Install Xcode from {XCODE_APP_STORE_URL}, launch it once, "
            f"and run `{XCODE_SELECT_SWITCH_CMD}`."
        )
        agent_inst = (
            f"Guide the user to install full Xcode from the Mac App Store ({XCODE_APP_STORE_URL}) if not already "
            f"installed, launch Xcode once, and run `{XCODE_SELECT_SWITCH_CMD}` (with user permission), then "
            "re-run `check_environment` or `live_simulator_audit`."
        )
        step = {
            "code": "xcode_missing",
            "summary": summary,
            "command": XCODE_SELECT_SWITCH_CMD,
            "agent_instruction": agent_inst,
        }
        return safe_code, message, agent_inst, [step]

    if safe_code == "ios_simulator_runtime_missing":
        cmd = _format_developer_cmd(SIMULATOR_RUNTIME_DOWNLOAD_CMD, dev_dir, xs_dir)
        summary = (
            "Xcode is installed, and Apple's iOS Simulator runtime component (~7 GB) just needs to be downloaded "
            f"once via `{SIMULATOR_RUNTIME_DOWNLOAD_CMD}` (GUI alternative: {SIMULATOR_RUNTIME_GUI_HINT})."
        )
        agent_inst = (
            "Ask the user for permission to run `xcodebuild -downloadPlatform iOS` on their Mac "
            "(downloads Apple's official iOS Simulator runtime), then re-run `live_simulator_audit`."
        )
        step = {
            "code": "ios_simulator_runtime_missing",
            "summary": summary,
            "command": cmd,
            "agent_instruction": agent_inst,
        }
        return safe_code, summary, agent_inst, [step]

    if safe_code == "ios_simulator_devices_missing":
        missing_slots = list(details.get("missing_slots") or REQUIRED_SIMULATOR_SLOTS)
        unresolved_slots = list(details.get("unresolved_slots") or [])
        unverified_slots = list(details.get("unverified_slots") or [])
        steps = _build_missing_devices_remediation(
            missing_slots=missing_slots,
            plans=plans,
            unresolved_slots=unresolved_slots,
            unverified_slots=unverified_slots,
            developer_dir=dev_dir,
            xcode_select_dir=xs_dir,
        )
        for diag_key in ("runtimes_error_code", "devicetypes_error_code"):
            diag_code = details.get(diag_key)
            if diag_code in _CURATED_SIMCTL_SUMMARIES:
                steps.append(_make_curated_simctl_step(diag_code, dev_dir, xs_dir))
        slots_str = ", ".join(missing_slots)
        message = (
            f"Missing required iOS Simulator form-factor slot(s): {slots_str}. "
            "ReviewGate requires distinct iPhone and iPad simulator instances and will not substitute "
            "an iPhone for the iPad slot."
        )
        agent_inst = steps[0]["agent_instruction"] if steps else None
        return safe_code, message, agent_inst, steps

    if safe_code == "apple_tool_missing":
        tool_name = details.get("tool") or "xcrun"
        summary = _CURATED_SIMCTL_SUMMARIES["apple_tool_missing"]
        agent_inst = (
            f"Inform the user that Apple's system binary `{tool_name}` under `/usr/bin` is missing or "
            "has untrusted permissions on this Mac. Verify Xcode / macOS system tools before retrying."
        )
        step = {
            "code": "apple_tool_missing",
            "summary": summary,
            "command": XCODE_SELECT_SWITCH_CMD,
            "agent_instruction": agent_inst,
        }
        return safe_code, summary, agent_inst, [step]

    if safe_code in _CURATED_SIMCTL_SUMMARIES:
        step = _make_curated_simctl_step(safe_code, dev_dir, xs_dir)
        return safe_code, step["summary"] or _CURATED_SIMCTL_SUMMARIES[safe_code], step["agent_instruction"], [step]

    if safe_code == "macho_tools_missing":
        summary = "Required macOS Mach-O inspection tools (/usr/bin/otool, /usr/bin/nm, /usr/bin/strings) are unavailable."
        agent_inst = (
            f"Ask the user to verify Xcode Command Line Tools / Xcode toolchain ({XCODE_SELECT_SWITCH_CMD}) "
            "so `/usr/bin/otool`, `/usr/bin/nm`, and `/usr/bin/strings` are available."
        )
        step = {
            "code": "macho_tools_missing",
            "summary": summary,
            "command": XCODE_SELECT_SWITCH_CMD,
            "agent_instruction": agent_inst,
        }
        return safe_code, summary, agent_inst, [step]

    summary = "ReviewGate environment prerequisites are not satisfied on this machine."
    agent_inst = "Run `check_environment` or `reviewgate doctor` to inspect missing prerequisites."
    step = {"code": "environment_setup_error", "summary": summary, "command": None, "agent_instruction": agent_inst}
    return "environment_setup_error", summary, agent_inst, [step]


class EnvironmentSetupError(RuntimeError):
    """Structured, curated setup error for missing macOS/Xcode/Simulator prerequisites.

    Always renders `message`, `agent_hint`, `remediation_steps`, and `details` from fixed curated
    templates and strictly validated typed fields — never forwards arbitrary raw text.
    """

    def __init__(
        self,
        code: str,
        message: Optional[str] = None,
        *,
        remediation_steps: Optional[List[Dict[str, Optional[str]]]] = None,
        agent_hint: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        plans: Optional[Sequence[Dict[str, Any]]] = None,
    ) -> None:
        # Ignore unvalidated raw message/agent_hint/remediation_steps; render strictly from curated templates.
        _ = (message, remediation_steps, agent_hint)
        self.details = _sanitize_error_details(details)
        self._plans = _sanitize_plan_list(plans)
        safe_code, curated_msg, curated_hint, curated_steps = _render_curated_error_fields(
            code, self.details, self._plans
        )
        self.code = safe_code
        self.message = curated_msg
        self.agent_hint = curated_hint
        self.remediation_steps = curated_steps
        super().__init__(curated_msg)

    def to_mcp_payload(self) -> Dict[str, Any]:
        clean_details = _sanitize_error_details(self.details)
        clean_plans = _sanitize_plan_list(self._plans)
        safe_code, curated_msg, curated_hint, curated_steps = _render_curated_error_fields(
            self.code, clean_details, clean_plans
        )
        payload: Dict[str, Any] = {
            "status": "environment_not_ready",
            "code": safe_code,
            "message": curated_msg,
            "agent_hint": curated_hint,
            "remediation_steps": curated_steps,
        }
        if clean_details:
            payload["details"] = clean_details
        return payload


def build_minimal_apple_env(developer_dir: Optional[str] = None) -> Dict[str, str]:
    """Build a minimal allowlisted subprocess environment for Apple developer tools.

    Never inherits arbitrary secrets or untrusted PATH entries, and never passes an
    unvalidated DEVELOPER_DIR.
    """
    env: Dict[str, str] = {"PATH": _SAFE_SUBPROCESS_PATH}
    for key in _SAFE_ENV_PASSTHROUGH_KEYS:
        val = os.environ.get(key)
        if val:
            env[key] = val
    if developer_dir:
        env["DEVELOPER_DIR"] = developer_dir
    return env


def find_mitmdump_bin() -> Optional[str]:
    for candidate in (
        shutil.which("mitmdump"),
        str(Path.home() / ".local" / "bin" / "mitmdump"),
        "/opt/homebrew/bin/mitmdump",
    ):
        if candidate and Path(candidate).exists():
            return candidate
    return None


def _version_sort_tuple(text: str) -> Tuple[int, ...]:
    nums = [int(n) for n in re.findall(r"\d+", text or "")]
    return tuple(nums) if nums else (0,)


def _xcode_app_sort_key(app_path: Path) -> Tuple[int, Tuple[int, ...], str]:
    name = app_path.name
    is_beta = 1 if "beta" in name.lower() else 0
    neg_version = tuple(-v for v in _version_sort_tuple(name))
    return (is_beta, neg_version, name.lower())


def _temp_prefixes() -> Tuple[str, ...]:
    prefixes = list(_SYSTEM_TMP_PREFIXES)
    try:
        raw_tmp = os.path.normpath(tempfile.gettempdir())
        if raw_tmp:
            prefixes.append(raw_tmp)
        real_tmp = os.path.realpath(raw_tmp)
        if real_tmp:
            prefixes.append(real_tmp)
    except OSError:
        pass
    seen: set[str] = set()
    out: List[str] = []
    for p in prefixes:
        norm = os.path.normpath(p)
        if norm and norm != "/" and norm not in seen:
            seen.add(norm)
            out.append(norm)
    return tuple(out)


def _is_temp_path(path_str: str) -> bool:
    norm = os.path.normpath(path_str)
    for prefix in _temp_prefixes():
        if norm == prefix or norm.startswith(prefix + os.sep):
            return True
    return False


def _allowed_owner_uids() -> Tuple[int, ...]:
    if hasattr(os, "getuid"):
        uids = {0, os.getuid()}
        if hasattr(os, "geteuid"):
            uids.add(os.geteuid())
        return tuple(uids)
    return (0,)


def _is_trusted_dir_component(st: os.stat_result, *, strict_mode: bool) -> bool:
    """Validate ownership and permissions on a single directory component."""
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid not in _allowed_owner_uids():
        return False
    if bool(st.st_mode & 0o002):
        return False
    if bool(st.st_mode & 0o020):
        if strict_mode:
            return False
        if not (st.st_uid == 0 and st.st_gid in (0, 80)):
            return False
    return True


def _strict_tail_index(path: Path) -> int:
    """Return the index in `path.parts` where strict `(mode & 0o022) == 0` enforcement begins."""
    parts = path.parts
    for idx, part in enumerate(parts):
        if part.endswith(".app"):
            return idx
    return max(1, len(parts) - 1)


def _validate_canonical_dir_chain(resolved_dir: Path, *, strict_from_idx: Optional[int] = None) -> bool:
    """Walk every directory component of a resolved canonical path from `/` down to `resolved_dir`."""
    if not resolved_dir.is_absolute():
        return False
    if _is_temp_path(str(resolved_dir)):
        return False
    parts = resolved_dir.parts
    if not parts or parts[0] != os.sep:
        return False
    strict_idx = _strict_tail_index(resolved_dir) if strict_from_idx is None else strict_from_idx

    cur = Path(parts[0])
    try:
        root_st = os.lstat(cur)
        if not _is_trusted_dir_component(root_st, strict_mode=False):
            return False
        for idx in range(1, len(parts)):
            cur = cur / parts[idx]
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                return False
            if not _is_trusted_dir_component(st, strict_mode=(idx >= strict_idx)):
                return False
    except OSError:
        return False
    return True


def _validate_raw_path_chain(raw_path: Path, *, _depth: int = 0) -> bool:
    """Walk every component of a raw path via `lstat`, validating every symlink hop and resolved chain."""
    if _depth > 8:
        return False
    raw_str = str(raw_path)
    if not raw_str or "\x00" in raw_str or not raw_path.is_absolute():
        return False
    if ".." in raw_path.parts:
        return False
    if _is_temp_path(raw_str):
        return False

    parts = raw_path.parts
    strict_idx = _strict_tail_index(raw_path)
    allowed_uids = _allowed_owner_uids()

    cur = Path(parts[0])
    try:
        root_st = os.lstat(cur)
        if not _is_trusted_dir_component(root_st, strict_mode=False):
            return False
        for idx in range(1, len(parts)):
            cur = cur / parts[idx]
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                if st.st_uid not in allowed_uids:
                    return False
                link_target = os.readlink(cur)
                hop_path = (
                    Path(link_target)
                    if os.path.isabs(link_target)
                    else Path(os.path.normpath(str(cur.parent / link_target)))
                )
                if _is_temp_path(str(hop_path)):
                    return False
                if not _validate_raw_path_chain(hop_path, _depth=_depth + 1):
                    return False
                resolved_step = cur.resolve(strict=True)
                if _is_temp_path(str(resolved_step)):
                    return False
                if not _validate_canonical_dir_chain(resolved_step):
                    return False
            else:
                if not _is_trusted_dir_component(st, strict_mode=(idx >= strict_idx)):
                    return False
    except OSError:
        return False
    return True


def _is_trusted_system_executable(bin_path: str) -> bool:
    """Verify a pinned Apple system executable under /usr/bin or /usr/sbin."""
    try:
        p = Path(bin_path)
        if not p.is_absolute() or ".." in p.parts or "\x00" in bin_path:
            return False
        if _is_temp_path(bin_path):
            return False
        cur = Path(p.parts[0])
        for part in p.parts[1:-1]:
            cur = cur / part
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                return False
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or bool(st.st_mode & 0o022):
                return False
        fst = os.lstat(p)
        if stat.S_ISLNK(fst.st_mode):
            if fst.st_uid != 0:
                return False
            resolved = p.resolve(strict=True)
            if _is_temp_path(str(resolved)):
                return False
            if not _validate_canonical_dir_chain(resolved.parent, strict_from_idx=1):
                return False
            fst = os.stat(resolved)
        if not stat.S_ISREG(fst.st_mode):
            return False
        if fst.st_uid != 0 or bool(fst.st_mode & 0o022):
            return False
        if not bool(fst.st_mode & 0o111) or not os.access(bin_path, os.X_OK):
            return False
        return True
    except OSError:
        return False


def require_trusted_apple_tool(bin_path: str, tool_name: str) -> str:
    """Verify a pinned Apple system binary on macOS or fail closed with `EnvironmentSetupError`."""
    if sys.platform != "darwin":
        raise _make_unsupported_os_error()
    if not _is_trusted_system_executable(bin_path):
        raise EnvironmentSetupError(code="apple_tool_missing", details={"tool": tool_name})
    return bin_path


def _is_command_line_tools_path(path_str: Optional[str]) -> bool:
    if not path_str:
        return False
    norm = os.path.normpath(path_str)
    return "CommandLineTools" in Path(norm).parts


def _is_valid_xcode_developer_dir(candidate: Path) -> bool:
    """Return True iff `candidate` is a full-ancestry-trusted Xcode `Contents/Developer` with iPhoneSimulator.platform."""
    try:
        raw_str = str(candidate)
        if not raw_str or "\x00" in raw_str or not candidate.is_absolute():
            return False
        if ".." in candidate.parts:
            return False
        if _is_temp_path(raw_str) or _is_command_line_tools_path(raw_str):
            return False

        if not _validate_raw_path_chain(candidate):
            return False

        resolved_dev = candidate.resolve(strict=True)
        if _is_temp_path(str(resolved_dev)) or _is_command_line_tools_path(str(resolved_dev)):
            return False
        if not _validate_canonical_dir_chain(resolved_dev):
            return False

        raw_sim_platform = candidate / "Platforms" / "iPhoneSimulator.platform"
        if not _validate_raw_path_chain(raw_sim_platform):
            return False
        resolved_sim_platform = raw_sim_platform.resolve(strict=True)
        if _is_temp_path(str(resolved_sim_platform)):
            return False
        if not _validate_canonical_dir_chain(resolved_sim_platform):
            return False

        return True
    except OSError:
        return False


def _get_xcode_select_dir() -> Optional[str]:
    """Run pinned `/usr/bin/xcode-select -p` in binary mode; returns raw decoded single line or None."""
    if not _is_trusted_system_executable(XCODE_SELECT_BIN):
        return None
    try:
        res = subprocess.run(
            [XCODE_SELECT_BIN, "-p"],
            env=build_minimal_apple_env(developer_dir=None),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError, UnicodeDecodeError):
        return None
    if res.returncode != 0:
        return None
    decoded, ok = _decode_subprocess_stdout(res.stdout)
    if not ok or not decoded:
        return None
    out = decoded.strip()
    if out and out.startswith("/") and len(out) <= 512 and "\n" not in out and "\r" not in out and "\x00" not in out:
        return out
    return None


def _classify_xcode_select(raw_xs: Optional[str]) -> Tuple[Optional[str], str]:
    """Classify `xcode-select -p` output into `(safe_canonical_path_or_none, status_enum)`.

    Never returns rejected or unvalidated paths — only the exact fixed CLT literal
    `"/Library/Developer/CommandLineTools"` or a validated canonical full Xcode `Developer` path.
    """
    if not raw_xs:
        return None, "unavailable"
    norm = os.path.normpath(raw_xs)
    if norm == APPLE_CLT_DIR:
        return APPLE_CLT_DIR, "command_line_tools"
    cand = Path(raw_xs)
    if _is_valid_xcode_developer_dir(cand):
        return str(cand.resolve()), "valid_xcode"
    return None, "untrusted_or_invalid"


def _public_xcode_select_dir(
    safe_xs_path: Optional[str],
    xs_status: str,
    validated_developer_dir: Optional[str],
) -> Optional[str]:
    """Emit concrete `xcode_select_dir` ONLY when it equals validated `developer_dir` or exact CLT literal."""
    if xs_status == "command_line_tools" and safe_xs_path == APPLE_CLT_DIR:
        return APPLE_CLT_DIR
    if xs_status == "valid_xcode" and safe_xs_path and validated_developer_dir and safe_xs_path == validated_developer_dir:
        return validated_developer_dir
    return None


def _iter_scanned_xcode_developer_dirs() -> List[Path]:
    """Return candidate Xcode `Contents/Developer` directories in priority order."""
    candidates: List[Path] = []
    seen: set[str] = set()

    def _add(p: Path) -> None:
        key = str(p)
        if key not in seen:
            seen.add(key)
            candidates.append(p)

    for apps_root in (Path("/Applications"), Path.home() / "Applications"):
        default_app = apps_root / "Xcode.app"
        _add(default_app / "Contents" / "Developer")
        try:
            if apps_root.is_dir():
                matched = sorted(
                    (p for p in apps_root.glob("Xcode*.app") if p.name != "Xcode.app"),
                    key=_xcode_app_sort_key,
                )
                for app_path in matched:
                    _add(app_path / "Contents" / "Developer")
        except OSError:
            continue

    return candidates


def _make_unsupported_os_error() -> EnvironmentSetupError:
    return EnvironmentSetupError(
        code="unsupported_os",
        details={"os": sys.platform, "arch": platform.machine()},
    )


def _make_xcode_missing_error(
    xcode_select_dir: Optional[str],
    xcode_select_status: str,
    clt_present: bool,
) -> EnvironmentSetupError:
    return EnvironmentSetupError(
        code="xcode_missing",
        details={
            "xcode_select_dir": xcode_select_dir,
            "xcode_select_status": xcode_select_status,
            "command_line_tools_only": clt_present,
            "app_store_url": XCODE_APP_STORE_URL,
        },
    )


def resolve_xcode_status() -> Dict[str, Any]:
    """Inspect macOS Xcode installation without raising and without echoing rejected paths."""
    if sys.platform != "darwin":
        return {
            "installed": False,
            "developer_dir": None,
            "xcode_select_dir": None,
            "xcode_select_status": "unavailable",
            "command_line_tools_only": False,
            "clt_present": False,
        }

    raw_xs = _get_xcode_select_dir()
    safe_xs_path, xs_status = _classify_xcode_select(raw_xs)

    env_dev = (os.environ.get("DEVELOPER_DIR") or "").strip()
    clt_default = Path(APPLE_CLT_DIR)
    clt_present = xs_status == "command_line_tools" or clt_default.is_dir()

    detected_dev: Optional[str] = None

    # 1. Explicit DEVELOPER_DIR env var if set and points to a trusted full Xcode (NOT CLT-only)
    if env_dev and not _is_command_line_tools_path(env_dev):
        env_path = Path(env_dev)
        if _is_valid_xcode_developer_dir(env_path):
            detected_dev = str(env_path.resolve())

    # 2. xcode-select -p if validated as a trusted full Xcode
    if detected_dev is None and xs_status == "valid_xcode" and safe_xs_path:
        detected_dev = safe_xs_path

    # 3. Scan /Applications/Xcode.app, /Applications/Xcode*.app, ~/Applications/Xcode*.app
    if detected_dev is None:
        for candidate in _iter_scanned_xcode_developer_dirs():
            if _is_valid_xcode_developer_dir(candidate):
                detected_dev = str(candidate.resolve())
                break

    public_xs = _public_xcode_select_dir(safe_xs_path, xs_status, detected_dev)
    installed = detected_dev is not None
    return {
        "installed": installed,
        "developer_dir": detected_dev,
        "xcode_select_dir": public_xs,
        "xcode_select_status": xs_status,
        "command_line_tools_only": (not installed) and clt_present,
        "clt_present": clt_present,
    }


def detect_developer_dir() -> str:
    """Locate a valid full Xcode `Contents/Developer` directory or raise `EnvironmentSetupError`."""
    if sys.platform != "darwin":
        raise _make_unsupported_os_error()

    status = resolve_xcode_status()
    if status["installed"] and status["developer_dir"]:
        return str(status["developer_dir"])

    raise _make_xcode_missing_error(
        xcode_select_dir=status.get("xcode_select_dir"),
        xcode_select_status=str(status.get("xcode_select_status") or "unavailable"),
        clt_present=bool(status.get("clt_present")),
    )


def _format_developer_cmd(
    cmd: str,
    developer_dir: Optional[str],
    xcode_select_dir: Optional[str],
) -> str:
    """Prefix DEVELOPER_DIR when active xcode-select differs from auto-detected Xcode.app."""
    if developer_dir and (not xcode_select_dir or os.path.normpath(xcode_select_dir) != os.path.normpath(developer_dir)):
        return f"DEVELOPER_DIR={shlex.quote(developer_dir)} {cmd}"
    return cmd


def _make_runtime_missing_error(
    developer_dir: str,
    xcode_select_dir: Optional[str] = None,
) -> EnvironmentSetupError:
    return EnvironmentSetupError(
        code="ios_simulator_runtime_missing",
        details={
            "developer_dir": developer_dir,
            "xcode_select_dir": xcode_select_dir,
            "gui_alternative": SIMULATOR_RUNTIME_GUI_HINT,
        },
    )


def _make_simctl_error(
    err_info: Dict[str, Any],
    developer_dir: str,
    xcode_select_dir: Optional[str] = None,
    extra_details: Optional[Dict[str, Any]] = None,
) -> EnvironmentSetupError:
    err_code = str(err_info.get("code") or "simctl_failed")
    if err_code not in _CURATED_SIMCTL_SUMMARIES:
        err_code = "simctl_failed"
    details: Dict[str, Any] = {
        "developer_dir": developer_dir,
        "xcode_select_dir": xcode_select_dir,
        "error_code": err_code,
    }
    rc = err_info.get("returncode")
    if type(rc) is int:
        details["returncode"] = rc
    if isinstance(extra_details, dict):
        details.update(extra_details)
    return EnvironmentSetupError(code=err_code, details=details)


def _classify_device_family(record: Dict[str, Any], *, is_devicetype: bool = False) -> Optional[str]:
    """Strictly mutually exclusive device-family classifier (`'iphone'`, `'ipad'`, or `None`).

    Authoritative precedence (a custom display name can NEVER override authoritative metadata):
      1. If `deviceTypeIdentifier` (or `identifier` for devicetypes) is non-empty:
         classify strictly from that identifier (`SimDeviceType.iPad` -> `'ipad'`,
         `SimDeviceType.iPhone` -> `'iphone'`, anything else -> `None`).
      2. Else if `productFamily` is non-empty:
         classify strictly from `productFamily` (`'iPad'` -> `'ipad'`, `'iPhone'` -> `'iphone'`, else `None`).
      3. Only when BOTH are absent/empty, fall back to display `name` prefix (`'ipad'` / `'iphone'`).
    """
    if is_devicetype:
        dt_id = str(record.get("identifier") or record.get("deviceTypeIdentifier") or "").strip()
    else:
        dt_id = str(record.get("deviceTypeIdentifier") or "").strip()

    if dt_id:
        dt_lower = dt_id.lower()
        if "simdevicetype.ipad" in dt_lower:
            return "ipad"
        if "simdevicetype.iphone" in dt_lower:
            return "iphone"
        return None

    pf = str(record.get("productFamily") or "").strip()
    if pf:
        pf_lower = pf.lower()
        if pf_lower == "ipad":
            return "ipad"
        if pf_lower == "iphone":
            return "iphone"
        return None

    name_lower = str(record.get("name") or "").strip().lower()
    if name_lower.startswith("ipad"):
        return "ipad"
    if name_lower.startswith("iphone"):
        return "iphone"
    return None


def _runtime_version_key(runtime_id: str) -> Tuple[int, ...]:
    # Sort descending by numeric iOS version (e.g. iOS-18-6 > iOS-17-5)
    return tuple(-v for v in _version_sort_tuple(runtime_id))


def _select_devices_from_available(
    ios_devices: Sequence[Dict[str, Any]],
) -> Tuple[Dict[str, Optional[Dict[str, Any]]], List[str]]:
    """Select iphone_small, iphone_large, and ipad strictly within their own authoritative family."""
    ordered = sorted(
        ios_devices,
        key=lambda d: (_runtime_version_key(str(d.get("runtime") or "")), str(d.get("name") or "")),
    )
    iphone_devices: List[Dict[str, Any]] = []
    ipad_devices: List[Dict[str, Any]] = []
    for dev in ordered:
        family = _classify_device_family(dev, is_devicetype=False)
        if family == "iphone":
            iphone_devices.append(dev)
        elif family == "ipad":
            ipad_devices.append(dev)

    def _pick(pool: List[Dict[str, Any]], preferred: List[str]) -> Optional[Dict[str, Any]]:
        if not pool:
            return None
        for sub in preferred:
            sub_l = sub.lower()
            for d in pool:
                if sub_l in str(d.get("name") or "").lower():
                    return d
        return pool[0]

    selected: Dict[str, Optional[Dict[str, Any]]] = {
        "iphone_small": _pick(iphone_devices, SLOT_PREFERRED_MODELS["iphone_small"]),
        "iphone_large": _pick(iphone_devices, SLOT_PREFERRED_MODELS["iphone_large"]),
        "ipad": _pick(ipad_devices, SLOT_PREFERRED_MODELS["ipad"]),
    }
    missing = [slot for slot in REQUIRED_SIMULATOR_SLOTS if selected[slot] is None]
    return selected, missing


def _public_device_summary(device: Optional[Dict[str, Any]]) -> Optional[Dict[str, str]]:
    if not isinstance(device, dict):
        return None
    out: Dict[str, str] = {}
    name = device.get("name")
    if isinstance(name, str) and name.strip() and "\n" not in name and "\r" not in name and "\x00" not in name:
        out["name"] = name.strip()[:120]
    udid = device.get("udid")
    if isinstance(udid, str) and _is_valid_rfc4122_uuid(udid):
        out["udid"] = udid.strip()
    runtime = device.get("runtime")
    if isinstance(runtime, str) and _IOS_RUNTIME_ID_RE.match(runtime.strip()):
        out["runtime"] = runtime.strip()
    state = device.get("state")
    if isinstance(state, str) and _SAFE_STATE_RE.match(state.strip()):
        out["state"] = state.strip()
    return out or None


def _run_simctl_json(
    args: List[str],
    developer_dir: str,
    timeout: int = 20,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Run pinned `/usr/bin/xcrun simctl` in binary mode with minimal env; never returns raw stderr/stdout/exception text."""
    if not _is_trusted_system_executable(XCRUN_BIN):
        return None, {"code": "apple_tool_missing", "returncode": None}

    env = build_minimal_apple_env(developer_dir=developer_dir)
    try:
        res = subprocess.run(
            [XCRUN_BIN, "simctl", *args],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None, {"code": "simctl_timeout", "returncode": None}
    except UnicodeDecodeError:
        return None, {"code": "simctl_decode_error", "returncode": None}
    except (OSError, subprocess.SubprocessError):
        return None, {"code": "simctl_exec_error", "returncode": None}

    rc = int(res.returncode)
    if rc != 0:
        return None, {"code": "simctl_failed", "returncode": rc}

    decoded, ok = _decode_subprocess_stdout(res.stdout)
    if not ok or decoded is None:
        return None, {"code": "simctl_decode_error", "returncode": rc}

    try:
        parsed = json.loads(decoded)
    except json.JSONDecodeError:
        return None, {"code": "simctl_invalid_json", "returncode": rc}
    if not isinstance(parsed, dict):
        return None, {"code": "simctl_invalid_json", "returncode": rc}
    return parsed, None


def _extract_available_ios_devices(devices_payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    ios_devices: List[Dict[str, Any]] = []
    raw_devices = devices_payload.get("devices")
    if not isinstance(raw_devices, dict):
        return ios_devices
    for runtime_id, devs in raw_devices.items():
        if not isinstance(runtime_id, str) or "SimRuntime.iOS" not in runtime_id:
            continue
        if not isinstance(devs, list):
            continue
        for dev in devs:
            if isinstance(dev, dict) and dev.get("isAvailable") and _is_valid_rfc4122_uuid(dev.get("udid")):
                dc = dict(dev)
                dc["udid"] = str(dev["udid"]).strip()
                dc["runtime"] = runtime_id
                ios_devices.append(dc)
    return ios_devices


def _extract_available_ios_runtimes(
    runtimes_payload: Optional[Dict[str, Any]],
    ios_devices: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """Extract sorted available iOS runtimes preserving three capability states:

      - `'explicit_list'`: `supportedDeviceTypes` present as a non-empty list
      - `'explicit_empty'`: `supportedDeviceTypes` present as an empty list `[]`
      - `'unknown_capabilities'`: `supportedDeviceTypes` absent or `None`
    """
    runtimes: List[Dict[str, Any]] = []
    seen_ids: set[str] = set()

    if isinstance(runtimes_payload, dict) and isinstance(runtimes_payload.get("runtimes"), list):
        for rt in runtimes_payload["runtimes"]:
            if not isinstance(rt, dict):
                continue
            rt_id = str(rt.get("identifier") or "").strip()
            if not _IOS_RUNTIME_ID_RE.match(rt_id) or not rt.get("isAvailable", False):
                continue
            if rt_id in seen_ids:
                continue
            seen_ids.add(rt_id)

            has_key = "supportedDeviceTypes" in rt and rt["supportedDeviceTypes"] is not None
            raw_supported = rt.get("supportedDeviceTypes")
            if has_key and isinstance(raw_supported, list):
                if len(raw_supported) > 0:
                    cap_state = "explicit_list"
                    supported_list: Optional[List[Any]] = list(raw_supported)
                else:
                    cap_state = "explicit_empty"
                    supported_list = []
            else:
                cap_state = "unknown_capabilities"
                supported_list = None

            raw_ver = str(rt.get("version") or "").strip()
            safe_ver = raw_ver if re.fullmatch(r"[0-9A-Za-z._-]{1,32}", raw_ver) else ""
            raw_name = str(rt.get("name") or "").strip()
            safe_name = (
                raw_name[:64]
                if raw_name and "\n" not in raw_name and "\r" not in raw_name and "\x00" not in raw_name
                else (f"iOS {safe_ver}".strip() if safe_ver else rt_id)
            )
            runtimes.append(
                {
                    "identifier": rt_id,
                    "name": safe_name,
                    "version": safe_ver,
                    "capability_state": cap_state,
                    "supportedDeviceTypes": supported_list,
                }
            )

    # Fallback: synthesize runtime records if devices exist on an iOS runtime even if runtimes query failed/empty
    for dev in ios_devices:
        rt_id = str(dev.get("runtime") or "").strip()
        if _IOS_RUNTIME_ID_RE.match(rt_id) and rt_id not in seen_ids:
            seen_ids.add(rt_id)
            ver_parts = [str(n) for n in _version_sort_tuple(rt_id)]
            ver = ".".join(ver_parts) if ver_parts != ["0"] else ""
            runtimes.append(
                {
                    "identifier": rt_id,
                    "name": f"iOS {ver}".strip() if ver else rt_id,
                    "version": ver,
                    "capability_state": "unknown_capabilities",
                    "supportedDeviceTypes": None,
                }
            )

    runtimes.sort(key=lambda rt: (_runtime_version_key(rt["identifier"]), rt["identifier"]))
    return runtimes


def _choose_devicetype_for_slot(
    slot: str,
    devicetypes: Sequence[Dict[str, Any]],
) -> Optional[Dict[str, str]]:
    want_family = "ipad" if slot == "ipad" else "iphone"
    pool: List[Dict[str, str]] = []
    for dt in devicetypes:
        if not isinstance(dt, dict):
            continue
        dt_id = str(dt.get("identifier") or "").strip()
        dt_name = str(dt.get("name") or "").strip()
        if (
            not dt_id
            or not dt_name
            or not _DEVICETYPE_ID_RE.match(dt_id)
            or not _SAFE_DEVICE_NAME_RE.match(dt_name)
        ):
            continue
        if _classify_device_family(dt, is_devicetype=True) == want_family:
            pool.append({"name": dt_name[:120], "identifier": dt_id})

    if not pool:
        return None

    for pref in SLOT_PREFERRED_MODELS.get(slot, []):
        pref_l = pref.lower()
        for dt in pool:
            if pref_l in dt["name"].lower():
                return dt
    return pool[0]


def _plan_missing_device_creations(
    missing_slots: Sequence[str],
    available_runtimes: Sequence[Dict[str, Any]],
    developer_dir: str,
) -> Tuple[List[Dict[str, Any]], List[str], List[str], Optional[Dict[str, Any]]]:
    """Two-pass explicit-first search across ALL sorted available iOS runtimes per missing slot.

    Pass 1: Search all sorted runtimes with `capability_state == "explicit_list"` (`verified=True`).
    Pass 2 (only if Pass 1 found no match for that slot): Search sorted runtimes with
            `capability_state == "unknown_capabilities"` (NEVER `"explicit_empty"` `[]`!) against
            global `simctl list devicetypes --json` (`verified=False`).

    Returns `(plans, unresolved_slots, unverified_slots, devicetypes_err)`.
    """
    if not missing_slots:
        return [], [], [], None
    if not available_runtimes:
        return [], list(missing_slots), [], None

    global_devicetypes: Optional[List[Dict[str, Any]]] = None
    devicetypes_err: Optional[Dict[str, Any]] = None

    def _get_global_devicetypes() -> List[Dict[str, Any]]:
        nonlocal global_devicetypes, devicetypes_err
        if global_devicetypes is None:
            dt_payload, dt_err = _run_simctl_json(["list", "devicetypes", "--json"], developer_dir=developer_dir)
            if dt_err is not None:
                devicetypes_err = dt_err
            if isinstance(dt_payload, dict) and isinstance(dt_payload.get("devicetypes"), list):
                global_devicetypes = dt_payload["devicetypes"]
            else:
                global_devicetypes = []
        return global_devicetypes

    plans: List[Dict[str, Any]] = []
    unresolved_slots: List[str] = []
    unverified_slots: List[str] = []
    seen_pairs: set[Tuple[str, str]] = set()

    for slot in missing_slots:
        matched_plan: Optional[Dict[str, Any]] = None

        # Pass 1: Explicit runtime-advertised support ONLY across all sorted runtimes
        for rt in available_runtimes:
            if rt.get("capability_state") != "explicit_list":
                continue
            runtime_id = str(rt.get("identifier") or "").strip()
            if not _IOS_RUNTIME_ID_RE.match(runtime_id):
                continue
            dt = _choose_devicetype_for_slot(slot, rt.get("supportedDeviceTypes") or [])
            if dt is not None:
                matched_plan = {
                    "slot": slot,
                    "name": dt["name"],
                    "device_type": dt["identifier"],
                    "runtime": runtime_id,
                    "verified": True,
                }
                break

        # Pass 2: Unverified global fallback ONLY for runtimes with unknown_capabilities (NEVER explicit_empty [])
        if matched_plan is None:
            for rt in available_runtimes:
                if rt.get("capability_state") != "unknown_capabilities":
                    continue
                runtime_id = str(rt.get("identifier") or "").strip()
                if not _IOS_RUNTIME_ID_RE.match(runtime_id):
                    continue
                dt = _choose_devicetype_for_slot(slot, _get_global_devicetypes())
                if dt is not None:
                    matched_plan = {
                        "slot": slot,
                        "name": dt["name"],
                        "device_type": dt["identifier"],
                        "runtime": runtime_id,
                        "verified": False,
                    }
                    unverified_slots.append(slot)
                    break

        if matched_plan is None:
            unresolved_slots.append(slot)
            continue

        pair = (matched_plan["device_type"], matched_plan["runtime"])
        if pair not in seen_pairs:
            seen_pairs.add(pair)
            plans.append(matched_plan)

    return plans, unresolved_slots, unverified_slots, devicetypes_err


def _build_missing_devices_remediation(
    missing_slots: Sequence[str],
    plans: Sequence[Dict[str, Any]],
    unresolved_slots: Sequence[str],
    unverified_slots: Sequence[str],
    developer_dir: Optional[str],
    xcode_select_dir: Optional[str],
) -> List[Dict[str, Optional[str]]]:
    steps: List[Dict[str, Optional[str]]] = []
    for plan in plans:
        base_cmd = shlex.join(["xcrun", "simctl", "create", plan["name"], plan["device_type"], plan["runtime"]])
        cmd = _format_developer_cmd(base_cmd, developer_dir, xcode_select_dir)
        unverified_note = (
            " (runtime omitted supportedDeviceTypes; compatibility inferred from global device catalog)"
            if not plan.get("verified", True)
            else ""
        )
        steps.append(
            {
                "code": "ios_simulator_devices_missing",
                "summary": (
                    f"Missing required '{plan['slot']}' iOS Simulator device (ReviewGate never fakes an iPad "
                    f"screenshot on an iPhone or vice versa). Create '{plan['name']}' on {plan['runtime']} (~1s)"
                    f"{unverified_note}."
                ),
                "command": cmd,
                "agent_instruction": (
                    f"Ask the user for permission to create the missing '{plan['slot']}' simulator by calling "
                    "`check_environment(create_missing_devices=True)` or running "
                    f"`{cmd}`, then re-run `live_simulator_audit`."
                ),
            }
        )

    fallback_slots: List[str] = []
    for s in list(unresolved_slots) + list(unverified_slots):
        if s in REQUIRED_SIMULATOR_SLOTS and s not in fallback_slots:
            fallback_slots.append(s)
    if not fallback_slots and not steps and missing_slots:
        fallback_slots = [s for s in missing_slots if s in REQUIRED_SIMULATOR_SLOTS]

    if fallback_slots:
        slots_str = ", ".join(fallback_slots)
        dl_cmd = _format_developer_cmd(SIMULATOR_RUNTIME_DOWNLOAD_CMD, developer_dir, xcode_select_dir)
        steps.append(
            {
                "code": "ios_simulator_devices_missing",
                "summary": (
                    f"No installed iOS Simulator runtime explicitly advertises a verified compatible device type "
                    f"for slot(s): {slots_str}. Download or update an Apple iOS Simulator runtime via "
                    f"`{SIMULATOR_RUNTIME_DOWNLOAD_CMD}` (GUI: {SIMULATOR_RUNTIME_GUI_HINT}) or create a "
                    "compatible device in Xcode -> Window -> Devices and Simulators."
                ),
                "command": dl_cmd,
                "agent_instruction": (
                    f"Inform the user that slot(s) ({slots_str}) lack verified runtime support, and ask for "
                    f"permission to run `{dl_cmd}` (or install/update iOS via {SIMULATOR_RUNTIME_GUI_HINT}), "
                    "then re-run `check_environment`."
                ),
            }
        )
    return steps


def _provision_missing_devices(
    plans: Sequence[Dict[str, Any]],
    developer_dir: str,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Run `xcrun simctl create` for planned slots; returns `(pending_attempts, provisioning_errors)`.

    Never produces empty/unvalidated UDIDs and never discards decode/exec/timeout errors.
    """
    if not _is_trusted_system_executable(XCRUN_BIN):
        return [], [{"slot": p["slot"], "code": "apple_tool_missing"} for p in plans if p.get("slot") in REQUIRED_SIMULATOR_SLOTS]

    attempts: List[Dict[str, Any]] = []
    provisioning_errors: List[Dict[str, Any]] = []
    env = build_minimal_apple_env(developer_dir=developer_dir)

    for plan in plans:
        slot = str(plan.get("slot") or "")
        dt_id = str(plan.get("device_type") or "")
        runtime_id = str(plan.get("runtime") or "")
        name = str(plan.get("name") or "")
        if (
            slot not in REQUIRED_SIMULATOR_SLOTS
            or not _DEVICETYPE_ID_RE.match(dt_id)
            or not _IOS_RUNTIME_ID_RE.match(runtime_id)
            or not _SAFE_DEVICE_NAME_RE.match(name)
        ):
            if slot in REQUIRED_SIMULATOR_SLOTS:
                provisioning_errors.append({"slot": slot, "code": "simctl_create_failed"})
            continue

        try:
            res = subprocess.run(
                [XCRUN_BIN, "simctl", "create", name, dt_id, runtime_id],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=False,
                timeout=30,
            )
        except subprocess.TimeoutExpired:
            provisioning_errors.append({"slot": slot, "code": "simctl_create_timeout"})
            continue
        except UnicodeDecodeError:
            provisioning_errors.append({"slot": slot, "code": "simctl_decode_error"})
            continue
        except (OSError, subprocess.SubprocessError):
            provisioning_errors.append({"slot": slot, "code": "simctl_create_exec_error"})
            continue

        rc = int(res.returncode)
        if rc != 0:
            provisioning_errors.append({"slot": slot, "code": "simctl_create_failed", "returncode": rc})
            continue

        decoded, ok = _decode_subprocess_stdout(res.stdout)
        if not ok or decoded is None:
            provisioning_errors.append({"slot": slot, "code": "simctl_decode_error", "returncode": rc})
            attempts.append({"plan": plan, "stdout_udid": None, "decode_failed": True})
            continue

        lines = [ln.strip() for ln in decoded.splitlines() if ln.strip()]
        raw_out = lines[-1] if lines else ""
        if _is_valid_rfc4122_uuid(raw_out):
            attempts.append({"plan": plan, "stdout_udid": raw_out, "decode_failed": False})
        else:
            provisioning_errors.append({"slot": slot, "code": "simctl_create_failed", "returncode": rc})
            attempts.append({"plan": plan, "stdout_udid": None, "decode_failed": False})

    return attempts, provisioning_errors


def _device_matches_plan(device: Dict[str, Any], plan: Dict[str, Any]) -> bool:
    """Return True iff a refreshed simulator inventory record matches the creation plan's exact identity."""
    cand_dt = str(device.get("deviceTypeIdentifier") or "").strip()
    cand_rt = str(device.get("runtime") or "").strip()
    expected_family = "ipad" if plan.get("slot") == "ipad" else "iphone"
    return (
        cand_dt == str(plan.get("device_type") or "").strip()
        and cand_rt == str(plan.get("runtime") or "").strip()
        and _classify_device_family(device, is_devicetype=False) == expected_family
    )


def _reconcile_provisioned_devices(
    attempts: Sequence[Dict[str, Any]],
    provisioning_errors: List[Dict[str, Any]],
    pre_device_udids: set[str],
    post_ios_devices: Optional[Sequence[Dict[str, Any]]],
    *,
    refresh_ok: bool,
) -> List[Dict[str, str]]:
    """Confirm newly created simulator devices against refreshed inventory.

    Requires:
      - Post-create inventory refresh succeeded (`refresh_ok=True`).
      - Candidate UUID satisfies `_is_valid_rfc4122_uuid()` AND did NOT exist in `pre_device_udids`.
      - Refreshed inventory record matches exact `(device_type, runtime, family)` of the plan.
      - Each confirmed UUID is consumed at most once across plans.
    """
    confirmed: List[Dict[str, str]] = []
    errored_slots = {str(e.get("slot") or "") for e in provisioning_errors}

    if not refresh_ok or post_ios_devices is None:
        for attempt in attempts:
            slot = str(attempt["plan"]["slot"])
            if slot not in errored_slots and slot in REQUIRED_SIMULATOR_SLOTS:
                provisioning_errors.append({"slot": slot, "code": "simctl_create_failed"})
                errored_slots.add(slot)
        return confirmed

    claimed_udids: set[str] = set()
    new_by_udid: Dict[str, Dict[str, Any]] = {}
    for dev in post_ios_devices:
        u = str(dev.get("udid") or "").strip()
        if _is_valid_rfc4122_uuid(u) and u not in pre_device_udids:
            new_by_udid[u] = dev

    for attempt in attempts:
        plan = attempt["plan"]
        slot = str(plan["slot"])
        dt_id = str(plan["device_type"])
        runtime_id = str(plan["runtime"])
        plan_name = str(plan["name"])
        stdout_udid = attempt.get("stdout_udid")

        # Branch (a): stdout decoded to a valid RFC 4122 UUID — MUST be newly created and match plan identity
        if isinstance(stdout_udid, str) and _is_valid_rfc4122_uuid(stdout_udid):
            matched_dev = new_by_udid.get(stdout_udid)
            if (
                matched_dev is not None
                and stdout_udid not in claimed_udids
                and _device_matches_plan(matched_dev, plan)
            ):
                claimed_udids.add(stdout_udid)
                raw_name = str(matched_dev.get("name") or plan_name).strip()
                safe_name = raw_name[:120] if _SAFE_DEVICE_NAME_RE.match(raw_name) else plan_name
                confirmed.append(
                    {
                        "slot": slot,
                        "name": safe_name,
                        "udid": stdout_udid,
                        "device_type": dt_id,
                        "runtime": runtime_id,
                    }
                )
            elif slot not in errored_slots and slot in REQUIRED_SIMULATOR_SLOTS:
                provisioning_errors.append({"slot": slot, "code": "simctl_create_failed"})
                errored_slots.add(slot)
            continue

        # Branch (b): stdout failed to decode or lacked a valid RFC 4122 UUID (rc==0) — confirm ONLY via new matching record
        matched_fallback = False
        for cand_udid, dev in new_by_udid.items():
            if cand_udid in claimed_udids:
                continue
            if _device_matches_plan(dev, plan):
                claimed_udids.add(cand_udid)
                raw_name = str(dev.get("name") or plan_name).strip()
                safe_name = raw_name[:120] if _SAFE_DEVICE_NAME_RE.match(raw_name) else plan_name
                confirmed.append(
                    {
                        "slot": slot,
                        "name": safe_name,
                        "udid": cand_udid,
                        "device_type": dt_id,
                        "runtime": runtime_id,
                    }
                )
                matched_fallback = True
                break
        if not matched_fallback and slot not in errored_slots and slot in REQUIRED_SIMULATOR_SLOTS:
            provisioning_errors.append({"slot": slot, "code": "simctl_create_failed"})
            errored_slots.add(slot)

    return confirmed


def select_simulator_devices(
    developer_dir: Optional[str] = None,
    *,
    create_missing_devices: bool = False,
) -> Dict[str, Dict[str, Any]]:
    """Select iPhone SE (small), iPhone Pro Max (large), and iPad Air simulators with strict form-factor checks."""
    if type(create_missing_devices) is not bool:
        raise ValueError("create_missing_devices must be a boolean")

    if developer_dir is not None:
        if sys.platform != "darwin":
            raise _make_unsupported_os_error()
        dev_path = Path(developer_dir)
        if not _is_valid_xcode_developer_dir(dev_path):
            status = resolve_xcode_status()
            raise _make_xcode_missing_error(
                xcode_select_dir=status.get("xcode_select_dir"),
                xcode_select_status=str(status.get("xcode_select_status") or "unavailable"),
                clt_present=bool(status.get("clt_present")),
            )
        dev_dir = str(dev_path.resolve())
    else:
        dev_dir = detect_developer_dir()

    raw_xs = _get_xcode_select_dir() if sys.platform == "darwin" else None
    safe_xs_path, xs_status = _classify_xcode_select(raw_xs)
    xcode_select_dir = _public_xcode_select_dir(safe_xs_path, xs_status, dev_dir)

    devices_payload, dev_err = _run_simctl_json(["list", "devices", "available", "--json"], developer_dir=dev_dir)
    if dev_err or devices_payload is None:
        raise _make_simctl_error(dev_err or {"code": "simctl_failed"}, dev_dir, xcode_select_dir=xcode_select_dir)

    ios_devices = _extract_available_ios_devices(devices_payload)
    runtimes_payload, runtimes_err = _run_simctl_json(["list", "runtimes", "--json"], developer_dir=dev_dir)
    if runtimes_err is not None and not ios_devices:
        raise _make_simctl_error(
            runtimes_err,
            dev_dir,
            xcode_select_dir=xcode_select_dir,
            extra_details={"runtimes_error_code": runtimes_err["code"]},
        )

    available_runtimes = _extract_available_ios_runtimes(runtimes_payload, ios_devices)

    if not available_runtimes and not ios_devices:
        raise _make_runtime_missing_error(dev_dir, xcode_select_dir=xcode_select_dir)

    selected, missing_slots = _select_devices_from_available(ios_devices)
    provisioning_errors: List[Dict[str, Any]] = []
    refresh_err: Optional[Dict[str, Any]] = None

    if missing_slots and create_missing_devices:
        plans, _unresolved, _unverified, _pre_dt_err = _plan_missing_device_creations(
            missing_slots, available_runtimes, dev_dir
        )
        if plans:
            pre_udids = {str(d.get("udid") or "").strip() for d in ios_devices if d.get("udid")}
            attempts, provisioning_errors = _provision_missing_devices(plans, dev_dir)
            refreshed, refresh_err = _run_simctl_json(["list", "devices", "available", "--json"], developer_dir=dev_dir)
            refresh_ok = refresh_err is None and refreshed is not None
            post_devices = _extract_available_ios_devices(refreshed) if refresh_ok and refreshed is not None else None
            _reconcile_provisioned_devices(
                attempts,
                provisioning_errors,
                pre_udids,
                post_devices,
                refresh_ok=refresh_ok,
            )
            if refresh_ok and post_devices is not None:
                ios_devices = post_devices
                selected, missing_slots = _select_devices_from_available(ios_devices)

    if refresh_err is not None:
        extra: Dict[str, Any] = {}
        if provisioning_errors:
            extra["provisioning_errors"] = provisioning_errors
        if runtimes_err is not None:
            extra["runtimes_error_code"] = runtimes_err["code"]
        raise _make_simctl_error(refresh_err, dev_dir, xcode_select_dir=xcode_select_dir, extra_details=extra)

    if missing_slots:
        plans, unresolved_slots, unverified_slots, devicetypes_err = _plan_missing_device_creations(
            missing_slots, available_runtimes, dev_dir
        )
        details: Dict[str, Any] = {
            "developer_dir": dev_dir,
            "xcode_select_dir": xcode_select_dir,
            "missing_slots": list(missing_slots),
            "available_runtimes": [rt["identifier"] for rt in available_runtimes],
        }
        if unresolved_slots:
            details["unresolved_slots"] = list(unresolved_slots)
        if unverified_slots:
            details["unverified_slots"] = list(unverified_slots)
        if runtimes_err is not None:
            details["runtimes_error_code"] = runtimes_err["code"]
        if devicetypes_err is not None:
            details["devicetypes_error_code"] = devicetypes_err["code"]
        if provisioning_errors:
            details["provisioning_errors"] = provisioning_errors
            primary_prov_code = str(provisioning_errors[0]["code"])
            details["error_code"] = primary_prov_code
            raise EnvironmentSetupError(
                code=primary_prov_code,
                details=details,
                plans=plans,
            )
        raise EnvironmentSetupError(
            code="ios_simulator_devices_missing",
            details=details,
            plans=plans,
        )

    return {
        "iphone_small": selected["iphone_small"],  # type: ignore[dict-item]
        "iphone_large": selected["iphone_large"],  # type: ignore[dict-item]
        "ipad": selected["ipad"],  # type: ignore[dict-item]
    }


def _is_trusted_developer_subtool(candidate: Path) -> bool:
    """Verify a non-symlink regular executable inside a validated Xcode or CommandLineTools directory."""
    try:
        raw = str(candidate)
        if not raw or "\x00" in raw or not candidate.is_absolute() or ".." in candidate.parts:
            return False
        if _is_temp_path(raw):
            return False
        if not _validate_canonical_dir_chain(candidate.parent):
            return False
        fst = os.lstat(candidate)
        if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
            return False
        if fst.st_uid not in _allowed_owner_uids() or bool(fst.st_mode & 0o022):
            return False
        return bool(fst.st_mode & 0o111) and os.access(candidate, os.X_OK)
    except OSError:
        return False


def _check_macos_signing_tools(
    is_macos: bool,
    developer_dir: Optional[str],
    clt_present: bool,
) -> Dict[str, bool]:
    """Non-blocking availability check for macOS signing, Gatekeeper, and notarization tools."""
    if not is_macos:
        return {
            "codesign": False,
            "spctl": False,
            "notarytool": False,
            "stapler": False,
        }

    codesign_ok = _is_trusted_system_executable(CODESIGN_BIN)
    spctl_ok = _is_trusted_system_executable(SPCTL_BIN)
    xcrun_ok = _is_trusted_system_executable(XCRUN_BIN)

    roots: List[Path] = []
    if developer_dir:
        roots.append(Path(developer_dir))
    if clt_present:
        roots.append(Path(APPLE_CLT_DIR))

    def _has_xcrun_subtool(name: str) -> bool:
        if not xcrun_ok or not roots:
            return False
        for root in roots:
            if _is_trusted_developer_subtool(root / "usr" / "bin" / name):
                return True
        return False

    return {
        "codesign": codesign_ok,
        "spctl": spctl_ok,
        "notarytool": _has_xcrun_subtool("notarytool"),
        "stapler": _has_xcrun_subtool("stapler"),
    }


def _check_macho_tools(is_macos: bool, developer_dir: Optional[str], clt_present: bool) -> Dict[str, bool]:
    if not is_macos:
        return {"otool": False, "nm": False, "strings": False}

    # On macOS, /usr/bin/{otool,nm,strings} are xcrun shims that require full Xcode or CLT.
    has_dev_tools = bool(developer_dir) or clt_present
    if not has_dev_tools:
        return {"otool": False, "nm": False, "strings": False}

    pinned_bins = {
        "otool": OTOOL_BIN,
        "nm": NM_BIN,
        "strings": STRINGS_BIN,
    }
    return {
        tool: _is_trusted_system_executable(bin_path)
        for tool, bin_path in pinned_bins.items()
    }


def inspect_environment(*, create_missing_devices: bool = False) -> Dict[str, Any]:
    """Return a clean, allowlisted, secret-free macOS/Xcode/Simulator readiness report."""
    if type(create_missing_devices) is not bool:
        raise ValueError("create_missing_devices must be a boolean")

    is_macos = sys.platform == "darwin"
    plat_info = {
        "os": sys.platform,
        "arch": platform.machine(),
        "is_macos": is_macos,
    }
    mitm_info = {
        "mitmdump_installed": find_mitmdump_bin() is not None,
        "note": MITM_OPTIONAL_NOTE,
    }

    if not is_macos:
        os_err = _make_unsupported_os_error()
        return {
            "platform": plat_info,
            "ready_for_live_simulator_audit": False,
            "ready_for_static_macho_audit": False,
            "xcode": {
                "installed": False,
                "developer_dir": None,
                "xcode_select_dir": None,
                "xcode_select_status": "unavailable",
                "command_line_tools_only": False,
            },
            "ios_simulator": {
                "available_runtimes": [],
                "selected_devices": {"iphone_small": None, "iphone_large": None, "ipad": None},
                "missing_slots": list(REQUIRED_SIMULATOR_SLOTS),
            },
            "macho_tools": {"otool": False, "nm": False, "strings": False},
            "macos_signing_tools": _check_macos_signing_tools(False, None, False),
            "mitm_proxy": mitm_info,
            "remediation_steps": os_err.remediation_steps,
        }

    xcode_status = resolve_xcode_status()
    dev_dir = xcode_status.get("developer_dir")
    xcode_select_dir = xcode_status.get("xcode_select_dir")
    xcode_select_status = str(xcode_status.get("xcode_select_status") or "unavailable")
    clt_present = bool(xcode_status.get("clt_present"))

    macho_tools = _check_macho_tools(is_macos=True, developer_dir=dev_dir, clt_present=clt_present)
    macos_signing_tools = _check_macos_signing_tools(is_macos=True, developer_dir=dev_dir, clt_present=clt_present)
    ready_static = all(macho_tools.values())

    xcode_info = {
        "installed": bool(xcode_status["installed"]),
        "developer_dir": dev_dir,
        "xcode_select_dir": xcode_select_dir,
        "xcode_select_status": xcode_select_status,
        "command_line_tools_only": bool(xcode_status["command_line_tools_only"]),
    }

    if not xcode_info["installed"] or not dev_dir:
        xc_err = _make_xcode_missing_error(
            xcode_select_dir=xcode_select_dir,
            xcode_select_status=xcode_select_status,
            clt_present=clt_present,
        )
        return {
            "platform": plat_info,
            "ready_for_live_simulator_audit": False,
            "ready_for_static_macho_audit": ready_static,
            "xcode": xcode_info,
            "ios_simulator": {
                "available_runtimes": [],
                "selected_devices": {"iphone_small": None, "iphone_large": None, "ipad": None},
                "missing_slots": list(REQUIRED_SIMULATOR_SLOTS),
            },
            "macho_tools": macho_tools,
            "macos_signing_tools": macos_signing_tools,
            "mitm_proxy": mitm_info,
            "remediation_steps": xc_err.remediation_steps,
        }

    remediation_steps: List[Dict[str, Optional[str]]] = []
    created_devices: List[Dict[str, str]] = []

    devices_payload, dev_err = _run_simctl_json(["list", "devices", "available", "--json"], developer_dir=dev_dir)
    if dev_err or devices_payload is None:
        sim_err = _make_simctl_error(dev_err or {"code": "simctl_failed"}, dev_dir, xcode_select_dir=xcode_select_dir)
        return {
            "platform": plat_info,
            "ready_for_live_simulator_audit": False,
            "ready_for_static_macho_audit": ready_static,
            "xcode": xcode_info,
            "ios_simulator": {
                "available_runtimes": [],
                "selected_devices": {"iphone_small": None, "iphone_large": None, "ipad": None},
                "missing_slots": list(REQUIRED_SIMULATOR_SLOTS),
                "error_code": sim_err.code,
            },
            "macho_tools": macho_tools,
            "macos_signing_tools": macos_signing_tools,
            "mitm_proxy": mitm_info,
            "remediation_steps": sim_err.remediation_steps,
        }

    ios_devices = _extract_available_ios_devices(devices_payload)
    runtimes_payload, runtimes_err = _run_simctl_json(["list", "runtimes", "--json"], developer_dir=dev_dir)
    if runtimes_err is not None and not ios_devices:
        sim_err = _make_simctl_error(
            runtimes_err,
            dev_dir,
            xcode_select_dir=xcode_select_dir,
            extra_details={"runtimes_error_code": runtimes_err["code"]},
        )
        return {
            "platform": plat_info,
            "ready_for_live_simulator_audit": False,
            "ready_for_static_macho_audit": ready_static,
            "xcode": xcode_info,
            "ios_simulator": {
                "available_runtimes": [],
                "selected_devices": {"iphone_small": None, "iphone_large": None, "ipad": None},
                "missing_slots": list(REQUIRED_SIMULATOR_SLOTS),
                "error_code": sim_err.code,
                "runtimes_error_code": sim_err.code,
            },
            "macho_tools": macho_tools,
            "macos_signing_tools": macos_signing_tools,
            "mitm_proxy": mitm_info,
            "remediation_steps": sim_err.remediation_steps,
        }

    available_runtimes = _extract_available_ios_runtimes(runtimes_payload, ios_devices)

    selected_raw, missing_slots = _select_devices_from_available(ios_devices)
    unresolved_slots: List[str] = []
    unverified_slots: List[str] = []
    provisioning_errors: List[Dict[str, Any]] = []
    devicetypes_err: Optional[Dict[str, Any]] = None
    refresh_err: Optional[Dict[str, Any]] = None
    sim_error_code: Optional[str] = runtimes_err["code"] if runtimes_err is not None else None

    if not available_runtimes and not ios_devices:
        rt_err = _make_runtime_missing_error(dev_dir, xcode_select_dir=xcode_select_dir)
        remediation_steps.extend(rt_err.remediation_steps)
    else:
        if missing_slots and create_missing_devices:
            plans, _pre_unres, _pre_unver, pre_dt_err = _plan_missing_device_creations(
                missing_slots, available_runtimes, dev_dir
            )
            if pre_dt_err is not None:
                devicetypes_err = pre_dt_err
                sim_error_code = sim_error_code or pre_dt_err["code"]
            if plans:
                pre_udids = {str(d.get("udid") or "").strip() for d in ios_devices if d.get("udid")}
                attempts, provisioning_errors = _provision_missing_devices(plans, dev_dir)
                refreshed, refresh_err = _run_simctl_json(
                    ["list", "devices", "available", "--json"], developer_dir=dev_dir
                )
                refresh_ok = refresh_err is None and refreshed is not None
                post_devices = _extract_available_ios_devices(refreshed) if refresh_ok and refreshed is not None else None
                created_devices = _reconcile_provisioned_devices(
                    attempts,
                    provisioning_errors,
                    pre_udids,
                    post_devices,
                    refresh_ok=refresh_ok,
                )
                if refresh_ok and post_devices is not None:
                    ios_devices = post_devices
                    selected_raw, missing_slots = _select_devices_from_available(ios_devices)
                elif refresh_err is not None:
                    sim_error_code = refresh_err["code"]

        if provisioning_errors and sim_error_code is None:
            sim_error_code = str(provisioning_errors[0]["code"])

        # Emit curated simctl diagnostic steps for refresh / provisioning / runtime / devicetype read failures
        emitted_diag_codes: set[str] = set()
        if refresh_err is not None:
            remediation_steps.append(_make_curated_simctl_step(refresh_err["code"], dev_dir, xcode_select_dir))
            emitted_diag_codes.add(refresh_err["code"])
        if provisioning_errors and (missing_slots or refresh_err is not None):
            for pe in provisioning_errors:
                pcode = str(pe["code"])
                if pcode not in emitted_diag_codes:
                    remediation_steps.append(_make_curated_simctl_step(pcode, dev_dir, xcode_select_dir))
                    emitted_diag_codes.add(pcode)

        if missing_slots:
            plans, unresolved_slots, unverified_slots, plan_dt_err = _plan_missing_device_creations(
                missing_slots, available_runtimes, dev_dir
            )
            if plan_dt_err is not None:
                devicetypes_err = plan_dt_err
                if sim_error_code is None:
                    sim_error_code = plan_dt_err["code"]
            if runtimes_err is not None and runtimes_err["code"] not in emitted_diag_codes:
                remediation_steps.append(_make_curated_simctl_step(runtimes_err["code"], dev_dir, xcode_select_dir))
                emitted_diag_codes.add(runtimes_err["code"])
            if devicetypes_err is not None and devicetypes_err["code"] not in emitted_diag_codes:
                remediation_steps.append(_make_curated_simctl_step(devicetypes_err["code"], dev_dir, xcode_select_dir))
                emitted_diag_codes.add(devicetypes_err["code"])
            remediation_steps.extend(
                _build_missing_devices_remediation(
                    missing_slots=missing_slots,
                    plans=plans,
                    unresolved_slots=unresolved_slots,
                    unverified_slots=unverified_slots,
                    developer_dir=dev_dir,
                    xcode_select_dir=xcode_select_dir,
                )
            )

    selected_public = {
        slot: _public_device_summary(selected_raw.get(slot)) for slot in REQUIRED_SIMULATOR_SLOTS
    }
    runtimes_public = [
        {
            "identifier": rt["identifier"],
            "name": rt["name"],
            "version": rt["version"],
        }
        for rt in available_runtimes
    ]

    ready_live = (
        bool(xcode_info["installed"])
        and refresh_err is None
        and len(runtimes_public) > 0
        and len(missing_slots) == 0
        and all(selected_public[slot] is not None for slot in REQUIRED_SIMULATOR_SLOTS)
    )

    if not ready_static and not remediation_steps:
        macho_err = EnvironmentSetupError(code="macho_tools_missing")
        remediation_steps.extend(macho_err.remediation_steps)

    sim_info: Dict[str, Any] = {
        "available_runtimes": runtimes_public,
        "selected_devices": selected_public,
        "missing_slots": list(missing_slots),
    }
    if sim_error_code:
        sim_info["error_code"] = sim_error_code
    if runtimes_err is not None:
        sim_info["runtimes_error_code"] = runtimes_err["code"]
    if devicetypes_err is not None:
        sim_info["devicetypes_error_code"] = devicetypes_err["code"]
    if provisioning_errors:
        sim_info["provisioning_errors"] = provisioning_errors
    if unresolved_slots:
        sim_info["unresolved_slots"] = list(unresolved_slots)
    if unverified_slots:
        sim_info["unverified_slots"] = list(unverified_slots)
    if create_missing_devices or created_devices:
        sim_info["created_devices"] = created_devices

    return {
        "platform": plat_info,
        "ready_for_live_simulator_audit": ready_live,
        "ready_for_static_macho_audit": ready_static,
        "xcode": xcode_info,
        "ios_simulator": sim_info,
        "macho_tools": macho_tools,
        "macos_signing_tools": macos_signing_tools,
        "mitm_proxy": mitm_info,
        "remediation_steps": remediation_steps,
    }
