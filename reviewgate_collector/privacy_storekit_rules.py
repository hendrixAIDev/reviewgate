"""Gate 2: Precision Privacy / ATT, Required-Reason API, and StoreKit Rule Engine.

Hardened Round 2 invariants:
  - Per-component PrivacyInfo.xcprivacy association (main app + embedded Frameworks/*.framework + PlugIns/*.appex).
  - Validates non-empty `NSPrivacyAccessedAPITypeReasons` arrays (empty reasons[] still fails ITMS-91053).
  - Scans main executable AND Xcode 16 `<Executable>.debug.dylib` AND embedded framework/extension binaries;
    records `scan_status: "insufficient_evidence"` if Mach-O tools fail.
  - Separates Confirmed Tracking/Ad domains (`REJECTION_RISK`) from Dual-Use Crash/Auth/Analytics domains
    (`QUALITY_WARNING` / `NEEDS_VERIFICATION`) and Ordinary Content/Image CDNs (0 findings).
  - Calibrates StoreKit string-only checks as `storekit_needs_verification` (`QUALITY_WARNING`) while keeping
    unapproved external payment links as `REJECTION_RISK`.
"""

from __future__ import annotations

import os
import plistlib
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# Confirmed Ad / Attribution / Cross-App Tracking Domains -> REJECTION_RISK pre-ATT
CONFIRMED_TRACKING_DOMAINS: List[Tuple[str, str]] = [
    ("firebase_analytics", r"(?:^|\.)(app-measurement\.com|firebaseinstallations\.googleapis\.com|firebaselogging\.googleapis\.com|firebaselogging-pa\.googleapis\.com)$"),
    ("google_ads_analytics", r"(?:^|\.)(google-analytics\.com|googletagmanager\.com|doubleclick\.net|googlesyndication\.com|googleadservices\.com|adservice\.google\.com|pagead2\.googlesyndication\.com)$"),
    ("meta_ads_pixel", r"(?:^|\.)(an\.facebook\.com|pixel\.facebook\.com|connect\.facebook\.net)$"),
    ("appsflyer", r"(?:^|\.)appsflyer\.com$"),
    ("adjust", r"(?:^|\.)(adjust\.com|adjust\.io|adjust\.net\.in)$"),
    ("branch", r"(?:^|\.)(branch\.io|app\.link)$"),
    ("bytedance_pangle", r"(?:^|\.)(pangle-global\.com|byteoversea\.com|pangolin-sdk-toutiao\.com)$"),
    ("tiktok_ads", r"(?:^|\.)(analytics\.tiktok\.com|business-api\.tiktok\.com)$"),
    ("snapchat_ads", r"(?:^|\.)tr\.snapchat\.com$"),
    ("kochava", r"(?:^|\.)kochava\.com$"),
    ("singular", r"(?:^|\.)singular\.net$"),
    ("applovin", r"(?:^|\.)applovin\.com$"),
    ("ironsource", r"(?:^|\.)(ironsrc\.com|supersonicads\.com)$"),
    ("unity_ads", r"(?:^|\.)unityads\.unity3d\.com$"),
    ("vungle", r"(?:^|\.)vungle\.com$"),
    ("chartboost", r"(?:^|\.)chartboost\.com$"),
    ("tapjoy", r"(?:^|\.)tapjoy\.com$"),
    ("flurry", r"(?:^|\.)flurry\.com$"),
    ("umeng", r"(?:^|\.)umeng\.com$"),
]

# Dual-Use Crash / Auth / First-Party Product Analytics -> QUALITY_WARNING (NEEDS_VERIFICATION) unless explicit IDFA/tracking signal
DUAL_USE_ANALYTICS_DOMAINS: List[Tuple[str, str]] = [
    ("sentry_crash_diagnostics", r"(?:^|\.)(sentry\.io|ingest\.sentry\.io)$"),
    ("bugsnag_crash_diagnostics", r"(?:^|\.)bugsnag\.com$"),
    ("crashlytics_diagnostics", r"(?:^|\.)crashlyticsreports-pa\.googleapis\.com$"),
    ("datadog_observability", r"(?:^|\.)datadoghq\.(com|eu)$"),
    ("meta_graph_dual_use", r"(?:^|\.)graph\.facebook\.com$"),
    ("mixpanel_analytics", r"(?:^|\.)mixpanel\.com$"),
    ("amplitude_analytics", r"(?:^|\.)amplitude\.com$"),
    ("segment_analytics", r"(?:^|\.)(segment\.io|segment\.com|api\.segment\.io)$"),
    ("posthog_analytics", r"(?:^|\.)posthog\.com$"),
    ("onesignal_messaging", r"(?:^|\.)onesignal\.com$"),
    ("braze_engagement", r"(?:^|\.)braze\.(com|eu)$"),
    ("clevertap_engagement", r"(?:^|\.)clevertap\.com$"),
    ("fullstory_session", r"(?:^|\.)fullstory\.com$"),
    ("heap_analytics", r"(?:^|\.)heapanalytics\.com$"),
    ("telemetrydeck_privacy_analytics", r"(?:^|\.)telemetrydeck\.com$"),
]

# Kept for backwards compatibility referencing combined list
KNOWN_TRACKING_DOMAINS = CONFIRMED_TRACKING_DOMAINS + DUAL_USE_ANALYTICS_DOMAINS

APPLE_SYSTEM_DOMAINS = (
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "aaplimg.com",
    "cdn-apple.com",
    "apple-dns.net",
)

STRICT_TRACKING_SIGNAL_TOKENS = (
    "idfa",
    "idfv",
    "advertising_id",
    "advertisingidentifier",
    "x-firebase-gmpid",
    "gmp_app_id",
    "app_instance_id",
)

BINARY_REQUIRED_REASON_SYMBOLS: Dict[str, List[str]] = {
    "NSPrivacyAccessedAPICategoryUserDefaults": [
        r"OBJC_CLASS_\$_NSUserDefaults\b",
        r"\b_?NSUserDefaults\b",
        r"StandardUserDefaults",
        r"\bAppStorage\b",
    ],
    "NSPrivacyAccessedAPICategoryFileTimestamp": [
        r"\b_NSFileCreationDate\b",
        r"\b_NSFileModificationDate\b",
        r"\b_NSURLCreationDateKey\b",
        r"\b_NSURLContentModificationDateKey\b",
    ],
    "NSPrivacyAccessedAPICategorySystemBootTime": [
        r"\b_mach_absolute_time\b",
        r"\b_mach_continuous_time\b",
        r"\bsystemUptime\b",
        r"\bsystemBootTime\b",
    ],
    "NSPrivacyAccessedAPICategoryActiveKeyboards": [
        r"\bactiveInputModes\b",
    ],
    "NSPrivacyAccessedAPICategoryDiskSpace": [
        r"\b_NSFileSystemFreeSize\b",
        r"\b_NSURLVolumeAvailableCapacityKey\b",
        r"\b_NSURLVolumeAvailableCapacityForImportantUsageKey\b",
        r"\b_NSURLVolumeAvailableCapacityForOpportunisticUsageKey\b",
    ],
}

SOURCE_REQUIRED_REASON_PATTERNS: Dict[str, List[str]] = {
    "NSPrivacyAccessedAPICategoryUserDefaults": [
        r"\bUserDefaults\b",
        r"\bNSUserDefaults\b",
        r"@AppStorage\b",
    ],
    # A bare `.creationDate` is not enough: PHAsset, PHAssetCreationRequest and app models have one too.
    # Match the file attribute keys, URL resource keys and UIDocument/NSDictionary accessors instead.
    "NSPrivacyAccessedAPICategoryFileTimestamp": [
        r"\[[^\[\]]{0,300}?(?<![\w)\]?!\\])\.(?:creation|modification)Date\b",
        r"\bFileAttributeKey\b[^\n]{0,80}\.(?:creation|modification)Date\b",
        r"\b(?:creationDateKey|contentModificationDateKey)\b",
        r"\b(?:NSFile|NSURL)(?:Creation|Modification|ContentModification)Date(?:Key)?\b",
        r"\.file(?:Creation|Modification)Date\b",
    ],
    "NSPrivacyAccessedAPICategorySystemBootTime": [
        r"\.systemUptime\b",
        r"\bmach_absolute_time\b",
        r"\bsystemBootTime\b",
    ],
    "NSPrivacyAccessedAPICategoryActiveKeyboards": [
        r"\bactiveInputModes\b",
    ],
    "NSPrivacyAccessedAPICategoryDiskSpace": [
        r"volumeAvailableCapacity",
        r"systemFreeSize",
    ],
}

EXTERNAL_PAYMENT_PATTERNS = [
    ("stripe", r"https?://[^\s\"']*stripe\.com"),
    ("paypal", r"https?://[^\s\"']*paypal\.(com|me)"),
    ("buymeacoffee", r"https?://[^\s\"']*buymeacoffee\.com"),
    ("kofi", r"https?://[^\s\"']*ko-fi\.com"),
    ("patreon", r"https?://[^\s\"']*patreon\.com"),
    ("gumroad", r"https?://[^\s\"']*gumroad\.com"),
    ("github_sponsors", r"https?://[^\s\"']*github\.com/sponsors"),
    ("polar_sh", r"https?://[^\s\"']*polar\.sh"),
    ("lemonsqueezy", r"https?://[^\s\"']*lemonsqueezy\.com"),
]

STOREKIT_PATTERNS = {
    "storekit_import": r"\bimport\s+StoreKit\b",
    "purchase_call": r"(\.purchase\s*\(|SKPaymentQueue|Purchases\.shared|RevenueCat)",
    "restore_call": r"(AppStore\.sync\s*\(|restoreCompletedTransactions|restorePurchases|Restore\s+Purchase)",
    "terms_link": r"(terms\s+of\s+(use|service)|eula|termsOfService|termsURL)",
    "privacy_link": r"(privacy\s+policy|privacyPolicy|privacyURL)",
}

# "Sign up" also names card and store offers (`signUpBonus`, `updateSignUpOffer(...)`, "Sign up bonus"),
# so it only counts here when it reads as creating an account. Matched with re.IGNORECASE.
_NOT_AN_OFFER = r"(?![\s_-]*(?:bonus|offer|reward|promo|incentive|goal|deadline|spend))"
_ACCOUNT_SIGN_UP = (
    r"signUp" + _NOT_AN_OFFER + r"\w*\s*\("
    r"|signUp(?:View|Screen|Page|Form|Button|Link|Flow|Sheet|Controller|Request|Response|Success|Error"
    r"|With|Using|User|Email|Password|Credential|Account)"
    r"|(?-i:signUp\b)"
    r"|Sign\s+Up\b" + _NOT_AN_OFFER
)

ACCOUNT_AUTH_PATTERNS = {
    "account_creation_or_login": (
        r"(ASAuthorizationAppleID|SignInWithApple|Auth\.auth\(\)|createUser\(|Create\s+Account"
        r"|registerAccount|OAuth|" + _ACCOUNT_SIGN_UP + r")"
    ),
    "account_deletion": r"(deleteAccount|deleteUser|Delete\s+Account|removeAccount|deactivateAccount)",
}

PRIVATE_API_PATTERNS = [
    ("IOKit_private", r"\bIOServiceMatching\b|\bIOPSCopyPowerSourcesInfo\b|\bIOHIDEventSystemClient\b"),
    ("dlopen_private_framework", r"/System/Library/PrivateFrameworks/"),
    ("NSClassFromString_private", r"NSClassFromString\s*\(\s*\"_"),
]

KNOWN_SDK_FINGERPRINTS = {
    "FirebaseAnalytics_SDK": (r"FIRAnalytics|FirebaseAnalytics|app-measurement\.com", True),
    "AppsFlyer_SDK": (r"AppsFlyerLib|appsflyer\.com", True),
    "Adjust_SDK": (r"ADJAdjust|AdjustConfig|adjust\.com", True),
    "Facebook_SDK": (r"FBSDKCoreKit|FBSDKAppEvents|graph\.facebook\.com", True),
    "Branch_SDK": (r"BranchUniversalObject|branch\.io", True),
    "Mixpanel_SDK": (r"MixpanelInstance|api\.mixpanel\.com", False),
    "Amplitude_SDK": (r"AmplitudeSwift|api\.amplitude\.com", False),
    "OneSignal_SDK": (r"OneSignalFramework|onesignal\.com", False),
    "Sentry_SDK": (r"SentrySDK|sentry\.io", False),
    "PostHog_SDK": (r"PostHogSDK|posthog\.com", False),
    "TelemetryDeck_SDK": (r"TelemetryDeck|telemetrydeck\.com", False),
    "RevenueCat_SDK": (r"RCPurchases|RevenueCat", False),
}


def classify_tracking_host(host: str) -> Dict[str, Any]:
    h = (host or "").lower().strip(".")
    is_apple = any(h == d or h.endswith("." + d) for d in APPLE_SYSTEM_DOMAINS)
    confirmed = [label for label, pat in CONFIRMED_TRACKING_DOMAINS if re.search(pat, h)]
    dual_use = [] if confirmed else [label for label, pat in DUAL_USE_ANALYTICS_DOMAINS if re.search(pat, h)]
    return {
        "host": h,
        "is_apple_system": is_apple,
        "is_known_tracker": len(confirmed) > 0,
        "is_dual_use_analytics": len(dual_use) > 0,
        "tracker_categories": confirmed,
        "dual_use_categories": dual_use,
    }


def _read_plist(path: Path) -> Optional[dict]:
    try:
        with open(path, "rb") as f:
            return plistlib.load(f)
    except Exception:
        return None


def _find_files(root: Path, suffixes=None, exact_names=None) -> List[Path]:
    out = []
    skip_dirs = {".git", ".build", "DerivedData", "Pods", "Carthage", "node_modules", ".swiftpm"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip_dirs and not d.endswith(".xcassets")]
        for fn in filenames:
            p = Path(dirpath) / fn
            if exact_names and fn in exact_names:
                out.append(p)
            elif suffixes and any(fn.endswith(s) for s in suffixes):
                out.append(p)
    return out


# Official Apple Required-Reason API Reason Codes per category (Apple Privacy Manifest docs)
OFFICIAL_APPLE_REASON_CODES: Dict[str, Set[str]] = {
    "NSPrivacyAccessedAPICategoryUserDefaults": {"CA92.1", "1C8F.1", "C56D.1", "AC6B.1"},
    "NSPrivacyAccessedAPICategoryFileTimestamp": {"C617.1", "DDA9.1", "0A2A.1", "3B52.1"},
    "NSPrivacyAccessedAPICategorySystemBootTime": {"35F9.1", "8FFB.1", "3D61.1"},
    "NSPrivacyAccessedAPICategoryDiskSpace": {"E174.1", "7D9E.1", "85F4.1", "B728.1"},
    "NSPrivacyAccessedAPICategoryActiveKeyboards": {"54BD.1", "3EC4.1"},
}


def _parse_single_privacy_manifest(mp: Path) -> Optional[Dict[str, Any]]:
    data = _read_plist(mp)
    if not data:
        return None
    tracking = bool(data.get("NSPrivacyTracking", False))
    domains = [str(d).lower().strip(".") for d in (data.get("NSPrivacyTrackingDomains", []) or []) if str(d).strip()]
    api_types = data.get("NSPrivacyAccessedAPITypes", []) or []

    all_cats: Set[str] = set()
    valid_cats: Set[str] = set()
    empty_reason_cats: Set[str] = set()
    invalid_reason_cats: Set[str] = set()
    for entry in api_types:
        if not isinstance(entry, dict):
            continue
        cat = entry.get("NSPrivacyAccessedAPIType")
        if not isinstance(cat, str) or not cat.strip():
            continue
        cat = cat.strip()
        all_cats.add(cat)
        raw_reasons = entry.get("NSPrivacyAccessedAPITypeReasons")
        if not isinstance(raw_reasons, list) or len(raw_reasons) == 0:
            empty_reason_cats.add(cat)
            continue

        # Validate every reason code is a string and (for known Apple categories) in the official code set
        allowed_codes = OFFICIAL_APPLE_REASON_CODES.get(cat)
        valid_reasons = []
        has_invalid_entry = False
        for r in raw_reasons:
            if not isinstance(r, str) or not r.strip():
                has_invalid_entry = True
                continue
            code = r.strip()
            if allowed_codes is not None:
                if code in allowed_codes:
                    valid_reasons.append(code)
                else:
                    has_invalid_entry = True
            else:
                valid_reasons.append(code)

        if valid_reasons and not has_invalid_entry:
            valid_cats.add(cat)
        elif not valid_reasons and not has_invalid_entry:
            empty_reason_cats.add(cat)
        else:
            invalid_reason_cats.add(cat)

    data_types = [
        str(entry.get("NSPrivacyCollectedDataType"))
        for entry in (data.get("NSPrivacyCollectedDataTypes", []) or [])
        if isinstance(entry, dict) and isinstance(entry.get("NSPrivacyCollectedDataType"), str)
    ]
    return {
        "path": str(mp),
        "NSPrivacyTracking": tracking,
        "NSPrivacyTrackingDomains": sorted(set(domains)),
        "declared_api_categories": sorted(all_cats),
        "valid_declared_api_categories": sorted(valid_cats),
        "empty_reason_api_categories": sorted(empty_reason_cats - valid_cats),
        "invalid_reason_api_categories": sorted(invalid_reason_cats - valid_cats),
        "NSPrivacyAccessedAPITypes_count": len(api_types),
        "NSPrivacyCollectedDataTypes_count": len(data_types),
        "declared_data_types": sorted(set(data_types)),
    }


def analyze_privacy_manifests(app_bundle: Optional[Path], repo_root: Optional[Path] = None) -> Dict[str, Any]:
    """
    Analyze PrivacyInfo.xcprivacy files with strict component scoping:
      - When `app_bundle` is provided, inspects manifests packaged INSIDE the final `.app` bundle
        (app-level manifest vs embedded SDK/framework/extension manifests).
      - Only falls back to `repo_root` when `app_bundle` is None.
      - Validates non-empty `NSPrivacyAccessedAPITypeReasons` for every declared category.
    """
    manifest_paths: List[Path] = []
    if app_bundle and app_bundle.exists():
        manifest_paths = sorted(app_bundle.rglob("PrivacyInfo.xcprivacy"))
    elif repo_root and repo_root.exists():
        manifest_paths = _find_files(repo_root, exact_names={"PrivacyInfo.xcprivacy"})

    parsed_manifests = []
    declared_domains: Set[str] = set()
    all_declared_cats: Set[str] = set()
    valid_declared_cats: Set[str] = set()
    empty_reason_cats: Set[str] = set()
    invalid_reason_cats: Set[str] = set()
    app_valid_cats: Set[str] = set()
    app_empty_reason_cats: Set[str] = set()
    app_invalid_reason_cats: Set[str] = set()
    declared_data_types: Set[str] = set()
    ns_privacy_tracking = False
    has_app_manifest = False

    for mp in manifest_paths:
        parsed = _parse_single_privacy_manifest(mp)
        if not parsed:
            continue
        rel = str(mp.relative_to(app_bundle)) if (app_bundle and mp.is_relative_to(app_bundle)) else str(mp)
        is_embedded_component = any(seg in rel for seg in (".framework/", ".appex/", ".bundle/"))
        parsed["scope"] = "embedded_component" if is_embedded_component else "app"
        if not is_embedded_component:
            has_app_manifest = True
            app_valid_cats.update(parsed["valid_declared_api_categories"])
            app_empty_reason_cats.update(parsed["empty_reason_api_categories"])
            app_invalid_reason_cats.update(parsed["invalid_reason_api_categories"])

        ns_privacy_tracking = ns_privacy_tracking or parsed["NSPrivacyTracking"]
        declared_domains.update(parsed["NSPrivacyTrackingDomains"])
        all_declared_cats.update(parsed["declared_api_categories"])
        valid_declared_cats.update(parsed["valid_declared_api_categories"])
        empty_reason_cats.update(parsed["empty_reason_api_categories"])
        invalid_reason_cats.update(parsed["invalid_reason_api_categories"])
        declared_data_types.update(parsed["declared_data_types"])
        parsed_manifests.append(parsed)

    # Effective app-level valid categories when app_bundle is inspected (don't let an embedded SDK manifest excuse the main app!)
    effective_valid_cats = app_valid_cats if (app_bundle and app_bundle.exists()) else valid_declared_cats
    effective_empty_cats = (app_empty_reason_cats if (app_bundle and app_bundle.exists()) else empty_reason_cats) - effective_valid_cats
    effective_invalid_cats = (app_invalid_reason_cats if (app_bundle and app_bundle.exists()) else invalid_reason_cats) - effective_valid_cats

    return {
        "has_privacy_manifest": len(parsed_manifests) > 0,
        "has_app_privacy_manifest": has_app_manifest,
        "manifests": parsed_manifests,
        "NSPrivacyTracking": ns_privacy_tracking,
        "declared_tracking_domains": sorted(declared_domains),
        "declared_api_categories": sorted(all_declared_cats),
        "valid_declared_api_categories": sorted(effective_valid_cats),
        "empty_reason_api_categories": sorted(effective_empty_cats),
        "invalid_reason_api_categories": sorted(effective_invalid_cats),
        "declared_data_types": sorted(declared_data_types),
    }


def analyze_info_plist(app_bundle: Optional[Path], repo_root: Optional[Path] = None) -> Dict[str, Any]:
    plist_path = None
    if app_bundle and (app_bundle / "Info.plist").exists():
        plist_path = app_bundle / "Info.plist"
    elif repo_root and repo_root.exists():
        candidates = [
            c for c in _find_files(repo_root, exact_names={"Info.plist"})
            if "Tests" not in str(c) and "Widget" not in str(c)
        ]
        candidates.sort(key=lambda p: len(str(p)))
        if candidates:
            plist_path = candidates[0]

    if not plist_path:
        return {"found": False, "issues": ["No Info.plist found"]}

    data = _read_plist(plist_path) or {}
    issues = []
    ats = data.get("NSAppTransportSecurity", {}) or {}
    allows_arbitrary = bool(ats.get("NSAllowsArbitraryLoads", False))
    if allows_arbitrary:
        issues.append("ATS NSAllowsArbitraryLoads=true (plaintext HTTP allowed)")

    device_family = data.get("UIDeviceFamily", [])
    supports_ipad = 2 in device_family if isinstance(device_family, list) else False
    if device_family and not supports_ipad:
        issues.append("UIDeviceFamily is iPhone-only (will run in scaled iPhone compatibility mode on iPad)")

    return {
        "found": True,
        "path": str(plist_path),
        "bundle_id": data.get("CFBundleIdentifier"),
        "bundle_name": data.get("CFBundleDisplayName") or data.get("CFBundleName"),
        "executable": data.get("CFBundleExecutable"),
        "min_os_version": data.get("MinimumOSVersion"),
        "device_family": device_family,
        "supports_ipad_native": supports_ipad,
        "allows_arbitrary_loads": allows_arbitrary,
        "has_att_usage_description": "NSUserTrackingUsageDescription" in data,
        "has_encryption_declaration": "ITSAppUsesNonExemptEncryption" in data,
        "usage_descriptions": sorted(k for k in data.keys() if k.endswith("UsageDescription")),
        "issues": issues,
    }


def _run_macho_tool(
    tool_name: str,
    tool_cmd: str,
    args: List[str],
    bin_path: Path,
    cmd_env: Dict[str, str],
    *,
    is_darwin: bool,
    is_trusted_fn: Any,
) -> Tuple[Optional[str], Optional[str]]:
    """Run a pinned Mach-O tool and return `(stdout_text, curated_error)` without ever leaking raw `str(exc)`."""
    bin_name = bin_path.name
    if is_darwin and not is_trusted_fn(tool_cmd):
        return None, f"macho_tool_unavailable: {tool_name} is unavailable on {bin_name}"
    try:
        raw = subprocess.check_output(
            [tool_cmd, *args, str(bin_path)],
            env=cmd_env,
            stderr=subprocess.PIPE,
            timeout=30,
        )
    except subprocess.TimeoutExpired:
        return None, f"macho_tool_timeout: {tool_name} timed out on {bin_name}"
    except subprocess.CalledProcessError as exc:
        rc = exc.returncode if type(exc.returncode) is int else -1
        return None, f"macho_tool_failed: {tool_name} exited with code {rc} on {bin_name}"
    except UnicodeDecodeError:
        return None, f"macho_tool_decode_error: {tool_name} output could not be decoded on {bin_name}"
    except OSError:
        return None, f"macho_scan_io_error: unable to execute {tool_name} on {bin_name}"
    except Exception:
        return None, f"macho_tool_failed: {tool_name} scan failed on {bin_name}"

    if isinstance(raw, bytes):
        return raw.decode("utf-8", errors="ignore"), None
    if isinstance(raw, str):
        return raw, None
    return "", None


def _scan_macho_binaries(binaries: List[Path]) -> Tuple[List[str], str, str, List[str]]:
    import sys

    from .environment_doctor import (
        NM_BIN,
        OTOOL_BIN,
        STRINGS_BIN,
        _is_trusted_system_executable,
        build_minimal_apple_env,
        resolve_xcode_status,
    )

    linked_libs: List[str] = []
    nm_chunks: List[str] = []
    strings_chunks: List[str] = []
    errors: List[str] = []

    is_darwin = sys.platform == "darwin"
    validated_dev_dir: Optional[str] = None
    if is_darwin:
        try:
            xcode_status = resolve_xcode_status()
            if xcode_status.get("installed") and xcode_status.get("developer_dir"):
                validated_dev_dir = str(xcode_status["developer_dir"])
        except Exception:
            validated_dev_dir = None

    # Minimal child env: explicitly omits any unvalidated/rejected DEVELOPER_DIR from os.environ
    cmd_env = build_minimal_apple_env(developer_dir=validated_dev_dir)
    cmd_env.pop("DEVELOPER_DIR", None)
    if validated_dev_dir:
        cmd_env["DEVELOPER_DIR"] = validated_dev_dir

    otool_cmd = OTOOL_BIN if is_darwin else "otool"
    nm_cmd = NM_BIN if is_darwin else "nm"
    strings_cmd = STRINGS_BIN if is_darwin else "strings"

    for bin_path in binaries:
        if not bin_path.exists() or not bin_path.is_file():
            continue

        out, err = _run_macho_tool(
            "otool", otool_cmd, ["-L"], bin_path, cmd_env, is_darwin=is_darwin, is_trusted_fn=_is_trusted_system_executable
        )
        if err:
            errors.append(err)
        elif out:
            for line in out.splitlines()[1:]:
                lib = line.strip().split(" ")[0]
                if lib:
                    linked_libs.append(lib)

        nm_out, nm_err = _run_macho_tool(
            "nm", nm_cmd, ["-u"], bin_path, cmd_env, is_darwin=is_darwin, is_trusted_fn=_is_trusted_system_executable
        )
        if nm_err:
            errors.append(nm_err)
        elif nm_out is not None:
            nm_chunks.append(nm_out)

        str_out, str_err = _run_macho_tool(
            "strings", strings_cmd, ["-n", "6"], bin_path, cmd_env, is_darwin=is_darwin, is_trusted_fn=_is_trusted_system_executable
        )
        if str_err:
            errors.append(str_err)
        elif str_out is not None:
            strings_chunks.append(str_out)

    return linked_libs, "\n".join(nm_chunks), "\n".join(strings_chunks), errors


def _detect_required_reason_from_symbols(nm_out: str, strings_out: str) -> List[str]:
    used: Set[str] = set()
    for cat, patterns in BINARY_REQUIRED_REASON_SYMBOLS.items():
        for pat in patterns:
            if re.search(pat, nm_out) or (cat != "NSPrivacyAccessedAPICategoryFileTimestamp" and re.search(pat, strings_out)):
                used.add(cat)
                break
    return sorted(used)


def _discover_embedded_components(app_bundle: Path) -> List[Dict[str, Any]]:
    """Inspect embedded Frameworks/*.framework and PlugIns/*.appex with their own PrivacyInfo.xcprivacy."""
    components: List[Dict[str, Any]] = []

    def inspect_component(comp_dir: Path, kind: str) -> None:
        info = _read_plist(comp_dir / "Info.plist") or {}
        exe_name = info.get("CFBundleExecutable") or comp_dir.stem
        bins = [comp_dir / exe_name]
        dbg = comp_dir / f"{exe_name}.debug.dylib"
        if dbg.exists():
            bins.append(dbg)
        if not any(b.exists() and b.is_file() for b in bins):
            components.append({
                "name": comp_dir.name,
                "kind": kind,
                "scan_status": "insufficient_evidence",
                "scan_error": f"Embedded {kind} '{comp_dir.name}' lacks a readable executable binary ({exe_name})",
                "has_privacy_manifest": len(list(comp_dir.rglob("PrivacyInfo.xcprivacy"))) > 0,
                "used_required_reason_apis": [],
                "valid_declared_api_categories": [],
                "empty_reason_api_categories": [],
                "invalid_reason_api_categories": [],
                "undeclared_required_reason_apis": [],
                "scan_errors": [f"Missing executable: {exe_name}"],
            })
            return

        _libs, nm_out, strings_out, errs = _scan_macho_binaries(bins)
        used = _detect_required_reason_from_symbols(nm_out, strings_out)

        comp_manifests = sorted(comp_dir.rglob("PrivacyInfo.xcprivacy"))
        valid_cats: Set[str] = set()
        empty_cats: Set[str] = set()
        invalid_cats: Set[str] = set()
        for mp in comp_manifests:
            parsed = _parse_single_privacy_manifest(mp)
            if parsed:
                valid_cats.update(parsed["valid_declared_api_categories"])
                empty_cats.update(parsed["empty_reason_api_categories"])
                invalid_cats.update(parsed["invalid_reason_api_categories"])

        undeclared = sorted(c for c in used if c not in valid_cats)
        components.append({
            "name": comp_dir.name,
            "kind": kind,
            "scan_status": "insufficient_evidence" if errs else "ok",
            "scan_error": "; ".join(errs) if errs else None,
            "has_privacy_manifest": len(comp_manifests) > 0,
            "used_required_reason_apis": used,
            "valid_declared_api_categories": sorted(valid_cats),
            "empty_reason_api_categories": sorted(empty_cats - valid_cats),
            "invalid_reason_api_categories": sorted(invalid_cats - valid_cats),
            "undeclared_required_reason_apis": undeclared,
            "scan_errors": errs,
        })

    fw_dir = app_bundle / "Frameworks"
    if fw_dir.exists():
        for fw in sorted(fw_dir.glob("*.framework")):
            if fw.is_dir():
                inspect_component(fw, "framework")

    plugins_dir = app_bundle / "PlugIns"
    if plugins_dir.exists():
        for ext in sorted(plugins_dir.glob("*.appex")):
            if ext.is_dir():
                inspect_component(ext, "extension")

    return components


def analyze_binary_symbols(app_bundle: Optional[Path], valid_declared_api_categories: List[str]) -> Dict[str, Any]:
    """Inspect compiled Mach-O binaries (main exe + debug.dylib + embedded frameworks/extensions)."""
    if not app_bundle or not app_bundle.exists():
        return {"analyzed": False, "scan_status": "skipped", "used_required_reason_apis": [], "undeclared_required_reason_apis": [], "components": []}

    info = _read_plist(app_bundle / "Info.plist") or {}
    exe_name = info.get("CFBundleExecutable")
    if not exe_name:
        return {"analyzed": False, "scan_status": "insufficient_evidence", "scan_error": "No CFBundleExecutable in Info.plist", "used_required_reason_apis": [], "undeclared_required_reason_apis": [], "components": []}

    exe_path = app_bundle / exe_name
    if not exe_path.exists():
        return {"analyzed": False, "scan_status": "insufficient_evidence", "scan_error": f"Executable missing: {exe_path}", "used_required_reason_apis": [], "undeclared_required_reason_apis": [], "components": []}

    inspect_binaries: List[Path] = [exe_path]
    debug_dylib = app_bundle / f"{exe_name}.debug.dylib"
    if debug_dylib.exists():
        inspect_binaries.append(debug_dylib)

    linked_libs, nm_out, strings_out, scan_errors = _scan_macho_binaries(inspect_binaries)
    # Any Mach-O tool failure (even partial) marks scan_status as insufficient_evidence
    scan_status = "insufficient_evidence" if scan_errors else "ok"

    notable_frameworks = sorted({
        lib for lib in linked_libs
        if any(kw in lib for kw in (
            "StoreKit", "AdSupport", "AppTrackingTransparency", "WebKit",
            "AuthenticationServices", "PrivateFrameworks", "HealthKit", "CoreLocation",
        ))
    })

    used_req_apis = _detect_required_reason_from_symbols(nm_out, strings_out)
    undeclared_req_apis = sorted(c for c in used_req_apis if c not in valid_declared_api_categories)

    combined_syms = nm_out + "\n" + strings_out
    sdk_markers = []
    tracking_sdks = []
    for sdk_name, (pat, is_tracker) in KNOWN_SDK_FINGERPRINTS.items():
        if re.search(pat, combined_syms):
            sdk_markers.append(sdk_name)
            if is_tracker:
                tracking_sdks.append(sdk_name)

    uses_storekit = any("StoreKit" in lib for lib in notable_frameworks) or "RevenueCat_SDK" in sdk_markers
    has_restore_symbol = bool(re.search(r"restoreCompletedTransactions|restorePurchases|AppStore.*sync|Restore Purchase", combined_syms, re.IGNORECASE))
    has_terms_string = bool(re.search(r"terms\s+of\s+(use|service)|eula|termsOfService|termsURL", strings_out, re.IGNORECASE))
    has_privacy_string = bool(re.search(r"privacy\s+policy|privacyPolicy|privacyURL", strings_out, re.IGNORECASE))

    storekit_issues = []
    if uses_storekit:
        if not has_restore_symbol:
            storekit_issues.append("Guideline 3.1.1 (Verify): Links StoreKit/purchases without detectable English Restore Purchases / AppStore.sync() symbol")
        if not has_terms_string:
            storekit_issues.append("Guideline 3.1.2 (Verify): Links StoreKit/purchases without detectable English Terms of Use / EULA string (may be localized or web-hosted)")
        if not has_privacy_string:
            storekit_issues.append("Guideline 3.1.2 (Verify): Links StoreKit/purchases without detectable English Privacy Policy string (may be localized or web-hosted)")

    private_api_hits = []
    if any("PrivateFrameworks" in lib for lib in linked_libs) or "/System/Library/PrivateFrameworks/" in strings_out:
        private_api_hits.append({"api": "PrivateFrameworks_ref", "file": str(exe_path.name)})

    components = _discover_embedded_components(app_bundle)

    return {
        "analyzed": True,
        "scan_status": scan_status,
        "scan_error": "; ".join(scan_errors) if scan_errors else None,
        "executable": str(exe_path),
        "notable_frameworks": notable_frameworks,
        "sdk_markers": sorted(sdk_markers),
        "tracking_sdks_linked": sorted(tracking_sdks),
        "used_required_reason_apis": used_req_apis,
        "undeclared_required_reason_apis": undeclared_req_apis,
        "components": components,
        "uses_storekit": uses_storekit,
        "storekit_issues": storekit_issues,
        "private_api_hits": private_api_hits,
    }


def analyze_optional_source(repo_root: Optional[Path], valid_declared_api_categories: List[str]) -> Dict[str, Any]:
    if not repo_root or not repo_root.exists():
        return {
            "source_file_count": 0,
            "used_required_reason_apis": {},
            "undeclared_required_reason_apis": [],
            "storekit_issues": [],
            "account_issues": [],
            "external_payment_links": [],
            "private_api_hits": [],
        }

    src_files = [
        p for p in _find_files(repo_root, suffixes=(".swift", ".m", ".mm", ".h"))
        if "Tests" not in str(p) and "UITests" not in str(p)
    ]

    used_req: Dict[str, List[str]] = {}
    external_payments = []
    storekit_hits = {k: False for k in STOREKIT_PATTERNS}
    auth_hits = {k: False for k in ACCOUNT_AUTH_PATTERNS}
    private_api_hits = []

    for sf in src_files:
        try:
            text = sf.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        rel = str(sf.relative_to(repo_root))

        for cat, pats in SOURCE_REQUIRED_REASON_PATTERNS.items():
            if any(re.search(pat, text) for pat in pats):
                used_req.setdefault(cat, []).append(rel)

        for label, pat in EXTERNAL_PAYMENT_PATTERNS:
            for m in re.finditer(pat, text, re.IGNORECASE):
                external_payments.append({"provider": label, "url": m.group(0)[:120], "file": rel})

        for k, pat in STOREKIT_PATTERNS.items():
            if not storekit_hits[k] and re.search(pat, text, re.IGNORECASE):
                storekit_hits[k] = True

        for k, pat in ACCOUNT_AUTH_PATTERNS.items():
            if not auth_hits[k] and re.search(pat, text, re.IGNORECASE):
                auth_hits[k] = True

        for label, pat in PRIVATE_API_PATTERNS:
            if re.search(pat, text):
                private_api_hits.append({"api": label, "file": rel})

    undeclared = sorted(c for c in used_req.keys() if c not in valid_declared_api_categories)

    storekit_issues = []
    if storekit_hits["storekit_import"] or storekit_hits["purchase_call"]:
        if not storekit_hits["restore_call"]:
            storekit_issues.append("Guideline 3.1.1 (Verify): Uses StoreKit/purchases without detectable Restore Purchases / AppStore.sync()")
        if not storekit_hits["terms_link"]:
            storekit_issues.append("Guideline 3.1.2 (Verify): Uses StoreKit/purchases without detectable Terms of Use / EULA link")
        if not storekit_hits["privacy_link"]:
            storekit_issues.append("Guideline 3.1.2 (Verify): Uses StoreKit/purchases without detectable Privacy Policy link")
    if external_payments:
        providers = sorted({x["provider"] for x in external_payments})
        storekit_issues.append(f"Guideline 3.1.1 Risk: External payment/donation links found in source ({', '.join(providers)})")

    account_issues = []
    if auth_hits["account_creation_or_login"] and not auth_hits["account_deletion"]:
        account_issues.append("Guideline 5.1.1(v) Risk: Account login/signup detected without detectable in-app Account Deletion flow")

    return {
        "source_file_count": len(src_files),
        "used_required_reason_apis": {k: len(v) for k, v in used_req.items()},
        "undeclared_required_reason_apis": undeclared,
        "storekit_signals": storekit_hits,
        "external_payment_links": external_payments[:20],
        "storekit_issues": storekit_issues,
        "account_auth_signals": auth_hits,
        "account_issues": account_issues,
        "private_api_hits": private_api_hits[:20],
    }


def evaluate_live_network_privacy(
    hosts_summary: Dict[str, Dict[str, Any]],
    declared_tracking_domains: List[str],
) -> Dict[str, Any]:
    """
    Gate 2 Precision Live Pre-ATT Diff:
      - Confirmed Tracking/Ad domains OR explicit IDFA/advertising-ID payloads -> `rejection_findings` (`REJECTION_RISK`).
      - Dual-use crash/auth/product analytics domains -> `verification_warnings` (`QUALITY_WARNING` / `NEEDS_VERIFICATION`).
      - Ordinary business APIs and content/image CDNs -> `observed_content_domains` with ZERO findings.
    """
    declared = {d.lower().strip(".") for d in declared_tracking_domains}
    rejection_findings: List[Dict[str, Any]] = []
    verification_warnings: List[Dict[str, Any]] = []
    tracker_hosts: List[str] = []
    undeclared_tracker_hosts: List[str] = []
    dual_use_hosts: List[str] = []
    observed_content_domains: List[str] = []

    for raw_host, info in sorted(hosts_summary.items()):
        cls = classify_tracking_host(raw_host)
        host = cls["host"]
        if not host or cls["is_apple_system"]:
            continue

        is_declared = any(host == d or host.endswith("." + d) for d in declared)
        sigs = [str(s).lower() for s in (info.get("sensitive_signals") or [])]
        strict_sigs = [s for s in sigs if any(tok in s for tok in STRICT_TRACKING_SIGNAL_TOKENS)]

        if cls["is_known_tracker"]:
            tracker_hosts.append(host)
            if not is_declared:
                undeclared_tracker_hosts.append(host)
            rejection_findings.append({
                "guideline": "5.1.1 / 5.1.2",
                "severity": "REJECTION_RISK",
                "host": host,
                "tracker_categories": cls["tracker_categories"],
                "declared_in_manifest": is_declared,
                "message": (
                    f"REJECTION_RISK (Guideline 5.1.1 / 5.1.2): Confirmed tracking/ad domain '{host}' "
                    f"({', '.join(cls['tracker_categories'])}) contacted pre-ATT"
                    + (" and undeclared in PrivacyInfo.xcprivacy" if not is_declared else " before user consent")
                ),
            })
        elif strict_sigs:
            tracker_hosts.append(host)
            rejection_findings.append({
                "guideline": "5.1.2",
                "severity": "REJECTION_RISK",
                "host": host,
                "tracker_categories": ["device_tracking_identifier"],
                "declared_in_manifest": is_declared,
                "message": (
                    f"REJECTION_RISK (Guideline 5.1.2): Outbound request to '{host}' transmitted "
                    f"tracking identifier signal(s) pre-ATT: {', '.join(strict_sigs)}"
                ),
            })
        elif cls["is_dual_use_analytics"]:
            dual_use_hosts.append(host)
            verification_warnings.append({
                "guideline": "5.1.1 / 5.1.2",
                "severity": "QUALITY_WARNING",
                "category": "needs_verification_analytics",
                "host": host,
                "dual_use_categories": cls["dual_use_categories"],
                "declared_in_manifest": is_declared,
                "message": (
                    f"QUALITY_WARNING (NEEDS_VERIFICATION 5.1.1 / 5.1.2): Dual-use analytics/crash/auth domain '{host}' "
                    f"({', '.join(cls['dual_use_categories'])}) contacted on cold boot — verify first-party diagnostic/auth purpose vs cross-app tracking"
                ),
            })
        else:
            observed_content_domains.append(host)

    return {
        "tracker_hosts": sorted(set(tracker_hosts)),
        "undeclared_tracker_hosts": sorted(set(undeclared_tracker_hosts)),
        "dual_use_analytics_hosts": sorted(set(dual_use_hosts)),
        "observed_content_domains": sorted(set(observed_content_domains)),
        "rejection_findings": rejection_findings,
        "verification_warnings": verification_warnings,
    }


def run_static_bundle_audit(app_bundle: Optional[Path], repo_root: Optional[Path] = None) -> Dict[str, Any]:
    privacy = analyze_privacy_manifests(app_bundle, repo_root)
    info = analyze_info_plist(app_bundle, repo_root)
    valid_cats = privacy["valid_declared_api_categories"]
    binary = analyze_binary_symbols(app_bundle, valid_cats)
    source = analyze_optional_source(repo_root, valid_cats)

    comp_undeclared: Set[str] = set()
    for comp in binary.get("components") or []:
        comp_undeclared.update(comp.get("undeclared_required_reason_apis") or [])

    all_undeclared_req_apis = sorted(
        set(binary.get("undeclared_required_reason_apis") or [])
        | set(source.get("undeclared_required_reason_apis") or [])
        | comp_undeclared
    )
    all_storekit_issues = sorted(
        set(binary.get("storekit_issues") or [])
        | set(source.get("storekit_issues") or [])
    )
    all_private_apis = (binary.get("private_api_hits") or []) + (source.get("private_api_hits") or [])

    summary_findings: List[str] = []
    if all_undeclared_req_apis:
        summary_findings.append(
            f"REJECTION_RISK (5.1.1 / ITMS-91053): Undeclared Apple Required-Reason APIs: {', '.join(all_undeclared_req_apis)}"
        )
    if privacy.get("empty_reason_api_categories"):
        summary_findings.append(
            f"REJECTION_RISK (5.1.1 / ITMS-91053): Empty NSPrivacyAccessedAPITypeReasons for: {', '.join(privacy['empty_reason_api_categories'])}"
        )
    if privacy.get("invalid_reason_api_categories"):
        summary_findings.append(
            f"REJECTION_RISK (5.1.1 / ITMS-91053): Invalid/unrecognized Apple reason codes for: {', '.join(privacy['invalid_reason_api_categories'])}"
        )
    if binary.get("scan_status") == "insufficient_evidence":
        summary_findings.append(f"QUALITY_WARNING (Binary Scan): Insufficient evidence ({binary.get('scan_error')})")
    for iss in all_storekit_issues:
        tag = "REJECTION_RISK" if "External payment" in iss else "QUALITY_WARNING"
        summary_findings.append(f"{tag} (StoreKit): {iss}")
    for iss in source.get("account_issues") or []:
        summary_findings.append(f"QUALITY_WARNING (Account): {iss}")
    for iss in info.get("issues") or []:
        summary_findings.append(f"QUALITY_WARNING (Plist): {iss}")
    if all_private_apis:
        apis = sorted({h["api"] for h in all_private_apis})
        summary_findings.append(f"REJECTION_RISK (Guideline 2.5.1): Potential Private API usage: {', '.join(apis)}")

    return {
        "privacy_manifest": privacy,
        "info_plist": info,
        "binary_analysis": binary,
        "source_analysis": source,
        "undeclared_required_reason_apis": all_undeclared_req_apis,
        "storekit_issues": all_storekit_issues,
        "private_api_hits": all_private_apis,
        "summary_findings": summary_findings,
    }
