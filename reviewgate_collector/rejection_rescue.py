"""App Store & macOS Notary Rejection Rescue Collector & Cloud Client.

Provides:
  - Strict input validation & control-character stripping (<= 16,000 chars).
  - Deterministic 2026 precedent classifier for Apple App Review Guidelines
    (2.1, 2.3, 2.5.2, 3.1.1, 3.1.2, 4.0, 4.2, 4.2.2, 4.2.6, 4.3, 4.8, 5.1.1, 5.1.1(v), 5.1.2),
    ITMS binary codes (ITMS-91053, ITMS-91061, ITMS-91065, ITMS-90683, ITMS-90717, ITMS-90809),
    and macOS Notary rejections.
  - Optional read-only local bundle evidence attachment (macOS signing/notarization audit or
    iOS static manifest audit) with zero raw secret or host path leakage.
  - Cloud `POST /v1/rescue` client with zero-copy-paste billing vault integration, strict
    same-origin no-redirect protection, and automatic 402 fallback key retry.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import httpx

from .billing_client import (
    AGENT_UPGRADE_HINT,
    BillingApiError,
    _extract_error_code,
    clear_vault_key_exhaustion,
    extract_sanitized_quota,
    mark_vault_key_exhausted,
    normalize_issuer_origin,
    resolve_api_key_for_verdict,
    safe_error_message,
    update_vault_key_quota_hint,
)
from .environment_doctor import EnvironmentSetupError

MAX_REJECTION_TEXT_LEN = 16_000
VALID_RESCUE_PLATFORMS: Tuple[str, ...] = ("ios", "macos")
VALID_RESCUE_FRAMEWORKS: Tuple[str, ...] = (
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
)
VALID_STRATEGIES: Tuple[str, ...] = (
    "CODE_CHANGE_REQUIRED",
    "APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION",
    "HYBRID_CODE_AND_REPLY",
)

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u0085\ufeff]")

_CLOUD_RESCUE_ALLOWLIST_KEYS: Tuple[str, ...] = (
    "verdict_id",
    "rulebook_version",
    "platform",
    "framework",
    "provider_used",
    "model_version",
    "matched_guidelines",
    "strategy",
    "root_cause_analysis",
    "agent_fix_plan",
    "verification_checklist",
    "resolution_center_reply_draft",
    "quota",
    "latency_ms",
)


class RejectionRescueValidationError(ValueError):
    """Curated, secret-free validation error for `rescue_rejection`."""

    def __init__(self, error_code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.status_code = status_code

    def to_payload(self) -> Dict[str, Any]:
        return {
            "status": "error",
            "error": self.error_code,
            "status_code": self.status_code,
            "message": self.message,
        }


def sanitize_rejection_text(raw: Any) -> str:
    """Validate and strip disallowed control characters from an Apple rejection notice."""
    if not isinstance(raw, str):
        raise RejectionRescueValidationError(
            "invalid_rejection_text",
            "Invalid rejection_text; expected a non-empty string.",
        )
    cleaned = _CONTROL_CHARS_RE.sub("", raw).strip()
    if not cleaned:
        raise RejectionRescueValidationError(
            "invalid_rejection_text",
            "Invalid rejection_text; rejection notice cannot be empty.",
        )
    if len(cleaned) > MAX_REJECTION_TEXT_LEN:
        raise RejectionRescueValidationError(
            "rejection_text_too_long",
            f"rejection_text exceeds maximum length of {MAX_REJECTION_TEXT_LEN} characters.",
        )
    return cleaned


def _framework_target_files(framework: str, area: str) -> List[str]:
    if framework in ("swiftui", "uikit", "native_macos"):
        mapping = {
            "privacy_manifest": ["PrivacyInfo.xcprivacy", "Info.plist"],
            "paywall": ["PaywallView.swift", "StoreManager.swift"],
            "auth": ["AuthView.swift", "AccountSettingsView.swift"],
            "app_shell": ["App.swift", "ContentView.swift"],
            "notary": ["Entitlements.plist", "Info.plist", "project.pbxproj"],
            "info_plist": ["Info.plist"],
        }
        return mapping.get(area, ["ContentView.swift", "Info.plist"])
    if framework in ("expo", "react_native"):
        mapping = {
            "privacy_manifest": ["app.json", "ios/PrivacyInfo.xcprivacy"],
            "paywall": ["src/screens/PaywallScreen.tsx", "src/services/purchases.ts"],
            "auth": ["src/screens/LoginScreen.tsx", "src/screens/SettingsScreen.tsx"],
            "app_shell": ["App.tsx", "app.json"],
            "notary": ["app.json", "ios/Podfile"],
            "info_plist": ["app.json", "ios/Info.plist"],
        }
        return mapping.get(area, ["App.tsx", "app.json"])
    if framework in ("flutter", "flutter_macos"):
        mapping = {
            "privacy_manifest": ["ios/Runner/PrivacyInfo.xcprivacy", "ios/Runner/Info.plist"],
            "paywall": ["lib/screens/paywall_screen.dart", "lib/services/iap_service.dart"],
            "auth": ["lib/screens/login_screen.dart", "lib/screens/settings_screen.dart"],
            "app_shell": ["lib/main.dart", "macos/Runner/Info.plist"],
            "notary": ["macos/Runner/Release.entitlements", "macos/Runner/Info.plist"],
            "info_plist": ["macos/Runner/Info.plist", "ios/Runner/Info.plist"],
        }
        return mapping.get(area, ["lib/main.dart", "macos/Runner/Release.entitlements"])
    if framework == "electron":
        return ["electron-builder.yml", "build/entitlements.mac.plist", "build/entitlements.mac.inherit.plist"]
    if framework == "tauri":
        return ["src-tauri/tauri.conf.json", "src-tauri/Entitlements.plist", "src-tauri/Info.plist"]
    if framework == "pyinstaller":
        return ["build_macos.spec", "entitlements.mac.plist", "scripts/sign_and_notarize.sh"]
    if framework == "wails":
        return ["wails.json", "build/darwin/Info.plist", "build/darwin/entitlements.plist"]
    return ["Info.plist"]


def _is_demo_account_only_2_1(text_lower: str) -> bool:
    demo_signals = (
        "demo account",
        "sign in",
        "sign-in",
        "login credentials",
        "test account",
        "unable to log in",
        "review notes",
        "two-factor",
        "2fa",
        "otp",
    )
    crash_signals = (
        "crash",
        "crashed",
        "unresponsive",
        "freeze",
        "frozen",
        "blank screen",
        "white screen",
        "black screen",
        "exception",
        "fatal",
        "error message",
        "placeholder",
        "broken link",
    )
    return any(s in text_lower for s in demo_signals) and not any(s in text_lower for s in crash_signals)


# Curated 2026 precedent rule catalog
_PRECEDENT_CATALOG: Tuple[Dict[str, Any], ...] = (
    # ITMS binary/upload rejection codes
    {
        "code": "ITMS-91053",
        "pattern": re.compile(r"\bITMS-91053\b|missing\s+api\s+declaration", re.I),
        "title": "Missing API Declaration (PrivacyInfo.xcprivacy)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "privacy_manifest_required_reason_itms_91053",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "privacy_manifest",
        "summary": "Binary or embedded extension/framework references Required-Reason APIs (e.g., UserDefaults, FileTimestamp, DiskSpace, SystemBootTime) without matching NSPrivacyAccessedAPITypes reasons in PrivacyInfo.xcprivacy.",
        "action": "Add PrivacyInfo.xcprivacy to the main app AND every embedded .appex/.framework target declaring the exact NSPrivacyAccessedAPIType and approved NSPrivacyAccessedAPITypeReasons codes (e.g., CA92.1 for UserDefaults, C617.1 for FileTimestamp).",
        "verification": "Run `reviewgate check` or `static_manifest_audit` on the freshly archived `.app` and confirm 0 undeclared Required-Reason APIs across main binary and extensions.",
    },
    {
        "code": "ITMS-91061",
        "pattern": re.compile(r"\bITMS-91061\b|missing\s+privacy\s+manifest", re.I),
        "title": "Missing Privacy Manifest for Commonly Used Third-Party SDK",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "sdk_privacy_manifest_itms_91061",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "privacy_manifest",
        "summary": "A bundled third-party SDK requires its own PrivacyInfo.xcprivacy and signature.",
        "action": "Upgrade the flagged SDK(s) via SwiftPM/CocoaPods/Gradle to a version shipping an embedded PrivacyInfo.xcprivacy and valid XCFramework signature.",
        "verification": "Inspect embedded `.framework` bundles to confirm each flagged SDK includes `PrivacyInfo.xcprivacy`.",
    },
    {
        "code": "ITMS-91065",
        "pattern": re.compile(r"\bITMS-91065\b", re.I),
        "title": "Missing Required Reason API Declaration",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "privacy_manifest_required_reason_itms_91065",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "privacy_manifest",
        "summary": "Upload rejected due to missing or invalid NSPrivacyAccessedAPITypeReasons in PrivacyInfo.xcprivacy.",
        "action": "Update `NSPrivacyAccessedAPITypes` in `PrivacyInfo.xcprivacy` with Apple's approved reason codes and confirm the file is included in Copy Bundle Resources.",
        "verification": "Re-run `static_manifest_audit` and verify PrivacyInfo.xcprivacy is bundled in the built `.app`.",
    },
    {
        "code": "ITMS-90683",
        "pattern": re.compile(r"\bITMS-90683\b|missing\s+purpose\s+string", re.I),
        "title": "Missing Purpose String in Info.plist",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "missing_purpose_string_itms_90683",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "info_plist",
        "summary": "Binary references a protected permission API without the matching `NS*UsageDescription` key in Info.plist.",
        "action": "Add a clear, user-facing `NS*UsageDescription` string (Camera, Photos, Microphone, Location, Contacts, etc.) explaining the concrete feature benefit in Info.plist.",
        "verification": "Check Info.plist keys in the built `.app` and verify no generic placeholder text remains.",
    },
    {
        "code": "ITMS-90717",
        "pattern": re.compile(r"\bITMS-90717\b|invalid\s+app\s+store\s+icon", re.I),
        "title": "Invalid App Store Icon (Alpha Channel / Transparency)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "invalid_app_icon_itms_90717",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "app_shell",
        "summary": "The 1024x1024 App Store icon contains transparency or an alpha channel.",
        "action": "Flatten the 1024x1024 AppIcon PNG onto an opaque RGB background (strip alpha channel) and rebuild.",
        "verification": "Verify `sips -g hasAlpha AppIcon.png` reports `hasAlpha: no`.",
    },
    {
        "code": "ITMS-90809",
        "pattern": re.compile(r"\bITMS-90809\b|deprecated\s+api\s+usage.*uiwebview|\bUIWebView\b", re.I),
        "title": "Deprecated API Usage (UIWebView)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "deprecated_uiwebview_itms_90809",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "app_shell",
        "summary": "App or an outdated dependency still links against removed `UIWebView` symbols.",
        "action": "Migrate all web views to `WKWebView` and upgrade or remove any third-party SDK still referencing `UIWebView`.",
        "verification": "Run `nm` / `strings` on the built binary and embedded frameworks to confirm zero `UIWebView` references.",
    },
    # Specific sub-guidelines checked BEFORE broader parent codes
    {
        "code": "5.1.1(v)",
        "pattern": re.compile(r"5\.1\.1\s*\(\s*v\s*\)|account\s+deletion", re.I),
        "title": "Guideline 5.1.1(v) — Data Collection and Storage (Account Deletion)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "account_deletion_5_1_1_v",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "auth",
        "summary": "Apps that support account creation must offer an easy-to-find in-app account deletion flow that permanently deletes the account and associated data (not just sign-out or support email).",
        "action": "Implement a native in-app 'Delete Account' flow inside Account/Settings with confirmation modal, backend user/data deletion + Sign in with Apple token revocation if used, and immediate sign-out.",
        "verification": "Test creating a fresh test account, tapping Delete Account inside Settings, and confirming the account cannot sign back in.",
    },
    {
        "code": "5.1.2",
        "pattern": re.compile(r"(?:guideline\s*)?5\.1\.2\b|app\s+tracking\s+transparency|\bATT\b.*(?:permission|consent|tracking)", re.I),
        "title": "Guideline 5.1.2 — Data Use and Sharing (Pre-ATT Tracking)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "att_pre_consent_tracking_5_1_2",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "privacy_manifest",
        "summary": "App accesses IDFA or sends third-party ad/attribution tracking beacons before obtaining explicit App Tracking Transparency (ATT) consent, or tracks users after they decline.",
        "action": "Gate all advertising/attribution SDK initialization behind `ATTrackingManager.requestTrackingAuthorization`, include `NSUserTrackingUsageDescription`, and ensure zero tracker requests fire before consent.",
        "verification": "Run `live_simulator_audit` with MITM enabled to verify `undeclared_tracker_hosts` is `[]` on cold boot before ATT.",
    },
    {
        "code": "5.1.1",
        "pattern": re.compile(r"(?:guideline\s*)?5\.1\.1(?!\s*\(\s*v\s*\))\b", re.I),
        "title": "Guideline 5.1.1 — Data Collection and Storage / Forced Registration",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "data_collection_privacy_5_1_1",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "auth",
        "summary": "App either forces account registration for non-account-based features, lacks a functional Privacy Policy link, or requests unnecessary personal data / unclear permission purpose strings.",
        "action": "Allow guest access to non-account features, add a working Privacy Policy URL both in-app and in App Store Connect, and clarify every permission prompt.",
        "verification": "Verify users can browse core non-account screens without logging in and that the Privacy Policy link loads cleanly.",
    },
    {
        "code": "4.8",
        "pattern": re.compile(r"(?:guideline\s*)?4\.8\b|sign\s+in\s+with\s+apple", re.I),
        "title": "Guideline 4.8 — Login Services (Sign in with Apple)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "sign_in_with_apple_4_8",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "auth",
        "summary": "App offers third-party login (Google, Facebook, GitHub, etc.) without offering Sign in with Apple as an equivalent option.",
        "action": "Add native `AuthenticationServices` Sign in with Apple with equal visual prominence alongside third-party login buttons, supporting Hide My Email and name-optional flows.",
        "verification": "Test Sign in with Apple end-to-end on a real device / simulator and ensure first-time and returning sign-in succeed when email is hidden.",
    },
    {
        "code": "4.3",
        "pattern": re.compile(r"(?:guideline\s*)?4\.3(?:\([ab]\))?\b|design\s*-\s*spam|saturated\s+category|similar\s+to\s+other\s+apps", re.I),
        "title": "Guideline 4.3 — Spam / Design Similarity",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "spam_design_similarity_4_3",
        "strategy": "HYBRID_CODE_AND_REPLY",
        "area": "app_shell",
        "summary": "Apple flagged the app as visually or functionally indistinguishable from saturated/template apps or another binary on your developer account.",
        "action": "Differentiate core workflows with original UI, unique local/native capabilities (widgets, offline persistence, custom visualizations, domain-specific tools), and avoid generic boilerplate templates.",
        "verification": "Capture before/after screenshots and summarize concrete functional differentiators in Resolution Center.",
    },
    {
        "code": "4.2.6",
        "pattern": re.compile(r"(?:guideline\s*)?4\.2\.6\b|commercialized\s+template|app\s+generation\s+service", re.I),
        "title": "Guideline 4.2.6 — Commercialized Template / App Generation",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "template_app_4_2_6",
        "strategy": "HYBRID_CODE_AND_REPLY",
        "area": "app_shell",
        "summary": "App appears generated from a commercialized template or submitted on behalf of a third-party client under the wrong developer account.",
        "action": "Confirm the app is published under the content owner's Apple Developer account and replace template-generated screens with bespoke native features.",
        "verification": "Document original authorship and ownership in App Review Notes.",
    },
    {
        "code": "4.2.2",
        "pattern": re.compile(r"(?:guideline\s*)?4\.2\.2\b", re.I),
        "title": "Guideline 4.2.2 — Minimum Functionality (Brochure / Web Wrapper)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "minimum_functionality_4_2_2",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "app_shell",
        "summary": "App functions primarily as a marketing brochure or thin website wrapper without lasting native app utility.",
        "action": "Replace web wrappers with native navigation, offline state, and iOS/macOS-specific interactive features (Widgets, Share Sheet, notifications, local persistence).",
        "verification": "Verify core value works natively even offline and rerun `live_simulator_audit`.",
    },
    {
        "code": "4.2",
        "pattern": re.compile(r"(?:guideline\s*)?4\.2(?!\.[26])\b|minimum\s+functionality", re.I),
        "title": "Guideline 4.2 — Minimum Functionality (Thin / Vibe-Coded App)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "vibe_coded_minimum_functionality_4_2",
        "strategy": "HYBRID_CODE_AND_REPLY",
        "area": "app_shell",
        "summary": "App Review judged the app too simple, repackaged web/AI wrapper, or lacking lasting native utility beyond a simple webpage or single prompt box.",
        "action": "Add genuine native platform utility: persistent local workflows/history, native iOS/macOS UI components (WidgetKit, Shortcuts/AppIntents, haptics, offline cache, rich multi-screen workflows) and clear onboarding that immediately demonstrates unique value.",
        "verification": "Record a short review walkthrough video showing core native features and attach clear feature highlights in Resolution Center.",
    },
    {
        "code": "4.0",
        "pattern": re.compile(r"(?:guideline\s*)?4\.0\b|human\s+interface\s+guidelines|ipad\s+(?:layout|compatibility|blank)", re.I),
        "title": "Guideline 4.0 — Design & HIG (Layout / iPad / Dark Mode / Dynamic Type)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "design_hig_4_0",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "app_shell",
        "summary": "UI exhibits broken layouts, blank iPad split views, invisible Dark Mode controls, or truncated text at Dynamic Type sizes.",
        "action": "Replace legacy `NavigationView` with `NavigationStack` (or provide a non-empty detail view), use adaptive semantic colors, and wrap forms in `ScrollView` for 200% Dynamic Type.",
        "verification": "Run `live_simulator_audit` across iPhone SE, iPhone Pro Max, and iPad Air in Light, Dark, and 200% Dynamic Type.",
    },
    {
        "code": "3.1.2",
        "pattern": re.compile(r"(?:guideline\s*)?3\.1\.2(?:\([ac]\))?\b|auto-renewing\s+subscription|restore\s+purchases", re.I),
        "title": "Guideline 3.1.2 — Subscriptions (Terms, Pricing & Restore Purchases)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "subscription_terms_restore_3_1_2",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "paywall",
        "summary": "Subscription paywall is missing clear billed price/duration, auto-renewal disclosure, functional 'Restore Purchases' button, or clickable Terms of Use (EULA) + Privacy Policy links.",
        "action": "Display localized StoreKit 2 price + billing period prominently (not hidden behind monthly breakdown), add an explicit 'Restore Purchases' button wired to `AppStore.sync()`, and add functional Terms of Use (EULA) and Privacy Policy links on the paywall AND App Store metadata.",
        "verification": "Test purchase & Restore Purchases in StoreKit Sandbox and inspect the paywall via `live_simulator_audit`.",
    },
    {
        "code": "3.1.1",
        "pattern": re.compile(r"(?:guideline\s*)?3\.1\.1\b|in-app\s+purchase|external\s+payment|unlock\s+features", re.I),
        "title": "Guideline 3.1.1 — In-App Purchase (Digital Goods / External Payment)",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "iap_digital_goods_3_1_1",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "paywall",
        "summary": "App unlocks digital content/subscriptions via external checkout (Stripe/web links) instead of Apple In-App Purchase (StoreKit 2), or lacks proper external-link entitlement.",
        "action": "Route in-app digital unlocks and subscriptions through Apple StoreKit 2 IAP (`Product.purchase()`), and remove prohibited external checkout buttons/steering copy unless covered by an approved Apple entitlement.",
        "verification": "Audit paywall screens and outbound payment URLs with `static_manifest_audit` + `live_simulator_audit`.",
    },
    {
        "code": "2.5.2",
        "pattern": re.compile(r"(?:guideline\s*)?2\.5\.2\b|download.*executable\s+code|dynamic\s+code\s+execution", re.I),
        "title": "Guideline 2.5.2 — Dynamic / Self-Updating Executable Code",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "dynamic_code_execution_2_5_2",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "app_shell",
        "summary": "App downloads, installs, or executes code that changes app features/behavior outside the reviewed binary (e.g., unapproved OTA JS/native patch loaders or dynamic `dlopen`).",
        "action": "Remove dynamic code download/eval loaders (or restrict OTA updates strictly to compliant bug fixes without altering core features) and remove any dynamic binary loading (`dlopen` from writable dirs).",
        "verification": "Run `static_manifest_audit` and verify all executable behavior is compiled cleanly into the submitted binary.",
    },
    {
        "code": "2.3",
        "pattern": re.compile(r"(?:guideline\s*)?2\.3(?:\.\d+)?\b|accurate\s+metadata|screenshots\s+do\s+not", re.I),
        "title": "Guideline 2.3 — Accurate Metadata & Screenshots",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "accurate_metadata_2_3",
        "strategy": "HYBRID_CODE_AND_REPLY",
        "area": "app_shell",
        "summary": "App Store screenshots, description, IAP metadata, or marketing claims do not accurately reflect the in-app experience or contain placeholder/unreleased claims.",
        "action": "Update App Store Connect screenshots to match the current binary, remove placeholder/unimplemented feature claims, and ensure IAP display names match in-app copy.",
        "verification": "Compare updated App Store Connect metadata side-by-side with live simulator captures.",
    },
    {
        "code": "2.1",
        "pattern": re.compile(r"(?:guideline\s*)?2\.1(?:\([ab]\))?\b|app\s+completeness", re.I),
        "title": "Guideline 2.1 — App Completeness",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "app_completeness_2_1",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "app_shell",
        "summary": "App crashed, showed an error/blank screen, lacked demo credentials, or had incomplete/broken functionality during Apple Review.",
        "action": "Reproduce on iPad & iPhone under IPv6/clean-install conditions, fix crashes/error states, remove placeholder content, and supply working non-2FA demo credentials in App Review Notes.",
        "verification": "Run `live_simulator_audit` on a fresh simulator state and verify zero crashes, blank screens, or broken flows.",
    },
    # macOS Notary rejection archetypes
    {
        "code": "NOTARY-HARDENED-RUNTIME",
        "pattern": re.compile(r"hardened\s+runtime\s+is\s+not\s+enabled|not\s+enabled\s+for\s+the\s+executable", re.I),
        "title": "macOS Notary — Hardened Runtime Not Enabled",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "notary_hardened_runtime_missing",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "notary",
        "summary": "Apple Notary rejected the executable or nested helper because Hardened Runtime (`--options runtime`) is not enabled.",
        "action": "Enable Hardened Runtime (`--options runtime`) on the main app and every nested executable/helper, adding required JIT entitlements if using Electron/V8.",
        "verification": "Run `reviewgate check-mac <bundle>` and confirm `hardened_runtime: true` across all executables.",
    },
    {
        "code": "NOTARY-TIMESTAMP",
        "pattern": re.compile(r"does\s+not\s+include\s+a\s+secure\s+timestamp|secure\s+timestamp", re.I),
        "title": "macOS Notary — Missing Secure Timestamp",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "notary_missing_secure_timestamp",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "notary",
        "summary": "One or more Mach-O binaries were signed without `--timestamp` (producing `Timestamp=none` or local clock only).",
        "action": "Re-sign every nested binary and helper inside-out with `codesign --force --options runtime --timestamp`.",
        "verification": "Run `reviewgate check-mac <bundle>` and verify zero `missing_secure_timestamp` findings.",
    },
    {
        "code": "NOTARY-GET-TASK-ALLOW",
        "pattern": re.compile(r"get-task-allow\s+entitlement|com\.apple\.security\.get-task-allow", re.I),
        "title": "macOS Notary — Debug `get-task-allow` Entitlement Present",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "notary_get_task_allow_present",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "notary",
        "summary": "Binary includes `com.apple.security.get-task-allow=true`, which is forbidden for Developer ID notarization.",
        "action": "Remove `com.apple.security.get-task-allow` from release entitlements and re-sign.",
        "verification": "Run `reviewgate check-mac <bundle>` and verify `entitlements.get_task_allow` is `false`.",
    },
    {
        "code": "NOTARY-DEVELOPER-ID",
        "pattern": re.compile(r"not\s+signed\s+with\s+a\s+valid\s+developer\s+id\s+certificate", re.I),
        "title": "macOS Notary — Invalid or Non-Developer ID Certificate",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "notary_non_developer_id_cert",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "notary",
        "summary": "Binary was signed with ad-hoc (`-`) or Apple Development certificate instead of Developer ID Application.",
        "action": "Sign all nested Mach-O binaries and the outer `.app` inside-out with your `Developer ID Application` certificate.",
        "verification": "Run `reviewgate check-mac <bundle>` and verify `signing_authority_class` is `Developer ID Application` everywhere.",
    },
    {
        "code": "NOTARY-SIGNATURE",
        "pattern": re.compile(r"signature\s+of\s+the\s+binary\s+is\s+invalid|the\s+binary\s+is\s+not\s+signed", re.I),
        "title": "macOS Notary — Unsigned or Invalid Binary Signature",
        "severity": "REJECTION_RISK",
        "rejection_archetype": "notary_unsigned_or_invalid_signature",
        "strategy": "CODE_CHANGE_REQUIRED",
        "area": "notary",
        "summary": "One or more Mach-O binaries (commonly `.node`, `.dylib`, `.so`, or helper apps) are unsigned or have a broken code signature.",
        "action": "Sign every nested `.node`, `.dylib`, `.so`, and helper `.app` inside-out first, then sign the outer `.app` last (never rely on `--deep`).",
        "verification": "Run `reviewgate check-mac <bundle>` and verify `unsigned_nested_binary` and `invalid_signature` counts are 0.",
    },
)


REPLY_DRAFT_NOTE = (
    "Replace every [blank] with what you really changed, and delete any line that isn't true, before you send this to Apple."
)
_REPLY_LINES: Dict[str, str] = {
    "ITMS-91053": "We added the missing API declarations to PrivacyInfo.xcprivacy in [app and extension targets], covering [API categories and reason codes].",
    "ITMS-91061": "We updated [SDK name] to [version], which includes its own privacy manifest.",
    "ITMS-91065": "We updated PrivacyInfo.xcprivacy with approved reason codes for [API categories].",
    "ITMS-90683": "We added a purpose string for [permission] that explains [why the app uses it].",
    "ITMS-90717": "We replaced the app icon with [an opaque 1024 x 1024 image that has no transparency].",
    "ITMS-90809": "We removed UIWebView from [our code or the SDK's name] and use WKWebView instead.",
    "5.1.1(v)": "People can now delete their account in the app at [screen path, such as Settings > Account > Delete Account]. Doing so deletes [the data removed].",
    "5.1.2": "The app now asks for tracking permission [when it asks], and [SDK names] send nothing until the person agrees.",
    "5.1.1": "People can now use [features that need no account] without signing in. Our privacy policy is at [URL].",
    "4.8": "We added Sign in with Apple next to [the other login options] on [screen].",
    "4.3": "What sets this app apart is [its original features]. This build adds [new or changed features].",
    "4.2.6": "This app is published by [content owner], who owns its content. We replaced [template screens] with [custom features].",
    "4.2.2": "We replaced [web views or static screens] with [native features].",
    "4.2": "This build adds [native features], which let people [what they can do now]. To see them, [steps].",
    "4.0": "We fixed the layout of [screen] on [device, appearance and text size].",
    "3.1.2": "The paywall on [screen] now shows [price and billing period] and links to [Restore Purchases, Terms of Use and Privacy Policy].",
    "3.1.1": "[Digital items] are now sold through In-App Purchase, and we removed [external purchase links or buttons].",
    "2.5.2": "We removed [the code download or loading feature], so the app no longer runs code it downloads.",
    "2.3": "We updated [screenshots or description fields] to match this build and removed [claims about missing features].",
    "2.1": "We fixed [the crash or problem Apple described], which was caused by [cause]. We tested the fix on [device and OS version from Apple's notice].",
    "NOTARY-HARDENED-RUNTIME": "We turned on the Hardened Runtime for [the app and its helpers].",
    "NOTARY-TIMESTAMP": "We signed [the affected binaries] again with a secure timestamp.",
    "NOTARY-GET-TASK-ALLOW": "We removed the get-task-allow debug entitlement from [targets].",
    "NOTARY-DEVELOPER-ID": "We signed [the app and its helpers] with our Developer ID Application certificate.",
    "NOTARY-SIGNATURE": "We signed [the nested binaries], then the app itself.",
    "GENERAL-REVIEW": "[Describe what you changed or clarify how this works for the issue Apple described]. To check it, [steps].",
}
_DEMO_ACCOUNT_REPLY_LINE = (
    "App Store Connect > App Review Information includes [demo account username/password or sign-in details] "
    "([confirm whether two-factor authentication is disabled or how to verify]) and [sample data ready for review]. "
    "To reach [the feature Apple asked about], [steps]."
)


def _build_reply_draft(matched: List[Dict[str, Any]]) -> str:
    """Draft a reply that claims nothing: every fact is a [blank] for the developer to fill in."""

    def is_demo(m: Dict[str, Any]) -> bool:
        return m["strategy"] == "APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION"

    codes = ", ".join(m["code"] for m in matched if m["code"] != "GENERAL-REVIEW") or "our app"
    lines = "\n".join(
        f"- {m['code']}: {_DEMO_ACCOUNT_REPLY_LINE if is_demo(m) else _REPLY_LINES.get(m['code'], _REPLY_LINES['GENERAL-REVIEW'])}"
        for m in matched
    ).replace("- GENERAL-REVIEW: ", "- ")
    intro = (
        "Here are the details to help complete the review ([clarification only / Build [new build number]]):"
        if all(is_demo(m) for m in matched)
        else "Regarding [Build [new build number] / our current submission], here are the updates:"
    )
    return (
        f"Hello App Review Team,\n\nThank you for your feedback on {codes}. {intro}\n\n{lines}\n\n"
        "Please tell us if you need anything else.\n\nBest regards,\n[Your name]"
    )


def classify_rejection_text(
    rejection_text: str,
    *,
    framework: str = "swiftui",
    platform: str = "ios",
    bundle_evidence: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Deterministically classify Apple App Review / Notary rejection text into structured rescue output."""
    cleaned = sanitize_rejection_text(rejection_text)
    lower = cleaned.lower()

    matched: List[Dict[str, Any]] = []
    seen_codes: set[str] = set()

    for rule in _PRECEDENT_CATALOG:
        if rule["pattern"].search(cleaned):
            code = rule["code"]
            if code in seen_codes:
                continue
            seen_codes.add(code)

            strategy = rule["strategy"]
            archetype = rule["rejection_archetype"]
            summary = rule["summary"]
            action = rule["action"]

            if code == "2.1" and _is_demo_account_only_2_1(lower):
                strategy = "APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION"
                archetype = "app_completeness_demo_account_2_1"
                summary = (
                    "App Review could not complete sign-in / testing due to missing, expired, or 2FA-gated demo credentials — "
                    "no code rewrite is needed if login works cleanly with a dedicated review account."
                )
                action = (
                    "Verify a dedicated, non-2FA review demo account works immediately in production, update App Store Connect "
                    "App Review Information -> Sign-In Required credentials, and reply in Resolution Center without unnecessarily changing binaries."
                )

            matched.append(
                {
                    "code": code,
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "rejection_archetype": archetype,
                    "strategy": strategy,
                    "summary": summary,
                    "area": rule["area"],
                    "action": action,
                    "verification": rule["verification"],
                }
            )

    # Also incorporate hard evidence from local macOS or iOS bundle audit if provided
    if isinstance(bundle_evidence, dict):
        for bf in (bundle_evidence.get("findings") or [])[:10]:
            if isinstance(bf, dict) and bf.get("severity") == "BLOCKER":
                bcode = str(bf.get("code") or "")
                mapped = {
                    "unsigned_nested_binary": "NOTARY-SIGNATURE",
                    "invalid_signature": "NOTARY-SIGNATURE",
                    "missing_hardened_runtime": "NOTARY-HARDENED-RUNTIME",
                    "missing_secure_timestamp": "NOTARY-TIMESTAMP",
                    "get_task_allow_enabled": "NOTARY-GET-TASK-ALLOW",
                    "authority_mismatch": "NOTARY-DEVELOPER-ID",
                }.get(bcode)
                if mapped and mapped not in seen_codes:
                    for rule in _PRECEDENT_CATALOG:
                        if rule["code"] == mapped:
                            seen_codes.add(mapped)
                            matched.append(
                                {
                                    "code": rule["code"],
                                    "title": rule["title"],
                                    "severity": rule["severity"],
                                    "rejection_archetype": rule["rejection_archetype"],
                                    "strategy": rule["strategy"],
                                    "summary": f"Confirmed by local bundle inspection: {bf.get('summary') or rule['summary']}",
                                    "area": rule["area"],
                                    "action": bf.get("fix_recipe") or rule["action"],
                                    "verification": rule["verification"],
                                }
                            )
                            break

    # Fallback generic classification if notice didn't cite a known rule number
    if not matched:
        is_demo_clarification = _is_demo_account_only_2_1(lower)
        matched.append(
            {
                "code": "GENERAL-REVIEW",
                "title": "App Review Feedback (Unnumbered Notice)",
                "severity": "REJECTION_RISK",
                "rejection_archetype": (
                    "demo_account_or_clarification_needed"
                    if is_demo_clarification
                    else "general_app_review_rejection"
                ),
                "strategy": (
                    "APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION"
                    if is_demo_clarification
                    else "HYBRID_CODE_AND_REPLY"
                ),
                "area": "app_shell",
                "summary": "Rejection notice did not match a specific Guideline/ITMS code; review Apple's exact reproduction steps and attach binary/simulator evidence.",
                "action": (
                    "Provide verified non-2FA demo credentials and step-by-step instructions in App Review Notes."
                    if is_demo_clarification
                    else "Reproduce the exact reviewer issue locally, fix any UI/crash/entitlement blockers, and reply clearly in Resolution Center."
                ),
                "verification": "Re-run ReviewGate local checks before uploading a new build or replying.",
            }
        )

    # Aggregate top-level strategy
    strategies_present = {m["strategy"] for m in matched}
    if strategies_present == {"APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION"}:
        top_strategy = "APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION"
    elif "HYBRID_CODE_AND_REPLY" in strategies_present or (
        "CODE_CHANGE_REQUIRED" in strategies_present
        and "APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION" in strategies_present
    ):
        top_strategy = "HYBRID_CODE_AND_REPLY"
    else:
        top_strategy = "CODE_CHANGE_REQUIRED"

    # Build concrete agent fix plan
    agent_fix_plan: List[Dict[str, Any]] = []
    verification_checklist: List[str] = []
    for idx, m in enumerate(matched[:10], start=1):
        files = _framework_target_files(framework, m["area"])
        agent_fix_plan.append(
            {
                "step": idx,
                "guideline": m["code"],
                "title": m["title"],
                "target_files": files,
                "target_hint": files[0] if files else "Info.plist",
                "action": m["action"],
                "requires_human_review": True,
            }
        )
        if m["verification"] not in verification_checklist:
            verification_checklist.append(m["verification"])

    codes_str = ", ".join(m["code"] for m in matched)
    root_cause_parts = [f"[{m['code']}] {m['summary']}" for m in matched]
    root_cause_analysis = (
        f"Matched {len(matched)} rule(s) ({codes_str}) for {platform}/{framework} with recommended strategy "
        f"{top_strategy}. " + " ".join(root_cause_parts)
    )

    reply_draft = _build_reply_draft(matched)

    public_guidelines = [
        {
            "code": m["code"],
            "title": m["title"],
            "severity": m["severity"],
            "rejection_archetype": m["rejection_archetype"],
            "strategy": m["strategy"],
            "summary": m["summary"],
        }
        for m in matched
    ]

    return {
        "matched_guidelines": public_guidelines,
        "strategy": top_strategy,
        "root_cause_analysis": root_cause_analysis,
        "agent_fix_plan": agent_fix_plan,
        "verification_checklist": verification_checklist,
        "resolution_center_reply_draft": reply_draft,
    }


def _sanitize_cloud_rescue_response(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        raise BillingApiError(
            safe_error_message("malformed_upstream_response"),
            status_code=502,
            error_code="malformed_upstream_response",
        )
    clean: Dict[str, Any] = {}
    for k in _CLOUD_RESCUE_ALLOWLIST_KEYS:
        if k in raw:
            clean[k] = raw[k]
    return clean


def submit_rescue_to_cloud(
    *,
    api_url: str,
    rejection_text: str,
    framework: str,
    platform: str,
    bundle_summary: Optional[Dict[str, Any]] = None,
    notarytool_issues: Optional[List[Dict[str, Any]]] = None,
    api_key: Optional[str] = None,
    fallback_api_key: Optional[str] = None,
    request_id: Optional[str] = None,
    timeout_sec: float = 90.0,
) -> Dict[str, Any]:
    """POST a scrubbed rejection rescue payload to `<api_url>/v1/rescue` with 402 fallback."""
    issuer_origin = normalize_issuer_origin(api_url)
    endpoint = f"{issuer_origin}/v1/rescue"

    payload: Dict[str, Any] = {
        "rejection_text": sanitize_rejection_text(rejection_text),
        "framework": framework,
        "platform": platform,
    }
    if isinstance(bundle_summary, dict) and bundle_summary:
        payload["bundle_summary"] = bundle_summary
    if isinstance(notarytool_issues, list) and notarytool_issues:
        payload["notarytool_issues"] = notarytool_issues[:50]
    if request_id:
        payload["request_id"] = request_id

    def _post_with_key(client: httpx.Client, key: Optional[str]) -> httpx.Response:
        headers = {"Content-Type": "application/json"}
        if key:
            headers["Authorization"] = f"Bearer {key}"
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

    def _raise_billing_error(response: httpx.Response) -> None:
        try:
            body = response.json()
        except Exception:
            body = {}
        err_code = _extract_error_code(body if isinstance(body, dict) else {}, response.status_code)
        detail_payload: Dict[str, Any] = {"error": err_code}
        safe_quota = extract_sanitized_quota(body)
        if safe_quota is not None:
            detail_payload["quota"] = safe_quota
        raise BillingApiError(
            safe_error_message(err_code, "Cloud Rescue request failed."),
            status_code=response.status_code,
            error_code=err_code,
            detail=detail_payload,
        )

    try:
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
                            issuer_origin=issuer_origin,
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
                                issuer_origin=issuer_origin,
                                current_period_end=_extract_period_end(resp),
                            )
                        except Exception:
                            pass
            if resp.status_code >= 400:
                _raise_billing_error(resp)
            if used_key:
                try:
                    clear_vault_key_exhaustion(used_key, issuer_origin=issuer_origin)
                except Exception:
                    pass
            cleaned = _sanitize_cloud_rescue_response(resp.json())
            if used_key:
                safe_q = extract_sanitized_quota(cleaned)
                if safe_q is not None:
                    try:
                        update_vault_key_quota_hint(used_key, issuer_origin, int(safe_q["remaining"]))
                    except Exception:
                        pass
            return cleaned
    except BillingApiError:
        raise
    except httpx.HTTPError:
        raise BillingApiError(
            safe_error_message("network_error"),
            status_code=503,
            error_code="network_error",
        )
    except ValueError:
        raise BillingApiError(
            safe_error_message("malformed_upstream_response"),
            status_code=502,
            error_code="malformed_upstream_response",
        )


def _collect_optional_bundle_evidence(
    bundle_path: str,
    *,
    platform: str,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Attach optional scrubbed static binary/signing evidence for a bundle_path."""
    cleaned = bundle_path.strip()
    if not cleaned:
        return None, None

    from .macos_notarization import (
        MacOSBundleSecurityError,
        _build_scrubbed_cloud_summary,
        _validate_existing_path_safe,
        _validate_user_path_syntax,
        audit_macos_bundle,
    )

    try:
        syntax_path = _validate_user_path_syntax(cleaned, field_name="bundle_path")
        resolved = _validate_existing_path_safe(syntax_path, field_name="bundle_path")
    except MacOSBundleSecurityError as exc:
        return None, exc.to_payload()

    if sys.platform != "darwin":
        return None, {
            "status": "skipped",
            "reason": "bundle_inspection_requires_macos",
            "message": "Local binary/signing inspection requires macOS; continuing with text-based rejection rescue.",
        }

    is_macos_bundle = (
        platform == "macos"
        or resolved.suffix.lower() in (".dmg", ".pkg", ".zip")
        or (resolved.suffix.lower() == ".app" and (resolved / "Contents" / "MacOS").is_dir())
    )

    if is_macos_bundle:
        try:
            mac_report = audit_macos_bundle(resolved, submit_to_cloud=False)
            return _build_scrubbed_cloud_summary(mac_report), None
        except MacOSBundleSecurityError as exc:
            return None, exc.to_payload()
        except EnvironmentSetupError as exc:
            return None, exc.to_mcp_payload()

    # iOS `.app` static manifest inspection
    if resolved.suffix.lower() == ".app" and resolved.is_dir():
        try:
            from .privacy_storekit_rules import run_static_bundle_audit

            static_res = run_static_bundle_audit(app_bundle=resolved)
            scrubbed_ios = {
                "bundle_kind": "ios_app",
                "bundle_id": str((static_res.get("info_plist") or {}).get("bundle_id") or ""),
                "summary_findings": list((static_res.get("summary_findings") or [])[:25]),
                "missing_privacy_manifest": bool(
                    (static_res.get("privacy_manifest") or {}).get("missing_required_reason_apis")
                ),
            }
            return scrubbed_ios, None
        except EnvironmentSetupError as exc:
            return None, exc.to_mcp_payload()
        except Exception:
            return None, {
                "status": "error",
                "error": "static_bundle_inspection_failed",
                "message": "Unable to complete local static bundle inspection.",
            }

    return None, {
        "status": "error",
        "error": "unsupported_bundle_type",
        "message": "Unsupported bundle_path for local evidence attachment.",
    }


_FORBIDDEN_REPLY_CLAIMS_RE = re.compile(
    r"\b(?:we\s+have\s+resolved|we\s+already\s+tested|we\s+have\s+already\s+tested|i\s+have\s+tested)\b",
    re.IGNORECASE,
)


def _is_safe_tailored_reply_draft(draft: Any, fix_plan: Sequence[Dict[str, Any]]) -> bool:
    """Accept a Cloud-tailored Resolution Center reply draft ONLY if it preserves honest [blank] placeholders
    and makes zero fabricated completion claims."""
    if not isinstance(draft, str):
        return False
    text = draft.strip()
    if len(text) < 60 or len(text) > 2500:
        return False
    if not text.startswith("Hello App Review Team,"):
        return False
    if not text.endswith("[Your name]"):
        return False
    if _FORBIDDEN_REPLY_CLAIMS_RE.search(text):
        return False
    placeholders = re.findall(r"\[[^\]]{2,140}\]", text)
    non_name_blanks = [p for p in placeholders if p.lower() != "[your name]"]
    if len(non_name_blanks) < 2:
        return False
    # Never allow pasted agent_fix_plan instructions inside the reply draft
    for step in fix_plan:
        action = str(step.get("action") or "").strip()
        if len(action) >= 24 and action in text:
            return False
    return True


def run_rejection_rescue(
    rejection_text: str,
    *,
    framework: str = "swiftui",
    platform: str = "ios",
    bundle_path: str = "",
    submit_to_cloud: bool = True,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    fallback_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Run App Store / Mac Notary Rejection Rescue with deterministic preview + optional Cloud `/v1/rescue`."""
    if type(submit_to_cloud) is not bool:
        raise RejectionRescueValidationError(
            "invalid_submit_to_cloud",
            "Invalid submit_to_cloud; expected a boolean.",
        )
    if not isinstance(platform, str) or platform not in VALID_RESCUE_PLATFORMS:
        raise RejectionRescueValidationError(
            "invalid_platform",
            f"Invalid platform; expected one of: {', '.join(VALID_RESCUE_PLATFORMS)}.",
        )
    if not isinstance(framework, str) or framework not in VALID_RESCUE_FRAMEWORKS:
        raise RejectionRescueValidationError(
            "invalid_framework",
            f"Invalid framework; expected one of: {', '.join(VALID_RESCUE_FRAMEWORKS)}.",
        )
    if not isinstance(bundle_path, str):
        raise RejectionRescueValidationError(
            "invalid_bundle_path",
            "Invalid bundle_path; expected a string.",
        )
    if len(bundle_path) > 4096 or "\x00" in bundle_path:
        raise RejectionRescueValidationError(
            "invalid_bundle_path",
            "Invalid bundle_path; path is too long or contains NUL bytes.",
        )

    cleaned_text = sanitize_rejection_text(rejection_text)

    bundle_evidence: Optional[Dict[str, Any]] = None
    bundle_warning: Optional[Dict[str, Any]] = None
    if bundle_path.strip():
        bundle_evidence, bundle_warning = _collect_optional_bundle_evidence(bundle_path, platform=platform)
        if bundle_warning and bundle_warning.get("error") in (
            "path_traversal_rejected",
            "symlink_escape_rejected",
            "unsafe_special_file_rejected",
            "zip_bomb_rejected",
        ):
            raise RejectionRescueValidationError(
                str(bundle_warning["error"]),
                str(bundle_warning.get("message") or "Rejected unsafe bundle_path."),
                status_code=400,
            )

    local_preview = classify_rejection_text(
        cleaned_text,
        framework=framework,
        platform=platform,
        bundle_evidence=bundle_evidence,
    )

    result: Dict[str, Any] = {
        "status": "ok",
        "mode": "local_preview",
        "platform": platform,
        "framework": framework,
        **local_preview,
        "reply_draft_note": REPLY_DRAFT_NOTE,
    }
    if not bundle_path.strip():
        result["target_files_illustrative"] = True
        result["target_files_note"] = (
            "Illustrative file paths (no --bundle / source repository inspected)."
        )
    if bundle_evidence is not None:
        result["bundle_evidence"] = bundle_evidence
    if bundle_warning is not None:
        result["bundle_evidence_note"] = bundle_warning

    if not submit_to_cloud:
        result["cloud_status"] = "skipped_local_only"
        return result

    primary_key, resolved_fallback, effective_url, key_meta = resolve_api_key_for_verdict(
        explicit_api_key=api_key,
        explicit_api_url=api_url,
        include_cloud_verdict=True,
    )
    eff_fallback = fallback_api_key or resolved_fallback

    if not primary_key or not effective_url:
        if key_meta.get("trial_exhausted"):
            result["cloud_status"] = "trial_exhausted"
            result["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
            result["upgrade_options"] = {
                "single_run": "Call create_payment_link(plan='single_run') ($3.90 one-time credit).",
                "indie_pro": "Call create_payment_link(plan='indie_pro') ($29/mo, 500 monthly runs).",
            }
        else:
            result["cloud_status"] = "payment_required_or_trial_available"
            result["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
            result["upgrade_options"] = {
                "free_trial": "Call claim_free_trial() to activate 3 free Cloud Rescue/Verdict runs (no credit card required).",
                "single_run": "Call create_payment_link(plan='single_run') ($3.90 one-time credit).",
                "indie_pro": "Call create_payment_link(plan='indie_pro') ($29/mo, 500 monthly runs).",
            }
        return result

    try:
        cloud = submit_rescue_to_cloud(
            api_url=effective_url,
            rejection_text=cleaned_text,
            framework=framework,
            platform=platform,
            bundle_summary=bundle_evidence,
            api_key=primary_key,
            fallback_api_key=eff_fallback,
        )
    except BillingApiError as exc:
        is_quota = exc.status_code == 402 or exc.error_code == "quota_exceeded"
        result["cloud_status"] = "error"
        cloud_err: Dict[str, Any] = {
            "error": exc.error_code,
            "status_code": exc.status_code,
            "message": safe_error_message(exc.error_code, "Cloud Rescue request failed."),
        }
        if isinstance(exc.detail, dict) and isinstance(exc.detail.get("quota"), dict):
            cloud_err["quota"] = exc.detail["quota"]
        if is_quota:
            cloud_err["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
            result["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
        result["cloud_error"] = cloud_err
        return result

    result["mode"] = "cloud_rescue"
    result["cloud_status"] = "completed"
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
            result[field] = cloud[field]
    # Accept a Cloud notice-tailored reply draft ONLY when it passes strict honest-[blank] validation;
    # otherwise retain the local deterministic [blank]-templated reply draft.
    cloud_draft = cloud.get("resolution_center_reply_draft")
    if _is_safe_tailored_reply_draft(cloud_draft, result.get("agent_fix_plan") or []):
        result["resolution_center_reply_draft"] = str(cloud_draft).strip()
    if key_meta.get("auto_redeemed"):
        result["billing_auto_activated"] = key_meta.get("auto_redeemed_checkout")

    return result
