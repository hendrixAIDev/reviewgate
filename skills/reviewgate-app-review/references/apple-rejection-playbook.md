# Apple App Store & macOS Notary Rejection Playbook (ReviewGate for iOS & macOS)

## 1. Top Rejection Guidelines & Fixes

| Code | Root Cause | Fix Checklist |
|---|---|---|
| **ITMS-91053** | Missing `PrivacyInfo.xcprivacy` or invalid `NSPrivacyAccessedAPITypeReasons` in main app OR embedded `.appex` widget/extension | Generate valid XML with `privacy_manifest_generator` ($0), add to Copy Bundle Resources for main app AND every `.appex` target. |
| **Guideline 2.1** | Crash on cold launch, blank iPad screen, placeholder UI, or missing non-2FA demo credentials | Test clean install on iPhone + iPad; replace legacy `NavigationView` with `NavigationStack` (or `.navigationViewStyle(.stack)`); supply non-2FA demo login in App Review Notes. |
| **Guideline 4.0 / 4.2** | Clipped Dynamic Type at 200%, invisible Dark Mode controls, or thin web/AI wrapper lacking native utility | Use semantic adaptive colors, wrap forms in `ScrollView`, add genuine native capabilities (widgets, offline persistence, App Intents). |
| **Guideline 4.8** | Google/Facebook/third-party login without Sign in with Apple parity | Add `AuthenticationServices` Sign in with Apple with equal visual prominence and Hide My Email support. |
| **Guideline 5.1.1(v)** | App allows account creation without in-app permanent account deletion | Add Settings -> Account -> Delete Account that permanently removes account data and revokes SIWA tokens if applicable. |
| **Guideline 5.1.2(i)** | Pre-ATT ad/attribution tracking beacons or undisclosed third-party AI data sharing | Gate ad/attribution SDKs behind `ATTrackingManager.requestTrackingAuthorization()`, declare tracking domains, and disclose/consent third-party AI data transfers. |
| **Guideline 3.1.1 / 3.1.2** | External payment for digital unlocks, or paywall missing Restore Purchases / Terms / Privacy links | Route digital unlocks through StoreKit 2; show localized price + billing period, `AppStore.sync()` Restore Purchases, Terms of Use (EULA), and Privacy Policy. |
| **macOS Notary** | Unsigned nested `.node`/`.dylib`/`.so`, missing `--options runtime` or `--timestamp`, or `get-task-allow=true` | Sign inside-out (nested binaries first, outer `.app` last; never `--deep`) with `Developer ID Application`, Hardened Runtime, and secure timestamp. |

## 2. Official PrivacyInfo.xcprivacy Required-Reason Codes

- `NSPrivacyAccessedAPICategoryUserDefaults`: `CA92.1` (app-only), `1C8F.1` (App Group), `C56D.1` (SDK)
- `NSPrivacyAccessedAPICategoryFileTimestamp`: `C617.1` (app container), `DDA9.1` (display to user), `3B52.1` (user-selected files)
- `NSPrivacyAccessedAPICategorySystemBootTime`: `35F9.1` (elapsed time measurement), `8FFB.1` (crash/bug timestamps)
- `NSPrivacyAccessedAPICategoryDiskSpace`: `E174.1` (check space before writing), `85F4.1` (display storage info)
- `NSPrivacyAccessedAPICategoryActiveKeyboards`: `54BD.1` (customize UI for active keyboards), `3EC4.1` (custom keyboard app)

## 3. Resolution Center Reply Structure

1. Greet App Review concisely (`Hello App Review Team,`).
2. Cite the exact Guideline/ITMS code and whether a new build was uploaded or if this is a clarification.
3. State concrete, factual changes made (never invent tests or fixes not yet verified by the developer).
4. Include clear verification steps and non-2FA demo credentials if applicable.

## 4. ReviewGate Connector & Model Disclosure

- **Declared Remote MCP Server (`reviewgate-ios`):** `https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev/mcp`
- **Deterministic `$0` Tools (No AI Model):** `check_guideline_preflight`, `privacy_manifest_generator`
- **AI-Generated Outputs (`rescue_rejection`, `verdict_audit`):** Written using Google Gemini AI models operated by Google. All generated code remediation plans and Resolution Center reply drafts require human developer verification before submission to Apple.
