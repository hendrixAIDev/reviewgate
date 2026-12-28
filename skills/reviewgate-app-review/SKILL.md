---
name: reviewgate-app-review
description: Diagnose Apple App Store Connect rejection notices (Guideline 2.1, 4.0, 4.2, 4.8, 5.1.1, 5.1.2, 3.1.1, ITMS-91053), audit pre-submission iOS/macOS screenshots and metadata using Google Gemini AI models operated by Google, draft App Review Resolution Center replies, and deterministically generate PrivacyInfo.xcprivacy manifests.
---

# ReviewGate for iOS & macOS (v0.3.6) — App Store & Notarization Gate

Use this skill when preparing an iOS or macOS app for Apple App Store submission, fixing a macOS notarization failure, or rescuing an Apple App Store Connect rejection notice.

## Workflow Overview

1. **Zero-Login Web Hero Rejection Rescue (`https://reviewgate-4in.pages.dev`):**
   - Paste any Apple App Store Connect or macOS Notary rejection notice directly in the homepage hero box (`/api/rescue`) for instant root-cause diagnosis, fix checklist, and Resolution Center reply draft written using Google Gemini AI models operated by Google.
2. **Declared Remote MCP Connector (`reviewgate-ios` in `.mcp.json`):**
   - This plugin connects exclusively to its declared `reviewgate-ios` remote HTTP MCP server (`https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev/mcp`).
   - OAuth 2.1 consent provides 1-click sign-in with 3 free Cloud Credits ($0, no card) or binds an existing `rg_...` key via **Bind Existing rg_... API Key**.
3. **Pre-Submission Gate:**
   - `check_guideline_preflight` ($0, 0 credits, deterministic, no AI model calls) scans app description, login/account settings, monetization model, SDK list, permission strings, and optional `Info.plist` XML for top Apple rejection risks.
   - `privacy_manifest_generator` ($0, 0 credits, deterministic, no AI model calls) generates valid Apple `PrivacyInfo.xcprivacy` plist XML for `ITMS-91053` compliance and lists Target Membership steps for both the main app and embedded `.appex` extensions.
   - `verdict_audit` (1 Cloud Credit) uses Google Gemini AI models operated by Google to evaluate 1–5 UI screenshots (iPhone, iPad, Dark Mode, Paywall), metadata, and pre-submission findings and write an App Review compliance verdict.
4. **Rejection Rescue:**
   - `rescue_rejection` (1 Cloud Credit) uses Google Gemini AI models operated by Google to analyze any verbatim Apple App Store Connect or macOS Notary rejection notice and write the guideline diagnosis, strategy classification (`CODE_CHANGE_REQUIRED` vs `APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION` vs `HYBRID_CODE_AND_REPLY`), concrete file-level code remediation plan, and draft App Review Resolution Center reply with `[blank]` placeholders for developer review.
5. **Optional Local macOS CLI Companion & Billing Management:**
   - Developers who already have the standalone open-source `reviewgate` CLI installed on macOS can run local compiled `.app`/`.ipa`/`.dmg`/`.pkg`/`.zip` Mach-O, nested `.appex`, pre-ATT MITM, or live iOS Simulator scans using the same ReviewGate account (no additional MCP server is required or declared by this plugin):
     ```bash
     reviewgate check ./MyApp.app --auto-upgrade
     reviewgate check-mac ./MyDesktopApp.app --channel developer_id
     pbpaste | reviewgate billing set-key --stdin
     ```
   - `--auto-upgrade` opens Stripe Checkout and auto-resumes in the same turn while preserving local simulator findings without re-running the simulator.
   - `billing set-key --stdin` writes keys into `~/.reviewgate/credentials.json` (`0600`) with zero shell history exposure.
   - Subscribers manage receipts and subscriptions via authenticated `POST /v1/billing/portal`.
6. **Product Feedback & Error Reports ($0, 0 Credits):**
   - `submit_feedback` (MCP tool, backed by `POST /v1/feedback`) or `reviewgate feedback "<message>"` (CLI) relays user-requested feedback, UX notes, feature requests, or sanitized error diagnostics to the ReviewGate engineering inbox with automatic token/email/phone/path redaction.

See `references/apple-rejection-playbook.md` for Apple's top rejection codes, Required-Reason API codes, and Resolution Center reply structure.
