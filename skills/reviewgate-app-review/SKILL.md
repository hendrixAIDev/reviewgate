---
name: reviewgate-app-review
description: Diagnose Apple App Store Connect rejection notices (Guideline 2.1, 4.0, 4.2, 4.8, 5.1.1, 5.1.2, 3.1.1, ITMS-91053), audit pre-submission iOS/macOS screenshots and metadata, draft App Review Resolution Center replies, and generate PrivacyInfo.xcprivacy manifests.
---

# ReviewGate for iOS & macOS (v0.3.6) — App Store & Notarization Gate

Use this skill when preparing an iOS or macOS app for Apple App Store submission, fixing a macOS notarization failure, or rescuing an Apple App Store Connect rejection notice.

## Workflow Overview

1. **Zero-Login Web Hero Rejection Rescue (`https://reviewgate-4in.pages.dev`):**
   - Paste any Apple App Store Connect or macOS Notary rejection notice directly in the homepage hero box (`/api/rescue`) for instant root-cause diagnosis, fix checklist, and Resolution Center reply draft.
2. **Zero-Install Cloud Connector (`claude.ai` / ChatGPT):**
   - Remote Streamable HTTP MCP URL: `https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev/mcp`
   - OAuth 2.1 consent provides 1-click sign-in with 3 free Cloud Credits ($0, no card) or binds an existing `rg_...` key via **Bind Existing rg_... API Key**.
3. **Pre-Submission Gate:**
   - `check_guideline_preflight` ($0, 0 credits) scans app description, login/account settings, monetization model, SDK list, permission strings, and optional `Info.plist` XML for top Apple rejection risks.
   - `privacy_manifest_generator` ($0, 0 credits) generates valid Apple `PrivacyInfo.xcprivacy` plist XML for `ITMS-91053` compliance and lists Target Membership steps for both the main app and embedded `.appex` extensions.
   - `verdict_audit` (1 Cloud Credit) audits 1–5 UI screenshots (iPhone, iPad, Dark Mode, Paywall) and app metadata using Cloud VLM.
4. **Rejection Rescue:**
   - `rescue_rejection` (1 Cloud Credit) analyzes any verbatim Apple App Store Connect or macOS Notary rejection notice and outputs matched guidelines, strategy (`CODE_CHANGE_REQUIRED` vs `APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION` vs `HYBRID_CODE_AND_REPLY`), concrete file-level fix steps, and a draft App Review Resolution Center reply with `[blank]` placeholders for developer review.
5. **Local macOS Binary, Simulator Audits & Paid Auto-Resume (MIT Open-Source CLI):**
   - For compiled `.app`, `.ipa`, `.dmg`, `.pkg`, or `.zip` Mach-O, nested `.appex`, pre-ATT MITM, or live iOS Simulator scans on macOS:
     ```bash
     uvx --from reviewgate-ios-mcp reviewgate check ./MyApp.app --auto-upgrade
     uvx --from reviewgate-ios-mcp reviewgate check-mac ./MyDesktopApp.app --channel developer_id
     pbpaste | uvx --from reviewgate-ios-mcp reviewgate billing set-key --stdin
     ```
   - `--auto-upgrade` opens Stripe Checkout and auto-resumes in the same turn while preserving local simulator findings without re-running the simulator.
   - `billing set-key --stdin` writes keys into `~/.reviewgate/credentials.json` (`0600`) with zero shell history exposure (`.mcpb` hot-reloads the vault without restart).
   - Subscribers manage receipts and subscriptions via authenticated `POST /v1/billing/portal`.
6. **Product Feedback & Error Reports ($0, 0 Credits):**
   - `submit_feedback` (MCP tool, backed by `POST /v1/feedback`) or `reviewgate feedback "<message>"` (CLI) relays user-requested feedback, UX notes, feature requests, or sanitized error diagnostics to the ReviewGate engineering inbox with automatic token/email/phone/path redaction.

See `references/apple-rejection-playbook.md` for Apple's top rejection codes, Required-Reason API codes, and Resolution Center reply structure.
