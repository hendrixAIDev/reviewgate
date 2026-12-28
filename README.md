# ReviewGate for iOS & macOS (v0.3.6)

**Unified Apple Release & Rejection Gate (iOS + macOS) — Zero-Login Web Rejection Rescue, Zero-Install Cloud Connector (`claude.ai` / ChatGPT) & Open-Source CLI / MCP Server.**

Live Showcase, Hero Rejection Rescue & Docs: **https://reviewgate-4in.pages.dev**

### Zero-Login Hero Rejection Rescue & Cloud Connectors (`claude.ai` / ChatGPT)

No macOS terminal required to diagnose Apple App Store rejections, audit UI screenshots/metadata, run `$0` Guideline preflights, generate `PrivacyInfo.xcprivacy` manifests, or submit feedback:

- **Zero-Login Hero Single-Input Rejection Rescue (`https://reviewgate-4in.pages.dev`):** Paste any Apple App Store Connect or macOS Notary rejection notice directly in the homepage hero box (`/api/rescue`) for immediate root-cause diagnosis, fix steps, and a Resolution Center reply draft.
- **Claude.ai Web / Mobile (`Settings -> Connectors -> Add custom connector`):** `https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev/mcp` *(1-click OAuth 2.1 mints 3 free Cloud Credits, `$0`, no card, or binds your existing `rg_...` key via `Bind Existing rg_... API Key`)*
- **Claude.ai Web Skill Pack (`.zip`):** [Download `reviewgate-claude-skill.zip`](https://reviewgate-4in.pages.dev/downloads/reviewgate-claude-skill.zip) (`Settings -> Capabilities -> Skills -> Upload skill`)
- **Claude Desktop 1-Click Extension (`.mcpb`):** [Download `reviewgate.mcpb`](https://reviewgate-4in.pages.dev/downloads/reviewgate.mcpb) *(auto-delegates to local macOS `uvx` when installed, or proxies seamlessly to Cloud MCP with dynamic `~/.reviewgate/credentials.json` `0600` vault hot-reload)*
- **ChatGPT Custom GPT Actions (OpenAPI 3.1):** `https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev/openapi.json` *(Privacy Policy: `https://reviewgate-4in.pages.dev/privacy`)*

---

ReviewGate gives indie iOS & macOS developers and coding agents (Claude Code, Codex, Cursor) automated pre-submission checks and live rejection rescue sharing one API-key vault and Zero-Typing Agentic Stripe Checkout:

- **iOS 6-Viewport 3-Simulator Matrix (`Light / Dark / 200% Dynamic Type`)** — Boots `iPhone SE (3rd gen)`, `iPhone 16 Pro Max`, and `iPad Air 11-inch`, captures 6 sampled viewports into a contact sheet, and safely explores read-only `UITabBarController` tabs (`--explore-tabs`).
- **Pre-ATT MITM Network Audit (`Guideline 5.1.2`) & `ITMS-91053` Scanner** — Auto-compiles native `libSimProxyHook.dylib` + `mitmdump` to catch cold-boot tracking beacons before ATT consent, and scans main binaries and embedded `.appex`/`.framework` targets for Required-Reason API gaps vs `PrivacyInfo.xcprivacy`.
- **macOS Desktop Notarization & Release Audit (`check-mac` / `macos_notarization_audit`)** — Read-only inside-out signing audit for Electron, Tauri, Flutter, PyInstaller, Wails, and native SwiftUI/AppKit `.app`, `.dmg`, `.pkg`, and `.zip` artifacts: catches unsigned nested `.node`/`.dylib`/`.so`/helper binaries (without `--deep` masking), missing Hardened Runtime or Secure Timestamp, `get-task-allow`, Electron JIT & library-validation crash conflicts, Universal `arm64`/`x86_64` slice mismatches, Sparkle 2 EdDSA/HTTPS issues, and translates `xcrun notarytool log` JSON.
- **App Store & Notary Rejection Rescue (`rescue` / `rescue_rejection`)** — Paste any Apple rejection notice (`2.1`, `2.3`, `2.5.2`, `3.1.1`, `3.1.2`, `4.0`, `4.2`, `4.2.2`, `4.2.6`, `4.3`, `4.8`, `5.1.1`, `5.1.1(v)`, `5.1.2`, `ITMS-9xxxx`, or macOS Notary) to get a strategy call (`CODE_CHANGE_REQUIRED` vs `APPEAL_OR_DEMO_ACCOUNT_CLARIFICATION` vs `HYBRID_CODE_AND_REPLY`), concrete framework-specific `agent_fix_plan`, verification checklist, and Resolution Center reply draft.
- **Optional Cloud Verdict & Rescue Oracle (3 Free Runs)** — Optional Guideline-indexed Cloud API (`https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev`) (`$3.90/run` pay-as-you-go or `$29/month` Indie Pro — see [Pricing](https://reviewgate-4in.pages.dev/#pricing)).

> ReviewGate strictly consumes pre-built `iphonesimulator` `.app` bundles (e.g., from Xcode DerivedData or `xcodebuild -sdk iphonesimulator`) — it never modifies your project or compiles raw git repos.

---

## Requirements & Install

- **macOS with a full Xcode installation and iOS Simulator runtimes** (required for `live_simulator_audit` and full Mach-O `otool`/`nm`/`strings` binary scanning)
- **Python 3.11+** (`uv` or `pipx`)
- **Optional:** `mitmproxy` (`mitmdump`) on `PATH` for pre-ATT cold-launch MITM network capture

> **PyPI package note:** Install `reviewgate-ios-mcp` — plain `reviewgate` on PyPI is an unrelated third-party package.

```bash
# Zero-install via uvx (recommended)
uvx --from reviewgate-ios-mcp reviewgate doctor

# Or install globally via uv from PyPI
uv tool install reviewgate-ios-mcp

# Or via pipx from PyPI
pipx install reviewgate-ios-mcp

# Or directly from GitHub main
uv tool install git+https://github.com/hendrixAIDev/reviewgate.git
```

---

## Quickstart

### 1. Local Simulator, Privacy & Visual Audit (MIT Open-Source — No API Key Required)

```bash
# Check macOS, Xcode, iOS Simulator runtimes/devices, and Mach-O tools
uvx --from reviewgate-ios-mcp reviewgate doctor
# Optional: create missing standard iPhone/iPad simulator slots (~1s) when iOS runtime is installed
uvx --from reviewgate-ios-mcp reviewgate doctor --create-missing-devices

# Build your iOS app for the iOS Simulator (not physical iphoneos device)
xcodebuild -scheme <YourScheme> -destination 'generic/platform=iOS Simulator' -derivedDataPath ./build build

# Run local static + pre-ATT MITM + 6-viewport simulator audit
# Add --auto-upgrade for same-turn Stripe Checkout auto-resume preserving local simulator findings without re-running the simulator
uvx --from reviewgate-ios-mcp reviewgate check ./build/Build/Products/Debug-iphonesimulator/<YourApp>.app --auto-upgrade

# Run read-only macOS Desktop Notarization & inside-out signing audit
uvx --from reviewgate-ios-mcp reviewgate check-mac /path/to/MyDesktopApp.app --channel developer_id
uvx --from reviewgate-ios-mcp reviewgate check-mac /path/to/MyDesktopApp.dmg --notary-log ./notary_log.json --cloud

# Diagnose an App Store or macOS Notary rejection notice (supports --auto-upgrade)
uvx --from reviewgate-ios-mcp reviewgate rescue --text "Guideline 4.2 - Minimum Functionality..." --framework swiftui
uvx --from reviewgate-ios-mcp reviewgate rescue --file ./apple_rejection.txt --bundle /path/to/MyApp.app --platform ios --auto-upgrade

# Submit $0 auto-redacted product feedback or sanitized error reports
uvx --from reviewgate-ios-mcp reviewgate feedback "Add VisionOS preflight checks" --kind feature
```

### 2. Optional Cloud Guideline Verdict & Zero-Copy-Paste Agentic Checkout (3 Free Runs)

Local simulator captures, static Mach-O/PrivacyInfo scans, and pre-ATT MITM probing are 100% free and MIT open-source. If you also want Guideline-indexed VLM verdicts and generated `agent_fix_prompt` output:

- **Free Trial:** `3` free cloud runs with no credit card required
- **Pay-As-You-Go:** `$3.90 / run`
- **Indie Pro:** `$29 / month` (500 monthly audits)
- Full pricing & checkout: **https://reviewgate-4in.pages.dev/#pricing**

**Zero-copy-paste billing via CLI (stores key securely in `~/.reviewgate/credentials.json` with `0600` permissions):**

```bash
# Claim 3 free cloud runs (no credit card, no env var copy-paste)
reviewgate billing trial

# Run audit (automatically uses ~/.reviewgate/credentials.json; pass --local-only to stay 100% local)
reviewgate check /path/to/MyApp.app --explore-tabs

# Need more runs? Opens Stripe / Apple Pay in your browser, prints the URL immediately,
# and automatically activates your paid key within ~2s of payment:
reviewgate billing checkout --plan single_run   # or --plan indie_pro
reviewgate billing checkout --plan single_run --no-open-browser --wait-seconds 0  # headless/SSH

# Or store an existing key with ZERO shell history exposure (piped via stdin into 0600 vault):
pbpaste | uvx --from reviewgate-ios-mcp reviewgate billing set-key --stdin

# Or activate any pending checkout manually:
reviewgate billing activate --wait 60
reviewgate billing status
```

*(Subscribers on `indie_pro` can open the self-serve Stripe Customer Billing Portal via authenticated `POST /v1/billing/portal` or the **Manage Billing & Receipts** button in the post-checkout modal on `https://reviewgate-4in.pages.dev`; one-time `$3.90` `single_run` buyers receive Stripe email receipts automatically. You can also export `REVIEWGATE_API_KEY` manually for CI environments; if `REVIEWGATE_API_KEY` holds an exhausted `rg_trial_*` key while `~/.reviewgate/credentials.json` has an active paid key, ReviewGate automatically prefers the paid key.)*

Every iOS `reviewgate check` scan ends with one line: `PASS`, `PASS WITH WARNINGS`, `INCOMPLETE` or `FAIL`. Without `mitmproxy`, a clean local app earns `PASS` (`exit 0`, noting `1 optional check skipped — install mitmproxy for pre-ATT network capture`).

Exit codes for `reviewgate check` (with or without a cloud verdict):
- `0` — `PASS` or `QUALITY_WARNING` (no hard blockers; includes optional skipped `mitmproxy` note)
- `1` — Invalid `.app` bundle path (including physical-device `iphoneos` builds) or unexpected local scan failure
- `2` — `REJECTION_RISK` (hard App Store rejection blocker found locally or in Cloud Verdict)
- `3` — `INCOMPLETE_AUDIT`, `BUILD_ENTITLEMENT_ERROR`, environment/Xcode setup error, simulator error, or timeout
- `4` — Configuration, local vault permission, billing, auth (`401`/`402`/`403`/`429`), or cloud verdict error (including malformed upstream response; local findings are still displayed)

Exit codes for `reviewgate check-mac`:
- `0` — `PASS` or `WARNING` | `1` — Unsafe bundle or unexpected failure | `2` — `BLOCKER` | `3` — Environment setup failure | `4` — Configuration, billing, or cloud error (local findings still displayed)

> **CI migration note (v0.3.0 -> v0.3.1):**
> - Free local iOS scans with a hard blocker now exit `2` (previously `0`), matching the table above.
> - Missing `mitmproxy` now exits `0` with `PASS WITH WARNINGS` instead of `3` (`INCOMPLETE_AUDIT`). To require pre-ATT network capture in CI, install `mitmproxy` (`brew install mitmproxy`) and assert `mitm_privacy.network_coverage == "CAPTURED"` in `--json` / `report.json`.
> - Scans with both hard blockers and incomplete checks now exit `2` (blockers take precedence over `3`).

---

## MCP Setup (Claude Code / Codex / Cursor)

### Local Only (MIT Open-Source — No API Key Required)

In Claude Code or Codex, run this once:

```bash
# Claude Code
claude mcp add --scope user reviewgate -- uvx --from reviewgate-ios-mcp reviewgate mcp

# Codex CLI / Desktop
codex mcp add reviewgate -- uvx --from reviewgate-ios-mcp reviewgate mcp
```

For other clients, add ReviewGate to `.mcp.json`, `~/.claude.json`, or `.cursor/mcp.json` with **no** cloud environment variables — either zero-install via `uvx`:

```json
{
  "mcpServers": {
    "reviewgate": {
      "command": "uvx",
      "args": ["--from", "reviewgate-ios-mcp", "reviewgate", "mcp"]
    }
  }
}
```

Or using the installed `reviewgate` binary (`uv tool install reviewgate-ios-mcp`):

```json
{
  "mcpServers": {
    "reviewgate": {
      "command": "reviewgate",
      "args": ["mcp"]
    }
  }
}
```

> **Note on inherited shell variables:** If `REVIEWGATE_API_KEY` or `REVIEWGATE_API_URL` is already exported in your parent shell environment, the MCP subprocess inherits it and activates cloud routing unless you unset those variables first.

### Optional: Zero-Copy-Paste Cloud Verdicts & In-Chat Apple Pay via MCP

Coding agents (Claude Code, Codex, Cursor) can activate Cloud Verdicts **directly inside chat** with zero API-key copy-paste and zero raw secret exposure in LLM chat logs:

1. Call `claim_free_trial()` — mints 3 free runs and stores the key in `~/.reviewgate/credentials.json` (`0600`), returning only a masked preview.
2. When quota hits `402 quota_exceeded`, pick a plan (`single_run` `$3.90` or `indie_pro` `$29/mo`) and let your agent call `create_payment_link(plan=..., open_browser=true, wait_seconds=90)` — ReviewGate validates the official Stripe Checkout host (`checkout.stripe.com` / `pay.stripe.com`), opens Stripe / Apple Pay in your local browser, and polls for up to `90s`.
3. As soon as you finish Apple Pay / card checkout, ReviewGate detects the verified payment within ~2 seconds, activates your paid key in `~/.reviewgate/credentials.json` (`0600`), and returns `"status": "activated"` so your coding agent **resumes your audit automatically in the same turn without you typing anything**! (In headless/SSH environments or if payment takes longer than `wait_seconds`, it returns `checkout_url` immediately without blocking; `activate_paid_key()` or the next `live_simulator_audit()` activates automatically once paid.)
4. Privacy guarantee: pass `include_cloud_verdict=false` to `live_simulator_audit` to force 100% local-only execution even when a key is stored in `~/.reviewgate/credentials.json`.

You can also pass `REVIEWGATE_API_KEY` directly in `env` for headless/CI setups:

```json
{
  "mcpServers": {
    "reviewgate": {
      "command": "reviewgate",
      "args": ["mcp"],
      "env": {
        "REVIEWGATE_API_KEY": "rg_trial_..."
      }
    }
  }
}
```

Exposed MCP tools (11):
- `check_environment(create_missing_devices?)` — Inspect macOS, Xcode, iOS Simulator runtime/device form-factor coverage (`iPhone SE`, `iPhone Pro Max`, `iPad Air`), Mach-O tools, and macOS signing/notarization tool readiness with actionable remediation steps (optional `create_missing_devices=true` safely creates missing standard simulator slots via `xcrun simctl create`).
- `static_manifest_audit(app_bundle_path, repo_path?)` — Fast static Mach-O, `PrivacyInfo.xcprivacy`, `Info.plist`, and StoreKit compliance scan.
- `live_simulator_audit(app_bundle_path, ..., include_cloud_verdict?)` — Full 6-viewport 3-simulator visual matrix, pre-ATT MITM probe, safe TabBar exploration, automatic pending-checkout redemption, and optional Cloud Verdict API check.
- `macos_notarization_audit(bundle_path, notarytool_log_path?, distribution_channel?, submit_to_cloud?)` — Read-only macOS desktop signing, Hardened Runtime, Secure Timestamp, entitlements conflict, Universal binary slice, stapler, Sparkle 2, and `notarytool` log audit.
- `rescue_rejection(rejection_text, framework?, platform?, bundle_path?, submit_to_cloud?)` — App Store & macOS Notary rejection precedent classifier, strategy call, framework-specific `agent_fix_plan`, verification checklist, and Resolution Center reply draft.
- `get_saved_audit(app_name, output_dir?)` — Retrieve previously saved JSON audit reports.
- `claim_free_trial(owner?)` — Claim 3 free cloud runs into `~/.reviewgate/credentials.json` (`0600`) without exposing the raw key.
- `create_payment_link(plan?, open_browser?, wait_seconds?)` — Validate & auto-open an official Stripe / Apple Pay checkout link (`single_run` or `indie_pro`) in the local browser for trusted local-config issuers and poll up to `wait_seconds` (`0..120`, default `90s`) for same-turn activation, falling back immediately to `checkout_url` if headless/SSH.
- `activate_paid_key(session_id?, wait_seconds?)` — Poll and redeem a paid checkout session into `~/.reviewgate/credentials.json` (`0600`) with masked output only.
- `get_billing_status()` — Inspect active tier, masked key preview, remaining cloud quota, and pending checkouts.
- `submit_feedback(message, kind?, author_alias?, context?, idempotency_key?)` — Submit user-requested product feedback, UX notes, feature requests, or sanitized error diagnostics (`$0`, 0 credits) to the ReviewGate engineering inbox (`POST /v1/feedback`) with automatic token/email/phone/path redaction.

---

## Glama MCP Listing

Browse ReviewGate's tools, check its quality score, or test discovery in [MCP Inspector](https://glama.ai/mcp/inspector) on Glama:

[![hendrixAIDev/reviewgate MCP server](https://glama.ai/mcp/servers/hendrixAIDev/reviewgate/badges/score.svg)](https://glama.ai/mcp/servers/hendrixAIDev/reviewgate)

---

## Empirical Batch-10 Benchmark (Fresh 2025–2026 SwiftUI Apps)

We audited 10 freshly compiled 2025–2026 open-source SwiftUI iOS apps with zero cherry-picking. Full report + annotated contact sheets: [`showcase/BATCH10_AUDIT_REPORT.md`](https://github.com/hendrixAIDev/reviewgate/blob/main/showcase/BATCH10_AUDIT_REPORT.md).

> **Corrected 2026-12-25.** We re-checked the manifest, crash and iPad findings against each app's source code. Privacy manifest gaps hold for **8 of 10** apps, not 10, and visual or runtime blockers for **3 of 10**, not 4. The `live-wallpaper` manifest finding was a false positive, and the blank screen we recorded for `metro-mate-ios` is unconfirmed: the app is live on the App Store. [What changed and why](https://github.com/hendrixAIDev/reviewgate/blob/main/showcase/BATCH10_AUDIT_REPORT.md#corrections-2026-12-25).

| # | Repository (2025–2026) | Verdict (corrected) | Findings to fix before submission | Warnings | Key Finding |
|---:|---|---|---|---:|---|
| 1 | `muhammadahmad665/live-wallpaper` (★29) | `QUALITY_WARNING` | None (manifest finding withdrawn) | 3 | Default title truncates on iPhone SE. Light-only and iPhone-only by the author's own settings |
| 2 | `pushpendra996/apps-click-cal-ai-ios` (★25) | `REJECTION_RISK` | `2.1/4.0` Blank iPad; `ITMS-91053` | 1 | Deprecated `NavigationView` blanks iPad Light & Dark; 200% `"Food Analy..."` |
| 3 | `tanishq-ctrl/Finance-for-teens` (★12) | `REJECTION_RISK` | `2.1/4.0` Blank iPad (manifest finding withdrawn) | 4 | Blank iPad detail pane; 200% card blowout; Tab Explorer caught Budget tab truncation |
| 4 | `alexfriedl/metro-mate-ios` (★8) | `REJECTION_RISK` | `ITMS-91053` (`UserDefaults`, `SystemBootTime`) | 0 | Blank screen and crash seen only in our simulator run, unconfirmed. Version 2.1.1 is live on the App Store |
| 5 | `novus-tech-tw/CardWise` (★8) | `REJECTION_RISK` | `ITMS-91053` (`Widget.appex`) | 0 | Main app has `PrivacyInfo`, but `CardWiseWidget.appex` doesn't. The simulator crash came from our unsigned CloudKit build, not the app |
| 6 | `aryansk/SkinCare.ai` (★6) | `REJECTION_RISK` | `ITMS-91053` (`UserDefaults`) | 3 | Default-font `"Welcome to SkinCa..."` truncation, clipped footer, cold-boot Camera alert |
| 7 | `Sushant-Hande/journal-app-ios` (★3) | `REJECTION_RISK` | `ITMS-91053` (`UserDefaults`) | 2 | Visually clean on default Light/Dark/iPad; clips `"New... Create..."` at 200% font |
| 8 | `devpsoni/CitySights` (★2) | `REJECTION_RISK` | `ITMS-91053` (`UserDefaults`) | 4 | Hardcoded `.padding(.bottom, 220)` smashes page dots into subtitle on iPhone SE |
| 9 | `joshuacleetus/RickMortyLLM` (★2) | `REJECTION_RISK` | `2.1` Cold-Boot `fatalError`; `ITMS-91053` | 0 | Real Swift crash: `LandingView.hasOpenAIKey` triggers `fatalError()` in `AppConfig` |
| 10 | `BrunoFelalaga/penOCR` (★2) | `REJECTION_RISK` | `ITMS-91053` (`UserDefaults`) | 3 | Near-invisible dark-grey Gallery/Saved tabs on black canvas; 200% alert cut off |

- **8/10** use a Required-Reason API without declaring it in a privacy manifest (including 1 app whose embedded `CardWiseWidget.appex` has none)
- **3/10** had genuine `2.1 / 4.0` blockers: two blank iPad layouts and one launch crash
- For a manifest gap, `REJECTION_RISK` means a possible `ITMS-91053` email or refused upload, not a certain rejection. At least one app here is on the App Store without a manifest in its repo
- **7/7** running apps had visual / HIG / accessibility warnings
- **0** undeclared tracker hosts flagged in the captured cold-launch pre-ATT window across this 10-app cohort

---

## Privacy Policy

ReviewGate for iOS & macOS collects only the exact tool parameters you submit (zero unrelated Claude/ChatGPT/IDE conversation history), never sells user data, and never trains AI models on customer code, rejection notices, or screenshots. Full Privacy Policy: **[https://reviewgate-4in.pages.dev/privacy](https://reviewgate-4in.pages.dev/privacy)** &bull; Terms of Service: **[https://reviewgate-4in.pages.dev/terms](https://reviewgate-4in.pages.dev/terms)**.

---

## License

MIT License — see [`LICENSE`](https://github.com/hendrixAIDev/reviewgate/blob/main/LICENSE).

<!-- mcp-name: io.github.hendrixAIDev/reviewgate -->
