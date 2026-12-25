# ReviewGate v2.0.0 — First Launch Showcase Audit (10 Fresh 2025–2026 SwiftUI iOS Apps)

**Audit Date:** 2026-11-30  
**Engine:** ReviewGate Collector + Verdict API (`rulebook v2.0.0`, `claude_cli_subprocess` VLM + deterministic Mach-O / `PrivacyInfo.xcprivacy` / StoreKit / `libSimProxyHook.dylib` pre-ATT MITM + `UITabBarController` safe tab explorer)  
**Environment:** Xcode 16.4 (`16F6`), iOS 18.6 Simulators (`iPhone SE 3rd gen`, `iPhone 16 Pro Max`, `iPad Air 11-inch M3`), `CODE_SIGNING_ALLOWED=NO`  
**Overlap with Golden-9 / Holdouts:** **0 / 10** (all 10 targets are freshly curated 2025–2026 open-source SwiftUI iOS apps from 10 distinct developers)

---

## Corrections (2026-12-25)

On 2026-12-25 we re-checked the manifest, crash and iPad findings against each app's current source code and Apple's documentation. We didn't rebuild or rerun the apps, and we didn't re-check the text size and contrast warnings. These claims in the original report were wrong or too strong, and the sections below are now corrected. The contact sheet images are the originals, so their labels can still show a withdrawn finding.

| Original claim | Now | Why |
|---|---|---|
| 10/10 apps have an `ITMS-91053` manifest gap | **8/10** | `live-wallpaper` was a false positive. It sets `PHAssetCreationRequest.creationDate`, a Photos property, and ReviewGate read it as a file timestamp API. `Finance for Teens` uses no Required-Reason API in its own code. The symbols most likely come from the Firebase and Google Sign-In SDKs it links, which are responsible for their own manifests |
| 4/10 apps have genuine visual or runtime blockers | **3/10** | The `metro-mate-ios` blank screen and crash are unconfirmed. Version 2.1.1 is live on the App Store, the repo has working iPad screenshots, and we found no cause in the code. Our simulator setup is the likelier explanation |
| `CardWise` needs in-app account deletion (`5.1.1(v)`) | **Withdrawn** | The app has no accounts. ReviewGate matched `signUp` inside `signUpBonus`, a credit card offer |
| `live-wallpaper` pushes its main button off-screen, ignores Dark Mode and letterboxes on iPad | **Withdrawn as defects** | The screen already scrolls, and the author set the app to light mode and iPhone only. The truncated title stands |
| `App Click Cal` should move to `NavigationStack` | **Use `.navigationViewStyle(.stack)`** | The app supports iOS 15.6, and `NavigationStack` needs iOS 16 |
| A manifest gap is a mandatory blocker | **A risk** | In the tables below, `REJECTION_RISK` for a manifest gap means a possible `ITMS-91053` email or refused upload, not a certain rejection. Apple's docs say undeclared use isn't accepted by App Store Connect, but `metro-mate-ios` shipped 2.1.1 with no manifest in its repo |

Both false positives are fixed in ReviewGate's source rules, with tests in `tests/test_source_privacy_rules.py`. If something here is still wrong about your app, please open an issue.

---

## 1. Selection Methodology (Zero Cherry-Picking)

1. Searched GitHub for 2025–2026 open-source SwiftUI iOS apps (filtering out libraries, macOS-only apps, and every target previously used in Golden-9 or prior PoC batches).
2. Verified `.xcodeproj` presence via GitHub API and attempted clean `iphonesimulator` builds (`CODE_SIGNING_ALLOWED=NO`) across **23 distinct-author candidates**.
3. **11 / 23** compiled cleanly on Xcode 16.4 (12 failed primarily due to iOS 26 / watchOS 11.5 SDK requirements, missing xcconfigs, or SPM resolution).
4. Strictly audited the **first 10 cleanly compiled distinct-author `.app` bundles** in ranked order — zero exclusions, zero cherry-picking.

---

## 2. Headline Results (corrected 2026-12-25)

| Metric | Result | Breakdown |
|---|---:|---|
| **At least one finding to fix before submission** | **9 / 10** | Every app except `live-wallpaper`. |
| **Privacy manifest gap (`ITMS-91053`)** | **8 / 10** | **7** apps use `UserDefaults` in their own code and have no `PrivacyInfo.xcprivacy`. `CardWise` has one for the app, but its embedded `PlugIns/CardWiseWidget.appex` uses `UserDefaults` without its own. |
| **Visual / runtime blockers (`2.1` / `4.0`)** | **3 / 10** | `App Click Cal` (blank iPad detail pane), `Finance for Teens` (blank iPad detail pane), `RickMortyLLM` (Swift `fatalError` in `AppConfig.openAIKey` on cold launch when no key is set). Not counted: `Metronome` (`metro-mate-ios`), blank in our simulator run but unconfirmed, and `CardWise`, whose cold-launch crash traced to `PFCloudKitContainerProvider` (unsigned CloudKit entitlement under `CODE_SIGNING_ALLOWED=NO`), not an app bug. |
| **Visual / Accessibility Quality Warnings (`4.0` / `2.4.1` / HIG)** | **7 / 7 non-crashing apps (100%)** | Caught default-font truncation (`2/7`), hardcoded Light/Dark appearance (`2/7`), page-dot layout collision (`1/7`), low-contrast dark tab controls (`1/7`), clipped footer/rows (`3/7`), and 200% Dynamic Type truncation (`7/7`). |
| **Pre-ATT MITM Undeclared Trackers (`5.1.2`)** | **0 / 10** | `network_coverage: CAPTURED` on all 10 apps; **0 false positives**. |
| **Safe TabBar Exploration (`--explore-tabs`)** | **4 / 10 apps explored deeper screens** | Discovered 5 additional unique tabs (`Finance for Teens` discovered `Profile` & `Budget Scenarios`, catching default-font card text truncation on the 2nd tab!). |
| **Clean `PASS`** | **0 / 10** | Closest to clean: `journal-app-ios` was visually clean across all 5 default-font viewports (Light, Dark, iPhone Large, iPad) and only failed `ITMS-91053` + 200% Dynamic Type bottom-edge clipping. |

---

## 3. Complete 10-App Audit Matrix

| # | GitHub Repo (Stars, Created) | Verdict | Hard Blockers (`REJECTION_RISK`) | Quality Warnings | Explored Tabs | Notes / Root Cause |
|---:|---|---|---|---:|---:|---|
| 1 | `muhammadahmad665/live-wallpaper` (★29, 2025-04) | `QUALITY_WARNING` | None (manifest finding withdrawn) | 3 | 1 | Default title `"Live Wallpaper Creat..."`. Light-only and iPhone-only by the author's settings |
| 2 | `pushpendra996/apps-click-cal-ai-ios` (★25, 2025-05) | `REJECTION_RISK` | `2.1 / 4.0` **Blank iPad Detail Pane**; `5.1.1 / ITMS-91053` (`UserDefaults`) | 1 | 1 | Deprecated `NavigationView` without `.stack` breaks iPad; 200% `"Food Analy..."` |
| 3 | `tanishq-ctrl/Finance-for-teens` (★12, 2025-01) | `REJECTION_RISK` | `2.1 / 4.0` **Blank iPad Detail Pane** (manifest finding withdrawn) | 4 | 2 | `NavigationView` inside `TabView` blanks iPad; Tab Explorer caught `Budget` card truncation; StoreKit verify warning |
| 4 | `alexfriedl/metro-mate-ios` (★8, 2025-06) | `REJECTION_RISK` | `5.1.1 / ITMS-91053` (`UserDefaults`, `SystemBootTime`) | 0 | 1 | Blank in our simulator run with one crash report. Unconfirmed: version 2.1.1 is live on the App Store |
| 5 | `novus-tech-tw/CardWise` (★8, 2025-12, `CLAUDE.md`+`AGENTS.md`) | `REJECTION_RISK` | `5.1.1 / ITMS-91053` (**`CardWiseWidget.appex`** missing manifest) | 0 | 0 | Simulator crash traced to our unsigned `PFCloudKitContainerProvider` build (`CODE_SIGNING_ALLOWED=NO`), not the app |
| 6 | `aryansk/SkinCare.ai` (★6, 2025-09) | `REJECTION_RISK` | `5.1.1 / ITMS-91053` (`UserDefaults`) | 3 | 0 | Default-font `"Welcome to SkinCa..."` truncation, clipped footer on iPhone SE, cold-boot Camera alert |
| 7 | `Sushant-Hande/journal-app-ios` (★3, 2026-07) | `REJECTION_RISK` | `5.1.1 / ITMS-91053` (`UserDefaults`) | 2 | 0 | Visually clean on default Light/Dark/iPad; clips `"New... Create..."` at 200% Dynamic Type |
| 8 | `devpsoni/CitySights` (★2, 2025-08) | `REJECTION_RISK` | `5.1.1 / ITMS-91053` (`UserDefaults`) | 4 | 0 | Hardcoded `.padding(.bottom, 220)` smashes page dots over subtitle on iPhone SE; Dark Mode ignored |
| 9 | `joshuacleetus/RickMortyLLM` (★2, 2025-09) | `REJECTION_RISK` | `2.1` **Cold-Launch `fatalError` Crash**; `5.1.1 / ITMS-91053` (`UserDefaults`) | 0 | 0 | Genuine Swift crash: `LandingView.hasOpenAIKey` calls `AppConfig.openAIKey` which runs `fatalError()` |
| 10 | `BrunoFelalaga/penOCR` (★2, 2025-03) | `REJECTION_RISK` | `5.1.1 / ITMS-91053` (`UserDefaults`) | 3 | 0 | Dark-grey `Gallery` & `Saved` tabs nearly invisible on black canvas; 200% Camera prompt cut off |


---

## 4. Top 5 Most Visually Dramatic Catches (With Exact Before/After SwiftUI Fixes)

### Catch #1 — `App Click Cal` (★25, Cal AI Clone): Completely Blank iPad Screens
![App Click Cal Annotated Contact Sheet](assets/01_app_click_cal_ipad_blank.jpg)
- **Apple Guidelines:** `Guideline 2.1 (App Completeness)`, `Guideline 4.0 (Design — iPad)`, `Guideline 5.1.1 / ITMS-91053`
- **What ReviewGate Caught:** Looks clean on iPhone Light & Dark, so solo developers never notice — on iPad (both Light and Dark), `FoodAnalysisView.swift:19` uses deprecated `NavigationView` without `.navigationViewStyle(.stack)`, leaving reviewers staring at a **100% blank white/black detail pane**. Also misses `PrivacyInfo.xcprivacy` for `UserDefaults`.
- **Before (`FoodAnalysisView.swift:19`):**
```swift
NavigationView {
    VStack { /* Food Analysis UI */ }
        .navigationTitle("Food Analysis")
}
```
- **After:**
```swift
NavigationView {
    VStack { /* Food Analysis UI */ }
        .navigationTitle("Food Analysis")
}
.navigationViewStyle(.stack) // The app supports iOS 15.6; NavigationStack needs iOS 16
```

### Catch #2 — `Finance for Teens` (★12): Blank iPad Detail Panes + 200% Blowout + Hidden Tab Truncation
![Finance for Teens Annotated Contact Sheet](assets/02_finance_for_teens_ipad_blank.jpg)
- **Apple Guidelines:** `Guideline 2.1 / 4.0 (iPad Empty Detail)`, `HIG Dynamic Type`
- **What ReviewGate Caught:**
  1. `ContentView.swift:257` wraps `ScrollView` in `NavigationView` inside a `TabView`, causing iPad Light & Dark to render empty detail canvases beneath the floating tab bar.
  2. At 200% Dynamic Type, `"Financial Lessons"` truncates to `"Financial L..."` and the card title explodes into `"Wel- / come to / the / World of / Finance / !"`.
  3. **Safe TabBar Explorer** automatically navigated into the `Budget` tab and caught default-font ellipsis truncation (`"You receive $50..."`, `"Your total weekly allowanc..."`).
- **Before (`ContentView.swift:257`):**
```swift
NavigationView {
    ScrollView {
        LazyVStack(spacing: 16) { /* LessonCards */ }
    }
    .navigationTitle("Financial Lessons")
}
```
- **After:**
```swift
NavigationStack {
    ScrollView {
        LazyVStack(spacing: 16) { /* LessonCards */ }
    }
    .navigationTitle("Financial Lessons")
    .navigationBarTitleDisplayMode(.inline)
}
```

### Catch #3 — `live Wallpaper` (★29): Default-Font Title Truncation
![live Wallpaper Annotated Contact Sheet](assets/03_live_wallpaper_layout_darkmode.jpg)
- **Apple Guidelines:** `Guideline 4.0 (Design)`
- **What ReviewGate Caught:** On iPhone SE at the default font size, `"Live Wallpaper Creator"` truncates to `"Live Wallpaper Creat..."`.
- **Corrected 2026-12-25:** The image also labels a manifest gap, an off-screen button, ignored Dark Mode and an iPad letterbox. The manifest finding was a false positive. The screen already scrolls to the button, and the author chose light mode and iPhone only.
- **Fix Snippet:** use an inline title, which has a smaller font.
```swift
.navigationBarTitleDisplayMode(.inline)
```

### Catch #4 — `CitySights` (★2): Hardcoded `.padding(.bottom, 220)` Smashes Page Dots Over Subtitle
![CitySights Annotated Contact Sheet](assets/04_citysights_dot_collision.jpg)
- **Apple Guidelines:** `Guideline 4.0 / HIG Layout`, `Guideline 5.1.1 / ITMS-91053`, `HIG Dynamic Type`
- **What ReviewGate Caught:** Look at `OnBoardingView.swift:57` — the developer positioned custom page indicator circles with `.padding(.bottom, 220)`. It looked fine on iPhone 16 Pro Max, but on iPhone SE the dots land **directly on top of `"City Sight helps you to explore the city!"`**.
- **Before (`OnBoardingView.swift:43-58`):**
```swift
VStack {
    Spacer()
    HStack(spacing: 16) { /* page dots */ }
        .padding(.bottom, 220) // ❌ Collides with subtitle on iPhone SE!
}
```
- **After:**
```swift
// Place dots inside the normal VStack flow between subtitle and Continue button,
// or let SwiftUI's native page indicator handle safe layout:
TabView(selection: $selectedViewIndex) {
    /* onboarding pages */
}
.tabViewStyle(.page(indexDisplayMode: .always))
```

### Catch #5 — `penOCR` (★2): Invisible Dark-Grey Controls on Pure Black Canvas
![penOCR Annotated Contact Sheet](assets/05_penocr_invisible_controls.jpg)
- **Apple Guidelines:** `Guideline 4.0 (Design / Accessibility Contrast)`, `Guideline 5.1.1 / ITMS-91053`
- **What ReviewGate Caught:** On iPhone Small & iPhone 16 Pro Max, the bottom-left `"Gallery"` and bottom-right `"Saved"` icons/labels render in near-black dark grey on a pure black camera canvas — nearly invisible to users and App Review testers.
- **Fix Snippet (TabBar appearance / semantic tint):**
```swift
TabView {
    /* Camera, Gallery, Saved tabs */
}
.tint(.white)
.toolbarBackground(.black.opacity(0.85), for: .tabBar)
.toolbarBackground(.visible, for: .tabBar)
.toolbarColorScheme(.dark, for: .tabBar)
```

### Bonus Engineering Catches Worth Highlighting
- **`RickMortyLLM` (★2) — Real Cold-Launch `fatalError` (`Guideline 2.1`):** `LandingView.hasOpenAIKey` calls `AppConfig.shared.openAIKey`, which immediately executes `fatalError("❌ Missing OPENAI_API_KEY in Info.plist")` instead of returning `String?`. Instant crash to Home Screen on cold launch!
- **`CardWise` (★8, `CLAUDE.md` + `AGENTS.md`) — Embedded Widget Extension `ITMS-91053` Gap:** Even though the developer *did* add `PrivacyInfo.xcprivacy` to `CardWise.app`, ReviewGate's Mach-O component scanner caught that `PlugIns/CardWiseWidget.appex` calls `NSPrivacyAccessedAPICategoryUserDefaults` without its own `PrivacyInfo.xcprivacy`!

---

## 5. Engineering Follow-Up Discovered During Batch-10
- During our honest root-cause verification of `CardWise`'s cold-boot crash, we observed `-[PFCloudKitContainerProvider containerWithIdentifier:options:]` crashing under `CODE_SIGNING_ALLOWED=NO`. Adding `PFCloudKitContainerProvider` / `NSCloudKitMirroringDelegate` to ReviewGate's `BUILD_ENTITLEMENT_ERROR` classifier (alongside App Groups) is a clean v2.0.1 enhancement so unsigned CloudKit simulator builds never misclassify as app crashes.
