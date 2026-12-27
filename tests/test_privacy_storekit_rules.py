"""Unit tests for Gate 2: Precision Privacy / ATT, Required-Reason API (incl. empty reasons & embedded components), and StoreKit Rules."""

import plistlib
from pathlib import Path
from unittest.mock import patch

from reviewgate_collector.privacy_storekit_rules import (
    analyze_binary_symbols,
    analyze_privacy_manifests,
    classify_tracking_host,
    evaluate_live_network_privacy,
    run_static_bundle_audit,
)


def test_content_and_image_cdns_never_flagged_as_att_violations():
    hosts = {
        "api.coingecko.com": {"requests": 1, "status_codes": [200], "sensitive_signals": []},
        "coin-images.coingecko.com": {"requests": 15, "status_codes": [200], "sensitive_signals": []},
        "vignette.wikia.nocookie.net": {"requests": 2, "status_codes": [200], "sensitive_signals": []},
        "images.amcnetworks.com": {"requests": 1, "status_codes": [200], "sensitive_signals": []},
        "gist.githubusercontent.com": {"requests": 1, "status_codes": [200], "sensitive_signals": []},
        "hacker-news.firebaseio.com": {"requests": 9, "status_codes": [200], "sensitive_signals": []},
    }
    res = evaluate_live_network_privacy(hosts, declared_tracking_domains=[])
    assert res["rejection_findings"] == []
    assert res["verification_warnings"] == []
    assert res["tracker_hosts"] == []
    assert set(res["observed_content_domains"]) == set(hosts.keys())


def test_confirmed_tracking_vs_dual_use_analytics_separation():
    confirmed_hosts = [
        "app-measurement.com",
        "inapps.appsflyer.com",
        "app.adjust.com",
        "api2.branch.io",
        "googleads.g.doubleclick.net",
        "pixel.facebook.com",
    ]
    dual_use_hosts = [
        "o12345.ingest.sentry.io",
        "graph.facebook.com",
        "api.mixpanel.com",
        "api2.amplitude.com",
        "api.onesignal.com",
    ]
    for h in confirmed_hosts:
        cls = classify_tracking_host(h)
        assert cls["is_known_tracker"] is True, f"Expected confirmed tracker for {h}"
    for h in dual_use_hosts:
        cls = classify_tracking_host(h)
        assert cls["is_known_tracker"] is False
        assert cls["is_dual_use_analytics"] is True, f"Expected dual-use analytics for {h}"

    hosts = {h: {"requests": 1, "status_codes": [200], "sensitive_signals": []} for h in confirmed_hosts + dual_use_hosts}
    res = evaluate_live_network_privacy(hosts, declared_tracking_domains=[])
    assert len(res["rejection_findings"]) == len(confirmed_hosts)
    assert set(res["undeclared_tracker_hosts"]) == set(confirmed_hosts)
    assert len(res["verification_warnings"]) == len(dual_use_hosts)
    assert set(res["dual_use_analytics_hosts"]) == set(dual_use_hosts)
    assert res["observed_content_domains"] == []


def test_explicit_pre_att_idfa_signal_escalates_dual_use_or_custom_host():
    hosts = {
        "api.mycustomapp.example": {
            "requests": 1,
            "status_codes": [200],
            "sensitive_signals": ["query_param:idfa"],
        },
        "o12345.ingest.sentry.io": {
            "requests": 1,
            "status_codes": [200],
            "sensitive_signals": ["body_field:advertising_id"],
        },
    }
    res = evaluate_live_network_privacy(hosts, declared_tracking_domains=[])
    assert len(res["rejection_findings"]) == 2
    assert all(f["guideline"] == "5.1.2" for f in res["rejection_findings"])


def test_empty_privacy_reasons_array_still_flagged_as_invalid(tmp_path: Path):
    repo = tmp_path / "EmptyReasonRepo"
    repo.mkdir()
    (repo / "App.swift").write_text(
        "import Foundation\nlet x = UserDefaults.standard.string(forKey: 'k')\n",
        encoding="utf-8",
    )
    # Manifest lists UserDefaults with EMPTY NSPrivacyAccessedAPITypeReasons!
    manifest = {
        "NSPrivacyTracking": False,
        "NSPrivacyTrackingDomains": [],
        "NSPrivacyAccessedAPITypes": [
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": []},
        ],
    }
    with open(repo / "PrivacyInfo.xcprivacy", "wb") as f:
        plistlib.dump(manifest, f)

    pm = analyze_privacy_manifests(app_bundle=None, repo_root=repo)
    assert pm["valid_declared_api_categories"] == []
    assert pm["empty_reason_api_categories"] == ["NSPrivacyAccessedAPICategoryUserDefaults"]

    res = run_static_bundle_audit(app_bundle=None, repo_root=repo)
    assert "NSPrivacyAccessedAPICategoryUserDefaults" in res["undeclared_required_reason_apis"]


def test_embedded_framework_privacy_manifest_does_not_excuse_main_app_and_is_scanned(tmp_path: Path):
    app = tmp_path / "Sample.app"
    app.mkdir()
    with open(app / "Info.plist", "wb") as f:
        plistlib.dump({"CFBundleIdentifier": "com.example.sample", "CFBundleExecutable": "Sample"}, f)
    (app / "Sample").write_bytes(b"\x00" * 16)

    # Embedded framework has a PrivacyInfo.xcprivacy declaring UserDefaults, but main app does NOT
    fw = app / "Frameworks" / "Helper.framework"
    fw.mkdir(parents=True)
    with open(fw / "Info.plist", "wb") as f:
        plistlib.dump({"CFBundleExecutable": "Helper"}, f)
    (fw / "Helper").write_bytes(b"\x00" * 16)
    with open(fw / "PrivacyInfo.xcprivacy", "wb") as f:
        plistlib.dump(
            {
                "NSPrivacyTracking": False,
                "NSPrivacyAccessedAPITypes": [
                    {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]},
                ],
            },
            f,
        )

    pm = analyze_privacy_manifests(app_bundle=app)
    assert pm["has_app_privacy_manifest"] is False
    # App-level valid categories must NOT inherit from embedded framework!
    assert pm["valid_declared_api_categories"] == []


def test_binary_scan_failure_reports_insufficient_evidence(tmp_path: Path):
    app = tmp_path / "Broken.app"
    app.mkdir()
    with open(app / "Info.plist", "wb") as f:
        plistlib.dump({"CFBundleIdentifier": "com.example.broken", "CFBundleExecutable": "Broken"}, f)
    (app / "Broken").write_bytes(b"not a macho")

    with patch("reviewgate_collector.privacy_storekit_rules.subprocess.check_output", side_effect=OSError("Traceback CANARY_NM_MISSING")):
        res = analyze_binary_symbols(app, [])
        assert res["scan_status"] == "insufficient_evidence"
        assert "macho_scan_io_error" in (res["scan_error"] or "")
        assert "CANARY_NM_MISSING" not in (res["scan_error"] or "")
        assert "Traceback" not in (res["scan_error"] or "")


def test_invalid_bogus_apple_reason_code_rejected_and_official_code_accepted(tmp_path: Path):
    repo = tmp_path / "ReasonValidationRepo"
    repo.mkdir()
    (repo / "App.swift").write_text(
        "import Foundation\nlet x = UserDefaults.standard.string(forKey: 'k')\n",
        encoding="utf-8",
    )
    # Bogus reason code INVALID_TEST_REASON MUST be rejected!
    manifest_bad = {
        "NSPrivacyTracking": False,
        "NSPrivacyTrackingDomains": [],
        "NSPrivacyAccessedAPITypes": [
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": ["INVALID_TEST_REASON"]},
        ],
    }
    with open(repo / "PrivacyInfo.xcprivacy", "wb") as f:
        plistlib.dump(manifest_bad, f)

    pm_bad = analyze_privacy_manifests(app_bundle=None, repo_root=repo)
    assert pm_bad["valid_declared_api_categories"] == []
    assert pm_bad["invalid_reason_api_categories"] == ["NSPrivacyAccessedAPICategoryUserDefaults"]
    res_bad = run_static_bundle_audit(app_bundle=None, repo_root=repo)
    assert "NSPrivacyAccessedAPICategoryUserDefaults" in res_bad["undeclared_required_reason_apis"]

    # Official Apple UserDefaults reason code CA92.1 MUST pass!
    manifest_ok = {
        "NSPrivacyTracking": False,
        "NSPrivacyTrackingDomains": [],
        "NSPrivacyAccessedAPITypes": [
            {"NSPrivacyAccessedAPIType": "NSPrivacyAccessedAPICategoryUserDefaults", "NSPrivacyAccessedAPITypeReasons": ["CA92.1"]},
        ],
    }
    with open(repo / "PrivacyInfo.xcprivacy", "wb") as f:
        plistlib.dump(manifest_ok, f)
    pm_ok = analyze_privacy_manifests(app_bundle=None, repo_root=repo)
    assert pm_ok["valid_declared_api_categories"] == ["NSPrivacyAccessedAPICategoryUserDefaults"]
    assert pm_ok["invalid_reason_api_categories"] == []


def test_embedded_framework_missing_binary_reports_insufficient_evidence(tmp_path: Path):
    app = tmp_path / "MissingFwBin.app"
    app.mkdir()
    with open(app / "Info.plist", "wb") as f:
        plistlib.dump({"CFBundleIdentifier": "com.example.fw", "CFBundleExecutable": "AppBin"}, f)
    (app / "AppBin").write_bytes(b"\x00" * 16)
    fw = app / "Frameworks" / "EmptyKit.framework"
    fw.mkdir(parents=True)
    with open(fw / "Info.plist", "wb") as f:
        plistlib.dump({"CFBundleExecutable": "EmptyKit"}, f)
    # Intentionally omit EmptyKit binary file!
    res = analyze_binary_symbols(app, [])
    assert len(res["components"]) == 1
    assert res["components"][0]["name"] == "EmptyKit.framework"
    assert res["components"][0]["scan_status"] == "insufficient_evidence"


def test_storekit_calibration_separates_external_payment_from_verification(tmp_path: Path):
    repo = tmp_path / "PaywallRepo"
    repo.mkdir()
    (repo / "Paywall.swift").write_text(
        'import StoreKit\nlet u = "https://buy.stripe.com/test"\nfunc buy(_ p: Product) async throws { _ = try await p.purchase() }\n',
        encoding="utf-8",
    )
    res = run_static_bundle_audit(app_bundle=None, repo_root=repo)
    summary = "\n".join(res["summary_findings"])
    assert "REJECTION_RISK (StoreKit): Guideline 3.1.1 Risk: External payment" in summary
    assert "QUALITY_WARNING (StoreKit): Guideline 3.1.1 (Verify)" in summary
