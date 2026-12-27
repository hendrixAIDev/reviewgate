"""Unit tests for Gate 3 shallow multi-screen navigator (dHash dedup, paywall precision, email exclusion)."""

from pathlib import Path
from PIL import Image, ImageDraw

from reviewgate_collector.navigator import analyze_paywall_text, is_unique_screen
from reviewgate_collector.visual_heuristics import compute_dhash


def test_dhash_deduplication_ignores_identical_screen_and_catches_new_screen(tmp_path: Path):
    base_img = Image.new("RGB", (300, 600), (255, 255, 255))
    d1 = ImageDraw.Draw(base_img)
    d1.rectangle([20, 120, 280, 260], fill=(30, 100, 220))
    d1.rectangle([20, 300, 280, 420], fill=(220, 220, 230))
    p_base = tmp_path / "base.png"
    base_img.save(p_base)

    dup_img = base_img.copy()
    ImageDraw.Draw(dup_img).rectangle([100, 5, 160, 20], fill=(0, 0, 0))
    p_dup = tmp_path / "dup.png"
    dup_img.save(p_dup)

    new_img = Image.new("RGB", (300, 600), (20, 20, 25))
    d2 = ImageDraw.Draw(new_img)
    for y in range(100, 500, 60):
        d2.rectangle([15, y, 285, y + 40], fill=(60, 65, 75))
    p_new = tmp_path / "settings.png"
    new_img.save(p_new)

    seen_hashes = [compute_dhash(p_base)]
    seen_paths = [p_base]

    uniq_dup, hd_dup, _ = is_unique_screen(p_dup, seen_hashes, seen_paths)
    assert uniq_dup is False
    assert hd_dup == 0

    uniq_new, hd_new, delta_new = is_unique_screen(p_new, seen_hashes, seen_paths)
    assert uniq_new is True
    assert hd_new >= 6 or delta_new >= 0.035


def test_paywall_ocr_detector_flags_digital_iap_and_excludes_email_newsletters():
    bad_paywall = "Upgrade to Pro\nUnlock unlimited features\nStart your 7-day free trial\n$9.99 / month\nContinue"
    res = analyze_paywall_text(bad_paywall)
    assert res["is_paywall_candidate"] is True
    assert res["paywall_confidence"] == "high"
    assert "restore_purchases" in res["paywall_missing_links"]
    assert "terms_of_use" in res["paywall_missing_links"]
    assert "privacy_policy" in res["paywall_missing_links"]

    good_paywall = "Go Pro\nSubscribe for $4.99 per month\nRestore Purchases | Terms of Use | Privacy Policy"
    res_good = analyze_paywall_text(good_paywall)
    assert res_good["is_paywall_candidate"] is True
    assert res_good["paywall_missing_links"] == []

    # Audit regression: ordinary email settings text MUST NOT be flagged as an IAP paywall!
    email_settings = "Manage subscription. Subscribe to email updates."
    res_email = analyze_paywall_text(email_settings)
    assert res_email["is_paywall_candidate"] is False
    assert res_email["paywall_missing_links"] == []

    # Food menu or crypto list with prices must NOT trigger paywall false positive
    menu_text = "Popular Now\nBeef Burger $6.15\nDouble Burger $7.80\nOrder Now"
    res_menu = analyze_paywall_text(menu_text)
    assert res_menu["is_paywall_candidate"] is False


def test_navigator_pre_reset_timeout_and_launch_timeout_cleanup(tmp_path: Path):
    import subprocess
    from unittest.mock import MagicMock, patch
    from reviewgate_collector.navigator import explore_additional_screens

    baseline = tmp_path / "base.png"
    Image.new("RGB", (300, 600), (255, 255, 255)).save(baseline)

    # 1) Pre-reset TimeoutExpired MUST return graceful timed_out dict instead of crashing caller
    with (
        patch("reviewgate_collector.navigator.ensure_proxy_hook_dylib", return_value=tmp_path / "hook.dylib"),
        patch("reviewgate_collector.navigator.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="simctl", timeout=5.0)),
    ):
        res = explore_additional_screens(
            udid="TEST-UDID",
            bundle_id="com.example.app",
            baseline_screenshot=baseline,
            out_dir=tmp_path / "out1",
            developer_dir="/Applications/Xcode.app/Contents/Developer",
            max_duration_sec=10.0,
        )
        assert res["status"] == "pre_reset_timeout"
        assert res["timed_out"] is True

    # 2) launch_timeout MUST call simctl terminate before returning
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        if "launch" in cmd:
            raise subprocess.TimeoutExpired(cmd=cmd, timeout=5.0)
        m = MagicMock()
        m.returncode = 0
        m.stdout = ""
        m.stderr = ""
        return m

    with (
        patch("reviewgate_collector.navigator.ensure_proxy_hook_dylib", return_value=tmp_path / "hook.dylib"),
        patch("reviewgate_collector.navigator.subprocess.run", side_effect=fake_run),
    ):
        res2 = explore_additional_screens(
            udid="TEST-UDID",
            bundle_id="com.example.app",
            baseline_screenshot=baseline,
            out_dir=tmp_path / "out2",
            developer_dir="/Applications/Xcode.app/Contents/Developer",
            max_duration_sec=10.0,
        )
        assert res2["status"] == "launch_timeout"
        assert res2["timed_out"] is True
        # Confirm terminate was called AFTER launch timed out
        launch_idx = next(i for i, c in enumerate(calls) if "launch" in c)
        assert any("terminate" in c for c in calls[launch_idx + 1 :])


def test_builder_subtracts_elapsed_time_across_sdk_clang_and_codesign(tmp_path: Path):
    import time
    from unittest.mock import MagicMock, patch
    from reviewgate_collector.proxy_hook.builder import ensure_proxy_hook_dylib

    recorded_timeouts = []

    def fake_check_output(cmd, **kwargs):
        recorded_timeouts.append(("sdk", kwargs.get("timeout")))
        time.sleep(0.15)
        return str(tmp_path)

    def fake_run(cmd, **kwargs):
        step = "codesign" if Path(cmd[0]).name == "codesign" else "clang"
        recorded_timeouts.append((step, kwargs.get("timeout")))
        time.sleep(0.15)
        if step == "clang":
            out_idx = cmd.index("-o") + 1
            Path(cmd[out_idx]).write_bytes(b"fake-dylib")
        m = MagicMock()
        m.returncode = 0
        m.stderr = ""
        return m

    with (
        patch("reviewgate_collector.proxy_hook.builder.detect_developer_dir", return_value=str(tmp_path)),
        patch("reviewgate_collector.proxy_hook.builder.subprocess.check_output", side_effect=fake_check_output),
        patch("reviewgate_collector.proxy_hook.builder.subprocess.run", side_effect=fake_run),
    ):
        ensure_proxy_hook_dylib(output_dir=tmp_path / "cache", force_rebuild=True, timeout_sec=5.0)

    assert len(recorded_timeouts) == 3
    sdk_t, clang_t, codesign_t = recorded_timeouts[0][1], recorded_timeouts[1][1], recorded_timeouts[2][1]
    assert sdk_t is not None and clang_t is not None and codesign_t is not None
    assert sdk_t > clang_t > codesign_t

