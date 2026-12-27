"""Unit tests for visual heuristics (including Dynamic Island blank-screen fix and contact sheet)."""

from pathlib import Path
from PIL import Image, ImageDraw

from reviewgate_collector.visual_heuristics import analyze_screenshot_set, build_contact_sheet


def test_blank_screen_detected_even_with_dynamic_island_notch(tmp_path: Path):
    # Simulate iPhone 16 Pro Max blank white screen with black Dynamic Island pill in top 6% and home indicator at bottom
    img = Image.new("RGB", (430, 932), (255, 255, 255))
    draw = ImageDraw.Draw(img)
    draw.rounded_rectangle([150, 14, 280, 48], radius=16, fill=(0, 0, 0))  # Dynamic Island
    draw.rectangle([140, 916, 290, 922], fill=(0, 0, 0))  # Home bar
    p = tmp_path / "iphone_large_light_default.png"
    img.save(p)

    res = analyze_screenshot_set({"iphone_large_light_default": str(p)})
    assert res["per_screenshot"]["iphone_large_light_default"]["blank_or_solid"] is True


def test_ipad_solid_black_blank_not_mislabeled_as_letterbox(tmp_path: Path):
    img = Image.new("RGB", (820, 1180), (0, 0, 0))
    p = tmp_path / "ipad_dark_a11y200.png"
    img.save(p)

    res = analyze_screenshot_set({"ipad_dark_a11y200": str(p)})
    entry = res["per_screenshot"]["ipad_dark_a11y200"]
    assert entry["blank_or_solid"] is True
    assert entry["ipad_letterbox"]["is_letterboxed"] is False


def test_contact_sheet_builder_creates_png(tmp_path: Path):
    shots = {}
    for key in (
        "iphone_small_light_default",
        "iphone_small_dark_default",
        "iphone_small_light_a11y200",
        "iphone_large_light_default",
        "ipad_light_default",
        "ipad_dark_a11y200",
    ):
        p = tmp_path / f"{key}.png"
        Image.new("RGB", (375, 667), (240, 240, 245)).save(p)
        shots[key] = str(p)

    out = build_contact_sheet("SampleApp", shots, tmp_path / "sheet.png")
    assert out is not None
    assert Path(out).exists()
    with Image.open(out) as cs:
        assert cs.width > 1000 and cs.height > 1000
