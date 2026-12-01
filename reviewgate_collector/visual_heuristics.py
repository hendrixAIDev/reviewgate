"""Visual heuristics, perceptual hashing (dHash), tile cropping, and contact sheet builder."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from PIL import Image, ImageDraw, ImageStat


def _get_pixels(img: Image.Image):
    if hasattr(img, "get_flattened_data"):
        return list(img.get_flattened_data())
    return list(img.getdata())


def compute_dhash(img_or_path: Any, hash_size: int = 8) -> int:
    """Compute a 64-bit difference hash (dHash) for fast screen-change deduplication."""
    img = Image.open(img_or_path) if isinstance(img_or_path, (str, Path)) else img_or_path
    # Crop out top 8% status bar (clock/battery) so time changes don't trigger false deltas
    w, h = img.size
    body = img.crop((0, int(h * 0.08), w, int(h * 0.96))).convert("L")
    resized = body.resize((hash_size + 1, hash_size), Image.Resampling.LANCZOS)
    pixels = _get_pixels(resized)
    bits = 0
    for row in range(hash_size):
        row_start = row * (hash_size + 1)
        for col in range(hash_size):
            bits = (bits << 1) | (1 if pixels[row_start + col] > pixels[row_start + col + 1] else 0)
    return bits


def hamming_distance(hash_a: int, hash_b: int) -> int:
    return (hash_a ^ hash_b).bit_count()


def image_l1_delta(path_a: Path, path_b: Path) -> Optional[float]:
    if not path_a.exists() or not path_b.exists():
        return None
    a = Image.open(path_a).convert("RGB")
    b = Image.open(path_b).convert("RGB")
    # Crop status bar out before comparing
    wa, ha = a.size
    wb, hb = b.size
    a = a.crop((0, int(ha * 0.08), wa, int(ha * 0.96))).resize((240, 240))
    b = b.crop((0, int(hb * 0.08), wb, int(hb * 0.96))).resize((240, 240))
    pa = _get_pixels(a)
    pb = _get_pixels(b)
    diff = sum(abs(x[0] - y[0]) + abs(x[1] - y[1]) + abs(x[2] - y[2]) for x, y in zip(pa, pb))
    return round(diff / (len(pa) * 3 * 255.0), 4)


def _body_luminance_stats(img: Image.Image) -> Dict[str, float]:
    """
    Compute luminance stats on the app body region (excluding top 10% status bar / Dynamic Island
    and bottom 5% home indicator), fixing the iPhone 16 Pro Max Dynamic Island blank-screen miss.
    """
    w, h = img.size
    body = img.crop((0, int(h * 0.10), w, int(h * 0.95))).convert("L")
    stat = ImageStat.Stat(body)
    hist = body.histogram()
    total = sum(hist) or 1
    bright_frac = sum(hist[230:]) / total
    dark_frac = sum(hist[:25]) / total
    dominant_frac = max(hist) / total
    return {
        "mean_luma": round(stat.mean[0], 2),
        "std_luma": round(stat.stddev[0], 2),
        "bright_white_frac": round(bright_frac, 4),
        "near_black_frac": round(dark_frac, 4),
        "dominant_bin_frac": round(dominant_frac, 4),
    }


def _detect_ipad_letterbox(img: Image.Image) -> Dict[str, Any]:
    """Detect pure-black side pillars on iPad (iPhone compatibility mode)."""
    w, h = img.size
    gray = img.convert("L")
    y0, y1 = int(h * 0.2), int(h * 0.8)
    left_black_cols = 0
    for x in range(0, w // 2):
        col = gray.crop((x, y0, x + 1, y1))
        if ImageStat.Stat(col).mean[0] < 6.0:
            left_black_cols += 1
        else:
            break
    right_black_cols = 0
    for x in range(w - 1, w // 2, -1):
        col = gray.crop((x, y0, x + 1, y1))
        if ImageStat.Stat(col).mean[0] < 6.0:
            right_black_cols += 1
        else:
            break
    left_frac = left_black_cols / w
    right_frac = right_black_cols / w
    # Exclude completely solid-black blank screens (where pillars reach ~50%) from being mislabeled as letterbox
    is_letterboxed = (0.12 < left_frac < 0.45) and (0.12 < right_frac < 0.45)
    return {
        "is_letterboxed": is_letterboxed,
        "left_black_frac": round(left_frac, 3),
        "right_black_frac": round(right_frac, 3),
    }


def analyze_screenshot_set(screenshots: Dict[str, str]) -> Dict[str, Any]:
    per_shot: Dict[str, Any] = {}
    findings: List[str] = []

    for key, pstr in screenshots.items():
        p = Path(pstr)
        if not p.exists():
            continue
        img = Image.open(p)
        w, h = img.size
        luma = _body_luminance_stats(img)
        entry: Dict[str, Any] = {
            "path": str(p),
            "size": [w, h],
            "luma": luma,
            "dhash": hex(compute_dhash(img)),
        }
        if luma["std_luma"] < 3.0 or luma["dominant_bin_frac"] > 0.992:
            entry["blank_or_solid"] = True
            findings.append(
                f"VISUAL [{key}]: Blank or near-solid screen detected (body std_luma={luma['std_luma']}, dominant={luma['dominant_bin_frac']})"
            )
        else:
            entry["blank_or_solid"] = False

        if key.startswith("ipad_"):
            lb = _detect_ipad_letterbox(img)
            entry["ipad_letterbox"] = lb
            if lb["is_letterboxed"] and not entry["blank_or_solid"]:
                findings.append(
                    f"VISUAL [{key}]: iPad runs in iPhone-compatibility letterbox mode ({lb['left_black_frac']*100:.0f}%/{lb['right_black_frac']*100:.0f}% black margins)"
                )

        per_shot[key] = entry

    comparisons: Dict[str, Optional[float]] = {}
    if "iphone_small_light_default" in screenshots and "iphone_small_dark_default" in screenshots:
        delta = image_l1_delta(Path(screenshots["iphone_small_light_default"]), Path(screenshots["iphone_small_dark_default"]))
        comparisons["light_vs_dark_delta"] = delta
        if delta is not None and delta < 0.02:
            findings.append(f"VISUAL [Dark Mode]: Nearly zero visual change between Light and Dark Mode (delta={delta:.4f})")

    if "iphone_small_light_default" in screenshots and "iphone_small_light_a11y200" in screenshots:
        delta = image_l1_delta(Path(screenshots["iphone_small_light_default"]), Path(screenshots["iphone_small_light_a11y200"]))
        comparisons["default_vs_a11y200_delta"] = delta

    return {
        "per_screenshot": per_shot,
        "comparisons": comparisons,
        "heuristic_findings": findings,
    }


ORDERED_CONTACT_SHEET_TILES: List[Tuple[str, str]] = [
    ("iphone_small_light_default", "iPhone Small | Light | Default"),
    ("iphone_small_dark_default", "iPhone Small | Dark | Default"),
    ("iphone_small_light_a11y200", "iPhone Small | Light | 200% Font"),
    ("iphone_large_light_default", "iPhone Large | Light | Default"),
    ("ipad_light_default", "iPad | Light | Default"),
    ("ipad_dark_a11y200", "iPad | Dark | 200% Font"),
]


def build_contact_sheet(app_name: str, screenshots: Dict[str, str], out_path: Path) -> Optional[str]:
    available = [
        (k, label, Path(screenshots[k]))
        for k, label in ORDERED_CONTACT_SHEET_TILES
        if k in screenshots and Path(screenshots[k]).exists()
    ]
    if not available:
        return None

    cols, rows = 3, 2
    cell_w, cell_h = 460, 620
    header_h = 44
    pad = 16
    sheet_w = cols * cell_w + (cols + 1) * pad
    sheet_h = rows * (cell_h + header_h) + (rows + 1) * pad + 40

    canvas = Image.new("RGB", (sheet_w, sheet_h), (24, 24, 28))
    draw = ImageDraw.Draw(canvas)
    # Neutral header without app name so downstream VLM audits remain blind to app identity
    draw.text((pad, 12), "ReviewGate Multi-Viewport Contact Sheet", fill=(240, 240, 245))

    for idx, (_key, label, p) in enumerate(available[:6]):
        r, c = divmod(idx, cols)
        x0 = pad + c * (cell_w + pad)
        y0 = 40 + pad + r * (cell_h + header_h + pad)
        draw.rectangle([x0, y0, x0 + cell_w, y0 + header_h + cell_h], outline=(70, 70, 82), width=2)
        draw.text((x0 + 10, y0 + 12), label, fill=(220, 230, 255))

        img = Image.open(p).convert("RGB")
        img.thumbnail((cell_w - 8, cell_h - 8), Image.Resampling.LANCZOS)
        ix = x0 + (cell_w - img.width) // 2
        iy = y0 + header_h + (cell_h - img.height) // 2
        canvas.paste(img, (ix, iy))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_path, format="PNG")
    return str(out_path)
