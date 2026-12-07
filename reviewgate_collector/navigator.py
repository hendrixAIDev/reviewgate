"""Gate 3: Safe Read-Only Shallow Multi-Screen Explorer (TabBar / SegmentedControl).

Hardened Round 2 invariants:
  1. Single monotonic wall-clock deadline (`deadline = time.monotonic() + max_duration_sec`)
     with explicit cleanup reserve (`3.0s`) governing launch, screenshot, stability check, and OCR.
  2. In-process UIKit explorer restricted strictly to safe read-only navigation
     (`UITabBarController` / `UISegmentedControl`) — skips destructive/purchase/auth/account controls
     and records triggered controls from `[ReviewGateNav]` simulator logs.
  3. Perceptual dHash + L1 pixel delta deduplication + 0.6s settle stability check so transient
     loading spinners/animations aren't mistaken for settled screens.
  4. Precision digital-IAP Paywall OCR detector that excludes non-digital/email-newsletter
     subscriptions ("Subscribe to email updates", "Manage subscription" without billing cues).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .environment_doctor import XCRUN_BIN, build_minimal_apple_env, require_trusted_apple_tool
from .proxy_hook.builder import ensure_proxy_hook_dylib
from .visual_heuristics import compute_dhash, hamming_distance, image_l1_delta

# Timing schedule matching SimProxyHook.m (steps fire at 3.5s, 8.5s, 13.5s -> capture 2.0s later)
EXPLORE_CAPTURE_STEPS: List[Tuple[str, float]] = [
    ("step1_safe_tab", 5.6),
    ("step2_safe_tab", 10.6),
    ("step3_safe_tab", 15.6),
]

# Non-digital / email-newsletter phrases that must NEVER trigger an IAP paywall alarm
NON_DIGITAL_SUBSCRIPTION_EXCLUSIONS = [
    r"\bemail\s+(updates|alerts|notifications|digest|newsletter)\b",
    r"\bnewsletter\b",
    r"\bmailing\s+list\b",
    r"\brss\s+feed\b",
    r"\bmanage\s+rss\b",
    r"\bpodcast\s+subscription\b",
]

# Concrete digital billing / pricing cues (required for digital IAP paywall detection)
DIGITAL_IAP_BILLING_PATTERNS = [
    r"(?:\$|€|£|¥)\s*\d+(?:\.\d{2})?",
    r"\bper\s+(month|year|week)\b",
    r"/\s*(mo|month|yr|year|week)\b",
    r"\bbilled\s+(monthly|annually|yearly|weekly)\b",
    r"\bfree\s+trial\b",
    r"\bin-?app\s+purchase\b",
    r"\bauto-?renew",
]

# Digital IAP upgrade/purchase CTAs
DIGITAL_IAP_CTA_PATTERNS = [
    r"\bunlock\s+(all|pro|premium|unlimited)\b",
    r"\bupgrade\s+to\s+(pro|premium|plus)\b",
    r"\bgo\s+(pro|premium)\b",
    r"\bstart\s+(your\s+)?(\d+-?day\s+)?free\s+trial\b",
    r"\bsubscribe\s+(now|for|to\s+(pro|premium|plus))\b",
    r"\bcontinue\s+for\s+(?:\$|€|£|¥)",
]

PAYWALL_REQUIRED_LINK_PATTERNS = {
    "restore_purchases": r"\brestore\b",
    "terms_of_use": r"\b(terms|eula|conditions)\b",
    "privacy_policy": r"\bprivacy\b",
}

VISION_OCR_SWIFT = r"""
import Foundation
import Vision
import AppKit

let args = CommandLine.arguments
guard args.count >= 2 else { exit(1) }
let path = args[1]
guard let nsImg = NSImage(contentsOfFile: path),
      let cgImg = nsImg.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
    exit(2)
}
let req = VNRecognizeTextRequest()
req.recognitionLevel = .fast
let handler = VNImageRequestHandler(cgImage: cgImg, options: [:])
try? handler.perform([req])
if let obs = req.results {
    for item in obs {
        if let top = item.topCandidates(1).first {
            print(top.string)
        }
    }
}
"""


def analyze_paywall_text(ocr_text: str) -> Dict[str, Any]:
    """
    Detect digital IAP / subscription paywall screens while explicitly excluding
    ordinary price lists (menus/crypto) and non-digital email/newsletter subscriptions.
    """
    lower = (ocr_text or "").lower()

    billing_hits: List[str] = []
    for pat in DIGITAL_IAP_BILLING_PATTERNS:
        m = re.search(pat, lower)
        if m:
            billing_hits.append(m.group(0).strip())

    cta_hits: List[str] = []
    for pat in DIGITAL_IAP_CTA_PATTERNS:
        m = re.search(pat, lower)
        if m:
            cta_hits.append(m.group(0).strip())

    # If the screen mentions email updates/newsletters AND has zero concrete currency/billing cues, reject as non-IAP
    is_non_digital_context = any(re.search(pat, lower) for pat in NON_DIGITAL_SUBSCRIPTION_EXCLUSIONS)
    if is_non_digital_context and not billing_hits:
        return {
            "is_paywall_candidate": False,
            "paywall_confidence": "none",
            "paywall_keywords_found": [],
            "paywall_missing_links": [],
        }

    # Digital IAP paywall requires BOTH a concrete digital billing/pricing cue AND an upgrade/subscribe/trial CTA
    is_paywall = len(billing_hits) >= 1 and len(cta_hits) >= 1
    keywords = sorted(set(billing_hits + cta_hits))

    # High confidence when explicit currency price or billing period AND explicit CTA appear together
    has_currency_or_period = any(
        re.search(p, lower) for p in (r"(?:\$|€|£|¥)\s*\d+", r"\bper\s+(month|year|week)\b", r"/\s*(mo|month|yr|year)\b", r"\bbilled\s+")
    )
    confidence = "high" if (is_paywall and has_currency_or_period) else ("medium" if is_paywall else "none")

    missing_links: List[str] = []
    if is_paywall:
        for req_name, pat in PAYWALL_REQUIRED_LINK_PATTERNS.items():
            if not re.search(pat, lower):
                missing_links.append(req_name)

    return {
        "is_paywall_candidate": is_paywall,
        "paywall_confidence": confidence,
        "paywall_keywords_found": keywords,
        "paywall_missing_links": missing_links,
    }


def extract_screen_text_ocr(image_path: Path, timeout_sec: float = 8.0) -> str:
    if timeout_sec <= 0.5 or not image_path.exists() or not shutil.which("swift"):
        return ""
    try:
        res = subprocess.run(
            ["swift", "-", str(image_path)],
            input=VISION_OCR_SWIFT,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout_sec,
        )
        if res.returncode == 0:
            return res.stdout.strip()
    except Exception:
        pass
    return ""


def is_unique_screen(
    candidate_path: Path,
    seen_hashes: List[int],
    seen_paths: List[Path],
    min_hamming: int = 6,
    min_l1_delta: float = 0.035,
) -> Tuple[bool, int, float]:
    cand_hash = compute_dhash(candidate_path)
    min_h = 64
    min_d = 1.0
    for sh, sp in zip(seen_hashes, seen_paths):
        hd = hamming_distance(cand_hash, sh)
        if hd < min_h:
            min_h = hd
        delta = image_l1_delta(candidate_path, sp)
        if delta is not None and delta < min_d:
            min_d = delta
    unique = (min_h >= min_hamming) or (min_d >= min_l1_delta)
    return unique, min_h, round(min_d, 4)


def _collect_nav_logs(udid: str, env: Dict[str, str], timeout_sec: float) -> List[str]:
    if timeout_sec <= 1.0:
        return []
    xcrun_bin = require_trusted_apple_tool(XCRUN_BIN, "xcrun") if sys.platform == "darwin" else XCRUN_BIN
    try:
        r = subprocess.run(
            [
                xcrun_bin, "simctl", "spawn", udid, "log", "show", "--last", "1m",
                "--style", "compact", "--predicate", 'eventMessage CONTAINS "[ReviewGateNav]"',
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
        )
        return [ln.strip()[:220] for ln in r.stdout.splitlines() if "[ReviewGateNav]" in ln][:15]
    except Exception:
        return []


def explore_additional_screens(
    udid: str,
    bundle_id: str,
    baseline_screenshot: Path,
    out_dir: Path,
    developer_dir: str,
    max_extra_screens: int = 2,
    max_duration_sec: float = 35.0,
) -> Dict[str, Any]:
    """
    Safe read-only headless TabBar/SegmentedControl exploration under a single monotonic deadline.
    """
    start_mono = time.monotonic()
    cleanup_reserve = 3.0
    deadline = start_mono + max(8.0, float(max_duration_sec))

    def work_remaining() -> float:
        return max(0.0, (deadline - cleanup_reserve) - time.monotonic())

    out_dir.mkdir(parents=True, exist_ok=True)
    xcrun_bin = require_trusted_apple_tool(XCRUN_BIN, "xcrun") if sys.platform == "darwin" else XCRUN_BIN
    env = build_minimal_apple_env(developer_dir=developer_dir)

    if not baseline_screenshot.exists():
        return {
            "enabled": True,
            "status": "skipped_no_baseline",
            "timed_out": False,
            "discovered_count": 0,
            "discovered_screens": [],
            "nav_actions_logged": [],
            "attempts": [],
            "elapsed_sec": 0.0,
        }

    try:
        proxy_dylib = ensure_proxy_hook_dylib(
            developer_dir=developer_dir,
            timeout_sec=max(2.0, work_remaining()),
        )
    except subprocess.TimeoutExpired:
        return {
            "enabled": True,
            "status": "hook_build_timeout",
            "timed_out": True,
            "discovered_count": 0,
            "discovered_screens": [],
            "unverified_candidates": [],
            "nav_actions_logged": [],
            "attempts": [],
            "elapsed_sec": round(time.monotonic() - start_mono, 2),
        }

    if work_remaining() < 4.0:
        return {
            "enabled": True,
            "status": "deadline_exceeded_before_launch",
            "timed_out": True,
            "discovered_count": 0,
            "discovered_screens": [],
            "unverified_candidates": [],
            "nav_actions_logged": [],
            "attempts": [],
            "elapsed_sec": round(time.monotonic() - start_mono, 2),
        }

    try:
        for pre_cmd in (
            [xcrun_bin, "simctl", "terminate", udid, bundle_id],
            [xcrun_bin, "simctl", "ui", udid, "appearance", "light"],
            [xcrun_bin, "simctl", "ui", udid, "content_size", "large"],
        ):
            rem_pre = work_remaining()
            if rem_pre <= 1.0:
                raise subprocess.TimeoutExpired(cmd=pre_cmd, timeout=max_duration_sec)
            subprocess.run(pre_cmd, env=env, capture_output=True, timeout=min(5.0, rem_pre))
    except subprocess.TimeoutExpired:
        return {
            "enabled": True,
            "status": "pre_reset_timeout",
            "timed_out": True,
            "discovered_count": 0,
            "discovered_screens": [],
            "unverified_candidates": [],
            "nav_actions_logged": [],
            "attempts": [],
            "elapsed_sec": round(time.monotonic() - start_mono, 2),
        }

    launch_env = dict(env)
    launch_env["SIMCTL_CHILD_DYLD_INSERT_LIBRARIES"] = str(proxy_dylib)
    launch_env["SIMCTL_CHILD_REVIEWGATE_PROXY_ENABLED"] = "0"
    launch_env["SIMCTL_CHILD_REVIEWGATE_EXPLORE_MODE"] = "1"

    try:
        rem_launch = work_remaining()
        if rem_launch <= 1.0:
            raise subprocess.TimeoutExpired(cmd="simctl launch", timeout=max_duration_sec)
        launch = subprocess.run(
            [xcrun_bin, "simctl", "launch", udid, bundle_id],
            env=launch_env,
            capture_output=True,
            text=True,
            timeout=min(12.0, rem_launch),
        )
    except subprocess.TimeoutExpired:
        # Best-effort terminate before returning so timed-out launch never leaves app running
        try:
            term_budget = max(1.0, deadline - time.monotonic())
            subprocess.run([xcrun_bin, "simctl", "terminate", udid, bundle_id], env=env, capture_output=True, timeout=term_budget)
        except Exception:
            pass
        return {
            "enabled": True,
            "status": "launch_timeout",
            "timed_out": True,
            "discovered_count": 0,
            "discovered_screens": [],
            "unverified_candidates": [],
            "nav_actions_logged": [],
            "attempts": [],
            "elapsed_sec": round(time.monotonic() - start_mono, 2),
        }

    if launch.returncode != 0:
        return {
            "enabled": True,
            "status": "launch_failed",
            "error": launch.stderr.strip()[:200],
            "timed_out": False,
            "discovered_count": 0,
            "discovered_screens": [],
            "nav_actions_logged": [],
            "attempts": [],
            "elapsed_sec": round(time.monotonic() - start_mono, 2),
        }

    launch_mono = time.monotonic()
    seen_hashes = [compute_dhash(baseline_screenshot)]
    seen_paths = [baseline_screenshot]
    discovered: List[Dict[str, Any]] = []
    unverified_candidates: List[Dict[str, Any]] = []
    attempts: List[Dict[str, Any]] = []
    timed_out = False
    nav_logs: List[str] = []

    try:
        for step_name, target_offset_sec in EXPLORE_CAPTURE_STEPS:
            if len(discovered) >= max_extra_screens:
                break
            rem = work_remaining()
            if rem <= 2.0:
                timed_out = True
                break

            wait_more = target_offset_sec - (time.monotonic() - launch_mono)
            if wait_more > 0:
                if wait_more >= rem - 1.5:
                    timed_out = True
                    break
                time.sleep(wait_more)

            rem = work_remaining()
            if rem <= 1.5:
                timed_out = True
                break

            cand_path = out_dir / f"cand_{step_name}.png"
            try:
                shot = subprocess.run(
                    [xcrun_bin, "simctl", "io", udid, "screenshot", str(cand_path)],
                    env=env,
                    capture_output=True,
                    text=True,
                    timeout=min(8.0, rem),
                )
            except subprocess.TimeoutExpired:
                timed_out = True
                break

            if shot.returncode != 0 or not cand_path.exists():
                attempts.append({"step": step_name, "unique": False, "stability_status": "screenshot_failed", "error": "screenshot_failed"})
                continue

            # Stability verification: explicitly distinguish verified_stable vs unstable vs unverified_budget_exhausted
            stability_status = "unverified_budget_exhausted"
            if work_remaining() > 2.5:
                time.sleep(0.4)
                verify_path = out_dir / f"verify_{step_name}.png"
                try:
                    vshot = subprocess.run(
                        [xcrun_bin, "simctl", "io", udid, "screenshot", str(verify_path)],
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=min(5.0, work_remaining()),
                    )
                    if vshot.returncode == 0 and verify_path.exists():
                        stab_delta = image_l1_delta(cand_path, verify_path)
                        stability_status = "verified_stable" if (stab_delta is not None and stab_delta < 0.04) else "unstable"
                        verify_path.replace(cand_path)
                    else:
                        stability_status = "unverified_capture_failed"
                        verify_path.unlink(missing_ok=True)
                except subprocess.TimeoutExpired:
                    stability_status = "unverified_timeout"
                    timed_out = True
                    verify_path.unlink(missing_ok=True)
                except Exception:
                    stability_status = "unverified_error"
                    verify_path.unlink(missing_ok=True)
            else:
                timed_out = True

            unique, min_hd, min_l1 = is_unique_screen(cand_path, seen_hashes, seen_paths)
            attempts.append({
                "step": step_name,
                "unique": unique,
                "stable": stability_status == "verified_stable",
                "stability_status": stability_status,
                "min_dhash_hamming": min_hd,
                "min_l1_delta": min_l1,
            })

            if unique and stability_status == "verified_stable":
                screen_id = f"explored_{len(discovered) + 1}_{step_name}"
                final_path = out_dir / f"{screen_id}.png"
                cand_path.rename(final_path)
                seen_hashes.append(compute_dhash(final_path))
                seen_paths.append(final_path)

                ocr_budget = min(6.0, work_remaining())
                ocr_text = extract_screen_text_ocr(final_path, timeout_sec=ocr_budget)
                paywall_check = analyze_paywall_text(ocr_text)
                discovered.append({
                    "screen_id": screen_id,
                    "trigger_target": step_name,
                    "path": str(final_path),
                    "stable": True,
                    "stability_status": stability_status,
                    "min_dhash_hamming": min_hd,
                    "min_l1_delta": min_l1,
                    "ocr_sample": ocr_text[:300],
                    **paywall_check,
                })
            elif unique:
                # Only count verified_stable transitions in discovered_screens; record unverified/unstable separately
                unverified_candidates.append({
                    "step": step_name,
                    "stability_status": stability_status,
                    "min_dhash_hamming": min_hd,
                    "min_l1_delta": min_l1,
                })
                cand_path.unlink(missing_ok=True)
            else:
                cand_path.unlink(missing_ok=True)

        if work_remaining() > 1.5:
            nav_logs = _collect_nav_logs(udid, env, timeout_sec=min(4.0, work_remaining()))
    finally:
        cleanup_timeout = max(1.5, deadline - time.monotonic())
        try:
            subprocess.run([xcrun_bin, "simctl", "terminate", udid, bundle_id], env=env, capture_output=True, timeout=cleanup_timeout)
        except Exception:
            pass

    status = "completed_safe_uikit" if discovered else ("timed_out" if timed_out else "no_verifiable_transitions")
    return {
        "enabled": True,
        "status": status,
        "timed_out": timed_out,
        "discovered_count": len(discovered),
        "discovered_screens": discovered,
        "unverified_candidates": unverified_candidates,
        "nav_actions_logged": nav_logs,
        "attempts": attempts,
        "elapsed_sec": round(time.monotonic() - start_mono, 2),
    }
