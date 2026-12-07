"""Automatic clang builder for libSimProxyHook.dylib targeting iphonesimulator (monotonic deadline bounded)."""

from __future__ import annotations

import hashlib
import platform
import subprocess
import sys
import time
from pathlib import Path
from typing import Optional

from ..environment_doctor import (
    CODESIGN_BIN,
    XCRUN_BIN,
    build_minimal_apple_env,
    detect_developer_dir as _detect_developer_dir,
    require_trusted_apple_tool,
)

HOOK_SOURCE = Path(__file__).parent / "SimProxyHook.m"


def detect_developer_dir() -> str:
    return _detect_developer_dir()


def get_simulator_sdk_path(developer_dir: Optional[str] = None, timeout_sec: float = 15.0) -> str:
    dev_dir = developer_dir or detect_developer_dir()
    xcrun_bin = require_trusted_apple_tool(XCRUN_BIN, "xcrun") if sys.platform == "darwin" else XCRUN_BIN
    env = build_minimal_apple_env(developer_dir=dev_dir)
    out = subprocess.check_output(
        [xcrun_bin, "--sdk", "iphonesimulator", "--show-sdk-path"],
        env=env,
        text=True,
        stderr=subprocess.PIPE,
        timeout=max(0.5, float(timeout_sec)),
    ).strip()
    if not out or not Path(out).exists():
        raise RuntimeError(f"Invalid iphonesimulator SDK path: {out!r}")
    return out


def ensure_proxy_hook_dylib(
    output_dir: Optional[Path] = None,
    force_rebuild: bool = False,
    developer_dir: Optional[str] = None,
    timeout_sec: float = 60.0,
) -> Path:
    """
    Compile SimProxyHook.m into libSimProxyHook.dylib for iphonesimulator if missing or stale.
    All steps (SDK lookup, clang compile, codesign) share one monotonic wall-clock deadline.
    """
    deadline = time.monotonic() + max(1.0, float(timeout_sec))

    def _remaining(step_name: str) -> float:
        rem = deadline - time.monotonic()
        if rem <= 0.25:
            raise subprocess.TimeoutExpired(cmd=step_name, timeout=float(timeout_sec))
        return rem

    cache_dir = Path(output_dir or (Path.home() / ".cache" / "reviewgate" / "proxy_hook"))
    cache_dir.mkdir(parents=True, exist_ok=True)
    dylib_path = cache_dir / "libSimProxyHook.dylib"
    stamp_path = cache_dir / "libSimProxyHook.sha256"

    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "x86_64"
    src_hash = hashlib.sha256(HOOK_SOURCE.read_bytes() + arch.encode()).hexdigest()

    if not force_rebuild and dylib_path.exists() and stamp_path.exists():
        if stamp_path.read_text(encoding="utf-8").strip() == src_hash:
            return dylib_path

    dev_dir = developer_dir or detect_developer_dir()
    xcrun_bin = require_trusted_apple_tool(XCRUN_BIN, "xcrun") if sys.platform == "darwin" else XCRUN_BIN
    codesign_bin = require_trusted_apple_tool(CODESIGN_BIN, "codesign") if sys.platform == "darwin" else CODESIGN_BIN
    sdk_path = get_simulator_sdk_path(dev_dir, timeout_sec=_remaining("xcrun --show-sdk-path"))
    env = build_minimal_apple_env(developer_dir=dev_dir)

    target = f"{arch}-apple-ios15.0-simulator"
    cmd = [
        xcrun_bin,
        "--sdk",
        "iphonesimulator",
        "clang",
        "-isysroot",
        sdk_path,
        "-target",
        target,
        "-shared",
        "-fobjc-arc",
        "-framework",
        "Foundation",
        "-framework",
        "CoreGraphics",
        "-framework",
        "UIKit",
        "-o",
        str(dylib_path),
        str(HOOK_SOURCE),
    ]
    res = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=_remaining("clang"))
    if res.returncode != 0 or not dylib_path.exists():
        raise RuntimeError(f"Failed to compile libSimProxyHook.dylib (exit code {res.returncode}).")

    # Ad-hoc codesign using strictly the remaining budget after clang
    subprocess.run(
        [codesign_bin, "--force", "--sign", "-", str(dylib_path)],
        env=env,
        capture_output=True,
        timeout=_remaining("codesign"),
    )
    stamp_path.write_text(src_hash, encoding="utf-8")
    return dylib_path
