"""Read-only macOS Desktop Signing, Notarization & Distribution Audit Collector.

Security invariants (v0.3.0 Round 1 hardened):
  - Pinned Apple system binaries (`/usr/bin/codesign`, `/usr/sbin/spctl`, `/usr/bin/lipo`,
    `/usr/bin/xcrun`, `/usr/sbin/pkgutil`, `/usr/bin/hdiutil`) verified via
    `_is_trusted_system_executable()` and invoked with `build_minimal_apple_env()`.
  - Binary-mode subprocess execution (`text=False`) with strict UTF-8 decoding and curated
    diagnostic codes — NEVER leaks raw subprocess stderr/stdout, raw Python tracebacks,
    private Keychain/Apple ID secrets, arbitrary entitlement key names, raw notarytool
    free-form messages, or personal names/emails from certificate CNs.
  - Strict read-only inspection: never executes any binary inside an inspected `.app`, `.dmg`,
    `.pkg`, or `.zip`. Rejects `..` path traversal, escaping symlinks, FIFO/device nodes, and
    oversized/high-ratio/corrupt zip archives.
  - Notary logs are opened via parent-ancestry symlink check + `O_NOFOLLOW` + `fstat(fd)` +
    bounded `os.read(fd)` loop directly from the verified descriptor.
  - Multi-volume DMG cleanup wraps `hdiutil attach` inside `try ... finally`, reconciles all
    devices/mountpoints via `hdiutil info -plist` + `mount_root` scan, validates the entire
    mounted tree, detaches all volumes/devices with `-force` fallback, and verifies unmount
    before removing `mount_root`.
"""

from __future__ import annotations

import base64
import errno
try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]
import json
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from .billing_client import (
    AGENT_UPGRADE_HINT,
    BillingApiError,
    resolve_api_key_for_verdict,
    safe_error_message,
)
from .environment_doctor import (
    CODESIGN_BIN,
    DISKUTIL_BIN,
    HDIUTIL_BIN,
    LIPO_BIN,
    PKGUTIL_BIN,
    SPCTL_BIN,
    XCRUN_BIN,
    EnvironmentSetupError,
    _decode_subprocess_stdout,
    _is_trusted_system_executable,
    build_minimal_apple_env,
    resolve_xcode_status,
)

VALID_DISTRIBUTION_CHANNELS: Tuple[str, ...] = ("developer_id", "mac_app_store")
VALID_MACOS_FRAMEWORKS: Tuple[str, ...] = (
    "electron",
    "tauri",
    "flutter_macos",
    "wails",
    "pyinstaller",
    "native_macos",
)

# Closed allowlist of standard Apple macOS entitlements safe to export in reports
ALLOWLISTED_APPLE_ENTITLEMENTS: frozenset[str] = frozenset(
    {
        "com.apple.security.get-task-allow",
        "com.apple.security.app-sandbox",
        "com.apple.security.hardened-runtime",
        "com.apple.security.cs.allow-jit",
        "com.apple.security.cs.allow-unsigned-executable-memory",
        "com.apple.security.cs.allow-dyld-environment-variables",
        "com.apple.security.cs.disable-library-validation",
        "com.apple.security.cs.disable-executable-page-protection",
        "com.apple.security.cs.debugger",
        "com.apple.security.network.client",
        "com.apple.security.network.server",
        "com.apple.security.files.user-selected.read-only",
        "com.apple.security.files.user-selected.read-write",
        "com.apple.security.files.downloads.read-only",
        "com.apple.security.files.downloads.read-write",
        "com.apple.security.device.camera",
        "com.apple.security.device.audio-input",
        "com.apple.security.device.microphone",
        "com.apple.security.device.bluetooth",
        "com.apple.security.device.usb",
        "com.apple.security.device.print",
        "com.apple.security.personal-information.location",
        "com.apple.security.personal-information.addressbook",
        "com.apple.security.personal-information.calendars",
        "com.apple.security.personal-information.photos-library",
        "com.apple.security.automation.apple-events",
        "com.apple.security.temporary-exception.apple-events",
        "com.apple.security.application-groups",
        "com.apple.security.keychain-access-groups",
        "com.apple.developer.aps-environment",
        "com.apple.developer.icloud-container-identifiers",
        "com.apple.developer.associated-domains",
        "com.apple.developer.networking.networkextension",
        "com.apple.developer.system-extension.install",
    }
)

_NOTARY_STATUS_ENUM_MAP: Dict[str, str] = {
    "accepted": "Accepted",
    "invalid": "Invalid",
    "in progress": "In Progress",
    "rejected": "Rejected",
}

_NOTARY_ISSUE_CURATED_SUMMARIES: Dict[str, str] = {
    "notary_hardened_runtime": "Apple Notary reported that Hardened Runtime is not enabled for an executable or helper.",
    "notary_timestamp": "Apple Notary reported that a binary signature does not include a secure timestamp.",
    "notary_get_task_allow": "Apple Notary rejected a binary containing the debug com.apple.security.get-task-allow entitlement.",
    "notary_non_developer_id": "Apple Notary reported that a binary is not signed with a valid Developer ID certificate.",
    "notary_unsigned": "Apple Notary reported an unsigned binary or invalid code signature.",
    "notary_other": "Apple Notary reported a notarization issue requiring signature, entitlement, or packaging review.",
}

_NOTARY_ISSUE_CURATED_DOC_URLS: Dict[str, str] = {
    "notary_hardened_runtime": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution/resolving_common_notarization_issues#3087724",
    "notary_timestamp": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution/resolving_common_notarization_issues#3087733",
    "notary_get_task_allow": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution/resolving_common_notarization_issues#3087731",
    "notary_non_developer_id": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution/resolving_common_notarization_issues#3087721",
    "notary_unsigned": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution/resolving_common_notarization_issues#3087721",
    "notary_other": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution/resolving_common_notarization_issues",
}

# Mach-O magic headers (32/64-bit little/big endian + universal fat 32/64)
_MACHO_MAGICS = frozenset(
    {
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
        b"\xca\xfe\xba\xbe",
        b"\xbe\xba\xfe\xca",
        b"\xca\xfe\xba\xbf",
        b"\xbf\xba\xfe\xca",
    }
)

_TEAM_ID_RE = re.compile(r"^[A-Z0-9]{10}$")
_SAFE_ARCH_RE = re.compile(r"^(?:arm64|arm64e|x86_64|i386|ppc|ppc64)$")
_SAFE_BUNDLE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,200}$")
_SAFE_VERSION_RE = re.compile(r"^[A-Za-z0-9._+\- ]{1,64}$")
_SAFE_ARCHIVE_REL_PATH_RE = re.compile(r"^[A-Za-z0-9._()+ -]+(?:/[A-Za-z0-9._()+ -]+)*$")
_SAFE_DISK_DEV_RE = re.compile(r"^/dev/disk[0-9]+(?:s[0-9]+)*$")
_WHOLE_DISK_DEV_RE = re.compile(r"^(/dev/disk[0-9]+)(?:s[0-9]+)*$")
_CN_PARENS_TEAM_RE = re.compile(r"\(([A-Z0-9]{10})\)")
_TRUSTED_ROOT_SYMLINKS = frozenset({"/var", "/tmp", "/etc"})

MAX_BUNDLE_PATH_LEN = 4096
MAX_MACHO_SCAN_COUNT = 500
MAX_ZIP_ENTRIES = 10_000
MAX_ZIP_UNCOMPRESSED_BYTES = 1_500_000_000  # 1.5 GB hard ceiling
MAX_ZIP_RATIO_THRESHOLD_BYTES = 10_000_000  # Check ratio above 10 MB per entry
MAX_ZIP_COMPRESSION_RATIO = 200.0
MAX_NOTARY_LOG_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_NOTARY_ISSUES = 100

# Resource entitlement -> required Info.plist NS*UsageDescription keys (any one suffices)
_ENTITLEMENT_USAGE_KEY_MAP: Dict[str, Tuple[str, ...]] = {
    "com.apple.security.device.camera": ("NSCameraUsageDescription",),
    "com.apple.security.device.audio-input": ("NSMicrophoneUsageDescription",),
    "com.apple.security.personal-information.location": (
        "NSLocationUsageDescription",
        "NSLocationWhenInUseUsageDescription",
        "NSLocationAlwaysAndWhenInUseUsageDescription",
    ),
    "com.apple.security.personal-information.addressbook": ("NSContactsUsageDescription",),
    "com.apple.security.personal-information.calendars": (
        "NSCalendarsUsageDescription",
        "NSCalendarsFullAccessUsageDescription",
    ),
    "com.apple.security.personal-information.photos-library": ("NSPhotoLibraryUsageDescription",),
    "com.apple.security.automation.apple-events": ("NSAppleEventsUsageDescription",),
}

_REQUIRED_INFO_PLIST_KEYS: Tuple[str, ...] = (
    "CFBundleIdentifier",
    "CFBundleShortVersionString",
    "CFBundleVersion",
    "LSMinimumSystemVersion",
)


class MacOSBundleSecurityError(ValueError):
    """Curated, secret-free error raised when a bundle, archive, or log violates safety boundaries."""

    def __init__(self, error_code: str, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.error_code = error_code
        self.message = message
        self.status_code = status_code

    def to_payload(self) -> Dict[str, Any]:
        return {
            "status": "error",
            "error": self.error_code,
            "status_code": self.status_code,
            "message": self.message,
        }


def _is_special_file_mode(mode: int) -> bool:
    return (
        stat.S_ISFIFO(mode)
        or stat.S_ISSOCK(mode)
        or stat.S_ISBLK(mode)
        or stat.S_ISCHR(mode)
    )


def _validate_user_path_syntax(raw_path: str, *, field_name: str) -> Path:
    if not isinstance(raw_path, str):
        raise MacOSBundleSecurityError(
            f"invalid_{field_name}",
            f"Invalid {field_name}; expected a non-empty file path string.",
        )
    cleaned = raw_path.strip()
    if not cleaned or len(cleaned) > MAX_BUNDLE_PATH_LEN or "\x00" in cleaned:
        raise MacOSBundleSecurityError(
            f"invalid_{field_name}",
            f"Invalid {field_name}; path is empty, too long, or contains NUL bytes.",
        )
    p = Path(cleaned)
    if ".." in p.parts:
        raise MacOSBundleSecurityError(
            "path_traversal_rejected",
            f"Rejected {field_name} containing parent-directory traversal ('..').",
        )
    return p


def _validate_existing_path_safe(p: Path, *, field_name: str) -> Path:
    try:
        lst = os.lstat(p)
    except OSError:
        raise MacOSBundleSecurityError(
            f"{field_name}_not_found",
            f"The specified {field_name} does not exist or is inaccessible.",
            status_code=404,
        )
    if _is_special_file_mode(lst.st_mode):
        raise MacOSBundleSecurityError(
            "unsafe_special_file_rejected",
            f"Rejected special file (FIFO/socket/device node) for {field_name}.",
        )
    try:
        resolved = p.resolve(strict=True)
        st = os.stat(resolved)
    except OSError:
        raise MacOSBundleSecurityError(
            f"{field_name}_not_found",
            f"The specified {field_name} could not be resolved.",
            status_code=404,
        )
    if _is_special_file_mode(st.st_mode):
        raise MacOSBundleSecurityError(
            "unsafe_special_file_rejected",
            f"Rejected special file target (FIFO/socket/device node) for {field_name}.",
        )
    return resolved


def _read_regular_file_bounded_nofollow(
    path: Path,
    *,
    max_bytes: int,
    too_large_code: str = "notary_log_too_large",
    invalid_file_code: str = "notary_log_invalid_file",
) -> bytes:
    """Descriptor-anchored dir_fd walk rejecting symlinks, non-blocking O_NOFOLLOW leaf open, fstat S_ISREG, and bounded fd read."""
    raw_str = str(path)
    if not raw_str or "\x00" in raw_str:
        raise MacOSBundleSecurityError(invalid_file_code, "File path is empty or contains NUL bytes.")

    is_abs = path.is_absolute()
    raw_parts = path.parts[1:] if is_abs else path.parts
    if any(p == ".." for p in raw_parts):
        raise MacOSBundleSecurityError(
            "path_traversal_rejected",
            "Rejected file path containing parent-directory traversal ('..').",
        )
    components = [p for p in raw_parts if p and p != "."]
    if not components:
        raise MacOSBundleSecurityError(invalid_file_code, "File path must reference a regular file.")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd: Optional[int] = None
    leaf_fd: Optional[int] = None
    try:
        try:
            cur_fd = os.open("/" if is_abs else ".", os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            raise MacOSBundleSecurityError(invalid_file_code, "Unable to anchor base directory for file read.")

        # Walk every parent directory component strictly relative to the verified parent directory descriptor
        for idx, comp in enumerate(components[:-1]):
            next_fd: Optional[int] = None
            try:
                next_fd = os.open(comp, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                # On macOS, /var, /tmp, and /etc at filesystem root are root-owned symlinks to private/<name>.
                if (
                    exc.errno in (errno.ELOOP, errno.ENOTDIR)
                    and is_abs
                    and idx == 0
                    and f"/{comp}" in _TRUSTED_ROOT_SYMLINKS
                ):
                    try:
                        lst = os.lstat(comp, dir_fd=cur_fd)
                        link_target = os.readlink(comp, dir_fd=cur_fd)
                    except OSError:
                        raise MacOSBundleSecurityError(
                            invalid_file_code,
                            "Rejected file path whose parent directory ancestry contains an unverifiable symlink.",
                        )
                    if not (stat.S_ISLNK(lst.st_mode) and lst.st_uid == 0 and link_target == f"private/{comp}"):
                        raise MacOSBundleSecurityError(
                            invalid_file_code,
                            "Rejected file path whose parent directory ancestry contains a symlink.",
                        )
                    priv_fd: Optional[int] = None
                    try:
                        priv_fd = os.open("private", dir_flags, dir_fd=cur_fd)
                        next_fd = os.open(comp, dir_flags, dir_fd=priv_fd)
                    except OSError:
                        raise MacOSBundleSecurityError(
                            invalid_file_code,
                            "Parent directory is missing or inaccessible.",
                            status_code=404,
                        )
                    finally:
                        if priv_fd is not None:
                            try:
                                os.close(priv_fd)
                            except OSError:
                                pass
                elif exc.errno == errno.ENOENT:
                    raise MacOSBundleSecurityError(
                        invalid_file_code,
                        "Parent directory is missing or inaccessible.",
                        status_code=404,
                    )
                elif exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise MacOSBundleSecurityError(
                        invalid_file_code,
                        "Rejected file path whose parent directory ancestry contains a symlink or non-directory.",
                    )
                else:
                    raise MacOSBundleSecurityError(invalid_file_code, "Parent directory is inaccessible.")

            try:
                dir_st = os.fstat(next_fd)
            except OSError:
                try:
                    os.close(next_fd)
                except OSError:
                    pass
                raise MacOSBundleSecurityError(invalid_file_code, "Unable to inspect parent directory descriptor.")
            if not stat.S_ISDIR(dir_st.st_mode):
                try:
                    os.close(next_fd)
                except OSError:
                    pass
                raise MacOSBundleSecurityError(invalid_file_code, "Parent path component is not a directory.")

            old_fd = cur_fd
            cur_fd = next_fd
            try:
                os.close(old_fd)
            except OSError:
                pass

        # Open leaf relative to verified parent dir_fd with O_NOFOLLOW | O_NONBLOCK so FIFOs/devices never block
        leaf_name = components[-1]
        leaf_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            leaf_fd = os.open(leaf_name, leaf_flags, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, errno.EISDIR, errno.ENXIO):
                raise MacOSBundleSecurityError(
                    invalid_file_code,
                    "Refused to open symlink, directory, or special file.",
                )
            if exc.errno == errno.ENOENT:
                raise MacOSBundleSecurityError(
                    invalid_file_code,
                    "The specified file does not exist.",
                    status_code=404,
                )
            raise MacOSBundleSecurityError(invalid_file_code, "Unable to open the specified file.")

        fst = os.fstat(leaf_fd)
        if not stat.S_ISREG(fst.st_mode):
            raise MacOSBundleSecurityError(
                invalid_file_code,
                "Target file must be a regular file and cannot be a symlink or special file.",
            )
        if fst.st_size > max_bytes:
            raise MacOSBundleSecurityError(
                too_large_code,
                f"File exceeds the {max_bytes} byte safety limit.",
            )

        # Clear O_NONBLOCK before bounded reads on the verified regular file descriptor
        if fcntl is not None and hasattr(os, "O_NONBLOCK"):
            try:
                cur_flags = fcntl.fcntl(leaf_fd, fcntl.F_GETFL)
                fcntl.fcntl(leaf_fd, fcntl.F_SETFL, cur_flags & ~os.O_NONBLOCK)
            except OSError:
                pass

        chunks: List[bytes] = []
        total = 0
        limit = max_bytes + 1
        while True:
            remaining = limit - total
            if remaining <= 0:
                break
            chunk = os.read(leaf_fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise MacOSBundleSecurityError(
                    too_large_code,
                    f"File exceeds the {max_bytes} byte safety limit.",
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except MacOSBundleSecurityError:
        raise
    except OSError:
        raise MacOSBundleSecurityError(invalid_file_code, "I/O error while reading file.")
    finally:
        if leaf_fd is not None:
            try:
                os.close(leaf_fd)
            except OSError:
                pass
        if cur_fd is not None:
            try:
                os.close(cur_fd)
            except OSError:
                pass


def _is_within_root(candidate: Path, root: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


_ALLOWED_DMG_APPLICATIONS_TARGETS = frozenset({"/Applications", "/System/Applications"})


def _is_allowed_dmg_applications_symlink(
    entry: Path,
    current_dir: Path,
    resolved_root: Path,
    raw_target: str,
) -> bool:
    """Allow ONLY a standard drag-install `Applications -> /Applications` symlink at a mounted .dmg root."""
    if current_dir != resolved_root or entry.name != "Applications":
        return False
    if "\x00" in raw_target or not os.path.isabs(raw_target):
        return False
    normalized_raw = raw_target.rstrip("/")
    if normalized_raw not in _ALLOWED_DMG_APPLICATIONS_TARGETS:
        return False
    try:
        resolved_target = os.path.realpath(raw_target)
    except OSError:
        return False
    return resolved_target in _ALLOWED_DMG_APPLICATIONS_TARGETS


def _validate_bundle_tree_safety(bundle_root: Path, *, allow_dmg_applications_symlink: bool = False) -> None:
    """Walk bundle_root without following symlinks; fail closed on escaping symlinks, special files, or I/O errors."""
    try:
        resolved_root = bundle_root.resolve(strict=True)
    except OSError:
        raise MacOSBundleSecurityError("bundle_io_error", "Unable to resolve bundle root directory.")

    def _on_walk_error(_err: OSError) -> None:
        raise MacOSBundleSecurityError("bundle_io_error", "Filesystem I/O error while walking bundle directory.")

    try:
        for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False, onerror=_on_walk_error):
            current_dir = Path(dirpath)
            pruned_dirnames: List[str] = []
            for name in list(dirnames) + list(filenames):
                entry = current_dir / name
                try:
                    lst = os.lstat(entry)
                except OSError:
                    raise MacOSBundleSecurityError(
                        "bundle_io_error",
                        "Unable to inspect a filesystem entry inside the bundle.",
                    )
                if _is_special_file_mode(lst.st_mode):
                    raise MacOSBundleSecurityError(
                        "unsafe_special_file_rejected",
                        "Bundle contains a disallowed FIFO, socket, or device node.",
                    )
                if stat.S_ISLNK(lst.st_mode):
                    try:
                        raw_target = os.readlink(entry)
                    except OSError:
                        raise MacOSBundleSecurityError(
                            "symlink_escape_rejected",
                            "Bundle contains an unreadable symlink.",
                        )
                    if "\x00" in raw_target:
                        raise MacOSBundleSecurityError(
                            "symlink_escape_rejected",
                            "Bundle contains a malformed symlink target.",
                        )
                    if allow_dmg_applications_symlink and _is_allowed_dmg_applications_symlink(
                        entry, current_dir, resolved_root, raw_target
                    ):
                        pruned_dirnames.append(name)
                        continue
                    if os.path.isabs(raw_target):
                        resolved_target = Path(os.path.realpath(raw_target))
                    else:
                        resolved_target = Path(os.path.realpath(str(entry.parent / raw_target)))
                    if not _is_within_root(resolved_target, resolved_root):
                        raise MacOSBundleSecurityError(
                            "symlink_escape_rejected",
                            "Bundle contains a symlink escaping the bundle root directory.",
                        )
            if pruned_dirnames:
                for pname in pruned_dirnames:
                    if pname in dirnames:
                        dirnames.remove(pname)
    except MacOSBundleSecurityError:
        raise
    except OSError:
        raise MacOSBundleSecurityError("bundle_io_error", "Filesystem error while validating bundle tree.")


def _extract_zip_safely(zip_path: Path, dest_dir: Path) -> Path:
    """Extract a `.zip` archive safely into `dest_dir` with strict zip-bomb, traversal, and corruption guards."""
    try:
        resolved_dest = dest_dir.resolve(strict=True)
    except OSError:
        raise MacOSBundleSecurityError("archive_io_error", "Unable to prepare temporary archive extraction directory.")

    try:
        zf = zipfile.ZipFile(zip_path, "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, ValueError):
        raise MacOSBundleSecurityError(
            "archive_corrupt",
            "Unable to open zip archive; file is corrupt or unsupported.",
        )
    except OSError:
        raise MacOSBundleSecurityError(
            "archive_io_error",
            "Unable to read zip archive due to a filesystem I/O error.",
        )

    try:
        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise MacOSBundleSecurityError(
                    "zip_bomb_rejected",
                    f"Zip archive exceeds maximum allowed entry count ({MAX_ZIP_ENTRIES}).",
                )

            total_bytes = 0
            for info in infos:
                name = info.filename
                if not name or "\x00" in name:
                    raise MacOSBundleSecurityError(
                        "path_traversal_rejected",
                        "Zip archive contains an empty or malformed entry path.",
                    )
                if name.startswith("/") or name.startswith("\\"):
                    raise MacOSBundleSecurityError(
                        "path_traversal_rejected",
                        "Zip archive contains an absolute path entry.",
                    )
                parts = Path(name).parts
                if ".." in parts:
                    raise MacOSBundleSecurityError(
                        "path_traversal_rejected",
                        "Zip archive contains parent-directory traversal ('..').",
                    )
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode and _is_special_file_mode(unix_mode):
                    raise MacOSBundleSecurityError(
                        "unsafe_special_file_rejected",
                        "Zip archive contains a disallowed special file entry.",
                    )
                if (
                    info.file_size > MAX_ZIP_RATIO_THRESHOLD_BYTES
                    and info.compress_size > 0
                    and (info.file_size / info.compress_size) > MAX_ZIP_COMPRESSION_RATIO
                ):
                    raise MacOSBundleSecurityError(
                        "zip_bomb_rejected",
                        "Zip archive entry exceeded maximum allowed compression ratio.",
                    )
                if info.file_size > MAX_ZIP_UNCOMPRESSED_BYTES:
                    raise MacOSBundleSecurityError(
                        "zip_bomb_rejected",
                        "Zip archive entry exceeded maximum uncompressed size.",
                    )

                target = (resolved_dest / name).resolve()
                if not _is_within_root(target, resolved_dest):
                    raise MacOSBundleSecurityError(
                        "path_traversal_rejected",
                        "Zip archive entry resolves outside extraction root.",
                    )

                if unix_mode == stat.S_IFLNK:
                    with zf.open(info, "r") as src:
                        link_bytes = src.read(4097)
                    if len(link_bytes) > 4096:
                        raise MacOSBundleSecurityError(
                            "symlink_escape_rejected",
                            "Zip archive contains an oversized symlink target.",
                        )
                    try:
                        link_target = link_bytes.decode("utf-8")
                    except UnicodeDecodeError:
                        raise MacOSBundleSecurityError(
                            "symlink_escape_rejected",
                            "Zip archive contains a non-UTF-8 symlink target.",
                        )
                    if os.path.isabs(link_target) or "\x00" in link_target:
                        raise MacOSBundleSecurityError(
                            "symlink_escape_rejected",
                            "Zip archive contains an absolute or invalid symlink target.",
                        )
                    resolved_link = (target.parent / link_target).resolve()
                    if not _is_within_root(resolved_link, resolved_dest):
                        raise MacOSBundleSecurityError(
                            "symlink_escape_rejected",
                            "Zip archive contains a symlink escaping the extraction root.",
                        )
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.exists() or os.path.lexists(target):
                        target.unlink()
                    os.symlink(link_target, target)
                    continue

                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue

                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(target, "wb") as dst:
                    while True:
                        chunk = src.read(65536)
                        if not chunk:
                            break
                        total_bytes += len(chunk)
                        if total_bytes > MAX_ZIP_UNCOMPRESSED_BYTES:
                            raise MacOSBundleSecurityError(
                                "zip_bomb_rejected",
                                "Zip archive decompressed size exceeded safety limit.",
                            )
                        dst.write(chunk)
    except MacOSBundleSecurityError:
        raise
    except (zipfile.BadZipFile, zipfile.LargeZipFile, zlib.error, EOFError, ValueError, RuntimeError):
        raise MacOSBundleSecurityError(
            "archive_corrupt",
            "Zip archive contains corrupt, truncated, or unsupported member data.",
        )
    except OSError:
        raise MacOSBundleSecurityError(
            "archive_io_error",
            "Filesystem I/O error while extracting zip archive.",
        )

    _validate_bundle_tree_safety(resolved_dest)
    try:
        app_candidates = sorted(
            p
            for p in resolved_dest.rglob("*.app")
            if p.is_dir() and not os.path.islink(p) and (p / "Contents").is_dir()
        )
    except OSError:
        raise MacOSBundleSecurityError("archive_io_error", "Unable to scan extracted archive for .app bundles.")

    if not app_candidates:
        raise MacOSBundleSecurityError(
            "app_bundle_not_found_in_archive",
            "No macOS .app bundle was found inside the zip archive.",
        )
    app_candidates.sort(key=lambda p: (len(p.parts), str(p)))
    return app_candidates[0]


def _run_pinned_apple_cmd(
    bin_path: str,
    args: Sequence[str],
    *,
    developer_dir: Optional[str] = None,
    timeout: float = 20.0,
) -> Tuple[Optional[int], Optional[str], Optional[str], Optional[str]]:
    """Run a pinned Apple binary with minimal env and strict binary-mode UTF-8 decoding."""
    if sys.platform != "darwin":
        return None, None, None, "unsupported_os"
    if not _is_trusted_system_executable(bin_path):
        return None, None, None, "apple_tool_missing"

    env = build_minimal_apple_env(developer_dir=developer_dir)
    try:
        proc = subprocess.run(
            [bin_path, *args],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return None, None, None, "tool_timeout"
    except (OSError, subprocess.SubprocessError):
        return None, None, None, "tool_exec_error"

    stdout_str, out_ok = _decode_subprocess_stdout(proc.stdout)
    stderr_str, err_ok = _decode_subprocess_stdout(proc.stderr)
    if not out_ok or not err_ok:
        return int(proc.returncode), stdout_str, stderr_str, "tool_decode_error"
    return int(proc.returncode), stdout_str or "", stderr_str or "", None


def _extract_entities_from_plist(
    raw_plist_text: Optional[str],
    mount_root: Path,
) -> Tuple[Set[str], List[Path]]:
    """Extract all validated dev-entries and mount-points within `mount_root` from hdiutil plist output."""
    dev_entries: Set[str] = set()
    mount_points: List[Path] = []
    if not raw_plist_text:
        return dev_entries, mount_points
    try:
        data = plistlib.loads(raw_plist_text.encode("utf-8"))
    except Exception:
        return dev_entries, mount_points
    if not isinstance(data, dict):
        return dev_entries, mount_points

    resolved_root = mount_root.resolve()
    seen_mps: Set[str] = set()
    for ent in data.get("system-entities") or []:
        if not isinstance(ent, dict):
            continue
        dev = ent.get("dev-entry")
        if isinstance(dev, str) and _SAFE_DISK_DEV_RE.match(dev.strip()):
            dev_entries.add(dev.strip())
        mp = ent.get("mount-point")
        if isinstance(mp, str) and mp.strip():
            try:
                mp_path = Path(mp.strip()).resolve()
                if _is_within_root(mp_path, resolved_root) and mp_path != resolved_root and mp_path.is_dir():
                    key = str(mp_path)
                    if key not in seen_mps:
                        seen_mps.add(key)
                        mount_points.append(mp_path)
            except OSError:
                continue
    return dev_entries, mount_points


def _normalize_whole_disk(dev: str) -> str:
    m = _WHOLE_DISK_DEV_RE.match(dev)
    return m.group(1) if m else dev


def _snapshot_hdiutil_info() -> Optional[List[Dict[str, Any]]]:
    """Snapshot all currently attached disk images via `hdiutil info -plist`. Returns None on error."""
    rc, stdout_str, _stderr_str, err = _run_pinned_apple_cmd(
        HDIUTIL_BIN,
        ["info", "-plist"],
        timeout=20.0,
    )
    if err or rc != 0 or not stdout_str:
        return None
    try:
        data = plistlib.loads(stdout_str.encode("utf-8"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None

    snapshots: List[Dict[str, Any]] = []
    for img in data.get("images") or []:
        if not isinstance(img, dict):
            continue
        resolved_img_path: Optional[str] = None
        img_path_raw = img.get("image-path")
        if isinstance(img_path_raw, str) and img_path_raw.strip():
            try:
                resolved_img_path = str(Path(img_path_raw.strip()).resolve())
            except OSError:
                resolved_img_path = img_path_raw.strip()

        dev_entries: Set[str] = set()
        whole_disks: Set[str] = set()
        mount_points: Set[str] = set()
        for ent in img.get("system-entities") or []:
            if not isinstance(ent, dict):
                continue
            dev = ent.get("dev-entry")
            if isinstance(dev, str) and _SAFE_DISK_DEV_RE.match(dev.strip()):
                clean_dev = dev.strip()
                dev_entries.add(clean_dev)
                whole_disks.add(_normalize_whole_disk(clean_dev))
            mp = ent.get("mount-point")
            if isinstance(mp, str) and mp.strip():
                try:
                    mount_points.add(str(Path(mp.strip()).resolve()))
                except OSError:
                    mount_points.add(mp.strip())

        snapshots.append(
            {
                "image_path": resolved_img_path,
                "dev_entries": dev_entries,
                "whole_disks": whole_disks,
                "mount_points": mount_points,
            }
        )
    return snapshots


def _collect_snapshot_sets(images: Sequence[Dict[str, Any]]) -> Tuple[Set[str], Set[str], Set[str]]:
    devs: Set[str] = set()
    wholes: Set[str] = set()
    mounts: Set[str] = set()
    for img in images:
        devs.update(img["dev_entries"])
        wholes.update(img["whole_disks"])
        mounts.update(img["mount_points"])
    return devs, wholes, mounts


def _filter_owned_dmg_attachments(
    images: Sequence[Dict[str, Any]],
    dmg_path: Path,
    mount_root: Path,
    pre_devs: Set[str],
    pre_whole_disks: Set[str],
    pre_mounts: Set[str],
) -> Tuple[Set[str], Set[str], List[Path]]:
    """Return ONLY devices and mountpoints proven owned by THIS attempt via private `mount_root` provenance.

    Never claims any device present in the pre-attach snapshot, any image with mounts outside `mount_root`,
    or any unmounted device solely by `image-path` (which could belong to a concurrent process mid-attach).
    """
    _ = dmg_path
    resolved_root = mount_root.resolve()
    owned_devs: Set[str] = set()
    owned_wholes: Set[str] = set()
    owned_mps: List[Path] = []
    seen_mps: Set[str] = set()

    for img in images:
        img_devs: Set[str] = img["dev_entries"]
        img_wholes: Set[str] = img["whole_disks"]
        img_mounts: Set[str] = img["mount_points"]

        # Never touch any disk device that already existed prior to this attach attempt
        if (img_devs & pre_devs) or (img_wholes & pre_whole_disks):
            continue

        mps_inside: List[Path] = []
        has_outside_mount = False
        for mp_str in sorted(img_mounts):
            if mp_str in pre_mounts:
                has_outside_mount = True
                break
            try:
                mp_path = Path(mp_str).resolve()
            except OSError:
                has_outside_mount = True
                break
            if _is_within_root(mp_path, resolved_root) and mp_path != resolved_root:
                mps_inside.append(mp_path)
            else:
                has_outside_mount = True
                break

        # Require strict private mount_root provenance AND zero outside mounts
        if has_outside_mount or not mps_inside:
            continue

        owned_devs.update(img_devs)
        owned_wholes.update(img_wholes)
        for mp_path in mps_inside:
            key = str(mp_path)
            if key not in seen_mps:
                seen_mps.add(key)
                owned_mps.append(mp_path)

    return owned_devs, owned_wholes, owned_mps


def _inspect_container_mounts(
    images: Sequence[Dict[str, Any]],
    whole_disk: str,
    mount_root: Path,
    pre_mounts: Set[str],
) -> Tuple[bool, List[Path]]:
    """Check whether `whole_disk` currently has ANY mount outside `mount_root` (or in `pre_mounts`)."""
    resolved_root = mount_root.resolve()
    has_outside = False
    inside_mps: List[Path] = []
    seen_inside: Set[str] = set()
    for img in images:
        if whole_disk not in img["whole_disks"]:
            continue
        for mp_str in sorted(img["mount_points"]):
            if mp_str in pre_mounts:
                has_outside = True
                continue
            try:
                mp_path = Path(mp_str).resolve()
            except OSError:
                has_outside = True
                continue
            if _is_within_root(mp_path, resolved_root) and mp_path != resolved_root:
                key = str(mp_path)
                if key not in seen_inside:
                    seen_inside.add(key)
                    inside_mps.append(mp_path)
            else:
                has_outside = True
    return has_outside, inside_mps


def _find_mounts_inside_root(
    images: Sequence[Dict[str, Any]],
    mount_root: Path,
    pre_mounts: Set[str],
) -> Set[str]:
    resolved_root = mount_root.resolve()
    inside: Set[str] = set()
    for img in images:
        for mp_str in img["mount_points"]:
            if mp_str in pre_mounts:
                continue
            try:
                mp_path = Path(mp_str).resolve()
            except OSError:
                continue
            if _is_within_root(mp_path, resolved_root) and mp_path != resolved_root:
                inside.add(str(mp_path))
    return inside


def _detach_dmg_whole_disk_once(dev: str, *, force: bool = False) -> bool:
    """Issue a single whole-disk `hdiutil detach` (normal or `-force`). Caller MUST recheck ownership immediately prior."""
    args = ["detach", dev, "-force"] if force else ["detach", dev]
    rc, _out, _err, err_code = _run_pinned_apple_cmd(
        HDIUTIL_BIN,
        args,
        timeout=20.0,
    )
    return err_code is None and rc == 0


def _unmount_volume_only(mount_point: str) -> bool:
    """Volume-scoped unmount via `/usr/sbin/diskutil unmount` (NEVER detaches the enclosing shared disk image)."""
    rc, _out, _err, err_code = _run_pinned_apple_cmd(
        DISKUTIL_BIN,
        ["unmount", mount_point],
        timeout=20.0,
    )
    if err_code is None and rc == 0:
        return True
    rc2, _out2, _err2, err_code2 = _run_pinned_apple_cmd(
        DISKUTIL_BIN,
        ["unmount", "force", mount_point],
        timeout=20.0,
    )
    return err_code2 is None and rc2 == 0


def _cleanup_dmg_mounts(
    dmg_path: Path,
    mount_root: Path,
    owned_dev_entries: Set[str],
    owned_mount_points: Sequence[Path],
    pre_devs: Set[str],
    pre_whole_disks: Set[str],
    pre_mounts: Set[str],
) -> Optional[str]:
    """Detach ONLY solely-owned disk images (rechecked before normal AND -force detach) and volume-unmount shared mounts."""
    cur_images = _snapshot_hdiutil_info()
    info_devs: Set[str] = set()
    info_mps: List[Path] = []
    if cur_images is not None:
        info_devs, _info_wholes, info_mps = _filter_owned_dmg_attachments(
            cur_images,
            dmg_path,
            mount_root,
            pre_devs,
            pre_whole_disks,
            pre_mounts,
        )

    # Strictly filter out any pre-existing devices before issuing detach
    all_owned_devs = {
        dev
        for dev in (set(owned_dev_entries) | info_devs)
        if dev not in pre_devs and _normalize_whole_disk(dev) not in pre_whole_disks
    }

    whole_disks: List[str] = []
    seen_whole: Set[str] = set()
    for dev in sorted(all_owned_devs):
        wd = _normalize_whole_disk(dev)
        if wd not in pre_whole_disks and wd not in seen_whole:
            seen_whole.add(wd)
            whole_disks.append(wd)

    resolved_root = mount_root.resolve()
    mp_targets: List[Path] = []
    seen_mp_strs: Set[str] = set()

    def _add_mp_target(mp: Path) -> None:
        try:
            rmp = mp.resolve()
        except OSError:
            return
        s = str(rmp)
        if _is_within_root(rmp, resolved_root) and rmp != resolved_root and s not in pre_mounts and s not in seen_mp_strs:
            seen_mp_strs.add(s)
            mp_targets.append(rmp)

    for mp in list(owned_mount_points) + list(info_mps):
        _add_mp_target(mp)

    # Also scan mount_root directly for any owned volume directory created under our private mount_root
    try:
        for child in sorted(mount_root.iterdir()):
            if child.is_dir() and not os.path.islink(child):
                _add_mp_target(child)
    except OSError:
        pass

    # Immediate pre-detach ownership recheck right before normal AND -force whole-disk detach!
    # If an outside mount exists on a container (either initially or right before -force retry),
    # NEVER call `hdiutil detach` on that shared image — unmount ONLY owned volumes inside `mount_root`
    # via volume-scoped `/usr/sbin/diskutil unmount`.
    detached_whole_candidates: Set[str] = set()
    shared_wholes: Set[str] = set()
    for wd in whole_disks:
        live_images = _snapshot_hdiutil_info()
        if live_images is None:
            return "dmg_detach_failed"
        has_outside, inside_mps_for_disk = _inspect_container_mounts(live_images, wd, mount_root, pre_mounts)
        for imp in inside_mps_for_disk:
            _add_mp_target(imp)
        if has_outside:
            shared_wholes.add(wd)
            continue

        if _detach_dmg_whole_disk_once(wd, force=False):
            detached_whole_candidates.add(wd)
            continue

        # Fresh ownership recheck immediately before issuing `-force` retry!
        retry_images = _snapshot_hdiutil_info()
        if retry_images is None:
            return "dmg_detach_failed"
        has_outside_retry, inside_mps_retry = _inspect_container_mounts(retry_images, wd, mount_root, pre_mounts)
        for imp in inside_mps_retry:
            _add_mp_target(imp)
        if has_outside_retry:
            shared_wholes.add(wd)
            continue

        detached_whole_candidates.add(wd)
        _detach_dmg_whole_disk_once(wd, force=True)

    # Volume-only unmount (`/usr/sbin/diskutil unmount`) for any remaining owned mount points strictly
    # inside `mount_root` (never calls `hdiutil detach`, preserving any shared disk image and outside mounts).
    mid_images = _snapshot_hdiutil_info()
    mid_inside_mps = _find_mounts_inside_root(mid_images, mount_root, pre_mounts) if mid_images is not None else set()
    for mp_str in sorted(mid_inside_mps):
        _add_mp_target(Path(mp_str))
    for mp in mp_targets:
        if str(mp) in mid_inside_mps or (mp.exists() and os.path.ismount(str(mp))):
            _unmount_volume_only(str(mp))

    # Final verification: MUST confirm via hdiutil info + ismount that ZERO owned volumes inside `mount_root`
    # and ZERO solely-owned whole disks remain attached (shared images with outside mounts may remain attached).
    final_images = _snapshot_hdiutil_info()
    if final_images is None:
        return "dmg_detach_failed"

    final_devs, final_wholes, final_mps = _filter_owned_dmg_attachments(
        final_images,
        dmg_path,
        mount_root,
        pre_devs,
        pre_whole_disks,
        pre_mounts,
    )
    final_inside_mps = _find_mounts_inside_root(final_images, mount_root, pre_mounts)
    _all_final_devs, all_final_wholes, _all_final_mounts = _collect_snapshot_sets(final_images)
    tracked_still_attached = bool((detached_whole_candidates - shared_wholes) & all_final_wholes)

    still_mounted = bool(final_mps) or bool(final_inside_mps)
    if not still_mounted:
        try:
            for child in mount_root.iterdir():
                if os.path.ismount(str(child)):
                    still_mounted = True
                    break
        except OSError:
            pass

    if still_mounted or final_devs or final_wholes or tracked_still_attached:
        return "dmg_detach_failed"

    try:
        shutil.rmtree(mount_root)
    except OSError:
        return "dmg_cleanup_failed"

    return None


def scrub_codesign_identity(
    raw_authority_lines: Sequence[str],
    raw_team_id: Optional[str],
    *,
    is_adhoc: bool = False,
    is_unsigned: bool = False,
) -> Dict[str, Any]:
    """Extract ONLY PII-free signing authority class and validated 10-char TeamIdentifier."""
    team_id: Optional[str] = None
    if isinstance(raw_team_id, str):
        cand = raw_team_id.strip()
        if _TEAM_ID_RE.match(cand):
            team_id = cand

    if is_unsigned:
        return {"signing_authority_class": "unsigned", "team_identifier": None}
    if is_adhoc:
        return {"signing_authority_class": "adhoc", "team_identifier": None}

    first_auth = ""
    for line in raw_authority_lines:
        if isinstance(line, str) and line.strip():
            first_auth = line.strip()
            break

    if not first_auth:
        return {"signing_authority_class": "unsigned", "team_identifier": team_id}

    if team_id is None:
        m = _CN_PARENS_TEAM_RE.search(first_auth)
        if m and _TEAM_ID_RE.match(m.group(1)):
            team_id = m.group(1)

    auth_lower = first_auth.lower()
    if auth_lower.startswith("developer id application"):
        authority_class = "Developer ID Application"
    elif auth_lower.startswith("developer id installer"):
        authority_class = "Developer ID Installer"
    elif auth_lower.startswith("apple distribution"):
        authority_class = "Apple Distribution"
    elif auth_lower.startswith("3rd party mac developer application"):
        authority_class = "3rd Party Mac Developer Application"
    elif auth_lower.startswith("3rd party mac developer installer"):
        authority_class = "3rd Party Mac Developer Installer"
    elif auth_lower.startswith("apple development"):
        authority_class = "Apple Development"
    elif auth_lower.startswith("mac developer"):
        authority_class = "Mac Developer"
    else:
        authority_class = "other_certificate"

    return {
        "signing_authority_class": authority_class,
        "team_identifier": team_id,
    }


def _parse_codesign_dvv_output(text: str, rc: Optional[int]) -> Dict[str, Any]:
    """Parse `/usr/bin/codesign -dvv` output into strictly PII-free signing metadata."""
    if rc is None or rc != 0:
        return {
            "signed": False,
            "signing_authority_class": "unsigned",
            "team_identifier": None,
            "hardened_runtime": False,
            "has_secure_timestamp": False,
            "is_adhoc": False,
        }

    authorities: List[str] = []
    team_id_raw: Optional[str] = None
    is_adhoc = False
    hardened_runtime = False
    has_secure_timestamp = False

    for line in (text or "").splitlines():
        s = line.strip()
        if s.startswith("Authority="):
            authorities.append(s[len("Authority=") :].strip())
        elif s.startswith("TeamIdentifier="):
            val = s[len("TeamIdentifier=") :].strip()
            if val.lower() != "not set":
                team_id_raw = val
        elif s.startswith("Signature="):
            val = s[len("Signature=") :].strip().lower()
            if val == "adhoc":
                is_adhoc = True
        elif s.startswith("CodeDirectory "):
            if "(runtime)" in s or "0x10000" in s:
                hardened_runtime = True
            if "flags=" in s and "(adhoc)" in s:
                is_adhoc = True
        elif s.startswith("Timestamp="):
            val = s[len("Timestamp=") :].strip().lower()
            if val and val != "none":
                has_secure_timestamp = True

    identity = scrub_codesign_identity(
        authorities,
        team_id_raw,
        is_adhoc=is_adhoc,
        is_unsigned=False,
    )
    if is_adhoc:
        has_secure_timestamp = False

    return {
        "signed": True,
        "signing_authority_class": identity["signing_authority_class"],
        "team_identifier": identity["team_identifier"],
        "hardened_runtime": hardened_runtime,
        "has_secure_timestamp": has_secure_timestamp,
        "is_adhoc": is_adhoc,
    }


def _inspect_binary_codesign(target: Path, developer_dir: Optional[str]) -> Dict[str, Any]:
    """Inspect a single Mach-O or nested bundle via `/usr/bin/codesign -dvv` and `--verify --strict`."""
    rc_dvv, out_dvv, err_dvv, err_code = _run_pinned_apple_cmd(
        CODESIGN_BIN,
        ["-dvv", str(target)],
        developer_dir=developer_dir,
        timeout=15.0,
    )
    if err_code:
        return {
            "signed": False,
            "signature_valid": False,
            "signing_authority_class": "unsigned",
            "team_identifier": None,
            "hardened_runtime": False,
            "has_secure_timestamp": False,
            "diagnostic_code": err_code,
        }

    combined_dvv = "\n".join(part for part in (err_dvv, out_dvv) if part)
    info = _parse_codesign_dvv_output(combined_dvv, rc_dvv)

    if not info["signed"]:
        info["signature_valid"] = False
        return info

    # Strictly verify WITHOUT `--deep` so broken nested signatures are never masked
    rc_ver, _out_ver, _err_ver, ver_err_code = _run_pinned_apple_cmd(
        CODESIGN_BIN,
        ["--verify", "--strict", str(target)],
        developer_dir=developer_dir,
        timeout=15.0,
    )
    info["signature_valid"] = (ver_err_code is None) and (rc_ver == 0)
    if ver_err_code:
        info["verify_diagnostic_code"] = ver_err_code
    return info


def _extract_entitlements(
    target: Path,
    developer_dir: Optional[str],
) -> Tuple[Dict[str, Any], int, Optional[str]]:
    """Read embedded entitlements XML and export ONLY allowlisted Apple entitlement keys + unlisted count."""
    rc, out_str, _err_str, err_code = _run_pinned_apple_cmd(
        CODESIGN_BIN,
        ["-d", "--entitlements", ":-", "--xml", str(target)],
        developer_dir=developer_dir,
        timeout=15.0,
    )
    if err_code:
        return {}, 0, err_code
    if rc != 0 or not out_str or not out_str.strip():
        return {}, 0, None
    xml_start = out_str.find("<?xml")
    if xml_start == -1:
        xml_start = out_str.find("<plist")
    if xml_start == -1:
        return {}, 0, None
    try:
        parsed = plistlib.loads(out_str[xml_start:].encode("utf-8"))
    except Exception:
        return {}, 0, "entitlements_parse_error"
    if not isinstance(parsed, dict):
        return {}, 0, "entitlements_parse_error"

    allowlisted: Dict[str, Any] = {}
    unlisted_count = 0
    for k, v in parsed.items():
        if not isinstance(k, str):
            continue
        if k not in ALLOWLISTED_APPLE_ENTITLEMENTS:
            unlisted_count += 1
            continue
        if isinstance(v, bool):
            allowlisted[k] = v
        elif isinstance(v, (list, str)):
            # Store presence only for non-boolean Apple entitlements to avoid leaking group/domain identifiers
            allowlisted[k] = True
    return allowlisted, unlisted_count, None


def _inspect_lipo_archs(target: Path, developer_dir: Optional[str]) -> List[str]:
    """Return validated Mach-O architecture slices using pinned `/usr/bin/lipo -archs`."""
    rc, out_str, _err_str, err_code = _run_pinned_apple_cmd(
        LIPO_BIN,
        ["-archs", str(target)],
        developer_dir=developer_dir,
        timeout=10.0,
    )
    if err_code or rc != 0 or not out_str:
        return []
    archs = [tok.strip() for tok in out_str.split() if _SAFE_ARCH_RE.match(tok.strip())]
    return sorted(set(archs))


def _check_stapler(target: Path, developer_dir: Optional[str]) -> str:
    """Return curated stapler status: 'stapled' | 'not_stapled' | 'unavailable'."""
    rc, _out, _err, err_code = _run_pinned_apple_cmd(
        XCRUN_BIN,
        ["stapler", "validate", str(target)],
        developer_dir=developer_dir,
        timeout=20.0,
    )
    if err_code:
        return "unavailable"
    return "stapled" if rc == 0 else "not_stapled"


def _check_gatekeeper_spctl(target: Path, assessment_type: str, developer_dir: Optional[str]) -> str:
    """Return curated Gatekeeper spctl status: 'accepted' | 'rejected' | 'unavailable'."""
    args = ["--assess", "--type", assessment_type]
    if assessment_type == "open":
        args.extend(["--context", "context:primary-signature"])
    args.append(str(target))
    rc, _out, _err, err_code = _run_pinned_apple_cmd(
        SPCTL_BIN,
        args,
        developer_dir=developer_dir,
        timeout=20.0,
    )
    if err_code:
        return "unavailable"
    return "accepted" if rc == 0 else "rejected"


def _is_macho_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size < 4:
            return False
        with open(path, "rb") as fh:
            magic = fh.read(4)
        return magic in _MACHO_MAGICS
    except OSError:
        return False


def _validate_sparkle_feed_url(raw_url: str) -> bool:
    """Strictly validate Sparkle `SUFeedURL` via urlsplit: https scheme, valid hostname, no userinfo/whitespace."""
    if not raw_url or any(ch.isspace() or ord(ch) < 32 for ch in raw_url):
        return False
    try:
        parsed = urllib.parse.urlsplit(raw_url)
    except ValueError:
        return False
    if parsed.scheme != "https":
        return False
    if not parsed.hostname or "." not in parsed.hostname:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    return True


def _validate_sparkle_eddsa_key(raw_key: str) -> bool:
    """Strictly validate Sparkle 2 `SUPublicEDKey`: valid base64 decoding to exactly 32 bytes (Ed25519)."""
    if not raw_key or any(ch.isspace() for ch in raw_key):
        return False
    try:
        decoded = base64.b64decode(raw_key.encode("ascii"), validate=True)
    except Exception:
        return False
    return len(decoded) == 32


def _sanitize_notary_archive_path(raw_path: Any) -> Optional[str]:
    """Validate and emit only a safe relative archive/bundle path (never leaks host absolute paths or emails)."""
    if not isinstance(raw_path, str):
        return None
    s = raw_path.strip()
    if not s or len(s) > 400 or "\x00" in s or "\\" in s or "@" in s:
        return None
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return None

    candidate = s
    # If Apple/tool path starts with '/', only allow extracting a relative `.app/...` suffix (never host prefix)
    if candidate.startswith("/") or re.match(r"^[A-Za-z]:", candidate):
        m = re.search(r"([A-Za-z0-9._() -]+\.app(?:/[A-Za-z0-9._()+ -]+)*)$", candidate)
        if not m:
            return None
        candidate = m.group(1)

    if ".." in Path(candidate).parts:
        return None
    if len(candidate) > 300 or not _SAFE_ARCHIVE_REL_PATH_RE.match(candidate):
        return None
    return candidate


def _sanitize_apple_doc_url(raw_url: Any) -> Optional[str]:
    """Emit doc_url ONLY if urlsplit proves `https://developer.apple.com/...` with no credentials."""
    if not isinstance(raw_url, str):
        return None
    s = raw_url.strip()
    if not s or len(s) > 300 or any(ch.isspace() or ord(ch) < 32 for ch in s):
        return None
    try:
        parsed = urllib.parse.urlsplit(s)
    except ValueError:
        return None
    if parsed.scheme != "https" or parsed.hostname != "developer.apple.com":
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    return s


def detect_macos_framework(app_root: Path) -> Dict[str, Any]:
    """Auto-detect macOS desktop framework from read-only `.app` bundle layout."""
    contents = app_root / "Contents"
    frameworks_dir = contents / "Frameworks"
    resources_dir = contents / "Resources"
    macos_dir = contents / "MacOS"

    signals: List[str] = []

    if (frameworks_dir / "Electron Framework.framework").is_dir():
        signals.append("Electron Framework.framework")
    if resources_dir.is_dir():
        try:
            for p in resources_dir.iterdir():
                if p.name.endswith(".asar") or p.name == "app.asar.unpacked":
                    signals.append(p.name)
                    break
        except OSError:
            pass
    if signals:
        return {"framework": "electron", "signals": signals}

    if (frameworks_dir / "FlutterMacOS.framework").is_dir():
        return {"framework": "flutter_macos", "signals": ["FlutterMacOS.framework"]}

    if (macos_dir / "_internal").is_dir() or (frameworks_dir / "Python.framework").is_dir():
        return {"framework": "pyinstaller", "signals": ["Python runtime / _internal bundle"]}
    if resources_dir.is_dir() and (resources_dir / "base_library.zip").is_file():
        return {"framework": "pyinstaller", "signals": ["base_library.zip"]}

    info_plist_path = contents / "Info.plist"
    plist_data: Dict[str, Any] = {}
    if info_plist_path.is_file() and not os.path.islink(info_plist_path):
        try:
            raw = plistlib.loads(info_plist_path.read_bytes())
            if isinstance(raw, dict):
                plist_data = raw
        except Exception:
            plist_data = {}

    bundle_id_lower = str(plist_data.get("CFBundleIdentifier") or "").lower()
    if "wails" in bundle_id_lower or (resources_dir / "wails.json").is_file():
        return {"framework": "wails", "signals": ["wails_bundle_marker"]}

    if (
        "tauri" in bundle_id_lower
        or (resources_dir / "_up_").is_dir()
        or (resources_dir / "tauri.conf.json").is_file()
    ):
        return {"framework": "tauri", "signals": ["tauri_bundle_marker"]}

    return {"framework": "native_macos", "signals": ["standard_macos_app_bundle"]}


def _discover_nested_targets(app_root: Path) -> Tuple[List[Path], List[Path], bool]:
    """Discover all Mach-O binaries and nested `.app`/`.xpc`/`.appex` helpers sorted deepest-first."""
    contents = app_root / "Contents"
    macho_files: List[Path] = []
    helper_bundles: List[Path] = []
    seen_macho: Set[str] = set()
    truncated = False

    scan_dirs = [
        contents / "MacOS",
        contents / "Frameworks",
        contents / "PlugIns",
        contents / "Helpers",
        contents / "Library" / "LoginItems",
        contents / "Resources",
    ]

    for scan_dir in scan_dirs:
        if not scan_dir.is_dir() or os.path.islink(scan_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(scan_dir, followlinks=False):
            cur = Path(dirpath)
            dirnames.sort()
            filenames.sort()
            for dname in dirnames:
                dpath = cur / dname
                if os.path.islink(dpath):
                    continue
                if dname.endswith((".app", ".xpc", ".appex")):
                    helper_bundles.append(dpath)

            for fname in filenames:
                fpath = cur / fname
                if os.path.islink(fpath):
                    continue
                ext_match = fname.endswith((".dylib", ".so", ".node"))
                in_macos_bin = cur.name == "MacOS"
                if ext_match or in_macos_bin or _is_macho_file(fpath):
                    if ext_match or _is_macho_file(fpath):
                        key = str(fpath)
                        if key not in seen_macho:
                            if len(macho_files) >= MAX_MACHO_SCAN_COUNT:
                                truncated = True
                                break
                            seen_macho.add(key)
                            macho_files.append(fpath)
            if truncated:
                break
        if truncated:
            break

    # Sort strictly inside-out: deepest paths first
    macho_files.sort(key=lambda p: (-len(p.parts), str(p)))
    helper_bundles.sort(key=lambda p: (-len(p.parts), str(p)))
    return macho_files, helper_bundles, truncated


def _framework_recipe_for_issue(
    issue_code: str,
    framework: str,
    *,
    distribution_channel: str = "developer_id",
) -> str:
    """Return curated framework-specific fix instructions for common macOS notarization failures."""
    signing_identity = (
        "Apple Distribution: ..." if distribution_channel == "mac_app_store" else "Developer ID Application: ..."
    )
    if issue_code in ("unsigned_nested_binary", "invalid_signature", "notary_unsigned"):
        if framework == "electron":
            return (
                "In electron-builder.yml enable `mac.hardenedRuntime: true`, `mac.gatekeeperAssess: false`, "
                "`mac.entitlements` + `mac.entitlementsInherit`, and ensure `asarUnpack` native `.node` addons "
                f"are signed inside-out with `{signing_identity}` before signing the outer `.app`."
            )
        if framework == "tauri":
            return (
                f"In tauri.conf.json set `bundle.macOS.signingIdentity` to your `{signing_identity}` identity "
                "and configure `bundle.macOS.entitlements` so Tauri signs all sidecars and dylibs inside-out."
            )
        if framework == "pyinstaller":
            return (
                "Sign every `.so` and `.dylib` inside `Contents/MacOS/_internal` and `Contents/Frameworks` first "
                f"with `codesign --force --options runtime --timestamp --sign \"{signing_identity}\"`, "
                "then sign the outer `.app` last (never rely on `--deep`)."
            )
        return (
            "Sign nested `.dylib`/`.so`/`.node` binaries and helper `.app`/`.xpc` bundles inside-out first with "
            f"`codesign --force --options runtime --timestamp --sign \"{signing_identity}\"`, then sign the main `.app` last."
        )

    if issue_code in ("missing_hardened_runtime", "notary_hardened_runtime"):
        if framework == "electron":
            return "Set `mac.hardenedRuntime: true` in `electron-builder.yml` (or pass `--options runtime` to every `codesign` step)."
        if framework == "tauri":
            return "Ensure Tauri bundles with Hardened Runtime (`codesign --options runtime`) and `APPLE_SIGNING_IDENTITY` set."
        return "Enable `ENABLE_HARDENED_RUNTIME = YES` in Xcode Build Settings or pass `--options runtime` to `codesign`."

    if issue_code in ("missing_secure_timestamp", "notary_timestamp"):
        return (
            "Pass `--timestamp` on every `codesign` invocation (Apple Notary rejects `Timestamp=none` or local-clock `Signed Time` signatures)."
        )

    if issue_code in ("get_task_allow_enabled", "notary_get_task_allow"):
        return (
            "Remove `com.apple.security.get-task-allow` (or set it to `false`) in your release `entitlements.mac.plist`; "
            "debug entitlements are strictly forbidden in Developer ID notarization and Mac App Store builds."
        )

    if issue_code == "electron_jit_entitlements_missing":
        return (
            "Add `<key>com.apple.security.cs.allow-jit</key><true/>` and "
            "`<key>com.apple.security.cs.allow-unsigned-executable-memory</key><true/>` to both `entitlements.mac.plist` "
            "and `entitlements.mac.inherit.plist` in `electron-builder.yml` so V8/Chromium does not crash under Hardened Runtime."
        )

    if issue_code == "library_validation_conflict":
        return (
            "Either re-sign all bundled `.node`/`.dylib` binaries with the exact same Developer ID TeamIdentifier as the main app, "
            "or add `<key>com.apple.security.cs.disable-library-validation</key><true/>` to `entitlements.mac.plist`."
        )

    if issue_code == "architecture_slice_mismatch":
        return (
            "Rebuild the mismatched `.node`/`.dylib` native binary as a Universal binary (`lipo -create arm64.dylib x86_64.dylib -output universal.dylib`) "
            "or ship separate arm64 and x86_64 builds so Apple Silicon / Intel users do not crash on launch."
        )

    return "Verify inside-out Developer ID signing (`--options runtime --timestamp`), entitlements, and re-submit via `xcrun notarytool submit --wait`."


def parse_notarytool_log(log_path: Path, framework: str = "native_macos") -> Dict[str, Any]:
    """Safely open (O_NOFOLLOW + bounded fd read) and translate an Apple `xcrun notarytool log` JSON file.

    Emits strictly enumerated `status`, curated `issue_code` + static curated `summary` (NEVER raw
    free-form message text), validated relative `archive_path`, and `https://developer.apple.com` `doc_url`.
    """
    raw_bytes = _read_regular_file_bounded_nofollow(
        log_path,
        max_bytes=MAX_NOTARY_LOG_BYTES,
        too_large_code="notary_log_too_large",
        invalid_file_code="notary_log_invalid_file",
    )
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise MacOSBundleSecurityError(
            "invalid_notarytool_log_json",
            "notarytool_log_path does not contain valid UTF-8 JSON.",
        )
    if not isinstance(data, dict):
        raise MacOSBundleSecurityError(
            "invalid_notarytool_log_json",
            "notarytool log JSON root must be an object.",
        )

    raw_status = str(data.get("status") or "").strip().lower()
    status_enum = _NOTARY_STATUS_ENUM_MAP.get(raw_status, "Unknown")

    raw_issues = data.get("issues")
    issues_list = raw_issues if isinstance(raw_issues, list) else []

    translated: List[Dict[str, Any]] = []
    for item in issues_list[:MAX_NOTARY_ISSUES]:
        if not isinstance(item, dict):
            continue
        severity_raw = str(item.get("severity") or "Error").strip().lower()
        msg_l = str(item.get("message") or "").strip().lower()

        if "hardened runtime" in msg_l:
            issue_code = "notary_hardened_runtime"
        elif "secure timestamp" in msg_l or "timestamp" in msg_l:
            issue_code = "notary_timestamp"
        elif "get-task-allow" in msg_l:
            issue_code = "notary_get_task_allow"
        elif "developer id" in msg_l and ("certificate" in msg_l or "valid" in msg_l):
            issue_code = "notary_non_developer_id"
        elif "not signed" in msg_l or "signature of the binary is invalid" in msg_l or "unsigned" in msg_l:
            issue_code = "notary_unsigned"
        else:
            issue_code = "notary_other"

        arch_raw = str(item.get("architecture") or item.get("arch") or "").strip()
        archive_path = _sanitize_notary_archive_path(item.get("path"))
        doc_url = _NOTARY_ISSUE_CURATED_DOC_URLS[issue_code]

        translated.append(
            {
                "severity": "BLOCKER" if severity_raw == "error" else "WARNING",
                "issue_code": issue_code,
                "summary": _NOTARY_ISSUE_CURATED_SUMMARIES[issue_code],
                "archive_path": archive_path,
                "architecture": arch_raw if _SAFE_ARCH_RE.match(arch_raw) else None,
                "doc_url": doc_url,
                "fix_recipe": _framework_recipe_for_issue(issue_code, framework),
            }
        )

    return {
        "status": status_enum,
        "issue_count": len(translated),
        "issues_truncated": len(issues_list) > MAX_NOTARY_ISSUES,
        "translated_issues": translated,
    }


def _audit_pkg_file(
    pkg_path: Path,
    *,
    distribution_channel: str,
    developer_dir: Optional[str],
    notary_summary: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Read-only signature, stapler, and Gatekeeper audit of a macOS `.pkg` installer."""
    findings: List[Dict[str, Any]] = []
    rc, out_str, _err_str, err_code = _run_pinned_apple_cmd(
        PKGUTIL_BIN,
        ["--check-signature", str(pkg_path)],
        developer_dir=developer_dir,
        timeout=20.0,
    )
    signed = False
    authority_class = "unsigned"
    team_id: Optional[str] = None
    has_timestamp = False
    if err_code is None and rc == 0 and out_str:
        lower = out_str.lower()
        if "signed by a developer certificate" in lower or "status: signed" in lower:
            signed = True
        if "trusted timestamp" in lower or "notarization" in lower:
            has_timestamp = True
        cert_lines: List[str] = []
        for line in out_str.splitlines():
            s = line.strip()
            if s.startswith("1. "):
                cert_lines.append(s[3:].strip())
        ident = scrub_codesign_identity(cert_lines, None, is_unsigned=not signed)
        authority_class = ident["signing_authority_class"]
        team_id = ident["team_identifier"]

    stapler_status = _check_stapler(pkg_path, developer_dir)
    spctl_status = _check_gatekeeper_spctl(pkg_path, "install", developer_dir)

    if not signed:
        findings.append(
            {
                "code": "pkg_unsigned",
                "severity": "BLOCKER",
                "path": pkg_path.name,
                "title": "macOS Installer Package Is Unsigned",
                "summary": "Unsigned .pkg installers are blocked by Gatekeeper and cannot be notarized.",
                "fix_recipe": "Sign the installer with `productsign --sign \"Developer ID Installer: ...\" --timestamp input.pkg output.pkg`.",
            }
        )
    else:
        expected = (
            ("Developer ID Installer",)
            if distribution_channel == "developer_id"
            else ("3rd Party Mac Developer Installer", "Apple Distribution")
        )
        if authority_class not in expected:
            findings.append(
                {
                    "code": "authority_mismatch",
                    "severity": "BLOCKER",
                    "path": pkg_path.name,
                    "title": "Installer Certificate Does Not Match Distribution Channel",
                    "summary": f"Package signed with '{authority_class}' instead of expected {', '.join(expected)}.",
                    "fix_recipe": f"Re-sign using {expected[0]} via `productsign --timestamp`.",
                }
            )
        if distribution_channel == "developer_id" and not has_timestamp:
            findings.append(
                {
                    "code": "missing_secure_timestamp",
                    "severity": "BLOCKER",
                    "path": pkg_path.name,
                    "title": "Installer Package Missing Secure Timestamp",
                    "summary": "Apple Notary Service requires a trusted timestamp on Developer ID Installer packages.",
                    "fix_recipe": "Re-sign with `productsign --timestamp`.",
                }
            )

    if distribution_channel == "developer_id" and stapler_status == "not_stapled":
        findings.append(
            {
                "code": "not_stapled",
                "severity": "WARNING",
                "path": pkg_path.name,
                "title": "Installer Package Does Not Have a Stapled Notarization Ticket",
                "summary": "Run `xcrun notarytool submit --wait` followed by `xcrun stapler staple` before shipping.",
                "fix_recipe": f"Run `xcrun stapler staple {pkg_path.name}` after notarization succeeds.",
            }
        )

    if notary_summary:
        for issue in notary_summary.get("translated_issues") or []:
            findings.append(
                {
                    "code": issue["issue_code"],
                    "severity": issue["severity"],
                    "path": issue["archive_path"] or pkg_path.name,
                    "title": f"Apple Notary Issue ({issue['issue_code']})",
                    "summary": issue["summary"],
                    "fix_recipe": issue["fix_recipe"],
                }
            )

    blocker_count = sum(1 for f in findings if f["severity"] == "BLOCKER")
    warning_count = sum(1 for f in findings if f["severity"] == "WARNING")
    overall_status = "BLOCKER" if blocker_count > 0 else ("WARNING" if warning_count > 0 else "PASS")

    return {
        "status": "ok",
        "bundle_kind": "pkg",
        "bundle_name": pkg_path.name,
        "distribution_channel": distribution_channel,
        "framework": "native_macos",
        "overall_status": overall_status,
        "blocker_count": blocker_count,
        "warning_count": warning_count,
        "signing": {
            "signed": signed,
            "signing_authority_class": authority_class,
            "team_identifier": team_id,
            "has_secure_timestamp": has_timestamp,
        },
        "stapler_status": stapler_status,
        "gatekeeper_status": spctl_status,
        "notarytool_log": notary_summary,
        "findings": findings,
    }


def _audit_app_bundle(
    app_root: Path,
    *,
    bundle_kind: str,
    outer_container_name: Optional[str],
    outer_stapler_status: Optional[str],
    outer_spctl_status: Optional[str],
    distribution_channel: str,
    developer_dir: Optional[str],
    notary_summary: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Perform true inside-out read-only signing, entitlement, Info.plist, lipo, stapler, and Sparkle audit."""
    _validate_bundle_tree_safety(app_root)
    contents = app_root / "Contents"
    if not contents.is_dir():
        root_plist_path = app_root / "Info.plist"
        if root_plist_path.is_file() and not os.path.islink(root_plist_path):
            try:
                root_plist = plistlib.loads(root_plist_path.read_bytes())
            except Exception:
                root_plist = {}
            if isinstance(root_plist, dict):
                sup = [str(p).strip().lower() for p in (root_plist.get("CFBundleSupportedPlatforms") or []) if isinstance(p, str)]
                if root_plist.get("LSRequiresIPhoneOS") is True or any(p in ("iphoneos", "iphonesimulator") for p in sup):
                    raise MacOSBundleSecurityError(
                        "ios_bundle_not_macos",
                        f"{app_root.name} is an iOS app bundle (not a macOS bundle with Contents/). "
                        f"Run `reviewgate check \"{app_root}\"` for iOS Simulator audits instead.",
                    )
        raise MacOSBundleSecurityError(
            "invalid_macos_app_bundle",
            "Target .app directory is missing a macOS Contents/ directory.",
        )

    fw_info = detect_macos_framework(app_root)
    framework = fw_info["framework"]

    # 1) Parse Info.plist safely
    info_plist_path = contents / "Info.plist"
    info_plist: Dict[str, Any] = {}
    info_plist_error: Optional[str] = None
    if not info_plist_path.is_file() or os.path.islink(info_plist_path):
        info_plist_error = "missing_info_plist"
    else:
        try:
            raw_plist = plistlib.loads(info_plist_path.read_bytes())
            if isinstance(raw_plist, dict):
                info_plist = raw_plist
            else:
                info_plist_error = "invalid_info_plist"
        except Exception:
            info_plist_error = "invalid_info_plist"

    raw_bundle_id = str(info_plist.get("CFBundleIdentifier") or "").strip()
    bundle_id = raw_bundle_id if _SAFE_BUNDLE_ID_RE.match(raw_bundle_id) else ""
    raw_short_ver = str(info_plist.get("CFBundleShortVersionString") or "").strip()
    short_version = raw_short_ver if _SAFE_VERSION_RE.match(raw_short_ver) else ""
    raw_build_ver = str(info_plist.get("CFBundleVersion") or "").strip()
    build_version = raw_build_ver if _SAFE_VERSION_RE.match(raw_build_ver) else ""
    raw_min_os = str(info_plist.get("LSMinimumSystemVersion") or "").strip()
    min_os = raw_min_os if _SAFE_VERSION_RE.match(raw_min_os) else ""
    main_exec_name = str(info_plist.get("CFBundleExecutable") or "").strip()

    findings: List[Dict[str, Any]] = []
    if info_plist_error:
        findings.append(
            {
                "code": info_plist_error,
                "severity": "BLOCKER",
                "path": "Contents/Info.plist",
                "title": "Missing or Corrupt Contents/Info.plist",
                "summary": "A valid Contents/Info.plist is required for macOS signing and notarization.",
                "fix_recipe": "Ensure Contents/Info.plist exists and contains valid XML/binary plist keys.",
            }
        )
    else:
        missing_plist_keys = [k for k in _REQUIRED_INFO_PLIST_KEYS if not str(info_plist.get(k) or "").strip()]
        if missing_plist_keys:
            findings.append(
                {
                    "code": "missing_info_plist_keys",
                    "severity": "BLOCKER",
                    "path": "Contents/Info.plist",
                    "title": "Missing Required Info.plist Metadata Keys",
                    "summary": f"Missing required keys in Contents/Info.plist: {', '.join(missing_plist_keys)}.",
                    "fix_recipe": f"Add {', '.join(missing_plist_keys)} to Contents/Info.plist before signing.",
                }
            )

    main_exec_path: Optional[Path] = None
    if main_exec_name and "/" not in main_exec_name and ".." not in main_exec_name:
        cand = contents / "MacOS" / main_exec_name
        if cand.is_file() and not os.path.islink(cand):
            main_exec_path = cand
    if main_exec_path is None and (contents / "MacOS").is_dir():
        for p in sorted((contents / "MacOS").iterdir()):
            if _is_macho_file(p):
                main_exec_path = p
                break

    # 2) Discover nested targets and inspect strictly INSIDE-OUT (deepest Mach-O -> helpers -> outer .app LAST!)
    macho_files, helper_bundles, macho_truncated = _discover_nested_targets(app_root)
    resolved_app = app_root.resolve()

    def _rel(p: Path) -> str:
        try:
            return str(p.resolve().relative_to(resolved_app))
        except Exception:
            return p.name

    expected_authorities = (
        ("Developer ID Application",)
        if distribution_channel == "developer_id"
        else ("Apple Distribution", "3rd Party Mac Developer Application")
    )

    binary_inventory: List[Dict[str, Any]] = []
    helper_summaries: List[Dict[str, Any]] = []
    observed_team_ids: Set[str] = set()

    unsigned_binaries: List[str] = []
    invalid_sig_binaries: List[str] = []
    missing_runtime_binaries: List[str] = []
    missing_timestamp_binaries: List[str] = []
    authority_mismatch_binaries: List[str] = []

    main_exec_archs: List[str] = []
    native_binary_records: List[Tuple[str, Dict[str, Any], List[str]]] = []

    # Step 2a: Deepest nested Mach-O binaries FIRST
    for mf in macho_files:
        rel_path = _rel(mf)
        sign_info = _inspect_binary_codesign(mf, developer_dir)
        archs = _inspect_lipo_archs(mf, developer_dir)
        if main_exec_path is not None and mf.resolve() == main_exec_path.resolve():
            main_exec_archs = archs

        team = sign_info.get("team_identifier")
        if team:
            observed_team_ids.add(str(team))

        is_native_addon_or_dylib = mf.name.endswith((".node", ".dylib", ".so"))
        is_executable_in_macos = mf.parent.name == "MacOS"

        binary_inventory.append(
            {
                "path": rel_path,
                "signed": sign_info["signed"],
                "signature_valid": sign_info["signature_valid"],
                "signing_authority_class": sign_info["signing_authority_class"],
                "team_identifier": team,
                "hardened_runtime": sign_info["hardened_runtime"],
                "has_secure_timestamp": sign_info["has_secure_timestamp"],
                "architectures": archs,
            }
        )
        native_binary_records.append((rel_path, sign_info, archs))

        if not sign_info["signed"]:
            unsigned_binaries.append(rel_path)
        elif not sign_info["signature_valid"]:
            invalid_sig_binaries.append(rel_path)
        else:
            if sign_info["signing_authority_class"] not in expected_authorities:
                authority_mismatch_binaries.append(f"{rel_path} ({sign_info['signing_authority_class']})")
            if is_executable_in_macos and distribution_channel == "developer_id" and not sign_info["hardened_runtime"]:
                missing_runtime_binaries.append(rel_path)
            if distribution_channel == "developer_id" and not sign_info["has_secure_timestamp"]:
                missing_timestamp_binaries.append(rel_path)

    # Step 2b: Nested helper `.app`/`.xpc`/`.appex` bundles SECOND
    for hb in helper_bundles:
        rel_hb = _rel(hb)
        h_sign = _inspect_binary_codesign(hb, developer_dir)
        h_ent, h_unlisted, _h_ent_err = _extract_entitlements(hb, developer_dir)
        if h_sign.get("team_identifier"):
            observed_team_ids.add(str(h_sign["team_identifier"]))

        helper_summaries.append(
            {
                "path": rel_hb,
                "signed": h_sign["signed"],
                "signature_valid": h_sign["signature_valid"],
                "signing_authority_class": h_sign["signing_authority_class"],
                "team_identifier": h_sign["team_identifier"],
                "hardened_runtime": h_sign["hardened_runtime"],
                "has_secure_timestamp": h_sign["has_secure_timestamp"],
                "entitlement_keys": sorted(h_ent.keys()),
                "unlisted_entitlement_count": h_unlisted,
            }
        )

        if not h_sign["signed"]:
            unsigned_binaries.append(rel_hb)
        elif not h_sign["signature_valid"]:
            invalid_sig_binaries.append(rel_hb)
        else:
            if h_sign["signing_authority_class"] not in expected_authorities:
                authority_mismatch_binaries.append(f"{rel_hb} ({h_sign['signing_authority_class']})")
            if distribution_channel == "developer_id" and not h_sign["hardened_runtime"]:
                missing_runtime_binaries.append(rel_hb)
            if distribution_channel == "developer_id" and not h_sign["has_secure_timestamp"]:
                missing_timestamp_binaries.append(rel_hb)

        if h_ent.get("com.apple.security.get-task-allow") is True:
            findings.append(
                {
                    "code": "get_task_allow_enabled",
                    "severity": "BLOCKER",
                    "path": rel_hb,
                    "title": "Debug Entitlement (get-task-allow) Enabled on Nested Helper",
                    "summary": f"Nested helper '{rel_hb}' includes com.apple.security.get-task-allow=true, which Apple Notary rejects.",
                    "fix_recipe": _framework_recipe_for_issue("get_task_allow_enabled", framework),
                }
            )
        if (
            framework == "electron"
            and h_sign["hardened_runtime"]
            and ("renderer" in hb.name.lower() or "plugin" in hb.name.lower() or "helper" in hb.name.lower())
        ):
            missing_jit = [
                k
                for k in (
                    "com.apple.security.cs.allow-jit",
                    "com.apple.security.cs.allow-unsigned-executable-memory",
                )
                if h_ent.get(k) is not True
            ]
            if missing_jit:
                findings.append(
                    {
                        "code": "electron_jit_entitlements_missing",
                        "severity": "BLOCKER",
                        "path": rel_hb,
                        "title": "Electron Helper Missing Hardened Runtime JIT Entitlements (Crash on Launch)",
                        "summary": f"Helper '{rel_hb}' has Hardened Runtime enabled without {', '.join(missing_jit)}.",
                        "fix_recipe": _framework_recipe_for_issue("electron_jit_entitlements_missing", framework),
                    }
                )

    # Step 2c: Outer `.app` bundle LAST (true inside-out verification!)
    main_sign = _inspect_binary_codesign(app_root, developer_dir)
    main_entitlements, main_unlisted_ent_count, ent_err = _extract_entitlements(app_root, developer_dir)
    if main_sign.get("team_identifier"):
        observed_team_ids.add(str(main_sign["team_identifier"]))

    if not main_exec_archs and main_exec_path is not None:
        main_exec_archs = _inspect_lipo_archs(main_exec_path, developer_dir)
    main_archs = main_exec_archs

    if not main_sign["signed"]:
        unsigned_binaries.append(app_root.name)
    elif not main_sign["signature_valid"]:
        invalid_sig_binaries.append(app_root.name)
    else:
        if main_sign["signing_authority_class"] not in expected_authorities:
            authority_mismatch_binaries.append(f"{app_root.name} ({main_sign['signing_authority_class']})")
        if distribution_channel == "developer_id" and not main_sign["hardened_runtime"]:
            missing_runtime_binaries.append(app_root.name)
        if distribution_channel == "developer_id" and not main_sign["has_secure_timestamp"]:
            missing_timestamp_binaries.append(app_root.name)

    # Step 3: Cross-compare nested binaries against outer main team & architecture slices
    main_team = main_sign.get("team_identifier")
    third_party_native_binaries: List[str] = []
    arch_mismatch_binaries: List[Dict[str, Any]] = []

    for rel_path, sign_info, archs in native_binary_records:
        is_native = rel_path.endswith((".node", ".dylib", ".so"))
        team = sign_info.get("team_identifier")
        if is_native:
            if not sign_info["signed"]:
                third_party_native_binaries.append(rel_path)
            elif sign_info["signing_authority_class"] == "adhoc":
                third_party_native_binaries.append(rel_path)
            elif main_team and team and team != main_team:
                third_party_native_binaries.append(rel_path)
        if main_archs and archs:
            missing_slices = sorted(set(main_archs) - set(archs))
            if missing_slices:
                arch_mismatch_binaries.append(
                    {
                        "path": rel_path,
                        "binary_archs": archs,
                        "main_archs": main_archs,
                        "missing_archs": missing_slices,
                    }
                )

    # 4) Emit deduplicated Mach-O & signing findings
    if unsigned_binaries:
        findings.append(
            {
                "code": "unsigned_nested_binary",
                "severity": "BLOCKER",
                "path": unsigned_binaries[0],
                "affected_paths": unsigned_binaries[:25],
                "title": f"Unsigned Binary or Nested Addon Detected ({len(unsigned_binaries)})",
                "summary": f"Found {len(unsigned_binaries)} unsigned binary/helper item(s): {', '.join(unsigned_binaries[:5])}.",
                "fix_recipe": _framework_recipe_for_issue(
                    "unsigned_nested_binary",
                    framework,
                    distribution_channel=distribution_channel,
                ),
            }
        )
    if invalid_sig_binaries:
        findings.append(
            {
                "code": "invalid_signature",
                "severity": "BLOCKER",
                "path": invalid_sig_binaries[0],
                "affected_paths": invalid_sig_binaries[:25],
                "title": f"Strict Code Signature Verification Failed ({len(invalid_sig_binaries)})",
                "summary": f"`codesign --verify --strict` failed on: {', '.join(invalid_sig_binaries[:5])}.",
                "fix_recipe": _framework_recipe_for_issue(
                    "invalid_signature",
                    framework,
                    distribution_channel=distribution_channel,
                ),
            }
        )
    if authority_mismatch_binaries:
        findings.append(
            {
                "code": "authority_mismatch",
                "severity": "BLOCKER",
                "path": authority_mismatch_binaries[0],
                "affected_paths": authority_mismatch_binaries[:25],
                "title": f"Signing Authority Mismatch for '{distribution_channel}'",
                "summary": (
                    f"Expected {' / '.join(expected_authorities)}, but found incompatible signing authority on: "
                    f"{', '.join(authority_mismatch_binaries[:5])}."
                ),
                "fix_recipe": f"Sign all binaries with '{expected_authorities[0]}' for {distribution_channel} distribution.",
            }
        )
    if len(observed_team_ids) > 1:
        findings.append(
            {
                "code": "mixed_team_identifier",
                "severity": "BLOCKER",
                "path": app_root.name,
                "team_identifiers": sorted(observed_team_ids),
                "title": "Mixed TeamIdentifiers Detected Across Bundle Binaries",
                "summary": f"Found {len(observed_team_ids)} different TeamIdentifiers ({', '.join(sorted(observed_team_ids))}) across nested binaries.",
                "fix_recipe": _framework_recipe_for_issue("library_validation_conflict", framework),
            }
        )
    if missing_runtime_binaries:
        findings.append(
            {
                "code": "missing_hardened_runtime",
                "severity": "BLOCKER",
                "path": missing_runtime_binaries[0],
                "affected_paths": missing_runtime_binaries[:25],
                "title": "Hardened Runtime Flag Missing (Notarization Blocker)",
                "summary": f"Hardened Runtime (`flags=0x10000(runtime)`) is missing on: {', '.join(missing_runtime_binaries[:5])}.",
                "fix_recipe": _framework_recipe_for_issue("missing_hardened_runtime", framework),
            }
        )
    if missing_timestamp_binaries:
        findings.append(
            {
                "code": "missing_secure_timestamp",
                "severity": "BLOCKER",
                "path": missing_timestamp_binaries[0],
                "affected_paths": missing_timestamp_binaries[:25],
                "title": "Secure Timestamp Missing (`Timestamp=none`)",
                "summary": f"Apple Notary Service requires `--timestamp`; missing on: {', '.join(missing_timestamp_binaries[:5])}.",
                "fix_recipe": _framework_recipe_for_issue("missing_secure_timestamp", framework),
            }
        )

    # 5) Main App Entitlements Conflict & Crash-on-Launch Solver
    if main_entitlements.get("com.apple.security.get-task-allow") is True:
        findings.append(
            {
                "code": "get_task_allow_enabled",
                "severity": "BLOCKER",
                "path": app_root.name,
                "title": "Debug Entitlement `com.apple.security.get-task-allow` Enabled",
                "summary": "Release build retains `com.apple.security.get-task-allow=true`, which blocks both Developer ID notarization and Mac App Store submission.",
                "fix_recipe": _framework_recipe_for_issue("get_task_allow_enabled", framework),
            }
        )

    if framework == "electron" and main_sign["hardened_runtime"]:
        missing_jit_main = [
            k
            for k in (
                "com.apple.security.cs.allow-jit",
                "com.apple.security.cs.allow-unsigned-executable-memory",
            )
            if main_entitlements.get(k) is not True
        ]
        if missing_jit_main:
            findings.append(
                {
                    "code": "electron_jit_entitlements_missing",
                    "severity": "BLOCKER",
                    "path": app_root.name,
                    "title": "Electron Main App Missing Hardened Runtime JIT Entitlements",
                    "summary": f"Electron app with Hardened Runtime is missing {', '.join(missing_jit_main)} and will crash silently on launch.",
                    "fix_recipe": _framework_recipe_for_issue("electron_jit_entitlements_missing", framework),
                }
            )

    if (
        main_sign["hardened_runtime"]
        and third_party_native_binaries
        and main_entitlements.get("com.apple.security.cs.disable-library-validation") is not True
    ):
        findings.append(
            {
                "code": "library_validation_conflict",
                "severity": "BLOCKER",
                "path": third_party_native_binaries[0],
                "affected_paths": third_party_native_binaries[:25],
                "title": "Hardened Runtime Library Validation Conflict on Native Addon/Dylib",
                "summary": (
                    f"Differently-signed or unsigned native library ({', '.join(third_party_native_binaries[:3])}) "
                    "will be blocked by dyld unless re-signed with your Team ID or granted `com.apple.security.cs.disable-library-validation`."
                ),
                "fix_recipe": _framework_recipe_for_issue("library_validation_conflict", framework),
            }
        )

    has_app_sandbox = main_entitlements.get("com.apple.security.app-sandbox") is True
    if distribution_channel == "mac_app_store":
        if not has_app_sandbox:
            findings.append(
                {
                    "code": "mas_app_sandbox_missing",
                    "severity": "BLOCKER",
                    "path": app_root.name,
                    "title": "Mac App Store Build Missing `com.apple.security.app-sandbox`",
                    "summary": "All Mac App Store submissions must enable App Sandbox (`com.apple.security.app-sandbox=true`).",
                    "fix_recipe": "Enable App Sandbox in Xcode Signing & Capabilities or add `<key>com.apple.security.app-sandbox</key><true/>` to entitlements.",
                }
            )
        if main_entitlements.get("com.apple.security.cs.disable-library-validation") is True:
            findings.append(
                {
                    "code": "mas_disable_library_validation_conflict",
                    "severity": "BLOCKER",
                    "path": app_root.name,
                    "title": "Mac App Store Entitlement Conflict (`disable-library-validation`)",
                    "summary": "Mac App Store generally rejects `com.apple.security.cs.disable-library-validation`; re-sign all embedded dylibs with your Apple Distribution identity instead.",
                    "fix_recipe": "Remove `com.apple.security.cs.disable-library-validation` and sign every nested dylib with your Team ID.",
                }
            )

    for ent_key, usage_keys in _ENTITLEMENT_USAGE_KEY_MAP.items():
        if main_entitlements.get(ent_key) is True:
            if not any(str(info_plist.get(uk) or "").strip() for uk in usage_keys):
                findings.append(
                    {
                        "code": "missing_usage_description_for_entitlement",
                        "severity": "BLOCKER",
                        "path": "Contents/Info.plist",
                        "title": f"Missing {usage_keys[0]} for Hardened Runtime Entitlement",
                        "summary": f"Entitlement `{ent_key}` is enabled, but Contents/Info.plist lacks `{usage_keys[0]}` (macOS TCC will terminate the app).",
                        "fix_recipe": f"Add a user-facing `{usage_keys[0]}` string to Contents/Info.plist.",
                    }
                )

    # 6) Universal binary architecture slice consistency
    if arch_mismatch_binaries:
        first_m = arch_mismatch_binaries[0]
        findings.append(
            {
                "code": "architecture_slice_mismatch",
                "severity": "BLOCKER",
                "path": first_m["path"],
                "mismatched_binaries": arch_mismatch_binaries[:25],
                "title": f"Universal Binary Architecture Slice Mismatch ({len(arch_mismatch_binaries)})",
                "summary": (
                    f"Main executable supports {main_archs}, but '{first_m['path']}' only provides "
                    f"{first_m['binary_archs']} (missing {first_m['missing_archs']})."
                ),
                "fix_recipe": _framework_recipe_for_issue("architecture_slice_mismatch", framework),
            }
        )

    # 7) Stapler, Gatekeeper & Strict Sparkle 2 checks
    app_stapler = _check_stapler(app_root, developer_dir)
    app_spctl = _check_gatekeeper_spctl(app_root, "execute", developer_dir)

    effective_stapler = outer_stapler_status or app_stapler
    if distribution_channel == "developer_id" and effective_stapler == "not_stapled":
        findings.append(
            {
                "code": "not_stapled",
                "severity": "WARNING",
                "path": outer_container_name or app_root.name,
                "title": "Notarization Ticket Not Yet Stapled",
                "summary": (
                    "Bundle does not yet have a stapled notarization ticket (normal for pre-notarization local builds; "
                    "run `xcrun notarytool submit --wait` and `xcrun stapler staple` before distributing)."
                ),
                "fix_recipe": "Submit to Apple Notary with `xcrun notarytool submit <artifact> --wait` and run `xcrun stapler staple <artifact>`.",
            }
        )

    sparkle_present = (contents / "Frameworks" / "Sparkle.framework").is_dir()
    sparkle_info: Dict[str, Any] = {"present": sparkle_present}
    if sparkle_present:
        su_feed = str(info_plist.get("SUFeedURL") or "").strip()
        su_ed_key = str(info_plist.get("SUPublicEDKey") or "").strip()
        su_dsa_legacy = str(info_plist.get("SUPublicDSAKeyFile") or "").strip()
        valid_https_feed = _validate_sparkle_feed_url(su_feed)
        valid_eddsa_key = _validate_sparkle_eddsa_key(su_ed_key)
        sparkle_info.update(
            {
                "has_https_feed_url": valid_https_feed,
                "has_valid_eddsa_public_key": valid_eddsa_key,
                "has_legacy_dsa_key": bool(su_dsa_legacy),
            }
        )
        if not valid_https_feed:
            findings.append(
                {
                    "code": "sparkle_insecure_feed_url",
                    "severity": "BLOCKER",
                    "path": "Contents/Info.plist",
                    "title": "Sparkle Auto-Updater Feed URL Missing, Malformed, or Not HTTPS",
                    "summary": "Sparkle.framework is bundled, but `SUFeedURL` is missing, malformed, contains credentials, or does not use HTTPS.",
                    "fix_recipe": "Set `SUFeedURL` in Contents/Info.plist to a valid `https://<host>/appcast.xml` URL without credentials.",
                }
            )
        if not valid_eddsa_key:
            findings.append(
                {
                    "code": "sparkle_missing_eddsa_key",
                    "severity": "BLOCKER",
                    "path": "Contents/Info.plist",
                    "title": "Sparkle 2 Missing or Malformed EdDSA Public Key (`SUPublicEDKey`)",
                    "summary": (
                        "Sparkle.framework requires a valid 32-byte base64 Ed25519 `SUPublicEDKey`"
                        + (" (insecure legacy `SUPublicDSAKeyFile` detected)." if su_dsa_legacy else ".")
                    ),
                    "fix_recipe": "Generate an EdDSA keypair with Sparkle's `generate_keys` tool and add the 32-byte base64 `SUPublicEDKey` to Contents/Info.plist.",
                }
            )
        if distribution_channel == "developer_id" and has_app_sandbox:
            findings.append(
                {
                    "code": "sparkle_sandbox_conflict",
                    "severity": "WARNING",
                    "path": app_root.name,
                    "title": "App Sandbox Enabled Alongside Sparkle.framework",
                    "summary": "App Sandbox prevents Sparkle from replacing the running `.app` unless Sparkle XPC installer services are configured.",
                    "fix_recipe": "Disable `com.apple.security.app-sandbox` for Developer ID builds or embed Sparkle's Installer/Downloader XPC services.",
                }
            )

    # 8) Merge curated translated notarytool log findings if provided
    if notary_summary:
        for issue in notary_summary.get("translated_issues") or []:
            findings.append(
                {
                    "code": issue["issue_code"],
                    "severity": issue["severity"],
                    "path": issue["archive_path"] or app_root.name,
                    "title": f"Apple Notary Issue ({issue['issue_code']})",
                    "summary": issue["summary"],
                    "fix_recipe": issue["fix_recipe"],
                }
            )

    blocker_count = sum(1 for f in findings if f["severity"] == "BLOCKER")
    warning_count = sum(1 for f in findings if f["severity"] == "WARNING")
    overall_status = "BLOCKER" if blocker_count > 0 else ("WARNING" if warning_count > 0 else "PASS")

    inside_out_order = [b["path"] for b in binary_inventory[:15]] + [h["path"] for h in helper_summaries[:10]] + [app_root.name]

    return {
        "status": "ok",
        "bundle_kind": bundle_kind,
        "bundle_name": outer_container_name or app_root.name,
        "app_name": app_root.name,
        "bundle_id": bundle_id,
        "short_version": short_version,
        "build_version": build_version,
        "min_os_version": min_os,
        "distribution_channel": distribution_channel,
        "framework": framework,
        "framework_signals": fw_info["signals"],
        "overall_status": overall_status,
        "blocker_count": blocker_count,
        "warning_count": warning_count,
        "main_signing": {
            "signed": main_sign["signed"],
            "signature_valid": main_sign["signature_valid"],
            "signing_authority_class": main_sign["signing_authority_class"],
            "team_identifier": main_sign["team_identifier"],
            "hardened_runtime": main_sign["hardened_runtime"],
            "has_secure_timestamp": main_sign["has_secure_timestamp"],
            "architectures": main_archs,
        },
        "entitlements": {
            "keys": sorted(main_entitlements.keys()),
            "unlisted_entitlement_count": main_unlisted_ent_count,
            "get_task_allow": bool(main_entitlements.get("com.apple.security.get-task-allow") is True),
            "app_sandbox": has_app_sandbox,
            "allow_jit": bool(main_entitlements.get("com.apple.security.cs.allow-jit") is True),
            "allow_unsigned_executable_memory": bool(
                main_entitlements.get("com.apple.security.cs.allow-unsigned-executable-memory") is True
            ),
            "disable_library_validation": bool(
                main_entitlements.get("com.apple.security.cs.disable-library-validation") is True
            ),
            "parse_error": ent_err,
        },
        "macho_inventory": {
            "scanned_count": len(binary_inventory),
            "truncated": macho_truncated,
            "team_identifiers": sorted(observed_team_ids),
            "binaries": binary_inventory[:50],
            "helpers": helper_summaries[:25],
        },
        "stapler_status": effective_stapler,
        "app_stapler_status": app_stapler,
        "gatekeeper_status": outer_spctl_status or app_spctl,
        "sparkle": sparkle_info,
        "notarytool_log": notary_summary,
        "inside_out_signing_order": inside_out_order,
        "findings": findings,
    }


def _build_scrubbed_cloud_summary(local_report: Dict[str, Any]) -> Dict[str, Any]:
    """Build a compact, PII-free, allowlisted summary safe to transmit to the Cloud Verdict API."""
    ent = local_report.get("entitlements") or {}
    return {
        "bundle_kind": local_report.get("bundle_kind"),
        "bundle_id": local_report.get("bundle_id", ""),
        "framework": local_report.get("framework", "native_macos"),
        "distribution_channel": local_report.get("distribution_channel", "developer_id"),
        "overall_status": local_report.get("overall_status"),
        "blocker_count": local_report.get("blocker_count", 0),
        "warning_count": local_report.get("warning_count", 0),
        "main_signing": local_report.get("main_signing") or local_report.get("signing") or {},
        "entitlements": {
            "keys": [k for k in (ent.get("keys") or []) if k in ALLOWLISTED_APPLE_ENTITLEMENTS],
            "unlisted_entitlement_count": int(ent.get("unlisted_entitlement_count") or 0),
            "get_task_allow": bool(ent.get("get_task_allow")),
            "app_sandbox": bool(ent.get("app_sandbox")),
            "allow_jit": bool(ent.get("allow_jit")),
            "allow_unsigned_executable_memory": bool(ent.get("allow_unsigned_executable_memory")),
            "disable_library_validation": bool(ent.get("disable_library_validation")),
        },
        "stapler_status": local_report.get("stapler_status"),
        "gatekeeper_status": local_report.get("gatekeeper_status"),
        "sparkle": local_report.get("sparkle") or {},
        "findings": [
            {
                "code": f.get("code"),
                "severity": f.get("severity"),
                "path": f.get("path"),
                "title": f.get("title"),
                "summary": f.get("summary"),
            }
            for f in (local_report.get("findings") or [])[:30]
        ],
    }


def audit_macos_bundle(
    bundle_path: Path | str,
    *,
    notarytool_log_path: Optional[Path | str] = None,
    distribution_channel: str = "developer_id",
    submit_to_cloud: bool = False,
    api_url: Optional[str] = None,
    api_key: Optional[str] = None,
    fallback_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Run read-only macOS signing, notarization, entitlements, architecture, and Sparkle audit."""
    if type(submit_to_cloud) is not bool:
        raise MacOSBundleSecurityError(
            "invalid_submit_to_cloud",
            "Invalid submit_to_cloud; expected a boolean.",
        )
    if not isinstance(distribution_channel, str) or distribution_channel not in VALID_DISTRIBUTION_CHANNELS:
        raise MacOSBundleSecurityError(
            "invalid_distribution_channel",
            "Invalid distribution_channel; expected 'developer_id' or 'mac_app_store'.",
        )

    raw_bundle_str = str(bundle_path) if isinstance(bundle_path, Path) else bundle_path
    validated_syntax = _validate_user_path_syntax(raw_bundle_str, field_name="bundle_path")
    resolved_bundle = _validate_existing_path_safe(validated_syntax, field_name="bundle_path")

    notary_path_validated: Optional[Path] = None
    if notarytool_log_path is not None and str(notarytool_log_path).strip():
        raw_log_str = str(notarytool_log_path) if isinstance(notarytool_log_path, Path) else notarytool_log_path
        notary_path_validated = _validate_user_path_syntax(raw_log_str, field_name="notarytool_log_path")

    if sys.platform != "darwin":
        raise EnvironmentSetupError(
            code="unsupported_os",
            details={"os": sys.platform},
        )

    suffix = resolved_bundle.suffix.lower()
    if suffix == ".app" and resolved_bundle.is_dir():
        _validate_bundle_tree_safety(resolved_bundle)
        developer_dir = resolve_xcode_status().get("developer_dir")
        fw_hint = detect_macos_framework(resolved_bundle)["framework"]
        notary_summary = (
            parse_notarytool_log(notary_path_validated, framework=fw_hint)
            if notary_path_validated
            else None
        )
        report = _audit_app_bundle(
            resolved_bundle,
            bundle_kind="app",
            outer_container_name=None,
            outer_stapler_status=None,
            outer_spctl_status=None,
            distribution_channel=distribution_channel,
            developer_dir=developer_dir,
            notary_summary=notary_summary,
        )
    elif suffix == ".zip" and resolved_bundle.is_file():
        with tempfile.TemporaryDirectory(prefix="rg_mac_zip_") as tmp:
            extracted_app = _extract_zip_safely(resolved_bundle, Path(tmp))
            developer_dir = resolve_xcode_status().get("developer_dir")
            fw_hint = detect_macos_framework(extracted_app)["framework"]
            notary_summary = (
                parse_notarytool_log(notary_path_validated, framework=fw_hint)
                if notary_path_validated
                else None
            )
            report = _audit_app_bundle(
                extracted_app,
                bundle_kind="zip",
                outer_container_name=resolved_bundle.name,
                outer_stapler_status=None,
                outer_spctl_status=None,
                distribution_channel=distribution_channel,
                developer_dir=developer_dir,
                notary_summary=notary_summary,
            )
    elif suffix == ".dmg" and resolved_bundle.is_file():
        developer_dir = resolve_xcode_status().get("developer_dir")
        dmg_stapler = _check_stapler(resolved_bundle, developer_dir)
        dmg_spctl = _check_gatekeeper_spctl(resolved_bundle, "open", developer_dir)

        pre_images = _snapshot_hdiutil_info()
        if pre_images is None:
            raise MacOSBundleSecurityError(
                "dmg_precheck_failed",
                "Unable to snapshot existing disk image mounts via /usr/bin/hdiutil before attach.",
                status_code=500,
            )
        pre_devs, pre_whole_disks, pre_mounts = _collect_snapshot_sets(pre_images)

        mount_root = Path(tempfile.mkdtemp(prefix="rg_dmg_"))
        attached_devs: Set[str] = set()
        attached_mps: List[Path] = []
        cleanup_error: Optional[str] = None
        try:
            rc, stdout_str, _stderr_str, err = _run_pinned_apple_cmd(
                HDIUTIL_BIN,
                [
                    "attach",
                    "-readonly",
                    "-nobrowse",
                    "-noautoopen",
                    "-noverify",
                    "-plist",
                    "-mountroot",
                    str(mount_root),
                    str(resolved_bundle),
                ],
                timeout=30.0,
            )
            plist_devs_raw, plist_mps_raw = _extract_entities_from_plist(stdout_str, mount_root)
            plist_devs = {
                dev
                for dev in plist_devs_raw
                if dev not in pre_devs and _normalize_whole_disk(dev) not in pre_whole_disks
            }
            plist_mps = [mp for mp in plist_mps_raw if str(mp.resolve()) not in pre_mounts]

            post_images = _snapshot_hdiutil_info()
            info_devs: Set[str] = set()
            info_mps: List[Path] = []
            if post_images is not None:
                info_devs, _info_wholes, info_mps = _filter_owned_dmg_attachments(
                    post_images,
                    resolved_bundle,
                    mount_root,
                    pre_devs,
                    pre_whole_disks,
                    pre_mounts,
                )
            attached_devs = plist_devs | info_devs

            seen_mp: Set[str] = set()
            for mp in list(plist_mps) + list(info_mps):
                s = str(mp)
                if s not in seen_mp:
                    seen_mp.add(s)
                    attached_mps.append(mp)
            try:
                for child in sorted(mount_root.iterdir()):
                    if child.is_dir() and not os.path.islink(child):
                        rchild = child.resolve()
                        if str(rchild) not in pre_mounts and str(rchild) not in seen_mp:
                            seen_mp.add(str(rchild))
                            attached_mps.append(rchild)
            except OSError:
                pass

            if err or rc != 0 or not attached_mps:
                raise MacOSBundleSecurityError(
                    "dmg_mount_failed",
                    "Unable to safely attach .dmg image in read-only mode via /usr/bin/hdiutil.",
                    status_code=422,
                )

            # Validate EVERY mounted volume under mount_root before inspecting any .app
            # Standard macOS .dmg images include a top-level `Applications -> /Applications` drag-install symlink;
            # ignore ONLY that exact root symlink (never traversing it), then strictly validate each `.app` bundle.
            app_candidates: List[Path] = []
            for mp in attached_mps:
                _validate_bundle_tree_safety(mp, allow_dmg_applications_symlink=True)
                for p in sorted(mp.iterdir()):
                    if p.suffix.lower() == ".app" and p.is_dir() and not os.path.islink(p):
                        _validate_bundle_tree_safety(p, allow_dmg_applications_symlink=False)
                        app_candidates.append(p)

            if not app_candidates:
                raise MacOSBundleSecurityError(
                    "app_bundle_not_found_in_dmg",
                    "No top-level .app bundle was found inside the mounted .dmg image.",
                    status_code=422,
                )
            target_app = app_candidates[0]
            fw_hint = detect_macos_framework(target_app)["framework"]
            notary_summary = (
                parse_notarytool_log(notary_path_validated, framework=fw_hint)
                if notary_path_validated
                else None
            )
            report = _audit_app_bundle(
                target_app,
                bundle_kind="dmg",
                outer_container_name=resolved_bundle.name,
                outer_stapler_status=dmg_stapler,
                outer_spctl_status=dmg_spctl,
                distribution_channel=distribution_channel,
                developer_dir=developer_dir,
                notary_summary=notary_summary,
            )
        finally:
            cleanup_error = _cleanup_dmg_mounts(
                resolved_bundle,
                mount_root,
                attached_devs,
                attached_mps,
                pre_devs,
                pre_whole_disks,
                pre_mounts,
            )
            if cleanup_error == "dmg_detach_failed":
                raise MacOSBundleSecurityError(
                    "dmg_detach_failed",
                    "Failed to confirm detachment of one or more mounted .dmg volumes created during this audit.",
                    status_code=500,
                )
        if cleanup_error:
            report["dmg_cleanup_warning"] = cleanup_error
    elif suffix == ".pkg" and resolved_bundle.is_file():
        notary_summary = (
            parse_notarytool_log(notary_path_validated, framework="native_macos")
            if notary_path_validated
            else None
        )
        developer_dir = resolve_xcode_status().get("developer_dir")
        report = _audit_pkg_file(
            resolved_bundle,
            distribution_channel=distribution_channel,
            developer_dir=developer_dir,
            notary_summary=notary_summary,
        )
    else:
        raise MacOSBundleSecurityError(
            "unsupported_bundle_type",
            "Unsupported bundle_path; expected a macOS .app directory or .dmg, .pkg, or .zip archive.",
        )

    if submit_to_cloud:
        primary_key, resolved_fallback, effective_url, key_meta = resolve_api_key_for_verdict(
            explicit_api_key=api_key,
            explicit_api_url=api_url,
            include_cloud_verdict=True,
        )
        eff_fallback = fallback_api_key or resolved_fallback
        if not primary_key or not effective_url:
            if key_meta.get("trial_exhausted"):
                report["cloud_status"] = "trial_exhausted"
                report["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
                report["upgrade_options"] = {
                    "single_run": "Call create_payment_link(plan='single_run') ($3.90 one-time credit).",
                    "indie_pro": "Call create_payment_link(plan='indie_pro') ($29/mo, 500 monthly runs).",
                }
            else:
                report["cloud_status"] = "payment_required_or_trial_available"
                report["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
                report["upgrade_options"] = {
                    "free_trial": "Call claim_free_trial() to activate 3 free Cloud Verdict runs (no credit card required).",
                    "single_run": "Call create_payment_link(plan='single_run') ($3.90 one-time credit).",
                    "indie_pro": "Call create_payment_link(plan='indie_pro') ($29/mo, 500 monthly runs).",
                }
        else:
            from .rejection_rescue import submit_rescue_to_cloud

            scrubbed_summary = _build_scrubbed_cloud_summary(report)
            finding_lines = [
                f"- [{f['severity']}] {f['code']}: {f['title']} — {f['summary']}"
                for f in (report.get("findings") or [])[:25]
            ]
            synthesis_text = (
                f"macOS Notarization Audit ({report['framework']}, channel={distribution_channel}, "
                f"status={report['overall_status']}):\n"
                + ("\n".join(finding_lines) if finding_lines else "No local blockers detected; verify release checklist.")
            )
            try:
                cloud_verdict = submit_rescue_to_cloud(
                    api_url=effective_url,
                    rejection_text=synthesis_text,
                    framework=report["framework"],
                    platform="macos",
                    bundle_summary=scrubbed_summary,
                    notarytool_issues=(report.get("notarytool_log") or {}).get("translated_issues"),
                    api_key=primary_key,
                    fallback_api_key=eff_fallback,
                )
                report["cloud_status"] = "completed"
                report["cloud_verdict"] = cloud_verdict
                if key_meta.get("auto_redeemed"):
                    report["billing_auto_activated"] = key_meta.get("auto_redeemed_checkout")
            except BillingApiError as exc:
                is_quota = exc.status_code == 402 or exc.error_code == "quota_exceeded"
                report["cloud_status"] = "error"
                cloud_err: Dict[str, Any] = {
                    "error": exc.error_code,
                    "status_code": exc.status_code,
                    "message": safe_error_message(exc.error_code, "Cloud macOS audit request failed."),
                }
                if isinstance(exc.detail, dict) and isinstance(exc.detail.get("quota"), dict):
                    cloud_err["quota"] = exc.detail["quota"]
                if is_quota:
                    cloud_err["agent_upgrade_hint"] = AGENT_UPGRADE_HINT
                report["cloud_error"] = cloud_err

    return report
