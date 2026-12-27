"""Comprehensive unit & integration tests for ReviewGate v0.3.0 macOS Notarization Audit."""

from __future__ import annotations

import asyncio
import json
import os
import plistlib
import shutil
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from reviewgate_collector import cli, environment_doctor as doc, macos_notarization as mac_mod, mcp_server

MACHO_MAGIC_64 = b"\xcf\xfa\xed\xfe" + b"\x00" * 60


def _cp(returncode: int = 0, stdout: bytes = b"", stderr: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


def _create_fake_electron_app(
    root: Path,
    *,
    include_sparkle: bool = False,
    sparkle_http: bool = False,
    missing_plist_keys: bool = False,
    camera_usage: bool = True,
) -> Path:
    app = root / "DemoElectron.app"
    contents = app / "Contents"
    macos = contents / "MacOS"
    fw = contents / "Frameworks"
    res = contents / "Resources"
    unpacked = res / "app.asar.unpacked" / "node_modules" / "better-sqlite3" / "build" / "Release"
    helper_app = fw / "DemoElectron Helper (Renderer).app"
    helper_macos = helper_app / "Contents" / "MacOS"

    for d in (macos, fw / "Electron Framework.framework", unpacked, helper_macos):
        d.mkdir(parents=True, exist_ok=True)

    plist_data = {
        "CFBundleExecutable": "DemoElectron",
        "CFBundleIdentifier": "com.example.demoelectron",
        "CFBundleShortVersionString": "1.2.3",
        "CFBundleVersion": "42",
        "LSMinimumSystemVersion": "13.0",
    }
    if missing_plist_keys:
        del plist_data["LSMinimumSystemVersion"]
    if camera_usage:
        plist_data["NSCameraUsageDescription"] = "Capture photos for document scanning."
    if include_sparkle:
        (fw / "Sparkle.framework").mkdir(parents=True, exist_ok=True)
        plist_data["SUFeedURL"] = "http://updates.example.com/appcast.xml" if sparkle_http else "https://updates.example.com/appcast.xml"
        if sparkle_http:
            plist_data["SUPublicDSAKeyFile"] = "dsa_pub.pem"
        else:
            # Valid 32-byte Ed25519 base64 key
            plist_data["SUPublicEDKey"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    (contents / "Info.plist").write_bytes(plistlib.dumps(plist_data))
    (res / "app.asar").write_bytes(b"ASAR")
    (macos / "DemoElectron").write_bytes(MACHO_MAGIC_64)
    (unpacked / "better_sqlite3.node").write_bytes(MACHO_MAGIC_64)
    (fw / "libcustom.dylib").write_bytes(MACHO_MAGIC_64)
    (helper_macos / "DemoElectron Helper (Renderer)").write_bytes(MACHO_MAGIC_64)
    return app


def test_scrub_codesign_identity_never_leaks_personal_cn_or_email():
    res = mac_mod.scrub_codesign_identity(
        [
            "Developer ID Application: Jane SecretPerson <jane.secret@private.example> (AB12CD34EF)",
            "Developer ID Certification Authority",
            "Apple Root CA",
        ],
        raw_team_id=None,
    )
    assert res == {
        "signing_authority_class": "Developer ID Application",
        "team_identifier": "AB12CD34EF",
    }
    serialized = json.dumps(res)
    for forbidden in ("Jane", "SecretPerson", "private.example", "@"):
        assert forbidden not in serialized


def test_electron_audit_catches_unsigned_node_jit_timestamp_get_task_allow_arch_and_sparkle(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    app = _create_fake_electron_app(tmp_path, include_sparkle=True, sparkle_http=True, camera_usage=False)

    notary_log = tmp_path / "notary.json"
    notary_log.write_text(
        json.dumps(
            {
                "status": "Invalid",
                "issues": [
                    {
                        "severity": "Error",
                        "path": "/Users/alice/build/DemoElectron.app/Contents/Resources/app.asar.unpacked/node_modules/better-sqlite3/build/Release/better_sqlite3.node",
                        "message": "The binary is not signed with a valid Developer ID certificate. Contact alice@secret.dev",
                        "docUrl": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution",
                        "architecture": "x86_64",
                    },
                    {
                        "severity": "Error",
                        "path": "DemoElectron.app/Contents/MacOS/DemoElectron",
                        "message": "The signature does not include a secure timestamp.",
                        "architecture": "arm64",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    main_ent_xml = plistlib.dumps(
        {
            "com.apple.security.get-task-allow": True,
            "com.apple.security.device.camera": True,
            "com.apple.security.app-sandbox": True,
        }
    )
    helper_ent_xml = plistlib.dumps({})

    observed_envs: list[dict[str, str]] = []
    observed_cmds: list[list[str]] = []

    def _fake_subproc(cmd, **kwargs):
        observed_cmds.append(list(cmd))
        observed_envs.append(dict(kwargs.get("env") or {}))
        bin_path = cmd[0]
        target = cmd[-1]

        if bin_path == doc.CODESIGN_BIN:
            if cmd[1] == "-dvv":
                if target.endswith("better_sqlite3.node"):
                    return _cp(1, stderr=b"better_sqlite3.node: code object is not signed at all\n")
                if target.endswith("libcustom.dylib"):
                    return _cp(
                        0,
                        stderr=(
                            b"Authority=Developer ID Application: ThirdParty Vendor (ZZ99YY88XX)\n"
                            b"TeamIdentifier=ZZ99YY88XX\n"
                            b"CodeDirectory v=20500 flags=0x10000(runtime)\n"
                            b"Timestamp=Dec 7, 2026 at 1:00:00 AM\n"
                        ),
                    )
                if "Helper" in target:
                    return _cp(
                        0,
                        stderr=(
                            b"Authority=Developer ID Application: Jane SecretOwner (AA11BB22CC)\n"
                            b"TeamIdentifier=AA11BB22CC\n"
                            b"CodeDirectory v=20500 flags=0x10000(runtime)\n"
                            b"Timestamp=Dec 7, 2026 at 1:00:00 AM\n"
                        ),
                    )
                # Main app & executable: Hardened Runtime present, NO secure timestamp (Timestamp=none)
                return _cp(
                    0,
                    stderr=(
                        b"Authority=Developer ID Application: Jane SecretOwner <jane@corp.example> (AA11BB22CC)\n"
                        b"TeamIdentifier=AA11BB22CC\n"
                        b"CodeDirectory v=20500 flags=0x10000(runtime)\n"
                        b"Timestamp=none\n"
                    ),
                )
            if cmd[1:3] == ["--verify", "--strict"]:
                assert "--deep" not in cmd
                return _cp(0)
            if cmd[1:4] == ["-d", "--entitlements", ":-"]:
                if "Helper" in target:
                    return _cp(0, stdout=helper_ent_xml)
                return _cp(0, stdout=main_ent_xml)

        if bin_path == doc.LIPO_BIN and cmd[1] == "-archs":
            if target.endswith("better_sqlite3.node"):
                return _cp(0, stdout=b"x86_64\n")
            return _cp(0, stdout=b"x86_64 arm64\n")

        if bin_path == doc.XCRUN_BIN and cmd[1:3] == ["stapler", "validate"]:
            return _cp(65, stderr=b"CloudKit query failed (not stapled)\n")

        if bin_path == doc.SPCTL_BIN and cmd[1] == "--assess":
            return _cp(3, stderr=b"rejected\n")

        raise AssertionError(f"Unexpected command: {cmd}")

    monkeypatch.setenv("CANARY_SECRET_MAC", "top-secret-canary-9988")
    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_fake_subproc),
    ):
        report = mac_mod.audit_macos_bundle(
            app,
            notarytool_log_path=notary_log,
            distribution_channel="developer_id",
            submit_to_cloud=False,
        )

    assert report["framework"] == "electron"
    assert report["overall_status"] == "BLOCKER"
    codes = {f["code"] for f in report["findings"]}
    assert "unsigned_nested_binary" in codes
    assert "mixed_team_identifier" in codes
    assert "missing_secure_timestamp" in codes
    assert "get_task_allow_enabled" in codes
    assert "electron_jit_entitlements_missing" in codes
    assert "library_validation_conflict" in codes
    assert "architecture_slice_mismatch" in codes
    assert "missing_usage_description_for_entitlement" in codes
    assert "sparkle_insecure_feed_url" in codes
    assert "sparkle_missing_eddsa_key" in codes
    assert "sparkle_sandbox_conflict" in codes
    assert "not_stapled" in codes
    assert "notary_non_developer_id" in codes
    assert "notary_timestamp" in codes

    # PII & secret scrubbing verification
    dumped = json.dumps(report)
    for forbidden in ("Jane SecretOwner", "jane@corp.example", "ThirdParty Vendor", "alice@secret.dev", "/Users/alice", "top-secret-canary-9988"):
        assert forbidden not in dumped

    # Verify minimal env & pinned binaries on every subprocess call
    assert all(env.get("PATH") == "/usr/bin:/bin:/usr/sbin:/sbin" for env in observed_envs)
    assert all("CANARY_SECRET_MAC" not in env for env in observed_envs)
    assert all(cmd[0].startswith("/usr/") for cmd in observed_cmds)


def test_mas_channel_checks_app_sandbox_and_authority(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    app = _create_fake_electron_app(tmp_path, include_sparkle=False, camera_usage=True)

    ent_xml = plistlib.dumps(
        {
            "com.apple.security.app-sandbox": False,
            "com.apple.security.cs.disable-library-validation": True,
        }
    )

    def _fake_subproc(cmd, **kwargs):
        if cmd[0] == doc.CODESIGN_BIN:
            if cmd[1] == "-dvv":
                return _cp(
                    0,
                    stderr=(
                        b"Authority=Developer ID Application: Example Corp (AA11BB22CC)\n"
                        b"TeamIdentifier=AA11BB22CC\n"
                        b"CodeDirectory v=20500 flags=0x10000(runtime)\n"
                        b"Timestamp=Dec 7, 2026 at 1:00:00 AM\n"
                    ),
                )
            if cmd[1:3] == ["--verify", "--strict"]:
                return _cp(0)
            if cmd[1:4] == ["-d", "--entitlements", ":-"]:
                return _cp(0, stdout=ent_xml)
        if cmd[0] == doc.LIPO_BIN:
            return _cp(0, stdout=b"arm64\n")
        return _cp(0)

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_fake_subproc),
    ):
        report = mac_mod.audit_macos_bundle(app, distribution_channel="mac_app_store")

    codes = {f["code"] for f in report["findings"]}
    assert "authority_mismatch" in codes
    assert "mas_app_sandbox_missing" in codes
    assert "mas_disable_library_validation_conflict" in codes


def test_path_traversal_escaping_symlink_fifo_and_zip_bomb_rejected_with_zero_subprocesses(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    subproc_called = False

    def _fail_if_called(*args, **kwargs):
        nonlocal subproc_called
        subproc_called = True
        raise AssertionError("subprocess must not run on unsafe input")

    with patch.object(mac_mod.subprocess, "run", side_effect=_fail_if_called):
        # 1) Path traversal '..'
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei1:
            mac_mod.audit_macos_bundle(f"{tmp_path}/../escape.app")
        assert ei1.value.error_code == "path_traversal_rejected"

        # 2) Escaping symlink inside `.app`
        app = _create_fake_electron_app(tmp_path)
        escape_link = app / "Contents" / "Resources" / "leak.txt"
        os.symlink("/etc/hosts", escape_link)
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei2:
            mac_mod.audit_macos_bundle(app)
        assert ei2.value.error_code == "symlink_escape_rejected"
        escape_link.unlink()

        # 3) FIFO special file inside `.app`
        fifo_path = app / "Contents" / "Resources" / "trap.fifo"
        os.mkfifo(fifo_path)
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei3:
            mac_mod.audit_macos_bundle(app)
        assert ei3.value.error_code == "unsafe_special_file_rejected"
        fifo_path.unlink()

        # 4) Zip traversal entry (`../evil`)
        bad_zip = tmp_path / "traversal.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../outside.txt", b"boom")
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei4:
            mac_mod.audit_macos_bundle(bad_zip)
        assert ei4.value.error_code == "path_traversal_rejected"

        # 5) Zip bomb compression ratio (> 200x over > 10MB)
        bomb_zip = tmp_path / "bomb.zip"
        with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("Demo.app/Contents/Resources/zeros.bin", b"\x00" * (12 * 1024 * 1024))
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei5:
            mac_mod.audit_macos_bundle(bomb_zip)
        assert ei5.value.error_code == "zip_bomb_rejected"

    assert subproc_called is False


def test_dmg_mount_always_detaches_in_finally_and_pkg_audit(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    dmg = tmp_path / "Installer.dmg"
    dmg.write_bytes(b"FAKE_DMG")
    detached_targets: list[str] = []
    attached_vols: list[Path] = []

    def _dmg_subproc(cmd, **kwargs):
        if cmd[0] == doc.XCRUN_BIN and cmd[1:3] == ["stapler", "validate"]:
            return _cp(0)
        if cmd[0] == doc.SPCTL_BIN and cmd[1] == "--assess":
            return _cp(0)
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "attach":
            mount_root = Path(cmd[cmd.index("-mountroot") + 1])
            vol1 = mount_root / "Vol1"
            vol2 = mount_root / "Vol2"
            vol1.mkdir(parents=True, exist_ok=True)
            vol2.mkdir(parents=True, exist_ok=True)
            attached_vols.extend([vol1, vol2])
            # Corrupt plist output AFTER OS mounted two partitions!
            return _cp(0, stdout=b"<not-valid-plist")
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "info":
            # Before attach or after detach: empty; after attach: report both owned partitions under mount_root
            if not attached_vols or "/dev/disk9" in detached_targets:
                return _cp(0, stdout=plistlib.dumps({"images": []}))
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "images": [
                            {
                                "image-path": str(dmg.resolve()),
                                "system-entities": [
                                    {"dev-entry": "/dev/disk9"},
                                    {"dev-entry": "/dev/disk9s1", "mount-point": str(attached_vols[0])},
                                    {"dev-entry": "/dev/disk9s2", "mount-point": str(attached_vols[1])},
                                ],
                            }
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "detach":
            target = cmd[2]
            if "-force" not in cmd:
                # Simulate busy normal detach -> must retry with -force!
                return _cp(16, stderr=b"resource busy")
            detached_targets.append(target)
            return _cp(0)
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_dmg_subproc),
    ):
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei:
            mac_mod.audit_macos_bundle(dmg)
        assert ei.value.error_code == "app_bundle_not_found_in_dmg"
    assert "/dev/disk9" in detached_targets

    # `.pkg` audit with scrubbed Developer ID Installer
    pkg = tmp_path / "Release.pkg"
    pkg.write_bytes(b"FAKE_PKG")

    def _pkg_subproc(cmd, **kwargs):
        if cmd[0] == doc.PKGUTIL_BIN:
            return _cp(
                0,
                stdout=(
                    b"Package \"Release.pkg\":\n"
                    b"   Status: signed by a developer certificate issued by Apple for distribution\n"
                    b"   Signed with a trusted timestamp on: 2026-12-07 01:00:00 +0000\n"
                    b"   Certificate Chain:\n"
                    b"    1. Developer ID Installer: Secret Founder Name (TT11223344)\n"
                ),
            )
        if cmd[0] == doc.XCRUN_BIN:
            return _cp(0)
        if cmd[0] == doc.SPCTL_BIN:
            return _cp(0)
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_pkg_subproc),
    ):
        pkg_report = mac_mod.audit_macos_bundle(pkg)

    assert pkg_report["bundle_kind"] == "pkg"
    assert pkg_report["overall_status"] == "PASS"
    assert pkg_report["signing"]["signing_authority_class"] == "Developer ID Installer"
    assert pkg_report["signing"]["team_identifier"] == "TT11223344"
    assert "Secret Founder Name" not in json.dumps(pkg_report)


def test_r1_high1_notary_log_nofollow_bounded_read_curated_output_entitlement_allowlist_and_inside_out_order(
    tmp_path: Path, monkeypatch
):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    app = _create_fake_electron_app(tmp_path, include_sparkle=True, sparkle_http=False, camera_usage=True)

    # 1) Symlink leaf rejected fail-closed
    real_log = tmp_path / "real_notary.json"
    real_log.write_text(json.dumps({"status": "Accepted", "issues": []}), encoding="utf-8")
    link_log = tmp_path / "link_notary.json"
    os.symlink(real_log, link_log)
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_link:
        mac_mod.parse_notarytool_log(link_log)
    assert ei_link.value.error_code == "notary_log_invalid_file"

    # 2) Symlinked parent directory rejected fail-closed
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir()
    (real_dir / "log.json").write_text(json.dumps({"status": "Accepted", "issues": []}), encoding="utf-8")
    link_dir = tmp_path / "link_dir"
    os.symlink(real_dir, link_dir)
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_parent:
        mac_mod.parse_notarytool_log(link_dir / "log.json")
    assert ei_parent.value.error_code == "notary_log_invalid_file"

    # 3) Bounded read rejects oversized file on fd directly
    big_log = tmp_path / "big_notary.json"
    big_log.write_bytes(b"{" + b" " * 512 + b"}")
    monkeypatch.setattr(mac_mod, "MAX_NOTARY_LOG_BYTES", 128)
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_big:
        mac_mod.parse_notarytool_log(big_log)
    assert ei_big.value.error_code == "notary_log_too_large"
    monkeypatch.setattr(mac_mod, "MAX_NOTARY_LOG_BYTES", 5 * 1024 * 1024)

    # 4) Curated output scrubs arbitrary status, raw free-form message, non-Apple docUrl, and private absolute paths
    pii_log = tmp_path / "pii_notary.json"
    pii_log.write_text(
        json.dumps(
            {
                "status": "CustomSecretStatusToken",
                "issues": [
                    {
                        "severity": "Error",
                        "path": "/opt/private_corp/SecretClient/DemoElectron.app/Contents/MacOS/DemoElectron",
                        "message": "Client SecretName (bob@private.co): Hardened Runtime is not enabled for executable.",
                        "docUrl": "https://evil.attacker.example/exfil?token=123",
                        "architecture": "arm64",
                    },
                    {
                        "severity": "Error",
                        "path": "/etc/passwd",
                        "message": "The signature does not include a secure timestamp for InternalProjectZ.",
                        "docUrl": "https://developer.apple.com/documentation/security/notarizing_macos_software_before_distribution",
                        "architecture": "x86_64",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    parsed_log = mac_mod.parse_notarytool_log(pii_log, framework="electron")
    assert parsed_log["status"] == "Unknown"
    assert parsed_log["translated_issues"][0]["issue_code"] == "notary_hardened_runtime"
    assert parsed_log["translated_issues"][0]["archive_path"] == "DemoElectron.app/Contents/MacOS/DemoElectron"
    assert parsed_log["translated_issues"][0]["doc_url"] == mac_mod._NOTARY_ISSUE_CURATED_DOC_URLS["notary_hardened_runtime"]
    assert parsed_log["translated_issues"][1]["archive_path"] is None
    assert parsed_log["translated_issues"][1]["doc_url"] == mac_mod._NOTARY_ISSUE_CURATED_DOC_URLS["notary_timestamp"]
    dumped_log = json.dumps(parsed_log)
    for forbidden in ("CustomSecretStatusToken", "SecretName", "bob@private.co", "private_corp", "evil.attacker.example", "InternalProjectZ", "/etc/passwd"):
        assert forbidden not in dumped_log

    # 5) Entitlement allowlist + true inside-out codesign inspection order + strict Sparkle validation
    ent_with_custom = plistlib.dumps(
        {
            "com.apple.security.cs.allow-jit": True,
            "com.apple.security.cs.allow-unsigned-executable-memory": True,
            "com.secret-client.internal-feature-flag": True,
        }
    )
    dvv_order: list[str] = []

    def _order_subproc(cmd, **kwargs):
        if cmd[0] == doc.CODESIGN_BIN:
            if cmd[1] == "-dvv":
                dvv_order.append(cmd[-1])
                return _cp(
                    0,
                    stderr=(
                        b"Authority=Developer ID Application: Safe Org (AA11BB22CC)\n"
                        b"TeamIdentifier=AA11BB22CC\n"
                        b"CodeDirectory v=20500 flags=0x10000(runtime)\n"
                        b"Timestamp=Dec 7, 2026 at 1:00:00 AM\n"
                    ),
                )
            if cmd[1:3] == ["--verify", "--strict"]:
                return _cp(0)
            if cmd[1:4] == ["-d", "--entitlements", ":-"]:
                return _cp(0, stdout=ent_with_custom)
        if cmd[0] == doc.LIPO_BIN:
            return _cp(0, stdout=b"arm64 x86_64\n")
        return _cp(0)

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_order_subproc),
    ):
        rep = mac_mod.audit_macos_bundle(app)

    # Outer .app MUST be inspected LAST (true inside-out order)
    assert dvv_order[-1] == str(app.resolve())
    assert len(dvv_order) > 1
    # Custom entitlement key MUST NOT leak; counted in unlisted_entitlement_count
    assert "com.secret-client.internal-feature-flag" not in json.dumps(rep)
    assert rep["entitlements"]["unlisted_entitlement_count"] == 1
    assert rep["sparkle"]["has_https_feed_url"] is True
    assert rep["sparkle"]["has_valid_eddsa_public_key"] is True

    # Malformed Sparkle URL (credentials in URL) and short EdDSA key must be flagged
    assert mac_mod._validate_sparkle_feed_url("https://user:pass@updates.example.com/feed.xml") is False
    assert mac_mod._validate_sparkle_eddsa_key("c2hvcnQ=") is False


def test_r1_high5_dmg_whole_mount_symlink_rejected_and_still_detaches(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    dmg = tmp_path / "EvilMount.dmg"
    dmg.write_bytes(b"FAKE_DMG")
    detached: list[str] = []

    def _subproc(cmd, **kwargs):
        if cmd[0] in (doc.XCRUN_BIN, doc.SPCTL_BIN):
            return _cp(0)
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "attach":
            mount_root = Path(cmd[cmd.index("-mountroot") + 1])
            vol = mount_root / "MountVol"
            vol.mkdir(parents=True, exist_ok=True)
            _create_fake_electron_app(vol)
            # Escaping symlink OUTSIDE the .app on the mounted DMG volume!
            os.symlink("/etc/hosts", vol / "outside_escape_link")
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "system-entities": [
                            {"dev-entry": "/dev/disk12"},
                            {"dev-entry": "/dev/disk12s1", "mount-point": str(vol)},
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "info":
            if "/dev/disk12" in detached:
                return _cp(0, stdout=plistlib.dumps({"images": []}))
            return _cp(0, stdout=plistlib.dumps({"images": []}))
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "detach":
            detached.append(cmd[2])
            return _cp(0)
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_subproc),
    ):
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei:
            mac_mod.audit_macos_bundle(dmg)
        assert ei.value.error_code == "symlink_escape_rejected"
    assert "/dev/disk12" in detached


def test_r1_medium9_corrupt_zip_member_emits_curated_cli_json(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    corrupt_zip = tmp_path / "corrupt_member.zip"
    with zipfile.ZipFile(corrupt_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Demo.app/Contents/Info.plist", b"<plist>hello world</plist>" * 20)

    # Corrupt compressed bytes inside the zip member so zf.open()/read() raises BadZipFile/zlib.error
    raw = bytearray(corrupt_zip.read_bytes())
    raw[60] ^= 0xFF
    raw[61] ^= 0xFF
    corrupt_zip.write_bytes(bytes(raw))

    rc = cli.main(["check-mac", str(corrupt_zip), "--json"])
    assert rc == 1
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["status"] == "error"
    assert parsed["error"] == "archive_corrupt"
    assert "Traceback" not in out


def test_fastmcp_strict_wire_types_reject_coerced_bool_and_invalid_channel():
    async def _run():
        # Malformed StrictBool ("true" string instead of bool) must fail at FastMCP Pydantic boundary
        with pytest.raises(Exception):
            await mcp_server.mcp.call_tool(
                "macos_notarization_audit",
                {"bundle_path": "/tmp/fake.app", "submit_to_cloud": "true"},
            )
        # Invalid distribution_channel enum must fail at FastMCP Pydantic boundary
        with pytest.raises(Exception):
            await mcp_server.mcp.call_tool(
                "macos_notarization_audit",
                {"bundle_path": "/tmp/fake.app", "distribution_channel": "enterprise_invalid"},
            )

    with patch.object(mac_mod.subprocess, "run", side_effect=AssertionError("0 subprocesses expected")):
        asyncio.run(_run())


def test_cli_check_mac_json_and_non_utf8_subprocess_safety(tmp_path: Path, monkeypatch, capsys):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    app = _create_fake_electron_app(tmp_path)

    def _non_utf8_subproc(cmd, **kwargs):
        if cmd[0] == doc.CODESIGN_BIN:
            return _cp(0, stdout=b"\xff\xfe\xfa", stderr=b"\xff\xfe\xfa")
        return _cp(1, stdout=b"\xff\xfe", stderr=b"\xff\xfe")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_non_utf8_subproc),
    ):
        rc = cli.main(["check-mac", str(app), "--json"])

    assert rc == 2
    out = capsys.readouterr().out
    parsed = json.loads(out)
    assert parsed["overall_status"] == "BLOCKER"
    assert "UnicodeDecodeError" not in out
    assert "Traceback" not in out


def test_environment_doctor_exposes_macos_signing_tools_non_blocking(monkeypatch):
    monkeypatch.setattr(doc.sys, "platform", "linux")
    rep = doc.inspect_environment()
    assert rep["ready_for_live_simulator_audit"] is False
    assert rep["macos_signing_tools"] == {
        "codesign": False,
        "spctl": False,
        "notarytool": False,
        "stapler": False,
    }


def test_r2_high1_dirfd_nonblocking_fifo_and_curated_static_doc_urls(tmp_path: Path):
    import time

    # 1) Unread FIFO must fail immediately via O_NONBLOCK + fstat without blocking
    fifo = tmp_path / "trap_notary.fifo"
    os.mkfifo(fifo)
    t0 = time.monotonic()
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_fifo:
        mac_mod.parse_notarytool_log(fifo)
    elapsed = time.monotonic() - t0
    assert ei_fifo.value.error_code == "notary_log_invalid_file"
    assert elapsed < 1.0

    # Same shared reader protects CLI `rescue --file` from blocking on a FIFO
    t1 = time.monotonic()
    with pytest.raises(Exception) as ei_cli:
        cli._read_rejection_text_file(str(fifo))
    assert (time.monotonic() - t1) < 1.0
    assert getattr(ei_cli.value, "error_code", "") == "invalid_file"

    # 2) Untrusted Apple-host docUrl with port, query, fragment, and path is ignored in favor of exact curated URL
    log = tmp_path / "url_poison.json"
    log.write_text(
        json.dumps(
            {
                "status": "Invalid",
                "issues": [
                    {
                        "severity": "Error",
                        "path": "Demo.app/Contents/MacOS/Demo",
                        "message": "The binary is not signed with a valid Developer ID certificate.",
                        "docUrl": "https://developer.apple.com:8443/evil/redirect?token=LEAK#phish",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    parsed = mac_mod.parse_notarytool_log(log)
    doc_url = parsed["translated_issues"][0]["doc_url"]
    assert doc_url == mac_mod._NOTARY_ISSUE_CURATED_DOC_URLS["notary_non_developer_id"]
    assert ":8443" not in doc_url
    assert "token=LEAK" not in doc_url
    assert "phish" not in doc_url


def test_r2_high5_dmg_preserves_unowned_mounts_and_fails_explicitly_on_stuck_detach(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    dmg = tmp_path / "Shared.dmg"
    dmg.write_bytes(b"FAKE_DMG")
    preexisting_vol = tmp_path / "preexisting_vol"
    preexisting_vol.mkdir()
    concurrent_vol = tmp_path / "concurrent_other_vol"
    concurrent_vol.mkdir()

    # Scenario A: Pre-existing mount (/dev/disk8) AND concurrent mount (/dev/disk13) of the SAME DMG
    # must NEVER be detached; ONLY our newly-attached owned mount (/dev/disk12) is detached!
    detached_a: list[str] = []
    owned_vol_a: list[Path] = []

    def _subproc_preserve(cmd, **kwargs):
        if cmd[0] in (doc.XCRUN_BIN, doc.SPCTL_BIN):
            return _cp(0)
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "attach":
            mount_root = Path(cmd[cmd.index("-mountroot") + 1])
            vol = mount_root / "OwnedApp"
            vol.mkdir(parents=True, exist_ok=True)
            owned_vol_a.append(vol)
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "system-entities": [
                            {"dev-entry": "/dev/disk12"},
                            {"dev-entry": "/dev/disk12s1", "mount-point": str(vol)},
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "info":
            imgs = [
                {
                    "image-path": str(dmg.resolve()),
                    "system-entities": [
                        {"dev-entry": "/dev/disk8"},
                        {"dev-entry": "/dev/disk8s1", "mount-point": str(preexisting_vol.resolve())},
                    ],
                }
            ]
            if owned_vol_a:
                # Concurrent mount of same image outside our mount_root
                imgs.append(
                    {
                        "image-path": str(dmg.resolve()),
                        "system-entities": [
                            {"dev-entry": "/dev/disk13"},
                            {"dev-entry": "/dev/disk13s1", "mount-point": str(concurrent_vol.resolve())},
                        ],
                    }
                )
                if "/dev/disk12" not in detached_a:
                    imgs.append(
                        {
                            "image-path": str(dmg.resolve()),
                            "system-entities": [
                                {"dev-entry": "/dev/disk12"},
                                {"dev-entry": "/dev/disk12s1", "mount-point": str(owned_vol_a[0].resolve())},
                            ],
                        }
                    )
            return _cp(0, stdout=plistlib.dumps({"images": imgs}))
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "detach":
            detached_a.append(cmd[2])
            return _cp(0)
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_subproc_preserve),
    ):
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_a:
            mac_mod.audit_macos_bundle(dmg)
        assert ei_a.value.error_code == "app_bundle_not_found_in_dmg"

    assert "/dev/disk12" in detached_a
    assert "/dev/disk8" not in detached_a
    assert "/dev/disk13" not in detached_a

    # Scenario B: Owned volume fails to detach (even with -force) -> MUST raise dmg_detach_failed and preserve mount_root!
    captured_mount_root: list[Path] = []

    def _subproc_stuck(cmd, **kwargs):
        if cmd[0] in (doc.XCRUN_BIN, doc.SPCTL_BIN):
            return _cp(0)
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "attach":
            mount_root = Path(cmd[cmd.index("-mountroot") + 1])
            captured_mount_root.append(mount_root)
            vol = mount_root / "StuckVol"
            vol.mkdir(parents=True, exist_ok=True)
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "system-entities": [
                            {"dev-entry": "/dev/disk15"},
                            {"dev-entry": "/dev/disk15s1", "mount-point": str(vol)},
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "info":
            if not captured_mount_root:
                return _cp(0, stdout=plistlib.dumps({"images": []}))
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "images": [
                            {
                                "image-path": str(dmg.resolve()),
                                "system-entities": [
                                    {"dev-entry": "/dev/disk15"},
                                    {"dev-entry": "/dev/disk15s1", "mount-point": str((captured_mount_root[0] / "StuckVol").resolve())},
                                ],
                            }
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "detach":
            return _cp(16, stderr=b"resource busy forever")
        if cmd[0] == doc.DISKUTIL_BIN and cmd[1] == "unmount":
            return _cp(1, stderr=b"volume busy forever")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_subproc_stuck),
    ):
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_b:
            mac_mod.audit_macos_bundle(dmg)
        assert ei_b.value.error_code == "dmg_detach_failed"
        assert ei_b.value.status_code == 500
    assert captured_mount_root and captured_mount_root[0].exists()
    shutil.rmtree(captured_mount_root[0])

    # Scenario C: Pre-attach hdiutil info fails -> fails closed with dmg_precheck_failed before calling attach
    def _subproc_precheck_fail(cmd, **kwargs):
        if cmd[0] in (doc.XCRUN_BIN, doc.SPCTL_BIN):
            return _cp(0)
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "info":
            return _cp(1, stderr=b"hdiutil error")
        raise AssertionError(f"Should not run {cmd} after precheck failure")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_subproc_precheck_fail),
    ):
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_c:
            mac_mod.audit_macos_bundle(dmg)
        assert ei_c.value.error_code == "dmg_precheck_failed"


def test_r3_high5_dmg_ignores_concurrent_unmounted_device_and_rechecks_before_whole_disk_detach(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(mac_mod.sys, "platform", "darwin")
    dmg = tmp_path / "Concurrent.dmg"
    dmg.write_bytes(b"FAKE_DMG")

    # Scenario A: Concurrent process is mid-attach for the exact same DMG path (/dev/disk20, currently unmounted).
    # Cleanup MUST NOT claim or detach /dev/disk20; it detaches ONLY our owned /dev/disk12!
    detached_a: list[str] = []
    owned_vol_a: list[Path] = []

    def _subproc_concurrent_unmounted(cmd, **kwargs):
        if cmd[0] in (doc.XCRUN_BIN, doc.SPCTL_BIN):
            return _cp(0)
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "attach":
            mount_root = Path(cmd[cmd.index("-mountroot") + 1])
            vol = mount_root / "OwnedVol"
            vol.mkdir(parents=True, exist_ok=True)
            owned_vol_a.append(vol)
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "system-entities": [
                            {"dev-entry": "/dev/disk12"},
                            {"dev-entry": "/dev/disk12s1", "mount-point": str(vol)},
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "info":
            if not owned_vol_a:
                return _cp(0, stdout=plistlib.dumps({"images": []}))
            imgs = [
                # Concurrent unmounted device for the exact same image-path (NOT in our attach plist, NOT in mount_root!)
                {
                    "image-path": str(dmg.resolve()),
                    "system-entities": [
                        {"dev-entry": "/dev/disk20"},
                        {"dev-entry": "/dev/disk20s1"},
                    ],
                }
            ]
            if "/dev/disk12" not in detached_a:
                imgs.append(
                    {
                        "image-path": str(dmg.resolve()),
                        "system-entities": [
                            {"dev-entry": "/dev/disk12"},
                            {"dev-entry": "/dev/disk12s1", "mount-point": str(owned_vol_a[0].resolve())},
                        ],
                    }
                )
            return _cp(0, stdout=plistlib.dumps({"images": imgs}))
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "detach":
            detached_a.append(cmd[2])
            return _cp(0)
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_subproc_concurrent_unmounted),
    ):
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_a:
            mac_mod.audit_macos_bundle(dmg)
        assert ei_a.value.error_code == "app_bundle_not_found_in_dmg"

    assert "/dev/disk12" in detached_a
    assert "/dev/disk20" not in detached_a

    # Scenario B: Pre-detach recheck sees an outside mount on plist-reported /dev/disk25 -> MUST invoke
    # ZERO `hdiutil detach` calls (neither whole-disk nor mount-point!) and unmount ONLY the owned
    # mount-point strictly inside our private mount_root via volume-only `/usr/sbin/diskutil unmount`!
    outside_mp = tmp_path / "external_mount_on_same_disk"
    outside_mp.mkdir()
    hdiutil_detaches_b: list[list[str]] = []
    diskutil_unmounts_b: list[list[str]] = []
    owned_vol_b: list[Path] = []

    def _subproc_outside_appeared(cmd, **kwargs):
        if cmd[0] in (doc.XCRUN_BIN, doc.SPCTL_BIN):
            return _cp(0)
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "attach":
            mount_root = Path(cmd[cmd.index("-mountroot") + 1])
            vol = mount_root / "OwnedPartition"
            vol.mkdir(parents=True, exist_ok=True)
            owned_vol_b.append(vol)
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "system-entities": [
                            {"dev-entry": "/dev/disk25"},
                            {"dev-entry": "/dev/disk25s1", "mount-point": str(vol)},
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "info":
            if not owned_vol_b:
                return _cp(0, stdout=plistlib.dumps({"images": []}))
            owned_mp_str = str(owned_vol_b[0].resolve())
            entities = [
                {"dev-entry": "/dev/disk25"},
                {"dev-entry": "/dev/disk25s2", "mount-point": str(outside_mp.resolve())},
            ]
            if not any(owned_mp_str in call for call in diskutil_unmounts_b):
                entities.append({"dev-entry": "/dev/disk25s1", "mount-point": owned_mp_str})
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "images": [
                            {
                                "image-path": str(dmg.resolve()),
                                "system-entities": entities,
                            }
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "detach":
            hdiutil_detaches_b.append(list(cmd))
            return _cp(0)
        if cmd[0] == doc.DISKUTIL_BIN and cmd[1] == "unmount":
            diskutil_unmounts_b.append(list(cmd))
            return _cp(0)
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_subproc_outside_appeared),
    ):
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_b:
            mac_mod.audit_macos_bundle(dmg)
        assert ei_b.value.error_code == "app_bundle_not_found_in_dmg"

    assert hdiutil_detaches_b == []  # ZERO hdiutil detach calls on shared image!
    assert len(diskutil_unmounts_b) == 1
    assert diskutil_unmounts_b[0] == [doc.DISKUTIL_BIN, "unmount", str(owned_vol_b[0].resolve())]

    # Scenario C (R4 High 5): Outside mount appears AFTER normal `hdiutil detach` returns busy (rc=16),
    # right BEFORE `-force` retry -> fresh pre-force recheck MUST suppress `hdiutil detach -force`
    # and switch to volume-only `/usr/sbin/diskutil unmount` on our owned mount_root volume!
    outside_mp_c = tmp_path / "appeared_before_force"
    outside_mp_c.mkdir()
    hdiutil_detaches_c: list[list[str]] = []
    diskutil_unmounts_c: list[list[str]] = []
    owned_vol_c: list[Path] = []
    normal_detach_attempted = False

    def _subproc_pre_force_outside(cmd, **kwargs):
        nonlocal normal_detach_attempted
        if cmd[0] in (doc.XCRUN_BIN, doc.SPCTL_BIN):
            return _cp(0)
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "attach":
            mount_root = Path(cmd[cmd.index("-mountroot") + 1])
            vol = mount_root / "BusyVol"
            vol.mkdir(parents=True, exist_ok=True)
            owned_vol_c.append(vol)
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "system-entities": [
                            {"dev-entry": "/dev/disk26"},
                            {"dev-entry": "/dev/disk26s1", "mount-point": str(vol)},
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "info":
            if not owned_vol_c:
                return _cp(0, stdout=plistlib.dumps({"images": []}))
            owned_mp_str = str(owned_vol_c[0].resolve())
            entities = [{"dev-entry": "/dev/disk26"}]
            if normal_detach_attempted:
                # Outside mount appeared right after normal detach failed, BEFORE -force retry!
                entities.append({"dev-entry": "/dev/disk26s2", "mount-point": str(outside_mp_c.resolve())})
            if not any(owned_mp_str in call for call in diskutil_unmounts_c):
                entities.append({"dev-entry": "/dev/disk26s1", "mount-point": owned_mp_str})
            return _cp(
                0,
                stdout=plistlib.dumps(
                    {
                        "images": [
                            {
                                "image-path": str(dmg.resolve()),
                                "system-entities": entities,
                            }
                        ]
                    }
                ),
            )
        if cmd[0] == doc.HDIUTIL_BIN and cmd[1] == "detach":
            hdiutil_detaches_c.append(list(cmd))
            if "-force" not in cmd:
                normal_detach_attempted = True
                return _cp(16, stderr=b"resource busy")
            raise AssertionError("hdiutil detach -force MUST NOT run after outside mount appeared!")
        if cmd[0] == doc.DISKUTIL_BIN and cmd[1] == "unmount":
            diskutil_unmounts_c.append(list(cmd))
            return _cp(0)
        raise AssertionError(f"Unexpected cmd: {cmd}")

    with (
        patch.object(mac_mod, "_is_trusted_system_executable", return_value=True),
        patch.object(mac_mod, "resolve_xcode_status", return_value={"developer_dir": None}),
        patch.object(mac_mod.subprocess, "run", side_effect=_subproc_pre_force_outside),
    ):
        with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_c:
            mac_mod.audit_macos_bundle(dmg)
        assert ei_c.value.error_code == "app_bundle_not_found_in_dmg"

    assert hdiutil_detaches_c == [[doc.HDIUTIL_BIN, "detach", "/dev/disk26"]]  # Normal attempt only; ZERO -force!
    assert diskutil_unmounts_c == [[doc.DISKUTIL_BIN, "unmount", str(owned_vol_c[0].resolve())]]


def test_dmg_root_applications_symlink_allowed_while_bad_symlinks_rejected(tmp_path: Path):
    """Standard drag-install `Applications -> /Applications` at a mounted .dmg root is allowed,
    while escaping symlinks inside `.app` or pointing anywhere else are strictly rejected."""
    dmg_root = tmp_path / "dmg_vol"
    app = dmg_root / "Good.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    (app / "Contents" / "MacOS" / "Good").write_bytes(b"\xcf\xfa\xed\xfe" + b"\x00" * 64)
    os.symlink("/Applications", dmg_root / "Applications")

    # 1) Allowed at DMG root when allow_dmg_applications_symlink=True
    mac_mod._validate_bundle_tree_safety(dmg_root, allow_dmg_applications_symlink=True)

    # 2) Disallowed when validating a plain .app bundle directly (default False)
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_default:
        mac_mod._validate_bundle_tree_safety(dmg_root)
    assert ei_default.value.error_code == "symlink_escape_rejected"

    # 3) Disallowed if `Applications -> /Applications` is placed INSIDE `.app`
    os.symlink("/Applications", app / "Applications")
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_inside_app:
        mac_mod._validate_bundle_tree_safety(app)
    assert ei_inside_app.value.error_code == "symlink_escape_rejected"
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_nested_dmg:
        mac_mod._validate_bundle_tree_safety(dmg_root, allow_dmg_applications_symlink=True)
    assert ei_nested_dmg.value.error_code == "symlink_escape_rejected"
    (app / "Applications").unlink()

    # 4) Disallowed if root symlink points anywhere outside /Applications (e.g. /etc/passwd)
    os.symlink("/etc/passwd", dmg_root / "EscapeLink")
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_bad_target:
        mac_mod._validate_bundle_tree_safety(dmg_root, allow_dmg_applications_symlink=True)
    assert ei_bad_target.value.error_code == "symlink_escape_rejected"
    (dmg_root / "EscapeLink").unlink()

    # 5) Disallowed if `Applications` symlink itself points to /etc
    (dmg_root / "Applications").unlink()
    os.symlink("/etc", dmg_root / "Applications")
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei_apps_etc:
        mac_mod._validate_bundle_tree_safety(dmg_root, allow_dmg_applications_symlink=True)
    assert ei_apps_etc.value.error_code == "symlink_escape_rejected"


@pytest.mark.skipif(os.uname().sysname != "Darwin", reason="Real hdiutil .dmg test requires macOS")
def test_real_hdiutil_dmg_with_applications_symlink_and_escape_rejection(tmp_path: Path):
    """End-to-end real macOS hdiutil .dmg test: drag-install `Applications -> /Applications` passes,
    while a .dmg containing an `/etc/passwd` symlink fails closed with `symlink_escape_rejected`."""
    import plistlib as _plistlib
    import subprocess as _subprocess

    # Build a minimal signed .app inside staging dir + standard `Applications -> /Applications` symlink
    good_stage = tmp_path / "good_dmg_stage"
    app = good_stage / "DemoMac.app"
    (app / "Contents" / "MacOS").mkdir(parents=True)
    (app / "Contents" / "Info.plist").write_bytes(
        _plistlib.dumps(
            {
                "CFBundleExecutable": "DemoMac",
                "CFBundleIdentifier": "dev.hendrix.reviewgate.demomac",
                "CFBundleName": "DemoMac",
                "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": "1.0",
                "CFBundleVersion": "1",
            }
        )
    )
    # Copy tiny signed Mach-O binary (/usr/bin/true) as executable and ad-hoc sign the bundle
    (app / "Contents" / "MacOS" / "DemoMac").write_bytes(Path("/usr/bin/true").read_bytes())
    os.chmod(app / "Contents" / "MacOS" / "DemoMac", 0o755)
    _subprocess.run(["/usr/bin/codesign", "--force", "--sign", "-", str(app)], check=True)
    os.symlink("/Applications", good_stage / "Applications")

    good_dmg = tmp_path / "DemoMac.dmg"
    _subprocess.run(
        ["/usr/bin/hdiutil", "create", "-volname", "DemoMac", "-srcfolder", str(good_stage), "-ov", "-format", "UDZO", str(good_dmg)],
        check=True,
        stdout=_subprocess.DEVNULL,
        stderr=_subprocess.DEVNULL,
    )

    report = mac_mod.audit_macos_bundle(good_dmg, distribution_channel="developer_id")
    assert report["bundle_kind"] == "dmg"
    assert report["bundle_name"] == "DemoMac.dmg"
    assert report["app_name"] == "DemoMac.app"
    assert report["bundle_id"] == "dev.hendrix.reviewgate.demomac"

    # Now build a malicious .dmg with a symlink to /etc/passwd -> MUST fail closed with symlink_escape_rejected
    bad_stage = tmp_path / "bad_dmg_stage"
    bad_stage.mkdir()
    os.symlink("/etc/passwd", bad_stage / "leak")
    bad_dmg = tmp_path / "BadDemo.dmg"
    _subprocess.run(
        ["/usr/bin/hdiutil", "create", "-volname", "BadDemo", "-srcfolder", str(bad_stage), "-ov", "-format", "UDZO", str(bad_dmg)],
        check=True,
        stdout=_subprocess.DEVNULL,
        stderr=_subprocess.DEVNULL,
    )
    with pytest.raises(mac_mod.MacOSBundleSecurityError) as ei:
        mac_mod.audit_macos_bundle(bad_dmg, distribution_channel="developer_id")
    assert ei.value.error_code == "symlink_escape_rejected"
