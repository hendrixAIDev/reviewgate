"""Unit tests for MCP server tools and CLI `.app` bundle validation."""

import json
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from reviewgate_collector.mcp_server import get_saved_audit, live_simulator_audit, static_manifest_audit
from reviewgate_collector.simulator_runner import validate_app_bundle


def test_validate_app_bundle_rejects_raw_source_directory(tmp_path: Path):
    src_dir = tmp_path / "MyRawGitRepo"
    src_dir.mkdir()
    (src_dir / "App.swift").write_text("import SwiftUI\n")

    with pytest.raises(ValueError, match=r"\.app"):
        validate_app_bundle(src_dir)


def test_mcp_static_manifest_audit_and_get_saved_audit(tmp_path: Path):
    app_dir = tmp_path / "Demo.app"
    app_dir.mkdir()
    import plistlib

    with open(app_dir / "Info.plist", "wb") as f:
        plistlib.dump({"CFBundleIdentifier": "com.example.demo", "CFBundleExecutable": "Demo", "UIDeviceFamily": [1, 2]}, f)

    raw = static_manifest_audit(str(app_dir))
    data = json.loads(raw)
    assert data["info_plist"]["bundle_id"] == "com.example.demo"
    assert data["info_plist"]["supports_ipad_native"] is True

    missing = json.loads(get_saved_audit("NoSuchApp", output_dir=str(tmp_path)))
    assert "error" in missing


def test_mcp_live_simulator_audit_delegates_cleanly(tmp_path: Path):
    fake_report = {
        "app_name": "Demo",
        "bundle_id": "com.example.demo",
        "elapsed_sec": 12.3,
        "artifact_dir": str(tmp_path),
        "visual_matrix": {
            "contact_sheet": str(tmp_path / "contact_sheet.png"),
            "exploration": {"discovered_screens": []},
        },
        "mitm_privacy": {
            "undeclared_tracker_hosts": [],
            "observed_content_domains": ["api.example.com"],
        },
        "static_manifest": {"summary_findings": []},
        "verdict": {"overall_status": "PASS", "hard_rejection_risks": [], "quality_warnings": []},
    }
    with patch("reviewgate_collector.mcp_server.run_bundle_audit", return_value=fake_report) as mock_run:
        raw = live_simulator_audit(
            app_bundle_path="/tmp/Demo.app",
            api_url="http://127.0.0.1:8787",
            explore_tabs=True,
            mitm_seconds=10,
        )
        mock_run.assert_called_once()
        out = json.loads(raw)
        assert out["bundle_id"] == "com.example.demo"
        assert out["verdict"]["overall_status"] == "PASS"


def test_vault_symlink_rejection_and_permissions(tmp_path: Path):
    from reviewgate_collector import billing_client

    # 1) Symlinked vault directory -> PermissionError
    real_target = tmp_path / "real_dir"
    real_target.mkdir()
    sym_dir = tmp_path / "sym_dir"
    sym_dir.symlink_to(real_target)
    with pytest.raises(PermissionError):
        billing_client.read_vault(sym_dir / "credentials.json")

    # 2) Symlinked credentials.json -> PermissionError
    vdir = tmp_path / "vault2"
    vdir.mkdir(mode=0o700)
    secret_target = tmp_path / "other.json"
    secret_target.write_text('{"active_api_key": "rg_paid_abc"}')
    sym_cred = vdir / "credentials.json"
    sym_cred.symlink_to(secret_target)
    with pytest.raises(PermissionError):
        billing_client.read_vault(sym_cred)

    # 3) Symlinked credentials.lock -> PermissionError
    vdir3 = tmp_path / "vault3"
    vdir3.mkdir(mode=0o700)
    (vdir3 / "credentials.lock").symlink_to(secret_target)
    with pytest.raises(PermissionError):
        billing_client.read_vault(vdir3 / "credentials.json")


def test_mcp_live_simulator_audit_privacy_local_only_and_402_hint(tmp_path: Path, monkeypatch):
    from reviewgate_collector import billing_client

    cred_path = tmp_path / "vault" / "credentials.json"
    with billing_client._vault_lock(cred_path) as (dir_fd, cred_name):
        billing_client._write_vault_unlocked(
            dir_fd,
            cred_name,
            {
                "version": 1,
                "active_api_key": "rg_pro_secret_live_key_1234567890",
                "tier": "indie_pro",
                "api_url": "https://reviewgate-verdict-api.hendrix-ai-dev.workers.dev",
                "activated_at": 1700000000,
                "pending_checkouts": [],
            },
        )
    monkeypatch.setenv("REVIEWGATE_CREDENTIALS_PATH", str(cred_path))
    monkeypatch.setenv("REVIEWGATE_API_KEY", "rg_trial_env_key_abcdef123456")

    fake_report = {
        "app_name": "Demo",
        "bundle_id": "com.example.demo",
        "elapsed_sec": 1.0,
        "artifact_dir": str(tmp_path),
        "visual_matrix": {"contact_sheet": None, "exploration": {"discovered_screens": []}},
        "mitm_privacy": {"undeclared_tracker_hosts": [], "observed_content_domains": []},
        "static_manifest": {"summary_findings": []},
        "verdict": None,
    }

    # Privacy invariant: include_cloud_verdict=False MUST pass api_url=None and api_key=None
    with patch("reviewgate_collector.mcp_server.run_bundle_audit", return_value=fake_report) as mock_run:
        live_simulator_audit(app_bundle_path="/tmp/Demo.app", include_cloud_verdict=False)
        kwargs = mock_run.call_args.kwargs
        assert kwargs["api_url"] is None
        assert kwargs["api_key"] is None

    # 402 quota error returns structured JSON with create_payment_link hint (and never leaks raw key)
    err = billing_client.BillingApiError(
        "Free trial quota exceeded.",
        status_code=402,
        error_code="quota_exceeded",
        detail={"agent_upgrade_hint": billing_client.AGENT_UPGRADE_HINT},
    )
    with patch("reviewgate_collector.mcp_server.run_bundle_audit", side_effect=err):
        raw_err = live_simulator_audit(app_bundle_path="/tmp/Demo.app")
        parsed = json.loads(raw_err)
        assert parsed["status_code"] == 402
        assert parsed["error"] == "quota_exceeded"
        assert "create_payment_link" in parsed["agent_upgrade_hint"]
        assert "rg_pro_secret_live_key_1234567890" not in raw_err


def test_cli_billing_status_masks_by_default_and_reveals_with_flag(tmp_path: Path, monkeypatch, capsys):
    from reviewgate_collector import billing_client, cli

    cred_path = tmp_path / "cli_vault" / "credentials.json"
    raw_secret = "rg_paid_0123456789abcdef0123456789abcdef"
    with billing_client._vault_lock(cred_path) as (dir_fd, cred_name):
        billing_client._write_vault_unlocked(
            dir_fd,
            cred_name,
            {
                "version": 2,
                "api_url": "http://127.0.0.1:9999",
                "keys": [
                    {
                        "api_key": raw_secret,
                        "tier": "single_run",
                        "plan": "single_run",
                        "mode": "live",
                        "issuer_origin": "http://127.0.0.1:9999",
                        "activated_at": 1700000000,
                    }
                ],
                "pending_checkouts": [],
            },
        )
    monkeypatch.setenv("REVIEWGATE_CREDENTIALS_PATH", str(cred_path))
    monkeypatch.delenv("REVIEWGATE_API_KEY", raising=False)
    monkeypatch.delenv("REVIEWGATE_API_URL", raising=False)

    with patch(
        "reviewgate_collector.billing_client._http_json",
        return_value=(200, {}, {"api_key_tier": "single_run", "runs_used": 0, "free_quota_limit": 1, "remaining": 1}),
    ):
        rc1 = cli.main(["billing", "status", "--json"])
        assert rc1 == 0
        out1 = capsys.readouterr().out
        assert raw_secret not in out1
        d1 = json.loads(out1)
        assert d1["key_preview"] == "rg_paid_0123...cdef"
        assert "api_key" not in d1

        rc2 = cli.main(["billing", "status", "--reveal", "--json"])
        assert rc2 == 0
        out2 = capsys.readouterr().out
        d2 = json.loads(out2)
        assert d2["api_key"] == raw_secret


def test_round2_origin_binding_multikey_fifo_non_evicting_cap_and_redaction(tmp_path: Path, monkeypatch):
    """Covers H3 (HTTPS/origin isolation), H4 (multi-key FIFO, sandbox isolation, non-evicting cap), H5, M1, M3, M4, L1."""
    from reviewgate_collector import billing_client, mcp_server

    # H3: Strict HTTPS origin validation (loopback http allowed; remote http/file/userinfo rejected)
    assert billing_client.normalize_issuer_origin("https://API.Example.com:443/") == "https://api.example.com"
    assert billing_client.normalize_issuer_origin("http://127.0.0.1:8787/") == "http://127.0.0.1:8787"
    for bad_url in [
        "http://example.com",
        "file:///etc/passwd",
        "ftp://example.com",
        "https://user:pass@example.com",
        "https://example.com?foo=1",
    ]:
        with pytest.raises(ValueError):
            billing_client.normalize_issuer_origin(bad_url)

    # M3: Reject user-owned symlink ancestor and non-sticky world-writable ancestor
    real_parent = tmp_path / "real_parent"
    real_parent.mkdir(mode=0o700)
    sym_parent = tmp_path / "sym_parent"
    sym_parent.symlink_to(real_parent)
    with pytest.raises(PermissionError):
        billing_client.read_vault(sym_parent / "vault" / "credentials.json")

    writable_parent = tmp_path / "world_writable"
    writable_parent.mkdir()
    writable_parent.chmod(0o777)
    try:
        with pytest.raises(PermissionError):
            billing_client.read_vault(writable_parent / "vault" / "credentials.json")
    finally:
        writable_parent.chmod(0o700)

    # H4: Multi-key FIFO, sandbox isolation, issuer isolation, and transparent v1->v2 upgrade
    cred_path = tmp_path / "v2_vault" / "credentials.json"
    monkeypatch.setenv("REVIEWGATE_CREDENTIALS_PATH", str(cred_path))
    monkeypatch.delenv("REVIEWGATE_API_KEY", raising=False)
    monkeypatch.delenv("REVIEWGATE_API_URL", raising=False)

    origin_a = "https://api-a.example.com"
    origin_b = "https://api-b.example.com"
    key_sr1 = "rg_paid_first_single_run_key_111111"
    key_sr2 = "rg_paid_second_single_run_key_222222"
    key_sbx = "rg_sbx_sandbox_only_key_333333"
    with billing_client._vault_lock(cred_path) as (dir_fd, cred_name):
        billing_client._write_vault_unlocked(
            dir_fd,
            cred_name,
            {
                "version": 2,
                "api_url": origin_a,
                "keys": [
                    {
                        "api_key": key_sr1,
                        "tier": "single_run",
                        "plan": "single_run",
                        "mode": "live",
                        "issuer_origin": origin_a,
                        "session_id": "cs_live_1",
                        "activated_at": 1000,
                    },
                    {
                        "api_key": key_sr2,
                        "tier": "single_run",
                        "plan": "single_run",
                        "mode": "live",
                        "issuer_origin": origin_a,
                        "session_id": "cs_live_2",
                        "activated_at": 2000,
                    },
                    {
                        "api_key": key_sbx,
                        "tier": "sandbox_single",
                        "plan": "single_run",
                        "mode": "sandbox",
                        "issuer_origin": origin_a,
                        "session_id": "cs_test_3",
                        "activated_at": 3000,
                    },
                ],
                "pending_checkouts": [
                    {
                        "session_id": f"cs_live_pend_{i}",
                        "plan": "single_run",
                        "mode": "live",
                        "nonce": f"nonce_secret_{i}_" + "x" * 20,
                        "issuer_origin": origin_a,
                        "created_at": int(time.time()) - 60 + i,
                        "expires_at": int(time.time()) + 3540 + i,
                    }
                    for i in range(5)
                ],
            },
        )

    # FIFO: oldest unspent single_run (key_sr1) selected first with key_sr2 as fallback; sandbox never chosen!
    k1, fb1, u1, _ = billing_client.resolve_api_key_for_verdict(
        explicit_api_url=origin_a, credentials_path=cred_path, auto_redeem=False
    )
    assert k1 == key_sr1 and fb1 == key_sr2 and u1 == origin_a

    # H3: Different issuer_origin MUST NOT receive origin_a's paid keys!
    k_b, fb_b, u_b, _ = billing_client.resolve_api_key_for_verdict(
        explicit_api_url=origin_b, credentials_path=cred_path, auto_redeem=False
    )
    assert k_b is None and fb_b is None and u_b == origin_b

    # Marking key_sr1 exhausted rolls over automatically to key_sr2!
    assert billing_client.mark_vault_key_exhausted(key_sr1, origin_a, credentials_path=cred_path) is True
    k2, fb2, _, _ = billing_client.resolve_api_key_for_verdict(
        explicit_api_url=origin_a, credentials_path=cred_path, auto_redeem=False
    )
    assert k2 == key_sr2 and fb2 is None

    # H4: Non-evicting pending checkout cap — 6th checkout raises too_many_pending_checkouts and preserves all 5!
    with patch("reviewgate_collector.billing_client._http_json", return_value=(202, {}, {"status": "pending_payment"})):
        with pytest.raises(billing_client.BillingApiError) as ei:
            billing_client.create_agent_payment_link(plan="single_run", api_url=origin_a, credentials_path=cred_path)
        assert ei.value.error_code == "too_many_pending_checkouts"
    assert len(billing_client.read_vault(cred_path)["pending_checkouts"]) == 5

    # L1: 429 with Retry-After honors backoff and returns status="rate_limited" without dropping pending checkouts!
    with patch("reviewgate_collector.billing_client._http_json", return_value=(429, {"retry-after": "7"}, {"detail": {"error": "rate_limit_exceeded"}})):
        rl = billing_client.redeem_pending_checkouts(wait_seconds=0, api_url=origin_a, credentials_path=cred_path)
        assert rl["status"] == "rate_limited"
        assert rl["retry_after_seconds"] == 7
        assert len(billing_client.read_vault(cred_path)["pending_checkouts"]) == 5

    # M1: Invalid plan never echoes raw input; reflected secrets in upstream errors/quota never leak through MCP!
    monkeypatch.setenv("REVIEWGATE_API_URL", origin_a)
    bad_plan_secret = "rg_paid_injected_secret_999999"
    res_bad_plan = mcp_server.create_payment_link(plan=bad_plan_secret)
    assert bad_plan_secret not in res_bad_plan

    reflected_nonce = "nonce_secret_0_" + "x" * 20
    with patch(
        "reviewgate_collector.billing_client._http_json",
        return_value=(
            200,
            {},
            {
                "api_key_tier": "single_run",
                "runs_used": 0,
                "free_quota_limit": 1,
                "remaining": 1,
                "evil_reflected": f"leaked {key_sr2} and {reflected_nonce}",
            },
        ),
    ):
        st_raw = mcp_server.get_billing_status()
        assert key_sr2 not in st_raw
        assert reflected_nonce not in st_raw
        assert "evil_reflected" not in st_raw
    monkeypatch.delenv("REVIEWGATE_API_URL", raising=False)

    # M4: Pre-network pending_intent reuses exact same Idempotency-Key & nonce across retry after dropped response!
    cred_path_m4 = tmp_path / "m4_vault" / "credentials.json"
    seen_calls: list[tuple[dict, dict]] = []

    def _flaky_create(method, url, *, payload=None, headers=None, timeout=20.0):
        seen_calls.append((dict(headers or {}), dict(payload or {})))
        if len(seen_calls) == 1:
            raise billing_client.BillingApiError("network error", status_code=0, error_code="network_error")
        return (
            201,
            {},
            {
                "session_id": "cs_live_idem_ok_12345",
                "checkout_url": "https://checkout.stripe.com/c/pay/cs_live_idem_ok_12345",
                "plan": "single_run",
                "amount_cents": 390,
                "currency": "usd",
                "mode": "live",
                "expires_in_seconds": 3600,
            },
        )

    with patch("reviewgate_collector.billing_client._http_json", side_effect=_flaky_create):
        with pytest.raises(billing_client.BillingApiError):
            billing_client.create_agent_payment_link(plan="single_run", api_url=origin_a, credentials_path=cred_path_m4)
        ok_res = billing_client.create_agent_payment_link(plan="single_run", api_url=origin_a, credentials_path=cred_path_m4)
        assert ok_res["session_id"] == "cs_live_idem_ok_12345"
        assert len(seen_calls) == 2
        assert seen_calls[0][0]["Idempotency-Key"] == seen_calls[1][0]["Idempotency-Key"]
        assert seen_calls[0][1]["nonce_sha256"] == seen_calls[1][1]["nonce_sha256"]
        assert billing_client.read_vault(cred_path_m4)["pending_intents"] == []

    # H5: Client rejects mismatched mode returned by server!
    with patch(
        "reviewgate_collector.billing_client._http_json",
        return_value=(
            201,
            {},
            {
                "session_id": "cs_live_mismatch_12345",
                "checkout_url": "https://checkout.stripe.com/c/pay/cs_live_mismatch_12345",
                "plan": "single_run",
                "amount_cents": 390,
                "currency": "usd",
                "mode": "live",
                "expires_in_seconds": 3600,
            },
        ),
    ):
        with pytest.raises(billing_client.BillingApiError) as ei_mode:
            billing_client.create_agent_payment_link(
                plan="single_run", api_url=origin_a, sandbox=True, credentials_path=tmp_path / "h5" / "credentials.json"
            )
        assert ei_mode.value.error_code == "mode_mismatch"


def test_round3_v1_migration_env_guard_concurrent_cap_key_redaction_and_retry_after(tmp_path: Path, monkeypatch):
    """Covers Round 3 fixes: H3 residual (v1 unbound migration + ambient env origin guard),
    H4 partial (pending_intents + pending_checkouts capacity reservation), M1 partial (dict-key redaction
    + unknown upstream error code enum fallback), M3 partial (foreign-UID ancestor rejection), and
    L1 partial (full Retry-After numeric & RFC 7231 HTTP-date parsing)."""
    import email.utils
    import os
    from datetime import datetime, timedelta, timezone
    from reviewgate_collector import billing_client, mcp_server

    origin_a = "https://issuer-a.example.com"
    origin_b = "https://issuer-b.example.com"
    key_from_a = "rg_paid_origin_a_secret_1234567890"
    nonce_b = "nonce_b_secret_" + "z" * 20

    # 1) H3 residual: v1 vault created on issuer A whose top-level api_url was overwritten to issuer B
    #    by an old v1 create-link call -> key MUST be quarantined in legacy_unbound_keys (NEVER sent to B or A!),
    #    while explicit per-checkout api_url on pending_checkouts IS preserved!
    v1_path = tmp_path / "legacy_v1_vault" / "credentials.json"
    v1_path.parent.mkdir(mode=0o700)
    v1_path.write_text(
        json.dumps(
            {
                "version": 1,
                "api_url": origin_b,
                "active_api_key": key_from_a,
                "tier": "single_run",
                "activated_at": 1700000100,
                "pending_checkouts": [
                    {
                        "session_id": "cs_live_v1_b",
                        "plan": "single_run",
                        "nonce": nonce_b,
                        "api_url": origin_b,
                        "created_at": int(time.time()) - 20,
                        "expires_at": int(time.time()) + 3580,
                    },
                    {
                        "session_id": "cs_live_v1_no_url",
                        "plan": "single_run",
                        "nonce": "nonce_missing_origin_" + "q" * 20,
                        "created_at": int(time.time()) - 10,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    os.chmod(v1_path, 0o600)
    monkeypatch.setenv("REVIEWGATE_CREDENTIALS_PATH", str(v1_path))
    monkeypatch.delenv("REVIEWGATE_API_KEY", raising=False)
    monkeypatch.delenv("REVIEWGATE_API_URL", raising=False)

    migrated = billing_client.read_vault(v1_path)
    assert migrated["version"] == 2
    assert migrated["keys"] == []
    assert len(migrated["legacy_unbound_keys"]) == 1
    assert migrated["legacy_unbound_keys"][0]["api_key"] == key_from_a
    # Only the checkout with an explicit per-checkout api_url survives migration!
    assert [p["session_id"] for p in migrated["pending_checkouts"]] == ["cs_live_v1_b"]
    assert migrated["pending_checkouts"][0]["issuer_origin"] == origin_b

    # Key from A is NEVER automatically sent to issuer B OR issuer A without verified provenance!
    k_b, fb_b, _, _ = billing_client.resolve_api_key_for_verdict(explicit_api_url=origin_b, credentials_path=v1_path, auto_redeem=False)
    k_a, fb_a, _, _ = billing_client.resolve_api_key_for_verdict(explicit_api_url=origin_a, credentials_path=v1_path, auto_redeem=False)
    assert k_b is None and fb_b is None
    assert k_a is None and fb_a is None

    # 2) H3 residual: Ambient REVIEWGATE_API_KEY MUST NOT be sent when explicit_api_url targets a different origin!
    monkeypatch.setenv("REVIEWGATE_API_KEY", "rg_pro_ambient_prod_secret_9876543210")
    monkeypatch.setenv("REVIEWGATE_API_URL", origin_a)
    k_same, _, u_same, meta_same = billing_client.resolve_api_key_for_verdict(
        explicit_api_url=origin_a, credentials_path=v1_path, auto_redeem=False
    )
    assert k_same == "rg_pro_ambient_prod_secret_9876543210"
    assert u_same == origin_a and meta_same["key_source"] == "env"

    k_diff, fb_diff, u_diff, meta_diff = billing_client.resolve_api_key_for_verdict(
        explicit_api_url=origin_b, credentials_path=v1_path, auto_redeem=False
    )
    assert k_diff is None and fb_diff is None
    assert u_diff == origin_b and meta_diff["key_source"] == "none"
    monkeypatch.delenv("REVIEWGATE_API_KEY", raising=False)
    monkeypatch.delenv("REVIEWGATE_API_URL", raising=False)

    # 3) H4 partial: Pending capacity counts pending_checkouts + distinct active pending_intents (4 + 1 = 5)!
    cap_path = tmp_path / "cap_intent_vault" / "credentials.json"
    now_ts = int(time.time())
    with billing_client._vault_lock(cap_path) as (dir_fd, cred_name):
        billing_client._write_vault_unlocked(
            dir_fd,
            cred_name,
            {
                "version": 2,
                "api_url": origin_a,
                "pending_checkouts": [
                    {
                        "session_id": f"cs_live_slot_{i}",
                        "plan": "single_run",
                        "mode": "live",
                        "nonce": f"slot_nonce_{i}_" + "a" * 20,
                        "issuer_origin": origin_a,
                        "created_at": now_ts - 30 + i,
                        "expires_at": now_ts + 5370 + i,
                    }
                    for i in range(4)
                ],
                "pending_intents": [
                    {
                        "intent_id": "a" * 32,
                        "plan": "single_run",
                        "mode": "live",
                        "issuer_origin": origin_a,
                        "nonce": "reserved_intent_nonce_" + "b" * 20,
                        "created_at": now_ts - 5,
                    }
                ],
            },
        )
    # 4 pending_checkouts + 1 active single_run intent = 5 slots full -> distinct indie_pro request MUST fail 409!
    with patch("reviewgate_collector.billing_client._http_json", return_value=(202, {}, {"status": "pending_payment"})):
        with pytest.raises(billing_client.BillingApiError) as cap_err:
            billing_client.create_agent_payment_link(plan="indie_pro", api_url=origin_a, credentials_path=cap_path)
        assert cap_err.value.error_code == "too_many_pending_checkouts"

    # Retrying the ALREADY-RESERVED single_run intent stays within its existing reservation slot and succeeds!
    with patch(
        "reviewgate_collector.billing_client._http_json",
        return_value=(
            201,
            {},
            {
                "session_id": "cs_live_reserved_5",
                "checkout_url": "https://checkout.stripe.com/c/pay/cs_live_reserved_5",
                "plan": "single_run",
                "amount_cents": 390,
                "currency": "usd",
                "mode": "live",
                "created_at": now_ts,
                "stripe_expires_at": now_ts + 3600,
                "redeem_expires_at": now_ts + 5400,
                "expires_in_seconds": 3600,
            },
        ),
    ):
        res_retry = billing_client.create_agent_payment_link(plan="single_run", api_url=origin_a, credentials_path=cap_path)
        assert res_retry["session_id"] == "cs_live_reserved_5"
        assert res_retry["redeem_expires_at"] == now_ts + 5400

    # 4) M1 partial: Reflected secret inside a JSON dictionary KEY is redacted; unknown upstream error maps to enum fallback!
    secret_tok = "rg_paid_supersecret_keyname_999999"
    sanitized = mcp_server._redact_recursive(
        {f"leaked_{secret_tok}": {"nested_rg_pro_abcdef123456": f"val {secret_tok}"}},
        [secret_tok],
    )
    assert secret_tok not in json.dumps(sanitized)
    assert "rg_pro_abcdef123456" not in json.dumps(sanitized)
    assert billing_client._extract_error_code({"detail": {"error": "unlisted_injected_code"}}, 500) == "upstream_request_failed"
    assert billing_client._extract_error_code({"detail": {"error": "subscription_temporarily_inactive"}}, 403) == "subscription_temporarily_inactive"

    # 5) M3 partial: Descriptor-walk ancestor check rejects a foreign non-root UID directory even if mode is 0700!
    orig_fstat = os.fstat
    target_parent = tmp_path / "foreign_uid_parent"
    target_parent.mkdir(mode=0o700)
    target_ino = os.stat(target_parent).st_ino

    def _fake_fstat(fd: int):
        st = orig_fstat(fd)
        if st.st_ino == target_ino:
            # Synthesize a stat_result with foreign non-root uid=9999
            return os.stat_result((st.st_mode, st.st_ino, st.st_dev, st.st_nlink, 9999, st.st_gid, st.st_size, st.st_atime, st.st_mtime, st.st_ctime))
        return st

    with patch("os.fstat", side_effect=_fake_fstat):
        with pytest.raises(PermissionError, match="untrusted uid"):
            billing_client.read_vault(target_parent / "vault" / "credentials.json")

    # 6) L1 partial: Full uncapped Retry-After seconds AND RFC 7231 HTTP-date parsing!
    assert billing_client._parse_retry_after({"retry-after": "300"}) == 300
    future_dt = datetime.now(timezone.utc) + timedelta(seconds=240)
    parsed_date_ra = billing_client._parse_retry_after({"retry-after": email.utils.format_datetime(future_dt, usegmt=True)})
    assert parsed_date_ra is not None and 230 <= parsed_date_ra <= 245

    # When Retry-After (300s) exceeds local wait budget (wait_seconds=1), return full 300 immediately without sleeping!
    t0 = time.monotonic()
    with patch(
        "reviewgate_collector.billing_client._http_json",
        return_value=(429, {"retry-after": "300"}, {"detail": {"error": "rate_limit_exceeded"}}),
    ):
        rl_full = billing_client.redeem_pending_checkouts(wait_seconds=1, api_url=origin_a, credentials_path=cap_path)
    elapsed = time.monotonic() - t0
    assert rl_full["status"] == "rate_limited"
    assert rl_full["retry_after_seconds"] == 300
    assert elapsed < 0.8


def test_round4_h3_ambient_env_key_never_follows_custom_vault_default_and_b1_nonterminal_async_failed(
    tmp_path: Path, monkeypatch
):
    """Round 4 closeout:
    1) H3 residual: REVIEWGATE_API_KEY MUST NEVER be paired with a custom vault default api_url when REVIEWGATE_API_URL is unset
       (nor with an explicit per-call api_url of a different origin).
    2) B1 residual: async_payment_failed is NOT a terminal error code in TERMINAL_REDEEM_ERROR_CODES.
    """
    from reviewgate_collector import billing_client

    assert "async_payment_failed" not in billing_client.TERMINAL_REDEEM_ERROR_CODES
    assert billing_client.TERMINAL_REDEEM_ERROR_CODES == {
        "checkout_session_expired",
        "redemption_window_expired",
        "subscription_terminal_canceled",
    }

    custom_origin = "https://custom-issuer.example.com"
    ambient_default = billing_client.normalize_issuer_origin(billing_client.DEFAULT_REVIEWGATE_API_URL)
    monkeypatch.setenv("REVIEWGATE_API_KEY", "rg_pro_ambient_prod_secret_1234567890")
    monkeypatch.delenv("REVIEWGATE_API_URL", raising=False)

    # Case A: Vault has a custom default api_url AND a paid key bound to custom_origin.
    # Calling with no explicit api_url uses the custom vault key for custom_origin, and MUST NOT attach ambient env key even as fallback!
    cred_a = tmp_path / "h3_case_a" / "credentials.json"
    now_ts = int(time.time())
    with billing_client._vault_lock(cred_a) as (dir_fd, cred_name):
        billing_client._write_vault_unlocked(
            dir_fd,
            cred_name,
            {
                "version": 2,
                "api_url": custom_origin,
                "keys": [
                    {
                        "api_key": "rg_paid_custom_issuer_key_1234567890",
                        "tier": "single_run",
                        "mode": "live",
                        "issuer_origin": custom_origin,
                        "activated_at": now_ts,
                    }
                ],
                "pending_checkouts": [],
            },
        )
    k_a, fb_a, url_a, meta_a = billing_client.resolve_api_key_for_verdict(
        credentials_path=cred_a, auto_redeem=False
    )
    assert url_a == custom_origin
    assert k_a == "rg_paid_custom_issuer_key_1234567890"
    assert fb_a is None
    assert meta_a["key_source"] == "vault"

    # Case B: Vault has ONLY a custom default api_url and NO active/pending records there (e.g. stale custom default).
    # Ambient env key MUST be paired only with its own ambient_origin, NEVER with custom_origin!
    cred_b = tmp_path / "h3_case_b" / "credentials.json"
    with billing_client._vault_lock(cred_b) as (dir_fd, cred_name):
        billing_client._write_vault_unlocked(
            dir_fd,
            cred_name,
            {"version": 2, "api_url": custom_origin, "keys": [], "pending_checkouts": []},
        )
    k_b, fb_b, url_b, meta_b = billing_client.resolve_api_key_for_verdict(
        credentials_path=cred_b, auto_redeem=False
    )
    assert url_b == ambient_default
    assert k_b == "rg_pro_ambient_prod_secret_1234567890"
    assert fb_b is None
    assert meta_b["key_source"] == "env"

    # Case C: Vault has custom default api_url + an exhausted key bound there (so target stays custom_origin with no usable vault key).
    # Ambient env key MUST NOT leak to custom_origin!
    cred_c = tmp_path / "h3_case_c" / "credentials.json"
    with billing_client._vault_lock(cred_c) as (dir_fd, cred_name):
        billing_client._write_vault_unlocked(
            dir_fd,
            cred_name,
            {
                "version": 2,
                "api_url": custom_origin,
                "keys": [
                    {
                        "api_key": "rg_paid_exhausted_custom_1234567890",
                        "tier": "single_run",
                        "mode": "live",
                        "issuer_origin": custom_origin,
                        "activated_at": now_ts,
                    }
                ],
                "pending_checkouts": [],
            },
        )
    billing_client.mark_vault_key_exhausted(
        "rg_paid_exhausted_custom_1234567890",
        custom_origin,
        credentials_path=cred_c,
    )
    k_c, fb_c, url_c, meta_c = billing_client.resolve_api_key_for_verdict(
        credentials_path=cred_c, auto_redeem=False
    )
    assert k_c is None or url_c == ambient_default
    assert not (url_c == custom_origin and (k_c == "rg_pro_ambient_prod_secret_1234567890" or fb_c == "rg_pro_ambient_prod_secret_1234567890"))

    # Case D: Explicit per-call api_url=custom_origin with ambient env key -> NEVER attaches ambient env key!
    k_d, fb_d, url_d, meta_d = billing_client.resolve_api_key_for_verdict(
        explicit_api_url=custom_origin, credentials_path=cred_b, auto_redeem=False
    )
    assert url_d == custom_origin
    assert k_d is None and fb_d is None
    assert meta_d["key_source"] == "none"

    # Case E: Once REVIEWGATE_API_URL matches custom_origin, ambient env key IS bound to custom_origin and allowed!
    monkeypatch.setenv("REVIEWGATE_API_URL", custom_origin)
    k_e, fb_e, url_e, meta_e = billing_client.resolve_api_key_for_verdict(
        credentials_path=cred_b, auto_redeem=False
    )
    assert url_e == custom_origin
    assert k_e == "rg_pro_ambient_prod_secret_1234567890"
    assert meta_e["key_source"] == "env"



