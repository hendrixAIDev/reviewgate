"""Tests for ReviewGate feedback client, CLI `reviewgate feedback`, and stdio MCP `submit_feedback`."""

from __future__ import annotations

import asyncio
import io
import json
import urllib.error
from unittest.mock import MagicMock, patch

import pytest

from reviewgate_collector import __version__, cli, mcp_server
from reviewgate_collector.feedback_client import (
    FeedbackApiError,
    FeedbackValidationError,
    sanitize_feedback_context,
    scrub_feedback_text,
    submit_feedback,
)


def test_local_scrubbing_redacts_secrets_pii_paths_and_preserves_technical_tokens():
    raw = (
        "Failed on /Users/hendrix/src/App.swift and /home/ci/repo "
        "with Bearer abc.def.ghi key rg_trial_1234567890abcdef sk_live_abcdef1234567890 "
        "email user@example.com phone +1-415-555-0199 / 13800138000 "
        "url https://api.test/mcp/k/rg_secret_path?token=tok999&keep=1 "
        "date 2026-12-27 version v0.3.3 sha 11e028f Guideline 2.1 4.0 5.1.1(v) ITMS-91053"
    )
    cleaned = scrub_feedback_text(raw, extra_secrets=["my_extra_vault_secret_xyz"])
    assert "/Users/hendrix/" not in cleaned
    assert "/home/ci/" not in cleaned
    assert "~/src/App.swift" in cleaned
    assert "~/repo" in cleaned
    assert "abc.def.ghi" not in cleaned
    assert "rg_trial_1234567890abcdef" not in cleaned
    assert "sk_live_abcdef1234567890" not in cleaned
    assert "user@example.com" not in cleaned
    assert "415-555-0199" not in cleaned
    assert "13800138000" not in cleaned
    assert "rg_secret_path" not in cleaned
    assert "tok999" not in cleaned
    assert "[EMAIL_REDACTED]" in cleaned
    assert "[PHONE_REDACTED]" in cleaned
    assert "[KEY_REDACTED]" in cleaned
    assert "2026-12-27" in cleaned
    assert "v0.3.3" in cleaned
    assert "11e028f" in cleaned
    assert "Guideline 2.1 4.0 5.1.1(v) ITMS-91053" in cleaned

    ctx = sanitize_feedback_context(
        {
            "command": "check-mac",
            "api_key": "rg_live_secret_1234567890",
            "email": "test@example.com",
            "path": "/Users/hendrix/Desktop/MyApp.app",
        },
        extra_secrets=[],
    )
    assert ctx["command"] == "check-mac"
    assert ctx["api_key"] == "[REDACTED]"
    assert ctx["email"] == "[REDACTED]"
    assert ctx["path"] == "~/Desktop/MyApp.app"


def test_submit_feedback_posts_scrubbed_payload_without_auth_header():
    captured: dict = {}

    class _FakeResp:
        status = 200

        def read(self, _n: int = -1) -> bytes:
            return json.dumps({"ok": True, "id": "sd_cli_123", "status": "received"}).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake_opener = MagicMock()

    def _fake_open(req, timeout=None):
        captured["url"] = req.full_url
        captured["method"] = req.get_method()
        captured["headers"] = dict(req.header_items())
        captured["body"] = json.loads(req.data.decode("utf-8"))
        return _FakeResp()

    fake_opener.open.side_effect = _fake_open

    with patch("urllib.request.build_opener", return_value=fake_opener):
        res = submit_feedback(
            "Mach-O check failed on /Users/hendrix/MyApp.app with rg_trial_1234567890abcdef",
            kind="error_report",
            surface="cli",
            author_alias="hendrix",
            context={"command": "check-mac", "error_code": "macho_parse_failed"},
            api_url="http://127.0.0.1:8787",
        )

    assert res == {"ok": True, "id": "sd_cli_123", "status": "received", "credits_charged": 0}
    assert captured["url"] == "http://127.0.0.1:8787/v1/feedback"
    assert captured["method"] == "POST"
    lower_headers = {k.lower(): v for k, v in captured["headers"].items()}
    assert "authorization" not in lower_headers
    assert "x-api-key" not in lower_headers
    assert captured["body"]["surface"] == "cli"
    assert captured["body"]["kind"] == "error_report"
    assert captured["body"]["category"] == "error"
    assert captured["body"]["version"] == __version__
    assert "~/MyApp.app" in captured["body"]["message"]
    assert "rg_trial_1234567890abcdef" not in captured["body"]["message"]
    assert captured["body"]["context"]["command"] == "check-mac"
    assert captured["body"]["context"]["error_code"] == "macho_parse_failed"
    assert "os" in captured["body"]["context"]
    assert "arch" in captured["body"]["context"]


def test_cli_feedback_subcommand_text_and_json_modes(capsys):
    with patch(
        "reviewgate_collector.cli._submit_feedback",
        return_value={"ok": True, "id": "reviewgate:fb-99", "status": "received", "credits_charged": 0},
    ) as mock_fn:
        rc = cli.main(
            [
                "feedback",
                "Mach-O check failed on MyApp.app",
                "--kind",
                "error_report",
                "--command",
                "check-mac",
                "--error-code",
                "macho_err",
                "--alias",
                "indie-dev",
            ]
        )
        assert rc == 0
        out = capsys.readouterr().out.strip()
        assert out == "Feedback submitted to ReviewGate inbox (id: reviewgate:fb-99)"
        mock_fn.assert_called_once()
        kwargs = mock_fn.call_args.kwargs
        assert kwargs["kind"] == "error_report"
        assert kwargs["surface"] == "cli"
        assert kwargs["author_alias"] == "indie-dev"
        assert kwargs["context"] == {"command": "check-mac", "error_code": "macho_err"}

    with patch(
        "reviewgate_collector.cli._submit_feedback",
        side_effect=FeedbackApiError("rate_limit_exceeded", "Too many requests", status_code=429, retry_after_seconds=120),
    ):
        rc_err = cli.main(["feedback", "Another report", "--json"])
        assert rc_err == 1
        err_json = json.loads(capsys.readouterr().out)
        assert err_json["error"] == "rate_limit_exceeded"
        assert err_json["status_code"] == 429
        assert err_json["retry_after_seconds"] == 120


def test_mcp_submit_feedback_tool_annotations_and_execution():
    async def _check_annotations():
        tools = await mcp_server.mcp.list_tools()
        by_name = {t.name: t.model_dump(by_alias=True, exclude_none=True) for t in tools}
        assert "submit_feedback" in by_name
        ann = by_name["submit_feedback"]["annotations"]
        assert ann == {
            "title": "Submit Product Feedback or Error Report",
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        }

    asyncio.run(_check_annotations())

    with patch(
        "reviewgate_collector.mcp_server._submit_feedback_api",
        return_value={"ok": True, "id": "sd_mcp_77", "status": "received", "credits_charged": 0},
    ) as mock_api:
        raw = mcp_server.submit_feedback(
            message="Great preflight check!",
            kind="praise",
            author_alias="alex",
            context={"tool": "static_manifest_audit"},
        )
        parsed = json.loads(raw)
        assert parsed == {"ok": True, "id": "sd_mcp_77", "status": "received", "credits_charged": 0}
        assert mock_api.call_args.kwargs["surface"] == "mcp"

    with patch(
        "reviewgate_collector.mcp_server._submit_feedback_api",
        side_effect=FeedbackApiError("feedback_relay_failed", "Relay down", status_code=502),
    ):
        err_raw = mcp_server.submit_feedback(message="Detailed error report for check-mac failure")
        assert isinstance(err_raw, mcp_server._McpErrorJson)
        err_obj = json.loads(err_raw)
        assert err_obj["error"] == "feedback_relay_failed"
        assert err_obj["status_code"] == 502


def test_submit_feedback_validation_errors():
    with pytest.raises(FeedbackValidationError) as e1:
        submit_feedback("   ")
    assert e1.value.code == "invalid_message"

    with pytest.raises(FeedbackValidationError) as e2:
        submit_feedback("Descriptive feedback message", kind="invalid")
    assert e2.value.code == "invalid_kind"

    with pytest.raises(FeedbackValidationError) as e3:
        submit_feedback("Descriptive feedback message", api_url="http://evil.example.com")
    assert e3.value.code == "invalid_api_url"


def test_submit_feedback_429_http_error_extracts_retry_after():
    err_body = json.dumps({"error": "rate_limit_exceeded", "retry_after_seconds": 300}).encode("utf-8")
    http_err = urllib.error.HTTPError(
        url="http://127.0.0.1:8787/v1/feedback",
        code=429,
        msg="Too Many Requests",
        hdrs={"Retry-After": "300"},
        fp=io.BytesIO(err_body),
    )
    fake_opener = MagicMock()
    fake_opener.open.side_effect = http_err
    with patch("urllib.request.build_opener", return_value=fake_opener):
        with pytest.raises(FeedbackApiError) as exc_info:
            submit_feedback("Rate limit retry-after test feedback message", api_url="http://127.0.0.1:8787")
    assert exc_info.value.code == "rate_limit_exceeded"
    assert exc_info.value.status_code == 429
    assert exc_info.value.retry_after_seconds == 300


def test_stage2b_regressions_hyphenated_sk_keys_dirty_context_keys_idempotency_and_bounds():
    openai_proj = "sk-proj-abc123XYZ4567890abcdef123456"
    anthropic_key = "sk-ant-api03-abcdef1234567890XYZ123"
    openai_legacy = "sk-1234567890abcdefghij1234567890"

    # P1-1: Hyphenated OpenAI & Anthropic keys scrubbed in text
    cleaned = scrub_feedback_text(f"keys: {openai_proj} {anthropic_key} {openai_legacy}", extra_secrets=[])
    assert openai_proj not in cleaned
    assert anthropic_key not in cleaned
    assert openai_legacy not in cleaned
    assert cleaned == "keys: [KEY_REDACTED] [KEY_REDACTED] [KEY_REDACTED]"

    # P1-1: Dirty context object keys AND their values redacted
    ctx = sanitize_feedback_context(
        {
            "alice@gmail.com": 1,
            "rg_live_secret123456": "fail",
            openai_proj: "openai-val",
            anthropic_key: "anthropic-val",
            "note": f"inner {openai_proj} and {anthropic_key}",
        },
        extra_secrets=[],
    )
    serialized = json.dumps(ctx)
    assert openai_proj not in serialized
    assert anthropic_key not in serialized
    assert "alice@gmail.com" not in serialized
    assert "rg_live_secret123456" not in serialized
    assert "openai-val" not in serialized
    assert "anthropic-val" not in serialized
    assert ctx["[EMAIL_REDACTED]"] == "[REDACTED]"
    assert ctx["[KEY_REDACTED]"] == "[REDACTED]"
    assert ctx["note"] == "inner [KEY_REDACTED] and [KEY_REDACTED]"

    # P2-1: Context array length bound enforced
    with pytest.raises(FeedbackValidationError) as arr_err:
        sanitize_feedback_context({"items": list(range(25))}, extra_secrets=[])
    assert arr_err.value.code == "invalid_context"

    # P2-2: Secret-like idempotency_key is deterministically hashed before transmission
    captured_body: dict = {}

    class _FakeResp:
        status = 200

        def read(self, _n: int = -1) -> bytes:
            return json.dumps({"ok": True, "id": "sd_py_idem", "status": "received"}).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake_opener = MagicMock()

    def _fake_open(req, timeout=None):
        captured_body.update(json.loads(req.data.decode("utf-8")))
        return _FakeResp()

    fake_opener.open.side_effect = _fake_open

    with patch("urllib.request.build_opener", return_value=fake_opener):
        submit_feedback(
            "Test secret idempotency key",
            idempotency_key=openai_proj,
            api_url="http://127.0.0.1:8787",
        )
    assert openai_proj not in json.dumps(captured_body)
    assert captured_body["idempotency_key"].startswith("redacted_")
    assert len(captured_body["idempotency_key"]) == len("redacted_") + 24


def test_antifuzz_rejects_wild_scanner_probes_across_client_cli_and_mcp(capsys):
    wild_fuzz_strings = [
        "0",
        "%s%s%s",
        "true",
        "[]",
        "%n",
        "/tmp/pp-fuzz/probe",
        "\u0000",
        "{}",
        "null",
        "undefined",
        "aaaaaaaaaa",
        "${jndi:ldap://evil.test/a}",
        "<script>alert(1)</script>",
        "../../etc/passwd",
        "sqlmap --dbs",
        "1234567890",
        "很好用",
    ]

    fake_opener = MagicMock()
    with patch("urllib.request.build_opener", return_value=fake_opener):
        for bad in wild_fuzz_strings:
            with pytest.raises(FeedbackValidationError) as exc_info:
                submit_feedback(bad, category="bug", api_url="http://127.0.0.1:8787")
            assert exc_info.value.code == "invalid_feedback_payload"
            assert "at least 8 characters" in exc_info.value.message

            # CLI rejects locally without hitting network
            rc = cli.main(["feedback", bad, "--json"])
            assert rc == 1
            cli_err = json.loads(capsys.readouterr().out)
            assert cli_err["ok"] is False
            assert cli_err["error"] == "invalid_feedback_payload"

            # stdio MCP rejects locally without hitting network
            mcp_raw = mcp_server.submit_feedback(message=bad, category="bug")
            assert isinstance(mcp_raw, mcp_server._McpErrorJson)
            mcp_err = json.loads(mcp_raw)
            assert mcp_err["ok"] is False
            assert mcp_err["error"] == "invalid_feedback_payload"
            assert mcp_err["status_code"] == 400

        # Control chars in context/category/contact rejected
        with pytest.raises(FeedbackValidationError) as ctx_err:
            submit_feedback(
                "Valid feedback message about simulator check",
                context={"page": "/docs\x00"},
                api_url="http://127.0.0.1:8787",
            )
        assert ctx_err.value.code == "invalid_feedback_payload"

    fake_opener.open.assert_not_called()


def test_valid_english_and_chinese_feedback_and_category_forwarding():
    sent_bodies: list[dict] = []

    class _FakeResp:
        status = 200

        def read(self, _n: int = -1) -> bytes:
            return json.dumps({"ok": True, "id": f"sd_ok_{len(sent_bodies)}", "status": "received"}).encode("utf-8")

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    fake_opener = MagicMock()

    def _fake_open(req, timeout=None):
        sent_bodies.append(json.loads(req.data.decode("utf-8")))
        return _FakeResp()

    fake_opener.open.side_effect = _fake_open

    with patch("urllib.request.build_opener", return_value=fake_opener):
        res_en = submit_feedback(
            "Guideline 4.8 check missed a Sign in with Apple requirement on iPad.",
            category="bug",
            api_url="http://127.0.0.1:8787",
        )
        res_zh_short = submit_feedback(
            "界面很清晰",
            category="ux",
            api_url="http://127.0.0.1:8787",
        )
        res_zh_long = submit_feedback(
            "希望能支持 watchOS 伴侣应用的审核预检",
            category="feature",
            api_url="http://127.0.0.1:8787",
        )
        res_default = submit_feedback(
            "Love the clean rejection rescue output format.",
            api_url="http://127.0.0.1:8787",
        )

    assert res_en["ok"] is True
    assert res_zh_short["ok"] is True
    assert res_zh_long["ok"] is True
    assert res_default["ok"] is True
    assert [b["category"] for b in sent_bodies] == ["bug", "ux", "feature", "general"]
    assert [b["kind"] for b in sent_bodies] == ["bug", "ux", "feature", "general"]
