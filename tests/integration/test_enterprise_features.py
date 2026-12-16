"""Integration & Unit Tests for Hardening Step D Enterprise Features."""

from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import httpx
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from typer.testing import CliRunner

import attestmcp
from attestmcp.audit_ledger import AuditLedger
from attestmcp.cli import app
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault, ENV_MASTER_KEY
from attestmcp.monitoring.exporters import export_otel_traces, send_siem_webhook
from attestmcp.policy_engine import PolicyEngine, PolicyFileSpec, ServerPolicyRule
from attestmcp.sdk import AttestMCPSecurityError
from attestmcp.security.egress_filter import REDACTED_PLACEHOLDER, redact_payload
from attestmcp.security.rate_limiter import SessionRateLimiter
from attestmcp.stdio_wrapper import StdioSecurityProxy

MOCK_SERVER = Path(__file__).resolve().parent.parent / "mock_mcp_server.py"
runner = CliRunner()


@pytest.fixture()
def ent_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[AttestConfig, CryptoVault, AuditLedger]:
    kek = base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
    monkeypatch.setenv("ATTESTMCP_HOME", str(tmp_path / ".attestmcp"))
    monkeypatch.setenv(ENV_MASTER_KEY, kek)
    cfg = AttestConfig(home_dir=tmp_path / ".attestmcp")
    vault = CryptoVault(cfg)
    vault.initialize()
    ledger = AuditLedger(vault, cfg)
    return cfg, vault, ledger


def test_01_tools_list_role_based_catalog_filtering() -> None:
    """Feature 1: `tools/list` strips disallowed, high-risk read_only, and insufficient-role tools."""
    spec = PolicyFileSpec(
        version="1.0",
        rules=[
            ServerPolicyRule(
                server_id="db-mcp",
                allowed_tools=["query_*", "delete_*"],
                read_only=True,
                required_role="manager",
            )
        ],
    )
    engine = PolicyEngine(policy_spec=spec)
    raw_tools = [
        {"name": "query_orders"},
        {"name": "delete_orders"},
        {"name": "exec_shell"},
    ]

    # Employee is below required_role='manager' -> sees 0 tools
    assert engine.filter_tools(raw_tools, server_id="db-mcp", actor_role="employee") == []

    # Manager passes role check, but read_only=True strips delete_orders & allowlist strips exec_shell
    visible = engine.filter_tools(raw_tools, server_id="db-mcp", actor_role="manager")
    assert [t["name"] for t in visible] == ["query_orders"]


def test_02_egress_secret_redactor_and_audit_logging(
    ent_env: tuple[AttestConfig, CryptoVault, AuditLedger],
) -> None:
    """Feature 2: Egress filter redacts AWS/GitHub/JWT/DB/PEM secrets without logging raw secrets."""
    _, _, ledger = ent_env
    aws_dummy = "AKIA" + "IOSFODNN7EXAMPLE"
    gh_dummy = "ghp_" + "1234567890abcdefghijklmnop"
    db_dummy = "postgres://admin:SuperSecretPass@db.internal:5432/prod"

    sample = {
        "rows": [
            f"aws={aws_dummy}",
            f"gh={gh_dummy}",
            f"db={db_dummy}",
        ]
    }
    redacted, cats = redact_payload(sample)
    assert set(cats) == {"aws_access_key", "github_token", "db_connection_string"}
    dumped = json.dumps(redacted)
    assert aws_dummy not in dumped
    assert gh_dummy not in dumped
    assert "SuperSecretPass" not in dumped
    assert REDACTED_PLACEHOLDER in dumped

    ev = ledger.record(
        actor="agent",
        action="SECRET_REDACTED_ON_EGRESS",
        resource="db-mcp/query",
        policy_decision="REDACT",
        details={"categories": cats},
    )
    assert "SuperSecretPass" not in ev.model_dump_json()


def test_03_python_sdk_guard_decorator(
    tmp_path: Path, ent_env: tuple[AttestConfig, CryptoVault, AuditLedger]
) -> None:
    """Feature 3: `@attestmcp.guard` enforces policy, injects JIT secrets, and redacts egress."""
    cfg, vault, ledger = ent_env
    vault.set_secret("CRM_API_KEY", "crm-jit-secret-777")

    ws = tmp_path / "ws"
    ws.mkdir()
    spec = PolicyFileSpec(
        version="1.0",
        rules=[
            ServerPolicyRule(
                server_id="crm-sdk",
                allowed_tools=["read_crm_note"],
                allowed_paths=[str(ws)],
                read_only=True,
            )
        ],
    )

    @attestmcp.guard(
        server_id="crm-sdk",
        policy_spec=spec,
        inject_secrets=["CRM_API_KEY"],
        actor="langchain-bot",
        config=cfg,
        rate_limiter=SessionRateLimiter(),
    )
    def read_crm_note(path: str) -> str:
        assert os.environ.get("CRM_API_KEY") == "crm-jit-secret-777"
        return f"note_ok token=ghp_{'A' * 24}"

    # Allowed call succeeds, injects secret only during call, and redacts leaked token on return
    out = read_crm_note(str(ws / "note.txt"))
    assert REDACTED_PLACEHOLDER in out
    assert "ghp_" not in out
    assert os.environ.get("CRM_API_KEY") is None

    # Disallowed path traversal blocked by @guard
    with pytest.raises(AttestMCPSecurityError):
        read_crm_note(str(ws / ".." / "secret.txt"))

    actions = [e.action for e in ledger.list_events(limit=10)]
    assert "SDK_TOOL_CALL_ALLOWED" in actions
    assert "SECRET_REDACTED_ON_EGRESS" in actions
    assert "SDK_TOOL_CALL_BLOCKED" in actions


@pytest.mark.asyncio
async def test_04_rate_limiter_and_circuit_breaker_quarantine(
    ent_env: tuple[AttestConfig, CryptoVault, AuditLedger],
) -> None:
    """Feature 4: Sliding-window rate limit and consecutive-denial circuit breaker quarantine."""
    cfg, _, ledger = ent_env
    spec = PolicyFileSpec(
        version="1.0",
        rules=[
            ServerPolicyRule(
                server_id="rl-srv",
                allowed_tools=["get_status"],
                max_calls_per_minute=2,
                circuit_breaker_threshold=2,
            )
        ],
    )
    proxy = StdioSecurityProxy(
        server_id="rl-srv",
        command=[sys.executable, str(MOCK_SERVER)],
        actor="runaway-agent",
        config=cfg,
        policy_spec=spec,
    )
    await proxy.start()
    try:
        await proxy.handle_client_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})

        # 2 allowed calls consume the 2/min window
        r1 = await proxy.handle_client_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_status", "arguments": {"query": "1"}}}
        )
        r2 = await proxy.handle_client_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_status", "arguments": {"query": "2"}}}
        )
        assert "result" in r1 and "result" in r2

        # 3rd call within 1 minute hits rate limit (-32005)
        r3 = await proxy.handle_client_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_status", "arguments": {"query": "3"}}}
        )
        assert r3["error"]["code"] == -32005
    finally:
        await proxy.stop()

    # Circuit breaker test: 2 consecutive policy denials quarantine session
    limiter = SessionRateLimiter(default_circuit_breaker_threshold=2)
    assert limiter.record_outcome("s1", allowed=False) is False
    assert limiter.record_outcome("s1", allowed=False) is True
    dec = limiter.check_and_consume("s1", max_calls_per_minute=100)
    assert dec.allowed is False and dec.quarantined is True


@pytest.mark.asyncio
async def test_05_otel_trace_export_and_siem_webhook(
    ent_env: tuple[AttestConfig, CryptoVault, AuditLedger],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Feature 5: OTLP/JSON trace export (`--format otel`) and SIEM webhook notification."""
    _, _, ledger = ent_env
    ev = ledger.record(
        actor="sec-ops",
        action="RUG_PULL_DETECTED",
        resource="mock-srv",
        policy_decision="DENY",
    )

    otel = export_otel_traces([ev])
    spans = otel["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(spans) == 1
    assert spans[0]["name"] == "RUG_PULL_DETECTED"
    assert spans[0]["status"]["code"] == 2

    # CLI `--format otel`
    cli_res = runner.invoke(app, ["audit", "--format", "otel", "--limit", "5"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert "resourceSpans" in parsed

    # Webhook delivery verified with httpx MockTransport
    captured: list[dict] = []

    class _MockTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            captured.append(json.loads(request.content.decode("utf-8")))
            return httpx.Response(202, json={"accepted": True})

    orig_client = httpx.AsyncClient

    def _patched_client(*args, **kwargs):
        kwargs["transport"] = _MockTransport()
        return orig_client(*args, **kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", _patched_client)
    status_code = await send_siem_webhook("https://siem.internal/webhook", ev)
    assert status_code == 202
    assert captured[0]["severity"] == "critical"
    assert captured[0]["event"]["action"] == "RUG_PULL_DETECTED"
