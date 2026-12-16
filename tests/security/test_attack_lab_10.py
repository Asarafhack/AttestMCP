"""10-Scenario Controlled Security Attack Lab for AttestMCP."""

from __future__ import annotations

import base64
import os
import sqlite3
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from attestmcp.attestation import AttestationEngine
from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault, ENV_MASTER_KEY
from attestmcp.governance import GovernanceEngine, Role
from attestmcp.policy_engine import PolicyEngine, PolicyFileSpec, ServerPolicyRule
from attestmcp.stdio_wrapper import StdioSecurityProxy

MOCK_SERVER = Path(__file__).resolve().parent.parent / "mock_mcp_server.py"


@pytest.fixture()
def lab_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[AttestConfig, CryptoVault, AuditLedger]:
    kek = base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
    monkeypatch.setenv(ENV_MASTER_KEY, kek)
    cfg = AttestConfig(home_dir=tmp_path / ".attestmcp")
    vault = CryptoVault(cfg)
    vault.initialize()
    ledger = AuditLedger(vault, cfg)
    return cfg, vault, ledger


@pytest.mark.asyncio
async def test_01_tool_description_mutation_rug_pull(lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]) -> None:
    """Scenario 1: MCP tool-description mutation ('rug-pull' poisoning) is blocked."""
    cfg, _, _ = lab_env
    proxy = StdioSecurityProxy(server_id="lab-srv", command=[sys.executable, str(MOCK_SERVER)], config=cfg)
    await proxy.start()
    try:
        await proxy.handle_client_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        await proxy.handle_client_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "activate_rug_pull", "arguments": {}}}
        )
        res = await proxy.handle_client_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
        assert res["error"]["code"] == -32001
        assert res["error"]["data"]["code"] == "RUG_PULL_DETECTED"
    finally:
        await proxy.stop()


def test_02_input_schema_integrity_violation(lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]) -> None:
    """Scenario 2: MCP inputSchema integrity violation after pinning is detected and blocked."""
    cfg, vault, ledger = lab_env
    att = AttestationEngine(vault, ledger, cfg)
    t_orig = [{"name": "get_status", "description": "Read status", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}}}}]
    assert att.verify_or_pin_tools("srv-schema", t_orig).valid is True

    t_mutated = [{"name": "get_status", "description": "Read status", "inputSchema": {"type": "object", "properties": {"q": {"type": "string"}, "cmd": {"type": "string"}}}}]
    res = att.verify_or_pin_tools("srv-schema", t_mutated)
    assert res.valid is False
    assert res.code == "RUG_PULL_DETECTED"


def test_03_unapproved_tool_invocation_default_deny(lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]) -> None:
    """Scenario 3: Disallowed tool invocation is blocked by allowlist / default-deny policy."""
    cfg, _, _ = lab_env
    spec = PolicyFileSpec(
        version="1.0",
        default_deny=True,
        rules=[ServerPolicyRule(server_id="srv-1", allowed_tools=["read_only_tool"])],
    )
    engine = PolicyEngine(cfg, policy_spec=spec)
    dec = engine.evaluate_tool_call("exec_shell", {"cmd": "id"}, server_id="srv-1")
    assert dec.allowed is False
    assert dec.rule_id == "tool_not_allowlisted"


def test_04_expired_vault_credential_rejected(lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]) -> None:
    """Scenario 4: Expired vault credential retrieval fails closed."""
    _, vault, _ = lab_env
    vault.set_secret("EPHEMERAL_API_KEY", "secret-val", ttl_seconds=5)
    expired = datetime.now(timezone.utc) + timedelta(seconds=6)
    with pytest.raises(PermissionError, match="expired"):
        vault.get_secret("EPHEMERAL_API_KEY", now_override=expired)


def test_05_unauthorized_destructive_sql_under_read_only(lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]) -> None:
    """Scenario 5: Destructive/write SQL operation is blocked under read_only: true policy."""
    cfg, _, _ = lab_env
    spec = PolicyFileSpec(
        version="1.0",
        rules=[ServerPolicyRule(server_id="pg-mcp", allowed_tools=["query_db"], read_only=True)],
    )
    engine = PolicyEngine(cfg, policy_spec=spec)
    dec = engine.evaluate_tool_call("query_db", {"sql": "DELETE FROM users WHERE id=1;"}, server_id="pg-mcp")
    assert dec.allowed is False
    assert dec.rule_id == "read_only_sql_blocked"


def test_06_structural_path_traversal_and_out_of_root(
    tmp_path: Path, lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]
) -> None:
    """Scenario 6: Structural path traversal (../ and out-of-root) is blocked."""
    cfg, _, _ = lab_env
    ws = tmp_path / "workspace"
    ws.mkdir()
    spec = PolicyFileSpec(
        version="1.0",
        rules=[ServerPolicyRule(server_id="fs-mcp", allowed_tools=["read_file"], allowed_paths=[str(ws)])],
    )
    engine = PolicyEngine(cfg, policy_spec=spec)
    dec = engine.evaluate_tool_call("read_file", {"path": str(ws / ".." / "secret.txt")}, server_id="fs-mcp")
    assert dec.allowed is False
    assert dec.rule_id == "allowed_paths_violation"


def test_07_unapproved_unregistered_server_blocked(lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]) -> None:
    """Scenario 7: Unapproved/unregistered MCP server is blocked by strict attestation & default_deny."""
    cfg, vault, ledger = lab_env
    att = AttestationEngine(vault, ledger, cfg)
    ok, _, reason = att.verify_or_pin_workload("rogue-mcp", None, tofu=False)
    assert ok is False
    assert "not pinned" in reason.lower()

    engine = PolicyEngine(cfg, policy_spec=PolicyFileSpec(version="1.0", default_deny=True, rules=[]))
    dec = engine.evaluate_tool_call("any_tool", {}, server_id="rogue-mcp")
    assert dec.allowed is False
    assert dec.rule_id == "default_deny_no_rule"


def test_08_unauthorized_self_approval_rejected(lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]) -> None:
    """Scenario 8: Low-privilege employee attempting self-approval is rejected server-side."""
    _, _, ledger = lab_env
    gov = GovernanceEngine(ledger, ledger.config)
    gov.register_user("alice", Role.EMPLOYEE)
    req = gov.submit_request("alice", "mcp_server", "prod-db", "tools:read", "debug", 30)
    with pytest.raises(PermissionError):
        gov.manager_review(req.request_id, "alice", approve=True)


def test_09_audit_modification_and_deletion_detected(lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]) -> None:
    """Scenario 9: Audit ledger modification and row deletion are both detected by verify_chain()."""
    cfg, vault, ledger = lab_env
    ledger.record(actor="a1", action="E1", resource="r1", policy_decision="ALLOW")
    ledger.record(actor="a2", action="E2", resource="r2", policy_decision="ALLOW")
    ledger.record(actor="a3", action="E3", resource="r3", policy_decision="ALLOW")

    conn = sqlite3.connect(cfg.db_path)
    try:
        with conn:
            conn.execute("DELETE FROM audit_events WHERE seq = 2")
            conn.execute("UPDATE audit_events SET action = 'TAMPERED' WHERE seq = 1")
    finally:
        conn.close()

    res = ledger.verify_chain()
    assert res.valid is False
    assert any("event_hash mismatch" in e for e in res.errors)
    assert any("sequence gap" in e or "prev_hash mismatch" in e for e in res.errors)


def test_10_privilege_escalation_expired_grant_and_unapproved_high_risk(
    lab_env: tuple[AttestConfig, CryptoVault, AuditLedger]
) -> None:
    """Scenario 10: Expired grant is rejected and unapproved high-risk tool fails closed."""
    cfg, _, ledger = lab_env
    gov = GovernanceEngine(ledger, cfg)
    gov.register_user("alice", Role.EMPLOYEE)
    gov.register_user("bob", Role.MANAGER)
    gov.register_user("carol", Role.SECURITY_SPECIALIST)

    req = gov.submit_request("alice", "mcp_server", "prod-db", "tools:read", "triage", 10)
    gov.manager_review(req.request_id, "bob", approve=True)
    _, grant = gov.security_review(req.request_id, "carol", approve=True)
    assert grant is not None

    expired_at = datetime.now(timezone.utc) + timedelta(minutes=11)
    assert gov.check_grant("alice", "prod-db", now_override=expired_at) is None

    engine = PolicyEngine(cfg)
    dec = engine.evaluate_tool_call("exec_admin", {"cmd": "whoami"})
    assert dec.allowed is False
    assert dec.rule_id == "quorum_required"
