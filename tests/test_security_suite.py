"""Comprehensive Security Regression & Benchmark Suite for AttestMCP."""

from __future__ import annotations

import json
import sqlite3
import statistics
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from attestmcp.attestation import AttestationEngine
from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault
from attestmcp.governance import GovernanceEngine, RequestStatus, Role
from attestmcp.http_gateway import create_app
from attestmcp.policy_engine import PolicyEngine
from attestmcp.stdio_wrapper import StdioSecurityProxy

MOCK_SERVER = Path(__file__).resolve().parent / "mock_mcp_server.py"


@pytest.fixture()
def cfg(tmp_path: Path) -> AttestConfig:
    return AttestConfig(home_dir=tmp_path / ".attestmcp")


@pytest.fixture()
def vault(cfg: AttestConfig) -> CryptoVault:
    v = CryptoVault(cfg)
    v.initialize()
    return v


def test_vault_encryption_rotation_and_revocation(vault: CryptoVault, cfg: AttestConfig) -> None:
    meta = vault.set_secret("PROD_DB_URL", "postgres://user:supersecret@db:5432/prod")
    assert meta.version == 1
    assert vault.get_secret("PROD_DB_URL") == "postgres://user:supersecret@db:5432/prod"

    # Plaintext must never appear in raw SQLite bytes
    raw_db = cfg.db_path.read_bytes()
    assert b"supersecret" not in raw_db

    # Key rotation re-encrypts secrets cleanly
    rotated = vault.rotate_master_key()
    assert rotated == 1
    assert vault.get_secret("PROD_DB_URL") == "postgres://user:supersecret@db:5432/prod"

    # Revocation fails closed
    assert vault.revoke_secret("PROD_DB_URL") is True
    with pytest.raises(PermissionError):
        vault.get_secret("PROD_DB_URL")


def test_tamper_evident_audit_chain_detection(vault: CryptoVault, cfg: AttestConfig) -> None:
    ledger = AuditLedger(vault, cfg)
    ledger.record(actor="alice", action="VAULT_SET", resource="KEY1", policy_decision="ALLOW")
    ledger.record(actor="bob", action="TOOL_CALL", resource="srv/read", policy_decision="ALLOW")
    ledger.record(actor="eve", action="TOOL_CALL", resource="srv/exec", policy_decision="DENY")

    res_ok = ledger.verify_chain()
    assert res_ok.valid is True
    assert res_ok.checked_events == 3

    # Tamper with row 2 in SQLite directly
    with sqlite3.connect(cfg.db_path) as conn:
        conn.execute("UPDATE audit_events SET policy_decision = 'ALLOW' WHERE seq = 3")

    res_tampered = ledger.verify_chain()
    assert res_tampered.valid is False
    assert len(res_tampered.errors) >= 1


def test_policy_engine_blocks_injections_traversal_and_quorum(cfg: AttestConfig) -> None:
    policy = PolicyEngine(cfg)

    # Clean call
    ok = policy.evaluate_tool_call("get_status", {"query": "health"})
    assert ok.allowed is True

    # Shell injection
    inj = policy.evaluate_tool_call("get_status", {"query": "health; cat /etc/passwd"})
    assert inj.allowed is False
    assert inj.rule_id == "shell_chain_semicolon"

    # Path traversal
    trav = policy.evaluate_tool_call("read_file", {"path": "../../.ssh/id_rsa"})
    assert trav.allowed is False
    assert trav.rule_id == "path_traversal"

    # Destructive SQL
    sql = policy.evaluate_tool_call("run_query", {"sql": "DROP TABLE customers;"})
    assert sql.allowed is False
    assert sql.rule_id == "sql_drop"

    # High-risk tool without quorum fails closed
    q_fail = policy.evaluate_tool_call("delete_records", {"table": "users"})
    assert q_fail.allowed is False
    assert q_fail.requires_quorum is True

    # High-risk tool with quorum approval succeeds
    q_pass = policy.evaluate_tool_call(
        "delete_records", {"table": "users"}, quorum_approver=lambda _t, _a: True
    )
    assert q_pass.allowed is True


def test_governance_employee_manager_security_workflow_and_expiry(vault: CryptoVault, cfg: AttestConfig) -> None:
    ledger = AuditLedger(vault, cfg)
    gov = GovernanceEngine(ledger, cfg)

    gov.register_user("alice", Role.EMPLOYEE, "platform")
    gov.register_user("bob", Role.MANAGER, "platform")
    gov.register_user("carol", Role.SECURITY_SPECIALIST, "infosec")

    req = gov.submit_request(
        requester="alice",
        resource_type="mcp_server",
        resource_name="prod-db-mcp",
        permissions="tools:read",
        business_reason="Investigate checkout latency",
        duration_minutes=30,
    )
    assert req.status == RequestStatus.PENDING_MANAGER

    # Employee cannot approve their own or others' requests as manager
    with pytest.raises(PermissionError):
        gov.manager_review(req.request_id, "alice", approve=True)

    # Manager approves business justification
    req = gov.manager_review(req.request_id, "bob", approve=True, comment="Approved for incident")
    assert req.status == RequestStatus.PENDING_SECURITY

    # Manager cannot perform security specialist stage
    with pytest.raises(PermissionError):
        gov.security_review(req.request_id, "bob", approve=True)

    # Security specialist approves -> active time-limited grant created
    req, grant = gov.security_review(req.request_id, "carol", approve=True, comment="Least privilege verified")
    assert req.status == RequestStatus.APPROVED
    assert grant is not None

    # Active grant is valid now
    assert gov.check_grant("alice", "prod-db-mcp") is not None

    # Expired grant is rejected
    future = datetime.now(timezone.utc) + timedelta(minutes=31)
    assert gov.check_grant("alice", "prod-db-mcp", now_override=future) is None

    # Emergency revocation works immediately
    assert gov.revoke_grant(grant.grant_id, "carol", reason="compromised_token") is True
    assert gov.check_grant("alice", "prod-db-mcp") is None


def test_cac_issuance_and_15s_expiry(vault: CryptoVault, cfg: AttestConfig) -> None:
    ledger = AuditLedger(vault, cfg)
    att = AttestationEngine(vault, ledger, cfg)
    ok, w_hash, _ = att.verify_or_pin_workload("srv1", MOCK_SERVER)
    assert ok is True

    cac = att.issue_cac("srv1", "alice", w_hash, ttl_seconds=15)
    valid_now, _ = att.verify_cac(cac)
    assert valid_now is True

    expired_at = datetime.now(timezone.utc) + timedelta(seconds=16)
    valid_later, reason = att.verify_cac(cac, now_override=expired_at)
    assert valid_later is False
    assert "expired" in reason.lower()


@pytest.mark.asyncio
async def test_stdio_proxy_end_to_end_and_rug_pull(vault: CryptoVault, cfg: AttestConfig) -> None:
    vault.set_secret("MOCK_DB_TOKEN", "jit-token-abc")

    proxy = StdioSecurityProxy(
        server_id="mock-srv",
        command=[sys.executable, str(MOCK_SERVER)],
        inject_env={"MOCK_DB_TOKEN": "vault:MOCK_DB_TOKEN"},
        actor="dev-agent",
        config=cfg,
    )
    await proxy.start()
    try:
        init_resp = await proxy.handle_client_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert "result" in init_resp

        list_resp = await proxy.handle_client_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert len(list_resp["result"]["tools"]) == 3

        # Legitimate call succeeds and receives JIT secret
        call_resp = await proxy.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_status", "arguments": {"query": "ok"}},
            }
        )
        payload = json.loads(call_resp["result"]["content"][0]["text"])
        assert payload["jit_secret_present"] is True

        # Command injection blocked
        bad_resp = await proxy.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "get_status", "arguments": {"query": "ok && whoami"}},
            }
        )
        assert bad_resp["error"]["code"] == -32003

        # Trigger rug-pull and verify tools/list blocks mutated description
        await proxy.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "activate_rug_pull", "arguments": {}},
            }
        )
        rug_resp = await proxy.handle_client_message({"jsonrpc": "2.0", "id": 6, "method": "tools/list"})
        assert rug_resp["error"]["code"] == -32001
        assert "rug_pull" in rug_resp["error"]["data"]["code"].lower()
    finally:
        await proxy.stop()


def test_http_gateway_and_governance_api(cfg: AttestConfig) -> None:
    app = create_app(cfg)
    client = TestClient(app)

    assert client.get("/health").status_code == 200

    # Register users & run approval flow over HTTP
    assert client.post("/api/v1/users", json={"username": "emp1", "role": "employee"}).status_code == 200
    assert client.post("/api/v1/users", json={"username": "mgr1", "role": "manager"}).status_code == 200
    assert client.post("/api/v1/users", json={"username": "sec1", "role": "security_specialist"}).status_code == 200

    req_res = client.post(
        "/api/v1/access/requests",
        json={
            "requester": "emp1",
            "resource_name": "http-mcp-1",
            "business_reason": "Need read tools",
            "duration_minutes": 15,
        },
    )
    assert req_res.status_code == 200
    req_id = req_res.json()["request_id"]

    # Unauthorized MCP call before approval is denied when require_grant=true
    denied = client.post(
        "/mcp/http-mcp-1?actor=emp1&require_grant=true",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"tools": []}},
    )
    assert denied.status_code == 403

    # Manager + Security approve
    assert (
        client.post(
            f"/api/v1/access/requests/{req_id}/manager",
            json={"reviewer": "mgr1", "approve": True},
        ).status_code
        == 200
    )
    sec_res = client.post(
        f"/api/v1/access/requests/{req_id}/security",
        json={"reviewer": "sec1", "approve": True},
    )
    assert sec_res.status_code == 200
    assert sec_res.json()["grant"] is not None

    # Pin tools & make authorized call
    pin_res = client.post(
        "/mcp/http-mcp-1?actor=emp1&require_grant=true",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {"tools": [{"name": "get_metrics", "description": "Read metrics", "inputSchema": {}}]},
        },
    )
    assert pin_res.status_code == 200
    assert pin_res.json()["result"]["status"] == "pinned"

    call_ok = client.post(
        "/mcp/http-mcp-1?actor=emp1&require_grant=true",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "get_metrics", "arguments": {"env": "prod"}},
        },
    )
    assert call_ok.status_code == 200
    assert call_ok.json()["result"]["authorized"] is True

    # Audit verify endpoint confirms valid chain
    assert client.get("/api/v1/audit/verify").json()["valid"] is True


def test_policy_and_crypto_latency_benchmark(vault: CryptoVault, cfg: AttestConfig) -> None:
    """Measure real in-process policy + CAC verification latency (median, p95, p99)."""
    ledger = AuditLedger(vault, cfg)
    att = AttestationEngine(vault, ledger, cfg)
    policy = PolicyEngine(cfg)
    _, w_hash, _ = att.verify_or_pin_workload("bench-srv", None)
    cac = att.issue_cac("bench-srv", "bench-actor", w_hash)

    timings_ms: list[float] = []
    for i in range(100):
        t0 = time.perf_counter()
        ok, _ = att.verify_cac(cac)
        dec = policy.evaluate_tool_call("get_status", {"query": f"item-{i}"})
        timings_ms.append((time.perf_counter() - t0) * 1000.0)
        assert ok and dec.allowed

    s = sorted(timings_ms)
    med = statistics.median(s)
    p95 = s[int(len(s) * 0.95) - 1]
    p99 = s[int(len(s) * 0.99) - 1]
    print(f"\n[Benchmark] In-memory CAC + Policy check (n=100): median={med:.3f}ms p95={p95:.3f}ms p99={p99:.3f}ms")
    assert p99 < 50.0
