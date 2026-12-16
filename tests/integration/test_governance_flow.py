"""Integration Tests for Enterprise Governance CLI & Server-Side RBAC."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from typer.testing import CliRunner

from attestmcp.audit_ledger import AuditLedger
from attestmcp.cli import app
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault, ENV_MASTER_KEY
from attestmcp.governance import GovernanceEngine, RequestStatus, Role

runner = CliRunner()


def test_governance_server_side_rbac_and_ttl_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify employee self-approval rejection, 2-stage manager+security flow, and TTL expiry."""
    monkeypatch.setenv(
        ENV_MASTER_KEY, base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
    )
    cfg = AttestConfig(home_dir=tmp_path / ".attestmcp")
    vault = CryptoVault(cfg)
    vault.initialize()
    ledger = AuditLedger(vault, cfg)
    gov = GovernanceEngine(ledger, cfg)

    gov.register_user("alice", Role.EMPLOYEE)
    gov.register_user("bob", Role.MANAGER)
    gov.register_user("carol", Role.SECURITY_SPECIALIST)

    req = gov.submit_request(
        requester="alice",
        resource_type="mcp_server",
        resource_name="prod-db",
        permissions="tools:read",
        business_reason="debug order latency",
        duration_minutes=60,
    )
    assert req.status == RequestStatus.PENDING_MANAGER

    # Employee attempting to self-approve is rejected server-side
    with pytest.raises(PermissionError):
        gov.manager_review(req.request_id, "alice", approve=True)

    # Manager approval moves to PENDING_SECURITY (not yet granted)
    req = gov.manager_review(req.request_id, "bob", approve=True)
    assert req.status == RequestStatus.PENDING_SECURITY
    assert gov.check_grant("alice", "prod-db") is None

    # Security specialist approval activates time-limited grant
    req, grant = gov.security_review(req.request_id, "carol", approve=True)
    assert req.status == RequestStatus.APPROVED
    assert grant is not None
    assert gov.check_grant("alice", "prod-db") is not None

    # Access automatically denied once TTL (60m) expires
    after_ttl = datetime.now(timezone.utc) + timedelta(minutes=61)
    assert gov.check_grant("alice", "prod-db", now_override=after_ttl) is None


def test_governance_cli_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify `attestmcp access request/approve/status/revoke` CLI commands end-to-end."""
    home_dir = tmp_path / ".attestmcp"
    monkeypatch.setenv("ATTESTMCP_HOME", str(home_dir))
    monkeypatch.setenv(
        ENV_MASTER_KEY, base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
    )

    assert runner.invoke(app, ["init"]).exit_code == 0

    r1 = runner.invoke(
        app,
        [
            "access",
            "request",
            "--user",
            "alice",
            "--role",
            "employee",
            "--resource",
            "prod-db",
            "--reason",
            "debug order latency",
            "--ttl",
            "60",
        ],
    )
    assert r1.exit_code == 0, r1.output
    req_id = next(tok for tok in r1.output.split() if tok.startswith("req_"))

    # Employee self-approve via CLI fails with exit code 1
    bad = runner.invoke(app, ["access", "approve", req_id, "--actor", "alice", "--role", "employee"])
    assert bad.exit_code == 1

    # Manager approves
    m_res = runner.invoke(app, ["access", "approve", req_id, "--actor", "bob", "--role", "manager"])
    assert m_res.exit_code == 0, m_res.output
    assert "pending_security" in m_res.output

    # Security specialist approves
    s_res = runner.invoke(
        app, ["access", "approve", req_id, "--actor", "carol", "--role", "security_specialist"]
    )
    assert s_res.exit_code == 0, s_res.output
    assert "approved" in s_res.output

    # Status check
    st = runner.invoke(app, ["access", "status", req_id])
    assert st.exit_code == 0
    assert "approved" in st.output

    # Revoke
    rev = runner.invoke(
        app, ["access", "revoke", req_id, "--actor", "carol", "--role", "security_specialist"]
    )
    assert rev.exit_code == 0, rev.output
    assert "Revoked" in rev.output
