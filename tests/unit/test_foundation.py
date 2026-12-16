"""Hardening Step A Unit Tests: Vault KEK, Version History, YAML Policies, Audit Integrity."""

from __future__ import annotations

import base64
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pydantic import ValidationError

from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault, ENV_MASTER_KEY
from attestmcp.policy_engine import PolicyEngine, load_policy_file


def test_kek_stored_in_keyring_or_env_and_wrong_kek_fails_decryption(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Secrets encrypted with one KEK must fail to decrypt if the KEK changes, with no master.key on disk."""
    kek_bytes = AESGCM.generate_key(bit_length=256)
    monkeypatch.setenv(ENV_MASTER_KEY, base64.b64encode(kek_bytes).decode("ascii"))

    cfg = AttestConfig(home_dir=tmp_path / ".attestmcp")
    vault = CryptoVault(cfg)
    info = vault.initialize()

    assert info["master_key_location"] == f"env:{ENV_MASTER_KEY}"
    assert not (cfg.home_dir / "master.key").exists()

    vault.set_secret("API_TOKEN", "super-secret-token-123")
    assert vault.get_secret("API_TOKEN") == "super-secret-token-123"

    # Change the KEK to a different 256-bit key -> AES-GCM authentication tag must fail
    wrong_kek = AESGCM.generate_key(bit_length=256)
    monkeypatch.setenv(ENV_MASTER_KEY, base64.b64encode(wrong_kek).decode("ascii"))
    vault_wrong = CryptoVault(cfg)
    with pytest.raises(InvalidTag):
        vault_wrong.get_secret("API_TOKEN")


def test_secret_expiration_revocation_and_rotation_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Expired or revoked secrets cannot be retrieved; rotation keeps version history and revokes old versions."""
    monkeypatch.delenv(ENV_MASTER_KEY, raising=False)
    cfg = AttestConfig(home_dir=tmp_path / ".attestmcp")
    vault = CryptoVault(cfg)
    info = vault.initialize()
    assert info["master_key_location"].startswith("keyring:")
    assert not (cfg.home_dir / "master.key").exists()

    # 1. TTL / Expiration check
    vault.set_secret("SHORT_LIVED_KEY", "ephemeral-val", ttl_seconds=10)
    assert vault.get_secret("SHORT_LIVED_KEY") == "ephemeral-val"
    expired_time = datetime.now(timezone.utc) + timedelta(seconds=11)
    with pytest.raises(PermissionError, match="expired"):
        vault.get_secret("SHORT_LIVED_KEY", now_override=expired_time)

    # 2. Rotation preserves version history and revokes old version
    vault.set_secret("LONG_LIVED_KEY", "v1-secret")
    rotated_count = vault.rotate_master_key()
    assert rotated_count >= 1
    assert vault.get_secret("LONG_LIVED_KEY") == "v1-secret"

    history = vault.get_secret_history("LONG_LIVED_KEY")
    assert len(history) == 2
    assert history[0].version == 1 and history[0].revoked is True
    assert history[1].version == 2 and history[1].revoked is False

    # Old version cannot be retrieved directly
    with pytest.raises(PermissionError, match="revoked"):
        vault.get_secret("LONG_LIVED_KEY", version=1)

    # Explicit revocation blocks current version
    assert vault.revoke_secret("LONG_LIVED_KEY") is True
    with pytest.raises(PermissionError, match="revoked"):
        vault.get_secret("LONG_LIVED_KEY")


def test_yaml_policy_validation_and_structural_allowed_paths(tmp_path: Path) -> None:
    """Invalid YAML policies are rejected; valid policies enforce structural allowed_paths & read_only."""
    bad_yaml = tmp_path / "bad_policy.yaml"
    bad_yaml.write_text("version: '1.0'\nrules:\n  - server_id: ''\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_policy_file(bad_yaml)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    outside = tmp_path / "secrets"
    outside.mkdir()

    good_yaml = tmp_path / "good_policy.yaml"
    good_yaml.write_text(
        f"""
version: "1.0"
default_deny: true
rules:
  - server_id: "fs-mcp"
    allowed_tools: ["read_file"]
    allowed_paths: ["{workspace.as_posix()}"]
    read_only: true
    dry_run: false
""",
        encoding="utf-8",
    )

    spec = load_policy_file(good_yaml)
    engine = PolicyEngine(policy_spec=spec)

    # Allowed path inside workspace succeeds
    ok = engine.evaluate_tool_call(
        "read_file", {"path": str(workspace / "notes.txt")}, server_id="fs-mcp"
    )
    assert ok.allowed is True

    # Traversal escaping workspace is blocked structurally
    trav = engine.evaluate_tool_call(
        "read_file", {"path": str(workspace / ".." / "secrets" / "key.txt")}, server_id="fs-mcp"
    )
    assert trav.allowed is False

    # Absolute path outside workspace (without '..') is ALSO blocked structurally
    out_root = engine.evaluate_tool_call(
        "read_file", {"path": str(outside / "key.txt")}, server_id="fs-mcp"
    )
    assert out_root.allowed is False
    assert out_root.rule_id == "allowed_paths_violation"

    # Unlisted tool blocked
    unlisted = engine.evaluate_tool_call(
        "write_file", {"path": str(workspace / "a.txt")}, server_id="fs-mcp"
    )
    assert unlisted.allowed is False
    assert unlisted.rule_id == "tool_not_allowlisted"


def test_audit_chain_detects_modified_and_deleted_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Audit verification detects both row modification and row deletion."""
    monkeypatch.setenv(
        ENV_MASTER_KEY, base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
    )
    cfg = AttestConfig(home_dir=tmp_path / ".attestmcp")
    vault = CryptoVault(cfg)
    vault.initialize()
    ledger = AuditLedger(vault, cfg)

    ledger.record(actor="u1", action="ACT1", resource="res1", policy_decision="ALLOW")
    ledger.record(actor="u2", action="ACT2", resource="res2", policy_decision="ALLOW")
    ledger.record(actor="u3", action="ACT3", resource="res3", policy_decision="DENY")

    assert ledger.verify_chain().valid is True

    # Delete middle row (seq=2) -> must be detected by both sequence gap and prev_hash mismatch
    conn = sqlite3.connect(cfg.db_path)
    try:
        with conn:
            conn.execute("DELETE FROM audit_events WHERE seq = 2")
    finally:
        conn.close()

    res_deleted = ledger.verify_chain()
    assert res_deleted.valid is False
    assert any("sequence gap" in e or "prev_hash mismatch" in e for e in res_deleted.errors)

    # Restore clean ledger and test modification of row 1
    cfg2 = AttestConfig(home_dir=tmp_path / ".attestmcp2")
    vault2 = CryptoVault(cfg2)
    vault2.initialize()
    ledger2 = AuditLedger(vault2, cfg2)
    ledger2.record(actor="u1", action="ACT1", resource="res1", policy_decision="ALLOW")
    ledger2.record(actor="u2", action="ACT2", resource="res2", policy_decision="ALLOW")

    conn2 = sqlite3.connect(cfg2.db_path)
    try:
        with conn2:
            conn2.execute("UPDATE audit_events SET action = 'FORGED' WHERE seq = 1")
    finally:
        conn2.close()

    res_mod = ledger2.verify_chain()
    assert res_mod.valid is False
    assert any("event_hash mismatch" in e for e in res_mod.errors)
