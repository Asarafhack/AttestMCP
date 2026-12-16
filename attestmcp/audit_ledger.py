"""Tamper-Evident Hash-Chained Audit Ledger for AttestMCP.

Every security event is recorded in SQLite with:
- SHA-256 hash chaining (`prev_hash` -> `event_hash`)
- Ed25519 digital signature over `event_hash`

Note on tamper detection vs. immutable storage:
SQLite hash chaining + Ed25519 signatures detect local modification, deletion,
or reordering of audit rows (tamper-evidence). For genuine immutability against
an attacker with host root + signing-key access, export events to an external
append-only / WORM SIEM sink.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Optional

from pydantic import BaseModel

from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault

GENESIS_HASH = "0" * 64


class AuditEvent(BaseModel):
    seq: int
    event_id: str
    timestamp: str
    actor: str
    action: str
    resource: str
    approval_ref: str
    policy_decision: str
    details: dict[str, Any]
    prev_hash: str
    event_hash: str
    ed25519_sig: str


class AuditVerificationResult(BaseModel):
    valid: bool
    checked_events: int
    errors: list[str]


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _compute_event_hash(
    event_id: str,
    timestamp: str,
    actor: str,
    action: str,
    resource: str,
    approval_ref: str,
    policy_decision: str,
    details_json: str,
    prev_hash: str,
) -> str:
    payload = _canonical_json(
        {
            "event_id": event_id,
            "timestamp": timestamp,
            "actor": actor,
            "action": action,
            "resource": resource,
            "approval_ref": approval_ref,
            "policy_decision": policy_decision,
            "details_json": details_json,
            "prev_hash": prev_hash,
        }
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLedger:
    """Append-only logical audit ledger with SHA-256 chaining and Ed25519 signatures."""

    def __init__(self, vault: CryptoVault, config: Optional[AttestConfig] = None) -> None:
        self.vault = vault
        self.config = config or vault.config
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.config.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        return conn

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        self.config.home_dir.mkdir(parents=True, exist_ok=True)
        with self._db() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT UNIQUE NOT NULL,
                    timestamp TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    resource TEXT NOT NULL,
                    approval_ref TEXT NOT NULL DEFAULT '',
                    policy_decision TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    ed25519_sig TEXT NOT NULL
                );
                """
            )

    def record(
        self,
        actor: str,
        action: str,
        resource: str,
        policy_decision: str,
        approval_ref: str = "",
        details: Optional[dict[str, Any]] = None,
    ) -> AuditEvent:
        """Append a signed, hash-chained event to the audit ledger."""
        event_id = str(uuid.uuid4())
        timestamp = datetime.now(timezone.utc).isoformat()
        details_dict = details or {}
        details_json = _canonical_json(details_dict)

        with self._db() as conn:
            last = conn.execute(
                "SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = str(last["event_hash"]) if last else GENESIS_HASH

            event_hash = _compute_event_hash(
                event_id=event_id,
                timestamp=timestamp,
                actor=actor,
                action=action,
                resource=resource,
                approval_ref=approval_ref,
                policy_decision=policy_decision,
                details_json=details_json,
                prev_hash=prev_hash,
            )
            sig = self.vault.sign(event_hash.encode("ascii"))

            cur = conn.execute(
                """
                INSERT INTO audit_events
                (event_id, timestamp, actor, action, resource, approval_ref,
                 policy_decision, details_json, prev_hash, event_hash, ed25519_sig)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    timestamp,
                    actor,
                    action,
                    resource,
                    approval_ref,
                    policy_decision,
                    details_json,
                    prev_hash,
                    event_hash,
                    sig,
                ),
            )
            seq = int(cur.lastrowid or 0)

        event = AuditEvent(
            seq=seq,
            event_id=event_id,
            timestamp=timestamp,
            actor=actor,
            action=action,
            resource=resource,
            approval_ref=approval_ref,
            policy_decision=policy_decision,
            details=details_dict,
            prev_hash=prev_hash,
            event_hash=event_hash,
            ed25519_sig=sig,
        )

        # Also append structured JSONL for live tailing / monitor TUI
        try:
            with self.config.events_log_path.open("a", encoding="utf-8") as fh:
                fh.write(event.model_dump_json() + "\n")
        except OSError:
            pass

        return event

    def list_events(self, limit: int = 50) -> list[AuditEvent]:
        """Return the most recent audit events (newest first)."""
        with self._db() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events ORDER BY seq DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            AuditEvent(
                seq=int(r["seq"]),
                event_id=r["event_id"],
                timestamp=r["timestamp"],
                actor=r["actor"],
                action=r["action"],
                resource=r["resource"],
                approval_ref=r["approval_ref"],
                policy_decision=r["policy_decision"],
                details=json.loads(r["details_json"]),
                prev_hash=r["prev_hash"],
                event_hash=r["event_hash"],
                ed25519_sig=r["ed25519_sig"],
            )
            for r in rows
        ]

    def verify_chain(self) -> AuditVerificationResult:
        """Verify SHA-256 hash chaining and Ed25519 signatures for all audit events."""
        errors: list[str] = []
        with self._db() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()

        expected_prev = GENESIS_HASH
        for idx, r in enumerate(rows):
            seq = int(r["seq"])
            if seq != idx + 1:
                errors.append(
                    f"seq={seq}: sequence gap detected (expected seq={idx + 1}; row deletion suspected)"
                )
            if r["prev_hash"] != expected_prev:
                errors.append(
                    f"seq={seq}: prev_hash mismatch (expected {expected_prev[:12]}..., got {r['prev_hash'][:12]}...)"
                )

            recomputed = _compute_event_hash(
                event_id=r["event_id"],
                timestamp=r["timestamp"],
                actor=r["actor"],
                action=r["action"],
                resource=r["resource"],
                approval_ref=r["approval_ref"],
                policy_decision=r["policy_decision"],
                details_json=r["details_json"],
                prev_hash=r["prev_hash"],
            )
            if recomputed != r["event_hash"]:
                errors.append(f"seq={seq}: event_hash mismatch (record tampered)")

            if not self.vault.verify(r["event_hash"].encode("ascii"), r["ed25519_sig"]):
                errors.append(f"seq={seq}: invalid Ed25519 signature")

            expected_prev = r["event_hash"]

        return AuditVerificationResult(
            valid=len(errors) == 0,
            checked_events=len(rows),
            errors=errors,
        )

    def export_jsonl(self) -> str:
        """Export all audit events in chronological order as JSON Lines."""
        with self._db() as conn:
            rows = conn.execute("SELECT * FROM audit_events ORDER BY seq ASC").fetchall()
        lines = []
        for r in rows:
            ev = AuditEvent(
                seq=int(r["seq"]),
                event_id=r["event_id"],
                timestamp=r["timestamp"],
                actor=r["actor"],
                action=r["action"],
                resource=r["resource"],
                approval_ref=r["approval_ref"],
                policy_decision=r["policy_decision"],
                details=json.loads(r["details_json"]),
                prev_hash=r["prev_hash"],
                event_hash=r["event_hash"],
                ed25519_sig=r["ed25519_sig"],
            )
            lines.append(ev.model_dump_json())
        return "\n".join(lines)
