"""3-Point Composite Attestation Engine for AttestMCP.

Verifies:
1. Workload Integrity: SHA-256 hash of the MCP server entrypoint/script.
2. Anti-Rug-Pull Tool Schema Pinning: Canonical SHA-256 of each tool's name,
   description, and inputSchema from `tools/list`.
3. Runtime Context & Composite Attestation Certificate (CAC): Short-lived
   (default 15s) Ed25519-signed certificate binding workload, schemas, and actor.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator, Optional

from pydantic import BaseModel

from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def hash_tool_definition(tool: dict[str, Any]) -> str:
    """Compute canonical SHA-256 hash of a tool's name, description, and inputSchema."""
    payload = canonical_json(
        {
            "name": tool.get("name", ""),
            "description": tool.get("description") or "",
            "inputSchema": tool.get("inputSchema") or {},
        }
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def hash_file_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a local file."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class CompositeAttestationCert(BaseModel):
    """Short-lived Ed25519-signed attestation certificate."""

    cert_id: str
    server_id: str
    actor: str
    workload_hash: str
    schema_root_hash: str
    issued_at: str
    expires_at: str
    signature: str


class AttestationResult(BaseModel):
    valid: bool
    reason: str
    code: str = "OK"
    cert: Optional[CompositeAttestationCert] = None
    changed_tools: list[str] = []


class AttestationEngine:
    """Manages workload pins, tool schema pins, and CAC issuance/verification."""

    def __init__(
        self, vault: CryptoVault, audit: AuditLedger, config: Optional[AttestConfig] = None
    ) -> None:
        self.vault = vault
        self.audit = audit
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
        with self._db() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS server_pins (
                    server_id TEXT PRIMARY KEY,
                    entrypoint TEXT NOT NULL,
                    workload_hash TEXT NOT NULL,
                    pinned_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS tool_pins (
                    server_id TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    schema_hash TEXT NOT NULL,
                    description TEXT NOT NULL,
                    pinned_at TEXT NOT NULL,
                    PRIMARY KEY (server_id, tool_name)
                );
                """
            )

    def verify_or_pin_workload(
        self, server_id: str, entrypoint: Optional[Path], tofu: bool = True
    ) -> tuple[bool, str, str]:
        """Verify workload SHA-256 against pin, or pin on first use if tofu=True."""
        if entrypoint is None or not entrypoint.exists() or not entrypoint.is_file():
            # Command without local file entrypoint (e.g. `npx ...` or remote HTTP);
            # hash the server_id string as logical identifier.
            current_hash = hashlib.sha256(f"logical:{server_id}".encode("utf-8")).hexdigest()
            ep_str = f"logical:{server_id}"
        else:
            current_hash = hash_file_sha256(entrypoint)
            ep_str = str(entrypoint.resolve())

        now = datetime.now(timezone.utc).isoformat()
        event_to_record: Optional[tuple[str, str, dict[str, Any]]] = None
        result: Optional[tuple[bool, str, str]] = None

        with self._db() as conn:
            row = conn.execute(
                "SELECT workload_hash, entrypoint FROM server_pins WHERE server_id = ?",
                (server_id,),
            ).fetchone()

            if row is None:
                if not tofu:
                    result = (False, current_hash, f"Server '{server_id}' is not pinned.")
                else:
                    conn.execute(
                        "INSERT INTO server_pins (server_id, entrypoint, workload_hash, pinned_at) VALUES (?, ?, ?, ?)",
                        (server_id, ep_str, current_hash, now),
                    )
                    event_to_record = (
                        "WORKLOAD_PINNED",
                        "ALLOW",
                        {"entrypoint": ep_str, "workload_hash": current_hash},
                    )
                    result = (True, current_hash, "Workload pinned on first use.")
            elif row["workload_hash"] != current_hash:
                event_to_record = (
                    "WORKLOAD_TAMPER_DETECTED",
                    "DENY",
                    {"expected_hash": row["workload_hash"], "actual_hash": current_hash},
                )
                result = (False, current_hash, "Workload binary/script SHA-256 mismatch.")
            else:
                result = (True, current_hash, "Workload hash verified.")

        if event_to_record is not None:
            action, decision, details = event_to_record
            self.audit.record(
                actor="attestation",
                action=action,
                resource=server_id,
                policy_decision=decision,
                details=details,
            )
        assert result is not None
        return result

    def verify_or_pin_tools(
        self, server_id: str, tools: list[dict[str, Any]], reapprove: bool = False
    ) -> AttestationResult:
        """Pin tools on first discovery or verify existing pins against rug-pull mutation."""
        now = datetime.now(timezone.utc).isoformat()
        changed: list[str] = []
        pinned_now = False

        with self._db() as conn:
            existing_rows = conn.execute(
                "SELECT tool_name, schema_hash FROM tool_pins WHERE server_id = ?",
                (server_id,),
            ).fetchall()
            existing = {r["tool_name"]: r["schema_hash"] for r in existing_rows}

            if not existing or reapprove:
                if reapprove:
                    conn.execute("DELETE FROM tool_pins WHERE server_id = ?", (server_id,))
                for t in tools:
                    name = str(t.get("name", ""))
                    if not name:
                        continue
                    sh = hash_tool_definition(t)
                    conn.execute(
                        """
                        INSERT INTO tool_pins (server_id, tool_name, schema_hash, description, pinned_at)
                        VALUES (?, ?, ?, ?, ?)
                        """,
                        (server_id, name, sh, str(t.get("description") or ""), now),
                    )
                pinned_now = True
            else:
                for t in tools:
                    name = str(t.get("name", ""))
                    if not name:
                        continue
                    sh = hash_tool_definition(t)
                    if name not in existing:
                        changed.append(f"{name} (new unapproved tool)")
                    elif existing[name] != sh:
                        changed.append(f"{name} (schema/description mutated)")

        if pinned_now:
            self.audit.record(
                actor="attestation",
                action="TOOL_SCHEMAS_PINNED",
                resource=server_id,
                policy_decision="ALLOW",
                details={"tool_count": len(tools), "reapprove": reapprove},
            )
            return AttestationResult(valid=True, reason="Tool schemas pinned.", code="PINNED")

        if changed:
            self.audit.record(
                actor="attestation",
                action="RUG_PULL_DETECTED",
                resource=server_id,
                policy_decision="DENY",
                details={"changed_tools": changed},
            )
            return AttestationResult(
                valid=False,
                reason=f"Tool schema integrity violation: {', '.join(changed)}",
                code="RUG_PULL_DETECTED",
                changed_tools=changed,
            )

        return AttestationResult(valid=True, reason="All tool schemas match pins.", code="OK")

    def verify_single_tool(self, server_id: str, tool_name: str, live_tool: Optional[dict[str, Any]] = None) -> bool:
        """Verify a tool is pinned and (if live definition provided) unchanged."""
        with self._db() as conn:
            row = conn.execute(
                "SELECT schema_hash FROM tool_pins WHERE server_id = ? AND tool_name = ?",
                (server_id, tool_name),
            ).fetchone()
        if not row:
            return False
        if live_tool is not None and hash_tool_definition(live_tool) != row["schema_hash"]:
            return False
        return True

    def issue_cac(
        self,
        server_id: str,
        actor: str,
        workload_hash: str,
        ttl_seconds: Optional[int] = None,
    ) -> CompositeAttestationCert:
        """Issue a short-lived Ed25519-signed Composite Attestation Certificate."""
        ttl = ttl_seconds or self.config.cac_ttl_seconds
        now_dt = datetime.now(timezone.utc)
        exp_dt = now_dt + timedelta(seconds=ttl)

        with self._db() as conn:
            rows = conn.execute(
                "SELECT tool_name, schema_hash FROM tool_pins WHERE server_id = ? ORDER BY tool_name",
                (server_id,),
            ).fetchall()
        schema_root = hashlib.sha256(
            canonical_json([(r["tool_name"], r["schema_hash"]) for r in rows]).encode("utf-8")
        ).hexdigest()

        cert_id = f"cac_{uuid.uuid4().hex[:12]}"
        issued_at = now_dt.isoformat()
        expires_at = exp_dt.isoformat()

        payload = canonical_json(
            {
                "cert_id": cert_id,
                "server_id": server_id,
                "actor": actor,
                "workload_hash": workload_hash,
                "schema_root_hash": schema_root,
                "issued_at": issued_at,
                "expires_at": expires_at,
            }
        ).encode("utf-8")
        sig = self.vault.sign(payload)

        return CompositeAttestationCert(
            cert_id=cert_id,
            server_id=server_id,
            actor=actor,
            workload_hash=workload_hash,
            schema_root_hash=schema_root,
            issued_at=issued_at,
            expires_at=expires_at,
            signature=sig,
        )

    def verify_cac(
        self, cert: CompositeAttestationCert, now_override: Optional[datetime] = None
    ) -> tuple[bool, str]:
        """Verify Ed25519 signature and expiration of a Composite Attestation Certificate."""
        now = now_override or datetime.now(timezone.utc)
        exp = datetime.fromisoformat(cert.expires_at)
        if now >= exp:
            return False, "Composite Attestation Certificate expired."

        payload = canonical_json(
            {
                "cert_id": cert.cert_id,
                "server_id": cert.server_id,
                "actor": cert.actor,
                "workload_hash": cert.workload_hash,
                "schema_root_hash": cert.schema_root_hash,
                "issued_at": cert.issued_at,
                "expires_at": cert.expires_at,
            }
        ).encode("utf-8")

        if not self.vault.verify(payload, cert.signature):
            return False, "Invalid CAC Ed25519 signature."
        return True, "CAC valid."

    def list_pins(self) -> list[dict[str, Any]]:
        """List all pinned servers and their tool counts."""
        with self._db() as conn:
            servers = conn.execute("SELECT * FROM server_pins ORDER BY server_id").fetchall()
            out = []
            for s in servers:
                cnt = conn.execute(
                    "SELECT COUNT(*) AS c FROM tool_pins WHERE server_id = ?", (s["server_id"],)
                ).fetchone()["c"]
                out.append(
                    {
                        "server_id": s["server_id"],
                        "entrypoint": s["entrypoint"],
                        "workload_hash": s["workload_hash"],
                        "pinned_at": s["pinned_at"],
                        "tool_count": int(cnt),
                    }
                )
            return out
