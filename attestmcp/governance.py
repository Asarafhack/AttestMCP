"""Enterprise Access Governance & Multi-Stage Approval Engine.

Implements genuine server-side RBAC and sequential approval workflows:
Employee -> Manager (business justification) -> Security Specialist (policy & risk) -> Active Time-Limited Grant.
"""

from __future__ import annotations

import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Iterator, Optional

from pydantic import BaseModel

from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig


class Role(str, Enum):
    EMPLOYEE = "employee"
    MANAGER = "manager"
    SECURITY_SPECIALIST = "security_specialist"
    ADMIN = "admin"


class RequestStatus(str, Enum):
    PENDING_MANAGER = "pending_manager"
    PENDING_SECURITY = "pending_security"
    APPROVED = "approved"
    REJECTED = "rejected"
    EXPIRED = "expired"


class UserRecord(BaseModel):
    user_id: str
    username: str
    role: Role
    department: str
    created_at: str


class AccessRequest(BaseModel):
    request_id: str
    requester_id: str
    resource_type: str
    resource_name: str
    permissions: str
    business_reason: str
    duration_minutes: int
    status: RequestStatus
    manager_id: Optional[str] = None
    manager_comment: str = ""
    security_id: Optional[str] = None
    security_comment: str = ""
    created_at: str
    updated_at: str


class AccessGrant(BaseModel):
    grant_id: str
    request_id: str
    user_id: str
    resource_name: str
    permissions: str
    granted_by: str
    expires_at: str
    revoked: bool
    revoked_reason: str = ""
    created_at: str


class GovernanceEngine:
    """SQLite-backed Employee -> Manager -> Security Specialist governance engine."""

    def __init__(self, audit: AuditLedger, config: Optional[AttestConfig] = None) -> None:
        self.audit = audit
        self.config = config or audit.config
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
                CREATE TABLE IF NOT EXISTS gov_users (
                    user_id TEXT PRIMARY KEY,
                    username TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL,
                    department TEXT NOT NULL DEFAULT 'engineering',
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gov_access_requests (
                    request_id TEXT PRIMARY KEY,
                    requester_id TEXT NOT NULL,
                    resource_type TEXT NOT NULL,
                    resource_name TEXT NOT NULL,
                    permissions TEXT NOT NULL,
                    business_reason TEXT NOT NULL,
                    duration_minutes INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    manager_id TEXT,
                    manager_comment TEXT NOT NULL DEFAULT '',
                    security_id TEXT,
                    security_comment TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS gov_access_grants (
                    grant_id TEXT PRIMARY KEY,
                    request_id TEXT NOT NULL,
                    user_id TEXT NOT NULL,
                    resource_name TEXT NOT NULL,
                    permissions TEXT NOT NULL,
                    granted_by TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    revoked_reason TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL
                );
                """
            )

    def register_user(
        self, username: str, role: Role, department: str = "engineering", user_id: Optional[str] = None
    ) -> UserRecord:
        uid = user_id or f"usr_{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()
        with self._db() as conn:
            conn.execute(
                """
                INSERT INTO gov_users (user_id, username, role, department, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(username) DO UPDATE SET role=excluded.role, department=excluded.department
                """,
                (uid, username, role.value, department, now),
            )
            row = conn.execute("SELECT * FROM gov_users WHERE username = ?", (username,)).fetchone()
        self.audit.record(
            actor="system",
            action="USER_REGISTERED",
            resource=username,
            policy_decision="ALLOW",
            details={"role": role.value, "department": department},
        )
        return UserRecord(
            user_id=row["user_id"],
            username=row["username"],
            role=Role(row["role"]),
            department=row["department"],
            created_at=row["created_at"],
        )

    def get_user(self, user_id_or_name: str) -> UserRecord:
        with self._db() as conn:
            row = conn.execute(
                "SELECT * FROM gov_users WHERE user_id = ? OR username = ?",
                (user_id_or_name, user_id_or_name),
            ).fetchone()
        if not row:
            raise KeyError(f"User '{user_id_or_name}' not found.")
        return UserRecord(
            user_id=row["user_id"],
            username=row["username"],
            role=Role(row["role"]),
            department=row["department"],
            created_at=row["created_at"],
        )

    def submit_request(
        self,
        requester: str,
        resource_type: str,
        resource_name: str,
        permissions: str,
        business_reason: str,
        duration_minutes: int = 60,
    ) -> AccessRequest:
        user = self.get_user(requester)
        if duration_minutes <= 0 or duration_minutes > 43200:
            raise ValueError("duration_minutes must be between 1 and 43200 (30 days).")
        req_id = f"req_{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc).isoformat()

        with self._db() as conn:
            conn.execute(
                """
                INSERT INTO gov_access_requests
                (request_id, requester_id, resource_type, resource_name, permissions,
                 business_reason, duration_minutes, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    req_id,
                    user.user_id,
                    resource_type,
                    resource_name,
                    permissions,
                    business_reason,
                    duration_minutes,
                    RequestStatus.PENDING_MANAGER.value,
                    now,
                    now,
                ),
            )
        self.audit.record(
            actor=user.username,
            action="ACCESS_REQUEST_CREATED",
            resource=resource_name,
            policy_decision="PENDING",
            approval_ref=req_id,
            details={"permissions": permissions, "duration_minutes": duration_minutes},
        )
        return self.get_request(req_id)

    def get_request(self, request_id: str) -> AccessRequest:
        with self._db() as conn:
            row = conn.execute(
                "SELECT * FROM gov_access_requests WHERE request_id = ?", (request_id,)
            ).fetchone()
        if not row:
            raise KeyError(f"Access request '{request_id}' not found.")
        return AccessRequest(
            request_id=row["request_id"],
            requester_id=row["requester_id"],
            resource_type=row["resource_type"],
            resource_name=row["resource_name"],
            permissions=row["permissions"],
            business_reason=row["business_reason"],
            duration_minutes=int(row["duration_minutes"]),
            status=RequestStatus(row["status"]),
            manager_id=row["manager_id"],
            manager_comment=row["manager_comment"],
            security_id=row["security_id"],
            security_comment=row["security_comment"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def list_requests(self, status: Optional[RequestStatus] = None) -> list[AccessRequest]:
        with self._db() as conn:
            if status:
                rows = conn.execute(
                    "SELECT * FROM gov_access_requests WHERE status = ? ORDER BY created_at DESC",
                    (status.value,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM gov_access_requests ORDER BY created_at DESC"
                ).fetchall()
        return [self.get_request(r["request_id"]) for r in rows]

    def manager_review(
        self, request_id: str, manager: str, approve: bool, comment: str = ""
    ) -> AccessRequest:
        mgr = self.get_user(manager)
        if mgr.role not in (Role.MANAGER, Role.ADMIN):
            self.audit.record(
                actor=mgr.username,
                action="UNAUTHORIZED_MANAGER_APPROVAL",
                resource=request_id,
                policy_decision="DENY",
                approval_ref=request_id,
                details={"role": mgr.role.value},
            )
            raise PermissionError(f"User '{mgr.username}' has role '{mgr.role.value}', not manager/admin.")

        req = self.get_request(request_id)
        if req.status != RequestStatus.PENDING_MANAGER:
            raise ValueError(f"Request '{request_id}' is in state '{req.status.value}', expected pending_manager.")
        if req.requester_id == mgr.user_id and mgr.role != Role.ADMIN:
            raise PermissionError("Self-approval by requester is prohibited.")

        new_status = RequestStatus.PENDING_SECURITY if approve else RequestStatus.REJECTED
        now = datetime.now(timezone.utc).isoformat()
        with self._db() as conn:
            conn.execute(
                """
                UPDATE gov_access_requests
                SET status = ?, manager_id = ?, manager_comment = ?, updated_at = ?
                WHERE request_id = ?
                """,
                (new_status.value, mgr.user_id, comment, now, request_id),
            )
        self.audit.record(
            actor=mgr.username,
            action="MANAGER_APPROVAL" if approve else "MANAGER_REJECTION",
            resource=req.resource_name,
            policy_decision="ALLOW" if approve else "DENY",
            approval_ref=request_id,
            details={"comment": comment},
        )
        return self.get_request(request_id)

    def security_review(
        self, request_id: str, specialist: str, approve: bool, comment: str = ""
    ) -> tuple[AccessRequest, Optional[AccessGrant]]:
        sec = self.get_user(specialist)
        if sec.role not in (Role.SECURITY_SPECIALIST, Role.ADMIN):
            self.audit.record(
                actor=sec.username,
                action="UNAUTHORIZED_SECURITY_APPROVAL",
                resource=request_id,
                policy_decision="DENY",
                approval_ref=request_id,
                details={"role": sec.role.value},
            )
            raise PermissionError(
                f"User '{sec.username}' has role '{sec.role.value}', not security_specialist/admin."
            )

        req = self.get_request(request_id)
        if req.status != RequestStatus.PENDING_SECURITY:
            raise ValueError(
                f"Request '{request_id}' is in state '{req.status.value}', expected pending_security."
            )

        new_status = RequestStatus.APPROVED if approve else RequestStatus.REJECTED
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        grant: Optional[AccessGrant] = None

        with self._db() as conn:
            conn.execute(
                """
                UPDATE gov_access_requests
                SET status = ?, security_id = ?, security_comment = ?, updated_at = ?
                WHERE request_id = ?
                """,
                (new_status.value, sec.user_id, comment, now, request_id),
            )
            if approve:
                grant_id = f"grt_{uuid.uuid4().hex[:10]}"
                expires_at = (now_dt + timedelta(minutes=req.duration_minutes)).isoformat()
                conn.execute(
                    """
                    INSERT INTO gov_access_grants
                    (grant_id, request_id, user_id, resource_name, permissions, granted_by, expires_at, revoked, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
                    """,
                    (
                        grant_id,
                        req.request_id,
                        req.requester_id,
                        req.resource_name,
                        req.permissions,
                        sec.user_id,
                        expires_at,
                        now,
                    ),
                )
                grant = AccessGrant(
                    grant_id=grant_id,
                    request_id=req.request_id,
                    user_id=req.requester_id,
                    resource_name=req.resource_name,
                    permissions=req.permissions,
                    granted_by=sec.user_id,
                    expires_at=expires_at,
                    revoked=False,
                    created_at=now,
                )

        self.audit.record(
            actor=sec.username,
            action="SECURITY_APPROVAL" if approve else "SECURITY_REJECTION",
            resource=req.resource_name,
            policy_decision="ALLOW" if approve else "DENY",
            approval_ref=grant.grant_id if grant else request_id,
            details={"comment": comment},
        )
        return self.get_request(request_id), grant

    def check_grant(self, user_or_id: str, resource_name: str, now_override: Optional[datetime] = None) -> Optional[AccessGrant]:
        """Return an active, non-expired, non-revoked grant for user + resource, or None."""
        user = self.get_user(user_or_id)
        now = now_override or datetime.now(timezone.utc)
        with self._db() as conn:
            rows = conn.execute(
                """
                SELECT * FROM gov_access_grants
                WHERE user_id = ? AND resource_name = ? AND revoked = 0
                ORDER BY created_at DESC
                """,
                (user.user_id, resource_name),
            ).fetchall()

        for r in rows:
            exp = datetime.fromisoformat(r["expires_at"])
            if exp > now:
                return AccessGrant(
                    grant_id=r["grant_id"],
                    request_id=r["request_id"],
                    user_id=r["user_id"],
                    resource_name=r["resource_name"],
                    permissions=r["permissions"],
                    granted_by=r["granted_by"],
                    expires_at=r["expires_at"],
                    revoked=bool(r["revoked"]),
                    revoked_reason=r["revoked_reason"],
                    created_at=r["created_at"],
                )
        return None

    def revoke_grant(self, grant_id: str, actor: str, reason: str = "emergency_revocation") -> bool:
        user = self.get_user(actor)
        if user.role not in (Role.SECURITY_SPECIALIST, Role.ADMIN):
            raise PermissionError("Only security_specialist or admin can revoke active grants.")
        with self._db() as conn:
            cur = conn.execute(
                "UPDATE gov_access_grants SET revoked = 1, revoked_reason = ? "
                "WHERE grant_id = ? OR request_id = ?",
                (reason, grant_id, grant_id),
            )
            updated = cur.rowcount > 0
        if updated:
            self.audit.record(
                actor=user.username,
                action="GRANT_REVOKED",
                resource=grant_id,
                policy_decision="DENY",
                approval_ref=grant_id,
                details={"reason": reason},
            )
        return updated
