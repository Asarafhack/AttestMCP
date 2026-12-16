"""FastAPI Streamable HTTP Gateway, Governance API & Live Event Stream for AttestMCP."""

from __future__ import annotations

import asyncio
import json
from typing import Any, Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from attestmcp.attestation import AttestationEngine
from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault
from attestmcp.governance import GovernanceEngine, RequestStatus, Role
from attestmcp.policy_engine import PolicyEngine


class RegisterUserBody(BaseModel):
    username: str
    role: Role
    department: str = "engineering"


class AccessRequestBody(BaseModel):
    requester: str
    resource_type: str = "mcp_server"
    resource_name: str
    permissions: str = "tools:read"
    business_reason: str
    duration_minutes: int = 60


class ReviewDecisionBody(BaseModel):
    reviewer: str
    approve: bool
    comment: str = ""


class RevokeGrantBody(BaseModel):
    actor: str
    reason: str = "emergency_revocation"


class McpJsonRpcBody(BaseModel):
    jsonrpc: str = "2.0"
    id: Any = None
    method: str
    params: dict[str, Any] = {}


def create_app(config: Optional[AttestConfig] = None) -> FastAPI:
    cfg = config or AttestConfig()
    vault = CryptoVault(cfg)
    if not vault.is_initialized():
        vault.initialize()
    audit = AuditLedger(vault, cfg)
    attestation = AttestationEngine(vault, audit, cfg)
    policy = PolicyEngine(cfg)
    governance = GovernanceEngine(audit, cfg)

    app = FastAPI(
        title="AttestMCP Security Gateway",
        version="0.1.0",
        description="Zero-Trust MCP Security Gateway, Governance Engine & Tamper-Evident Audit API",
    )

    @app.get("/health")
    def health() -> dict[str, Any]:
        verify = audit.verify_chain()
        return {
            "status": "ok",
            "audit_chain_valid": verify.valid,
            "audit_events": verify.checked_events,
            "pinned_servers": len(attestation.list_pins()),
        }

    # --- MCP Streamable HTTP Inspection Endpoint ---
    @app.post("/mcp/{server_id}")
    def mcp_gateway_inspect(
        server_id: str,
        body: McpJsonRpcBody,
        actor: str = "http-agent",
        require_grant: bool = False,
    ) -> dict[str, Any]:
        if require_grant:
            grant = governance.check_grant(actor, server_id)
            if grant is None:
                audit.record(
                    actor=actor,
                    action="HTTP_ACCESS_DENIED_NO_GRANT",
                    resource=server_id,
                    policy_decision="DENY",
                )
                raise HTTPException(status_code=403, detail="No active approved access grant.")

        ok, w_hash, reason = attestation.verify_or_pin_workload(server_id, None, tofu=True)
        if not ok:
            raise HTTPException(status_code=403, detail=reason)

        if body.method == "tools/list":
            tools = body.params.get("tools", [])
            att = attestation.verify_or_pin_tools(server_id, tools)
            if not att.valid:
                return {
                    "jsonrpc": "2.0",
                    "id": body.id,
                    "error": {"code": -32001, "message": att.reason, "data": att.changed_tools},
                }
            cac = attestation.issue_cac(server_id=server_id, actor=actor, workload_hash=w_hash)
            return {
                "jsonrpc": "2.0",
                "id": body.id,
                "result": {"status": "pinned", "cac": cac.model_dump()},
            }

        if body.method == "tools/call":
            tool_name = str(body.params.get("name", ""))
            arguments = body.params.get("arguments") or {}
            if not attestation.verify_single_tool(server_id, tool_name):
                audit.record(
                    actor=actor,
                    action="HTTP_UNPINNED_TOOL_BLOCKED",
                    resource=f"{server_id}/{tool_name}",
                    policy_decision="DENY",
                )
                return {
                    "jsonrpc": "2.0",
                    "id": body.id,
                    "error": {"code": -32001, "message": f"Tool '{tool_name}' is not pinned."},
                }

            decision = policy.evaluate_tool_call(tool_name, arguments)
            cac = attestation.issue_cac(server_id=server_id, actor=actor, workload_hash=w_hash)
            audit.record(
                actor=actor,
                action="HTTP_TOOL_CALL_ALLOWED" if decision.allowed else "HTTP_TOOL_CALL_BLOCKED",
                resource=f"{server_id}/{tool_name}",
                policy_decision="ALLOW" if decision.allowed else "DENY",
                approval_ref=cac.cert_id,
                details={"rule_id": decision.rule_id, "reason": decision.reason},
            )
            if not decision.allowed:
                return {
                    "jsonrpc": "2.0",
                    "id": body.id,
                    "error": {"code": -32003, "message": decision.reason, "data": decision.model_dump()},
                }
            return {
                "jsonrpc": "2.0",
                "id": body.id,
                "result": {"authorized": True, "cac": cac.model_dump(), "decision": decision.model_dump()},
            }

        return {"jsonrpc": "2.0", "id": body.id, "result": {"acknowledged": body.method}}

    # --- Enterprise Governance & Approval Endpoints ---
    @app.post("/api/v1/users")
    def register_user(body: RegisterUserBody) -> dict[str, Any]:
        user = governance.register_user(body.username, body.role, body.department)
        return user.model_dump()

    @app.post("/api/v1/access/requests")
    def submit_access_request(body: AccessRequestBody) -> dict[str, Any]:
        try:
            req = governance.submit_request(
                requester=body.requester,
                resource_type=body.resource_type,
                resource_name=body.resource_name,
                permissions=body.permissions,
                business_reason=body.business_reason,
                duration_minutes=body.duration_minutes,
            )
            return req.model_dump()
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/api/v1/access/requests")
    def list_access_requests(status: Optional[RequestStatus] = None) -> list[dict[str, Any]]:
        return [r.model_dump() for r in governance.list_requests(status)]

    @app.post("/api/v1/access/requests/{request_id}/manager")
    def manager_review(request_id: str, body: ReviewDecisionBody) -> dict[str, Any]:
        try:
            req = governance.manager_review(request_id, body.reviewer, body.approve, body.comment)
            return req.model_dump()
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/v1/access/requests/{request_id}/security")
    def security_review(request_id: str, body: ReviewDecisionBody) -> dict[str, Any]:
        try:
            req, grant = governance.security_review(request_id, body.reviewer, body.approve, body.comment)
            return {
                "request": req.model_dump(),
                "grant": grant.model_dump() if grant else None,
            }
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))
        except (KeyError, ValueError) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.post("/api/v1/access/grants/{grant_id}/revoke")
    def revoke_grant(grant_id: str, body: RevokeGrantBody) -> dict[str, Any]:
        try:
            revoked = governance.revoke_grant(grant_id, body.actor, body.reason)
            return {"revoked": revoked, "grant_id": grant_id}
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc))

    # --- Audit & Attestation Endpoints ---
    @app.get("/api/v1/audit/events")
    def get_audit_events(limit: int = 50) -> list[dict[str, Any]]:
        return [e.model_dump() for e in audit.list_events(limit=limit)]

    @app.get("/api/v1/audit/verify")
    def verify_audit() -> dict[str, Any]:
        return audit.verify_chain().model_dump()

    @app.get("/api/v1/pins")
    def get_pins() -> list[dict[str, Any]]:
        return attestation.list_pins()

    @app.websocket("/ws/events")
    async def ws_events(websocket: WebSocket) -> None:
        await websocket.accept()
        last_seq = 0
        try:
            while True:
                events = audit.list_events(limit=20)
                new_events = [e for e in reversed(events) if e.seq > last_seq]
                for ev in new_events:
                    await websocket.send_text(ev.model_dump_json())
                    last_seq = ev.seq
                await asyncio.sleep(0.5)
        except WebSocketDisconnect:
            return

    return app
