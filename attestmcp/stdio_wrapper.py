"""Transparent STDIO JSON-RPC 2.0 Security Proxy for MCP Servers.

Sits between any MCP client (Claude Desktop, Cursor, Windsurf, LangChain, etc.)
and a local MCP server process, enforcing:
- 3-point Composite Attestation (workload hash, tool schema pinning, 15s CAC)
- Fail-closed Policy Engine (command injection, path traversal, SQL, quorum)
- Just-in-Time (JIT) secret injection from the AES-256-GCM vault
- Tamper-evident audit logging
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable, Optional

from attestmcp.attestation import AttestationEngine, CompositeAttestationCert
from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault
from attestmcp.governance import GovernanceEngine
from attestmcp.policy_engine import PolicyEngine, PolicyFileSpec, load_policy_file
from attestmcp.security.egress_filter import redact_payload
from attestmcp.security.rate_limiter import SessionRateLimiter


def _find_entrypoint(command: list[str]) -> Optional[Path]:
    """Return the first argument that points to an existing local file, if any."""
    for arg in command[1:]:
        if arg.startswith("-"):
            continue
        p = Path(arg)
        if p.exists() and p.is_file():
            return p
    return None


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class StdioSecurityProxy:
    """In-process and subprocess-capable JSON-RPC 2.0 MCP security proxy."""

    def __init__(
        self,
        server_id: str,
        command: list[str],
        inject_env: Optional[dict[str, str]] = None,
        actor: str = "local-agent",
        require_grant: bool = False,
        quorum_approver: Optional[Callable[[str, dict[str, Any]], bool]] = None,
        config: Optional[AttestConfig] = None,
        policy_path: Optional[Path] = None,
        policy_spec: Optional[PolicyFileSpec] = None,
    ) -> None:
        self.server_id = server_id
        self.command = command
        self.inject_env = inject_env or {}
        self.actor = actor
        self.require_grant = require_grant
        self.quorum_approver = quorum_approver
        self.config = config or AttestConfig()

        loaded_policy = policy_spec
        if loaded_policy is None and policy_path is not None:
            loaded_policy = load_policy_file(policy_path)

        self.vault = CryptoVault(self.config)
        self.audit = AuditLedger(self.vault, self.config)
        self.attestation = AttestationEngine(self.vault, self.audit, self.config)
        self.policy = PolicyEngine(self.config, policy_spec=loaded_policy)
        self.governance = GovernanceEngine(self.audit, self.config)
        self.rate_limiter = SessionRateLimiter()

        self._proc: Optional[asyncio.subprocess.Process] = None
        self._workload_hash: str = ""
        self._current_cac: Optional[CompositeAttestationCert] = None
        self._pending_methods: dict[Any, str] = {}

    def _prepare_env_and_attest(self) -> dict[str, str]:
        """Verify workload & governance grant, then resolve vault: secrets JIT."""
        if self.require_grant:
            grant = self.governance.check_grant(self.actor, self.server_id)
            if grant is None:
                self.audit.record(
                    actor=self.actor,
                    action="ACCESS_DENIED_NO_GRANT",
                    resource=self.server_id,
                    policy_decision="DENY",
                )
                raise PermissionError(
                    f"Actor '{self.actor}' has no active approved grant for '{self.server_id}'."
                )

        ep = _find_entrypoint(self.command)
        ok, w_hash, reason = self.attestation.verify_or_pin_workload(self.server_id, ep, tofu=True)
        if not ok:
            raise PermissionError(f"Workload attestation failed for '{self.server_id}': {reason}")
        self._workload_hash = w_hash

        child_env = os.environ.copy()
        for env_key, ref in self.inject_env.items():
            if ref.startswith("vault:"):
                secret_name = ref[len("vault:") :]
                secret_val = self.vault.get_secret(secret_name)
                child_env[env_key] = secret_val
                self.audit.record(
                    actor=self.actor,
                    action="JIT_SECRET_INJECTED",
                    resource=f"{self.server_id}:{secret_name}",
                    policy_decision="ALLOW",
                    details={"env_var": env_key, "cac_ttl_s": self.config.cac_ttl_seconds},
                )
            else:
                child_env[env_key] = ref
        return child_env

    async def start(self) -> None:
        """Start the wrapped MCP server subprocess after attestation & JIT secret resolution."""
        child_env = self._prepare_env_and_attest()
        self._proc = await asyncio.create_subprocess_exec(
            *self.command,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=child_env,
        )
        # Minimize lifetime of secret strings in parent env dict
        child_env.clear()

    async def stop(self) -> None:
        """Gracefully terminate the wrapped MCP server subprocess."""
        if self._proc is None:
            return
        if self._proc.returncode is None:
            self._proc.terminate()
            try:
                await asyncio.wait_for(self._proc.wait(), timeout=3.0)
            except asyncio.TimeoutError:
                self._proc.kill()
                await self._proc.wait()
        self._proc = None

    def _ensure_valid_cac(self) -> CompositeAttestationCert:
        """Issue or reuse a valid 15s Ed25519 Composite Attestation Certificate."""
        if self._current_cac is not None:
            ok, _ = self.attestation.verify_cac(self._current_cac)
            if ok:
                return self._current_cac
        self._current_cac = self.attestation.issue_cac(
            server_id=self.server_id,
            actor=self.actor,
            workload_hash=self._workload_hash,
        )
        return self._current_cac

    async def handle_client_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect a client JSON-RPC request, forward if allowed, and inspect the response."""
        if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
            raise RuntimeError("Proxy subprocess is not running.")

        t0 = time.perf_counter()
        req_id = msg.get("id")
        method = str(msg.get("method", ""))
        params = msg.get("params") or {}

        # 1. Inspect outgoing `tools/call` BEFORE forwarding to child server
        if method == "tools/call":
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            session_key = f"{self.actor}:{self.server_id}"
            rule = self.policy.get_rule_for_server(self.server_id)
            max_rpm = rule.max_calls_per_minute if rule else None
            cb_thresh = rule.circuit_breaker_threshold if rule else 5

            # Rate limit & circuit-breaker quarantine check
            rl = self.rate_limiter.check_and_consume(session_key, max_calls_per_minute=max_rpm)
            if not rl.allowed:
                self.audit.record(
                    actor=self.actor,
                    action="SESSION_QUARANTINED" if rl.quarantined else "RATE_LIMIT_EXCEEDED",
                    resource=f"{self.server_id}/{tool_name}",
                    policy_decision="DENY",
                    details={"rule_id": rl.rule_id, "reason": rl.reason},
                )
                return _jsonrpc_error(req_id, -32005, rl.reason, data={"rule_id": rl.rule_id})

            # Verify CAC & workload
            cac = self._ensure_valid_cac()
            cac_ok, cac_reason = self.attestation.verify_cac(cac)
            if not cac_ok:
                self.audit.record(
                    actor=self.actor,
                    action="CAC_VERIFICATION_FAILED",
                    resource=f"{self.server_id}/{tool_name}",
                    policy_decision="DENY",
                    details={"reason": cac_reason},
                )
                return _jsonrpc_error(req_id, -32002, f"Attestation failed: {cac_reason}")

            # Verify tool is pinned (fail closed if unknown tool)
            if not self.attestation.verify_single_tool(self.server_id, tool_name):
                self.rate_limiter.record_outcome(session_key, allowed=False, threshold=cb_thresh)
                self.audit.record(
                    actor=self.actor,
                    action="UNPINNED_TOOL_BLOCKED",
                    resource=f"{self.server_id}/{tool_name}",
                    policy_decision="DENY",
                )
                return _jsonrpc_error(
                    req_id,
                    -32001,
                    f"Tool '{tool_name}' is not pinned or failed schema verification. Run tools/list first.",
                )

            # Evaluate policy firewall
            decision = self.policy.evaluate_tool_call(
                tool_name=tool_name,
                arguments=arguments,
                quorum_approver=self.quorum_approver,
                server_id=self.server_id,
            )
            if not decision.allowed:
                triggered_quarantine = self.rate_limiter.record_outcome(
                    session_key, allowed=False, threshold=cb_thresh
                )
                self.audit.record(
                    actor=self.actor,
                    action="TOOL_CALL_BLOCKED",
                    resource=f"{self.server_id}/{tool_name}",
                    policy_decision="DENY",
                    approval_ref=cac.cert_id,
                    details={"rule_id": decision.rule_id, "reason": decision.reason},
                )
                if triggered_quarantine:
                    self.audit.record(
                        actor=self.actor,
                        action="SESSION_QUARANTINED",
                        resource=self.server_id,
                        policy_decision="DENY",
                        details={"consecutive_denials": cb_thresh},
                    )
                return _jsonrpc_error(
                    req_id,
                    -32003,
                    decision.reason,
                    data={"rule_id": decision.rule_id, "risk_level": decision.risk_level},
                )

            self.rate_limiter.record_outcome(session_key, allowed=True, threshold=cb_thresh)
            self.audit.record(
                actor=self.actor,
                action="TOOL_CALL_ALLOWED",
                resource=f"{self.server_id}/{tool_name}",
                policy_decision="ALLOW",
                approval_ref=cac.cert_id,
                details={
                    "rule_id": decision.rule_id,
                    "proxy_overhead_ms": round((time.perf_counter() - t0) * 1000, 3),
                },
            )

        # 2. Forward JSON-RPC request to child MCP server
        wire = json.dumps(msg, separators=(",", ":")) + "\n"
        self._proc.stdin.write(wire.encode("utf-8"))
        await self._proc.stdin.drain()

        # Notifications (no id) do not expect a response
        if req_id is None:
            return {}

        raw_line = await self._proc.stdout.readline()
        if not raw_line:
            return _jsonrpc_error(req_id, -32000, "Wrapped MCP server closed stdout unexpectedly.")

        resp: dict[str, Any] = json.loads(raw_line.decode("utf-8"))

        # 3. Inspect `tools/list` response for rug-pulls and tool poisoning
        if method == "tools/list" and "result" in resp:
            tools = resp["result"].get("tools", [])
            att_res = self.attestation.verify_or_pin_tools(self.server_id, tools)
            if not att_res.valid:
                return _jsonrpc_error(
                    req_id,
                    -32001,
                    att_res.reason,
                    data={"code": att_res.code, "changed_tools": att_res.changed_tools},
                )
            for t in tools:
                hits = self.policy.scan_text_for_poisoning(
                    f"{t.get('description', '')} {json.dumps(t.get('inputSchema', {}))}"
                )
                if hits:
                    self.audit.record(
                        actor="policy",
                        action="TOOL_POISONING_DETECTED",
                        resource=f"{self.server_id}/{t.get('name', '')}",
                        policy_decision="DENY",
                        details={"matched_rules": hits},
                    )
                    return _jsonrpc_error(
                        req_id,
                        -32004,
                        f"Tool poisoning indicators detected in '{t.get('name', '')}': {', '.join(hits)}",
                        data={"matched_rules": hits},
                    )
            resp["result"]["tools"] = self.policy.filter_tools(tools, server_id=self.server_id)

        # 4. Inspect `tools/call` output for secret egress & indirect prompt-injection
        if method == "tools/call" and "result" in resp:
            redacted_res, secret_cats = redact_payload(resp["result"])
            if secret_cats:
                resp["result"] = redacted_res
                self.audit.record(
                    actor=self.actor,
                    action="SECRET_REDACTED_ON_EGRESS",
                    resource=f"{self.server_id}/{params.get('name', '')}",
                    policy_decision="REDACT",
                    details={"categories": secret_cats},
                )

            out_text = json.dumps(resp["result"])
            hits = self.policy.scan_text_for_poisoning(out_text)
            if hits:
                self.audit.record(
                    actor="policy",
                    action="OUTPUT_INJECTION_WARNING",
                    resource=f"{self.server_id}/{params.get('name', '')}",
                    policy_decision="WARN",
                    details={"matched_rules": hits},
                )

        return resp

    async def run_stdio_loop(self) -> None:
        """Run the transparent stdin -> proxy -> stdout loop for live MCP clients."""
        await self.start()
        try:
            while True:
                line = await asyncio.to_thread(sys.stdin.buffer.readline)
                if not line:
                    break
                text = line.decode("utf-8").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError as exc:
                    err = _jsonrpc_error(None, -32700, f"Parse error: {exc}")
                    sys.stdout.buffer.write((json.dumps(err) + "\n").encode("utf-8"))
                    sys.stdout.buffer.flush()
                    continue

                resp = await self.handle_client_message(msg)
                if resp:
                    sys.stdout.buffer.write((json.dumps(resp) + "\n").encode("utf-8"))
                    sys.stdout.buffer.flush()
        finally:
            await self.stop()
