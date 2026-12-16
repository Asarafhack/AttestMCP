"""Universal Python Agent SDK (`@attestmcp.guard`) for non-MCP Python tools.

Works directly with LangChain, CrewAI, AutoGen, or plain Python functions
without requiring an MCP server, enforcing:
- Governance access grants (`require_grant=True`)
- Declarative YAML & structural security policies
- Per-session rate limiting & circuit-breaker quarantine
- Just-in-Time AES-256-GCM secret injection into function scope
- Egress secret redaction on return values
- Tamper-evident hash-chained audit logging
"""

from __future__ import annotations

import functools
import inspect
import os
from pathlib import Path
from typing import Any, Callable, Optional, TypeVar

from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault
from attestmcp.governance import GovernanceEngine
from attestmcp.policy_engine import PolicyEngine, PolicyFileSpec, load_policy_file
from attestmcp.security.egress_filter import redact_payload
from attestmcp.security.rate_limiter import SessionRateLimiter

F = TypeVar("F", bound=Callable[..., Any])

_SHARED_LIMITER = SessionRateLimiter()


class AttestMCPSecurityError(PermissionError):
    """Raised when `@attestmcp.guard` blocks a tool invocation."""


def guard(
    server_id: str,
    tool_name: Optional[str] = None,
    policy_path: Optional[Path | str] = None,
    policy_spec: Optional[PolicyFileSpec] = None,
    inject_secrets: Optional[list[str]] = None,
    actor: str = "python-agent",
    require_grant: bool = False,
    config: Optional[AttestConfig] = None,
    rate_limiter: Optional[SessionRateLimiter] = None,
) -> Callable[[F], F]:
    """Decorator protecting any Python tool function with AttestMCP controls."""

    def decorator(func: F) -> F:
        effective_tool = tool_name or func.__name__
        sig = inspect.signature(func)

        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            cfg = config or AttestConfig()
            vault = CryptoVault(cfg)
            if not vault.is_initialized():
                raise RuntimeError("AttestMCP is not initialized. Run `attestmcp init` first.")
            audit = AuditLedger(vault, cfg)
            gov = GovernanceEngine(audit, cfg)

            loaded_spec = policy_spec
            if loaded_spec is None and policy_path is not None:
                loaded_spec = load_policy_file(Path(policy_path))
            policy = PolicyEngine(cfg, policy_spec=loaded_spec)
            limiter = rate_limiter or _SHARED_LIMITER

            # Bind positional + keyword arguments into a dict for policy inspection
            bound = sig.bind_partial(*args, **kwargs)
            bound.apply_defaults()
            arg_dict = dict(bound.arguments)

            session_key = f"{actor}:{server_id}"
            rule = policy.get_rule_for_server(server_id)
            max_rpm = rule.max_calls_per_minute if rule else None
            cb_thresh = rule.circuit_breaker_threshold if rule else 5

            # 1. Rate limit & quarantine check
            rl = limiter.check_and_consume(session_key, max_calls_per_minute=max_rpm)
            if not rl.allowed:
                audit.record(
                    actor=actor,
                    action="SESSION_QUARANTINED" if rl.quarantined else "RATE_LIMIT_EXCEEDED",
                    resource=f"{server_id}/{effective_tool}",
                    policy_decision="DENY",
                    details={"rule_id": rl.rule_id},
                )
                raise AttestMCPSecurityError(rl.reason)

            # 2. Governance grant check
            if require_grant:
                grant = gov.check_grant(actor, server_id)
                if grant is None:
                    limiter.record_outcome(session_key, allowed=False, threshold=cb_thresh)
                    audit.record(
                        actor=actor,
                        action="SDK_ACCESS_DENIED_NO_GRANT",
                        resource=f"{server_id}/{effective_tool}",
                        policy_decision="DENY",
                    )
                    raise AttestMCPSecurityError(
                        f"Actor '{actor}' has no active approved grant for '{server_id}'."
                    )

            # 3. Policy evaluation
            decision = policy.evaluate_tool_call(effective_tool, arg_dict, server_id=server_id)
            if not decision.allowed:
                tripped = limiter.record_outcome(session_key, allowed=False, threshold=cb_thresh)
                audit.record(
                    actor=actor,
                    action="SDK_TOOL_CALL_BLOCKED",
                    resource=f"{server_id}/{effective_tool}",
                    policy_decision="DENY",
                    details={"rule_id": decision.rule_id, "reason": decision.reason},
                )
                if tripped:
                    audit.record(
                        actor=actor,
                        action="SESSION_QUARANTINED",
                        resource=server_id,
                        policy_decision="DENY",
                        details={"consecutive_denials": cb_thresh},
                    )
                raise AttestMCPSecurityError(decision.reason)

            limiter.record_outcome(session_key, allowed=True, threshold=cb_thresh)
            audit.record(
                actor=actor,
                action="SDK_TOOL_CALL_ALLOWED",
                resource=f"{server_id}/{effective_tool}",
                policy_decision="ALLOW",
                details={"rule_id": decision.rule_id},
            )

            # 4. JIT secret injection scoped to this call
            saved_env: dict[str, Optional[str]] = {}
            for sec_name in inject_secrets or []:
                saved_env[sec_name] = os.environ.get(sec_name)
                os.environ[sec_name] = vault.get_secret(sec_name)

            try:
                result = func(*args, **kwargs)
            finally:
                for sec_name, prev_val in saved_env.items():
                    if prev_val is None:
                        os.environ.pop(sec_name, None)
                    else:
                        os.environ[sec_name] = prev_val

            # 5. Egress secret redaction on return value
            redacted, categories = redact_payload(result)
            if categories:
                audit.record(
                    actor=actor,
                    action="SECRET_REDACTED_ON_EGRESS",
                    resource=f"{server_id}/{effective_tool}",
                    policy_decision="REDACT",
                    details={"categories": categories},
                )
            return redacted

        return wrapper  # type: ignore[return-value]

    return decorator
