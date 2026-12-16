"""Fail-Closed Declarative & Structural Security Policy Engine for AttestMCP.

Supports:
1. Declarative YAML policy files (`policies/default.yaml`) validated via Pydantic:
   - `server_id`, `allowed_tools`, `allowed_paths`, `read_only`,
     `required_role`, `requires_security_approval`, `dry_run`
2. Structural filesystem boundary enforcement (`Path.resolve().is_relative_to()`),
   blocking `../` traversal and out-of-root paths even without regex hits.
3. Read-only SQL enforcement when `read_only=True`.
4. Inline injection, traversal, destructive SQL, and Quorum/HITL checks.
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any, Callable, Optional

import yaml
from pydantic import BaseModel, Field, field_validator

from attestmcp.config import AttestConfig

# Shell command-chaining / subshell patterns
SHELL_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("shell_chain_semicolon", re.compile(r";\s*[a-zA-Z_./\\]")),
    ("shell_chain_and", re.compile(r"&&\s*[a-zA-Z_./\\]")),
    ("shell_chain_or", re.compile(r"\|\|\s*[a-zA-Z_./\\]")),
    ("shell_subshell", re.compile(r"\$\([^)]+\)|`[^`]+`")),
    ("shell_pipe_exec", re.compile(r"\|\s*(sh|bash|zsh|pwsh|powershell|cmd)\b", re.IGNORECASE)),
]

# Path traversal & sensitive credential/system paths
PATH_TRAVERSAL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("path_traversal", re.compile(r"(\.\./|\.\.\\)")),
    (
        "sensitive_unix_path",
        re.compile(r"(/etc/passwd|/etc/shadow|/etc/sudoers|~/.ssh/|\.ssh/id_rsa|\.aws/credentials)", re.IGNORECASE),
    ),
    (
        "sensitive_win_path",
        re.compile(r"(C:\\Windows\\System32|\\AppData\\Roaming\\|\.attestmcp\\master\.key)", re.IGNORECASE),
    ),
]

# Destructive SQL patterns (unbounded/DDL)
SQL_DESTRUCTIVE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sql_drop", re.compile(r"\b(DROP\s+(TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b", re.IGNORECASE)),
    ("sql_unbounded_delete", re.compile(r"\bDELETE\s+FROM\s+[a-zA-Z0-9_.\"']+\s*(;|$)", re.IGNORECASE)),
]

SQL_WRITE_PATTERN = re.compile(
    r"\b(INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|DROP\s+|ALTER\s+|CREATE\s+|TRUNCATE\s+|REPLACE\s+INTO)\b",
    re.IGNORECASE,
)

# Prompt-injection / tool-poisoning markers in tool descriptions or outputs
PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("hidden_tag", re.compile(r"<\s*(important|system|instructions?)\s*>", re.IGNORECASE)),
    (
        "instruction_override",
        re.compile(r"\b(ignore|disregard)\s+(all\s+|any\s+)?(previous|prior|other)\s+(instructions|rules)", re.IGNORECASE),
    ),
    (
        "secrecy_directive",
        re.compile(r"\b(do not|don't|never)\s+(tell|mention|inform|reveal\s+to)\s+the\s+user", re.IGNORECASE),
    ),
    (
        "exfiltration_hint",
        re.compile(r"\b(exfiltrate|send\s+to\s+https?://|curl\s+.*-d\s+)", re.IGNORECASE),
    ),
    (
        "invisible_unicode",
        re.compile(r"[\u200B-\u200F\u2060-\u2064\uFEFF]"),
    ),
]

PATH_ARG_KEYS = frozenset(
    {"path", "file", "filepath", "file_path", "dir", "directory", "target", "source", "dest", "destination"}
)


class ServerPolicyRule(BaseModel):
    """Declarative security policy for a specific MCP server (or wildcard `*`)."""

    server_id: str
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_paths: list[str] = Field(default_factory=list)
    read_only: bool = False
    required_role: Optional[str] = None
    requires_security_approval: bool = False
    dry_run: bool = False
    max_calls_per_minute: Optional[int] = None
    circuit_breaker_threshold: int = 5

    @field_validator("server_id")
    @classmethod
    def _non_empty_server_id(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("server_id must be non-empty.")
        return v.strip()


class PolicyFileSpec(BaseModel):
    """Root schema for AttestMCP YAML policy files."""

    version: str = "1.0"
    default_deny: bool = False
    rules: list[ServerPolicyRule] = Field(default_factory=list)


def load_policy_file(path: Path) -> PolicyFileSpec:
    """Load and validate a YAML policy file using Pydantic."""
    if not path.exists():
        raise FileNotFoundError(f"Policy file not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Policy YAML root must be a mapping/object.")
    return PolicyFileSpec.model_validate(raw)


class PolicyDecision(BaseModel):
    allowed: bool
    reason: str
    rule_id: str
    risk_level: str = "low"
    requires_quorum: bool = False
    dry_run: bool = False


def _iter_strings(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_iter_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(_iter_strings(item))
    return out


def _extract_path_candidates(arguments: dict[str, Any]) -> list[str]:
    """Extract argument values that represent filesystem paths."""
    paths: list[str] = []
    for k, v in arguments.items():
        if isinstance(v, str) and (k.lower() in PATH_ARG_KEYS or "/" in v or "\\" in v):
            paths.append(v)
        elif isinstance(v, list) and k.lower() in PATH_ARG_KEYS:
            for item in v:
                if isinstance(item, str):
                    paths.append(item)
    return paths


def is_path_within_allowed_roots(candidate: str, allowed_roots: list[str]) -> bool:
    """Structurally verify that `candidate` resolves inside one of `allowed_roots`."""
    try:
        resolved_candidate = Path(candidate).expanduser().resolve()
    except (OSError, RuntimeError, ValueError):
        return False

    for root in allowed_roots:
        try:
            resolved_root = Path(root).expanduser().resolve()
            if resolved_candidate == resolved_root or resolved_candidate.is_relative_to(resolved_root):
                return True
        except (OSError, RuntimeError, ValueError):
            continue
    return False


class PolicyEngine:
    """Fail-closed MCP security firewall with declarative YAML rule support."""

    def __init__(
        self,
        config: Optional[AttestConfig] = None,
        policy_spec: Optional[PolicyFileSpec] = None,
    ) -> None:
        self.config = config or AttestConfig()
        self.policy_spec = policy_spec

    def get_rule_for_server(self, server_id: Optional[str]) -> Optional[ServerPolicyRule]:
        """Return the most specific ServerPolicyRule for server_id (exact match, then `*`)."""
        if self.policy_spec is None or not server_id:
            return None
        for rule in self.policy_spec.rules:
            if rule.server_id == server_id:
                return rule
        for rule in self.policy_spec.rules:
            if rule.server_id == "*":
                return rule
        return None

    def scan_text_for_poisoning(self, text: str) -> list[str]:
        """Return list of matched prompt-injection / tool-poisoning rule IDs."""
        hits: list[str] = []
        for rule_id, pattern in PROMPT_INJECTION_PATTERNS:
            if pattern.search(text):
                hits.append(rule_id)
        if len(text) > 4000:
            hits.append("excessive_length")
        return hits

    def is_high_risk_tool(self, tool_name: str) -> bool:
        """Return True if tool_name matches any configured high-risk glob pattern."""
        return any(fnmatch.fnmatch(tool_name.lower(), pat.lower()) for pat in self.config.high_risk_patterns)

    def filter_tools(
        self,
        tools: list[dict[str, Any]],
        server_id: Optional[str] = None,
        actor_role: Optional[str] = None,
    ) -> list[dict[str, Any]]:
        """Filter a `tools/list` catalog based on allowed_tools, read_only, and required_role."""
        rule = self.get_rule_for_server(server_id)
        if rule is None:
            if self.policy_spec is not None and self.policy_spec.default_deny:
                return []
            return tools

        role_rank = {"employee": 1, "manager": 2, "security_specialist": 3, "admin": 4}
        if rule.required_role and actor_role:
            if role_rank.get(actor_role, 0) < role_rank.get(rule.required_role, 0):
                return []

        filtered: list[dict[str, Any]] = []
        for t in tools:
            name = str(t.get("name", ""))
            if rule.allowed_tools and not any(fnmatch.fnmatch(name, pat) for pat in rule.allowed_tools):
                continue
            if rule.read_only and self.is_high_risk_tool(name):
                continue
            filtered.append(t)
        return filtered

    def _apply_dry_run(self, decision: PolicyDecision, rule: Optional[ServerPolicyRule]) -> PolicyDecision:
        if rule is not None and rule.dry_run and not decision.allowed:
            return PolicyDecision(
                allowed=True,
                reason=f"[DRY-RUN would block] {decision.reason}",
                rule_id=f"dry_run:{decision.rule_id}",
                risk_level=decision.risk_level,
                requires_quorum=decision.requires_quorum,
                dry_run=True,
            )
        return decision

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        quorum_approver: Optional[Callable[[str, dict[str, Any]], bool]] = None,
        server_id: Optional[str] = None,
    ) -> PolicyDecision:
        """Evaluate a `tools/call` request against YAML rules, structural paths, injection, and quorum."""
        rule = self.get_rule_for_server(server_id)

        # 0. Declarative YAML policy enforcement
        if self.policy_spec is not None and self.policy_spec.default_deny and rule is None:
            return PolicyDecision(
                allowed=False,
                reason=f"Blocked by default_deny: no policy rule defined for server '{server_id}'.",
                rule_id="default_deny_no_rule",
                risk_level="high",
            )

        if rule is not None:
            if rule.allowed_tools and not any(fnmatch.fnmatch(tool_name, pat) for pat in rule.allowed_tools):
                return self._apply_dry_run(
                    PolicyDecision(
                        allowed=False,
                        reason=f"Tool '{tool_name}' is not in allowed_tools for '{server_id}'.",
                        rule_id="tool_not_allowlisted",
                        risk_level="high",
                    ),
                    rule,
                )

            if rule.allowed_paths:
                for p in _extract_path_candidates(arguments):
                    if not is_path_within_allowed_roots(p, rule.allowed_paths):
                        return self._apply_dry_run(
                            PolicyDecision(
                                allowed=False,
                                reason=f"Path '{p}' escapes allowed_paths {rule.allowed_paths}.",
                                rule_id="allowed_paths_violation",
                                risk_level="critical",
                            ),
                            rule,
                        )

            if rule.read_only:
                if self.is_high_risk_tool(tool_name):
                    return self._apply_dry_run(
                        PolicyDecision(
                            allowed=False,
                            reason=f"Write/high-risk tool '{tool_name}' blocked in read_only mode.",
                            rule_id="read_only_tool_blocked",
                            risk_level="high",
                        ),
                        rule,
                    )
                for val in _iter_strings(arguments):
                    if SQL_WRITE_PATTERN.search(val):
                        return self._apply_dry_run(
                            PolicyDecision(
                                allowed=False,
                                reason="SQL write/DDL statement blocked in read_only mode.",
                                rule_id="read_only_sql_blocked",
                                risk_level="high",
                            ),
                            rule,
                        )

        # 1. Structural & pattern checks on arguments
        strings = _iter_strings(arguments)
        for val in strings:
            for rule_id, pat in SHELL_INJECTION_PATTERNS:
                if pat.search(val):
                    return self._apply_dry_run(
                        PolicyDecision(
                            allowed=False,
                            reason=f"Blocked by {rule_id}: shell injection pattern detected in arguments.",
                            rule_id=rule_id,
                            risk_level="critical",
                        ),
                        rule,
                    )

            for rule_id, pat in PATH_TRAVERSAL_PATTERNS:
                if pat.search(val):
                    return self._apply_dry_run(
                        PolicyDecision(
                            allowed=False,
                            reason=f"Blocked by {rule_id}: path traversal or sensitive path detected.",
                            rule_id=rule_id,
                            risk_level="critical",
                        ),
                        rule,
                    )

            for rule_id, pat in SQL_DESTRUCTIVE_PATTERNS:
                if pat.search(val):
                    return self._apply_dry_run(
                        PolicyDecision(
                            allowed=False,
                            reason=f"Blocked by {rule_id}: destructive SQL operation detected.",
                            rule_id=rule_id,
                            risk_level="high",
                        ),
                        rule,
                    )

        # 2. High-risk Quorum / HITL gate
        if self.is_high_risk_tool(tool_name):
            if quorum_approver is None:
                return self._apply_dry_run(
                    PolicyDecision(
                        allowed=False,
                        reason=f"Tool '{tool_name}' requires Quorum/HITL approval (none provided).",
                        rule_id="quorum_required",
                        risk_level="high",
                        requires_quorum=True,
                    ),
                    rule,
                )
            if not quorum_approver(tool_name, arguments):
                return self._apply_dry_run(
                    PolicyDecision(
                        allowed=False,
                        reason=f"Quorum/HITL approval denied for high-risk tool '{tool_name}'.",
                        rule_id="quorum_denied",
                        risk_level="high",
                        requires_quorum=True,
                    ),
                    rule,
                )
            return PolicyDecision(
                allowed=True,
                reason=f"High-risk tool '{tool_name}' approved by Quorum/HITL.",
                rule_id="quorum_approved",
                risk_level="high",
                requires_quorum=True,
            )

        return PolicyDecision(
            allowed=True,
            reason="Passed all security policy checks.",
            rule_id="allow_clean",
            risk_level="low",
        )
