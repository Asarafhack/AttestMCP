"""Egress Secret & PII Redactor (Response Firewall) for AttestMCP.

Scans tool outputs before returning them to the AI client and masks
high-confidence secret patterns without logging raw secret values.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED_PLACEHOLDER = "[REDACTED_BY_ATTESTMCP]"

EGRESS_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
    ),
    (
        "bearer_jwt",
        re.compile(r"\bBearer\s+eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
    ),
    (
        "db_connection_string",
        re.compile(r"\b(?:postgres|postgresql|mysql|mongodb|redis)://[^:\s/]+:[^@\s]+@[^\s\"']+", re.IGNORECASE),
    ),
]


def redact_text(text: str) -> tuple[str, list[str]]:
    """Redact high-confidence secrets in `text`. Returns (redacted_text, matched_categories)."""
    matched: list[str] = []
    out = text
    for category, pattern in EGRESS_SECRET_PATTERNS:
        if pattern.search(out):
            matched.append(category)
            out = pattern.sub(f"{REDACTED_PLACEHOLDER}:{category}", out)
    return out, matched


def redact_payload(payload: Any) -> tuple[Any, list[str]]:
    """Recursively redact secrets across dicts, lists, and strings."""
    categories: set[str] = set()

    def _walk(node: Any) -> Any:
        if isinstance(node, str):
            redacted, hits = redact_text(node)
            categories.update(hits)
            return redacted
        if isinstance(node, dict):
            return {k: _walk(v) for k, v in node.items()}
        if isinstance(node, list):
            return [_walk(item) for item in node]
        if isinstance(node, tuple):
            return tuple(_walk(item) for item in node)
        return node

    cleaned = _walk(payload)
    return cleaned, sorted(categories)
