"""Per-Session Sliding-Window Rate Limiter & Runaway Loop Circuit Breaker."""

from __future__ import annotations

import time
from collections import defaultdict, deque
from typing import Optional

from pydantic import BaseModel


class RateLimitDecision(BaseModel):
    allowed: bool
    reason: str
    rule_id: str
    quarantined: bool = False


class SessionRateLimiter:
    """In-memory sliding-window rate limiter and consecutive-denial circuit breaker."""

    def __init__(self, default_circuit_breaker_threshold: int = 5) -> None:
        self.default_circuit_breaker_threshold = default_circuit_breaker_threshold
        self._windows: dict[str, deque[float]] = defaultdict(deque)
        self._consecutive_denials: dict[str, int] = defaultdict(int)
        self._quarantined: set[str] = set()

    def check_and_consume(
        self,
        session_key: str,
        max_calls_per_minute: Optional[int] = None,
        now_monotonic: Optional[float] = None,
    ) -> RateLimitDecision:
        """Check quarantine & sliding-window rate limit, consuming 1 slot if allowed."""
        if session_key in self._quarantined:
            return RateLimitDecision(
                allowed=False,
                reason=f"Session '{session_key}' is quarantined due to repeated policy violations.",
                rule_id="session_quarantined",
                quarantined=True,
            )

        if max_calls_per_minute is None or max_calls_per_minute <= 0:
            return RateLimitDecision(allowed=True, reason="No rate limit configured.", rule_id="rate_ok")

        now = now_monotonic if now_monotonic is not None else time.monotonic()
        cutoff = now - 60.0
        q = self._windows[session_key]
        while q and q[0] <= cutoff:
            q.popleft()

        if len(q) >= max_calls_per_minute:
            return RateLimitDecision(
                allowed=False,
                reason=f"Rate limit exceeded ({max_calls_per_minute} calls/min) for '{session_key}'.",
                rule_id="rate_limit_exceeded",
            )

        q.append(now)
        return RateLimitDecision(allowed=True, reason="Within rate limit.", rule_id="rate_ok")

    def record_outcome(
        self,
        session_key: str,
        allowed: bool,
        threshold: Optional[int] = None,
    ) -> bool:
        """Record a policy decision; returns True if this denial triggered quarantine."""
        if allowed:
            self._consecutive_denials[session_key] = 0
            return False

        limit = threshold if threshold is not None else self.default_circuit_breaker_threshold
        self._consecutive_denials[session_key] += 1
        if limit > 0 and self._consecutive_denials[session_key] >= limit:
            self._quarantined.add(session_key)
            return True
        return False

    def is_quarantined(self, session_key: str) -> bool:
        return session_key in self._quarantined
