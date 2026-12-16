"""OpenTelemetry (OTLP-compatible JSON) & SIEM Webhook Exporters for AttestMCP."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

import httpx

from attestmcp.audit_ledger import AuditEvent

HIGH_SEVERITY_ACTIONS = frozenset(
    {
        "RUG_PULL_DETECTED",
        "WORKLOAD_TAMPER_DETECTED",
        "SESSION_QUARANTINED",
        "SECRET_REDACTED_ON_EGRESS",
        "UNAUTHORIZED_MANAGER_APPROVAL",
        "UNAUTHORIZED_SECURITY_APPROVAL",
    }
)


def _iso_to_unix_nano(iso_ts: str) -> str:
    dt = datetime.fromisoformat(iso_ts)
    return str(int(dt.timestamp() * 1_000_000_000))


def export_otel_traces(events: list[AuditEvent], service_name: str = "attestmcp") -> dict[str, Any]:
    """Convert AttestMCP AuditEvents into an OTLP/JSON `resourceSpans` document."""
    spans: list[dict[str, Any]] = []
    for ev in events:
        trace_id = hashlib.sha256(ev.event_id.encode("utf-8")).hexdigest()[:32]
        span_id = ev.event_hash[:16]
        nano = _iso_to_unix_nano(ev.timestamp)
        spans.append(
            {
                "traceId": trace_id,
                "spanId": span_id,
                "name": ev.action,
                "kind": 1,
                "startTimeUnixNano": nano,
                "endTimeUnixNano": nano,
                "attributes": [
                    {"key": "attestmcp.seq", "value": {"intValue": ev.seq}},
                    {"key": "attestmcp.actor", "value": {"stringValue": ev.actor}},
                    {"key": "attestmcp.resource", "value": {"stringValue": ev.resource}},
                    {"key": "attestmcp.decision", "value": {"stringValue": ev.policy_decision}},
                    {"key": "attestmcp.event_hash", "value": {"stringValue": ev.event_hash}},
                ],
                "status": {
                    "code": 2 if ev.policy_decision == "DENY" else 1,
                    "message": ev.policy_decision,
                },
            }
        )

    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": service_name}},
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {"name": "attestmcp.audit", "version": "0.1.0"},
                        "spans": spans,
                    }
                ],
            }
        ]
    }


async def send_siem_webhook(
    webhook_url: str,
    event: AuditEvent,
    timeout_seconds: float = 3.0,
) -> int:
    """Send an async JSON alert to a SIEM / Slack / Teams webhook endpoint."""
    payload = {
        "source": "attestmcp",
        "severity": "critical" if event.action in HIGH_SEVERITY_ACTIONS else "info",
        "event": event.model_dump(),
    }
    async with httpx.AsyncClient(timeout=timeout_seconds) as client:
        resp = await client.post(webhook_url, json=payload)
        resp.raise_for_status()
        return resp.status_code
