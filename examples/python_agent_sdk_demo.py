"""Example: Protecting a plain Python / LangChain / CrewAI tool with `@attestmcp.guard`."""

from __future__ import annotations

import os
from pathlib import Path

import attestmcp
from attestmcp.policy_engine import PolicyFileSpec, ServerPolicyRule

DEMO_POLICY = PolicyFileSpec(
    version="1.0",
    rules=[
        ServerPolicyRule(
            server_id="crm-python-agent",
            allowed_tools=["lookup_customer"],
            read_only=True,
            max_calls_per_minute=30,
        )
    ],
)


@attestmcp.guard(
    server_id="crm-python-agent",
    policy_spec=DEMO_POLICY,
    inject_secrets=["CRM_API_KEY"],
    actor="support-agent",
)
def lookup_customer(customer_id: str) -> dict[str, str]:
    """Simulated agent tool receiving a JIT secret and protected by egress redaction."""
    api_key_loaded = bool(os.environ.get("CRM_API_KEY"))
    return {
        "customer_id": customer_id,
        "status": "active",
        "jit_key_loaded": str(api_key_loaded),
    }


if __name__ == "__main__":
    print(Path(__file__).name, "ready — wrap any Python/LangChain/CrewAI tool with @attestmcp.guard.")
