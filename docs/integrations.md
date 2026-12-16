# Client Integration Guide (60-Second Onboarding)

AttestMCP wraps existing MCP servers without modifying your AI agent's source code.

## 1. Preview & Safely Apply Client Configs

```powershell
# Preview config without touching disk
attestmcp integrate claude --server-name fs-guard --policy policies/default.yaml
attestmcp integrate cursor --server-name fs-guard --policy policies/default.yaml
attestmcp integrate windsurf --server-name fs-guard --policy policies/default.yaml
attestmcp integrate antigravity --server-name fs-guard --policy policies/default.yaml

# Safely merge into existing config (creates timestamped .bak.<timestamp> backup)
attestmcp integrate claude --server-name fs-guard --policy policies/default.yaml --apply

# Roll back to the latest backup
attestmcp integrate claude --server-name fs-guard --rollback
```

## 2. Python Agent Frameworks (LangChain / CrewAI / AutoGen / Custom)

For MCP-backed Python agents, route `StdioServerParameters` through `attestmcp wrap`:

```python
from mcp import StdioServerParameters

server_params = StdioServerParameters(
    command="attestmcp",
    args=[
        "wrap",
        "--name", "fs-guard",
        "--policy", "policies/default.yaml",
        "--inject-env", "FS_API_TOKEN=vault:FS_API_TOKEN",
        "--",
        "python", "examples/filesystem_mcp_server.py",
    ],
)
```

For non-MCP Python tools, wrap any Python function with `@attestmcp.guard` (see `examples/python_agent_sdk_demo.py`):

```python
import attestmcp

@attestmcp.guard(
    server_id="crm-python-agent",
    policy_path="policies/default.yaml",
    inject_secrets=["CRM_API_KEY"],
    actor="support-agent",
)
def lookup_customer(customer_id: str) -> dict[str, str]:
    ...
```

## 3. Streamable HTTP Gateway

Start the FastAPI gateway on localhost:

```powershell
attestmcp proxy --host 127.0.0.1 --port 8765
```

Send JSON-RPC `tools/list` and `tools/call` payloads to `POST http://127.0.0.1:8765/mcp/<server_id>?actor=alice&require_grant=true`.
