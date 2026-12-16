# AttestMCP

**Enterprise AI Agent Security, Composite Attestation & Access Governance Platform**

AttestMCP is a local-first, CLI-first Python security gateway and governance engine that protects AI agents (Claude Desktop, Cursor, Windsurf, Antigravity, LangChain, CrewAI, AutoGen, and custom clients) connecting to MCP servers over `stdio` and `Streamable HTTP`.

## Architecture

```mermaid
flowchart LR
    Agent["AI Agent (Claude / Cursor / Windsurf / Antigravity / Python)"] -->|"JSON-RPC 2.0"| Proxy["AttestMCP Proxy (STDIO / HTTP)"]
    Proxy -->|"1. RBAC & TTL Grant"| Gov["GovernanceEngine (Employee -> Manager -> Security)"]
    Proxy -->|"2. 3-Point Attestation (15s CAC)"| Att["AttestationEngine (Workload + Schema Pins + Ed25519)"]
    Proxy -->|"3. YAML + Structural Path + Injection Shield"| Pol["PolicyEngine"]
    Proxy -->|"4. JIT Decrypt"| Vault["AES-256-GCM Vault (OS Keyring / ENV KEK)"]
    Proxy -->|"5. Sign & Chain"| Audit["SHA-256 + Ed25519 Audit Ledger"]
    Proxy -->|"Authorized Call + Ephemeral Env"| MCP["Target MCP Server"]
```

For full details, see:
- [Architecture](docs/architecture.md)
- [Threat Model](docs/threat_model.md)
- [Known Limitations](docs/limitations.md)
- [Client Integrations](docs/integrations.md)

## Execution Proof

![10-Scenario Attack Lab](docs/assets/01-attack-lab.png)
![Performance Benchmarks](docs/assets/02-benchmarks.png)
![Client Integration & Python SDK](docs/assets/03-integration-governance.png)

## 3-Minute Demo Walkthrough

```powershell
# 1. Install & initialize (KEK stored in OS Credential Manager via keyring)
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
attestmcp init

# 2. Store a secret in the encrypted vault & validate YAML policies
attestmcp vault set FS_API_TOKEN "jit-demo-secret"
attestmcp policy validate policies/default.yaml
attestmcp policy list

# 3. Preview a safe client config without touching disk
attestmcp integrate claude --server-name fs-guard --policy policies/default.yaml

# 4. Run the 10-scenario security attack lab
attestmcp test-attack

# 5. Run the Employee -> Manager -> Security Specialist approval workflow
attestmcp access request --user alice --role employee --resource prod-db --reason "debug order latency" --ttl 60
attestmcp access approve <REQUEST_ID> --actor bob --role manager
attestmcp access approve <REQUEST_ID> --actor carol --role security_specialist
attestmcp audit --verify
```

## Measured Performance Benchmarks

Measured on Windows 11 (Python 3.12.10) via `python tests/performance/benchmark.py` (`n=100` iterations per operation):

| Operation (n=100) | Median (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: |
| Policy evaluation + path boundary check | 0.515 | 0.708 | 0.884 |
| CAC signing & verification (Ed25519) | 1.393 | 2.181 | 2.545 |
| AES-256-GCM vault credential retrieval | 1.312 | 2.374 | 2.647 |
| Full STDIO proxy roundtrip (IPC + audit) | 7.899 | 10.788 | 18.205 |

## Test Suites

```powershell
pytest -v                               # Full unit + integration + 10-scenario security suite
attestmcp test-attack                   # Live 10-scenario attack lab table
python tests/performance/benchmark.py   # Repeatable latency benchmarks
```
