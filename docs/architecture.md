# AttestMCP Architecture

AttestMCP is a local-first, CLI-first security middleware layer that sits between AI agent clients and MCP servers over `stdio` or Streamable HTTP.

## High-Level Data & Trust Flow

```mermaid
flowchart LR
    Client["AI Client (Claude / Cursor / Windsurf / Antigravity / Python)"] -->|"JSON-RPC 2.0"| Proxy["AttestMCP Proxy (stdio_wrapper / http_gateway)"]
    Proxy -->|"1. RBAC & TTL Grant Check"| Gov["GovernanceEngine (SQLite)"]
    Proxy -->|"2. Workload + Schema Pinning + 15s CAC"| Att["AttestationEngine (SHA-256 + Ed25519)"]
    Proxy -->|"3. YAML Rules + Structural Path + Injection Shield"| Pol["PolicyEngine"]
    Proxy -->|"4. JIT Decrypt (AES-256-GCM)"| Vault["CryptoVault (OS Keyring / ENV KEK)"]
    Proxy -->|"5. Hash-Chained + Signed Event"| Audit["AuditLedger (SQLite + events.jsonl)"]
    Proxy -->|"Authorized Call + Ephemeral Env"| MCP["Target MCP Server"]
```

## Core Components

1. **CryptoVault (`attestmcp/crypto_vault.py`):**
   - Master Key Encryption Key (KEK) is stored in the OS credential store via `keyring` (Windows Credential Manager / macOS Keychain / Linux Secret Service) or `ATTESTMCP_MASTER_KEY` for headless containers.
   - Secrets are encrypted with AES-256-GCM using AAD bound to `secret_name:v<version>`, with full version history, TTL expiration, revocation, and master-key rotation.
2. **AttestationEngine (`attestmcp/attestation.py`):**
   - Pins MCP server entrypoint SHA-256 hashes (TOFU or strict mode) and canonical `tools/list` definitions (`name`, `description`, `inputSchema`).
   - Issues 15-second Ed25519-signed Composite Attestation Certificates (`CAC`).
3. **PolicyEngine (`attestmcp/policy_engine.py`):**
   - Loads Pydantic-validated YAML policies (`policies/default.yaml`).
   - Enforces `allowed_tools`, role-based `tools/list` catalog filtering, structural `allowed_paths` (`Path.resolve().is_relative_to()`), `read_only` SQL guards, injection/traversal checks, `dry_run` mode, and Quorum/HITL approval on high-risk tools.
4. **Egress Filter & Rate Limiter (`attestmcp/security/`):**
   - `egress_filter.py` redacts high-confidence secrets (AWS keys, GitHub tokens, private keys, Bearer JWTs, DB connection strings) from tool responses before they reach the LLM.
   - `rate_limiter.py` enforces sliding-window `max_calls_per_minute` limits and quarantines sessions (`SESSION_QUARANTINED`) after consecutive policy denials.
5. **Python Agent SDK (`attestmcp/sdk.py`):**
   - `@attestmcp.guard(...)` applies the exact same policy, governance, JIT secret injection, egress redaction, and audit logging directly to non-MCP Python functions (LangChain, CrewAI, AutoGen).
6. **GovernanceEngine (`attestmcp/governance.py`):**
   - Implements server-side RBAC (`employee`, `manager`, `security_specialist`, `admin`) and sequential `Employee -> Manager -> Security Specialist` approval workflows with time-limited grants and emergency revocation.
7. **AuditLedger & Exporters (`attestmcp/audit_ledger.py`, `attestmcp/monitoring/exporters.py`):**
   - Appends every security decision to SQLite with SHA-256 hash chaining (`prev_hash` -> `event_hash`), sequence continuity, and Ed25519 signatures, plus JSONL/OTLP trace export (`--format otel`) and async SIEM webhooks.
