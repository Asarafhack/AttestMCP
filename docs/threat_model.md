# AttestMCP Threat Model

## Assets Protected
1. **Enterprise Credentials:** API keys, database URLs, and tokens stored in the AES-256-GCM vault rather than plaintext `.env` or IDE `mcp.json` files.
2. **Host Filesystem & Downstream Systems:** Local files outside `allowed_paths`, SQL databases under `read_only` policies, and OS shells targeted via command injection.
3. **LLM Context Integrity:** Tool definitions (`tools/list`) protected against mid-session "rug-pull" description or schema mutations.
4. **Audit Trail Integrity:** Local security event records protected against silent modification or deletion.

## Trust Boundaries
- **Untrusted:** AI-generated tool arguments, third-party MCP server `tools/list` descriptions/schemas, and tool call outputs.
- **Trusted (Local Host):** AttestMCP process, OS credential store (`keyring`), Ed25519 private signing key, and local SQLite database.

## Mitigated Threats
| Threat | Control |
| --- | --- |
| Plaintext secret sprawl in `mcp.json` / `.env` | AES-256-GCM vault + OS `keyring` KEK + JIT env injection |
| MCP Tool Poisoning / Rug-Pulls | Canonical SHA-256 `tools/list` pinning (`RUG_PULL_DETECTED`) |
| Path Traversal (`../`) & out-of-root reads | Structural `Path.resolve().is_relative_to()` enforcement |
| STDIO Command Injection & Destructive SQL | Argument firewall + `read_only` SQL guard + `allowed_tools` |
| Unauthorized / Over-Privileged Access | Server-side RBAC + 2-stage Manager/Security approval + TTL grants |
| Audit Log Tampering | SHA-256 hash chaining + `seq` continuity + Ed25519 signatures |

## Explicit Non-Goals
- **Hardware Enclave / Confidential Computing:** AttestMCP does not replace hardware-rooted attestation (Intel TDX, AMD SEV-SNP, or HSM-backed key release such as Fortanix DSM/CCM).
- **Universal Prompt-Injection Proofing:** Regex/pattern scanning of outputs is defense-in-depth, not a guarantee against novel adversarial phrasing.
- **Compromised Host Root Defense:** If an attacker already has root/SYSTEM access on the host running AttestMCP, they can access local memory and local keys.
