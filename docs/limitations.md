# Known Limitations & Honest Technical Boundaries

AttestMCP is engineered for practical local-first and internal-network MCP governance. The following technical boundaries are documented explicitly:

1. **Python Memory Zeroization:**
   CPython `str` objects are immutable and managed by the garbage collector. Deterministic memory zeroization is **not** guaranteed in pure Python. AttestMCP minimizes exposure by decrypting secrets only just-in-time for an authorized subprocess/call and enforcing short-lived TTLs.

2. **Tamper-Detection vs. Immutable Storage:**
   Local SQLite SHA-256 hash chaining + `seq` continuity + Ed25519 signatures provide **tamper-evidence** (`attestmcp audit --verify`), detecting modified or deleted rows. For true immutability against a host-level attacker who also possesses the local signing key, export events via `attestmcp audit --export` or `/ws/events` to an external WORM/SIEM sink.

3. **Software Workload Hashing vs. Hardware Attestation:**
   AttestMCP's 3-point Composite Attestation verifies local script/binary SHA-256 hashes, tool schema pins, and Ed25519-signed 15s CACs in software. It is **not** hardware-rooted attestation (Intel TDX, AMD SEV, or TPM-backed enclave attestation).

4. **Prompt-Injection Detection:**
   Pattern-based scanning of tool descriptions and outputs (`PolicyEngine.scan_text_for_poisoning`) is a defense-in-depth signal, not a complete defense against clever semantic phrasing. Primary safety relies on schema pinning, `allowed_tools` allowlists, structural `allowed_paths`, and RBAC governance.

5. **Docker Execution in Build Environment:**
   [Dockerfile](file:///c:/Users/ADMIN/Music/Asaraf/fde/attestmcp/Dockerfile) and [docker-compose.yml](file:///c:/Users/ADMIN/Music/Asaraf/fde/attestmcp/docker-compose.yml) are included, but Docker Engine was not installed in the Windows build environment where the test suite was executed, so live container builds should be verified on a Docker-enabled host.
