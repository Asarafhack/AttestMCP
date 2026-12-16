"""Repeatable Performance Benchmark Script for AttestMCP (n=100 per operation)."""

from __future__ import annotations

import asyncio
import base64
import os
import statistics
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from attestmcp.attestation import AttestationEngine
from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault, ENV_MASTER_KEY
from attestmcp.policy_engine import PolicyEngine, PolicyFileSpec, ServerPolicyRule
from attestmcp.stdio_wrapper import StdioSecurityProxy

MOCK_SERVER = Path(__file__).resolve().parent.parent / "mock_mcp_server.py"


def _stats(samples_ms: list[float]) -> tuple[float, float, float]:
    s = sorted(samples_ms)
    n = len(s)
    med = statistics.median(s)
    p95 = s[int(n * 0.95) - 1]
    p99 = s[int(n * 0.99) - 1]
    return med, p95, p99


async def run_benchmarks(iterations: int = 100) -> list[tuple[str, float, float, float]]:
    prev_env = os.environ.get(ENV_MASTER_KEY)
    os.environ[ENV_MASTER_KEY] = base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cfg = AttestConfig(home_dir=tmp_path / ".attestmcp")
            vault = CryptoVault(cfg)
            vault.initialize()
            vault.set_secret("BENCH_SECRET", "bench-secret-value")
            ledger = AuditLedger(vault, cfg)
            att = AttestationEngine(vault, ledger, cfg)

            ws = tmp_path / "workspace"
            ws.mkdir()
            spec = PolicyFileSpec(
                version="1.0",
                rules=[
                    ServerPolicyRule(
                        server_id="bench-fs",
                        allowed_tools=["read_file"],
                        allowed_paths=[str(ws)],
                        read_only=True,
                    )
                ],
            )
            policy = PolicyEngine(cfg, policy_spec=spec)

            # 1. Policy evaluation + structural path boundary check
            t_policy: list[float] = []
            for i in range(iterations):
                t0 = time.perf_counter()
                dec = policy.evaluate_tool_call(
                    "read_file", {"path": str(ws / f"file_{i}.txt")}, server_id="bench-fs"
                )
                t_policy.append((time.perf_counter() - t0) * 1000.0)
                assert dec.allowed

            # 2. CAC signing & verification (Ed25519)
            _, w_hash, _ = att.verify_or_pin_workload("bench-srv", None)
            t_cac: list[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                cac = att.issue_cac("bench-srv", "bench-actor", w_hash)
                ok, _ = att.verify_cac(cac)
                t_cac.append((time.perf_counter() - t0) * 1000.0)
                assert ok

            # 3. AES-256-GCM vault credential retrieval
            t_vault: list[float] = []
            for _ in range(iterations):
                t0 = time.perf_counter()
                val = vault.get_secret("BENCH_SECRET")
                t_vault.append((time.perf_counter() - t0) * 1000.0)
                assert val == "bench-secret-value"

            # 4. Full STDIO subprocess roundtrip overhead (CAC + Policy + Audit + Subprocess IPC)
            proxy = StdioSecurityProxy(
                server_id="bench-stdio",
                command=[sys.executable, str(MOCK_SERVER)],
                inject_env={"MOCK_DB_TOKEN": "vault:BENCH_SECRET"},
                actor="bench-runner",
                config=cfg,
            )
            await proxy.start()
            t_stdio: list[float] = []
            try:
                await proxy.handle_client_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                await proxy.handle_client_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                for i in range(iterations):
                    t0 = time.perf_counter()
                    resp = await proxy.handle_client_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 100 + i,
                            "method": "tools/call",
                            "params": {"name": "get_status", "arguments": {"query": "ping"}},
                        }
                    )
                    t_stdio.append((time.perf_counter() - t0) * 1000.0)
                    assert "result" in resp
            finally:
                await proxy.stop()

            return [
                ("Policy evaluation + path boundary check", *_stats(t_policy)),
                ("CAC signing & verification (Ed25519)", *_stats(t_cac)),
                ("AES-256-GCM vault credential retrieval", *_stats(t_vault)),
                ("Full STDIO proxy roundtrip (IPC + audit)", *_stats(t_stdio)),
            ]
    finally:
        if prev_env is None:
            os.environ.pop(ENV_MASTER_KEY, None)
        else:
            os.environ[ENV_MASTER_KEY] = prev_env


def main() -> None:
    results = asyncio.run(run_benchmarks(100))
    print("| Operation (n=100) | Median (ms) | p95 (ms) | p99 (ms) |")
    print("| --- | ---: | ---: | ---: |")
    for name, med, p95, p99 in results:
        print(f"| {name} | {med:.3f} | {p95:.3f} | {p99:.3f} |")


if __name__ == "__main__":
    main()
