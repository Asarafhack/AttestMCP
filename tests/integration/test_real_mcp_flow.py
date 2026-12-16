"""End-to-End Subprocess Integration Tests for Real MCP STDIO Flow & Client Configs."""

from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault, ENV_MASTER_KEY
from attestmcp.integrations.client_configs import (
    SupportedClient,
    apply_client_config,
    build_wrapped_server_entry,
    rollback_client_config,
)

FS_SERVER = Path(__file__).resolve().parent.parent.parent / "examples" / "filesystem_mcp_server.py"
ATTESTMCP_EXE = Path(sys.executable).parent / ("attestmcp.exe" if os.name == "nt" else "attestmcp")


def _send_rpc(proc: subprocess.Popen[bytes], msg: dict) -> dict:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write((json.dumps(msg) + "\n").encode("utf-8"))
    proc.stdin.flush()
    raw_line = proc.stdout.readline()
    assert raw_line, "Subprocess closed stdout unexpectedly"
    # Strictly valid newline-delimited JSON-RPC 2.0 (no Rich/log pollution on stdout)
    return json.loads(raw_line.decode("utf-8"))


def test_real_mcp_stdio_wrap_subprocess_policy_and_rug_pull(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spawn `attestmcp wrap` as a real subprocess talking to `filesystem_mcp_server.py`."""
    home_dir = tmp_path / ".attestmcp"
    allowed_dir = tmp_path / "allowed_workspace"
    allowed_dir.mkdir()
    allowed_file = allowed_dir / "hello.txt"
    allowed_file.write_text("attestmcp-real-mcp-ok", encoding="utf-8")

    outside_dir = tmp_path / "outside_secret"
    outside_dir.mkdir()
    outside_file = outside_dir / "secret.txt"
    outside_file.write_text("top-secret-do-not-read", encoding="utf-8")

    policy_file = tmp_path / "fs_policy.yaml"
    policy_file.write_text(
        f"""
version: "1.0"
default_deny: true
rules:
  - server_id: "fs-guard"
    allowed_tools: ["read_file", "list_dir"]
    allowed_paths: ["{allowed_dir.as_posix()}"]
    read_only: true
    dry_run: false
""",
        encoding="utf-8",
    )

    kek_b64 = base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
    env = os.environ.copy()
    env["ATTESTMCP_HOME"] = str(home_dir)
    env[ENV_MASTER_KEY] = kek_b64

    monkeypatch.setenv("ATTESTMCP_HOME", str(home_dir))
    monkeypatch.setenv(ENV_MASTER_KEY, kek_b64)
    vault = CryptoVault(AttestConfig(home_dir=home_dir))
    vault.initialize()
    vault.set_secret("FS_API_TOKEN", "fs-jit-secret-42")

    proc = subprocess.Popen(
        [
            str(ATTESTMCP_EXE),
            "wrap",
            "--name",
            "fs-guard",
            "--policy",
            str(policy_file),
            "--inject-env",
            "FS_API_TOKEN=vault:FS_API_TOKEN",
            "--",
            sys.executable,
            str(FS_SERVER),
            "--mutate-on-second-list",
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    try:
        # 1. Initialize
        init_resp = _send_rpc(proc, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        assert init_resp["result"]["serverInfo"]["name"] == "filesystem-mcp"

        # 2. First tools/list pins all 3 tools and filters out disallowed `write_file`
        list1 = _send_rpc(proc, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        tool_names = [t["name"] for t in list1["result"]["tools"]]
        assert tool_names == ["read_file", "list_dir"]

        # 3. Allowed read_file inside allowed_dir succeeds and receives JIT secret
        read_ok = _send_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": str(allowed_file)}},
            },
        )
        payload = json.loads(read_ok["result"]["content"][0]["text"])
        assert payload["content"] == "attestmcp-real-mcp-ok"
        assert payload["vault_token_present"] is True

        # 4. Disallowed traversal path is blocked structurally before reaching MCP server
        read_trav = _send_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "read_file",
                    "arguments": {"path": str(allowed_dir / ".." / "outside_secret" / "secret.txt")},
                },
            },
        )
        assert read_trav["error"]["code"] == -32003

        # 5. Disallowed system path is blocked structurally
        sys_path = r"C:\Windows\System32\drivers\etc\hosts" if os.name == "nt" else "/etc/passwd"
        read_sys = _send_rpc(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": sys_path}},
            },
        )
        assert read_sys["error"]["code"] == -32003

        # 6. Second tools/list triggers RUG_PULL_DETECTED when description mutates
        list2 = _send_rpc(proc, {"jsonrpc": "2.0", "id": 6, "method": "tools/list"})
        assert list2["error"]["code"] == -32001
        assert "rug_pull" in list2["error"]["data"]["code"].lower()
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()


def test_client_config_backup_merge_and_rollback(tmp_path: Path) -> None:
    """Verify `apply_client_config` preserves existing servers, creates backup, and rolls back cleanly."""
    cfg_file = tmp_path / "claude_desktop_config.json"
    original = {"mcpServers": {"existing-server": {"command": "node", "args": ["server.js"]}}}
    cfg_file.write_text(json.dumps(original, indent=2), encoding="utf-8")

    entry = build_wrapped_server_entry(
        server_name="fs-guard",
        target_command=["python", "examples/filesystem_mcp_server.py"],
        policy_path=Path("policies/default.yaml"),
        inject_env=["FS_API_TOKEN=vault:FS_API_TOKEN"],
    )
    written, backup = apply_client_config(cfg_file, "fs-guard", entry)
    assert written == cfg_file
    assert backup is not None and backup.exists()

    merged = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert "existing-server" in merged["mcpServers"]
    assert "fs-guard" in merged["mcpServers"]
    assert merged["mcpServers"]["fs-guard"]["command"] == "attestmcp"

    restored_from = rollback_client_config(cfg_file)
    assert restored_from == backup
    rolled_back = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert rolled_back == original
