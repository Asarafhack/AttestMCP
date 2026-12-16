"""Safe Client Integration Config Generator for AttestMCP.

Supports:
- claude (Claude Desktop: claude_desktop_config.json)
- cursor (Cursor: .cursor/mcp.json)
- windsurf (Windsurf: mcp_config.json)
- antigravity (Antigravity: mcp_config.json)

Safety rules:
- Preview mode (default): returns generated JSON without touching disk.
- Apply mode (`apply=True`): creates a timestamped backup `<file>.bak.<timestamp>`
  before merging the wrapped `attestmcp wrap` entry into existing JSON.
- Rollback mode (`rollback=True`): restores the most recent `.bak.*` backup.
"""

from __future__ import annotations

import json
import os
import shutil
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Optional


class SupportedClient(str, Enum):
    CLAUDE = "claude"
    CURSOR = "cursor"
    WINDSURF = "windsurf"
    ANTIGRAVITY = "antigravity"


def default_client_config_path(client: SupportedClient) -> Path:
    """Return the standard OS-specific config path for the given MCP client."""
    home = Path.home()
    if client == SupportedClient.CLAUDE:
        if os.name == "nt":
            appdata = Path(os.environ.get("APPDATA", str(home / "AppData" / "Roaming")))
            return appdata / "Claude" / "claude_desktop_config.json"
        if os.uname().sysname == "Darwin":
            return home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"
        return home / ".config" / "Claude" / "claude_desktop_config.json"

    if client == SupportedClient.CURSOR:
        return home / ".cursor" / "mcp.json"

    if client == SupportedClient.WINDSURF:
        return home / ".codeium" / "windsurf" / "mcp_config.json"

    # Antigravity
    return home / ".gemini" / "antigravity" / "mcp_config.json"


def build_wrapped_server_entry(
    server_name: str,
    target_command: list[str],
    policy_path: Optional[Path] = None,
    inject_env: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Build an MCP server JSON entry that routes through `attestmcp wrap`."""
    args: list[str] = ["wrap", "--name", server_name]
    if policy_path is not None:
        args.extend(["--policy", str(policy_path)])
    for env_item in inject_env or []:
        args.extend(["--inject-env", env_item])
    args.append("--")
    args.extend(target_command)

    return {
        "command": "attestmcp",
        "args": args,
    }


def generate_client_snippet(
    client: SupportedClient,
    server_name: str,
    target_command: list[str],
    policy_path: Optional[Path] = None,
    inject_env: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Generate the top-level JSON snippet for the given client."""
    entry = build_wrapped_server_entry(
        server_name=server_name,
        target_command=target_command,
        policy_path=policy_path,
        inject_env=inject_env,
    )
    return {"mcpServers": {server_name: entry}}


def apply_client_config(
    target_path: Path,
    server_name: str,
    entry: dict[str, Any],
) -> tuple[Path, Optional[Path]]:
    """Safely merge `entry` into `target_path` after creating a timestamped backup."""
    target_path = target_path.expanduser()
    target_path.parent.mkdir(parents=True, exist_ok=True)

    backup_path: Optional[Path] = None
    existing_data: dict[str, Any] = {}

    if target_path.exists():
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_path = target_path.with_name(f"{target_path.name}.bak.{ts}")
        shutil.copy2(target_path, backup_path)
        raw = target_path.read_text(encoding="utf-8").strip()
        if raw:
            loaded = json.loads(raw)
            if not isinstance(loaded, dict):
                raise ValueError(f"Existing config at {target_path} is not a JSON object.")
            existing_data = loaded

    servers = existing_data.get("mcpServers")
    if not isinstance(servers, dict):
        servers = {}
    servers[server_name] = entry
    existing_data["mcpServers"] = servers

    target_path.write_text(json.dumps(existing_data, indent=2) + "\n", encoding="utf-8")
    return target_path, backup_path


def rollback_client_config(target_path: Path) -> Path:
    """Restore the most recent `<filename>.bak.*` backup for `target_path`."""
    target_path = target_path.expanduser()
    backups = sorted(
        target_path.parent.glob(f"{target_path.name}.bak.*"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    if not backups:
        raise FileNotFoundError(f"No backup files found matching {target_path.name}.bak.*")
    latest = backups[0]
    shutil.copy2(latest, target_path)
    return latest
