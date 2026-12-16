"""Configuration and path management for AttestMCP."""

from __future__ import annotations

import os
from pathlib import Path
from pydantic import BaseModel, Field


def default_home_dir() -> Path:
    """Return the AttestMCP home directory, respecting ATTESTMCP_HOME if set."""
    env_home = os.environ.get("ATTESTMCP_HOME")
    if env_home:
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".attestmcp").resolve()


class AttestConfig(BaseModel):
    """Runtime configuration for AttestMCP."""

    home_dir: Path = Field(default_factory=default_home_dir)
    cac_ttl_seconds: int = Field(default=15, ge=1, le=300)
    dry_run: bool = Field(default=False)
    high_risk_patterns: list[str] = Field(
        default_factory=lambda: ["delete_*", "drop_*", "write_*", "exec_*", "shutdown_*"]
    )
    allowed_paths: list[str] = Field(default_factory=list)

    @property
    def db_path(self) -> Path:
        return self.home_dir / "attestmcp.db"

    @property
    def master_key_path(self) -> Path:
        return self.home_dir / "master.key"

    @property
    def signing_key_path(self) -> Path:
        return self.home_dir / "ed25519_private.pem"

    @property
    def verify_key_path(self) -> Path:
        return self.home_dir / "ed25519_public.pem"

    @property
    def events_log_path(self) -> Path:
        return self.home_dir / "events.jsonl"
