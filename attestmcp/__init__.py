"""AttestMCP — Attestation-Gated Just-In-Time Key Release & Zero-Trust MCP Security Gateway."""

from attestmcp.sdk import AttestMCPSecurityError, guard

__version__ = "0.1.0"
__all__ = ["__version__", "guard", "AttestMCPSecurityError"]
