"""Rich Live Terminal Security Monitor (`attestmcp monitor`)."""

from __future__ import annotations

import time
from typing import Optional

from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from attestmcp.attestation import AttestationEngine
from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault


def _build_dashboard(
    vault: CryptoVault, audit: AuditLedger, attestation: AttestationEngine
) -> Layout:
    verify = audit.verify_chain()
    pins = attestation.list_pins()
    secrets = vault.list_secrets()
    events = audit.list_events(limit=15)

    chain_badge = "[bold green]VALID[/]" if verify.valid else "[bold red]TAMPERED[/]"
    header_text = (
        f"[bold cyan]AttestMCP Live Security Monitor[/]  |  "
        f"Audit Chain: {chain_badge} ({verify.checked_events} events)  |  "
        f"Pinned Servers: [bold]{len(pins)}[/]  |  "
        f"Vault Secrets: [bold]{len(secrets)}[/]  |  "
        f"CAC TTL: [bold]{vault.config.cac_ttl_seconds}s[/]"
    )

    events_table = Table(expand=True, show_header=True, header_style="bold magenta")
    events_table.add_column("Seq", width=5, justify="right")
    events_table.add_column("Timestamp (UTC)", width=20)
    events_table.add_column("Actor", width=16)
    events_table.add_column("Action", width=26)
    events_table.add_column("Resource", width=24)
    events_table.add_column("Decision", width=10)
    events_table.add_column("Event Hash", width=14)

    for ev in events:
        dec = ev.policy_decision
        if dec == "ALLOW":
            dec_styled = "[green]ALLOW[/]"
        elif dec == "DENY":
            dec_styled = "[bold red]DENY[/]"
        else:
            dec_styled = f"[yellow]{dec}[/]"

        events_table.add_row(
            str(ev.seq),
            ev.timestamp[:19].replace("T", " "),
            ev.actor[:16],
            ev.action[:26],
            ev.resource[:24],
            dec_styled,
            ev.event_hash[:12] + "..",
        )

    pins_table = Table(expand=True, show_header=True, header_style="bold cyan")
    pins_table.add_column("Server ID")
    pins_table.add_column("Tools", justify="right", width=7)
    pins_table.add_column("Workload SHA-256", width=18)
    for p in pins:
        pins_table.add_row(p["server_id"], str(p["tool_count"]), p["workload_hash"][:16] + "..")

    layout = Layout()
    layout.split_column(
        Layout(Panel(header_text, border_style="cyan"), size=3),
        Layout(name="body"),
    )
    layout["body"].split_row(
        Layout(Panel(events_table, title="Real-Time Security & Audit Events", border_style="blue"), ratio=3),
        Layout(Panel(pins_table, title="Attested MCP Servers", border_style="green"), ratio=1),
    )
    return layout


def run_monitor(config: Optional[AttestConfig] = None, refresh_seconds: float = 0.5) -> None:
    """Run the live Rich terminal monitor until interrupted."""
    console = Console()
    cfg = config or AttestConfig()
    vault = CryptoVault(cfg)
    if not vault.is_initialized():
        console.print("[red]AttestMCP is not initialized. Run `attestmcp init` first.[/]")
        return
    audit = AuditLedger(vault, cfg)
    attestation = AttestationEngine(vault, audit, cfg)

    try:
        with Live(_build_dashboard(vault, audit, attestation), console=console, refresh_per_second=2) as live:
            while True:
                time.sleep(refresh_seconds)
                live.update(_build_dashboard(vault, audit, attestation))
    except KeyboardInterrupt:
        console.print("\n[cyan]Monitor stopped.[/]")
