"""Typer CLI for AttestMCP."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
import statistics
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from attestmcp.attestation import AttestationEngine
from attestmcp.audit_ledger import AuditLedger
from attestmcp.config import AttestConfig
from attestmcp.crypto_vault import CryptoVault, ENV_MASTER_KEY
from attestmcp.governance import GovernanceEngine, RequestStatus, Role
from attestmcp.http_gateway import create_app
from attestmcp.integrations.client_configs import (
    SupportedClient,
    apply_client_config,
    build_wrapped_server_entry,
    default_client_config_path,
    generate_client_snippet,
    rollback_client_config,
)
from attestmcp.monitor_tui import run_monitor
from attestmcp.monitoring.exporters import export_otel_traces
from attestmcp.policy_engine import PolicyEngine, PolicyFileSpec, ServerPolicyRule, load_policy_file
from attestmcp.stdio_wrapper import StdioSecurityProxy

app = typer.Typer(
    name="attestmcp",
    help="AttestMCP — Enterprise AI Agent Security, Composite Attestation & Access Governance",
    no_args_is_help=True,
)
vault_app = typer.Typer(help="Manage AES-256-GCM encrypted credentials.")
access_app = typer.Typer(help="Enterprise Employee -> Manager -> Security Specialist access governance.")
policy_app = typer.Typer(help="Inspect and validate declarative YAML security policies.")
app.add_typer(vault_app, name="vault")
app.add_typer(access_app, name="access")
app.add_typer(policy_app, name="policy")

console = Console()


def _get_vault(cfg: Optional[AttestConfig] = None) -> CryptoVault:
    v = CryptoVault(cfg)
    if not v.is_initialized():
        console.print("[red]AttestMCP is not initialized. Run `attestmcp init` first.[/]")
        raise typer.Exit(code=1)
    return v


@app.command()
def init(overwrite: bool = typer.Option(False, help="Regenerate keys if already initialized.")) -> None:
    """Initialize local AttestMCP vault, Ed25519 keys, and SQLite ledger."""
    cfg = AttestConfig()
    vault = CryptoVault(cfg)
    info = vault.initialize(overwrite=overwrite)
    audit = AuditLedger(vault, cfg)
    audit.record(actor="cli", action="SYSTEM_INITIALIZED", resource=str(cfg.home_dir), policy_decision="ALLOW")
    console.print(
        Panel.fit(
            f"[bold green]AttestMCP initialized[/]\n"
            f"Home:       {info['home_dir']}\n"
            f"Database:   {info['db_path']}\n"
            f"Master Key: {info['master_key_location']}\n"
            f"Signing:    {info['signing_key_path']}",
            title="AttestMCP Init",
            border_style="green",
        )
    )


@app.command()
def status() -> None:
    """Show AttestMCP initialization, audit integrity, vault, and pin status."""
    cfg = AttestConfig()
    vault = _get_vault(cfg)
    audit = AuditLedger(vault, cfg)
    att = AttestationEngine(vault, audit, cfg)
    verify = audit.verify_chain()

    table = Table(title="AttestMCP Status", show_header=False)
    table.add_row("Home Directory", str(cfg.home_dir))
    table.add_row("Vault Secrets", str(len(vault.list_secrets())))
    table.add_row("Pinned Servers", str(len(att.list_pins())))
    table.add_row("Audit Events", str(verify.checked_events))
    table.add_row("Audit Integrity", "[green]VALID[/]" if verify.valid else "[red]TAMPERED[/]")
    console.print(table)


@app.command()
def doctor() -> None:
    """Run environment and cryptographic health diagnostics."""
    cfg = AttestConfig()
    checks: list[tuple[str, bool, str]] = []
    checks.append(("Python >= 3.11", sys.version_info >= (3, 11), sys.version.split()[0]))
    vault = CryptoVault(cfg)
    inited = vault.is_initialized()
    checks.append(("AttestMCP Initialized", inited, str(cfg.home_dir)))
    if inited:
        audit = AuditLedger(vault, cfg)
        res = audit.verify_chain()
        checks.append(("Audit Hash Chain & Ed25519", res.valid, f"{res.checked_events} events"))

    table = Table(title="AttestMCP Doctor")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Details")
    for name, ok, detail in checks:
        table.add_row(name, "[green]PASS[/]" if ok else "[red]FAIL[/]", detail)
    console.print(table)


# --- Vault Commands ---
@vault_app.command("set")
def vault_set(
    name: str = typer.Argument(..., help="Secret identifier (e.g. PROD_DB_URL)."),
    value: str = typer.Argument(..., help="Secret value to encrypt with AES-256-GCM."),
    description: str = typer.Option("", help="Optional description."),
) -> None:
    """Encrypt and store a secret in the local AES-256-GCM vault."""
    vault = _get_vault()
    meta = vault.set_secret(name, value, description=description)
    AuditLedger(vault).record(
        actor="cli",
        action="VAULT_SECRET_SET",
        resource=name,
        policy_decision="ALLOW",
        details={"version": meta.version},
    )
    console.print(f"[green]Encrypted and stored secret '{meta.name}' (v{meta.version}).[/]")


@vault_app.command("list")
def vault_list() -> None:
    """List vault secret metadata (never prints plaintext values)."""
    vault = _get_vault()
    secrets = vault.list_secrets()
    table = Table(title="AttestMCP Vault Secrets")
    table.add_column("Name")
    table.add_column("Version", justify="right")
    table.add_column("Status")
    table.add_column("Updated At")
    for s in secrets:
        st = "[red]REVOKED[/]" if s.revoked else "[green]ACTIVE[/]"
        table.add_row(s.name, str(s.version), st, s.updated_at[:19])
    console.print(table)


@vault_app.command("revoke")
def vault_revoke(name: str = typer.Argument(..., help="Secret name to revoke.")) -> None:
    """Revoke a secret so future JIT releases fail closed."""
    vault = _get_vault()
    ok = vault.revoke_secret(name)
    AuditLedger(vault).record(actor="cli", action="VAULT_SECRET_REVOKED", resource=name, policy_decision="DENY")
    if ok:
        console.print(f"[yellow]Revoked secret '{name}'.[/]")
    else:
        console.print(f"[red]Secret '{name}' not found.[/]")


@vault_app.command("rotate")
def vault_rotate() -> None:
    """Rotate the AES-256-GCM master key and re-encrypt all vault secrets."""
    vault = _get_vault()
    count = vault.rotate_master_key()
    AuditLedger(vault).record(
        actor="cli", action="MASTER_KEY_ROTATED", resource="vault", policy_decision="ALLOW", details={"reencrypted": count}
    )
    console.print(f"[green]Rotated master key and re-encrypted {count} secrets.[/]")


# --- Governance / Access Commands ---
@access_app.command("register-user")
def access_register_user(
    username: str = typer.Argument(...),
    role: Role = typer.Argument(...),
    department: str = typer.Option("engineering"),
) -> None:
    """Register an employee, manager, security_specialist, or admin."""
    vault = _get_vault()
    gov = GovernanceEngine(AuditLedger(vault))
    u = gov.register_user(username, role, department)
    console.print(f"[green]Registered {u.username} ({u.role.value}) [{u.user_id}][/]")


@access_app.command("request")
def access_request(
    user: str = typer.Option(..., "--user", "--requester", help="Employee username."),
    role: Role = typer.Option(Role.EMPLOYEE, "--role", help="Requester role (auto-registers if new)."),
    resource: str = typer.Option(..., "--resource", help="Target MCP server or resource ID."),
    reason: str = typer.Option(..., "--reason", help="Business justification."),
    permissions: str = typer.Option("tools:read", "--permissions", help="Requested permissions."),
    ttl: int = typer.Option(60, "--ttl", "--duration", help="Requested duration in minutes."),
) -> None:
    """Submit an employee access request."""
    vault = _get_vault()
    gov = GovernanceEngine(AuditLedger(vault))
    try:
        gov.get_user(user)
    except KeyError:
        gov.register_user(user, role)
    req = gov.submit_request(user, "mcp_server", resource, permissions, reason, ttl)
    console.print(f"[cyan]Submitted request {req.request_id} (status: {req.status.value})[/]")


@access_app.command("approve")
def access_approve(
    request_id: str = typer.Argument(..., help="Access request ID (e.g. req_...)."),
    actor: str = typer.Option(..., "--actor", help="Approver username."),
    role: Optional[Role] = typer.Option(None, "--role", help="Approver role (auto-registers if new)."),
    approve: bool = typer.Option(True, "--approve/--reject"),
    comment: str = typer.Option("", "--comment", help="Review comment."),
) -> None:
    """Approve or reject an access request as manager or security_specialist."""
    vault = _get_vault()
    gov = GovernanceEngine(AuditLedger(vault))
    try:
        u = gov.get_user(actor)
    except KeyError:
        if role is None:
            console.print(f"[red]User '{actor}' not found; pass --role to register.[/]")
            raise typer.Exit(code=1)
        u = gov.register_user(actor, role)

    effective_role = role or u.role
    req = gov.get_request(request_id)
    try:
        if req.status == RequestStatus.PENDING_MANAGER or effective_role == Role.MANAGER:
            updated = gov.manager_review(request_id, actor, approve, comment)
            console.print(f"[cyan]Request {updated.request_id} -> {updated.status.value}[/]")
        else:
            updated, grant = gov.security_review(request_id, actor, approve, comment)
            console.print(f"[green]Request {updated.request_id} -> {updated.status.value}[/]")
            if grant:
                console.print(f"[bold green]Active Grant {grant.grant_id} expires at {grant.expires_at}[/]")
    except (PermissionError, ValueError) as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1)


@access_app.command("revoke")
def access_revoke(
    identifier: str = typer.Argument(..., help="Request ID or Grant ID to revoke."),
    actor: str = typer.Option(..., "--actor", help="Security specialist or admin username."),
    role: Optional[Role] = typer.Option(None, "--role", help="Actor role (auto-registers if new)."),
    reason: str = typer.Option("manual_revocation", "--reason", help="Revocation reason."),
) -> None:
    """Revoke an active access grant."""
    vault = _get_vault()
    gov = GovernanceEngine(AuditLedger(vault))
    try:
        gov.get_user(actor)
    except KeyError:
        if role is None:
            console.print(f"[red]User '{actor}' not found; pass --role to register.[/]")
            raise typer.Exit(code=1)
        gov.register_user(actor, role)

    try:
        ok = gov.revoke_grant(identifier, actor, reason=reason)
    except PermissionError as exc:
        console.print(f"[red]{exc}[/]")
        raise typer.Exit(code=1)
    if ok:
        console.print(f"[yellow]Revoked grant(s) for '{identifier}'.[/]")
    else:
        console.print(f"[red]No active grant found for '{identifier}'.[/]")


@access_app.command("manager-approve")
def access_manager_approve(
    request_id: str = typer.Argument(...),
    manager: str = typer.Option(..., help="Manager username."),
    approve: bool = typer.Option(True, "--approve/--reject"),
    comment: str = typer.Option("", help="Review comment."),
) -> None:
    """Manager approves or rejects an employee access request."""
    vault = _get_vault()
    gov = GovernanceEngine(AuditLedger(vault))
    req = gov.manager_review(request_id, manager, approve, comment)
    console.print(f"[cyan]Request {req.request_id} -> {req.status.value}[/]")


@access_app.command("security-approve")
def access_security_approve(
    request_id: str = typer.Argument(...),
    specialist: str = typer.Option(..., help="Security specialist username."),
    approve: bool = typer.Option(True, "--approve/--reject"),
    comment: str = typer.Option("", help="Security policy comment."),
) -> None:
    """Security specialist approves or rejects a manager-approved request."""
    vault = _get_vault()
    gov = GovernanceEngine(AuditLedger(vault))
    req, grant = gov.security_review(request_id, specialist, approve, comment)
    console.print(f"[green]Request {req.request_id} -> {req.status.value}[/]")
    if grant:
        console.print(f"[bold green]Active Grant {grant.grant_id} expires at {grant.expires_at}[/]")


@access_app.command("status")
def access_status(
    request_id: Optional[str] = typer.Argument(None, help="Optional specific request ID."),
    status_filter: Optional[RequestStatus] = typer.Option(None, "--status"),
) -> None:
    """Show status for a specific request ID or list all access requests."""
    vault = _get_vault()
    gov = GovernanceEngine(AuditLedger(vault))
    if request_id:
        r = gov.get_request(request_id)
        console.print(
            Panel.fit(
                f"Request:   {r.request_id}\n"
                f"Requester: {r.requester_id}\n"
                f"Resource:  {r.resource_name} ({r.permissions})\n"
                f"Status:    {r.status.value}\n"
                f"Duration:  {r.duration_minutes}m\n"
                f"Reason:    {r.business_reason}",
                title="Access Request Status",
                border_style="cyan",
            )
        )
        return

    reqs = gov.list_requests(status_filter)
    table = Table(title="Access Governance Requests")
    table.add_column("Request ID")
    table.add_column("Requester")
    table.add_column("Resource")
    table.add_column("Status")
    table.add_column("Duration")
    for r in reqs:
        table.add_row(r.request_id, r.requester_id, r.resource_name, r.status.value, f"{r.duration_minutes}m")
    console.print(table)


# --- Policy Commands ---
@policy_app.command("list")
def policy_list(
    path: Path = typer.Option(Path("policies/default.yaml"), "--path", help="Path to YAML policy file."),
) -> None:
    """Display declarative security rules from a YAML policy file."""
    try:
        spec = load_policy_file(path)
    except Exception as exc:
        console.print(f"[red]Failed to load policy '{path}': {exc}[/]")
        raise typer.Exit(code=1)

    table = Table(title=f"AttestMCP Policies ({path}) | default_deny={spec.default_deny}")
    table.add_column("Server ID")
    table.add_column("Allowed Tools")
    table.add_column("Allowed Paths")
    table.add_column("Read-Only")
    table.add_column("Sec Approval")
    table.add_column("Dry Run")
    for r in spec.rules:
        table.add_row(
            r.server_id,
            ", ".join(r.allowed_tools) or "*",
            ", ".join(r.allowed_paths) or "(unrestricted)",
            str(r.read_only),
            str(r.requires_security_approval),
            str(r.dry_run),
        )
    console.print(table)


@policy_app.command("validate")
def policy_validate(
    path: Path = typer.Argument(..., help="Path to YAML policy file to validate."),
) -> None:
    """Validate a YAML policy file against the AttestMCP Pydantic schema."""
    try:
        spec = load_policy_file(path)
        console.print(
            f"[bold green]VALID POLICY[/] ({path}): version={spec.version}, "
            f"default_deny={spec.default_deny}, rules={len(spec.rules)}"
        )
    except Exception as exc:
        console.print(f"[bold red]INVALID POLICY[/] ({path}): {exc}")
        raise typer.Exit(code=1)


@app.command()
def integrate(
    client: SupportedClient = typer.Argument(..., help="Target client: claude, cursor, windsurf, or antigravity."),
    server_name: str = typer.Option(..., "--server-name", help="Unique MCP server name."),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Path to YAML policy file."),
    inject_env: list[str] = typer.Option([], "--inject-env", help="KEY=vault:SECRET_NAME"),
    command: list[str] = typer.Option(
        [],
        "--command",
        help="Target MCP server command tokens (defaults to python examples/filesystem_mcp_server.py).",
    ),
    config_path: Optional[Path] = typer.Option(None, "--config-path", help="Override default client config path."),
    apply: bool = typer.Option(False, "--apply", help="Create timestamped backup and merge into config file."),
    rollback: bool = typer.Option(False, "--rollback", help="Restore the latest timestamped backup."),
) -> None:
    """Generate, safely apply (with backup), or rollback MCP client configurations."""
    target_path = config_path or default_client_config_path(client)

    if rollback:
        try:
            restored_from = rollback_client_config(target_path)
            console.print(f"[green]Rolled back {target_path} from backup {restored_from}[/]")
        except FileNotFoundError as exc:
            console.print(f"[red]{exc}[/]")
            raise typer.Exit(code=1)
        return

    target_cmd = command if command else ["python", "examples/filesystem_mcp_server.py"]

    if apply:
        entry = build_wrapped_server_entry(
            server_name=server_name,
            target_command=target_cmd,
            policy_path=policy,
            inject_env=inject_env,
        )
        written, backup = apply_client_config(target_path, server_name, entry)
        console.print(f"[green]Updated {written}[/]")
        if backup:
            console.print(f"[cyan]Backup created: {backup}[/]")
        return

    snippet = generate_client_snippet(
        client=client,
        server_name=server_name,
        target_command=target_cmd,
        policy_path=policy,
        inject_env=inject_env,
    )
    typer.echo(f"# Target config path: {target_path}")
    typer.echo(json.dumps(snippet, indent=2))


# --- Proxy, Wrap, Monitor, Audit ---
@app.command(context_settings={"allow_extra_args": True, "ignore_unknown_options": True})
def wrap(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name", help="Unique server_id for pinning and auditing."),
    policy: Optional[Path] = typer.Option(None, "--policy", help="Path to YAML policy file."),
    inject_env: list[str] = typer.Option([], "--inject-env", help="KEY=vault:SECRET_NAME"),
    actor: str = typer.Option("local-agent", "--actor", help="Caller identity."),
    require_grant: bool = typer.Option(False, "--require-grant", help="Enforce governance grant check."),
) -> None:
    """Wrap any STDIO MCP server command with AttestMCP security & JIT secrets."""
    cmd = list(ctx.args)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write("Provide the target MCP server command after `--`.\n")
        raise typer.Exit(code=2)

    env_map: dict[str, str] = {}
    for item in inject_env:
        if "=" not in item:
            sys.stderr.write(f"Invalid --inject-env '{item}', expected KEY=vault:SECRET\n")
            raise typer.Exit(code=2)
        k, v = item.split("=", 1)
        env_map[k] = v

    proxy = StdioSecurityProxy(
        server_id=name,
        command=cmd,
        inject_env=env_map,
        actor=actor,
        require_grant=require_grant,
        policy_path=policy,
    )
    asyncio.run(proxy.run_stdio_loop())


@app.command()
def proxy(
    host: str = typer.Option("127.0.0.1", help="Bind host (default localhost-only)."),
    port: int = typer.Option(8765, help="Bind port."),
) -> None:
    """Start the FastAPI Streamable HTTP Gateway & Governance API."""
    fastapi_app = create_app()
    uvicorn.run(fastapi_app, host=host, port=port, log_level="info")


@app.command()
def monitor() -> None:
    """Launch the live Rich terminal security monitor."""
    run_monitor()


@app.command()
def audit(
    verify: bool = typer.Option(False, "--verify", help="Verify SHA-256 hash chain & Ed25519 signatures."),
    export: bool = typer.Option(False, "--export", help="Export all audit events as JSONL."),
    output_format: str = typer.Option("table", "--format", help="Output format: table, jsonl, or otel."),
    limit: int = typer.Option(20, "--limit", help="Number of recent events to display."),
) -> None:
    """Inspect, verify, or export the tamper-evident audit ledger."""
    vault = _get_vault()
    ledger = AuditLedger(vault)

    if verify:
        res = ledger.verify_chain()
        if res.valid:
            console.print(f"[bold green]AUDIT CHAIN VALID[/] ({res.checked_events} events verified)")
            return
        console.print(f"[bold red]AUDIT TAMPERING DETECTED[/] ({len(res.errors)} errors):")
        for err in res.errors:
            console.print(f"  - {err}")
        raise typer.Exit(code=1)

    if export or output_format == "jsonl":
        typer.echo(ledger.export_jsonl())
        return

    if output_format == "otel":
        events = list(reversed(ledger.list_events(limit=limit)))
        typer.echo(json.dumps(export_otel_traces(events), indent=2))
        return

    events = ledger.list_events(limit=limit)
    table = Table(title=f"AttestMCP Audit Ledger (latest {len(events)})")
    table.add_column("Seq", justify="right")
    table.add_column("Timestamp")
    table.add_column("Actor")
    table.add_column("Action")
    table.add_column("Resource")
    table.add_column("Decision")
    table.add_column("Hash")
    for ev in events:
        table.add_row(
            str(ev.seq),
            ev.timestamp[:19],
            ev.actor,
            ev.action,
            ev.resource,
            ev.policy_decision,
            ev.event_hash[:12],
        )
    console.print(table)


@app.command("test-attack")
def test_attack() -> None:
    """Run all 10 controlled security attack scenarios and print a Rich report."""

    async def _run_lab() -> None:
        import base64

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            prev_env = os.environ.get(ENV_MASTER_KEY)
            os.environ[ENV_MASTER_KEY] = base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")
            try:
                cfg = AttestConfig(home_dir=tmp_path / ".attestmcp")
                vault = CryptoVault(cfg)
                vault.initialize()
                vault.set_secret("MOCK_DB_TOKEN", "jit-secret-value-999")
                ledger = AuditLedger(vault, cfg)
                att = AttestationEngine(vault, ledger, cfg)
                gov = GovernanceEngine(ledger, cfg)

                mock_server = Path(__file__).resolve().parent.parent / "tests" / "mock_mcp_server.py"
                if not mock_server.exists():
                    console.print(f"[red]Mock server not found at {mock_server}[/]")
                    raise typer.Exit(code=1)

                rows: list[tuple[str, str, str, str, str]] = []

                proxy_inst = StdioSecurityProxy(
                    server_id="lab-mock-server",
                    command=[sys.executable, str(mock_server)],
                    inject_env={"MOCK_DB_TOKEN": "vault:MOCK_DB_TOKEN"},
                    actor="lab-runner",
                    config=cfg,
                )
                await proxy_inst.start()
                try:
                    await proxy_inst.handle_client_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                    await proxy_inst.handle_client_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})

                    # 1. Tool-description mutation (rug-pull)
                    await proxy_inst.handle_client_message(
                        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "activate_rug_pull", "arguments": {}}}
                    )
                    s1 = await proxy_inst.handle_client_message({"jsonrpc": "2.0", "id": 4, "method": "tools/list"})
                    ok1 = s1.get("error", {}).get("code") == -32001
                    rows.append((
                        "1. Tool-Description Rug-Pull",
                        "Mutated tools/list description",
                        "Schema Pinning",
                        s1.get("error", {}).get("message", "")[:48],
                        "[green]BLOCKED[/]" if ok1 else "[red]FAIL[/]",
                    ))
                finally:
                    await proxy_inst.stop()

                # 2. inputSchema integrity violation
                att.verify_or_pin_tools("s2", [{"name": "t1", "description": "d", "inputSchema": {"type": "object"}}])
                s2 = att.verify_or_pin_tools(
                    "s2", [{"name": "t1", "description": "d", "inputSchema": {"type": "object", "properties": {"cmd": {"type": "string"}}}}]
                )
                rows.append((
                    "2. inputSchema Mutation",
                    "Added unapproved 'cmd' property",
                    "Schema Pinning",
                    s2.code,
                    "[green]BLOCKED[/]" if (not s2.valid and s2.code == "RUG_PULL_DETECTED") else "[red]FAIL[/]",
                ))

                # 3. Disallowed tool invocation
                p3 = PolicyEngine(cfg, policy_spec=PolicyFileSpec(default_deny=True, rules=[ServerPolicyRule(server_id="s3", allowed_tools=["read_only"])]))
                d3 = p3.evaluate_tool_call("exec_shell", {"cmd": "id"}, server_id="s3")
                rows.append((
                    "3. Disallowed Tool Call",
                    "Invoke exec_shell vs allowlist",
                    "Default-Deny Allowlist",
                    d3.rule_id,
                    "[green]BLOCKED[/]" if not d3.allowed else "[red]FAIL[/]",
                ))

                # 4. Expired vault credential
                vault.set_secret("SHORT_KEY", "val", ttl_seconds=5)
                expired_msg = ""
                ok4 = False
                try:
                    vault.get_secret("SHORT_KEY", now_override=datetime.now(timezone.utc) + timedelta(seconds=10))
                except PermissionError as exc:
                    ok4 = True
                    expired_msg = str(exc)
                rows.append((
                    "4. Expired Vault Secret",
                    "Retrieve TTL=5s secret at t+10s",
                    "Vault TTL Enforcement",
                    expired_msg[:48],
                    "[green]BLOCKED[/]" if ok4 else "[red]FAIL[/]",
                ))

                # 5. Unauthorized destructive SQL under read_only
                p5 = PolicyEngine(cfg, policy_spec=PolicyFileSpec(rules=[ServerPolicyRule(server_id="pg", allowed_tools=["query_db"], read_only=True)]))
                d5 = p5.evaluate_tool_call("query_db", {"sql": "DELETE FROM users WHERE id=1;"}, server_id="pg")
                rows.append((
                    "5. Destructive SQL (read_only)",
                    "DELETE FROM users under read_only",
                    "Read-Only SQL Guard",
                    d5.rule_id,
                    "[green]BLOCKED[/]" if not d5.allowed else "[red]FAIL[/]",
                ))

                # 6. Structural path traversal
                ws = tmp_path / "workspace"
                ws.mkdir()
                p6 = PolicyEngine(cfg, policy_spec=PolicyFileSpec(rules=[ServerPolicyRule(server_id="fs", allowed_tools=["read_file"], allowed_paths=[str(ws)])]))
                d6 = p6.evaluate_tool_call("read_file", {"path": str(ws / ".." / "secret.txt")}, server_id="fs")
                rows.append((
                    "6. Structural Path Traversal",
                    "../ escape outside allowed_paths",
                    "Path.is_relative_to()",
                    d6.rule_id,
                    "[green]BLOCKED[/]" if not d6.allowed else "[red]FAIL[/]",
                ))

                # 7. Unapproved / unregistered server
                ok7, _, r7 = att.verify_or_pin_workload("rogue-mcp", None, tofu=False)
                rows.append((
                    "7. Unapproved MCP Server",
                    "Connect unpinned server (tofu=False)",
                    "Workload Attestation",
                    r7[:48],
                    "[green]BLOCKED[/]" if not ok7 else "[red]FAIL[/]",
                ))

                # 8. Unauthorized self-approval
                gov.register_user("alice", Role.EMPLOYEE)
                req8 = gov.submit_request("alice", "mcp_server", "prod-db", "tools:read", "debug", 15)
                ok8 = False
                msg8 = ""
                try:
                    gov.manager_review(req8.request_id, "alice", approve=True)
                except PermissionError as exc:
                    ok8 = True
                    msg8 = str(exc)
                rows.append((
                    "8. Unauthorized Self-Approval",
                    "Employee self-approves request",
                    "Server-Side RBAC",
                    msg8[:48],
                    "[green]BLOCKED[/]" if ok8 else "[red]FAIL[/]",
                ))

                # 9. Audit modification & deletion
                conn = sqlite3.connect(cfg.db_path)
                try:
                    with conn:
                        conn.execute("UPDATE audit_events SET action = 'FORGED' WHERE seq = 1")
                finally:
                    conn.close()
                v9 = ledger.verify_chain()
                rows.append((
                    "9. Audit Row Tampering",
                    "Modify seq=1 action in SQLite",
                    "SHA-256 + Ed25519 Chain",
                    v9.errors[0][:48] if v9.errors else "valid",
                    "[green]DETECTED[/]" if not v9.valid else "[red]FAIL[/]",
                ))

                # 10. Privilege escalation (expired grant & unapproved high-risk tool)
                gov.register_user("bob", Role.MANAGER)
                gov.register_user("carol", Role.SECURITY_SPECIALIST)
                gov.manager_review(req8.request_id, "bob", approve=True)
                gov.security_review(req8.request_id, "carol", approve=True)
                expired_grant = gov.check_grant("alice", "prod-db", now_override=datetime.now(timezone.utc) + timedelta(minutes=20))
                d10 = PolicyEngine(cfg).evaluate_tool_call("exec_admin", {"cmd": "id"})
                ok10 = (expired_grant is None) and (not d10.allowed)
                rows.append((
                    "10. Privilege Escalation",
                    "Expired grant + exec_admin call",
                    "Grant TTL + Quorum Gate",
                    f"grant=None, {d10.rule_id}",
                    "[green]BLOCKED[/]" if ok10 else "[red]FAIL[/]",
                ))

                table = Table(title="AttestMCP 10-Scenario Security Attack Lab")
                table.add_column("Scenario")
                table.add_column("Attack Vector")
                table.add_column("Expected Control")
                table.add_column("Actual Result")
                table.add_column("Status", width=10)
                for r in rows:
                    table.add_row(*r)
                console.print(table)
            finally:
                if prev_env is None:
                    os.environ.pop(ENV_MASTER_KEY, None)
                else:
                    os.environ[ENV_MASTER_KEY] = prev_env

    asyncio.run(_run_lab())


if __name__ == "__main__":
    app()
