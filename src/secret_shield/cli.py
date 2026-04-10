import sys
import runpy
from pathlib import Path

import click

from .interceptor import Interceptor
from .policy import LintError, lint_policy, load_policy
from .matcher import SensitiveMatcher


@click.group()
def cli():
    """AI Secret Shield - Protect your local secrets from LLM agents."""
    pass


@cli.command(context_settings={"ignore_unknown_options": True})
@click.argument("script_path", type=click.Path(exists=True))
@click.argument("script_args", nargs=-1, type=click.UNPROCESSED)
@click.option(
    "--policy",
    "policy_file",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Explicit path to a policy YAML file (overrides auto-discovery).",
)
def run(script_path, script_args, policy_file):
    """Run a Python script with AI Secret Shield protections active."""
    try:
        if policy_file:
            from .policy import _load_yaml, Policy
            raw = _load_yaml(Path(policy_file))
            policy = Policy.model_validate(raw)
        else:
            policy = load_policy()
    except Exception as exc:
        click.secho(f"[AI Secret Shield] Policy error: {exc}", fg="red", err=True)
        sys.exit(1)

    from .policy import get_effective_deny_patterns
    deny_patterns = get_effective_deny_patterns(policy)
    matcher = SensitiveMatcher(patterns=deny_patterns)
    interceptor = Interceptor(matcher=matcher)
    interceptor.activate()

    click.echo(f"[AI Secret Shield] Active. Running {script_path}...")

    sys.argv = [script_path] + list(script_args)
    try:
        runpy.run_path(script_path, run_name="__main__")
    except SystemExit as e:
        sys.exit(e.code)


@cli.command(context_settings={"ignore_unknown_options": True})
@click.argument("cmd", nargs=-1, type=click.UNPROCESSED, required=True)
def mcp_proxy(cmd):
    """Wrap a downstream MCP server, intercepting JSON-RPC on stdin/stdout."""
    import asyncio
    from .mcp_proxy import MCPProxy

    proxy = MCPProxy(list(cmd))

    try:
        asyncio.run(proxy.run())
    except KeyboardInterrupt:
        pass


@cli.command()
@click.argument("policy_path", type=click.Path(), required=False, default=None)
def lint(policy_path):
    """Validate a policy YAML file and report any errors or warnings.

    POLICY_PATH defaults to .secret-shield.yaml in the current directory.
    """
    if policy_path is None:
        path = Path.cwd() / ".secret-shield.yaml"
    else:
        path = Path(policy_path)

    click.echo(f"Linting {path} ...")
    errors: list[LintError] = lint_policy(path)

    if not errors:
        click.secho("✓  Policy is valid.", fg="green")
        sys.exit(0)

    err_count = sum(1 for e in errors if e.level == "error")
    warn_count = sum(1 for e in errors if e.level == "warning")

    for issue in errors:
        color = "red" if issue.level == "error" else "yellow"
        click.secho(str(issue), fg=color)

    summary = f"\n{err_count} error(s), {warn_count} warning(s)."
    if err_count:
        click.secho(summary, fg="red")
        sys.exit(1)
    else:
        click.secho(summary, fg="yellow")
        sys.exit(0)


@cli.command()
@click.option(
    "--n",
    "num_records",
    default=50,
    show_default=True,
    help="Number of most-recent records to show.",
)
@click.option(
    "--severity",
    type=click.Choice(["BLOCK", "WARN", "INFO"], case_sensitive=False),
    default=None,
    help="Filter by severity level.",
)
@click.option(
    "--export-csv",
    "csv_path",
    type=click.Path(),
    default=None,
    help="Export matching records to a CSV file.",
)
@click.option(
    "--export-sqlite",
    "sqlite_path",
    type=click.Path(),
    default=None,
    help="Export matching records to a SQLite database.",
)
@click.option(
    "--verify-chain",
    is_flag=True,
    default=False,
    help="Verify the tamper-evident hash chain before displaying.",
)
@click.option(
    "--log",
    "log_path",
    type=click.Path(),
    default=None,
    help="Explicit path to audit log file (default: auto-discovered).",
)
def audit(num_records, severity, csv_path, sqlite_path, verify_chain, log_path):
    """View, filter, and export the AI Secret Shield audit log."""
    from .audit import AuditLog, get_audit_log

    log = AuditLog(Path(log_path)) if log_path else get_audit_log()

    if verify_chain:
        ok, msg = log.verify_chain()
        if ok:
            click.secho("✓  Hash chain intact.", fg="green")
        else:
            click.secho(f"✗  Chain verification FAILED: {msg}", fg="red")
            sys.exit(2)

    if csv_path:
        count = log.export_csv(Path(csv_path), severity=severity)
        click.echo(f"Exported {count} record(s) to {csv_path}")
        return

    if sqlite_path:
        count = log.export_sqlite(Path(sqlite_path), severity=severity)
        click.echo(f"Exported {count} record(s) to {sqlite_path}")
        return

    records = log.tail(n=num_records, severity=severity)
    if not records:
        click.echo("No audit records found.")
        return

    for rec in records:
        sev = rec.get("severity", "?")
        color = {"BLOCK": "red", "WARN": "yellow", "INFO": "blue"}.get(sev, "white")
        ts = rec.get("timestamp", "")[:19].replace("T", " ")
        op = rec.get("operation", "")
        path = rec.get("path", "")
        rule = rec.get("rule_fired", "")
        click.secho(f"[{sev}] {ts}  {op}  {path!r}  (rule: {rule})", fg=color)


@cli.command("claude-config")
@click.option(
    "--output",
    "output_path",
    type=click.Path(),
    default="managed-settings.json",
    show_default=True,
    help="Path to write the Claude Code managed-settings.json file.",
)
@click.option(
    "--policy",
    "policy_file",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Explicit policy YAML (overrides auto-discovery).",
)
def claude_config(output_path, policy_file):
    """Generate a Claude Code managed-settings.json deny list from the active policy.

    Add the generated file path to your CLAUDE.md or claude_desktop_config.json
    to automatically block agent access to sensitive files.
    """
    import json as _json

    try:
        if policy_file:
            from .policy import _load_yaml, Policy
            raw = _load_yaml(Path(policy_file))
            policy = Policy.model_validate(raw)
        else:
            policy = load_policy()
    except Exception as exc:
        click.secho(f"Policy error: {exc}", fg="red", err=True)
        sys.exit(1)

    from .policy import get_effective_deny_patterns
    deny_patterns = get_effective_deny_patterns(policy)

    # Claude Code managed-settings format:
    # https://docs.anthropic.com/en/docs/claude-code/settings#managed-settings
    managed = {
        "permissions": {
            "deny": [f"Read({p})" for p in deny_patterns] +
                    [f"Write({p})" for p in deny_patterns]
        }
    }

    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(_json.dumps(managed, indent=2), encoding="utf-8")
    click.secho(f"✓  Wrote {len(deny_patterns)} deny rules to {out}", fg="green")
    click.echo("\nAdd to CLAUDE.md:")
    click.echo(f'  <!-- claude managed-settings: {out} -->')


if __name__ == "__main__":
    cli()
