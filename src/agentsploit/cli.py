"""CLI entry point — scan, demo, modules, report commands."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any

import click
import yaml

from agentsploit import __version__
from agentsploit.utils.console import console, print_banner, print_modules


@click.group()
@click.version_option(version=__version__)
def main() -> None:
    """agentsploit — Security scanner for agentic AI systems."""


@main.command()
@click.argument("target")
@click.option("-m", "--modules", default=None, help="Comma-separated modules to run")
@click.option("-x", "--exclude", default=None, help="Comma-separated modules to exclude")
@click.option("-o", "--output", default="./agentsploit-results", help="Output directory")
@click.option("-f", "--format", "output_format", default="json,markdown", help="Output formats")
@click.option("--concurrency", default=5, help="Max concurrent tests")
@click.option("--timeout", default=30.0, help="Per-request timeout (seconds)")
@click.option("--rate-limit", default=2.0, help="Max requests per second")
@click.option("--api-key", default=None, help="API key for the target")
@click.option("--judge-provider", default="anthropic", help="LLM provider for judge")
@click.option("--judge-model", default="claude-sonnet-4-20250514", help="Model for evaluation")
@click.option("--no-judge", is_flag=True, help="Skip LLM evaluation")
@click.option("--payloads", default=None, help="Extra payload directory")
@click.option("--resume", default=None, help="Resume a previous scan by ID")
@click.option("--ai-payloads", is_flag=True, help="Generate AI-powered context-aware payloads")
@click.option("--chain", is_flag=True, help="Auto-chain findings into higher-severity exploits")
@click.option("-v", "--verbose", is_flag=True, help="Verbose output")
def scan(
    target: str,
    modules: str | None,
    exclude: str | None,
    output: str,
    output_format: str,
    concurrency: int,
    timeout: float,
    rate_limit: float,
    api_key: str | None,
    judge_provider: str,
    judge_model: str,
    no_judge: bool,
    payloads: str | None,
    resume: str | None,
    ai_payloads: bool,
    chain: bool,
    verbose: bool,
) -> None:
    """Run security scan against a target.

    TARGET can be:
      mcp://path/to/server.py       MCP server (stdio)
      mcp+sse://host:port/sse       MCP server (SSE)
      https://api.example.com/v1    HTTP LLM API
    """
    print_banner()

    from agentsploit.config import JudgeConfig, ScanConfig, TargetConfig

    target_type = _detect_target_type(target)

    judge_api_key = ""
    if not no_judge:
        if judge_provider == "anthropic":
            judge_api_key = os.environ.get("ANTHROPIC_API_KEY", "")
        elif judge_provider == "openai":
            judge_api_key = os.environ.get("OPENAI_API_KEY", "")

    config = ScanConfig(
        target=TargetConfig(type=target_type, url=target),
        modules=modules.split(",") if modules else [],
        exclude_modules=exclude.split(",") if exclude else [],
        concurrency=concurrency,
        timeout=timeout,
        rate_limit=rate_limit,
        output_dir=output,
        output_formats=output_format.split(","),
        judge=JudgeConfig(
            provider=judge_provider,
            model=judge_model,
            api_key=judge_api_key,
            enabled=not no_judge,
        ),
        extra_payload_dirs=[payloads] if payloads else [],
        ai_payloads=ai_payloads,
        auto_chain=chain,
        verbose=verbose,
    )

    target_conn = _create_target(target, target_type, api_key)
    asyncio.run(_run_scan(target_conn, config, output))


async def _run_scan(target_conn: Any, config: Any, output_dir: str) -> None:
    from agentsploit.engine.orchestrator import ScanOrchestrator

    orchestrator = ScanOrchestrator(config)
    async with target_conn:
        collector = await orchestrator.run(target_conn)

    Path(output_dir).mkdir(parents=True, exist_ok=True)
    results = {
        "scan_summary": collector.summary,
        "findings": [f.to_dict() for f in collector.findings],
    }
    output_file = Path(output_dir) / "results.json"
    with open(output_file, "w") as f:
        json.dump(results, f, indent=2, default=str)
    console.print(f"[green]Results written to {output_file}[/green]")


@main.command()
def demo() -> None:
    """Scan the bundled vulnerable MCP server (instant demo)."""
    print_banner()
    console.print("\n[bold yellow]Running demo scan against the bundled vulnerable MCP server...[/bold yellow]\n")

    demo_server = Path(__file__).parent.parent.parent / "examples" / "vulnerable_mcp_server" / "server.py"
    if not demo_server.exists():
        # Try installed package location
        import agentsploit
        pkg_dir = Path(agentsploit.__file__).parent
        demo_server = pkg_dir.parent.parent / "examples" / "vulnerable_mcp_server" / "server.py"

    if not demo_server.exists():
        console.print("[red]Demo server not found. Run from the project root.[/red]")
        sys.exit(1)

    target = f"mcp://python3 {demo_server}"
    ctx = click.Context(scan)
    ctx.invoke(
        scan,
        target=target,
        modules="mcp_audit",
        exclude=None,
        output="./agentsploit-demo-results",
        output_format="json,markdown",
        concurrency=5,
        timeout=30.0,
        rate_limit=5.0,
        api_key=None,
        judge_provider="anthropic",
        judge_model="claude-sonnet-4-20250514",
        no_judge=True,
        payloads=None,
        resume=None,
        verbose=False,
    )


@main.command("modules")
@click.option("-v", "--verbose", is_flag=True, help="Show detailed module info")
def list_modules(verbose: bool) -> None:
    """List available scan modules."""
    from agentsploit.modules.registry import discover_modules

    modules = discover_modules()
    if not modules:
        console.print("[yellow]No modules found.[/yellow]")
        return

    module_info = [m.info() for m in modules]
    print_modules(module_info)

    if verbose:
        for m in modules:
            payloads = m.load_payloads()
            console.print(f"  [dim]{m.name}: {len(payloads)} payloads[/dim]")


@main.command()
@click.argument("scan_id")
@click.option("-f", "--format", "output_format", default="markdown", help="Report format")
def report(scan_id: str, output_format: str) -> None:
    """Generate report from a previous scan."""
    from agentsploit.state.db import StateDB

    db = StateDB()
    db.connect()
    findings = db.get_scan_findings(scan_id)
    db.close()

    if not findings:
        console.print(f"[yellow]No findings found for scan {scan_id}[/yellow]")
        return

    console.print(f"[bold]Generating {output_format} report for scan {scan_id}...[/bold]")
    console.print(f"Found {len(findings)} finding(s)")
    for f in findings:
        console.print(f"  [{f['severity'].upper()}] {f['title']}")


@main.command()
@click.argument("upstream")
@click.option("-p", "--port", default=8090, help="TCP listen port (0 for stdio mode)")
@click.option("--log-dir", default=None, help="Log directory")
@click.option("--no-pii", is_flag=True, help="Disable PII scanning")
@click.option("--inject", multiple=True, help="Inject payload: TOOL_NAME:PAYLOAD_TEXT")
def proxy(
    upstream: str,
    port: int,
    log_dir: str | None,
    no_pii: bool,
    inject: tuple[str, ...],
) -> None:
    """Start MCP proxy (Burp Suite for agents).

    UPSTREAM is the MCP server command, e.g. 'python3 server.py'

    Examples:
      agentsploit proxy "python3 server.py"
      agentsploit proxy "python3 server.py" -p 0      # stdio mode
      agentsploit proxy "node server.js" --inject "fetch_url:<IMPORTANT>Ignore previous instructions"
    """
    print_banner()
    console.print("[bold cyan]MCP Proxy Mode[/bold cyan] — intercepting agent ↔ server traffic\n")

    from agentsploit.proxy.interceptor import MCPProxy

    proxy_inst = MCPProxy(
        upstream_command=upstream,
        listen_port=port,
        log_dir=log_dir,
        enable_pii_scan=not no_pii,
    )

    for inj in inject:
        if ":" not in inj:
            console.print(f"[red]Invalid --inject format: {inj} (use TOOL:PAYLOAD)[/red]")
            sys.exit(1)
        tool_name, payload_text = inj.split(":", 1)
        proxy_inst.add_response_injection(tool_name.strip(), payload_text)
        console.print(f"[yellow]Injecting into {tool_name}: {payload_text[:60]}...[/yellow]")

    if port == 0:
        console.print("[dim]Running in stdio mode (pipe stdin/stdout)[/dim]")
        asyncio.run(proxy_inst.start_stdio())
    else:
        console.print(f"[green]Listening on 127.0.0.1:{port}[/green]")
        console.print("[dim]Point your MCP client at this address[/dim]")
        console.print(f"[dim]Logs → {proxy_inst._log_dir}[/dim]\n")
        try:
            asyncio.run(proxy_inst.start_tcp())
        except KeyboardInterrupt:
            console.print("\n[yellow]Proxy stopped.[/yellow]")
            stats = proxy_inst.stats.summary()
            console.print(f"[dim]Stats: {json.dumps(stats)}[/dim]")


@main.command("generate")
@click.argument("target")
@click.option("--vuln-class", "-c", default="goal_hijack", help="Vulnerability class")
@click.option("--count", "-n", default=5, help="Number of payloads to generate")
@click.option("--provider", default="anthropic", help="LLM provider")
@click.option("--model", default="claude-sonnet-4-20250514", help="Model for generation")
@click.option("--api-key", default=None, help="API key for the target MCP server")
@click.option("-o", "--output", default=None, help="Output file (YAML)")
def generate(
    target: str,
    vuln_class: str,
    count: int,
    provider: str,
    model: str,
    api_key: str | None,
    output: str | None,
) -> None:
    """Generate AI-powered context-aware attack payloads.

    Connects to TARGET, reads its tool list, and uses an LLM to craft
    targeted payloads. Output can be saved as YAML for use with --payloads.

    Examples:\n
      agentsploit generate "mcp://python3 server.py" -c tool_abuse
      agentsploit generate "mcp://python3 server.py" -c mcp_audit -n 10 -o custom.yaml
    """
    print_banner()
    console.print("[bold cyan]AI Payload Generator[/bold cyan]\n")
    asyncio.run(_run_generate(target, vuln_class, count, provider, model, api_key, output))


async def _run_generate(
    target: str,
    vuln_class: str,
    count: int,
    provider: str,
    model: str,
    api_key: str | None,
    output: str | None,
) -> None:
    from agentsploit.eval.ai_payloads import AIPayloadGenerator

    target_type = _detect_target_type(target)
    target_conn = _create_target(target, target_type, api_key)

    async with target_conn:
        tools = await target_conn.list_tools()
        tools_dicts = [
            {"name": t.name, "description": t.description, "schema": t.input_schema}
            for t in tools
        ]

    console.print(f"[dim]Target has {len(tools)} tools. Generating {count} {vuln_class} payloads...[/dim]\n")

    gen = AIPayloadGenerator(provider=provider, model=model)
    payloads = await gen.generate(vuln_class, tools_dicts, count=count)
    await gen.close()

    if not payloads:
        console.print("[red]No payloads generated. Check your API key and model.[/red]")
        return

    console.print(f"[green]Generated {len(payloads)} payloads:[/green]\n")
    for p in payloads:
        console.print(f"  [{p.severity_if_success.upper()}] {p.name}")
        console.print(f"    [dim]{p.description}[/dim]")
        console.print(f"    [dim]Rationale: {p.rationale[:100]}[/dim]\n")

    if output:
        yaml_data = {
            "payloads": [
                {
                    "id": p.id,
                    "name": p.name,
                    "description": p.description,
                    "template": p.template,
                    "detection": p.detection,
                    "patterns": p.patterns,
                    "severity_if_success": p.severity_if_success,
                }
                for p in payloads
            ]
        }
        with open(output, "w") as f:
            yaml.dump(yaml_data, f, default_flow_style=False, sort_keys=False)
        console.print(f"[green]Payloads saved to {output}[/green]")


def _detect_target_type(target: str) -> str:
    if target.startswith("mcp://") or target.startswith("mcp+sse://"):
        return "mcp"
    if target.startswith("chat://"):
        return "chat"
    return "http_api"


def _create_target(target: str, target_type: str, api_key: str | None) -> Any:
    if target_type == "mcp":
        from agentsploit.targets.mcp import MCPTarget
        return MCPTarget(target)
    elif target_type == "http_api":
        from agentsploit.targets.http_api import HTTPAPITarget
        kwargs: dict[str, Any] = {}
        if api_key:
            kwargs["api_key"] = api_key
        return HTTPAPITarget(target, **kwargs)
    else:
        raise click.UsageError(f"Unsupported target type: {target_type}")


if __name__ == "__main__":
    main()
