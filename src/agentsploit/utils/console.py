"""Rich console output helpers."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

if TYPE_CHECKING:
    from agentsploit.engine.result import Finding, ResultCollector

console = Console()


def print_banner() -> None:
    banner = """[bold red]
                          _           _       _ _
   __ _  __ _  ___ _ __ | |_ ___ _ __ | | ___ (_) |_
  / _` |/ _` |/ _ \\ '_ \\| __/ __| '_ \\| |/ _ \\| | __|
 | (_| | (_| |  __/ | | | |_\\__ \\ |_) | | (_) | | |_
  \\__,_|\\__, |\\___|_| |_|\\__|___/ .__/|_|\\___/|_|\\__|
        |___/                   |_|
[/bold red]
[dim]Security scanner for agentic AI systems[/dim]
[dim]v0.1.0[/dim]"""
    console.print(banner)


def print_finding(finding: Finding) -> None:
    severity_colors = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "blue",
        "info": "dim",
    }
    color = severity_colors.get(finding.severity.value, "white")
    console.print(Panel(
        f"[bold]{finding.title}[/bold]\n\n"
        f"{finding.description}\n\n"
        f"[dim]Module:[/dim] {finding.module}  "
        f"[dim]OWASP:[/dim] {finding.owasp_id}  "
        f"[dim]Confidence:[/dim] {finding.confidence.value}",
        title=f"[{color}][{finding.severity.value.upper()}][/{color}] Finding {finding.id}",
        border_style=color,
    ))


def print_summary(collector: ResultCollector) -> None:
    summary = collector.summary
    table = Table(title="Scan Summary", show_header=True)
    table.add_column("Severity", style="bold")
    table.add_column("Count", justify="right")

    severity_styles = {
        "critical": "bold red",
        "high": "red",
        "medium": "yellow",
        "low": "blue",
        "info": "dim",
    }
    for sev in ["critical", "high", "medium", "low", "info"]:
        count = summary.get(sev, 0)
        style = severity_styles.get(sev, "white")
        table.add_row(f"[{style}]{sev.upper()}[/{style}]", str(count))

    table.add_row("[bold]TOTAL[/bold]", f"[bold]{summary['total']}[/bold]")
    console.print(table)


def print_modules(modules: list[dict]) -> None:  # type: ignore[type-arg]
    table = Table(title="Available Modules", show_header=True)
    table.add_column("Module", style="bold cyan")
    table.add_column("OWASP IDs")
    table.add_column("Description")
    table.add_column("Targets")

    for m in modules:
        table.add_row(
            m["name"],
            ", ".join(m.get("owasp_ids", [])),
            m.get("description", ""),
            ", ".join(m.get("target_types", [])),
        )
    console.print(table)
