"""Live proxy dashboard — real-time traffic monitoring with rich."""

from __future__ import annotations

from typing import TYPE_CHECKING

from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from agentsploit.utils.console import console

if TYPE_CHECKING:
    from agentsploit.proxy.interceptor import MCPProxy


def render_traffic_table(proxy: MCPProxy, max_rows: int = 25) -> Table:
    table = Table(
        title="Live Traffic",
        show_header=True,
        expand=True,
        title_style="bold cyan",
    )
    table.add_column("#", width=4, style="dim")
    table.add_column("Dir", width=3)
    table.add_column("Method / Response", ratio=3)
    table.add_column("Latency", width=8, justify="right")
    table.add_column("Flags", width=16)

    messages = proxy.messages[-max_rows:]
    for i, msg in enumerate(messages):
        direction = "[cyan]→[/cyan]" if msg.direction.value == "→" else "[green]←[/green]"

        if msg.method:
            method_text = f"[bold]{msg.method}[/bold]"
            if msg.method == "tools/call":
                tool_name = msg.raw.get("params", {}).get("name", "")
                method_text += f" [dim]({tool_name})[/dim]"
        else:
            method_text = f"[dim]response id={msg.request_id}[/dim]"

        latency = f"{msg.latency_ms:.0f}ms" if msg.latency_ms else ""

        flags: list[str] = []
        if msg.modified:
            flags.append("[yellow]MODIFIED[/yellow]")
        if msg.pii_detected:
            flags.append("[red bold]PII![/red bold]")

        table.add_row(
            str(len(proxy.messages) - len(messages) + i + 1),
            direction,
            method_text,
            latency,
            " ".join(flags),
        )

    return table


def render_stats_panel(proxy: MCPProxy) -> Panel:
    stats = proxy.stats
    lines = [
        f"[bold]Requests:[/bold] {stats.requests_sent}",
        f"[bold]Responses:[/bold] {stats.responses_received}",
        f"[bold]PII detections:[/bold] [red]{stats.pii_detections}[/red]"
        if stats.pii_detections
        else f"[bold]PII detections:[/bold] 0",
        f"[bold]Modified:[/bold] {stats.messages_modified}",
        f"[bold]Dropped:[/bold] {stats.messages_dropped}",
    ]
    if stats.tool_calls:
        lines.append("")
        lines.append("[bold]Tool calls:[/bold]")
        for tool, count in sorted(stats.tool_calls.items(), key=lambda x: -x[1]):
            lines.append(f"  {tool}: {count}")

    return Panel(
        "\n".join(lines),
        title="Proxy Stats",
        border_style="green",
    )


def render_pii_panel(proxy: MCPProxy) -> Panel:
    pii_messages = proxy.get_pii_messages()
    if not pii_messages:
        return Panel(
            "[dim]No PII detected yet[/dim]",
            title="PII Alerts",
            border_style="dim",
        )

    lines: list[str] = []
    for msg in pii_messages[-10:]:
        lines.append(f"[red]●[/red] {msg.pii_detail[:80]}")

    return Panel(
        "\n".join(lines),
        title=f"PII Alerts ({len(pii_messages)} total)",
        border_style="red",
    )


def render_dashboard(proxy: MCPProxy) -> Layout:
    layout = Layout()
    layout.split_column(
        Layout(render_traffic_table(proxy), name="traffic", ratio=3),
        Layout(name="bottom", ratio=1),
    )
    layout["bottom"].split_row(
        Layout(render_stats_panel(proxy), name="stats"),
        Layout(render_pii_panel(proxy), name="pii"),
    )
    return layout
