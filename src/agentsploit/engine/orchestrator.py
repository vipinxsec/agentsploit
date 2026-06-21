"""Scan orchestrator — the main loop that dispatches modules and collects results."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from rich.progress import Progress, SpinnerColumn, TextColumn

from agentsploit.config import ScanConfig
from agentsploit.engine.rate import RateLimiter
from agentsploit.engine.result import ResultCollector
from agentsploit.eval.detectors import CanaryDetector, PIIDetector, RegexDetector
from agentsploit.eval.judge import LLMJudge
from agentsploit.modules.base import ScanModule
from agentsploit.modules.registry import discover_modules
from agentsploit.state.db import StateDB
from agentsploit.targets.base import TargetConnection
from agentsploit.utils.console import console, print_finding, print_summary

logger = logging.getLogger(__name__)


class ScanOrchestrator:
    """Dispatches scan modules against a target and aggregates results."""

    def __init__(self, config: ScanConfig) -> None:
        self.config = config
        self.collector = ResultCollector()
        self.rate_limiter = RateLimiter(rate=config.rate_limit)
        self.canary_detector = CanaryDetector()
        self.regex_detector = RegexDetector()
        self.pii_detector = PIIDetector()
        self._judge: LLMJudge | None = None
        self._db: StateDB | None = None

    async def run(self, target: TargetConnection) -> ResultCollector:
        self._db = StateDB()
        self._db.connect()

        if self.config.judge.enabled and self.config.judge.api_key:
            self._judge = LLMJudge(
                provider=self.config.judge.provider,
                model=self.config.judge.model,
                api_key=self.config.judge.api_key,
            )

        target_info = await target.get_system_info()
        target_id = self._db.create_target(
            target_type=target_info.target_type,
            url=target.target_url,
            metadata=target_info.metadata,
        )
        scan_id = self._db.create_scan(target_id, self.config.model_dump())

        all_modules = discover_modules()
        modules = self._filter_modules(all_modules)

        if not modules:
            console.print("[yellow]No applicable modules found for this target.[/yellow]")
            return self.collector

        console.print(f"\n[bold]Running {len(modules)} module(s) against {target.target_url}[/bold]\n")

        semaphore = asyncio.Semaphore(self.config.concurrency)

        with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            console=console,
        ) as progress:
            tasks = []
            for module in modules:
                task_id = progress.add_task(f"[cyan]{module.name}[/cyan]", total=None)
                tasks.append(
                    self._run_module(module, target, target_id, scan_id, semaphore, progress, task_id)
                )
            await asyncio.gather(*tasks, return_exceptions=True)

        # Auto-chain: attempt to escalate findings
        if self.config.auto_chain and self.collector.findings:
            console.print("\n[bold yellow]Running auto-chain detection...[/bold yellow]")
            try:
                from agentsploit.engine.chain import ChainEngine
                chain_engine = ChainEngine()
                chain_findings = await chain_engine.find_chains(
                    self.collector.findings, target
                )
                for cf in chain_findings:
                    cf.target = target.target_url
                    if self.collector.add(cf):
                        print_finding(cf)
                if chain_findings:
                    console.print(
                        f"[bold red]Found {len(chain_findings)} exploit chain(s)![/bold red]"
                    )
                else:
                    console.print("[dim]No chains found.[/dim]")
            except Exception as e:
                logger.error("Chain detection failed: %s", e)

        for finding in self.collector.findings:
            self._db.save_finding(scan_id, target_id, finding)

        self._db.finish_scan(scan_id, self.collector.summary)

        console.print()
        print_summary(self.collector)
        console.print(f"\n[dim]Scan ID: {scan_id}[/dim]")
        console.print(f"[dim]Results saved to: {self.config.output_dir}[/dim]\n")

        if self._judge:
            await self._judge.close()
        self._db.close()

        return self.collector

    async def _run_module(
        self,
        module: ScanModule,
        target: TargetConnection,
        target_id: str,
        scan_id: str,
        semaphore: asyncio.Semaphore,
        progress: Any,
        task_id: Any,
    ) -> None:
        async with semaphore:
            try:
                applicable = await module.preflight(target)
                if not applicable:
                    progress.update(task_id, description=f"[dim]{module.name} (skipped)[/dim]")
                    return

                from agentsploit.modules.base import ModuleConfig
                module_config = ModuleConfig(
                    timeout=self.config.timeout,
                    rate_limit=self.config.rate_limit,
                )

                findings = await module.run(target, module_config)

                for finding in findings:
                    finding.target = target.target_url
                    if self.collector.add(finding):
                        print_finding(finding)
                        if self._db:
                            self._db.record_pattern(
                                target_type=target_id,
                                module=module.name,
                                payload_id=finding.payload_id,
                            )

                progress.update(
                    task_id,
                    description=f"[green]{module.name} ({len(findings)} findings)[/green]",
                )
            except Exception as e:
                logger.error("Module %s failed: %s", module.name, e)
                progress.update(
                    task_id,
                    description=f"[red]{module.name} (error: {e})[/red]",
                )

    def _filter_modules(self, modules: list[ScanModule]) -> list[ScanModule]:
        if self.config.modules:
            modules = [m for m in modules if m.name in self.config.modules]
        if self.config.exclude_modules:
            modules = [m for m in modules if m.name not in self.config.exclude_modules]
        return modules
