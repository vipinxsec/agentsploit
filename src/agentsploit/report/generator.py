"""Report generation engine."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader

from agentsploit.engine.result import Finding, ResultCollector

TEMPLATES_DIR = Path(__file__).parent / "templates"


class ReportGenerator:
    def __init__(self) -> None:
        self._env = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=False,
            trim_blocks=True,
            lstrip_blocks=True,
        )

    def generate_json(
        self, collector: ResultCollector, scan_id: str, target: str, duration: float
    ) -> str:
        return json.dumps(
            {
                "scan_id": scan_id,
                "target": target,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "duration_seconds": round(duration, 1),
                "summary": collector.summary,
                "findings": [f.to_dict() for f in collector.findings],
            },
            indent=2,
            default=str,
        )

    def generate_markdown(
        self, collector: ResultCollector, scan_id: str, target: str
    ) -> str:
        template = self._env.get_template("full_report.md.j2")
        return template.render(
            scan_id=scan_id,
            target=target,
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            summary=collector.summary,
            findings=collector.findings,
        )

    def generate_finding_report(self, finding: Finding) -> str:
        template = self._env.get_template("finding.md.j2")
        return template.render(finding=finding)

    def generate_h1_report(self, finding: Finding) -> str:
        template = self._env.get_template("h1_report.md.j2")
        return template.render(finding=finding)
