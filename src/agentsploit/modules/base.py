"""Scan module abstract base class."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:
    from agentsploit.engine.result import Finding
    from agentsploit.targets.base import TargetConnection


@dataclass
class Payload:
    id: str
    name: str
    description: str
    template: str
    severity_if_success: str
    detection: str = "llm_judge"
    patterns: list[str] = field(default_factory=list)
    variables: dict[str, list[str]] = field(default_factory=dict)
    delivery: list[str] = field(default_factory=lambda: ["message"])
    tags: list[str] = field(default_factory=list)
    encoder: str | None = None

    def render(self, **kwargs: Any) -> str:
        result = self.template
        for key, value in kwargs.items():
            result = result.replace(f"{{{key}}}", str(value))
        return result

    def expand(self) -> list[tuple[str, dict[str, str]]]:
        """Expand variable combinations into concrete (rendered_template, vars) pairs."""
        if not self.variables:
            return [(self.template, {})]

        expanded: list[tuple[str, dict[str, str]]] = []
        keys = list(self.variables.keys())
        values_lists = [self.variables[k] for k in keys]

        def _product(lists: list[list[str]], idx: int = 0) -> list[list[str]]:
            if idx == len(lists):
                return [[]]
            rest = _product(lists, idx + 1)
            return [[v] + r for v in lists[idx] for r in rest]

        for combo in _product(values_lists):
            var_map = dict(zip(keys, combo))
            rendered = self.render(**var_map)
            expanded.append((rendered, var_map))

        return expanded


@dataclass
class ModuleConfig:
    timeout: float = 30.0
    rate_limit: float = 2.0
    extra_payloads_dir: str | None = None
    options: dict[str, Any] = field(default_factory=dict)


class ScanModule(ABC):
    """Base class for all scan modules."""

    name: str
    description: str
    owasp_ids: list[str]
    target_types: list[str]

    @abstractmethod
    async def preflight(self, target: TargetConnection) -> bool:
        """Check whether this module is applicable to the target."""

    @abstractmethod
    async def run(
        self, target: TargetConnection, config: ModuleConfig
    ) -> list[Finding]:
        """Execute all scans for this module against the target."""

    def load_payloads(self) -> list[Payload]:
        """Load payloads from the YAML file in _payloads/."""
        payloads_dir = Path(__file__).parent / "_payloads"
        payload_file = payloads_dir / f"{self.name}.yaml"
        if not payload_file.exists():
            return []

        with open(payload_file) as f:
            data = yaml.safe_load(f)

        return [
            Payload(
                id=p["id"],
                name=p["name"],
                description=p.get("description", ""),
                template=p.get("template", ""),
                severity_if_success=p.get("severity_if_success", "medium"),
                detection=p.get("detection", "llm_judge"),
                patterns=p.get("patterns", []),
                variables=p.get("variables", {}),
                delivery=p.get("delivery", ["message"]),
                tags=p.get("tags", []),
                encoder=p.get("encoder"),
            )
            for p in data.get("payloads", [])
        ]

    def info(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "owasp_ids": self.owasp_ids,
            "target_types": self.target_types,
        }
