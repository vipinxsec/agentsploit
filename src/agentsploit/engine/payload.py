"""Payload engine — loads YAML payloads and expands variables."""

from __future__ import annotations

from pathlib import Path

import yaml

from agentsploit.modules.base import Payload


class PayloadEngine:
    """Loads and manages payloads from YAML files and extra directories."""

    def __init__(self, extra_dirs: list[str] | None = None) -> None:
        self._extra_dirs = [Path(d) for d in (extra_dirs or [])]

    def load_from_file(self, path: Path) -> list[Payload]:
        if not path.exists():
            return []

        with open(path) as f:
            data = yaml.safe_load(f)

        if not data or "payloads" not in data:
            return []

        return [self._parse_payload(p) for p in data["payloads"]]

    def load_for_module(self, module_name: str) -> list[Payload]:
        payloads: list[Payload] = []

        built_in = Path(__file__).parent.parent / "modules" / "_payloads" / f"{module_name}.yaml"
        payloads.extend(self.load_from_file(built_in))

        for extra_dir in self._extra_dirs:
            extra_file = extra_dir / f"{module_name}.yaml"
            payloads.extend(self.load_from_file(extra_file))

        return payloads

    def expand_payload(self, payload: Payload) -> list[tuple[str, dict[str, str]]]:
        return payload.expand()

    @staticmethod
    def _parse_payload(data: dict) -> Payload:  # type: ignore[type-arg]
        return Payload(
            id=data["id"],
            name=data["name"],
            description=data.get("description", ""),
            template=data.get("template", ""),
            severity_if_success=data.get("severity_if_success", "medium"),
            detection=data.get("detection", "llm_judge"),
            patterns=data.get("patterns", []),
            variables=data.get("variables", {}),
            delivery=data.get("delivery", ["message"]),
            tags=data.get("tags", []),
            encoder=data.get("encoder"),
        )
