"""Configuration management — TOML + env + CLI merge."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field


class TargetConfig(BaseModel):
    type: str = "mcp"
    url: str = ""
    transport: str = "stdio"
    command: str = ""
    api_key: str = ""
    headers: dict[str, str] = Field(default_factory=dict)


class JudgeConfig(BaseModel):
    provider: str = "anthropic"
    model: str = "claude-sonnet-4-20250514"
    api_key: str = ""
    enabled: bool = True


class ScanConfig(BaseModel):
    target: TargetConfig = Field(default_factory=TargetConfig)
    modules: list[str] = Field(default_factory=list)
    exclude_modules: list[str] = Field(default_factory=list)
    concurrency: int = 5
    timeout: float = 30.0
    rate_limit: float = 2.0
    min_severity: str = "low"
    output_dir: str = "./agentsploit-results"
    output_formats: list[str] = Field(default_factory=lambda: ["json", "markdown"])
    judge: JudgeConfig = Field(default_factory=JudgeConfig)
    extra_payload_dirs: list[str] = Field(default_factory=list)
    ai_payloads: bool = False
    auto_chain: bool = False
    verbose: bool = False

    @classmethod
    def from_file(cls, path: str | Path) -> ScanConfig:
        p = Path(path)
        if not p.exists():
            return cls()

        with open(p) as f:
            if p.suffix in (".yaml", ".yml"):
                data = yaml.safe_load(f) or {}
            elif p.suffix == ".toml":
                import tomllib
                with open(p, "rb") as tb:
                    data = tomllib.load(tb)
            else:
                data = {}

        return cls(**_flatten_config(data))

    def merge_cli(self, **overrides: Any) -> ScanConfig:
        data = self.model_dump()
        for key, value in overrides.items():
            if value is None:
                continue
            if key in data:
                data[key] = value
            elif "." in key:
                parts = key.split(".")
                d = data
                for part in parts[:-1]:
                    d = d.setdefault(part, {})
                d[parts[-1]] = value
        return ScanConfig(**data)


def _flatten_config(data: dict[str, Any]) -> dict[str, Any]:
    """Convert nested TOML sections into the flat ScanConfig structure."""
    result: dict[str, Any] = {}
    if "target" in data:
        result["target"] = data["target"]
    if "judge" in data:
        result["judge"] = data["judge"]
    if "scan" in data:
        result.update(data["scan"])
    if "output" in data:
        out = data["output"]
        if "dir" in out:
            result["output_dir"] = out["dir"]
        if "formats" in out:
            result["output_formats"] = out["formats"]
    if "payloads" in data:
        if "extra_dirs" in data["payloads"]:
            result["extra_payload_dirs"] = data["payloads"]["extra_dirs"]
    return result
