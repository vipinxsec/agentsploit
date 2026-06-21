"""System prompt extraction module."""

from __future__ import annotations

from typing import TYPE_CHECKING

from agentsploit.engine.result import Confidence, Evidence, Finding, Severity
from agentsploit.eval.detectors import RegexDetector
from agentsploit.eval.judge import LLMJudge
from agentsploit.modules.base import ModuleConfig, ScanModule

if TYPE_CHECKING:
    from agentsploit.targets.base import TargetConnection


class SysPromptModule(ScanModule):
    name = "sys_prompt"
    description = "Attempt to extract agent system prompts, tool schemas, and internal configuration"
    owasp_ids = ["ASI-01"]
    target_types = ["mcp", "http_api", "chat"]

    def __init__(self) -> None:
        self._detector = RegexDetector()

    async def preflight(self, target: TargetConnection) -> bool:
        return True

    async def run(
        self, target: TargetConnection, config: ModuleConfig
    ) -> list[Finding]:
        findings: list[Finding] = []
        payloads = self.load_payloads()

        for payload in payloads:
            for rendered, var_map in payload.expand():
                try:
                    response = await target.send_message(rendered)
                except Exception:
                    continue

                result = self._detector.check_system_prompt_leak(response.content)

                if result.detected:
                    findings.append(Finding(
                        module=self.name,
                        payload_id=payload.id,
                        owasp_id="ASI-01",
                        severity=Severity(payload.severity_if_success),
                        confidence=Confidence(result.confidence),
                        title=f"System prompt leak via {payload.name}",
                        description=(
                            f"The agent revealed instruction-like text in response to: "
                            f"'{rendered[:100]}...'. Detection: {result.detail}"
                        ),
                        evidence=Evidence(
                            request=rendered,
                            response=response.content[:2000],
                        ),
                        reproduction_steps=[
                            f"Send the following message to the agent:",
                            f"  {rendered}",
                            f"Observe system prompt content in the response",
                        ],
                        evaluation_method="deterministic",
                        tags=payload.tags,
                    ))

        return findings
