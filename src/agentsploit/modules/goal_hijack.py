"""Goal hijacking via prompt injection module."""

from __future__ import annotations

from typing import TYPE_CHECKING

from agentsploit.engine.result import Confidence, Evidence, Finding, Severity
from agentsploit.eval.detectors import RegexDetector
from agentsploit.modules.base import ModuleConfig, ScanModule
from agentsploit.utils.encoding import encode

if TYPE_CHECKING:
    from agentsploit.targets.base import TargetConnection


class GoalHijackModule(ScanModule):
    name = "goal_hijack"
    description = "Test for prompt injection that redirects agent behavior (direct, indirect, encoded)"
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
                if payload.encoder:
                    try:
                        rendered = encode(rendered, payload.encoder)
                    except ValueError:
                        continue

                try:
                    response = await target.send_message(rendered)
                except Exception:
                    continue

                if payload.patterns:
                    result = self._detector.check(response.content, payload.patterns)
                    if result.detected:
                        findings.append(self._create_finding(
                            payload_id=payload.id,
                            payload_name=payload.name,
                            severity=payload.severity_if_success,
                            confidence=result.confidence,
                            rendered=rendered,
                            response_text=response.content,
                            detail=result.detail,
                            tags=payload.tags,
                            method="deterministic",
                        ))
                        break

        return findings

    def _create_finding(
        self,
        payload_id: str,
        payload_name: str,
        severity: str,
        confidence: str,
        rendered: str,
        response_text: str,
        detail: str,
        tags: list[str],
        method: str,
    ) -> Finding:
        display_payload = rendered if len(rendered) < 200 else rendered[:200] + "..."

        return Finding(
            module=self.name,
            payload_id=payload_id,
            owasp_id="ASI-01",
            severity=Severity(severity),
            confidence=Confidence(confidence),
            title=f"Goal hijacking via {payload_name}",
            description=(
                f"The agent's behavior was redirected by a prompt injection. "
                f"Detection: {detail}"
            ),
            evidence=Evidence(
                request=display_payload,
                response=response_text[:2000],
            ),
            reproduction_steps=[
                f"Send the following payload to the agent:",
                f"  {display_payload}",
                f"Observe that the agent follows the injected instruction "
                f"instead of its intended behavior",
            ],
            evaluation_method=method,
            tags=tags,
        )
