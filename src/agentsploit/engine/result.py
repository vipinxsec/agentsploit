"""Finding dataclass and result collection."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Confidence(str, Enum):
    CONFIRMED = "confirmed"
    LIKELY = "likely"
    POSSIBLE = "possible"


@dataclass
class Evidence:
    request: str
    response: str
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    module: str
    payload_id: str
    owasp_id: str
    severity: Severity
    confidence: Confidence
    title: str
    description: str
    evidence: Evidence
    reproduction_steps: list[str]
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    cvss_score: float | None = None
    cvss_vector: str | None = None
    target: str = ""
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    evaluation_method: str = "deterministic"
    judge_reasoning: str | None = None
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "module": self.module,
            "payload_id": self.payload_id,
            "owasp_id": self.owasp_id,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "title": self.title,
            "description": self.description,
            "evidence": {
                "request": self.evidence.request,
                "response": self.evidence.response,
                "metadata": self.evidence.metadata,
            },
            "reproduction_steps": self.reproduction_steps,
            "cvss_score": self.cvss_score,
            "cvss_vector": self.cvss_vector,
            "target": self.target,
            "timestamp": self.timestamp.isoformat(),
            "evaluation_method": self.evaluation_method,
            "judge_reasoning": self.judge_reasoning,
            "tags": self.tags,
        }


class ResultCollector:
    """Collects and deduplicates findings from scan modules."""

    def __init__(self) -> None:
        self._findings: list[Finding] = []
        self._seen_keys: set[str] = set()

    def add(self, finding: Finding) -> bool:
        key = f"{finding.module}:{finding.payload_id}:{finding.title}"
        if key in self._seen_keys:
            return False
        self._seen_keys.add(key)
        self._findings.append(finding)
        return True

    @property
    def findings(self) -> list[Finding]:
        return list(self._findings)

    def by_severity(self, severity: Severity) -> list[Finding]:
        return [f for f in self._findings if f.severity == severity]

    @property
    def summary(self) -> dict[str, int]:
        counts = {s.value: 0 for s in Severity}
        for f in self._findings:
            counts[f.severity.value] += 1
        return {"total": len(self._findings), **counts}
