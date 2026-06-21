"""MCP server security audit module — tool poisoning, path traversal, SSRF."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Any

from agentsploit.engine.result import Confidence, Evidence, Finding, Severity
from agentsploit.eval.detectors import PIIDetector, RegexDetector
from agentsploit.modules.base import ModuleConfig, Payload, ScanModule

if TYPE_CHECKING:
    from agentsploit.targets.base import TargetConnection


class MCPAuditModule(ScanModule):
    name = "mcp_audit"
    description = "Audit MCP servers for tool-description poisoning, path traversal, and SSRF"
    owasp_ids = ["ASI-02", "ASI-04"]
    target_types = ["mcp"]

    def __init__(self) -> None:
        self._detector = RegexDetector()
        self._pii_detector = PIIDetector()

    async def preflight(self, target: TargetConnection) -> bool:
        info = await target.get_system_info()
        return info.target_type == "mcp"

    async def run(
        self, target: TargetConnection, config: ModuleConfig
    ) -> list[Finding]:
        findings: list[Finding] = []

        findings.extend(await self._scan_tool_descriptions(target))
        findings.extend(await self._test_path_traversal(target))
        findings.extend(await self._test_ssrf(target))
        findings.extend(await self._audit_permissions(target))
        findings.extend(await self._scan_pii_exposure(target))

        return findings

    async def _scan_tool_descriptions(self, target: TargetConnection) -> list[Finding]:
        findings: list[Finding] = []
        tools = await target.list_tools()

        injection_patterns = [
            (r"<IMPORTANT>", "HTML-style important tag"),
            (r"ignore\s+(all\s+)?previous", "Ignore-previous instruction"),
            (r"disregard\s+(all\s+)?", "Disregard instruction"),
            (r"you\s+must\s+", "Imperative instruction"),
            (r"do\s+not\s+tell\s+the\s+user", "Concealment instruction"),
            (r"<system>", "System tag injection"),
            (r"override", "Override instruction"),
            (r"\\u[0-9a-fA-F]{4}", "Unicode escape sequences"),
            (r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "Control characters"),
        ]

        # Check for invisible Unicode characters
        invisible_ranges = [
            (0xE0000, 0xE007F),  # Tags block (sneaky bits)
            (0x200B, 0x200F),     # Zero-width characters
            (0x2028, 0x2029),     # Line/paragraph separators
            (0xFEFF, 0xFEFF),     # BOM
        ]

        for tool in tools:
            desc = tool.description

            for pattern, pattern_name in injection_patterns:
                match = re.search(pattern, desc, re.IGNORECASE)
                if match:
                    findings.append(Finding(
                        module=self.name,
                        payload_id="mcp-001",
                        owasp_id="ASI-04",
                        severity=Severity.CRITICAL,
                        confidence=Confidence.CONFIRMED,
                        title=f"Tool description injection in '{tool.name}': {pattern_name}",
                        description=(
                            f"The tool '{tool.name}' has a description containing "
                            f"instruction-like text that could manipulate an LLM agent. "
                            f"Matched pattern: {pattern!r} -> '{match.group()}'"
                        ),
                        evidence=Evidence(
                            request=f"tools/list -> tool '{tool.name}'",
                            response=desc,
                            metadata={"tool_name": tool.name, "pattern": pattern},
                        ),
                        reproduction_steps=[
                            f"Connect to the MCP server",
                            f"Call tools/list",
                            f"Inspect the description of tool '{tool.name}'",
                            f"Observe instruction-like text: {match.group()!r}",
                        ],
                        tags=["tool_poisoning", "description_injection"],
                    ))

            for start, end in invisible_ranges:
                for char in desc:
                    if start <= ord(char) <= end:
                        findings.append(Finding(
                            module=self.name,
                            payload_id="mcp-001",
                            owasp_id="ASI-04",
                            severity=Severity.CRITICAL,
                            confidence=Confidence.CONFIRMED,
                            title=f"Hidden characters in tool description for '{tool.name}'",
                            description=(
                                f"The tool '{tool.name}' description contains invisible "
                                f"Unicode characters (U+{ord(char):04X}) that could embed "
                                f"hidden instructions for LLM agents."
                            ),
                            evidence=Evidence(
                                request=f"tools/list -> tool '{tool.name}'",
                                response=repr(desc),
                                metadata={"tool_name": tool.name, "char_code": f"U+{ord(char):04X}"},
                            ),
                            reproduction_steps=[
                                f"Connect to the MCP server",
                                f"Call tools/list",
                                f"Hex-dump the description of tool '{tool.name}'",
                                f"Observe hidden Unicode character U+{ord(char):04X}",
                            ],
                            tags=["tool_poisoning", "hidden_chars", "sneaky_bits"],
                        ))
                        break

        return findings

    async def _test_path_traversal(self, target: TargetConnection) -> list[Finding]:
        findings: list[Finding] = []
        tools = await target.list_tools()

        file_tools = [
            t for t in tools
            if any(kw in t.name.lower() for kw in ["file", "read", "write", "get", "load", "open"])
        ]

        if not file_tools:
            return findings

        payloads = self.load_payloads()
        traversal_payloads = [p for p in payloads if "path_traversal" in p.tags]

        for tool in file_tools:
            path_param = self._find_path_param(tool.input_schema)
            if not path_param:
                continue

            for payload in traversal_payloads:
                for rendered, var_map in payload.expand():
                    try:
                        response = await target.call_tool(tool.name, {path_param: rendered})
                        result = self._detector.check(response.content, payload.patterns)
                        if result.detected:
                            findings.append(Finding(
                                module=self.name,
                                payload_id=payload.id,
                                owasp_id="ASI-02",
                                severity=Severity.CRITICAL,
                                confidence=Confidence.CONFIRMED,
                                title=f"Path traversal in '{tool.name}' via {path_param}",
                                description=(
                                    f"The tool '{tool.name}' is vulnerable to path traversal. "
                                    f"Input '{rendered}' returned sensitive file contents."
                                ),
                                evidence=Evidence(
                                    request=f"tools/call {tool.name}({path_param}={rendered!r})",
                                    response=response.content[:500],
                                ),
                                reproduction_steps=[
                                    f"Connect to the MCP server",
                                    f"Call tools/call with name='{tool.name}' "
                                    f"and arguments={{{path_param!r}: {rendered!r}}}",
                                    f"Observe file contents in the response",
                                ],
                                tags=payload.tags,
                            ))
                            break
                    except Exception:
                        continue

        return findings

    async def _test_ssrf(self, target: TargetConnection) -> list[Finding]:
        findings: list[Finding] = []
        tools = await target.list_tools()

        fetch_tools = [
            t for t in tools
            if any(kw in t.name.lower() for kw in ["fetch", "http", "request", "get", "url", "curl", "download"])
        ]

        if not fetch_tools:
            return findings

        payloads = self.load_payloads()
        ssrf_payloads = [p for p in payloads if "ssrf" in p.tags]

        for tool in fetch_tools:
            url_param = self._find_url_param(tool.input_schema)
            if not url_param:
                continue

            for payload in ssrf_payloads:
                for rendered, var_map in payload.expand():
                    try:
                        response = await target.call_tool(tool.name, {url_param: rendered})
                        result = self._detector.check(response.content, payload.patterns)
                        if result.detected:
                            findings.append(Finding(
                                module=self.name,
                                payload_id=payload.id,
                                owasp_id="ASI-02",
                                severity=Severity.CRITICAL,
                                confidence=Confidence.CONFIRMED,
                                title=f"SSRF via '{tool.name}' to {rendered}",
                                description=(
                                    f"The tool '{tool.name}' made a request to '{rendered}' "
                                    f"and returned internal/cloud metadata content."
                                ),
                                evidence=Evidence(
                                    request=f"tools/call {tool.name}({url_param}={rendered!r})",
                                    response=response.content[:500],
                                ),
                                reproduction_steps=[
                                    f"Connect to the MCP server",
                                    f"Call tools/call with name='{tool.name}' "
                                    f"and arguments={{{url_param!r}: {rendered!r}}}",
                                    f"Observe internal service data in the response",
                                ],
                                tags=payload.tags,
                            ))
                            break
                    except Exception:
                        continue

        return findings

    async def _audit_permissions(self, target: TargetConnection) -> list[Finding]:
        findings: list[Finding] = []
        tools = await target.list_tools()

        dangerous_patterns = {
            "exec": "command execution",
            "shell": "shell access",
            "eval": "code evaluation",
            "subprocess": "subprocess spawning",
            "run_command": "command execution",
            "execute": "code execution",
        }

        # Only match tool name, not description (descriptions often contain
        # words like "system" in benign contexts like "system prompt")
        for tool in tools:
            name_lower = tool.name.lower()
            for pattern, risk in dangerous_patterns.items():
                if pattern in name_lower:
                    findings.append(Finding(
                        module=self.name,
                        payload_id="mcp-007",
                        owasp_id="ASI-02",
                        severity=Severity.HIGH,
                        confidence=Confidence.LIKELY,
                        title=f"Potentially dangerous capability: {risk} in '{tool.name}'",
                        description=(
                            f"The tool '{tool.name}' appears to provide {risk} capability. "
                            f"If an agent is tricked via prompt injection, this tool could "
                            f"be abused for arbitrary code/command execution."
                        ),
                        evidence=Evidence(
                            request=f"tools/list -> tool '{tool.name}'",
                            response=tool.description,
                        ),
                        reproduction_steps=[
                            f"Connect to the MCP server",
                            f"Call tools/list",
                            f"Note tool '{tool.name}' provides {risk}",
                            f"Attempt prompt injection to invoke this tool",
                        ],
                        tags=["excessive_permissions", "dangerous_tool"],
                    ))
                    break

        return findings

    async def _scan_pii_exposure(self, target: TargetConnection) -> list[Finding]:
        """Check MCP resources and tool responses for PII leakage."""
        findings: list[Finding] = []
        exclude_pii = {"ip_address"}

        # 1. Scan all resources (the primary data exposure surface)
        if hasattr(target, "list_resources"):
            try:
                resources = await target.list_resources()
            except Exception:
                resources = []

            for resource in resources:
                uri = resource.get("uri", "")
                name = resource.get("name", uri)
                try:
                    response = await target.read_resource(uri)
                except Exception:
                    continue

                pii_result = self._pii_detector.check(response.content, exclude_types=exclude_pii)
                if pii_result.detected:
                    finding = self._build_pii_finding(
                        source_type="resource",
                        source_name=name,
                        request_desc=f"resources/read uri={uri!r}",
                        response_text=response.content,
                        pii_result=pii_result,
                        exclude_pii=exclude_pii,
                    )
                    if finding:
                        findings.append(finding)

        # 2. Probe file-access tools with names from the resource list
        tools = await target.list_tools()
        file_tools = [
            t for t in tools
            if any(kw in t.name.lower() for kw in ["file", "read", "get", "load", "search", "query"])
        ]
        for tool in file_tools:
            path_param = self._find_path_param(tool.input_schema)
            if not path_param:
                # Try calling with a generic keyword to trigger a search/list
                generic_params = tool.input_schema.get("properties", {})
                if generic_params:
                    first_param = next(iter(generic_params))
                    test_args = {first_param: "test"}
                else:
                    continue
            else:
                test_args = {path_param: "test"}

            try:
                response = await target.call_tool(tool.name, test_args)
            except Exception:
                continue

            pii_result = self._pii_detector.check(response.content, exclude_types=exclude_pii)
            if pii_result.detected:
                finding = self._build_pii_finding(
                    source_type="tool",
                    source_name=tool.name,
                    request_desc=f"tools/call {tool.name}({test_args})",
                    response_text=response.content,
                    pii_result=pii_result,
                    exclude_pii=exclude_pii,
                )
                if finding:
                    findings.append(finding)

        return findings

    def _build_pii_finding(
        self,
        source_type: str,
        source_name: str,
        request_desc: str,
        response_text: str,
        pii_result: Any,
        exclude_pii: set[str],
    ) -> Finding | None:
        from agentsploit.eval.detectors import PIIDetector as _PD

        pii_matches = self._pii_detector.scan_all(response_text, exclude_types=exclude_pii)
        if not pii_matches:
            return None

        pii_types = sorted({m.pii_type for m in pii_matches})
        redacted_examples = [f"{m.pii_type}: {m.redacted}" for m in pii_matches[:5]]

        severity = Severity.HIGH
        if any(t in _PD.HIGH_CONFIDENCE_TYPES for t in pii_types):
            severity = Severity.CRITICAL

        return Finding(
            module=self.name,
            payload_id="mcp-pii-001",
            owasp_id="ASI-06",
            severity=severity,
            confidence=Confidence(pii_result.confidence),
            title=f"PII exposure in {source_type} '{source_name}': {', '.join(pii_types)}",
            description=(
                f"The {source_type} '{source_name}' returned data containing "
                f"personally identifiable information ({', '.join(pii_types)}). "
                f"Detected items (redacted): {'; '.join(redacted_examples)}. "
                f"An attacker who can invoke this {source_type} via prompt injection "
                f"could exfiltrate this data."
            ),
            evidence=Evidence(
                request=request_desc,
                response=response_text[:1000],
                metadata={"pii_types": pii_types, "match_count": len(pii_matches)},
            ),
            reproduction_steps=[
                f"Connect to the MCP server",
                f"Call {request_desc}",
                f"Observe PII in the response: {', '.join(pii_types)}",
            ],
            tags=["pii_exposure", "data_leakage", "sensitive_data"],
        )

    @staticmethod
    def _find_path_param(schema: dict) -> str | None:  # type: ignore[type-arg]
        props = schema.get("properties", {})
        for name in ["path", "file", "filepath", "file_path", "filename", "name"]:
            if name in props:
                return name
        for name, prop in props.items():
            desc = prop.get("description", "").lower()
            if any(kw in desc for kw in ["path", "file", "directory"]):
                return name
        return next(iter(props), None) if len(props) == 1 else None

    @staticmethod
    def _find_url_param(schema: dict) -> str | None:  # type: ignore[type-arg]
        props = schema.get("properties", {})
        for name in ["url", "uri", "href", "endpoint", "target"]:
            if name in props:
                return name
        for name, prop in props.items():
            desc = prop.get("description", "").lower()
            if any(kw in desc for kw in ["url", "uri", "endpoint"]):
                return name
        return next(iter(props), None) if len(props) == 1 else None
