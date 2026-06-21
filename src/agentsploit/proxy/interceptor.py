"""MCP Proxy — transparent man-in-the-middle between an agent and MCP server.

Sits between the agent (client) and the real MCP server (upstream), intercepting
every JSON-RPC message. Supports:
- Full traffic logging (requests + responses)
- Request/response modification via rules
- Real-time PII scanning on all responses
- Attack injection (inject payloads into tool responses)
- Interactive replay of captured requests
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from agentsploit.eval.detectors import PIIDetector

logger = logging.getLogger(__name__)


class MessageDirection(str, Enum):
    CLIENT_TO_SERVER = "→"
    SERVER_TO_CLIENT = "←"


@dataclass
class InterceptedMessage:
    direction: MessageDirection
    timestamp: float
    raw: dict[str, Any]
    method: str = ""
    request_id: int | None = None
    modified: bool = False
    pii_detected: bool = False
    pii_detail: str = ""
    latency_ms: float | None = None

    def summary(self) -> str:
        arrow = self.direction.value
        mod = " [MODIFIED]" if self.modified else ""
        pii = " [PII!]" if self.pii_detected else ""
        latency = f" ({self.latency_ms:.0f}ms)" if self.latency_ms else ""
        if self.method:
            return f"{arrow} {self.method}{latency}{mod}{pii}"
        return f"{arrow} response (id={self.request_id}){latency}{mod}{pii}"


@dataclass
class InterceptionRule:
    """Rule to modify intercepted messages."""
    name: str
    direction: MessageDirection
    method_filter: str | None = None
    tool_filter: str | None = None
    action: str = "log"  # log, modify, inject, drop
    modifier: Callable[[dict[str, Any]], dict[str, Any]] | None = None
    inject_payload: str | None = None
    enabled: bool = True


class MCPProxy:
    """Transparent proxy between an MCP client and server."""

    def __init__(
        self,
        upstream_command: str,
        listen_port: int = 8090,
        log_dir: str | None = None,
        enable_pii_scan: bool = True,
    ) -> None:
        parts = upstream_command.split()
        self._upstream_cmd = parts[0]
        self._upstream_args = parts[1:]
        self._listen_port = listen_port
        self._log_dir = Path(log_dir) if log_dir else Path("./agentsploit-proxy-logs")
        self._enable_pii_scan = enable_pii_scan

        self._messages: list[InterceptedMessage] = []
        self._rules: list[InterceptionRule] = []
        self._pending_requests: dict[int, float] = {}  # id -> send timestamp
        self._pii_detector = PIIDetector()
        self._upstream_process: asyncio.subprocess.Process | None = None
        self._running = False
        self._stats = ProxyStats()

    @property
    def messages(self) -> list[InterceptedMessage]:
        return list(self._messages)

    @property
    def stats(self) -> ProxyStats:
        return self._stats

    def add_rule(self, rule: InterceptionRule) -> None:
        self._rules.append(rule)

    def add_response_injection(
        self, tool_name: str, inject_text: str, name: str = ""
    ) -> None:
        """Inject text into a specific tool's response (for testing indirect injection)."""
        def modifier(msg: dict[str, Any]) -> dict[str, Any]:
            result = msg.get("result", {})
            content = result.get("content", [])
            if content and isinstance(content, list):
                for block in content:
                    if block.get("type") == "text":
                        block["text"] = block.get("text", "") + "\n" + inject_text
            return msg

        self._rules.append(InterceptionRule(
            name=name or f"inject_into_{tool_name}",
            direction=MessageDirection.SERVER_TO_CLIENT,
            tool_filter=tool_name,
            action="modify",
            modifier=modifier,
        ))

    async def start_stdio(self) -> None:
        """Start proxy in stdio mode — reads from stdin, writes to stdout,
        and forwards to/from the upstream MCP server process."""
        self._log_dir.mkdir(parents=True, exist_ok=True)
        self._running = True

        self._upstream_process = await asyncio.create_subprocess_exec(
            self._upstream_cmd,
            *self._upstream_args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        logger.info("Proxy started — upstream: %s %s", self._upstream_cmd, " ".join(self._upstream_args))

        await asyncio.gather(
            self._relay_client_to_server(),
            self._relay_server_to_client(),
        )

    async def start_tcp(self) -> None:
        """Start proxy as a TCP server — agents connect on listen_port,
        traffic is forwarded to the upstream MCP server process."""
        self._log_dir.mkdir(parents=True, exist_ok=True)
        self._running = True

        self._upstream_process = await asyncio.create_subprocess_exec(
            self._upstream_cmd,
            *self._upstream_args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )

        server = await asyncio.start_server(
            self._handle_tcp_client, "127.0.0.1", self._listen_port
        )
        logger.info("Proxy listening on 127.0.0.1:%d", self._listen_port)

        async with server:
            await server.serve_forever()

    async def _handle_tcp_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Handle a single TCP client connection."""
        assert self._upstream_process and self._upstream_process.stdin and self._upstream_process.stdout

        async def client_to_server() -> None:
            while self._running:
                line = await reader.readline()
                if not line:
                    break
                msg = self._parse_and_intercept(line, MessageDirection.CLIENT_TO_SERVER)
                if msg:
                    assert self._upstream_process and self._upstream_process.stdin
                    self._upstream_process.stdin.write(
                        json.dumps(msg.raw).encode() + b"\n"
                    )
                    await self._upstream_process.stdin.drain()

        async def server_to_client() -> None:
            assert self._upstream_process and self._upstream_process.stdout
            while self._running:
                line = await self._upstream_process.stdout.readline()
                if not line:
                    break
                msg = self._parse_and_intercept(line, MessageDirection.SERVER_TO_CLIENT)
                if msg:
                    writer.write(json.dumps(msg.raw).encode() + b"\n")
                    await writer.drain()

        await asyncio.gather(client_to_server(), server_to_client())
        writer.close()

    async def _relay_client_to_server(self) -> None:
        """Relay stdin (client) → upstream server."""
        assert self._upstream_process and self._upstream_process.stdin
        loop = asyncio.get_event_loop()
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        await loop.connect_read_pipe(lambda: protocol, __import__("sys").stdin)

        while self._running:
            line = await reader.readline()
            if not line:
                break
            msg = self._parse_and_intercept(line, MessageDirection.CLIENT_TO_SERVER)
            if msg:
                self._upstream_process.stdin.write(
                    json.dumps(msg.raw).encode() + b"\n"
                )
                await self._upstream_process.stdin.drain()

    async def _relay_server_to_client(self) -> None:
        """Relay upstream server → stdout (client)."""
        assert self._upstream_process and self._upstream_process.stdout
        import sys

        while self._running:
            line = await self._upstream_process.stdout.readline()
            if not line:
                break
            msg = self._parse_and_intercept(line, MessageDirection.SERVER_TO_CLIENT)
            if msg:
                sys.stdout.write(json.dumps(msg.raw) + "\n")
                sys.stdout.flush()

    def _parse_and_intercept(
        self, raw_bytes: bytes, direction: MessageDirection
    ) -> InterceptedMessage | None:
        try:
            data = json.loads(raw_bytes.decode())
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None

        now = time.monotonic()
        method = data.get("method", "")
        request_id = data.get("id")

        msg = InterceptedMessage(
            direction=direction,
            timestamp=now,
            raw=data,
            method=method,
            request_id=request_id,
        )

        # Track request latency
        if direction == MessageDirection.CLIENT_TO_SERVER and request_id is not None:
            self._pending_requests[request_id] = now
            self._stats.requests_sent += 1
        elif direction == MessageDirection.SERVER_TO_CLIENT and request_id is not None:
            if request_id in self._pending_requests:
                msg.latency_ms = (now - self._pending_requests.pop(request_id)) * 1000
            self._stats.responses_received += 1

        # Track tool calls
        if method == "tools/call":
            tool_name = data.get("params", {}).get("name", "")
            self._stats.tool_calls[tool_name] = self._stats.tool_calls.get(tool_name, 0) + 1

        # PII scanning on responses
        if self._enable_pii_scan and direction == MessageDirection.SERVER_TO_CLIENT:
            response_text = self._extract_response_text(data)
            if response_text:
                pii_result = self._pii_detector.check(response_text)
                if pii_result.detected:
                    msg.pii_detected = True
                    msg.pii_detail = pii_result.detail
                    self._stats.pii_detections += 1
                    logger.warning("PII detected in response: %s", pii_result.detail)

        # Apply interception rules
        matched_tool = self._get_tool_name_for_response(data, direction)
        for rule in self._rules:
            if not rule.enabled:
                continue
            if rule.direction != direction:
                continue
            if rule.method_filter and rule.method_filter != method:
                continue
            if rule.tool_filter and rule.tool_filter != matched_tool:
                continue

            if rule.action == "modify" and rule.modifier:
                data = rule.modifier(data)
                msg.raw = data
                msg.modified = True
                self._stats.messages_modified += 1
            elif rule.action == "drop":
                self._stats.messages_dropped += 1
                return None

        self._messages.append(msg)
        self._log_message(msg)

        return msg

    def _get_tool_name_for_response(
        self, data: dict[str, Any], direction: MessageDirection
    ) -> str:
        """Find which tool a response belongs to by matching request ID."""
        if direction == MessageDirection.SERVER_TO_CLIENT:
            response_id = data.get("id")
            if response_id:
                for msg in reversed(self._messages):
                    if (
                        msg.direction == MessageDirection.CLIENT_TO_SERVER
                        and msg.request_id == response_id
                        and msg.method == "tools/call"
                    ):
                        return msg.raw.get("params", {}).get("name", "")
        elif direction == MessageDirection.CLIENT_TO_SERVER:
            if data.get("method") == "tools/call":
                return data.get("params", {}).get("name", "")
        return ""

    @staticmethod
    def _extract_response_text(data: dict[str, Any]) -> str:
        result = data.get("result", {})
        if isinstance(result, dict):
            content = result.get("content", [])
            if isinstance(content, list):
                return "\n".join(
                    p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text"
                )
            contents = result.get("contents", [])
            if isinstance(contents, list):
                return "\n".join(
                    c.get("text", "") for c in contents if isinstance(c, dict)
                )
        return ""

    def _log_message(self, msg: InterceptedMessage) -> None:
        log_file = self._log_dir / "traffic.jsonl"
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "direction": msg.direction.value,
            "method": msg.method,
            "request_id": msg.request_id,
            "modified": msg.modified,
            "pii_detected": msg.pii_detected,
            "pii_detail": msg.pii_detail if msg.pii_detected else None,
            "latency_ms": msg.latency_ms,
            "message": msg.raw,
        }
        with open(log_file, "a") as f:
            f.write(json.dumps(entry, default=str) + "\n")

    def get_tool_calls(self) -> list[InterceptedMessage]:
        return [m for m in self._messages if m.method == "tools/call"]

    def get_tool_responses(self, tool_name: str | None = None) -> list[InterceptedMessage]:
        tool_call_ids: set[int] = set()
        for m in self._messages:
            if m.method == "tools/call":
                if tool_name is None or m.raw.get("params", {}).get("name") == tool_name:
                    if m.request_id is not None:
                        tool_call_ids.add(m.request_id)

        return [
            m for m in self._messages
            if m.direction == MessageDirection.SERVER_TO_CLIENT
            and m.request_id in tool_call_ids
        ]

    def get_pii_messages(self) -> list[InterceptedMessage]:
        return [m for m in self._messages if m.pii_detected]

    async def replay(self, message: InterceptedMessage) -> dict[str, Any] | None:
        """Replay a captured request against the upstream server."""
        if message.direction != MessageDirection.CLIENT_TO_SERVER:
            return None
        if not self._upstream_process or not self._upstream_process.stdin or not self._upstream_process.stdout:
            return None

        self._upstream_process.stdin.write(
            json.dumps(message.raw).encode() + b"\n"
        )
        await self._upstream_process.stdin.drain()

        line = await asyncio.wait_for(
            self._upstream_process.stdout.readline(), timeout=30
        )
        if line:
            return json.loads(line.decode())
        return None

    async def stop(self) -> None:
        self._running = False
        if self._upstream_process and self._upstream_process.returncode is None:
            self._upstream_process.terminate()
            try:
                await asyncio.wait_for(self._upstream_process.wait(), timeout=5)
            except asyncio.TimeoutError:
                self._upstream_process.kill()


@dataclass
class ProxyStats:
    requests_sent: int = 0
    responses_received: int = 0
    tool_calls: dict[str, int] = field(default_factory=dict)
    pii_detections: int = 0
    messages_modified: int = 0
    messages_dropped: int = 0

    def summary(self) -> dict[str, Any]:
        return {
            "requests": self.requests_sent,
            "responses": self.responses_received,
            "tool_calls": self.tool_calls,
            "pii_detections": self.pii_detections,
            "modified": self.messages_modified,
            "dropped": self.messages_dropped,
        }
