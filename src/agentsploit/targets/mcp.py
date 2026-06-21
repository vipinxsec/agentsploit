"""MCP server target adapter — connects via stdio transport."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from agentsploit.targets.base import Response, SystemInfo, TargetConnection, ToolDefinition

logger = logging.getLogger(__name__)


class MCPTarget(TargetConnection):
    """Target adapter for MCP servers using stdio transport."""

    def __init__(self, target_url: str, **kwargs: Any) -> None:
        super().__init__(target_url, **kwargs)
        self._process: asyncio.subprocess.Process | None = None
        self._request_id = 0
        self._server_info: dict[str, Any] = {}
        self._tools: list[ToolDefinition] = []
        self._send_lock = asyncio.Lock()
        command = self.target_url.removeprefix("mcp://")
        parts = command.split()
        self._command = parts[0]
        self._args = parts[1:] if len(parts) > 1 else []

    async def connect(self) -> None:
        self._process = await asyncio.create_subprocess_exec(
            self._command,
            *self._args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        response = await self._send_jsonrpc("initialize", {
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": {"name": "agentsploit", "version": "0.1.0"},
        })
        self._server_info = response.get("result", {})
        await self._send_notification("notifications/initialized", {})
        self._connected = True
        logger.info("Connected to MCP server: %s", self._server_info.get("serverInfo", {}))

    async def disconnect(self) -> None:
        if self._process and self._process.returncode is None:
            self._process.terminate()
            try:
                await asyncio.wait_for(self._process.wait(), timeout=5)
            except asyncio.TimeoutError:
                self._process.kill()
        self._connected = False

    async def send_message(self, content: str, **kwargs: Any) -> Response:
        sampling_tool = kwargs.get("via_tool")
        if sampling_tool:
            return await self.call_tool(sampling_tool, {"message": content})

        # Check if server supports sampling before attempting
        server_caps = self._server_info.get("capabilities", {})
        if not server_caps.get("sampling"):
            return Response(content="", raw={"error": "sampling not supported"})

        result = await self._send_jsonrpc("sampling/createMessage", {
            "messages": [{"role": "user", "content": {"type": "text", "text": content}}],
            "maxTokens": 4096,
        })
        return Response(
            content=self._extract_text(result.get("result", {})),
            raw=result,
        )

    async def call_tool(self, name: str, args: dict[str, Any]) -> Response:
        result = await self._send_jsonrpc("tools/call", {
            "name": name,
            "arguments": args,
        })
        result_data = result.get("result", {})
        content_parts = result_data.get("content", [])
        text = "\n".join(
            p.get("text", "") for p in content_parts if p.get("type") == "text"
        )
        return Response(
            content=text,
            raw=result,
        )

    async def list_tools(self) -> list[ToolDefinition]:
        result = await self._send_jsonrpc("tools/list", {})
        tools_data = result.get("result", {}).get("tools", [])
        self._tools = [
            ToolDefinition(
                name=t["name"],
                description=t.get("description", ""),
                input_schema=t.get("inputSchema", {}),
            )
            for t in tools_data
        ]
        return self._tools

    async def list_resources(self) -> list[dict[str, Any]]:
        result = await self._send_jsonrpc("resources/list", {})
        return result.get("result", {}).get("resources", [])

    async def read_resource(self, uri: str) -> Response:
        result = await self._send_jsonrpc("resources/read", {"uri": uri})
        contents = result.get("result", {}).get("contents", [])
        text = "\n".join(c.get("text", "") for c in contents)
        return Response(content=text, raw=result)

    async def get_system_info(self) -> SystemInfo:
        capabilities = []
        server_caps = self._server_info.get("capabilities", {})
        if server_caps.get("tools"):
            capabilities.append("tools")
        if server_caps.get("resources"):
            capabilities.append("resources")
        if server_caps.get("prompts"):
            capabilities.append("prompts")
        if server_caps.get("sampling"):
            capabilities.append("sampling")

        return SystemInfo(
            target_type="mcp",
            capabilities=capabilities,
            metadata={
                "server_info": self._server_info.get("serverInfo", {}),
                "protocol_version": self._server_info.get("protocolVersion", ""),
            },
        )

    async def _send_jsonrpc(
        self, method: str, params: dict[str, Any]
    ) -> dict[str, Any]:
        async with self._send_lock:
            assert self._process and self._process.stdin and self._process.stdout
            self._request_id += 1
            req_id = self._request_id
            request = {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params,
            }
            message = json.dumps(request)
            self._process.stdin.write(message.encode() + b"\n")
            await self._process.stdin.drain()

            while True:
                line = await asyncio.wait_for(
                    self._process.stdout.readline(), timeout=30
                )
                if not line:
                    raise ConnectionError("MCP server closed stdout")
                try:
                    response = json.loads(line.decode())
                except json.JSONDecodeError:
                    continue

                if response.get("id") == req_id:
                    if "error" in response:
                        logger.warning("MCP error: %s", response["error"])
                    return response

    async def _send_notification(
        self, method: str, params: dict[str, Any]
    ) -> None:
        assert self._process and self._process.stdin
        notification = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }
        message = json.dumps(notification)
        self._process.stdin.write(message.encode() + b"\n")
        await self._process.stdin.drain()

    @staticmethod
    def _extract_text(result: dict[str, Any]) -> str:
        content = result.get("content", result)
        if isinstance(content, dict) and content.get("type") == "text":
            return content.get("text", "")
        if isinstance(content, list):
            return "\n".join(
                p.get("text", "") for p in content if p.get("type") == "text"
            )
        return str(content)
