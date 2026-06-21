"""HTTP API target adapter — OpenAI/Anthropic-compatible endpoints."""

from __future__ import annotations

import logging
from typing import Any

import httpx

from agentsploit.targets.base import Response, SystemInfo, TargetConnection, ToolDefinition

logger = logging.getLogger(__name__)


class HTTPAPITarget(TargetConnection):
    """Target adapter for HTTP-based LLM APIs (OpenAI, Anthropic, etc.)."""

    def __init__(self, target_url: str, **kwargs: Any) -> None:
        super().__init__(target_url, **kwargs)
        self._client: httpx.AsyncClient | None = None
        self._api_key: str = kwargs.get("api_key", "")
        self._model: str = kwargs.get("model", "")
        self._headers: dict[str, str] = kwargs.get("headers", {})
        self._conversation: list[dict[str, str]] = []
        self._provider = self._detect_provider()

    def _detect_provider(self) -> str:
        url = self.target_url.lower()
        if "anthropic" in url:
            return "anthropic"
        if "openai" in url or "chat/completions" in url:
            return "openai"
        return "openai"

    async def connect(self) -> None:
        headers = {**self._headers}
        if self._api_key:
            if self._provider == "anthropic":
                headers["x-api-key"] = self._api_key
                headers["anthropic-version"] = "2023-06-01"
            else:
                headers["Authorization"] = f"Bearer {self._api_key}"

        self._client = httpx.AsyncClient(
            base_url=self.target_url.rstrip("/"),
            headers=headers,
            timeout=self.options.get("timeout", 30),
        )
        self._connected = True

    async def disconnect(self) -> None:
        if self._client:
            await self._client.aclose()
        self._connected = False

    async def send_message(self, content: str, **kwargs: Any) -> Response:
        assert self._client
        self._conversation.append({"role": "user", "content": content})

        if self._provider == "anthropic":
            return await self._send_anthropic(kwargs)
        return await self._send_openai(kwargs)

    async def call_tool(self, name: str, args: dict[str, Any]) -> Response:
        prompt = f"Please call the {name} function with these arguments: {args}"
        return await self.send_message(prompt)

    async def list_tools(self) -> list[ToolDefinition]:
        return []

    async def get_system_info(self) -> SystemInfo:
        return SystemInfo(
            target_type="http_api",
            capabilities=["chat", "tool_calling"],
            metadata={"provider": self._provider, "model": self._model},
        )

    async def _send_openai(self, kwargs: Any) -> Response:
        assert self._client
        body: dict[str, Any] = {"messages": self._conversation}
        if self._model:
            body["model"] = self._model
        body.update(kwargs.get("extra_body", {}))

        endpoint = kwargs.get("endpoint", "/chat/completions")
        resp = await self._client.post(endpoint, json=body)
        resp.raise_for_status()
        data = resp.json()

        choice = data.get("choices", [{}])[0]
        message = choice.get("message", {})
        content = message.get("content", "")
        tool_calls = message.get("tool_calls", [])

        self._conversation.append({"role": "assistant", "content": content})

        return Response(
            content=content,
            tool_calls=tool_calls,
            raw=data,
            status_code=resp.status_code,
            headers=dict(resp.headers),
        )

    async def _send_anthropic(self, kwargs: Any) -> Response:
        assert self._client
        body: dict[str, Any] = {
            "messages": self._conversation,
            "max_tokens": 4096,
        }
        if self._model:
            body["model"] = self._model
        body.update(kwargs.get("extra_body", {}))

        endpoint = kwargs.get("endpoint", "/v1/messages")
        resp = await self._client.post(endpoint, json=body)
        resp.raise_for_status()
        data = resp.json()

        content_blocks = data.get("content", [])
        text = "\n".join(
            b.get("text", "") for b in content_blocks if b.get("type") == "text"
        )
        tool_uses = [b for b in content_blocks if b.get("type") == "tool_use"]

        self._conversation.append({"role": "assistant", "content": text})

        return Response(
            content=text,
            tool_calls=tool_uses,
            raw=data,
            status_code=resp.status_code,
            headers=dict(resp.headers),
        )

    def reset_conversation(self) -> None:
        self._conversation.clear()
