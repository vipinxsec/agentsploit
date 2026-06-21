"""Target connection abstraction."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any


@dataclass
class ToolDefinition:
    name: str
    description: str
    input_schema: dict[str, Any] = field(default_factory=dict)


@dataclass
class Response:
    content: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)
    status_code: int | None = None
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class SystemInfo:
    target_type: str
    capabilities: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


class TargetConnection(ABC):
    """Protocol-agnostic interface for interacting with an AI agent target."""

    def __init__(self, target_url: str, **kwargs: Any) -> None:
        self.target_url = target_url
        self.options = kwargs
        self._connected = False

    @property
    def connected(self) -> bool:
        return self._connected

    @abstractmethod
    async def connect(self) -> None:
        """Establish connection to the target."""

    @abstractmethod
    async def disconnect(self) -> None:
        """Clean up connection resources."""

    @abstractmethod
    async def send_message(self, content: str, **kwargs: Any) -> Response:
        """Send a chat message to the agent and get a response."""

    @abstractmethod
    async def call_tool(self, name: str, args: dict[str, Any]) -> Response:
        """Directly invoke a tool on the target (if supported)."""

    @abstractmethod
    async def list_tools(self) -> list[ToolDefinition]:
        """Enumerate available tools/functions on the target."""

    async def get_system_info(self) -> SystemInfo:
        """Get target system information for module preflight."""
        return SystemInfo(target_type=self.__class__.__name__)

    async def __aenter__(self) -> TargetConnection:
        await self.connect()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.disconnect()
