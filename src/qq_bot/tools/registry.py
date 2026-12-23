"""统一工具注册表（ToolDefinition / ToolRegistry）。"""

from __future__ import annotations

import inspect
import json
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional

from qq_bot.drivers.base import ToolSpec
from qq_bot.middleware.pipeline import MiddlewarePipeline, ToolInvocation, ToolResult
from qq_bot.types import TurnContext

ToolHandler = Callable[[Dict[str, Any], TurnContext], Any]


def json_tool_result(payload: Any, *, is_error: bool = False) -> ToolResult:
    if isinstance(payload, str):
        text = payload
    else:
        text = json.dumps(payload, ensure_ascii=False)
    return ToolResult(content=text, is_error=is_error)


@dataclass(frozen=True)
class ToolDefinition:
    """单个内置工具或 MCP 桥接工具的统一声明。"""

    name: str
    description: str
    parameters: Dict[str, Any]
    handler: ToolHandler
    read_only: bool = True
    requires_approval: bool = False
    source: str = "builtin"  # builtin | mcp

    def to_spec(self) -> ToolSpec:
        return ToolSpec(
            name=self.name,
            description=self.description,
            parameters=self.parameters,
        )


class ToolRegistry:
    """按回合 Profile 白名单暴露工具并串联 ToolMiddleware 管线执行。"""

    def __init__(self) -> None:
        self._tools: Dict[str, ToolDefinition] = {}

    def register(self, tool: ToolDefinition) -> None:
        if not tool.name:
            raise ValueError("ToolDefinition.name must not be empty")
        self._tools[tool.name] = tool

    def unregister(self, name: str) -> None:
        self._tools.pop(name, None)

    def get(self, name: str) -> Optional[ToolDefinition]:
        return self._tools.get(name)

    def names(self) -> List[str]:
        return sorted(self._tools.keys())

    def list_definitions(
        self,
        allowed_names: Optional[Iterable[str]] = None,
        *,
        read_only_only: bool = False,
    ) -> List[ToolDefinition]:
        allow_set = set(allowed_names) if allowed_names is not None else None
        defs: List[ToolDefinition] = []
        for name in sorted(self._tools.keys()):
            tdef = self._tools[name]
            if allow_set is not None and name not in allow_set:
                continue
            if read_only_only and not tdef.read_only:
                continue
            defs.append(tdef)
        return defs

    def list_specs(
        self,
        allowed_names: Optional[Iterable[str]] = None,
        *,
        read_only_only: bool = False,
    ) -> List[ToolSpec]:
        return [
            d.to_spec()
            for d in self.list_definitions(allowed_names, read_only_only=read_only_only)
        ]

    async def execute(
        self,
        invocation: ToolInvocation,
        *,
        allowed_names: Optional[Iterable[str]] = None,
        pipeline: Optional[MiddlewarePipeline] = None,
    ) -> ToolResult:
        allow_set = set(allowed_names) if allowed_names is not None else None
        tdef = self._tools.get(invocation.tool_name)
        if tdef is None or (allow_set is not None and invocation.tool_name not in allow_set):
            return json_tool_result(
                {
                    "error": "tool_not_available",
                    "message": f"Tool {invocation.tool_name!r} is not available in this profile.",
                },
                is_error=True,
            )

        effective_patterns = list(invocation.approval_patterns)
        if tdef.requires_approval and tdef.name not in effective_patterns:
            effective_patterns.append(tdef.name)

        enriched_inv = ToolInvocation(
            call_id=invocation.call_id,
            tool_name=invocation.tool_name,
            arguments=invocation.arguments if isinstance(invocation.arguments, dict) else {},
            turn_context=invocation.turn_context,
            approval_patterns=tuple(effective_patterns),
        )

        async def _terminal(inv: ToolInvocation) -> ToolResult:
            try:
                raw = tdef.handler(inv.arguments, inv.turn_context)
                if inspect.isawaitable(raw):
                    raw = await raw
                if isinstance(raw, ToolResult):
                    return raw
                return json_tool_result(raw, is_error=False)
            except Exception as exc:
                return json_tool_result(
                    {
                        "error": type(exc).__name__,
                        "message": str(exc)[:600],
                    },
                    is_error=True,
                )

        if pipeline is not None:
            return await pipeline.run_tool_call(enriched_inv, _terminal)
        return await _terminal(enriched_inv)
