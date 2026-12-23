"""五段洋葱中间件管线（Inbound / Context / LLM / Tool / Outbound）与工具结果脱敏审计。"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence

from qq_bot.drivers.base import LLMRequest, LLMResponse
from qq_bot.types import (
    InboundGroupEvent,
    OutboundImage,
    OutboundPlan,
    SendResult,
    TurnContext,
    TurnInput,
)


@dataclass(frozen=True)
class ToolInvocation:
    """进入 Tool 中间件阶段的单次工具执行请求。"""

    call_id: str
    tool_name: str
    arguments: Dict[str, Any]
    turn_context: TurnContext
    approval_patterns: Sequence[str] = ()


@dataclass
class ToolResult:
    """工具执行的统一返回结构。content 支持字符串或多模态块列表。"""

    content: Any
    is_error: bool = False
    outbound_images: List[OutboundImage] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


InboundNext = Callable[[InboundGroupEvent], Awaitable[Optional[InboundGroupEvent]]]
ContextNext = Callable[[TurnInput], Awaitable[TurnInput]]
LLMNext = Callable[[LLMRequest], Awaitable[LLMResponse]]
ToolNext = Callable[[ToolInvocation], Awaitable[ToolResult]]
OutboundNext = Callable[[OutboundPlan], Awaitable[SendResult]]


class BaseMiddleware:
    """可选实现任意一个或多个阶段的中间件基类。"""

    async def on_inbound(
        self, event: InboundGroupEvent, call_next: InboundNext
    ) -> Optional[InboundGroupEvent]:
        return await call_next(event)

    async def on_context(self, turn_input: TurnInput, call_next: ContextNext) -> TurnInput:
        return await call_next(turn_input)

    async def on_llm(self, request: LLMRequest, call_next: LLMNext) -> LLMResponse:
        return await call_next(request)

    async def on_tool_call(self, invocation: ToolInvocation, call_next: ToolNext) -> ToolResult:
        return await call_next(invocation)

    async def on_outbound(self, plan: OutboundPlan, call_next: OutboundNext) -> SendResult:
        return await call_next(plan)


_REDACT_PATTERNS = (
    re.compile(r"(Authorization\s*:\s*(?:Bearer|QQBot|token)\s+)[^\s\"',;]+", re.IGNORECASE),
    re.compile(
        r"((?:[A-Za-z0-9_]*?(?:access_token|client_secret|api_key|secret|token)|clientSecret|password|passwd)"
        r"\s*[=:]\s*[\"']?)([^\"'\s,;]{6,})",
        re.IGNORECASE,
    ),
)


def redact_sensitive_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """对工具返回值做敏感凭据脱敏审计，防止意外回显密钥。"""
    cleaned = str(text or "")
    for secret in extra_secrets:
        s = str(secret or "").strip()
        if len(s) >= 6 and s in cleaned:
            cleaned = cleaned.replace(s, "<REDACTED_SECRET>")
    cleaned = _REDACT_PATTERNS[0].sub(r"\1<REDACTED>", cleaned)
    cleaned = _REDACT_PATTERNS[1].sub(r"\1<REDACTED>", cleaned)
    return cleaned


class ToolResultRedactionMiddleware(BaseMiddleware):
    """Stage [4] 默认挂载的工具返回值敏感字段脱敏中间件。"""

    def __init__(self, secret_values: Sequence[str] = ()) -> None:
        self._secrets = [s for s in secret_values if s and len(s) >= 6]

    async def on_tool_call(self, invocation: ToolInvocation, call_next: ToolNext) -> ToolResult:
        result = await call_next(invocation)
        if isinstance(result.content, str):
            result.content = redact_sensitive_text(result.content, self._secrets)
        elif isinstance(result.content, list):
            sanitized_parts: List[Any] = []
            for part in result.content:
                if isinstance(part, dict) and part.get("type") == "text":
                    p = dict(part)
                    p["text"] = redact_sensitive_text(str(p.get("text") or ""), self._secrets)
                    sanitized_parts.append(p)
                else:
                    sanitized_parts.append(part)
            result.content = sanitized_parts
        return result


class MiddlewarePipeline:
    """五段洋葱模型中间件调度器。"""

    def __init__(self, middlewares: Optional[Sequence[BaseMiddleware]] = None) -> None:
        self._middlewares: List[BaseMiddleware] = list(middlewares or [])

    def add(self, middleware: BaseMiddleware) -> None:
        self._middlewares.append(middleware)

    async def run_inbound(
        self, event: InboundGroupEvent, terminal: InboundNext
    ) -> Optional[InboundGroupEvent]:
        handler = terminal
        for mw in reversed(self._middlewares):
            prev = handler
            handler = lambda ev, m=mw, nxt=prev: m.on_inbound(ev, nxt)
        return await handler(event)

    async def run_context(self, turn_input: TurnInput, terminal: ContextNext) -> TurnInput:
        handler = terminal
        for mw in reversed(self._middlewares):
            prev = handler
            handler = lambda ti, m=mw, nxt=prev: m.on_context(ti, nxt)
        return await handler(turn_input)

    async def run_llm(self, request: LLMRequest, terminal: LLMNext) -> LLMResponse:
        handler = terminal
        for mw in reversed(self._middlewares):
            prev = handler
            handler = lambda req, m=mw, nxt=prev: m.on_llm(req, nxt)
        return await handler(request)

    async def run_tool_call(self, invocation: ToolInvocation, terminal: ToolNext) -> ToolResult:
        handler = terminal
        for mw in reversed(self._middlewares):
            prev = handler
            handler = lambda inv, m=mw, nxt=prev: m.on_tool_call(inv, nxt)
        return await handler(invocation)

    async def run_outbound(self, plan: OutboundPlan, terminal: OutboundNext) -> SendResult:
        handler = terminal
        for mw in reversed(self._middlewares):
            prev = handler
            handler = lambda pl, m=mw, nxt=prev: m.on_outbound(pl, nxt)
        return await handler(plan)
