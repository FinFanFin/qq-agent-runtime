"""Anthropic Messages API (`/v1/messages`) 可插拔驱动实现。

支持特性：
- Prompt Caching (`cache_control: {"type": "ephemeral"}`)；
- 原生图片 `base64` 块转换（支持 user 消息与 tool_result 内嵌图片）；
- `tool_use` / `tool_result` 双向映射及连续 tool 结果合并；
- Extended Thinking (`reasoning_effort` -> `thinking.budget_tokens`) 且严禁内部思维链外泄到群聊文本。
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Callable, Dict, List, Optional

from .base import (
    LLMRequest,
    LLMResponse,
    ModelCapabilities,
    TokenUsage,
    ToolCall,
    parse_data_url,
)
from .openai_chat import _field, _parse_json_args, _post_json_http

_THINKING_BUDGETS = {
    "low": 2048,
    "medium": 4096,
    "high": 8192,
}


def _to_anthropic_content_blocks(content: Any) -> List[Dict[str, Any]]:
    if isinstance(content, str):
        return [{"type": "text", "text": content}] if content else []
    if not isinstance(content, list):
        return []
    blocks: List[Dict[str, Any]] = []
    for part in content:
        if not isinstance(part, dict):
            continue
        ptype = str(part.get("type") or "").lower()
        if ptype in ("text", "input_text"):
            txt = str(part.get("text") or "")
            if txt:
                blocks.append({"type": "text", "text": txt})
        elif ptype in ("image_url", "input_image"):
            img_obj = part.get("image_url")
            url = img_obj.get("url") if isinstance(img_obj, dict) else str(img_obj or "")
            parsed = parse_data_url(str(url or ""))
            if parsed is not None:
                mime, b64_data = parsed
                blocks.append(
                    {
                        "type": "image",
                        "source": {
                            "type": "base64",
                            "media_type": mime,
                            "data": b64_data,
                        },
                    }
                )
            elif url:
                blocks.append(
                    {
                        "type": "image",
                        "source": {"type": "url", "url": str(url)},
                    }
                )
        elif ptype == "image" and isinstance(part.get("source"), dict):
            blocks.append(dict(part))
    return blocks


class AnthropicMessagesDriver:
    """Anthropic `/v1/messages` 驱动实现（支持 anthropic SDK 或直接 httpx/urllib 请求）。"""

    def __init__(
        self,
        *,
        model: str,
        api_key: str = "",
        base_url: str = "",
        capabilities: Optional[ModelCapabilities] = None,
        timeout_seconds: float = 120.0,
        anthropic_version: str = "2023-06-01",
        client: Any = None,
        transport: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> None:
        self.default_model = model
        self._api_key = api_key
        raw_base = (base_url or "https://api.anthropic.com").rstrip("/")
        if raw_base.endswith("/v1"):
            raw_base = raw_base[:-3]
        self.base_url = raw_base
        self._capabilities = capabilities or ModelCapabilities()
        self.timeout_seconds = timeout_seconds
        self.anthropic_version = anthropic_version
        self._client = client
        self._transport = transport

    @property
    def capabilities(self) -> ModelCapabilities:
        return self._capabilities

    def build_payload(self, request: LLMRequest) -> Dict[str, Any]:
        caps = request.capabilities or self._capabilities
        system_texts: List[str] = []
        wire_messages: List[Dict[str, Any]] = []

        for msg in request.messages:
            role = str(msg.get("role") or "user")
            content = msg.get("content")

            if role == "system":
                if isinstance(content, str) and content.strip():
                    system_texts.append(content.strip())
                elif isinstance(content, list):
                    for part in content:
                        if isinstance(part, dict) and part.get("text"):
                            system_texts.append(str(part["text"]).strip())
                continue

            if role == "user":
                blocks = _to_anthropic_content_blocks(content)
                if not blocks:
                    blocks = [{"type": "text", "text": " "}]
                if wire_messages and wire_messages[-1]["role"] == "user":
                    wire_messages[-1]["content"].extend(blocks)
                else:
                    wire_messages.append({"role": "user", "content": blocks})
                continue

            if role == "assistant":
                blocks = _to_anthropic_content_blocks(content)
                for tc in msg.get("tool_calls") or []:
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                    args_dict, _ = _parse_json_args(fn.get("arguments"))
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": str(tc.get("id") or ""),
                            "name": str(fn.get("name") or ""),
                            "input": args_dict,
                        }
                    )
                if blocks:
                    wire_messages.append({"role": "assistant", "content": blocks})
                continue

            if role == "tool":
                tool_use_id = str(msg.get("tool_call_id") or "")
                if isinstance(content, list):
                    tr_content: Any = _to_anthropic_content_blocks(content)
                else:
                    tr_content = str(content or "")
                tr_block: Dict[str, Any] = {
                    "type": "tool_result",
                    "tool_use_id": tool_use_id,
                    "content": tr_content,
                }
                if wire_messages and wire_messages[-1]["role"] == "user":
                    wire_messages[-1]["content"].append(tr_block)
                else:
                    wire_messages.append({"role": "user", "content": [tr_block]})

        max_tokens = int(request.max_output_tokens)
        payload: Dict[str, Any] = {
            "model": request.model or self.default_model,
            "messages": wire_messages,
            "max_tokens": max_tokens,
        }

        if system_texts:
            joined_system = "\n\n".join(system_texts)
            if caps.prompt_cache:
                payload["system"] = [
                    {
                        "type": "text",
                        "text": joined_system,
                        "cache_control": {"type": "ephemeral"},
                    }
                ]
            else:
                payload["system"] = joined_system

        if request.tools:
            tools_payload: List[Dict[str, Any]] = [
                {
                    "name": spec.name,
                    "description": spec.description,
                    "input_schema": spec.parameters,
                }
                for spec in request.tools
            ]
            if caps.prompt_cache and tools_payload:
                tools_payload[-1]["cache_control"] = {"type": "ephemeral"}
            payload["tools"] = tools_payload

        effort = (caps.reasoning_effort or "").lower()
        if effort in _THINKING_BUDGETS:
            budget = _THINKING_BUDGETS[effort]
            if payload["max_tokens"] <= budget:
                payload["max_tokens"] = budget + 2048
            payload["thinking"] = {"type": "enabled", "budget_tokens": budget}
        elif request.temperature is not None:
            payload["temperature"] = float(request.temperature)

        return payload

    def parse_response(self, raw: Any) -> LLMResponse:
        text_parts: List[str] = []
        tool_calls: List[ToolCall] = []

        for block in _field(raw, "content") or []:
            btype = str(_field(block, "type") or "")
            if btype == "text":
                tval = _field(block, "text")
                if isinstance(tval, str) and tval:
                    text_parts.append(tval)
            elif btype == "tool_use":
                raw_input = _field(block, "input")
                args_dict = raw_input if isinstance(raw_input, dict) else {}
                tool_calls.append(
                    ToolCall(
                        id=str(_field(block, "id") or ""),
                        name=str(_field(block, "name") or ""),
                        arguments=args_dict,
                        raw_arguments=json.dumps(args_dict, ensure_ascii=False),
                    )
                )
            # thinking / redacted_thinking 块故意不拼入 text_parts，防止推理草稿刷屏群聊

        usage_obj = _field(raw, "usage") or {}
        in_tok = int(_field(usage_obj, "input_tokens", 0) or 0)
        out_tok = int(_field(usage_obj, "output_tokens", 0) or 0)
        cache_read = int(_field(usage_obj, "cache_read_input_tokens", 0) or 0)
        cache_create = int(_field(usage_obj, "cache_creation_input_tokens", 0) or 0)
        total_tok = in_tok + out_tok + cache_read + cache_create

        stop_reason = str(_field(raw, "stop_reason") or ("tool_use" if tool_calls else "end_turn"))
        return LLMResponse(
            text="\n".join(text_parts),
            tool_calls=tool_calls,
            usage=TokenUsage(
                input_tokens=in_tok + cache_read + cache_create,
                output_tokens=out_tok,
                cached_tokens=cache_read,
                total_tokens=total_tok,
            ),
            finish_reason=stop_reason,
            model=str(_field(raw, "model") or self.default_model),
            raw=raw,
        )

    def _get_or_create_sdk_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import anthropic  # type: ignore

            self._client = anthropic.AsyncAnthropic(
                api_key=self._api_key or "EMPTY",
                base_url=self.base_url,
                timeout=self.timeout_seconds,
            )
            return self._client
        except ImportError:
            return None

    async def complete(self, request: LLMRequest) -> LLMResponse:
        payload = self.build_payload(request)
        if self._transport is not None:
            res = self._transport(payload)
            if asyncio.iscoroutine(res):
                res = await res
            return self.parse_response(res)

        client = self._get_or_create_sdk_client()
        if client is not None and hasattr(client, "messages"):
            raw = await client.messages.create(**payload)
            return self.parse_response(raw)

        headers: Dict[str, str] = {
            "anthropic-version": self.anthropic_version,
        }
        if self._api_key:
            headers["x-api-key"] = self._api_key
        raw_dict = await _post_json_http(
            f"{self.base_url}/v1/messages",
            headers,
            payload,
            self.timeout_seconds,
        )
        return self.parse_response(raw_dict)
