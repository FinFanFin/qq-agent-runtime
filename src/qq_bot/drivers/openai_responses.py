"""OpenAI Responses API (`responses.create`) 可插拔驱动实现。"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Callable, Dict, List, Optional

from .base import LLMRequest, LLMResponse, ModelCapabilities, TokenUsage, ToolCall
from .openai_chat import _field, _parse_json_args, _post_json_http


def _to_responses_input_parts(content: Any) -> List[Dict[str, Any]]:
    if isinstance(content, str):
        return [{"type": "input_text", "text": content}] if content else []
    if not isinstance(content, list):
        return []
    parts: List[Dict[str, Any]] = []
    for item in content:
        if not isinstance(item, dict):
            continue
        ptype = str(item.get("type") or "").lower()
        if ptype in ("text", "input_text"):
            parts.append({"type": "input_text", "text": str(item.get("text") or "")})
        elif ptype == "image_url":
            img_obj = item.get("image_url")
            url = img_obj.get("url") if isinstance(img_obj, dict) else str(img_obj or "")
            if url:
                parts.append({"type": "input_image", "image_url": str(url)})
        elif ptype == "input_image":
            parts.append(dict(item))
    return parts


class OpenAIResponsesDriver:
    """将统一消息与工具定义映射为 OpenAI Responses API input / function_call 格式。"""

    def __init__(
        self,
        *,
        model: str,
        api_key: str = "",
        base_url: str = "",
        capabilities: Optional[ModelCapabilities] = None,
        timeout_seconds: float = 120.0,
        client: Any = None,
        transport: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ) -> None:
        self.default_model = model
        self._api_key = api_key
        self.base_url = (base_url or "https://api.openai.com/v1").rstrip("/")
        self._capabilities = capabilities or ModelCapabilities()
        self.timeout_seconds = timeout_seconds
        self._client = client
        self._transport = transport

    @property
    def capabilities(self) -> ModelCapabilities:
        return self._capabilities

    def build_payload(self, request: LLMRequest) -> Dict[str, Any]:
        caps = request.capabilities or self._capabilities
        instructions_parts: List[str] = []
        input_items: List[Dict[str, Any]] = []

        for msg in request.messages:
            role = str(msg.get("role") or "user")
            content = msg.get("content")
            if role == "system":
                if isinstance(content, str) and content.strip():
                    instructions_parts.append(content.strip())
                elif isinstance(content, list):
                    for part in content:
                        if isinstance(part, dict) and part.get("text"):
                            instructions_parts.append(str(part["text"]).strip())
                continue

            if role == "user":
                if isinstance(content, str):
                    input_items.append({"role": "user", "content": content})
                else:
                    input_items.append(
                        {"role": "user", "content": _to_responses_input_parts(content)}
                    )
                continue

            if role == "assistant":
                if isinstance(content, str) and content:
                    input_items.append(
                        {
                            "role": "assistant",
                            "content": [{"type": "output_text", "text": content}],
                        }
                    )
                for tc in msg.get("tool_calls") or []:
                    fn = tc.get("function") if isinstance(tc.get("function"), dict) else tc
                    args_val = fn.get("arguments", {})
                    args_str = (
                        args_val
                        if isinstance(args_val, str)
                        else json.dumps(args_val, ensure_ascii=False)
                    )
                    call_id = str(tc.get("id") or tc.get("call_id") or "")
                    input_items.append(
                        {
                            "type": "function_call",
                            "call_id": call_id,
                            "name": str(fn.get("name") or ""),
                            "arguments": args_str,
                        }
                    )
                continue

            if role == "tool":
                call_id = str(msg.get("tool_call_id") or "")
                if isinstance(content, list):
                    out_val: Any = _to_responses_input_parts(content)
                else:
                    out_val = str(content or "")
                input_items.append(
                    {
                        "type": "function_call_output",
                        "call_id": call_id,
                        "output": out_val,
                    }
                )

        payload: Dict[str, Any] = {
            "model": request.model or self.default_model,
            "input": input_items,
            "max_output_tokens": int(request.max_output_tokens),
        }
        if instructions_parts:
            payload["instructions"] = "\n\n".join(instructions_parts)
        if request.tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "name": spec.name,
                    "description": spec.description,
                    "parameters": spec.parameters,
                }
                for spec in request.tools
            ]
        if caps.reasoning_effort:
            payload["reasoning"] = {"effort": caps.reasoning_effort}
        elif request.temperature is not None:
            payload["temperature"] = float(request.temperature)
        return payload

    def parse_response(self, raw: Any) -> LLMResponse:
        text_chunks: List[str] = []
        tool_calls: List[ToolCall] = []

        output_items = _field(raw, "output") or []
        for item in output_items:
            itype = str(_field(item, "type") or "")
            if itype == "message":
                for cpart in _field(item, "content") or []:
                    ctype = str(_field(cpart, "type") or "")
                    if ctype in ("output_text", "text"):
                        tval = _field(cpart, "text")
                        if isinstance(tval, str) and tval:
                            text_chunks.append(tval)
            elif itype == "function_call":
                args_dict, raw_str = _parse_json_args(_field(item, "arguments"))
                call_id = str(_field(item, "call_id") or _field(item, "id") or "")
                tool_calls.append(
                    ToolCall(
                        id=call_id,
                        name=str(_field(item, "name") or ""),
                        arguments=args_dict,
                        raw_arguments=raw_str,
                    )
                )

        if not text_chunks:
            direct_text = _field(raw, "output_text")
            if isinstance(direct_text, str) and direct_text:
                text_chunks.append(direct_text)

        usage_obj = _field(raw, "usage") or {}
        in_tok = int(_field(usage_obj, "input_tokens", 0) or 0)
        out_tok = int(_field(usage_obj, "output_tokens", 0) or 0)
        total_tok = int(_field(usage_obj, "total_tokens", in_tok + out_tok) or 0)
        details = _field(usage_obj, "input_tokens_details") or {}
        cached_tok = int(_field(details, "cached_tokens", 0) or 0)

        finish_reason = "tool_calls" if tool_calls else str(_field(raw, "status") or "stop")
        return LLMResponse(
            text="\n".join(text_chunks),
            tool_calls=tool_calls,
            usage=TokenUsage(
                input_tokens=in_tok,
                output_tokens=out_tok,
                cached_tokens=cached_tok,
                total_tokens=total_tok,
            ),
            finish_reason=finish_reason,
            model=str(_field(raw, "model") or self.default_model),
            raw=raw,
        )

    def _get_or_create_sdk_client(self) -> Any:
        if self._client is not None:
            return self._client
        try:
            import openai  # type: ignore

            self._client = openai.AsyncOpenAI(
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
        if client is not None and hasattr(client, "responses"):
            raw = await client.responses.create(**payload)
            return self.parse_response(raw)

        headers: Dict[str, str] = {}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        raw_dict = await _post_json_http(
            f"{self.base_url}/responses",
            headers,
            payload,
            self.timeout_seconds,
        )
        return self.parse_response(raw_dict)
