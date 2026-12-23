"""OpenAI Chat Completions API 驱动（支持官方 API 与各类 OpenAI 兼容中转站）。"""

from __future__ import annotations

import asyncio
import json
import re
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from .base import (
    LLMRequest,
    LLMResponse,
    ModelCapabilities,
    TokenUsage,
    ToolCall,
)


_AUTO_MAX_COMPLETION_TOKENS_MODEL_RE = re.compile(
    r"^(?:gpt-5|o1|o3|o4)(?:$|[-._])",
    flags=re.IGNORECASE,
)


def should_use_max_completion_tokens(model_name: str, caps: ModelCapabilities) -> bool:
    """判定是否使用 max_completion_tokens（支持显式布尔覆盖；默认对 reasoning_effort 非空或 gpt-5*/o1*/o3*/o4* 自动启用）。"""
    if caps.use_max_completion_tokens is not None:
        return bool(caps.use_max_completion_tokens)
    if caps.reasoning_effort:
        return True
    tail = str(model_name or "").strip().lower().rsplit("/", 1)[-1]
    return bool(_AUTO_MAX_COMPLETION_TOKENS_MODEL_RE.match(tail))


def _field(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _parse_json_args(raw_args: Any) -> tuple[Dict[str, Any], str]:
    if isinstance(raw_args, dict):
        return raw_args, json.dumps(raw_args, ensure_ascii=False)
    raw_str = str(raw_args or "").strip()
    if not raw_str:
        return {}, "{}"
    try:
        parsed = json.loads(raw_str)
        return (parsed if isinstance(parsed, dict) else {"value": parsed}), raw_str
    except json.JSONDecodeError:
        return {}, raw_str


async def _post_json_http(
    url: str,
    headers: Dict[str, str],
    payload: Dict[str, Any],
    timeout: float,
) -> Dict[str, Any]:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **headers}
    try:
        import httpx  # type: ignore

        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.post(url, content=body, headers=req_headers)
            if resp.status_code >= 400:
                raise RuntimeError(f"LLM HTTP {resp.status_code}: {resp.text[:400]}")
            return resp.json()
    except ImportError:
        pass

    def _sync_call() -> Dict[str, Any]:
        req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:400]
            raise RuntimeError(f"LLM HTTP {exc.code}: {detail}") from exc

    return await asyncio.to_thread(_sync_call)


class OpenAIChatDriver:
    """OpenAI Chat Completions (`chat.completions.create`) 驱动实现。"""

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
        wire_messages: List[Dict[str, Any]] = []
        for msg in request.messages:
            role = str(msg.get("role") or "user")
            item: Dict[str, Any] = {"role": role}
            content = msg.get("content")

            if role == "assistant" and msg.get("tool_calls"):
                item["content"] = content if content is not None else None
                formatted_calls: List[Dict[str, Any]] = []
                for tc in msg["tool_calls"]:
                    if "function" in tc:
                        formatted_calls.append(dict(tc))
                    else:
                        args_val = tc.get("arguments", {})
                        args_str = (
                            args_val
                            if isinstance(args_val, str)
                            else json.dumps(args_val, ensure_ascii=False)
                        )
                        formatted_calls.append(
                            {
                                "id": str(tc.get("id") or ""),
                                "type": "function",
                                "function": {
                                    "name": str(tc.get("name") or ""),
                                    "arguments": args_str,
                                },
                            }
                        )
                item["tool_calls"] = formatted_calls
            elif role == "tool":
                item["tool_call_id"] = str(msg.get("tool_call_id") or "")
                if msg.get("name"):
                    item["name"] = str(msg["name"])
                item["content"] = content if content is not None else ""
            else:
                item["content"] = content if content is not None else ""

            wire_messages.append(item)

        eff_model = request.model or self.default_model
        payload: Dict[str, Any] = {
            "model": eff_model,
            "messages": wire_messages,
        }
        if request.tools:
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": spec.name,
                        "description": spec.description,
                        "parameters": spec.parameters,
                    },
                }
                for spec in request.tools
            ]
        use_mct = should_use_max_completion_tokens(eff_model, caps)
        if caps.reasoning_effort:
            payload["reasoning_effort"] = caps.reasoning_effort
        if use_mct:
            payload["max_completion_tokens"] = int(request.max_output_tokens)
        else:
            payload["max_tokens"] = int(request.max_output_tokens)
        if request.temperature is not None and not caps.reasoning_effort:
            payload["temperature"] = float(request.temperature)
        return payload

    def parse_response(self, raw: Any) -> LLMResponse:
        choices = _field(raw, "choices") or []
        if not choices:
            return LLMResponse(text="", model=str(_field(raw, "model") or ""), raw=raw)
        first = choices[0]
        message = _field(first, "message") or {}
        finish_reason = str(_field(first, "finish_reason") or "stop")

        raw_content = _field(message, "content")
        text = ""
        if isinstance(raw_content, str):
            text = raw_content
        elif isinstance(raw_content, list):
            parts: List[str] = []
            for block in raw_content:
                btype = str(_field(block, "type") or "text")
                if btype in ("text", "output_text"):
                    tval = _field(block, "text")
                    if isinstance(tval, str):
                        parts.append(tval)
            text = "\n".join(p for p in parts if p)

        tool_calls: List[ToolCall] = []
        for raw_tc in _field(message, "tool_calls") or []:
            fn = _field(raw_tc, "function") or {}
            args_dict, raw_str = _parse_json_args(_field(fn, "arguments"))
            tool_calls.append(
                ToolCall(
                    id=str(_field(raw_tc, "id") or ""),
                    name=str(_field(fn, "name") or ""),
                    arguments=args_dict,
                    raw_arguments=raw_str,
                )
            )

        usage_obj = _field(raw, "usage") or {}
        in_tok = int(_field(usage_obj, "prompt_tokens", 0) or 0)
        out_tok = int(_field(usage_obj, "completion_tokens", 0) or 0)
        total_tok = int(_field(usage_obj, "total_tokens", in_tok + out_tok) or 0)
        details = _field(usage_obj, "prompt_tokens_details") or {}
        cached_tok = int(_field(details, "cached_tokens", 0) or 0)

        return LLMResponse(
            text=text,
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
        if client is not None:
            raw = await client.chat.completions.create(**payload)
            return self.parse_response(raw)

        headers: Dict[str, str] = {}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        raw_dict = await _post_json_http(
            f"{self.base_url}/chat/completions",
            headers,
            payload,
            self.timeout_seconds,
        )
        return self.parse_response(raw_dict)
