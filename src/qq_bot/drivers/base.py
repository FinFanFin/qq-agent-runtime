"""可插拔模型驱动协议、ModelCapabilities 画像开关与统一多模态消息结构。"""

from __future__ import annotations

import base64
import mimetypes
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, runtime_checkable


@dataclass(frozen=True)
class ModelCapabilities:
    """声明式模型特性开关，业务层零硬编码分支。"""

    vision: bool = True
    pdf_native: bool = False
    tool_role_images: bool = False  # False 时自动启用 promote_tool_images_to_user_messages
    prompt_cache: bool = False
    reasoning_effort: Optional[str] = None  # low | medium | high | None
    max_context_tokens: int = 128_000
    use_max_completion_tokens: Optional[bool] = None  # None=自动判定, True/False=显式覆盖


@dataclass(frozen=True)
class ToolSpec:
    """提供给大模型的标准 JSON Schema 工具声明。"""

    name: str
    description: str
    parameters: Dict[str, Any]


@dataclass(frozen=True)
class ToolCall:
    """大模型输出的单次工具调用请求。"""

    id: str
    name: str
    arguments: Dict[str, Any]
    raw_arguments: str = ""


@dataclass(frozen=True)
class TokenUsage:
    """跨模型统一的 Token 消耗统计。"""

    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    total_tokens: int = 0


@dataclass
class LLMRequest:
    """跨模型统一的补全请求。

    messages 采用与 group_history.guards 兼容的规范化字典结构：
    - {"role": "system"|"user"|"assistant"|"tool", "content": str | List[Dict[str, Any]], ...}
    - 图片块统一为 {"type": "image_url", "image_url": {"url": "data:<mime>;base64,<b64>"}}
    """

    model: str
    messages: List[Dict[str, Any]]
    tools: List[ToolSpec] = field(default_factory=list)
    temperature: Optional[float] = None
    max_output_tokens: int = 4096
    capabilities: ModelCapabilities = field(default_factory=ModelCapabilities)


@dataclass
class LLMResponse:
    """跨模型统一的补全响应。"""

    text: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)
    usage: TokenUsage = field(default_factory=TokenUsage)
    finish_reason: str = "stop"
    model: str = ""
    raw: Any = None


@runtime_checkable
class ModelDriver(Protocol):
    """单一方法模型驱动协议。"""

    @property
    def capabilities(self) -> ModelCapabilities: ...

    async def complete(self, request: LLMRequest) -> LLMResponse: ...


def make_text_part(text: str) -> Dict[str, Any]:
    return {"type": "text", "text": str(text)}


def make_image_data_url_part(data_bytes: bytes, mime_type: str = "image/png") -> Dict[str, Any]:
    clean_mime = str(mime_type or "image/png").split(";", 1)[0].strip().lower() or "image/png"
    b64 = base64.b64encode(data_bytes).decode("ascii")
    return {
        "type": "image_url",
        "image_url": {"url": f"data:{clean_mime};base64,{b64}"},
    }


def make_image_file_part(path: str | Path, mime_type: Optional[str] = None) -> Dict[str, Any]:
    p = Path(path)
    raw = p.read_bytes()
    mime = mime_type or mimetypes.guess_type(p.name)[0] or "image/png"
    return make_image_data_url_part(raw, mime)


def parse_data_url(url: str) -> Optional[tuple[str, str]]:
    """解析 data:<mime>;base64,<payload> 返回 (mime_type, base64_payload)。"""
    text = str(url or "").strip()
    if not text.startswith("data:") or ";base64," not in text:
        return None
    header, b64_data = text.split(";base64,", 1)
    mime = header[5:].strip() or "image/png"
    return mime, b64_data.strip()


def strip_images_for_non_vision(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """当 capabilities.vision == False 时剥离图片块并附加清晰文本占位提示。"""
    cleaned: List[Dict[str, Any]] = []
    for msg in messages:
        content = msg.get("content")
        if not isinstance(content, list):
            cleaned.append(dict(msg))
            continue
        new_parts: List[Dict[str, Any]] = []
        removed = 0
        for part in content:
            if not isinstance(part, dict):
                continue
            ptype = str(part.get("type") or "").lower()
            if ptype in ("image_url", "input_image", "image"):
                removed += 1
            else:
                new_parts.append(dict(part))
        if removed:
            new_parts.append(
                {
                    "type": "text",
                    "text": f"[提示：当前模型未开启视觉能力，已省略 {removed} 张图片输入]",
                }
            )
        updated = dict(msg)
        if len(new_parts) == 1 and new_parts[0].get("type") == "text":
            updated["content"] = str(new_parts[0].get("text") or "")
        else:
            updated["content"] = new_parts
        cleaned.append(updated)
    return cleaned
