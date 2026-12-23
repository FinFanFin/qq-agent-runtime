"""提炼自旧 Hermes 生产补丁的群聊通用防坑纯函数（零框架依赖）。

包含 3 项实战防坑能力：
1. is_broadcast_only_mention：拦截 @all / @全体成员 误唤醒，但保留 "@all + 显式 @机器人" 放行；
2. promote_tool_images_to_user_messages：解决 OpenAI 兼容中转站静默丢弃 role=tool 图片的顽疾；
3. sanitize_empty_or_diagnostic_reply：过滤空回复重试诊断噪声，防止刷屏污染群聊。
"""

from __future__ import annotations

import copy
import re
from typing import Any, Iterable, List, Optional, Sequence

BROADCAST_TEXT_PATTERNS = (
    re.compile(r"<@!?all>", re.IGNORECASE),
    re.compile(r"(?:^|\s)@全体成员(?:\s|$)"),
    re.compile(r"(?:^|\s)@all(?:\s|$)", re.IGNORECASE),
)

DIAGNOSTIC_PREFIXES = (
    "⚠️ Empty response from model",
    "❌ Model returned no content after all retries",
    "⚠️ Model produced reasoning but no visible response after all retries",
    "⚠️ No reply: the model returned empty content after retries",
)


def is_broadcast_only_mention(
    text: str,
    *,
    bot_ids: Iterable[str] = (),
    at_targets: Iterable[str] = (),
) -> bool:
    """判断一条群消息是否仅为 @all / @全体成员 广播（不含对机器人的显式点名）。

    适用于 QQ 官方网关等在 @all 时误标 is_you=true 的平台。
    """
    raw = str(text or "")
    targets_lower = {str(t).strip().lower() for t in at_targets if str(t).strip()}
    # 同时从文本中提取 <@!xxx> 格式
    for m in re.findall(r"<@!?([^>\s]+)>", raw):
        targets_lower.add(m.strip().lower())

    has_broadcast = ("all" in targets_lower) or any(p.search(raw) for p in BROADCAST_TEXT_PATTERNS)
    if not has_broadcast:
        return False

    bot_set = {str(b).strip().lower() for b in bot_ids if str(b).strip()}
    # 如果除了 all 之外还有明确指向机器人的 @ 目标，则允许唤醒
    direct_targets = {t for t in targets_lower if t != "all"}
    if bot_set and direct_targets.intersection(bot_set):
        return False
    return True


def _content_has_image_parts(content: Any) -> bool:
    if not isinstance(content, list):
        return False
    for part in content:
        if not isinstance(part, dict):
            continue
        ptype = str(part.get("type") or "").lower()
        if ptype in ("image_url", "input_image", "image"):
            return True
    return False


def promote_tool_images_to_user_messages(
    api_messages: Sequence[Dict[str, Any]],
    *,
    tool_names: Optional[Iterable[str]] = None,
) -> List[Dict[str, Any]]:
    """将 role=tool 中包含图片的返回体提升为紧随 tool 块之后的原生 role=user 多模态消息。

    保留原 role=tool 为纯文本回执以维持 OpenAI tool_calls 协议合法性，
    同时确保绝大多数 OpenAI 兼容中转站不会静默丢弃图片像素。
    """
    allowed_tools = {str(t).strip() for t in tool_names} if tool_names else None
    transformed: List[Dict[str, Any]] = []
    pending_user_images: List[Dict[str, Any]] = []

    def _flush() -> None:
        if pending_user_images:
            transformed.extend(pending_user_images)
            pending_user_images.clear()

    for message in api_messages:
        if not isinstance(message, dict) or message.get("role") != "tool":
            _flush()
            transformed.append(copy.deepcopy(message))
            continue

        tname = str(message.get("name") or message.get("tool_name") or "").strip()
        content = message.get("content")
        should_promote = _content_has_image_parts(content) and (
            allowed_tools is None or tname in allowed_tools
        )
        if not should_promote:
            transformed.append(copy.deepcopy(message))
            continue

        ack = copy.deepcopy(message)
        ack["content"] = (
            "Image attachment loaded successfully; the actual pixels follow "
            "as a native multimodal user message."
        )
        transformed.append(ack)
        pending_user_images.append({"role": "user", "content": copy.deepcopy(content)})

    _flush()
    return transformed


def sanitize_empty_or_diagnostic_reply(
    text: str,
    *,
    fallback_text: str = "⚠️ 这次未能生成回复，请稍后再试。",
) -> Optional[str]:
    """过滤模型重试诊断刷屏；若命中最终空回复错误则返回简短友好提示。"""
    cleaned = str(text or "").strip()
    if not cleaned:
        return None
    if cleaned.startswith("⚠️ No reply: the model returned empty content after retries"):
        return fallback_text
    for prefix in DIAGNOSTIC_PREFIXES[:3]:
        if cleaned.startswith(prefix):
            return None
    return cleaned
