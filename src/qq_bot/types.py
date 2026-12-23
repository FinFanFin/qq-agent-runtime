"""统一内部事件、回合上下文、附件元数据、审批与出站发送数据模型。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class AttachmentMeta:
    """入站私密附件元数据。download_url 与 auth_token 设为 repr=False 严防日志泄露。"""

    filename: str = ""
    content_type: str = "application/octet-stream"
    size_bytes: Optional[int] = None
    download_url: str = field(default="", repr=False)
    auth_token: str = field(default="", repr=False)
    source: str = "message"  # message | quoted
    quoted_message_id: str = ""
    width: Optional[int] = None
    height: Optional[int] = None

    def to_ledger_dict(self) -> Dict[str, Any]:
        return {
            "filename": self.filename,
            "content_type": self.content_type,
            "size_bytes": self.size_bytes,
            "download_url": self.download_url,
            "auth_token": self.auth_token,
            "source": self.source,
            "quoted_message_id": self.quoted_message_id,
        }


@dataclass
class InboundGroupEvent:
    """经网关归一化并脱敏后的入群消息事件（绝不保留原始网关 payload）。"""

    event_type: str
    group_id: str
    message_id: str
    sender_id: str
    sender_name: str = ""
    sender_role: str = ""
    author_is_bot: bool = False
    content: str = ""
    clean_text: str = ""
    mentions_bot: bool = False
    is_broadcast_only: bool = False
    at_targets: List[str] = field(default_factory=list)
    reply_to_id: str = ""
    native_reference_id: str = ""
    attachment_summary: str = ""
    elements: List[Dict[str, Any]] = field(default_factory=list)
    private_attachments: List[AttachmentMeta] = field(default_factory=list, repr=False)
    sent_at: float = field(default_factory=time.time)
    platform: str = "qqbot"
    persisted_row_id: int = 0


@dataclass(frozen=True)
class InteractionEvent:
    """QQ 官方按钮点击回调事件（INTERACTION_CREATE）。"""

    interaction_id: str
    group_id: str
    sender_id: str
    button_data: str
    button_id: str = ""
    timestamp: float = field(default_factory=time.time)


@dataclass(frozen=True)
class TurnContext:
    """注入给所有工具执行的只读冻结回合上下文。"""

    platform: str
    group_id: str
    profile_name: str
    sender_id: str
    sender_name: str
    trigger_row_id: int
    origin_message_id: str
    reply_to_id: str = ""
    session_id: str = ""


@dataclass(frozen=True)
class PrefetchedImage:
    """在上下文阶段按需精确预取的图片本地缓存引用。"""

    attachment_id: int
    row_id: int
    local_path: str
    mime_type: str
    filename: str = ""
    source: str = "reply"  # direct | reply


@dataclass(frozen=True)
class PrefetchedFile:
    """在上下文阶段按需预取的可读文档附件本地缓存引用（PDF/Office/表格/文本等）。"""

    attachment_id: int
    row_id: int
    local_path: str
    mime_type: str
    filename: str = ""
    size_bytes: int = 0
    source: str = "direct"  # direct | reply | timeline


@dataclass(frozen=True)
class OutboundImage:
    """待发送到 QQ 群的图片项（本地路径或安全公网 URL）。"""

    local_path: Optional[str] = None
    url: Optional[str] = None
    caption: str = ""


@dataclass
class TurnInput:
    """进入 Context 与 LLM 阶段的完整群聊回合输入。"""

    turn_context: TurnContext
    user_text: str
    coalesced_events: List[InboundGroupEvent] = field(default_factory=list)
    timeline_context: str = ""
    rotate_session: bool = False
    prefetched_images: List[PrefetchedImage] = field(default_factory=list)
    prefetched_files: List[PrefetchedFile] = field(default_factory=list)
    skipped_file_notices: List[str] = field(default_factory=list)
    group_memory_text: str = ""
    user_memory_text: str = ""
    skills_catalog_text: str = ""
    system_prompt: str = ""


@dataclass
class TurnOutput:
    """LLM 循环与工具调用完成后的回合产出。"""

    reply_text: str = ""
    outbound_images: List[OutboundImage] = field(default_factory=list)
    suppressed: bool = False
    suppress_reason: str = ""
    tool_calls_count: int = 0
    model_name: str = ""
    suggest_skill_codification: bool = False


@dataclass
class OutboundPlan:
    """进入 Outbound 中间件阶段的出站投递计划。"""

    group_id: str
    text: str
    reply_to_message_id: str = ""
    staged_reference_id: str = ""
    outbound_images: List[OutboundImage] = field(default_factory=list)
    proactive: bool = False


@dataclass
class SendResult:
    """网关出站投递结果。"""

    success: bool
    message_id: str = ""
    native_reference_id: str = ""
    error: str = ""
    status_code: int = 0
    retryable: bool = False
    quota_exceeded: bool = False
    chunks_sent: int = 0


@dataclass(frozen=True)
class InlineButton:
    """QQ 官方消息内联交互按钮定义。"""

    id: str
    label: str
    visited_label: str
    data: str
    style: int = 1  # 0=灰色, 1=蓝色高亮
    action_type: int = 1  # 1=回调后台 INTERACTION_CREATE

    def to_qq_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "render_data": {
                "label": self.label,
                "visited_label": self.visited_label,
                "style": self.style,
            },
            "action": {
                "type": self.action_type,
                "permission": {"type": 2},
                "data": self.data,
                "reply": False,
                "enter": False,
            },
        }


@dataclass(frozen=True)
class InlineKeyboard:
    """QQ 官方消息内联按钮键盘容器。"""

    rows: List[List[InlineButton]]

    def to_qq_dict(self) -> Dict[str, Any]:
        return {
            "content": {
                "rows": [
                    {"buttons": [btn.to_qq_dict() for btn in row]}
                    for row in self.rows
                    if row
                ]
            }
        }
