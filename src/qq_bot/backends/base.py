"""通用 CLI Agent (ACP v1) 后端协议、数据模型、权限等级收敛与脱敏错误工具。"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Protocol, Sequence, Union, runtime_checkable

# 严格度从高到低：deny_all > readonly > approve_writes > allow_all
PERMISSION_POLICY_SEVERITY: Dict[str, int] = {
    "deny_all": 3,
    "readonly": 2,
    "approve_writes": 1,
    "allow_all": 0,
}

READONLY_TOOL_KINDS = frozenset({"read", "search", "fetch", "think"})

_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{4,}", flags=re.IGNORECASE)
_URL_CRED_RE = re.compile(r"(https?://)([^/\s:@]+:[^/\s@]+)@")
_KV_SECRET_RE = re.compile(
    r"\b(api[_-]?key|access[_-]?token|refresh[_-]?token|token|secret|password|passwd|authorization|client_secret)"
    r"(\s*[:=]\s*['\"]?)([A-Za-z0-9._~+/=-]{5,})(['\"]?)",
    flags=re.IGNORECASE,
)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ya29\.[0-9A-Za-z._-]+|gh[pousr]_[0-9A-Za-z]{20,})\b"
)


def permission_policy_rank(policy: str) -> int:
    """返回权限策略严格度等级（未知值一律按最高严格度 deny_all 处理，遵循 fail-closed）。"""
    norm = str(policy or "").strip().lower()
    return PERMISSION_POLICY_SEVERITY.get(norm, PERMISSION_POLICY_SEVERITY["deny_all"])


def clamp_permission_policy(requested: str, ceiling: str) -> str:
    """纵深防御：在请求方策略与宿主机安全上限之间取更严格者（deny_all > readonly > approve_writes > allow_all）。"""
    req_norm = str(requested or "").strip().lower()
    ceil_norm = str(ceiling or "").strip().lower()
    req_eff = req_norm if req_norm in PERMISSION_POLICY_SEVERITY else "deny_all"
    ceil_eff = ceil_norm if ceil_norm in PERMISSION_POLICY_SEVERITY else "deny_all"
    if PERMISSION_POLICY_SEVERITY[ceil_eff] >= PERMISSION_POLICY_SEVERITY[req_eff]:
        return ceil_eff
    return req_eff


def is_readonly_tool_kind(kind: str) -> bool:
    """判断 ACP toolCall.kind 是否属于安全只读类别。"""
    return str(kind or "").strip().lower() in READONLY_TOOL_KINDS


def sanitize_error_message(
    message: Any,
    *,
    extra_secrets: Sequence[str] = (),
    max_chars: int = 360,
) -> str:
    """清洗并截断错误文本，剔除任何 Bearer、API Key、URL 凭据与显式已知密钥。"""
    text = str(message or "").strip()
    if not text:
        return "未知错误"

    for sec in extra_secrets:
        s = str(sec or "").strip()
        if len(s) >= 4 and s in text:
            text = text.replace(s, "[REDACTED]")

    text = _BEARER_RE.sub("Bearer [REDACTED]", text)
    text = _URL_CRED_RE.sub(r"\1[REDACTED]@", text)
    text = _KV_SECRET_RE.sub(r"\1\2[REDACTED]\4", text)
    text = _KNOWN_TOKEN_PREFIX_RE.sub("[REDACTED]", text)
    text = " ".join(text.split())

    if max_chars > 12 and len(text) > max_chars:
        text = text[: max_chars - 3] + "..."
    return text


class CLIBackendError(RuntimeError):
    """CLI Agent / ACP 协议 / 宿主机桥接层抛出的脱敏结构化异常（严禁静默降级）。"""

    def __init__(
        self,
        *,
        code: str,
        message: str,
        agent_name: str = "",
        retryable: bool = False,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        self.code = str(code or "cli_error").strip()
        self.agent_name = str(agent_name or "").strip()
        self.retryable = bool(retryable)
        self.message = sanitize_error_message(message, extra_secrets=extra_secrets)
        super().__init__(self.message)


@dataclass(frozen=True)
class CLIImageInput:
    """传给 ACP session/prompt 的多模态图片输入。"""

    mime_type: str
    data_base64: str = field(repr=False)
    filename: str = ""
    size_bytes: int = 0

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        mime_type: str = "image/png",
        filename: str = "",
    ) -> "CLIImageInput":
        p = Path(path)
        raw = p.read_bytes()
        b64 = base64.b64encode(raw).decode("ascii")
        return cls(
            mime_type=str(mime_type or "image/png").strip() or "image/png",
            data_base64=b64,
            filename=str(filename or p.name),
            size_bytes=len(raw),
        )


@dataclass(frozen=True)
class CLIFileInput:
    """传给 CLI Bridge / ACPSessionPool 落盘到只读临时目录的文档附件输入。"""

    filename: str
    mime_type: str
    data_base64: str = field(repr=False)
    size_bytes: int = 0
    row_id: int = 0
    source: str = ""

    @classmethod
    def from_file(
        cls,
        path: str | Path,
        *,
        mime_type: str = "application/octet-stream",
        filename: str = "",
        row_id: int = 0,
        source: str = "",
    ) -> "CLIFileInput":
        p = Path(path)
        raw = p.read_bytes()
        b64 = base64.b64encode(raw).decode("ascii")
        return cls(
            filename=str(filename or p.name).strip() or "attachment.bin",
            mime_type=str(mime_type or "application/octet-stream").strip() or "application/octet-stream",
            data_base64=b64,
            size_bytes=len(raw),
            row_id=int(row_id or 0),
            source=str(source or "").strip(),
        )


@dataclass(frozen=True)
class CLIOutboundImage:
    """由 CLI 内置 MCP 工具（如 qq_send_image 等）排队回传给 QQ 网关发送的图片。"""

    data_base64: str = field(default="", repr=False)
    mime_type: str = "image/png"
    filename: str = ""
    url: str = ""
    caption: str = ""


@dataclass(frozen=True)
class CLIPermissionRequest:
    """ACP session/request_permission 归一化后的审批请求。"""

    request_id: str
    turn_id: str
    agent_name: str
    conversation_key: str
    session_id: str
    tool_call_id: str
    title: str
    kind: str
    display_name: str
    raw_input: Any = field(default_factory=dict)
    summary: str = ""
    options: List[Dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True)
class CLIPermissionDecision:
    """来自 QQ 发起人审批或策略引擎的决策。"""

    approved: bool
    reason: str = ""


PermissionHandler = Callable[
    [CLIPermissionRequest],
    Awaitable[Union[CLIPermissionDecision, bool]],
]


@dataclass
class CLITurnRequest:
    """单轮 CLI Agent 调用请求。"""

    agent_name: str
    conversation_key: str
    prompt: str
    turn_id: str = ""
    system_context: str = ""
    force_system_context: bool = False
    images: List[CLIImageInput] = field(default_factory=list)
    files: List[CLIFileInput] = field(default_factory=list)
    turn_context: Dict[str, Any] = field(default_factory=dict)
    permission_policy: str = "readonly"
    timeout_seconds: Optional[float] = None


@dataclass
class CLITurnResult:
    """单轮 CLI Agent 调用结果。"""

    reply_text: str = ""
    external_session_id: str = ""
    stop_reason: str = "end_turn"
    cancelled: bool = False
    tool_calls_count: int = 0
    agent_name: str = ""
    session_was_recreated: bool = False
    outbound_images: List[CLIOutboundImage] = field(default_factory=list)


@runtime_checkable
class CLIBackend(Protocol):
    """统一 CLI Agent 执行后端协议（RemoteCLIBridgeBackend 与 LocalACPBackend 共享同一契约）。"""

    async def run_turn(
        self,
        request: CLITurnRequest,
        *,
        permission_handler: Optional[PermissionHandler] = None,
    ) -> CLITurnResult: ...

    async def cancel_turn(
        self,
        *,
        turn_id: str = "",
        conversation_key: str = "",
        agent_name: str = "",
    ) -> bool: ...

    async def reset_session(
        self,
        *,
        agent_name: str,
        conversation_key: str,
    ) -> bool: ...

    async def health(self, *, agent_name: str = "") -> Dict[str, Any]: ...

    async def close(self) -> None: ...
