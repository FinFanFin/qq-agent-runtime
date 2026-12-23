"""声明式工具写审批门禁（ApprovalMiddleware）。

核心安全保障：
1. 任意内置工具或 MCP 工具可声明需审批（支持精确名与 fnmatch 通配，如 mcp__github__create_*）；
2. 拦截执行类工具（workspace_exec / run_script 等）直接访问受控外部 API 或宿主密钥环境变量的绕过行为；
3. 参数摘要严格脱敏（隐藏 token/secret/password/authorization/api_key，长正文折叠为字符数统计）；
4. 审批票据绑定 (group_id, sender_id, origin_message_id, tool_name, canonical_args_sha256) 与 TTL；
5. 同时支持 QQ 按钮点击回调 (INTERACTION_CREATE) 与群内文本指令 (/approve <code> / /deny <code>)；
6. 严格发起人鉴权：非本轮 sender_id 点击按钮或发送 /approve 一律拒绝，绝不放行。
"""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

from qq_bot.types import InlineButton, InlineKeyboard, InteractionEvent, TurnContext

from .pipeline import BaseMiddleware, ToolInvocation, ToolNext, ToolResult

_SENSITIVE_KEY_PARTS = (
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "api_key",
    "apikey",
    "credential",
    "cookie",
)
_LONG_CONTENT_KEY_PARTS = (
    "body",
    "content",
    "description",
    "message",
    "patch",
    "diff",
    "script",
    "code",
)
_EXEC_BYPASS_TOOLS = frozenset(
    {
        "workspace_exec",
        "run_script",
        "terminal",
        "execute_code",
        "bash",
    }
)
DEFAULT_DIRECT_BYPASS_MARKERS = (
    "qq_client_secret",
    "qq_app_id",
    "llm_api_key",
    "cli_bridge_secret",
    "/proc/self/environ",
    "/proc/1/environ",
)
_MAX_SUMMARY_CHARS = 480
_TEXT_CMD_RE = re.compile(
    r"^\s*/?(approve|deny)\s+(APR-[A-F0-9]{8})\s*$",
    flags=re.IGNORECASE,
)


def canonical_args_sha256(args: Any) -> str:
    try:
        canonical = json.dumps(
            args if isinstance(args, dict) else {"_": args},
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
    except (TypeError, ValueError):
        canonical = repr(args)
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()


def summarize_tool_args(args: Any) -> str:
    """生成不含敏感值且长度有界的工具参数摘要，供群内审批提示展示。"""
    if not isinstance(args, dict) or not args:
        return "无参数"
    parts: List[str] = []
    for raw_key in sorted(args.keys(), key=lambda x: str(x)):
        key = str(raw_key)
        lowered = key.lower()
        val = args[raw_key]
        if any(p in lowered for p in _SENSITIVE_KEY_PARTS):
            parts.append(f"{key}=<已隐藏>")
            continue
        if any(p in lowered for p in _LONG_CONTENT_KEY_PARTS):
            length = len(val) if isinstance(val, (str, list, dict)) else len(str(val or ""))
            parts.append(f"{key}=<{length} 字符/项>")
            continue
        if isinstance(val, (str, int, float, bool)) or val is None:
            rendered = str(val)
            if len(rendered) > 96:
                rendered = rendered[:93] + "..."
            parts.append(f"{key}={rendered}")
        else:
            parts.append(f"{key}=<{type(val).__name__}>")

    summary = ", ".join(parts) or "无可显示参数"
    if len(summary) > _MAX_SUMMARY_CHARS:
        summary = summary[: _MAX_SUMMARY_CHARS - 3] + "..."
    return summary


def contains_direct_bypass_marker(
    args: Any,
    extra_markers: Sequence[str] = (),
) -> Optional[str]:
    try:
        rendered = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        rendered = str(args)
    lowered = rendered.lower()
    for marker in DEFAULT_DIRECT_BYPASS_MARKERS:
        if marker in lowered:
            return marker
    for raw_extra in extra_markers:
        cleaned = str(raw_extra or "").strip().lower()
        if cleaned and cleaned in lowered:
            return cleaned
    return None


def parse_approval_command(text: str) -> Optional[Tuple[str, str]]:
    """若文本为 `/approve APR-XXXXXXXX` 或 `/deny APR-XXXXXXXX`，返回 (action, code)。"""
    m = _TEXT_CMD_RE.match(str(text or ""))
    if not m:
        return None
    return m.group(1).lower(), m.group(2).upper()


@dataclass
class ApprovalTicket:
    code: str
    group_id: str
    sender_id: str
    origin_message_id: str
    tool_name: str
    args_sha256: str
    args_summary: str
    created_at: float
    expires_at: float
    status: str = "pending"  # pending | approved | denied | expired | consumed
    decided_by: str = ""
    decided_at: Optional[float] = None
    _future: Optional[asyncio.Future[bool]] = field(default=None, repr=False)


@dataclass(frozen=True)
class ApprovalDecisionOutcome:
    handled: bool
    accepted: bool
    approved: Optional[bool]
    code: str
    reason: str
    reply_message: str


ApprovalPromptNotifier = Callable[[ApprovalTicket, InlineKeyboard, str], Awaitable[Any]]


def build_approval_keyboard(code: str) -> InlineKeyboard:
    return InlineKeyboard(
        rows=[
            [
                InlineButton(
                    id=f"allow_{code}",
                    label="批准执行 (仅一次)",
                    visited_label="已批准",
                    data=f"approve:{code}",
                    style=1,
                ),
                InlineButton(
                    id=f"deny_{code}",
                    label="拒绝",
                    visited_label="已拒绝",
                    data=f"deny:{code}",
                    style=0,
                ),
            ]
        ]
    )


def format_approval_prompt(ticket: ApprovalTicket) -> str:
    ttl_min = max(1, int(round((ticket.expires_at - ticket.created_at) / 60.0)))
    return (
        f"🔒 **敏感写操作待确认**\n"
        f"- 工具：`{ticket.tool_name}`\n"
        f"- 参数摘要：{ticket.args_summary}\n"
        f"- 审批码：`{ticket.code}`（有效期 {ttl_min} 分钟）\n"
        f"仅本轮发起人可点击下方按钮，或在群内 @我 发送 `/approve {ticket.code}`（拒绝请发 `/deny {ticket.code}`）。"
    )


class ApprovalMiddleware(BaseMiddleware):
    """pre_tool_call 声明式写操作审批与防绕过门禁。"""

    def __init__(
        self,
        *,
        required_patterns: Sequence[str] = (),
        blocked_bypass_markers: Sequence[str] = (),
        ttl_seconds: int = 300,
        wait_for_decision: bool = True,
        wait_timeout_seconds: Optional[float] = None,
        notifier: Optional[ApprovalPromptNotifier] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._patterns: List[str] = [str(p).strip() for p in required_patterns if str(p).strip()]
        self._blocked_bypass_markers: List[str] = [
            str(m).strip().lower() for m in blocked_bypass_markers if str(m).strip()
        ]
        self.ttl_seconds = max(10, int(ttl_seconds))
        self.wait_for_decision = wait_for_decision
        self.wait_timeout_seconds = (
            float(wait_timeout_seconds) if wait_timeout_seconds is not None else float(self.ttl_seconds)
        )
        self._notifier = notifier
        self._clock = clock
        self._tickets: Dict[str, ApprovalTicket] = {}

    def add_bypass_marker(self, marker: str) -> None:
        cleaned = str(marker or "").strip().lower()
        if cleaned and cleaned not in self._blocked_bypass_markers:
            self._blocked_bypass_markers.append(cleaned)

    def set_notifier(self, notifier: ApprovalPromptNotifier) -> None:
        self._notifier = notifier

    def add_pattern(self, pattern: str) -> None:
        pat = str(pattern or "").strip()
        if pat and pat not in self._patterns:
            self._patterns.append(pat)

    def requires_approval(self, tool_name: str, extra_patterns: Sequence[str] = ()) -> bool:
        tname = str(tool_name or "").strip()
        if not tname:
            return False
        short_name = tname.split("__")[-1] if tname.startswith("mcp__") else tname
        all_patterns = [*self._patterns, *(str(p).strip() for p in extra_patterns if str(p).strip())]
        for pat in all_patterns:
            if fnmatch.fnmatchcase(tname, pat) or (
                "__" not in pat and fnmatch.fnmatchcase(short_name, pat)
            ):
                return True
        return False

    def _cleanup_expired(self, now: float) -> None:
        for ticket in list(self._tickets.values()):
            if ticket.status == "pending" and ticket.expires_at <= now:
                ticket.status = "expired"
                if ticket._future is not None and not ticket._future.done():
                    ticket._future.set_result(False)
            if now - ticket.created_at > max(3600.0, self.ttl_seconds * 4):
                self._tickets.pop(ticket.code, None)

    def _consume_preapproved_ticket(
        self,
        *,
        group_id: str,
        sender_id: str,
        tool_name: str,
        args_sha256: str,
        now: float,
    ) -> Optional[ApprovalTicket]:
        for ticket in self._tickets.values():
            if (
                ticket.status == "approved"
                and ticket.expires_at > now
                and ticket.group_id == group_id
                and ticket.sender_id == sender_id
                and ticket.tool_name == tool_name
                and ticket.args_sha256 == args_sha256
            ):
                ticket.status = "consumed"
                return ticket
        return None

    def get_ticket(self, code: str) -> Optional[ApprovalTicket]:
        return self._tickets.get(str(code or "").strip().upper())

    def cancel_pending_for_group(self, group_id: str) -> int:
        """立即取消指定群/私聊下所有挂起中的审批单（供 /stop 中断活跃任务时使用，避免等待 TTL）。"""
        gid = str(group_id or "").strip()
        if not gid:
            return 0
        cancelled = 0
        for ticket in list(self._tickets.values()):
            if ticket.group_id == gid and ticket.status == "pending":
                ticket.status = "denied"
                if ticket._future is not None and not ticket._future.done():
                    ticket._future.set_result(False)
                cancelled += 1
        return cancelled

    def resolve_decision(
        self,
        *,
        group_id: str,
        sender_id: str,
        code: str,
        approve: bool,
    ) -> ApprovalDecisionOutcome:
        now = self._clock()
        self._cleanup_expired(now)
        norm_code = str(code or "").strip().upper()
        ticket = self._tickets.get(norm_code)
        if ticket is None:
            return ApprovalDecisionOutcome(
                handled=True,
                accepted=False,
                approved=None,
                code=norm_code,
                reason="not_found",
                reply_message=f"⚠️ 未找到审批单 `{norm_code}` 或该请求已失效。",
            )
        if ticket.group_id != str(group_id or "").strip():
            return ApprovalDecisionOutcome(
                handled=True,
                accepted=False,
                approved=None,
                code=norm_code,
                reason="wrong_group",
                reply_message="⚠️ 审批单不属于当前群聊。",
            )
        if ticket.expires_at <= now or ticket.status == "expired":
            ticket.status = "expired"
            return ApprovalDecisionOutcome(
                handled=True,
                accepted=False,
                approved=None,
                code=norm_code,
                reason="expired",
                reply_message=f"⚠️ 审批单 `{norm_code}` 已超时失效，请重新发起请求。",
            )
        if ticket.status != "pending":
            return ApprovalDecisionOutcome(
                handled=True,
                accepted=False,
                approved=None,
                code=norm_code,
                reason="already_decided",
                reply_message=f"ℹ️ 审批单 `{norm_code}` 已处理（状态：{ticket.status}）。",
            )
        if str(sender_id or "").strip() != ticket.sender_id:
            return ApprovalDecisionOutcome(
                handled=True,
                accepted=False,
                approved=None,
                code=norm_code,
                reason="not_initiator",
                reply_message="⚠️ 权限拒绝：只有发起本轮请求的成员可以批准或拒绝该操作。",
            )

        ticket.decided_by = sender_id
        ticket.decided_at = now
        if approve:
            ticket.status = "approved"
            if ticket._future is not None and not ticket._future.done():
                ticket._future.set_result(True)
            return ApprovalDecisionOutcome(
                handled=True,
                accepted=True,
                approved=True,
                code=norm_code,
                reason="approved",
                reply_message=f"✅ 已批准执行 `{ticket.tool_name}`（`{norm_code}`）。",
            )
        else:
            ticket.status = "denied"
            if ticket._future is not None and not ticket._future.done():
                ticket._future.set_result(False)
            return ApprovalDecisionOutcome(
                handled=True,
                accepted=True,
                approved=False,
                code=norm_code,
                reason="denied",
                reply_message=f"🚫 已拒绝执行 `{ticket.tool_name}`（`{norm_code}`）。",
            )

    def resolve_interaction(self, event: InteractionEvent) -> ApprovalDecisionOutcome:
        """处理 QQ INTERACTION_CREATE 按钮点击（data 格式为 approve:APR-XXXX 或 deny:APR-XXXX）。"""
        raw_data = str(event.button_data or "").strip()
        if ":" not in raw_data:
            return ApprovalDecisionOutcome(
                handled=False,
                accepted=False,
                approved=None,
                code="",
                reason="unrecognized_button_data",
                reply_message="",
            )
        action, code = raw_data.split(":", 1)
        act = action.strip().lower()
        if act not in ("approve", "allow", "allow-once", "deny", "reject"):
            return ApprovalDecisionOutcome(
                handled=False,
                accepted=False,
                approved=None,
                code="",
                reason="unrecognized_action",
                reply_message="",
            )
        return self.resolve_decision(
            group_id=event.group_id,
            sender_id=event.sender_id,
            code=code.strip().upper(),
            approve=act in ("approve", "allow", "allow-once"),
        )

    def resolve_text_command(
        self, *, group_id: str, sender_id: str, text: str
    ) -> Optional[ApprovalDecisionOutcome]:
        parsed = parse_approval_command(text)
        if parsed is None:
            return None
        action, code = parsed
        return self.resolve_decision(
            group_id=group_id,
            sender_id=sender_id,
            code=code,
            approve=(action == "approve"),
        )

    async def request_external_approval(
        self,
        turn_context: TurnContext,
        tool_name: str,
        arguments: Any = None,
        summary_override: str = "",
    ) -> bool:
        """供外部 CLI / ACP 后端复用的发起人写操作审批门禁（共享按钮与 /approve APR-XXXXXXXX 绿色通道）。"""
        norm_tool = str(tool_name or "cli_tool").strip() or "cli_tool"
        norm_args = arguments if isinstance(arguments, dict) else ({"input": arguments} if arguments is not None else {})
        now = self._clock()
        self._cleanup_expired(now)
        args_hash = canonical_args_sha256(norm_args)

        preapproved = self._consume_preapproved_ticket(
            group_id=turn_context.group_id,
            sender_id=turn_context.sender_id,
            tool_name=norm_tool,
            args_sha256=args_hash,
            now=now,
        )
        if preapproved is not None:
            return True

        eff_summary = str(summary_override or "").strip()
        if eff_summary:
            if len(eff_summary) > _MAX_SUMMARY_CHARS:
                eff_summary = eff_summary[: _MAX_SUMMARY_CHARS - 3] + "..."
        else:
            eff_summary = summarize_tool_args(norm_args)

        code = f"APR-{secrets.token_hex(4).upper()}"
        loop = asyncio.get_running_loop()
        fut: Optional[asyncio.Future[bool]] = loop.create_future() if self.wait_for_decision else None
        ticket = ApprovalTicket(
            code=code,
            group_id=turn_context.group_id,
            sender_id=turn_context.sender_id,
            origin_message_id=turn_context.origin_message_id,
            tool_name=norm_tool,
            args_sha256=args_hash,
            args_summary=eff_summary,
            created_at=now,
            expires_at=now + float(self.ttl_seconds),
            _future=fut,
        )
        self._tickets[code] = ticket

        prompt_text = format_approval_prompt(ticket)
        keyboard = build_approval_keyboard(code)
        if self._notifier is not None:
            await self._notifier(ticket, keyboard, prompt_text)

        if not self.wait_for_decision or fut is None:
            return False

        try:
            approved = await asyncio.wait_for(
                fut,
                timeout=min(self.wait_timeout_seconds, float(self.ttl_seconds)),
            )
        except asyncio.TimeoutError:
            ticket.status = "expired"
            return False
        except asyncio.CancelledError:
            if ticket.status == "pending":
                ticket.status = "denied"
            raise

        if not approved:
            return False

        ticket.status = "consumed"
        return True

    async def on_tool_call(self, invocation: ToolInvocation, call_next: ToolNext) -> ToolResult:
        tname = invocation.tool_name
        args = invocation.arguments

        # 1. 拦截通过脚本/终端绕过 MCP 审批直连受控外部 API 或读取密钥的行为
        if tname in _EXEC_BYPASS_TOOLS:
            marker = contains_direct_bypass_marker(args, self._blocked_bypass_markers)
            if marker is not None:
                return ToolResult(
                    content=json.dumps(
                        {
                            "error": "direct_access_blocked",
                            "message": (
                                "安全策略拦截：禁止通过工作区脚本或命令直接访问受控外部 API 或宿主密钥。"
                                "请改用受审批门禁保护的 MCP 工具。"
                            ),
                        },
                        ensure_ascii=False,
                    ),
                    is_error=True,
                )

        # 2. 未命中写审批清单的工具（只读工具）直接放行
        if not self.requires_approval(tname, invocation.approval_patterns):
            return await call_next(invocation)

        ctx = invocation.turn_context
        now = self._clock()
        self._cleanup_expired(now)
        args_hash = canonical_args_sha256(args)

        # 3. 若已有同一发起人对完全相同参数的预批准有效票据，直接消费并放行
        preapproved = self._consume_preapproved_ticket(
            group_id=ctx.group_id,
            sender_id=ctx.sender_id,
            tool_name=tname,
            args_sha256=args_hash,
            now=now,
        )
        if preapproved is not None:
            return await call_next(invocation)

        # 4. 生成新审批单并通知群内
        code = f"APR-{secrets.token_hex(4).upper()}"
        loop = asyncio.get_running_loop()
        fut: Optional[asyncio.Future[bool]] = loop.create_future() if self.wait_for_decision else None
        ticket = ApprovalTicket(
            code=code,
            group_id=ctx.group_id,
            sender_id=ctx.sender_id,
            origin_message_id=ctx.origin_message_id,
            tool_name=tname,
            args_sha256=args_hash,
            args_summary=summarize_tool_args(args),
            created_at=now,
            expires_at=now + float(self.ttl_seconds),
            _future=fut,
        )
        self._tickets[code] = ticket

        prompt_text = format_approval_prompt(ticket)
        keyboard = build_approval_keyboard(code)
        if self._notifier is not None:
            await self._notifier(ticket, keyboard, prompt_text)

        if not self.wait_for_decision or fut is None:
            return ToolResult(
                content=json.dumps(
                    {
                        "status": "approval_required",
                        "approval_code": code,
                        "tool_name": tname,
                        "args_summary": ticket.args_summary,
                        "instruction": (
                            f"写操作已挂起等待发起人确认（审批码 {code}）。"
                            "请告知用户点击批准按钮或发送对应 /approve 指令，切勿自行假定已执行。"
                        ),
                    },
                    ensure_ascii=False,
                ),
                is_error=False,
                metadata={"approval_code": code, "approval_pending": True},
            )

        # 5. 异步挂起等待同一发起人点击按钮或发送 /approve
        try:
            approved = await asyncio.wait_for(
                fut,
                timeout=min(self.wait_timeout_seconds, float(self.ttl_seconds)),
            )
        except asyncio.TimeoutError:
            ticket.status = "expired"
            return ToolResult(
                content=json.dumps(
                    {
                        "status": "approval_expired",
                        "approval_code": code,
                        "tool_name": tname,
                        "message": f"写操作 `{tname}` 等待发起人审批超时，未执行。",
                    },
                    ensure_ascii=False,
                ),
                is_error=True,
            )

        if not approved:
            return ToolResult(
                content=json.dumps(
                    {
                        "status": "approval_denied",
                        "approval_code": code,
                        "tool_name": tname,
                        "message": f"发起人已拒绝执行写操作 `{tname}`。",
                    },
                    ensure_ascii=False,
                ),
                is_error=True,
            )

        ticket.status = "consumed"
        return await call_next(invocation)
