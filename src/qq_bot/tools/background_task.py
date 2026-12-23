"""多步只读后台调研子任务管理器（并发硬上限、拒绝同步降级、4 分钟内被动回复优先智能回推）。"""

from __future__ import annotations

import asyncio
import secrets
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional

from qq_bot.types import SendResult, TurnContext

from .registry import ToolDefinition, json_tool_result

ResearchRunnerFn = Callable[[str, TurnContext], Awaitable[str]]
ProactivePushFn = Callable[[str, str], Awaitable[SendResult]]
PassiveReplyFn = Callable[[str, str, str], Awaitable[SendResult]]

PASSIVE_REPLY_WINDOW_SECONDS = 240.0  # 4 分钟内优先走被动 reply_to_msg_id，零消耗主动推送配额
DEFAULT_MAX_CONCURRENT = 2
DEFAULT_HISTORY_RETENTION = 20


class BackgroundPoolFullError(ValueError):
    """后台任务池达到并发硬上限时抛出的拒绝异常（严禁降级为同步阻塞执行）。"""


@dataclass
class BackgroundJobRecord:
    task_id: str
    group_id: str
    requester_id: str
    title: str
    goal: str
    requester_name: str = ""
    origin_message_id: str = ""
    status: str = "running"  # running | completed | failed
    result: str = ""
    error: str = ""
    delivery_mode: str = ""  # passive_reply | proactive_push | quota_exceeded | delivery_failed
    quota_exceeded: bool = False
    created_at: float = 0.0
    finished_at: Optional[float] = None


class BackgroundTaskManager:
    """按群隔离的只读后台调研子任务池：硬并发上限、防递归、智能回推并保留最近 20 条记录。"""

    def __init__(
        self,
        *,
        runner: Optional[ResearchRunnerFn] = None,
        proactive_sender: Optional[ProactivePushFn] = None,
        reply_sender: Optional[PassiveReplyFn] = None,
        max_concurrent: int = DEFAULT_MAX_CONCURRENT,
        max_concurrent_per_group: Optional[int] = None,
        passive_reply_window_seconds: float = PASSIVE_REPLY_WINDOW_SECONDS,
        max_history_per_group: int = DEFAULT_HISTORY_RETENTION,
        timeout_seconds: float = 240.0,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._runner = runner
        self._sender = proactive_sender
        self._reply_sender = reply_sender
        self.max_concurrent = max(1, int(max_concurrent))
        self.max_concurrent_per_group = max(
            1,
            int(
                max_concurrent_per_group
                if max_concurrent_per_group is not None
                else max_concurrent
            ),
        )
        self.passive_reply_window_seconds = max(1.0, float(passive_reply_window_seconds))
        self.max_history_per_group = max(5, int(max_history_per_group))
        self.timeout_seconds = max(5.0, float(timeout_seconds))
        self._clock = clock
        self._records: Dict[str, BackgroundJobRecord] = {}
        self._tasks: Dict[str, asyncio.Task[None]] = {}

    def set_runner(self, runner: ResearchRunnerFn) -> None:
        self._runner = runner

    def set_proactive_sender(
        self,
        sender: ProactivePushFn,
        *,
        reply_sender: Optional[PassiveReplyFn] = None,
    ) -> None:
        self._sender = sender
        self._reply_sender = reply_sender

    def set_reply_sender(self, reply_sender: Optional[PassiveReplyFn]) -> None:
        self._reply_sender = reply_sender

    def total_active_count(self) -> int:
        return sum(1 for rec in self._records.values() if rec.status == "running")

    def active_count(self, group_id: str) -> int:
        return sum(
            1
            for rec in self._records.values()
            if rec.group_id == group_id and rec.status == "running"
        )

    def _prune_history(self, group_id: str) -> None:
        group_recs = [r for r in self._records.values() if r.group_id == group_id]
        if len(group_recs) <= self.max_history_per_group:
            return
        finished = [r for r in group_recs if r.status != "running"]
        finished.sort(key=lambda r: r.created_at)
        overflow = len(group_recs) - self.max_history_per_group
        for victim in finished[:overflow]:
            self._records.pop(victim.task_id, None)
            t = self._tasks.get(victim.task_id)
            if t is not None and t.done():
                self._tasks.pop(victim.task_id, None)

    def start_task(
        self,
        *,
        ctx: TurnContext,
        title: str,
        goal: str,
    ) -> BackgroundJobRecord:
        if self._runner is None:
            raise RuntimeError("Background task runner is not configured")

        grp_active = self.active_count(ctx.group_id)
        if grp_active >= self.max_concurrent_per_group:
            raise BackgroundPoolFullError(
                f"当前群后台任务并发已满（运行中 {grp_active}/{self.max_concurrent_per_group}），拒绝启动且不降级同步执行。"
            )
        tot_active = self.total_active_count()
        if tot_active >= self.max_concurrent:
            raise BackgroundPoolFullError(
                f"全局后台任务池已满（运行中 {tot_active}/{self.max_concurrent}），拒绝启动且不降级同步执行。"
            )

        task_id = f"bg_{secrets.token_hex(4)}"
        record = BackgroundJobRecord(
            task_id=task_id,
            group_id=ctx.group_id,
            requester_id=ctx.sender_id,
            requester_name=ctx.sender_name,
            origin_message_id=ctx.origin_message_id,
            title=str(title or "后台调研任务").strip()[:100],
            goal=str(goal or "").strip(),
            status="running",
            created_at=self._clock(),
        )
        self._records[task_id] = record
        self._prune_history(ctx.group_id)
        self._tasks[task_id] = asyncio.create_task(self._execute(record, ctx))
        return record

    async def _deliver_result(self, record: BackgroundJobRecord, message_text: str) -> None:
        finished_ts = record.finished_at if record.finished_at is not None else self._clock()
        elapsed = max(0.0, finished_ts - record.created_at)

        # 4 分钟内优先走绑定 origin_message_id 的被动回复，不消耗 QQ 主动推送配额
        if (
            self._reply_sender is not None
            and record.origin_message_id
            and elapsed <= self.passive_reply_window_seconds
        ):
            try:
                passive_res = await self._reply_sender(
                    record.group_id,
                    message_text,
                    record.origin_message_id,
                )
                if passive_res.success:
                    record.delivery_mode = "passive_reply"
                    return
            except Exception:
                pass

        if self._sender is not None:
            proactive_res = await self._sender(record.group_id, message_text)
            record.quota_exceeded = bool(proactive_res.quota_exceeded)
            if proactive_res.success:
                record.delivery_mode = "proactive_push"
            elif proactive_res.quota_exceeded:
                record.delivery_mode = "quota_exceeded"
            else:
                record.delivery_mode = "delivery_failed"

    async def _execute(self, record: BackgroundJobRecord, ctx: TurnContext) -> None:
        assert self._runner is not None
        try:
            summary = await asyncio.wait_for(
                self._runner(record.goal, ctx),
                timeout=self.timeout_seconds,
            )
            record.status = "completed"
            record.result = str(summary or "").strip()
            record.finished_at = self._clock()
            if record.result:
                push_text = f"📋 **后台任务完成：{record.title}** (`{record.task_id}`)\n\n{record.result}"
                await self._deliver_result(record, push_text)
        except asyncio.TimeoutError:
            record.status = "failed"
            record.error = f"Timed out after {int(self.timeout_seconds)}s"
            record.finished_at = self._clock()
            await self._deliver_result(
                record,
                f"⚠️ 后台任务 `{record.title}` (`{record.task_id}`) 执行超时已终止。",
            )
        except Exception as exc:
            record.status = "failed"
            record.error = f"{type(exc).__name__}: {exc}"
            record.finished_at = self._clock()
            await self._deliver_result(
                record,
                f"⚠️ 后台任务 `{record.title}` (`{record.task_id}`) 执行失败：{record.error[:200]}",
            )
        finally:
            self._prune_history(record.group_id)

    async def wait_all(self, timeout: float = 10.0) -> None:
        pending = [t for t in self._tasks.values() if not t.done()]
        if pending:
            await asyncio.wait(pending, timeout=timeout)

    def get_record(self, *, group_id: str, task_id: str) -> Optional[BackgroundJobRecord]:
        rec = self._records.get(str(task_id or "").strip())
        if rec is None or rec.group_id != group_id:
            return None
        return rec

    def list_group_records(self, group_id: str) -> List[Dict[str, Any]]:
        items = [r for r in self._records.values() if r.group_id == group_id]
        items.sort(key=lambda x: x.created_at, reverse=True)
        out: List[Dict[str, Any]] = []
        for r in items[: self.max_history_per_group]:
            elapsed: Optional[float] = None
            if r.finished_at is not None:
                elapsed = round(max(0.0, r.finished_at - r.created_at), 1)
            elif r.created_at > 0:
                elapsed = round(max(0.0, self._clock() - r.created_at), 1)
            out.append(
                {
                    "task_id": r.task_id,
                    "title": r.title,
                    "status": r.status,
                    "requester_id": r.requester_id,
                    "origin_message_id": r.origin_message_id,
                    "delivery_mode": r.delivery_mode,
                    "quota_exceeded": r.quota_exceeded,
                    "elapsed_seconds": elapsed,
                    "result_preview": r.result[:300] if r.result else "",
                    "error": r.error,
                }
            )
        return out

    def build_tool(self) -> ToolDefinition:
        def _handler(args: Dict[str, Any], ctx: TurnContext) -> Any:
            action = str(args.get("action") or "start").strip().lower()
            if action == "start":
                goal = str(args.get("goal") or "").strip()
                if not goal:
                    return json_tool_result(
                        {
                            "ok": False,
                            "error": "missing_goal",
                            "message": "goal is required for action='start'",
                        },
                        is_error=True,
                    )
                try:
                    rec = self.start_task(
                        ctx=ctx,
                        title=str(args.get("title") or "后台调研"),
                        goal=goal,
                    )
                    return json_tool_result(
                        {
                            "ok": True,
                            "status": "started",
                            "task_id": rec.task_id,
                            "title": rec.title,
                            "max_concurrent": self.max_concurrent,
                            "next_step": "立即简短告知群友后台任务已启动并结束当前回合，切勿在当前回合轮询等待。",
                        }
                    )
                except BackgroundPoolFullError as exc:
                    return json_tool_result(
                        {
                            "ok": False,
                            "rejected": True,
                            "sync_fallback": False,
                            "error": "concurrency_limit_reached",
                            "active_in_group": self.active_count(ctx.group_id),
                            "active_total": self.total_active_count(),
                            "max_concurrent": self.max_concurrent,
                            "message": str(exc),
                        },
                        is_error=True,
                    )
                except (RuntimeError, ValueError) as exc:
                    return json_tool_result(
                        {"ok": False, "error": "start_failed", "message": str(exc)},
                        is_error=True,
                    )

            if action == "list":
                return json_tool_result({"tasks": self.list_group_records(ctx.group_id)})

            if action == "status":
                tid = str(args.get("task_id") or "").strip()
                rec = self.get_record(group_id=ctx.group_id, task_id=tid)
                if rec is None:
                    return json_tool_result(
                        {"error": "not_found", "message": "Task not found in current group"},
                        is_error=True,
                    )
                return json_tool_result(
                    {
                        "task_id": rec.task_id,
                        "title": rec.title,
                        "status": rec.status,
                        "delivery_mode": rec.delivery_mode,
                        "quota_exceeded": rec.quota_exceeded,
                        "result": rec.result,
                        "error": rec.error,
                    }
                )
            return json_tool_result(
                {"error": "invalid_action", "message": "action must be start, list, or status"},
                is_error=True,
            )

        return ToolDefinition(
            name="background_task",
            description=(
                "启动或查询独立只读后台调研子任务（action=start|list|status）。"
                "适用于耗时较长的多步历史/网页/仓库调研，不阻塞本群正常聊天，完成后自动智能回推群内；"
                "并发池满时返回拒绝提示，切勿在父回合同步重复拉取大任务。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["start", "list", "status"]},
                    "title": {"type": "string", "description": "简短任务标题"},
                    "goal": {"type": "string", "description": "自包含的调研目标、范围与输出要求"},
                    "task_id": {"type": "string"},
                },
                "required": ["action"],
            },
            handler=_handler,
            read_only=False,  # 永久禁止后台子任务递归调用 background_task
        )
