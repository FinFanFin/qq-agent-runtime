"""SQLite 持久化定时任务调度器（once 与标准 5 字段 cron，支持显式 IANA 时区与跨世纪 8 年闰日周期）。"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import sqlite3
import time
import zoneinfo
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone, tzinfo
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Iterator, List, Optional, Set, Union

from qq_bot.types import SendResult, TurnContext

from .registry import ToolDefinition, json_tool_result

logger = logging.getLogger(__name__)

ProactivePushFn = Callable[[str, str], Awaitable[SendResult]]
TimezoneInput = Optional[Union[str, tzinfo]]

# 当无系统 tzdb 且未安装 tzdata（例如精简 Windows 环境）时，为常见无夏令时固定偏移 IANA 时区提供兜底
_FIXED_OFFSET_TZ_FALLBACKS: Dict[str, tzinfo] = {
    "UTC": timezone.utc,
    "Etc/UTC": timezone.utc,
    "Asia/Shanghai": timezone(timedelta(hours=8), name="Asia/Shanghai"),
    "Asia/Chongqing": timezone(timedelta(hours=8), name="Asia/Chongqing"),
    "Asia/Hong_Kong": timezone(timedelta(hours=8), name="Asia/Hong_Kong"),
    "Asia/Taipei": timezone(timedelta(hours=8), name="Asia/Taipei"),
    "Asia/Singapore": timezone(timedelta(hours=8), name="Asia/Singapore"),
    "Asia/Tokyo": timezone(timedelta(hours=9), name="Asia/Tokyo"),
    "Asia/Seoul": timezone(timedelta(hours=9), name="Asia/Seoul"),
}


def resolve_cron_tzinfo(tz: TimezoneInput = None) -> tzinfo:
    """将可选 IANA 时区名或 tzinfo 解析为标准 tzinfo（留空时使用系统本地时区）。"""
    if tz is None:
        local_tz = datetime.now().astimezone().tzinfo
        return local_tz if local_tz is not None else timezone.utc
    if isinstance(tz, tzinfo):
        return tz
    tz_str = str(tz).strip()
    if not tz_str:
        local_tz = datetime.now().astimezone().tzinfo
        return local_tz if local_tz is not None else timezone.utc
    if tz_str.startswith(("/", "\\")) or ".." in tz_str:
        raise ValueError(f"Invalid IANA timezone: {tz_str!r}")
    try:
        return zoneinfo.ZoneInfo(tz_str)
    except (zoneinfo.ZoneInfoNotFoundError, KeyError, ValueError) as exc:
        if tz_str in _FIXED_OFFSET_TZ_FALLBACKS:
            return _FIXED_OFFSET_TZ_FALLBACKS[tz_str]
        if not zoneinfo.available_timezones():
            raise ValueError(
                f"IANA timezone database is unavailable for {tz_str!r}; install 'tzdata' (pip install tzdata)"
            ) from exc
        raise ValueError(f"Invalid IANA timezone: {tz_str!r}") from exc


def _parse_cron_field(expr: str, minimum: int, maximum: int) -> Set[int]:
    raw = expr.strip()
    if not raw:
        raise ValueError("Empty cron field")
    values: Set[int] = set()
    for part in raw.split(","):
        step = 1
        if "/" in part:
            base, step_str = part.split("/", 1)
            step = int(step_str)
            if step <= 0:
                raise ValueError(f"Invalid cron step: {part!r}")
        else:
            base = part

        if base == "*":
            start, end = minimum, maximum
        elif "-" in base:
            s_str, e_str = base.split("-", 1)
            start, end = int(s_str), int(e_str)
        else:
            start = end = int(base)

        # 兼容周日 = 7 归一化为 0
        if maximum == 6:
            if start == 7:
                start = 0
            if end == 7:
                end = 0 if start == 0 else 6

        if start < minimum or end > maximum or start > end:
            raise ValueError(f"Cron range out of bounds [{minimum}..{maximum}]: {part!r}")
        for v in range(start, end + 1, step):
            values.add(v)
    if not values:
        raise ValueError(f"Cron field matched no values: {expr!r}")
    return values


def compute_next_cron_timestamp(
    cron_expr: str,
    after_ts: float,
    *,
    tz: TimezoneInput = None,
) -> float:
    """轻量纯 Python 标准 5 字段 Cron (`min hour dom month dow`) 下次触发时间计算器。"""
    fields = str(cron_expr or "").strip().split()
    if len(fields) != 5:
        raise ValueError("Cron expression must have exactly 5 fields: 'min hour dom month dow'")

    minutes = _parse_cron_field(fields[0], 0, 59)
    hours = _parse_cron_field(fields[1], 0, 23)
    doms = _parse_cron_field(fields[2], 1, 31)
    months = _parse_cron_field(fields[3], 1, 12)
    dows = _parse_cron_field(fields[4], 0, 6)  # 0=Sunday .. 6=Saturday
    dom_wild = fields[2].strip() == "*"
    dow_wild = fields[4].strip() == "*"

    eff_tz = resolve_cron_tzinfo(tz)
    start_epoch = (math.floor(float(after_ts) / 60.0) + 1) * 60
    cursor = datetime.fromtimestamp(start_epoch, tz=eff_tz).replace(second=0, microsecond=0)
    # 覆盖公历跨整百年（如 2096 -> 2104）的最大 8 年闰日（2 月 29 日）间隔
    limit = cursor + timedelta(days=366 * 8 + 2)

    while cursor <= limit:
        if cursor.month not in months:
            if cursor.month == 12:
                cursor = cursor.replace(year=cursor.year + 1, month=1, day=1, hour=0, minute=0)
            else:
                cursor = cursor.replace(month=cursor.month + 1, day=1, hour=0, minute=0)
            continue

        cron_dow = (cursor.weekday() + 1) % 7  # Python Monday=0 -> Cron Sunday=0, Monday=1..Saturday=6
        if not dom_wild and not dow_wild:
            day_ok = (cursor.day in doms) or (cron_dow in dows)
        else:
            day_ok = (cursor.day in doms) and (cron_dow in dows)

        if not day_ok:
            cursor = (cursor + timedelta(days=1)).replace(hour=0, minute=0)
            continue
        if cursor.hour not in hours:
            cursor = (cursor + timedelta(hours=1)).replace(minute=0)
            continue
        if cursor.minute not in minutes:
            cursor += timedelta(minutes=1)
            continue
        return cursor.timestamp()

    raise ValueError(f"Cron expression {cron_expr!r} produces no occurrence within 8 years")


def parse_once_timestamp(
    spec: str,
    *,
    now: float,
    tz: TimezoneInput = None,
) -> float:
    raw = str(spec or "").strip()
    if not raw:
        raise ValueError("schedule value is required for kind='once'")
    if raw.startswith("+") or raw.isdigit():
        offset = float(raw.lstrip("+"))
        if offset <= 0:
            raise ValueError("Relative seconds for once job must be positive")
        return now + offset
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=resolve_cron_tzinfo(tz))
    ts = dt.timestamp()
    if ts <= now:
        raise ValueError("Scheduled once timestamp must be in the future")
    return ts


def _iso_local(
    ts: Optional[float],
    *,
    tz: TimezoneInput = None,
) -> Optional[str]:
    if ts is None:
        return None
    eff_tz = resolve_cron_tzinfo(tz)
    return datetime.fromtimestamp(float(ts), tz=eff_tz).isoformat(timespec="seconds")


class CronScheduler:
    """独立于主账本的 SQLite (`cron.sqlite3`) 群定时提醒与周期推送调度器。"""

    def __init__(
        self,
        db_path: str | Path,
        *,
        proactive_sender: Optional[ProactivePushFn] = None,
        poll_interval_seconds: float = 15.0,
        clock: Callable[[], float] = time.time,
        timezone: TimezoneInput = None,
    ) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self._sender = proactive_sender
        self.poll_interval_seconds = max(1.0, float(poll_interval_seconds))
        self._clock = clock
        self._tz = resolve_cron_tzinfo(timezone)
        self.timezone_name = str(timezone).strip() if isinstance(timezone, str) else ""
        self._ticker_task: Optional[asyncio.Task[None]] = None
        self._stopping = False
        self._ensure_schema()

    def set_proactive_sender(self, sender: ProactivePushFn) -> None:
        self._sender = sender

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        self.db_path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _ensure_schema(self) -> None:
        with self._connection() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS cron_jobs (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    group_id        TEXT NOT NULL,
                    creator_id      TEXT NOT NULL,
                    name            TEXT NOT NULL,
                    kind            TEXT NOT NULL CHECK(kind IN ('once', 'cron')),
                    schedule_expr   TEXT NOT NULL,
                    message         TEXT NOT NULL,
                    enabled         INTEGER NOT NULL DEFAULT 1,
                    next_run_at     REAL,
                    last_run_at     REAL,
                    created_at      REAL NOT NULL,
                    updated_at      REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_cron_jobs_due
                    ON cron_jobs(enabled, next_run_at);
                CREATE INDEX IF NOT EXISTS idx_cron_jobs_group
                    ON cron_jobs(group_id, id);

                CREATE TABLE IF NOT EXISTS cron_runs (
                    id              INTEGER PRIMARY KEY AUTOINCREMENT,
                    job_id          INTEGER NOT NULL
                                        REFERENCES cron_jobs(id) ON DELETE CASCADE,
                    group_id        TEXT NOT NULL,
                    started_at      REAL NOT NULL,
                    finished_at     REAL NOT NULL,
                    status          TEXT NOT NULL CHECK(status IN ('succeeded', 'failed', 'quota_exceeded')),
                    output          TEXT,
                    error           TEXT
                );
                """
            )
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def create_job(
        self,
        *,
        group_id: str,
        creator_id: str,
        name: str,
        kind: str,
        schedule_expr: str,
        message: str,
    ) -> Dict[str, Any]:
        gid = str(group_id or "").strip()
        cid = str(creator_id or "").strip() or "unknown"
        jname = str(name or "").strip()[:120] or "定时提醒"
        jkind = str(kind or "").strip().lower()
        msg = str(message or "").strip()
        if not gid or not msg:
            raise ValueError("group_id and non-empty message are required")
        if jkind not in ("once", "cron"):
            raise ValueError("kind must be 'once' or 'cron'")

        now = self._clock()
        if jkind == "once":
            next_ts = parse_once_timestamp(schedule_expr, now=now, tz=self._tz)
        else:
            next_ts = compute_next_cron_timestamp(schedule_expr, after_ts=now, tz=self._tz)

        with self._connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO cron_jobs (
                    group_id, creator_id, name, kind, schedule_expr,
                    message, enabled, next_run_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                """,
                (gid, cid, jname, jkind, str(schedule_expr).strip(), msg, next_ts, now, now),
            )
            job_id = int(cur.lastrowid)
        return {
            "job_id": job_id,
            "group_id": gid,
            "name": jname,
            "kind": jkind,
            "schedule": str(schedule_expr).strip(),
            "message": msg,
            "enabled": True,
            "next_run_at": _iso_local(next_ts, tz=self._tz),
        }

    def list_jobs(self, *, group_id: str) -> List[Dict[str, Any]]:
        gid = str(group_id or "").strip()
        with self._connection() as conn:
            rows = conn.execute(
                """
                SELECT id, group_id, creator_id, name, kind, schedule_expr,
                       message, enabled, next_run_at, last_run_at
                FROM cron_jobs
                WHERE group_id = ?
                ORDER BY id ASC
                """,
                (gid,),
            ).fetchall()
        return [
            {
                "job_id": int(r["id"]),
                "name": str(r["name"]),
                "kind": str(r["kind"]),
                "schedule": str(r["schedule_expr"]),
                "message": str(r["message"]),
                "enabled": bool(r["enabled"]),
                "next_run_at": _iso_local(r["next_run_at"], tz=self._tz),
                "last_run_at": _iso_local(r["last_run_at"], tz=self._tz),
            }
            for r in rows
        ]

    def delete_job(self, *, group_id: str, job_id: int) -> bool:
        gid = str(group_id or "").strip()
        with self._connection() as conn:
            cur = conn.execute(
                "DELETE FROM cron_jobs WHERE id = ? AND group_id = ?",
                (int(job_id), gid),
            )
            return cur.rowcount == 1

    def toggle_job(
        self,
        *,
        group_id: str,
        job_id: int,
        enabled: Optional[bool] = None,
    ) -> Dict[str, Any]:
        gid = str(group_id or "").strip()
        now = self._clock()
        with self._connection() as conn:
            row = conn.execute(
                "SELECT * FROM cron_jobs WHERE id = ? AND group_id = ?",
                (int(job_id), gid),
            ).fetchone()
            if row is None:
                raise KeyError(f"Cron job #{job_id} not found in current group")

            new_enabled = (not bool(row["enabled"])) if enabled is None else bool(enabled)
            next_ts = row["next_run_at"]
            if new_enabled:
                if str(row["kind"]) == "cron":
                    next_ts = compute_next_cron_timestamp(
                        str(row["schedule_expr"]),
                        after_ts=now,
                        tz=self._tz,
                    )
                elif next_ts is None or float(next_ts) <= now:
                    raise ValueError("Cannot re-enable a past one-shot job; create a new job instead")
            conn.execute(
                """
                UPDATE cron_jobs
                SET enabled = ?, next_run_at = ?, updated_at = ?
                WHERE id = ? AND group_id = ?
                """,
                (1 if new_enabled else 0, next_ts, now, int(job_id), gid),
            )
        return {
            "job_id": int(job_id),
            "enabled": new_enabled,
            "next_run_at": _iso_local(next_ts, tz=self._tz) if new_enabled else None,
        }

    async def tick_once(self, *, now: Optional[float] = None) -> int:
        """扫描并执行全部到期任务（支持在单测中传入精确时间戳离线驱动）。"""
        ts = self._clock() if now is None else float(now)
        with self._connection() as conn:
            due_rows = conn.execute(
                """
                SELECT * FROM cron_jobs
                WHERE enabled = 1 AND next_run_at IS NOT NULL AND next_run_at <= ?
                ORDER BY next_run_at ASC, id ASC
                """,
                (ts,),
            ).fetchall()

        executed = 0
        for job in due_rows:
            job_id = int(job["id"])
            gid = str(job["group_id"])
            jname = str(job["name"])
            jkind = str(job["kind"])
            msg = f"⏰ **{jname}**\n{job['message']}"
            started = self._clock() if now is None else float(now)

            run_status = "succeeded"
            err_text = ""
            out_mid = ""
            if self._sender is not None:
                try:
                    res = await self._sender(gid, msg)
                    if res.success:
                        out_mid = res.message_id
                    elif res.quota_exceeded:
                        run_status = "quota_exceeded"
                        err_text = res.error or "proactive_quota_exceeded"
                    else:
                        run_status = "failed"
                        err_text = res.error or "send_failed"
                except Exception as exc:
                    run_status = "failed"
                    err_text = f"{type(exc).__name__}: {exc}"

            finished = self._clock() if now is None else float(now)
            next_run: Optional[float] = None
            still_enabled = 0
            if jkind == "cron":
                try:
                    next_run = compute_next_cron_timestamp(
                        str(job["schedule_expr"]),
                        after_ts=ts,
                        tz=self._tz,
                    )
                    still_enabled = 1
                except Exception as exc:
                    err_text = err_text or str(exc)

            with self._connection() as conn:
                conn.execute(
                    """
                    UPDATE cron_jobs
                    SET enabled = ?, next_run_at = ?, last_run_at = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (still_enabled, next_run, ts, finished, job_id),
                )
                conn.execute(
                    """
                    INSERT INTO cron_runs (
                        job_id, group_id, started_at, finished_at, status, output, error
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (job_id, gid, started, finished, run_status, out_mid or None, err_text or None),
                )
            executed += 1

        return executed

    def start(self) -> None:
        if self._ticker_task is not None and not self._ticker_task.done():
            return
        self._stopping = False
        self._ticker_task = asyncio.create_task(self._run_loop())

    async def stop(self) -> None:
        self._stopping = True
        if self._ticker_task is not None:
            self._ticker_task.cancel()
            try:
                await self._ticker_task
            except asyncio.CancelledError:
                pass
            self._ticker_task = None

    async def _run_loop(self) -> None:
        while not self._stopping:
            try:
                await self.tick_once()
            except Exception as exc:
                logger.warning("CronScheduler tick error (%s): %s", type(exc).__name__, exc)
            await asyncio.sleep(self.poll_interval_seconds)

    def build_tool(self) -> ToolDefinition:
        def _handler(args: Dict[str, Any], ctx: TurnContext) -> Any:
            action = str(args.get("action") or "").strip().lower()
            try:
                if action == "create":
                    created = self.create_job(
                        group_id=ctx.group_id,
                        creator_id=ctx.sender_id,
                        name=str(args.get("name") or "群定时任务"),
                        kind=str(args.get("kind") or "once"),
                        schedule_expr=str(args.get("schedule") or ""),
                        message=str(args.get("message") or ""),
                    )
                    return json_tool_result({"action": "create", "job": created})
                if action == "list":
                    return json_tool_result(
                        {"action": "list", "jobs": self.list_jobs(group_id=ctx.group_id)}
                    )
                if action == "delete":
                    if args.get("job_id") is None:
                        return json_tool_result(
                            {"error": "missing_job_id", "message": "job_id is required"},
                            is_error=True,
                        )
                    ok = self.delete_job(group_id=ctx.group_id, job_id=int(args["job_id"]))
                    if not ok:
                        return json_tool_result(
                            {
                                "error": "not_found",
                                "message": "Job not found in current group (cross-group access denied)",
                            },
                            is_error=True,
                        )
                    return json_tool_result(
                        {"action": "delete", "deleted": True, "job_id": int(args["job_id"])}
                    )
                if action == "toggle":
                    if args.get("job_id") is None:
                        return json_tool_result(
                            {"error": "missing_job_id", "message": "job_id is required"},
                            is_error=True,
                        )
                    en = args.get("enabled")
                    res = self.toggle_job(
                        group_id=ctx.group_id,
                        job_id=int(args["job_id"]),
                        enabled=bool(en) if en is not None else None,
                    )
                    return json_tool_result({"action": "toggle", **res})
                return json_tool_result(
                    {"error": "invalid_action", "message": "action must be create, list, delete, or toggle"},
                    is_error=True,
                )
            except (KeyError, ValueError) as exc:
                return json_tool_result({"error": "cron_error", "message": str(exc)}, is_error=True)

        return ToolDefinition(
            name="cron_manage",
            description=(
                "管理当前 QQ 群专属的定时推送任务（action=create|list|delete|toggle，与其他群严格隔离）。"
                "支持 kind='once'（+秒数 如 '+300' 或 ISO 时间）与 kind='cron'（标准 5 字段 '分 时 日 月 周'）。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["create", "list", "delete", "toggle"]},
                    "name": {"type": "string"},
                    "kind": {"type": "string", "enum": ["once", "cron"]},
                    "schedule": {
                        "type": "string",
                        "description": "如 '+600'、'2027-01-01T09:00:00+08:00' 或 '0 9 * * 1-5'",
                    },
                    "message": {"type": "string", "description": "到期推送到群内的文本内容"},
                    "job_id": {"type": "integer", "minimum": 1},
                    "enabled": {"type": "boolean"},
                },
                "required": ["action"],
            },
            handler=_handler,
            read_only=False,
        )
