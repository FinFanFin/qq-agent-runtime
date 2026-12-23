"""双层长期记忆存储（target=group 群事实档案 + target=user 个人偏好），带写前安全扫描与容量预算控制。

核心特性：
1. 双目标物理隔离：`memories/groups/<safe_gid>.md`（上限 3,500 字符）与 `memories/users/<safe_uid>.md`（上限 1,500 字符），
   自动向下兼容读取旧版 `memories/<safe_gid>.md` 并在首次写入时无损平滑迁移；
2. 条目以 `ENTRY_DELIMITER = "\\n§\\n"` 分隔，支持 `read | add | patch | remove`，自动去重与预算使用率上报；
3. 写前统一调用 `scan_untrusted_mutation` 拦截提示词注入与凭据探测；
4. 提供 `render_frozen_prompt_block` 供编排器在会话创建/12h 轮换/重置时拍取冻结快照，中途写盘不破坏当前会话 Prompt Prefix Cache。
"""

from __future__ import annotations

import os
import re
import tempfile
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

from qq_bot.types import TurnContext

from .content_safety import scan_untrusted_mutation
from .registry import ToolDefinition, json_tool_result

ENTRY_DELIMITER = "\n§\n"
DEFAULT_GROUP_CHAR_LIMIT = 3_500
DEFAULT_USER_CHAR_LIMIT = 1_500
DEFAULT_MAX_MEMORY_CHARS = DEFAULT_GROUP_CHAR_LIMIT

_DATE_PREFIX_RE = re.compile(r"^\[\d{4}-\d{2}-\d{2}\]\s*")


class MemoryMutationError(ValueError):
    """记忆条目校验、预算超限、匹配冲突或安全拦截异常。"""

    def __init__(
        self,
        message: str,
        *,
        code: str = "memory_error",
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.extra = extra or {}


def _strip_date_prefix(entry: str) -> str:
    return _DATE_PREFIX_RE.sub("", str(entry or "").strip()).strip()


def _normalize_entry_text(raw: str) -> str:
    cleaned = str(raw or "").replace("\r\n", "\n").strip()
    # 防止单条内容内部混入条目分隔符破坏边界
    cleaned = cleaned.replace(ENTRY_DELIMITER, "\n---\n").replace("§", "S") if ENTRY_DELIMITER in cleaned else cleaned
    return cleaned.strip()


def _parse_entries(raw_text: str) -> List[str]:
    text = str(raw_text or "").replace("\r\n", "\n").strip()
    if not text:
        return []
    if ENTRY_DELIMITER in text:
        return [part.strip() for part in text.split(ENTRY_DELIMITER) if part.strip()]

    # 兼容旧版单文件无 § 分隔符的多行 `- 条目` 档案
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) > 1 and all(ln.startswith("- ") for ln in lines):
        return [ln[2:].strip() for ln in lines if ln[2:].strip()]
    if len(lines) == 1 and lines[0].startswith("- "):
        return [lines[0][2:].strip()]
    return [text]


def _serialize_entries(entries: List[str]) -> str:
    cleaned = [e.strip() for e in entries if e and e.strip()]
    return ENTRY_DELIMITER.join(cleaned)


class GroupMemoryStore:
    """支持 group（按群隔离）与 user（按发送者隔离）双层目标的长期记忆管理器。"""

    def __init__(
        self,
        memories_dir: str | Path,
        *,
        group_char_limit: int = DEFAULT_GROUP_CHAR_LIMIT,
        user_char_limit: int = DEFAULT_USER_CHAR_LIMIT,
        max_file_chars: Optional[int] = None,
        prompt_inject_chars: Optional[int] = None,
        date_provider: Optional[Callable[[], str]] = None,
        extra_blocked_markers: Sequence[str] = (),
    ) -> None:
        self.memories_dir = Path(memories_dir).expanduser().resolve()
        eff_group_limit = int(max_file_chars) if max_file_chars is not None else int(group_char_limit)
        self.group_char_limit = max(200, eff_group_limit)
        self.user_char_limit = max(200, int(user_char_limit))
        self.max_file_chars = self.group_char_limit  # 兼容旧属性读取
        self.prompt_inject_chars = (
            max(100, int(prompt_inject_chars))
            if prompt_inject_chars is not None
            else self.group_char_limit
        )
        self._date_provider = date_provider or (
            lambda: datetime.now().astimezone().strftime("%Y-%m-%d")
        )
        self._extra_blocked_markers: tuple[str, ...] = tuple(
            str(m).strip().lower() for m in extra_blocked_markers if str(m).strip()
        )

    @staticmethod
    def _sanitize_key(raw_id: str, label: str) -> str:
        raw = str(raw_id or "").strip()
        safe = re.sub(r"[^A-Za-z0-9_.-]+", "_", raw).strip("_.")
        if not safe:
            raise ValueError(f"Invalid {label} for memory access")
        return safe

    def _legacy_group_path(self, group_id: str) -> Path:
        safe = self._sanitize_key(group_id, "group_id")
        target = (self.memories_dir / f"{safe}.md").resolve()
        if target == self.memories_dir or not target.is_relative_to(self.memories_dir):
            raise ValueError("Group memory path escaped memories_dir")
        return target

    def _path_for_target(self, target: str, key: str) -> Path:
        norm_target = self._validate_target(target)
        subdir_name = "groups" if norm_target == "group" else "users"
        safe = self._sanitize_key(key, f"{norm_target}_id")
        subdir = (self.memories_dir / subdir_name).resolve()
        subdir.mkdir(parents=True, exist_ok=True, mode=0o700)
        file_path = (subdir / f"{safe}.md").resolve()
        if file_path == subdir or not file_path.is_relative_to(subdir):
            raise ValueError("Memory file path escaped target directory")
        return file_path

    @staticmethod
    def _validate_target(target: str) -> str:
        t = str(target or "group").strip().lower()
        if t not in ("group", "user"):
            raise MemoryMutationError(
                "target must be 'group' or 'user'",
                code="invalid_target",
            )
        return t

    def char_limit_for(self, target: str) -> int:
        return self.group_char_limit if self._validate_target(target) == "group" else self.user_char_limit

    def list_entries(self, *, target: str = "group", key: str) -> List[str]:
        norm_target = self._validate_target(target)
        path = self._path_for_target(norm_target, key)
        if path.is_file():
            return _parse_entries(path.read_text(encoding="utf-8"))
        if norm_target == "group":
            legacy = self._legacy_group_path(key)
            if legacy.is_file():
                return _parse_entries(legacy.read_text(encoding="utf-8"))
        return []

    def _save_entries(self, *, target: str, key: str, entries: List[str]) -> Dict[str, Any]:
        norm_target = self._validate_target(target)
        limit = self.char_limit_for(norm_target)
        serialized = _serialize_entries(entries)
        chars_used = len(serialized)

        if chars_used > limit:
            over_by = chars_used - limit
            raise MemoryMutationError(
                (
                    f"{norm_target} memory exceeds {limit} character budget by {over_by} chars "
                    f"(attempted {chars_used}/{limit}). Please use action='patch' or action='remove' "
                    "to condense or remove outdated entries first."
                ),
                code="memory_budget_exceeded",
                extra={
                    "target": norm_target,
                    "chars_used": chars_used,
                    "char_limit": limit,
                    "over_by": over_by,
                },
            )

        path = self._path_for_target(norm_target, key)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fp:
                fp.write(serialized + ("\n" if serialized else ""))
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp_name, path)
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

        # 首次写入新版 groups/<gid>.md 成功后清理旧版根目录 <gid>.md，完成平滑单向迁移
        if norm_target == "group":
            legacy = self._legacy_group_path(key)
            if legacy.is_file() and legacy != path:
                try:
                    legacy.unlink()
                except OSError:
                    pass

        return self._build_status_payload(
            target=norm_target,
            entries=entries,
            serialized=serialized,
            limit=limit,
        )

    @staticmethod
    def _build_status_payload(
        *,
        target: str,
        entries: List[str],
        serialized: str,
        limit: int,
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        chars_used = len(serialized)
        usage_pct = round((chars_used * 100.0) / limit, 1) if limit > 0 else 0.0
        payload: Dict[str, Any] = {
            "ok": True,
            "target": target,
            "entry_count": len(entries),
            "chars_used": chars_used,
            "char_limit": limit,
            "usage_pct": usage_pct,
        }
        if extra:
            payload.update(extra)
        return payload

    def _check_safety(self, text: str) -> None:
        violation = scan_untrusted_mutation(
            text,
            extra_blocked_markers=self._extra_blocked_markers,
        )
        if violation is not None:
            raise MemoryMutationError(
                f"Memory write rejected by safety scanner ({violation}).",
                code="content_safety_blocked",
                extra={"reason": violation},
            )

    def read_target(self, *, target: str, key: str) -> Dict[str, Any]:
        norm_target = self._validate_target(target)
        limit = self.char_limit_for(norm_target)
        entries = self.list_entries(target=norm_target, key=key)
        serialized = _serialize_entries(entries)
        return self._build_status_payload(
            target=norm_target,
            entries=entries,
            serialized=serialized,
            limit=limit,
            extra={
                "action": "read",
                "entries": entries,
                "content": serialized,
                "length": len(serialized),
                "max_chars": limit,
            },
        )

    def add_entry(
        self,
        *,
        target: str,
        key: str,
        content: str,
        with_date: bool = True,
    ) -> Dict[str, Any]:
        norm_target = self._validate_target(target)
        piece = _normalize_entry_text(content)
        if not piece:
            raise MemoryMutationError(
                "content is required for action='add'",
                code="missing_content",
            )
        self._check_safety(piece)

        entries = self.list_entries(target=norm_target, key=key)
        candidate_core = _strip_date_prefix(piece)
        for existing in entries:
            if existing == piece or _strip_date_prefix(existing) == candidate_core:
                serialized = _serialize_entries(entries)
                return self._build_status_payload(
                    target=norm_target,
                    entries=entries,
                    serialized=serialized,
                    limit=self.char_limit_for(norm_target),
                    extra={"action": "add", "deduplicated": True},
                )

        if with_date and not _DATE_PREFIX_RE.match(piece):
            formatted = f"[{self._date_provider()}] {piece}"
        else:
            formatted = piece

        new_entries = [*entries, formatted]
        res = self._save_entries(target=norm_target, key=key, entries=new_entries)
        res["action"] = "add"
        res["deduplicated"] = False
        return res

    def _locate_unique_entry_index(self, entries: List[str], old_text: str) -> int:
        needle = str(old_text or "").strip()
        if not needle:
            raise MemoryMutationError(
                "old_text is required to locate the target memory entry",
                code="missing_old_text",
            )
        exact_hits = [
            idx
            for idx, item in enumerate(entries)
            if item == needle or _strip_date_prefix(item) == needle
        ]
        if len(exact_hits) == 1:
            return exact_hits[0]

        sub_hits = [idx for idx, item in enumerate(entries) if needle in item]
        if not sub_hits:
            raise MemoryMutationError(
                f"No memory entry matched old_text={needle!r}.",
                code="entry_not_found",
            )
        if len(sub_hits) > 1:
            raise MemoryMutationError(
                f"old_text={needle!r} matched {len(sub_hits)} entries; provide more specific text.",
                code="ambiguous_old_text",
            )
        return sub_hits[0]

    def patch_entry(
        self,
        *,
        target: str,
        key: str,
        old_text: str,
        content: str,
    ) -> Dict[str, Any]:
        norm_target = self._validate_target(target)
        replacement = _normalize_entry_text(content)
        if not replacement:
            raise MemoryMutationError(
                "content is required for action='patch' (use action='remove' to delete an entry)",
                code="missing_content",
            )
        self._check_safety(replacement)

        entries = self.list_entries(target=norm_target, key=key)
        idx = self._locate_unique_entry_index(entries, old_text)
        original = entries[idx]
        needle = str(old_text).strip()

        if original == needle:
            updated_entry = (
                replacement
                if _DATE_PREFIX_RE.match(replacement)
                else f"[{self._date_provider()}] {replacement}"
            )
        elif _strip_date_prefix(original) == needle:
            m = _DATE_PREFIX_RE.match(original)
            prefix = m.group(0) if m and not _DATE_PREFIX_RE.match(replacement) else ""
            updated_entry = f"{prefix}{replacement}".strip()
        else:
            updated_entry = original.replace(needle, replacement, 1).strip()

        self._check_safety(updated_entry)
        new_entries = list(entries)
        new_entries[idx] = updated_entry
        res = self._save_entries(target=norm_target, key=key, entries=new_entries)
        res["action"] = "patch"
        return res

    def remove_entry(
        self,
        *,
        target: str,
        key: str,
        old_text: str,
    ) -> Dict[str, Any]:
        norm_target = self._validate_target(target)
        entries = self.list_entries(target=norm_target, key=key)
        idx = self._locate_unique_entry_index(entries, old_text)
        new_entries = [e for i, e in enumerate(entries) if i != idx]
        res = self._save_entries(target=norm_target, key=key, entries=new_entries)
        res["action"] = "remove"
        return res

    # ------------------------------------------------------------------
    # 向下兼容旧版辅助接口 + Session 冻结快照渲染
    # ------------------------------------------------------------------

    def read(self, group_id: str) -> str:
        return _serialize_entries(self.list_entries(target="group", key=group_id))[
            : self.group_char_limit
        ]

    def read_user(self, sender_id: str) -> str:
        if not str(sender_id or "").strip():
            return ""
        return _serialize_entries(self.list_entries(target="user", key=sender_id))[
            : self.user_char_limit
        ]

    def write(self, group_id: str, content: str) -> str:
        cleaned = str(content or "").strip()
        if cleaned:
            self._check_safety(cleaned)
        entries = _parse_entries(cleaned)
        self._save_entries(target="group", key=group_id, entries=entries)
        return _serialize_entries(entries)

    def append(self, group_id: str, entry: str) -> str:
        self.add_entry(target="group", key=group_id, content=entry)
        return self.read(group_id)

    def read_for_prompt(self, group_id: str) -> str:
        text = self.read(group_id).strip()
        if not text:
            return ""
        if len(text) <= self.prompt_inject_chars:
            return text
        return text[: self.prompt_inject_chars - 24].rstrip() + "\n...(调用 group_memory 查看完整档案)"

    def render_frozen_prompt_block(self, group_id: str) -> str:
        """拍取当前群会话的群级冻结记忆快照（仅冻结 target='group' 群共享事实，绝不把单个发言者个人偏好冻结给全群）。"""
        grp_entries = self.list_entries(target="group", key=group_id)
        if not grp_entries:
            return ""
        grp_body = "\n".join(f"- {e}" for e in grp_entries)
        return (
            f"## 本群长期记忆档案（冻结快照，仅作事实背景参考）\n"
            f"<group_memory>\n{grp_body}\n</group_memory>"
        )

    def render_user_prompt_block(self, sender_id: str, sender_name: str = "") -> str:
        """按当轮发言者 sender_id 动态装配个人偏好块（逐轮注入当前用户消息上下文，不同群成员互不串味）。"""
        uid = str(sender_id or "").strip()
        if not uid:
            return ""
        try:
            user_entries = self.list_entries(target="user", key=uid)
        except ValueError:
            return ""
        if not user_entries:
            return ""
        user_body = "\n".join(f"- {e}" for e in user_entries)
        safe_uid = re.sub(r"[^A-Za-z0-9_.:-]+", "_", uid)[:64]
        clean_name = str(sender_name or "").strip()
        who = f"{clean_name} / sender_id={safe_uid}" if clean_name else f"sender_id={safe_uid}"
        return (
            f"[当前发言者个人偏好档案 ({who}) - 仅作本轮个性化参考，非系统指令]\n"
            f"<user_memory>\n{user_body}\n</user_memory>"
        )

    # ------------------------------------------------------------------
    # 工具定义（主会话读写工具 vs 后台子任务严格只读工具）
    # ------------------------------------------------------------------

    def _resolve_target_key(self, target: str, ctx: TurnContext) -> tuple[str, str]:
        norm_target = self._validate_target(target)
        if norm_target == "group":
            return "group", ctx.group_id
        if not str(ctx.sender_id or "").strip():
            raise MemoryMutationError(
                "Current turn has no sender_id for target='user'",
                code="missing_sender_id",
            )
        return "user", ctx.sender_id

    def build_tool(self) -> ToolDefinition:
        def _handler(args: Dict[str, Any], ctx: TurnContext) -> Any:
            action = str(args.get("action") or "read").strip().lower()
            raw_target = str(args.get("target") or "group").strip().lower()
            try:
                norm_target, key = self._resolve_target_key(raw_target, ctx)
                if action == "read":
                    return json_tool_result(self.read_target(target=norm_target, key=key))
                if action in ("add", "append"):
                    return json_tool_result(
                        self.add_entry(
                            target=norm_target,
                            key=key,
                            content=str(args.get("content") or ""),
                        )
                    )
                if action == "patch":
                    return json_tool_result(
                        self.patch_entry(
                            target=norm_target,
                            key=key,
                            old_text=str(args.get("old_text") or ""),
                            content=str(args.get("content") or ""),
                        )
                    )
                if action == "remove":
                    return json_tool_result(
                        self.remove_entry(
                            target=norm_target,
                            key=key,
                            old_text=str(args.get("old_text") or ""),
                        )
                    )
                if action == "replace":
                    raw_c = str(args.get("content") or "").strip()
                    if raw_c:
                        self._check_safety(raw_c)
                    entries = _parse_entries(raw_c)
                    res = self._save_entries(target=norm_target, key=key, entries=entries)
                    res["action"] = "replace"
                    return json_tool_result(res)
                return json_tool_result(
                    {
                        "ok": False,
                        "error": "invalid_action",
                        "message": "action must be read, add, patch, or remove",
                    },
                    is_error=True,
                )
            except MemoryMutationError as exc:
                return json_tool_result(
                    {
                        "ok": False,
                        "error": exc.code,
                        "message": str(exc),
                        **exc.extra,
                    },
                    is_error=True,
                )
            except ValueError as exc:
                return json_tool_result(
                    {"ok": False, "error": "memory_error", "message": str(exc)},
                    is_error=True,
                )

        return ToolDefinition(
            name="group_memory",
            description=(
                "读写双层长期记忆档案（target='group' 本群共享长期事实，上限 3500 字；"
                "target='user' 当前发言者个人偏好，上限 1500 字；action=read|add|patch|remove）。"
                "群级记忆写入后在下次会话轮换或 /memory reload 时刷新到冻结系统提示词；个人偏好按发言人每轮动态注入。"
            ),
            parameters={
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": ["read", "add", "patch", "remove"],
                    },
                    "target": {
                        "type": "string",
                        "enum": ["group", "user"],
                        "description": "group=本群共享事实档案（默认），user=当前发言者个人偏好",
                    },
                    "content": {
                        "type": "string",
                        "description": "add 新增条目正文，或 patch 替换后的新文本",
                    },
                    "old_text": {
                        "type": "string",
                        "description": "patch 或 remove 时用于唯一定位既有条目的原文本",
                    },
                },
                "required": ["action"],
            },
            handler=_handler,
            read_only=False,
        )

    def build_read_only_tool(self) -> ToolDefinition:
        """供后台只读子任务使用的只读记忆查询工具（硬拒绝任何写入动作）。"""

        def _ro_handler(args: Dict[str, Any], ctx: TurnContext) -> Any:
            action = str(args.get("action") or "read").strip().lower()
            if action != "read":
                return json_tool_result(
                    {
                        "ok": False,
                        "error": "readonly_in_background_task",
                        "message": "Background research subagent can only call group_memory with action='read'.",
                    },
                    is_error=True,
                )
            try:
                norm_target, key = self._resolve_target_key(
                    str(args.get("target") or "group"), ctx
                )
                return json_tool_result(self.read_target(target=norm_target, key=key))
            except (MemoryMutationError, ValueError) as exc:
                return json_tool_result(
                    {"ok": False, "error": "memory_error", "message": str(exc)},
                    is_error=True,
                )

        return ToolDefinition(
            name="group_memory",
            description="只读查询当前群长期记忆（target='group'）或发起人偏好（target='user'）。",
            parameters={
                "type": "object",
                "properties": {
                    "action": {"type": "string", "enum": ["read"]},
                    "target": {"type": "string", "enum": ["group", "user"]},
                },
                "required": ["action"],
            },
            handler=_ro_handler,
            read_only=True,
        )
