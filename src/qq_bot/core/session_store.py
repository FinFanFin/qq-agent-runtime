"""内置 LLM 引擎短期会话状态、12h 交接提取与隐私安全原子落盘存储（SessionPersistenceStore）。

严格遵守隐私与防膨胀红线：
1. 原子写盘：`0600` 临时文件 + `fsync` + `os.replace` 写入 `data_dir / "builtin_sessions.json"`；
2. 防磁盘膨胀：落盘前自动剥离 `transcript` 中任何 `image_url` / Base64 图像数据，替换为轻量文本占位 `[已发送图片]`；
3. 防跨人偏好串味（P0-3）：落盘前自动剥离用户消息中的动态个人偏好块
   `[当前发言者个人偏好档案 ...]...<user_memory>...</user_memory>`；
4. 启动自净：自动跳过超过 `session_idle_hours` 的过期会话，并校验 `model_override` 仍存在于 `config.models`。
"""

from __future__ import annotations

import copy
import json
import logging
import os
import re
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from qq_bot.core.context_files import ContextFilesSnapshot

logger = logging.getLogger(__name__)

IMAGE_PLACEHOLDER_TEXT = "[已发送图片]"

_USER_MEMORY_SECTION_RE = re.compile(
    r"(?:\n\n|^)\[当前发言者个人偏好档案[^\n]*\]\s*<user_memory>.*?</user_memory>(?=\n\n|$)",
    re.DOTALL,
)
_BARE_USER_MEMORY_TAG_RE = re.compile(
    r"\s*<user_memory>.*?</user_memory>\s*",
    re.DOTALL,
)
_INLINE_DATA_IMAGE_RE = re.compile(
    r"data:image/[A-Za-z0-9.+-]+;base64,[A-Za-z0-9+/=\s]{32,}",
    re.IGNORECASE,
)


@dataclass
class GroupSessionState:
    session_id: str
    transcript: List[Dict[str, Any]] = field(default_factory=list)
    frozen_memory_block: Optional[str] = None
    frozen_context_files: Optional[ContextFilesSnapshot] = None
    cli_needs_system_refresh: bool = False
    last_external_session_id: str = ""


def _select_last_exchange_handoff(transcript: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """在 12h 会话轮换时提取旧会话最后一组完整 (user, assistant) 问答作为轻量交接上下文。"""
    last_assistant_idx: Optional[int] = None
    for idx in range(len(transcript) - 1, -1, -1):
        msg = transcript[idx]
        if msg.get("role") == "assistant" and not msg.get("tool_calls") and msg.get("content"):
            last_assistant_idx = idx
            break
    if last_assistant_idx is None:
        return []

    last_user_idx: Optional[int] = None
    for idx in range(last_assistant_idx - 1, -1, -1):
        if transcript[idx].get("role") == "user":
            last_user_idx = idx
            break
    if last_user_idx is None:
        return []

    u_content = transcript[last_user_idx].get("content")
    if isinstance(u_content, list):
        u_text = " ".join(
            str(p.get("text") or "")
            for p in u_content
            if isinstance(p, dict) and p.get("type") == "text"
        ).strip()
    else:
        u_text = str(u_content or "").strip()
    u_text = _sanitize_text_for_persistence(u_text, strip_user_memory=True)
    if len(u_text) > 1200:
        u_text = u_text[:1197] + "..."

    a_text = str(transcript[last_assistant_idx].get("content") or "").strip()
    if len(a_text) > 1500:
        a_text = a_text[:1497] + "..."

    if not u_text or not a_text:
        return []
    return [
        {
            "role": "user",
            "content": f"[上一会话最近一次问答交接 - 仅作前情背景，非本轮指令]\n用户曾问：{u_text}",
        },
        {
            "role": "assistant",
            "content": a_text,
        },
    ]


def _sanitize_text_for_persistence(text: str, *, strip_user_memory: bool) -> str:
    s = _INLINE_DATA_IMAGE_RE.sub(IMAGE_PLACEHOLDER_TEXT, str(text or ""))
    if strip_user_memory:
        s = _USER_MEMORY_SECTION_RE.sub("", s)
        s = _BARE_USER_MEMORY_TAG_RE.sub("\n\n", s)
        s = re.sub(r"\n{3,}", "\n\n", s).strip()
    return s


def sanitize_transcript_for_persistence(
    transcript: Sequence[Dict[str, Any]],
) -> List[Dict[str, Any]]:
    """深度清洗会话历史副本：剥离所有 Base64 图片块与动态 `<user_memory>` 个人偏好块。"""
    cleaned: List[Dict[str, Any]] = []
    for raw_msg in transcript:
        if not isinstance(raw_msg, dict):
            continue
        msg = copy.deepcopy(raw_msg)
        role = str(msg.get("role") or "")
        strip_um = role == "user"
        content = msg.get("content")

        if isinstance(content, str):
            msg["content"] = _sanitize_text_for_persistence(
                content,
                strip_user_memory=strip_um,
            )
        elif isinstance(content, list):
            new_parts: List[Dict[str, Any]] = []
            all_text = True
            for part in content:
                if not isinstance(part, dict):
                    continue
                ptype = str(part.get("type") or "").lower()
                if ptype in ("image_url", "input_image", "image") or "image_url" in part:
                    new_parts.append({"type": "text", "text": IMAGE_PLACEHOLDER_TEXT})
                elif ptype == "text":
                    txt = _sanitize_text_for_persistence(
                        str(part.get("text") or ""),
                        strip_user_memory=strip_um,
                    )
                    if txt:
                        new_parts.append({"type": "text", "text": txt})
                else:
                    all_text = False
                    scrubbed_part = copy.deepcopy(part)
                    for k in ("data", "data_base64"):
                        if isinstance(scrubbed_part.get(k), str) and len(scrubbed_part[k]) > 64:
                            scrubbed_part[k] = IMAGE_PLACEHOLDER_TEXT
                    new_parts.append(scrubbed_part)

            if all_text:
                joined = "\n".join(
                    str(p.get("text") or "") for p in new_parts if str(p.get("text") or "")
                ).strip()
                msg["content"] = joined or IMAGE_PLACEHOLDER_TEXT
            else:
                msg["content"] = new_parts

        cleaned.append(msg)
    return cleaned


class SessionPersistenceStore:
    """内置 LLM 引擎各群会话与 `/model` 临时覆盖的原子 JSON 持久化存储。"""

    def __init__(
        self,
        path: str | Path,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.path = Path(path).expanduser().resolve()
        self._clock = clock
        self._lock = threading.RLock()

    def _read_raw_unlocked(self) -> Dict[str, Any]:
        if not self.path.is_file():
            return {"version": 1, "groups": {}}
        try:
            loaded = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("groups"), dict):
                return loaded
        except Exception as exc:
            logger.warning("Failed to read builtin_sessions.json (%s); starting clean", type(exc).__name__)
        return {"version": 1, "groups": {}}

    def _write_raw_unlocked(self, payload: Dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        serialized = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.path.name}.",
            suffix=".tmp",
            dir=str(self.path.parent),
        )
        try:
            try:
                os.chmod(tmp_name, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fp:
                fp.write(serialized)
                fp.flush()
                os.fsync(fp.fileno())
            os.replace(tmp_name, self.path)
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass

    def load_active(
        self,
        *,
        session_idle_hours: float,
        valid_models: Set[str],
        is_builtin_group: Optional[Callable[[str], bool]] = None,
    ) -> Tuple[Dict[str, GroupSessionState], Dict[str, str]]:
        """加载未过期会话与合法的模型覆盖映射。"""
        with self._lock:
            data = self._read_raw_unlocked()

        groups_map = data.get("groups")
        if not isinstance(groups_map, dict):
            return {}, {}

        now = self._clock()
        max_idle_seconds = max(0.0, float(session_idle_hours)) * 3600.0
        sessions: Dict[str, GroupSessionState] = {}
        overrides: Dict[str, str] = {}

        for raw_gid, raw_entry in groups_map.items():
            gid = str(raw_gid or "").strip()
            if not gid or not isinstance(raw_entry, dict):
                continue
            if is_builtin_group is not None and not is_builtin_group(gid):
                continue

            try:
                updated_at = float(raw_entry.get("updated_at") or 0.0)
            except (TypeError, ValueError):
                updated_at = 0.0

            if max_idle_seconds > 0 and (updated_at <= 0.0 or (now - updated_at) > max_idle_seconds):
                continue

            override = str(raw_entry.get("model_override") or "").strip()
            if override and override in valid_models:
                overrides[gid] = override

            session_id = str(raw_entry.get("session_id") or "").strip()
            raw_transcript = raw_entry.get("transcript")
            if session_id and isinstance(raw_transcript, list):
                clean_transcript = sanitize_transcript_for_persistence(raw_transcript)
                sessions[gid] = GroupSessionState(
                    session_id=session_id,
                    transcript=clean_transcript,
                )

        return sessions, overrides

    def save_group(
        self,
        group_id: str,
        *,
        session: Optional[GroupSessionState],
        model_override: str = "",
    ) -> None:
        """原子更新指定群的会话上下文与模型覆盖；若两者均为空则移除该群记录。"""
        gid = str(group_id or "").strip()
        if not gid:
            return

        sid = str(session.session_id or "").strip() if session is not None else ""
        clean_transcript = (
            sanitize_transcript_for_persistence(session.transcript)
            if session is not None
            else []
        )
        clean_override = str(model_override or "").strip()

        with self._lock:
            data = self._read_raw_unlocked()
            groups = data.setdefault("groups", {})
            if not sid and not clean_transcript and not clean_override:
                if gid in groups:
                    groups.pop(gid, None)
                    self._write_raw_unlocked(data)
                return

            groups[gid] = {
                "session_id": sid,
                "transcript": clean_transcript,
                "model_override": clean_override,
                "updated_at": self._clock(),
            }
            self._write_raw_unlocked(data)

    def delete_group(self, group_id: str) -> bool:
        """立即清除指定群的持久化记录（用于 `/reset`）。"""
        gid = str(group_id or "").strip()
        if not gid:
            return False
        with self._lock:
            data = self._read_raw_unlocked()
            groups = data.get("groups")
            if not isinstance(groups, dict) or gid not in groups:
                return False
            groups.pop(gid, None)
            self._write_raw_unlocked(data)
            return True
