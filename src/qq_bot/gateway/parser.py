"""QQ 官方事件载荷清洗、REFIDX/媒体鉴权提取、提及判定与消息分段工具。"""

from __future__ import annotations

import logging
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from group_history import is_broadcast_only_mention

from qq_bot.types import AttachmentMeta, InboundGroupEvent

MAX_MESSAGE_LENGTH = 4000
MAX_SINGLE_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 MiB


def _clean_ctrl(value: Any, max_chars: int = 256) -> str:
    text = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or ""))
    return re.sub(r"\s+", " ", text).strip()[:max_chars]


def _normalize_ref_value(value: Any) -> str:
    text = str(value or "").strip()
    for prefix in ("msg_idx=", "ref_idx="):
        if text.startswith(prefix):
            text = text.split("=", 1)[1].strip()
            break
    return text[:512]


def extract_native_reference_id(payload: Dict[str, Any]) -> str:
    """从 QQ message_scene / ext 中安全提取 REFIDX，绝不留存原始 ext。"""
    if not isinstance(payload, dict):
        return ""
    scene = payload.get("message_scene")
    if not isinstance(scene, dict):
        scene = payload.get("messageScene")
    if isinstance(scene, dict):
        for key in ("msg_idx", "ref_idx"):
            val = _normalize_ref_value(scene.get(key))
            if val:
                return val
        ext = scene.get("ext")
        if isinstance(ext, list):
            for item in ext:
                if isinstance(item, dict):
                    k = str(item.get("key") or item.get("name") or "").strip()
                    if k in ("msg_idx", "ref_idx"):
                        val = _normalize_ref_value(item.get("value") or item.get(k))
                        if val:
                            return val
                    for ck in ("msg_idx", "ref_idx"):
                        val = _normalize_ref_value(item.get(ck))
                        if val:
                            return val
                else:
                    text = str(item or "").strip()
                    if text.startswith(("msg_idx=", "ref_idx=")):
                        val = _normalize_ref_value(text)
                        if val:
                            return val
    for key in ("msg_idx", "ref_idx"):
        val = _normalize_ref_value(payload.get(key))
        if val:
            return val
    ext_info = payload.get("ext_info")
    if isinstance(ext_info, dict):
        val = _normalize_ref_value(ext_info.get("ref_idx") or ext_info.get("msg_idx"))
        if val:
            return val
    return ""


def extract_message_auth_token(payload: Dict[str, Any]) -> str:
    """从载荷中提取短期媒体鉴权凭据，仅用于写入私密附件表。"""
    if not isinstance(payload, dict):
        return ""
    direct = str(payload.get("auth_token") or "").strip()
    if direct:
        return direct[:8192]
    scene = payload.get("message_scene")
    if not isinstance(scene, dict):
        scene = payload.get("messageScene")
    ext = scene.get("ext") if isinstance(scene, dict) else None
    if isinstance(ext, list):
        for item in ext:
            if isinstance(item, dict):
                k = str(item.get("key") or item.get("name") or "").strip()
                if k == "auth_token":
                    return str(item.get("value") or "").strip()[:8192]
            else:
                text = str(item or "").strip()
                if text.startswith("auth_token="):
                    return text.split("=", 1)[1].strip()[:8192]
    return ""


def _extract_reply_to_id(payload: Dict[str, Any]) -> str:
    for key in ("message_reference", "reply"):
        ref = payload.get(key)
        if isinstance(ref, dict):
            val = _normalize_ref_value(
                ref.get("message_id")
                or ref.get("msg_id")
                or ref.get("id")
                or ref.get("msg_idx")
                or ref.get("ref_idx")
                or ""
            )
            if val:
                return val[:256]
    elements = payload.get("msg_elements")
    if isinstance(elements, list):
        for el in elements:
            if isinstance(el, dict):
                val = _normalize_ref_value(
                    el.get("message_id")
                    or el.get("msg_id")
                    or el.get("id")
                    or el.get("msg_idx")
                    or el.get("ref_idx")
                    or ""
                )
                if val:
                    return val[:256]
    scene = payload.get("message_scene")
    if not isinstance(scene, dict):
        scene = payload.get("messageScene")
    ext = scene.get("ext") if isinstance(scene, dict) else None
    if isinstance(ext, list):
        for item in ext:
            if isinstance(item, dict):
                k = str(item.get("key") or item.get("name") or "").strip()
                if k == "ref_msg_idx":
                    val = _normalize_ref_value(item.get("value") or "")
                    if val:
                        return val[:256]
            else:
                text = str(item or "").strip()
                if text.startswith("ref_msg_idx="):
                    val = _normalize_ref_value(text.split("=", 1)[1].strip())
                    if val:
                        return val[:256]
    return ""


def _parse_qq_timestamp(raw_ts: Any) -> float:
    if isinstance(raw_ts, (int, float)):
        return float(raw_ts)
    text = str(raw_ts or "").strip()
    if text:
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            pass
    return time.time()


def _strip_markdown_to_plain(text: str) -> str:
    s = str(text or "")
    s = re.sub(r"```[a-zA-Z0-9_-]*\n?", "", s)
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"\1", s)
    s = re.sub(r"^\s*#{1,6}\s+", "", s, flags=re.MULTILINE)
    s = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r"\1 (\2)", s)
    return s.strip() or " "


def split_qq_message_chunks(text: str, max_length: int = MAX_MESSAGE_LENGTH) -> List[str]:
    """按段落/换行边界安全切分超长消息，单块不超过 max_length。"""
    body = str(text or "").strip()
    if not body:
        return []
    limit = max(100, int(max_length))
    if len(body) <= limit:
        return [body]

    chunks: List[str] = []
    remaining = body
    while remaining:
        if len(remaining) <= limit:
            chunks.append(remaining)
            break
        cut = remaining.rfind("\n\n", 0, limit)
        if cut < limit // 3:
            cut = remaining.rfind("\n", 0, limit)
        if cut < limit // 3:
            cut = remaining.rfind(" ", 0, limit)
        if cut <= 0:
            cut = limit
        piece = remaining[:cut].rstrip()
        if piece:
            chunks.append(piece)
        remaining = remaining[cut:].lstrip()
    return chunks


def collect_mention_info(
    event_type: str,
    payload: Dict[str, Any],
    content: str,
    *,
    bot_id: str,
    bot_ids: Set[str],
    bot_username: str,
) -> Tuple[bool, bool, List[str], str]:
    """返回 (mentions_bot, is_broadcast_only, at_targets, clean_text)，发现新 bot token 时原地更新 bot_ids。"""
    text = str(content or "")
    text_targets = [
        tok.strip()
        for tok in re.findall(r"<@!?([^>\s]+)>", text)
        if tok.strip()
    ]
    text_target_set = set(text_targets)
    at_targets: List[str] = list(text_targets)

    has_broadcast = (
        bool(payload.get("mention_everyone"))
        or any(t.lower() == "all" for t in text_target_set)
        or bool(re.search(r"(?:^|\s)(?:@全体成员|@all)(?:\s|$)", text, re.IGNORECASE))
    )
    if payload.get("mention_everyone"):
        at_targets.append("all")

    explicit_bot_hit = False
    discovered_bot_tokens: Set[str] = set(bot_ids)
    if bot_id:
        discovered_bot_tokens.add(bot_id)

    mentions = payload.get("mentions")
    if isinstance(mentions, list):
        for item in mentions[:32]:
            if not isinstance(item, dict):
                continue
            cand_ids = [
                str(item.get(k) or "").strip()
                for k in ("id", "user_id", "openid", "user_openid", "member_openid")
                if str(item.get(k) or "").strip()
            ]
            uname = str(item.get("username") or item.get("name") or "").strip().lower()
            is_all_item = (
                uname in ("all", "全体成员", "@全体成员")
                or any(cid.lower() == "all" for cid in cand_ids)
            )
            if is_all_item:
                has_broadcast = True
                at_targets.append("all")
                continue

            if has_broadcast and not any(cid in text_target_set for cid in cand_ids):
                continue

            for cid in cand_ids:
                at_targets.append(cid)
                if cid in discovered_bot_tokens:
                    explicit_bot_hit = True
            if item.get("is_you") is True:
                explicit_bot_hit = True
                for cid in cand_ids:
                    discovered_bot_tokens.add(cid)
                    bot_ids.add(cid)
                if not cand_ids and bot_id:
                    at_targets.append(bot_id)
                elif not cand_ids:
                    discovered_bot_tokens.add("__qq_bot_self__")
                    at_targets.append("__qq_bot_self__")

    for clean_tok in text_targets:
        if clean_tok in discovered_bot_tokens:
            explicit_bot_hit = True

    broadcast_only = is_broadcast_only_mention(
        text,
        bot_ids=discovered_bot_tokens,
        at_targets=at_targets,
    )
    if broadcast_only:
        mentions_bot = False
    elif explicit_bot_hit or (event_type == "GROUP_AT_MESSAGE_CREATE" and not has_broadcast):
        mentions_bot = True
    else:
        mentions_bot = False

    stripped = text.strip()
    stripped_bot_tag = False
    for bid in sorted(discovered_bot_tokens, key=len, reverse=True):
        if bid == "__qq_bot_self__":
            continue
        new_s, cnt = re.subn(rf"^\s*<@!?{re.escape(bid)}>\s*", "", stripped, count=1)
        if cnt:
            stripped = new_s
            stripped_bot_tag = True

    if mentions_bot:
        if has_broadcast:
            stripped = re.sub(
                r"^(?:<@!?all>|@全体成员|@all)\s*", "", stripped, flags=re.IGNORECASE
            )
        for bid in sorted(discovered_bot_tokens, key=len, reverse=True):
            if bid == "__qq_bot_self__":
                continue
            new_s, cnt = re.subn(rf"^\s*<@!?{re.escape(bid)}>\s*", "", stripped, count=1)
            if cnt:
                stripped = new_s
                stripped_bot_tag = True
        if not stripped_bot_tag:
            if bot_username:
                new_s, cnt = re.subn(
                    rf"^@{re.escape(bot_username)}\s*",
                    "",
                    stripped,
                    count=1,
                    flags=re.IGNORECASE,
                )
                if cnt:
                    stripped = new_s
                    stripped_bot_tag = True
            if not stripped_bot_tag and event_type == "GROUP_AT_MESSAGE_CREATE" and not has_broadcast:
                stripped = re.sub(r"^@\S+\s*", "", stripped, count=1)
        stripped = stripped.strip()

    return mentions_bot, broadcast_only, at_targets, stripped


def parse_attachments(
    payload: Dict[str, Any], auth_token: str
) -> Tuple[str, List[Dict[str, Any]], List[AttachmentMeta]]:
    summary_lines: List[str] = []
    elements: List[Dict[str, Any]] = []
    private_atts: List[AttachmentMeta] = []

    def _ingest_one(raw: Dict[str, Any], source: str, quoted_mid: str = "") -> None:
        if len(private_atts) >= 32:
            return
        url = str(raw.get("url") or "").strip()
        if url.startswith("//"):
            url = f"https:{url}"
        if not url:
            return
        fname = _clean_ctrl(raw.get("filename") or "", 255)
        ctype = _clean_ctrl(raw.get("content_type") or "application/octet-stream", 128).lower()
        size_val: Optional[int] = None
        try:
            if raw.get("size") is not None:
                parsed_sz = int(raw["size"])
                if 0 <= parsed_sz <= 10**12:
                    size_val = parsed_sz
        except (TypeError, ValueError):
            size_val = None

        width_val = int(raw["width"]) if str(raw.get("width") or "").isdigit() else None
        height_val = int(raw["height"]) if str(raw.get("height") or "").isdigit() else None
        private_atts.append(
            AttachmentMeta(
                filename=fname,
                content_type=ctype,
                size_bytes=size_val,
                download_url=url,
                auth_token=auth_token,
                source=source,
                quoted_message_id=quoted_mid,
                width=width_val,
                height=height_val,
            )
        )
        if source == "message":
            if ctype.startswith("image/"):
                kind, el_type = "图片", "image"
            elif ctype.startswith("audio/"):
                kind, el_type = "音频", "audio"
            elif ctype.startswith("video/"):
                kind, el_type = "视频", "video"
            else:
                kind, el_type = "附件", "file"
            label = f"[{kind}: {fname}]" if fname else f"[{kind}]"
            if len(summary_lines) < 8:
                summary_lines.append(label)
            el_data: Dict[str, Any] = {"content_type": ctype}
            if fname:
                el_data["filename"] = fname
            if size_val is not None:
                el_data["size"] = size_val
            elements.append({"type": el_type, "data": el_data})

    direct = payload.get("attachments")
    if isinstance(direct, list):
        for item in direct[:16]:
            if isinstance(item, dict):
                _ingest_one(item, "message")

    msg_elements = payload.get("msg_elements")
    if isinstance(msg_elements, list):
        for el in msg_elements[:16]:
            if not isinstance(el, dict):
                continue
            q_id = _clean_ctrl(
                el.get("message_id") or el.get("msg_id") or el.get("id") or el.get("msg_idx") or "",
                256,
            )
            q_atts = el.get("attachments")
            if isinstance(q_atts, list):
                for q_item in q_atts[:16]:
                    if isinstance(q_item, dict):
                        _ingest_one(q_item, "quoted", q_id)

    return "\n".join(summary_lines), elements, private_atts


def parse_group_event_payload(
    event_type: str,
    payload: Dict[str, Any],
    *,
    bot_id: str,
    bot_ids: Set[str],
    bot_username: str,
    event_logger: Optional[logging.Logger] = None,
) -> Optional[InboundGroupEvent]:
    """将 QQ 网关群事件脱敏归一化为 InboundGroupEvent，不保留任何原始 payload 引用。"""
    if not isinstance(payload, dict):
        return None
    group_id = _clean_ctrl(payload.get("group_openid") or payload.get("group_id") or "", 160)
    msg_id = _clean_ctrl(payload.get("id") or "", 256)
    if not group_id or not msg_id:
        return None

    author = payload.get("author") if isinstance(payload.get("author"), dict) else {}
    sender_id = _clean_ctrl(
        author.get("member_openid") or author.get("user_openid") or author.get("id") or "",
        160,
    )
    sender_name = _clean_ctrl(author.get("username") or author.get("nick") or "", 80)
    sender_role = _clean_ctrl(author.get("member_role") or "", 40)
    author_is_bot = bool(author.get("bot", False)) or (
        bool(sender_id) and sender_id in bot_ids
    )

    content = str(payload.get("content") or "")
    mentions_bot, broadcast_only, at_targets, clean_text = collect_mention_info(
        event_type,
        payload,
        content,
        bot_id=bot_id,
        bot_ids=bot_ids,
        bot_username=bot_username,
    )
    reply_to_id = _extract_reply_to_id(payload)
    native_ref = extract_native_reference_id(payload)
    auth_token = extract_message_auth_token(payload)
    att_summary, att_elements, private_atts = parse_attachments(payload, auth_token)

    elements: List[Dict[str, Any]] = []
    if reply_to_id:
        elements.append({"type": "reply", "data": {"message_id": reply_to_id}})
    if content:
        elements.append({"type": "text", "data": {"text": content[:12000]}})
    elements.extend(att_elements)

    if event_logger is not None:
        fingerprint = uuid.uuid5(uuid.NAMESPACE_OID, msg_id).hex[:12]
        event_logger.info(
            "QQ_GROUP_EVENT type=%s fp=%s content_len=%d mentions_bot=%s broadcast_only=%s",
            event_type,
            fingerprint,
            len(content),
            mentions_bot,
            broadcast_only,
        )

    return InboundGroupEvent(
        event_type=event_type,
        group_id=group_id,
        message_id=msg_id,
        sender_id=sender_id,
        sender_name=sender_name,
        sender_role=sender_role,
        author_is_bot=author_is_bot,
        content=content,
        clean_text=clean_text,
        mentions_bot=mentions_bot,
        is_broadcast_only=broadcast_only,
        at_targets=at_targets,
        reply_to_id=reply_to_id,
        native_reference_id=native_ref,
        attachment_summary=att_summary,
        elements=elements,
        private_attachments=private_atts,
        sent_at=_parse_qq_timestamp(payload.get("timestamp")),
    )


def parse_c2c_event_payload(
    payload: Dict[str, Any],
    *,
    bot_ids: Set[str],
) -> Optional[InboundGroupEvent]:
    """将 QQ 官方 C2C 私聊事件脱敏归一化为带 `c2c:` 前缀的 InboundGroupEvent。"""
    if not isinstance(payload, dict):
        return None
    msg_id = _clean_ctrl(payload.get("id") or "", 256)
    author = payload.get("author") if isinstance(payload.get("author"), dict) else {}
    sender_id = _clean_ctrl(
        author.get("user_openid") or author.get("id") or author.get("member_openid") or "",
        160,
    )
    if not msg_id or not sender_id:
        return None

    sender_name = _clean_ctrl(author.get("username") or author.get("nick") or "", 80)
    author_is_bot = bool(author.get("bot", False)) or (
        bool(sender_id) and sender_id in bot_ids
    )
    content = str(payload.get("content") or "")
    reply_to_id = _extract_reply_to_id(payload)
    native_ref = extract_native_reference_id(payload)
    auth_token = extract_message_auth_token(payload)
    att_summary, att_elements, private_atts = parse_attachments(payload, auth_token)

    elements: List[Dict[str, Any]] = []
    if reply_to_id:
        elements.append({"type": "reply", "data": {"message_id": reply_to_id}})
    if content:
        elements.append({"type": "text", "data": {"text": content[:12000]}})
    elements.extend(att_elements)

    return InboundGroupEvent(
        platform="qqbot",
        event_type="C2C_MESSAGE_CREATE",
        group_id=f"c2c:{sender_id}",
        message_id=msg_id,
        sender_id=sender_id,
        sender_name=sender_name,
        sender_role="dm_owner",
        author_is_bot=author_is_bot,
        content=content,
        clean_text=content.strip(),
        mentions_bot=True,
        is_broadcast_only=False,
        at_targets=[],
        reply_to_id=reply_to_id,
        native_reference_id=native_ref,
        attachment_summary=att_summary,
        elements=elements,
        private_attachments=private_atts,
        sent_at=_parse_qq_timestamp(payload.get("timestamp")),
    )
