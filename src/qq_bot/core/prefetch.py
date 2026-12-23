"""精确群图片与可读文档附件预取（仅直附与明确 reply_to_id 引用，绝不模糊猜测历史附件）。"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from group_history import GroupMediaStore, MediaScope

from qq_bot.types import (
    InboundGroupEvent,
    PrefetchedFile,
    PrefetchedImage,
    TurnContext,
)

logger = logging.getLogger(__name__)

_READABLE_DOCUMENT_EXTENSIONS = frozenset(
    {
        # Office / PDF 文档
        ".pdf",
        ".docx",
        ".doc",
        ".pptx",
        ".ppt",
        ".odt",
        ".odp",
        # 表格
        ".xlsx",
        ".xls",
        ".ods",
        ".csv",
        ".tsv",
        # 文本 / 网页 / 配置 / 常见源码
        ".txt",
        ".md",
        ".markdown",
        ".rst",
        ".log",
        ".html",
        ".htm",
        ".json",
        ".jsonl",
        ".yaml",
        ".yml",
        ".toml",
        ".xml",
        ".ini",
        ".cfg",
        ".conf",
        ".sql",
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".java",
        ".go",
        ".rs",
        ".c",
        ".cpp",
        ".h",
        ".hpp",
        ".cs",
        ".sh",
        ".ps1",
        ".css",
        ".scss",
    }
)

_READABLE_DOCUMENT_MIMES = frozenset(
    {
        "application/pdf",
        "application/msword",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.ms-powerpoint",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/vnd.ms-excel",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.oasis.opendocument.text",
        "application/vnd.oasis.opendocument.presentation",
        "application/vnd.oasis.opendocument.spreadsheet",
        "application/json",
        "application/x-ndjson",
        "application/xml",
        "application/yaml",
        "application/toml",
    }
)

_AUTO_PREFETCH_MAX_FILE_BYTES = 15 * 1024 * 1024  # 15 MiB 单文档自动预取上限


def is_readable_document_attachment(
    filename: Optional[str],
    content_type: Optional[str],
    *,
    is_image: bool = False,
) -> bool:
    """判断附件是否属于适合自动预取交给 CLI Agent 阅读的文档/表格/文本类型（排除视频/二进制大包）。"""
    if is_image:
        return False
    ct = str(content_type or "").split(";", 1)[0].strip().lower()
    if ct.startswith(("image/", "video/", "audio/")):
        return False
    suffix = Path(str(filename or "").strip()).suffix.lower()
    if suffix in _READABLE_DOCUMENT_EXTENSIONS:
        return True
    if ct.startswith("text/") or ct in _READABLE_DOCUMENT_MIMES:
        return True
    return False


async def prefetch_exact_images(
    media_store: GroupMediaStore,
    events: Sequence[InboundGroupEvent],
    ctx: TurnContext,
    *,
    media_fetcher: Optional[Callable[..., Any]] = None,
) -> List[PrefetchedImage]:
    """仅预取本条消息自带图片及明确 QQ reply_to_id 指向的图片（绝不做模糊历史猜测）。"""
    scope = MediaScope(
        platform=ctx.platform,
        group_id=ctx.group_id,
        as_of_row_id=ctx.trigger_row_id,
    )
    candidates: List[Tuple[Dict[str, Any], str]] = []
    seen_att_ids: set[int] = set()

    # 1. 本轮触发消息自身携带（或随 msg_elements 内联引用）的图片
    for ev in events:
        if ev.persisted_row_id <= 0:
            continue
        try:
            for item in media_store.list_row(scope, ev.persisted_row_id):
                item_src = str(item.get("source") or "")
                if item.get("is_image") and item_src in ("message", "quoted"):
                    aid = int(item["attachment_id"])
                    if aid not in seen_att_ids:
                        seen_att_ids.add(aid)
                        candidates.append((item, "direct" if item_src == "message" else "reply"))
        except Exception:
            continue

    # 2. 明确 reply_to_id 指向的同群历史图片
    if ctx.reply_to_id:
        try:
            reply_items = media_store.list_reply_attachments(
                scope,
                ctx.reply_to_id,
                current_row_id=ctx.trigger_row_id,
                images_only=True,
            )
            for item in reply_items:
                aid = int(item["attachment_id"])
                if aid not in seen_att_ids:
                    seen_att_ids.add(aid)
                    candidates.append((item, "reply"))
        except Exception as exc:
            logger.warning("Reply image lookup skipped (%s)", type(exc).__name__)

    prefetched: List[PrefetchedImage] = []
    for meta, src in candidates[:4]:
        sz = meta.get("size_bytes")
        if sz is not None and int(sz) > media_store.approval_bytes:
            continue
        try:
            fetched = await media_store.fetch_attachment(
                scope,
                int(meta["attachment_id"]),
                sender_id=ctx.sender_id,
                fetcher=media_fetcher,
            )
            if fetched.get("status") == "cached" and fetched.get("local_path"):
                prefetched.append(
                    PrefetchedImage(
                        attachment_id=int(fetched["attachment_id"]),
                        row_id=int(fetched["row_id"]),
                        local_path=str(fetched["local_path"]),
                        mime_type=str(
                            fetched.get("mime_type") or fetched.get("content_type") or "image/png"
                        ),
                        filename=str(fetched.get("filename") or ""),
                        source=src,
                    )
                )
        except Exception as exc:
            logger.warning("Exact image prefetch failed safely (%s)", type(exc).__name__)
    return prefetched


async def prefetch_exact_files(
    media_store: GroupMediaStore,
    events: Sequence[InboundGroupEvent],
    ctx: TurnContext,
    *,
    media_fetcher: Optional[Callable[..., Any]] = None,
    max_files: int = 3,
    max_total_bytes: int = 20 * 1024 * 1024,
) -> Tuple[List[PrefetchedFile], List[str]]:
    """仅精确预取明确关联的可读文档附件：1) 本条消息自带/内联引用；2) 明确 reply_to_id 引用。
    其余历史群文档绝不盲猜自动下载，统一交由 CLI Agent 按需调用 `qq_media` 工具获取。
    """
    if max_files <= 0 or max_total_bytes <= 0:
        return [], []

    scope = MediaScope(
        platform=ctx.platform,
        group_id=ctx.group_id,
        as_of_row_id=ctx.trigger_row_id,
    )
    candidates: List[Tuple[Dict[str, Any], str]] = []
    seen_att_ids: set[int] = set()

    def _maybe_add(item: Dict[str, Any], src: str) -> None:
        if not is_readable_document_attachment(
            item.get("filename"),
            item.get("content_type"),
            is_image=bool(item.get("is_image")),
        ):
            return
        aid = int(item["attachment_id"])
        if aid not in seen_att_ids:
            seen_att_ids.add(aid)
            candidates.append((item, src))

    # 1. 本轮触发消息自身携带（或 QQ msg_elements 内联引用）的文档
    for ev in events:
        if ev.persisted_row_id <= 0:
            continue
        try:
            for item in media_store.list_row(scope, ev.persisted_row_id):
                item_src = str(item.get("source") or "")
                if item_src in ("message", "quoted"):
                    _maybe_add(item, "direct" if item_src == "message" else "reply")
        except Exception:
            continue

    # 2. 明确 reply_to_id 指向的同群历史文档
    if ctx.reply_to_id:
        try:
            reply_items = media_store.list_reply_attachments(
                scope,
                ctx.reply_to_id,
                current_row_id=ctx.trigger_row_id,
                images_only=False,
            )
            for item in reply_items:
                _maybe_add(item, "reply")
        except Exception as exc:
            logger.warning("Reply document lookup skipped (%s)", type(exc).__name__)

    single_cap = min(_AUTO_PREFETCH_MAX_FILE_BYTES, int(media_store.approval_bytes))
    prefetched: List[PrefetchedFile] = []
    skipped_notices: List[str] = []
    used_bytes = 0

    for meta, src in candidates:
        if len(prefetched) >= max_files:
            break
        fname = str(meta.get("filename") or f"attachment_{meta.get('attachment_id')}").strip()
        sz = meta.get("size_bytes")
        if sz is not None and int(sz) > single_cap:
            mb = int(sz) / (1024 * 1024)
            cap_mb = single_cap / (1024 * 1024)
            skipped_notices.append(
                f"文档 `{fname}` 体积 {mb:.1f} MB，超过自动预取上限（{cap_mb:.0f} MB）未自动下载"
            )
            continue
        try:
            fetched = await media_store.fetch_attachment(
                scope,
                int(meta["attachment_id"]),
                sender_id=ctx.sender_id,
                fetcher=media_fetcher,
            )
            status = str(fetched.get("status") or "")
            if status in ("approval_required", "too_large"):
                skipped_notices.append(f"文档 `{fname}` 体积过大（status={status}），未自动下载")
                continue
            if status == "cached" and fetched.get("local_path"):
                actual_size = int(fetched.get("size_bytes") or 0)
                if actual_size <= 0:
                    try:
                        actual_size = Path(str(fetched["local_path"])).stat().st_size
                    except OSError:
                        actual_size = 0
                if actual_size > single_cap or used_bytes + actual_size > max_total_bytes:
                    skipped_notices.append(f"文档 `{fname}` 超出单回合自动预取体积预算，未下发")
                    continue
                used_bytes += actual_size
                prefetched.append(
                    PrefetchedFile(
                        attachment_id=int(fetched["attachment_id"]),
                        row_id=int(fetched["row_id"]),
                        local_path=str(fetched["local_path"]),
                        mime_type=str(
                            fetched.get("mime_type")
                            or fetched.get("content_type")
                            or "application/octet-stream"
                        ),
                        filename=str(fetched.get("filename") or fname),
                        size_bytes=actual_size,
                        source=src,
                    )
                )
        except Exception as exc:
            logger.warning("Exact document prefetch failed safely (%s)", type(exc).__name__)
            skipped_notices.append(f"文档 `{fname}` 自动拉取失败，无法直接读取正文")

    return prefetched, skipped_notices
