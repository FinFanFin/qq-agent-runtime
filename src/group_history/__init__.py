"""框架无关的通用群聊账本、FTS5 全文历史检索、跨挂载相对路径媒体缓存与安全防坑库。"""

from .guards import (
    is_broadcast_only_mention,
    promote_tool_images_to_user_messages,
    sanitize_empty_or_diagnostic_reply,
)
from .ledger import (
    GroupHistoryStore,
    QuoteSelectionError,
    TurnContextPlan,
    get_staged_quote_selection,
    mark_quote_selection_consumed,
    stage_quote_selection,
)
from .media import (
    FetchedMedia,
    GroupMediaStore,
    MediaApprovalError,
    MediaError,
    MediaScope,
    cleanup_expired,
    ensure_media_schema,
    fetch_attachment,
    is_safe_download_url,
    list_recent,
    list_row,
)
from .reader import (
    HistoryQueryError,
    QueryScope,
    run_history_action,
)

__all__ = [
    "FetchedMedia",
    "GroupHistoryStore",
    "GroupMediaStore",
    "HistoryQueryError",
    "MediaApprovalError",
    "MediaError",
    "MediaScope",
    "QueryScope",
    "QuoteSelectionError",
    "TurnContextPlan",
    "cleanup_expired",
    "ensure_media_schema",
    "fetch_attachment",
    "get_staged_quote_selection",
    "is_broadcast_only_mention",
    "is_safe_download_url",
    "list_recent",
    "list_row",
    "mark_quote_selection_consumed",
    "promote_tool_images_to_user_messages",
    "run_history_action",
    "sanitize_empty_or_diagnostic_reply",
    "stage_quote_selection",
]
