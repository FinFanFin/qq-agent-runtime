"""官方 QQ Bot API v2 网关模块导出（WebSocket / Webhook 双传输 + REST 客户端）。"""

from .parser import (
    MAX_MESSAGE_LENGTH,
    MAX_SINGLE_UPLOAD_BYTES,
    extract_message_auth_token,
    extract_native_reference_id,
    split_qq_message_chunks,
)
from .qq_official import QQOfficialGateway
from .rest_client import QQApiError, QQRestClient
from .webhook_transport import (
    OP_CALLBACK_VALIDATION,
    OP_HTTP_CALLBACK_ACK,
    QQWebhookEd25519Crypto,
    QQWebhookTransport,
    derive_qq_ed25519_seed,
)
from .ws_transport import QQWebSocketTransport

__all__ = [
    "MAX_MESSAGE_LENGTH",
    "MAX_SINGLE_UPLOAD_BYTES",
    "OP_CALLBACK_VALIDATION",
    "OP_HTTP_CALLBACK_ACK",
    "QQApiError",
    "QQOfficialGateway",
    "QQRestClient",
    "QQWebSocketTransport",
    "QQWebhookEd25519Crypto",
    "QQWebhookTransport",
    "derive_qq_ed25519_seed",
    "extract_message_auth_token",
    "extract_native_reference_id",
    "split_qq_message_chunks",
]
