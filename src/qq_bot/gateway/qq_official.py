"""官方 QQ Bot API v2 原生网关统一门面（组合 REST 客户端、事件归一化去重、WebSocket 与 Webhook 双传输模式）。"""

from __future__ import annotations

import logging
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Set

from group_history import GroupHistoryStore

from qq_bot.config import QQGatewayConfig
from qq_bot.types import (
    InboundGroupEvent,
    InlineKeyboard,
    InteractionEvent,
    SendResult,
)

from .parser import (
    MAX_MESSAGE_LENGTH,
    MAX_SINGLE_UPLOAD_BYTES,
    _clean_ctrl,
    _extract_reply_to_id,
    _normalize_ref_value,
    _parse_qq_timestamp,
    _strip_markdown_to_plain,
    collect_mention_info,
    extract_message_auth_token,
    extract_native_reference_id,
    parse_attachments,
    parse_c2c_event_payload,
    parse_group_event_payload,
    split_qq_message_chunks,
)
from .rest_client import (
    ChunkedUploadHook,
    HttpRequester,
    InboundCallback,
    InteractionCallback,
    QQApiError,
    QQRestClient,
    _default_http_requester,
)
from .webhook_transport import (
    OP_CALLBACK_VALIDATION,
    OP_HTTP_CALLBACK_ACK,
    QQWebhookEd25519Crypto,
    QQWebhookTransport,
    WebhookCryptoProtocol,
    derive_qq_ed25519_seed,
)
from .ws_transport import (
    OP_DISPATCH,
    OP_HEARTBEAT,
    OP_HEARTBEAT_ACK,
    OP_HELLO,
    OP_IDENTIFY,
    OP_INVALID_SESSION,
    OP_RECONNECT,
    OP_RESUME,
    QQWebSocketTransport,
)

logger = logging.getLogger(__name__)


class QQOfficialGateway:
    """官方 QQ Bot API v2 网关（OAuth 单飞鉴权 + WS / Webhook 双传输 + REST 出站与状态机集成）。"""

    def __init__(
        self,
        config: QQGatewayConfig,
        history_store: GroupHistoryStore,
        *,
        on_inbound: Optional[InboundCallback] = None,
        on_interaction: Optional[InteractionCallback] = None,
        http_requester: Optional[HttpRequester] = None,
        ws_connector: Optional[Callable[[str], Any]] = None,
        chunked_upload_hook: Optional[ChunkedUploadHook] = None,
        webhook_crypto: Optional[WebhookCryptoProtocol] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self.history_store = history_store
        self._on_inbound = on_inbound
        self._on_interaction = on_interaction
        self._clock = clock

        self.bot_id: str = ""
        self.bot_ids: Set[str] = set()
        self.bot_username: str = config.bot_name
        if config.app_id:
            self.bot_ids.add(config.app_id)

        self._dedup_window: "OrderedDict[str, str]" = OrderedDict()
        self._dedup_max_size = 4096

        self.rest_client = QQRestClient(
            config,
            history_store,
            http_requester=http_requester,
            chunked_upload_hook=chunked_upload_hook,
            clock=clock,
            bot_username_getter=lambda: self.bot_username,
        )
        self.ws_transport = QQWebSocketTransport(
            config,
            token_getter=self.rest_client.get_access_token,
            gateway_url_getter=self.rest_client.get_gateway_url,
            on_dispatch=self.handle_dispatch,
            ws_connector=ws_connector,
            clock=clock,
        )
        self.webhook_transport = QQWebhookTransport(
            config,
            on_dispatch=self.handle_dispatch,
            on_seq=self._update_last_seq,
            crypto=webhook_crypto,
            clock=clock,
        )

    # ------------------------------------------------------------------
    # 向后兼容属性转发（保持现有单测与调用方 100% 零破坏）
    # ------------------------------------------------------------------

    @property
    def session_id(self) -> str:
        return self.ws_transport.session_id

    @session_id.setter
    def session_id(self, value: str) -> None:
        self.ws_transport.session_id = value

    @property
    def last_seq(self) -> Optional[int]:
        return self.ws_transport.last_seq

    @last_seq.setter
    def last_seq(self, value: Optional[int]) -> None:
        self.ws_transport.last_seq = value

    def _update_last_seq(self, seq: int) -> None:
        self.ws_transport.last_seq = seq

    @property
    def _ws_connector(self) -> Optional[Callable[[str], Any]]:
        return self.ws_transport.ws_connector

    @_ws_connector.setter
    def _ws_connector(self, value: Optional[Callable[[str], Any]]) -> None:
        self.ws_transport.ws_connector = value

    @property
    def _last_heartbeat_ack(self) -> float:
        return self.ws_transport.last_heartbeat_ack

    @property
    def webhook_port(self) -> int:
        return self.webhook_transport.port

    def set_handlers(
        self,
        *,
        on_inbound: Optional[InboundCallback] = None,
        on_interaction: Optional[InteractionCallback] = None,
    ) -> None:
        if on_inbound is not None:
            self._on_inbound = on_inbound
        if on_interaction is not None:
            self._on_interaction = on_interaction

    # ------------------------------------------------------------------
    # 1. REST 客户端方法委托
    # ------------------------------------------------------------------

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        return await self.rest_client.get_access_token(force_refresh=force_refresh)

    async def api_request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return await self.rest_client.api_request(method, path, body)

    async def get_gateway_url(self) -> str:
        return await self.rest_client.get_gateway_url()

    async def ack_interaction(self, interaction_id: str) -> None:
        await self.rest_client.ack_interaction(interaction_id)

    async def send_group_text(
        self,
        group_id: str,
        text: str,
        *,
        reply_to_msg_id: str = "",
        explicit_reference_id: str = "",
        keyboard: Optional[InlineKeyboard] = None,
        apply_staged_quote: bool = True,
    ) -> SendResult:
        return await self.rest_client.send_group_text(
            group_id,
            text,
            reply_to_msg_id=reply_to_msg_id,
            explicit_reference_id=explicit_reference_id,
            keyboard=keyboard,
            apply_staged_quote=apply_staged_quote,
        )

    async def send_approval_message(
        self,
        group_id: str,
        prompt_text: str,
        keyboard: InlineKeyboard,
        *,
        reply_to_msg_id: str = "",
    ) -> SendResult:
        return await self.rest_client.send_approval_message(
            group_id,
            prompt_text,
            keyboard,
            reply_to_msg_id=reply_to_msg_id,
        )

    async def send_proactive_group_message(self, group_id: str, text: str) -> SendResult:
        return await self.rest_client.send_proactive_group_message(group_id, text)

    async def send_group_media(
        self,
        group_id: str,
        *,
        local_path: Optional[str | Path] = None,
        url: Optional[str] = None,
        file_type: Optional[int] = None,
        caption: str = "",
        reply_to_msg_id: str = "",
    ) -> SendResult:
        return await self.rest_client.send_group_media(
            group_id,
            local_path=local_path,
            url=url,
            file_type=file_type,
            caption=caption,
            reply_to_msg_id=reply_to_msg_id,
        )

    # ------------------------------------------------------------------
    # 2. 双传输生命周期（websocket vs webhook）
    # ------------------------------------------------------------------

    async def run_forever(self) -> None:
        if str(self.config.transport or "websocket").strip().lower() == "webhook":
            await self.webhook_transport.run_forever()
            return
        await self.ws_transport.run_forever()

    def stop(self) -> None:
        self.ws_transport.stop()
        self.webhook_transport.request_stop()

    async def _serve_ws_connection(self, ws: Any) -> bool:
        return await self.ws_transport.serve_ws_connection(ws)

    # ------------------------------------------------------------------
    # 3. 事件归一化、去重与业务回调分发
    # ------------------------------------------------------------------

    def _record_dedup(self, message_id: str, mode: str) -> bool:
        prev = self._dedup_window.get(message_id)
        if prev is not None:
            if prev == "mention" or mode == "passive":
                self._dedup_window.move_to_end(message_id)
                return False
        self._dedup_window[message_id] = mode
        self._dedup_window.move_to_end(message_id)
        while len(self._dedup_window) > self._dedup_max_size:
            self._dedup_window.popitem(last=False)
        return True

    def _handle_ready(self, payload: Dict[str, Any]) -> None:
        sid = str(payload.get("session_id") or "").strip()
        if sid:
            self.session_id = sid
        bot = payload.get("user") if isinstance(payload.get("user"), dict) else {}
        if not bot and isinstance(payload.get("bot"), dict):
            bot = payload.get("bot") or {}
        for key in ("id", "openid", "user_openid", "member_openid"):
            val = str(bot.get(key) or "").strip()
            if val:
                self.bot_ids.add(val)
        primary = str(
            bot.get("member_openid")
            or bot.get("user_openid")
            or bot.get("openid")
            or bot.get("id")
            or self.bot_id
            or ""
        ).strip()
        if primary:
            self.bot_id = primary
        uname = _clean_ctrl(bot.get("username") or bot.get("name") or "", 80)
        if uname:
            self.bot_username = uname
        logger.info(
            "QQ READY received: session_established=%s bot_id_ready=%s",
            bool(self.session_id),
            bool(self.bot_id),
        )

    def _is_dm_sender_allowed(self, user_openid: str) -> bool:
        uid = str(user_openid or "").strip()
        if not uid:
            return False
        policy = str(self.config.dm_policy or "disabled").strip().lower()
        if policy == "disabled":
            return False
        if policy == "open":
            return True
        return uid in set(self.config.dm_allowed_users)

    def parse_group_event(
        self, event_type: str, payload: Dict[str, Any]
    ) -> Optional[InboundGroupEvent]:
        return parse_group_event_payload(
            event_type,
            payload,
            bot_id=self.bot_id,
            bot_ids=self.bot_ids,
            bot_username=self.bot_username,
            event_logger=logger,
        )

    def parse_c2c_event(self, payload: Dict[str, Any]) -> Optional[InboundGroupEvent]:
        return parse_c2c_event_payload(payload, bot_ids=self.bot_ids)

    async def handle_dispatch(self, event_type: str, payload: Dict[str, Any]) -> None:
        if event_type == "READY":
            self._handle_ready(payload)
            return
        if event_type == "RESUMED":
            logger.info("QQ WebSocket session resumed")
            return
        if event_type == "INTERACTION_CREATE":
            await self._handle_interaction_create(payload)
            return
        if event_type == "C2C_MESSAGE_CREATE":
            event = self.parse_c2c_event(payload)
            if event is None or event.author_is_bot:
                return
            if not self._is_dm_sender_allowed(event.sender_id):
                logger.info(
                    "Ignored C2C DM from non-allowlisted user_openid=%s (dm_policy=%s)",
                    event.sender_id,
                    self.config.dm_policy,
                )
                return
            if not self._record_dedup(event.message_id, "mention"):
                return
            if self._on_inbound is not None:
                await self._on_inbound(event)
            return
        if event_type in ("GROUP_MESSAGE_CREATE", "GROUP_AT_MESSAGE_CREATE"):
            event = self.parse_group_event(event_type, payload)
            if event is None or event.author_is_bot:
                return
            mode = "mention" if event.mentions_bot else "passive"
            if not self._record_dedup(event.message_id, mode):
                return
            if self._on_inbound is not None:
                await self._on_inbound(event)

    async def _handle_interaction_create(self, payload: Dict[str, Any]) -> None:
        if not isinstance(payload, dict):
            return
        interaction_id = _clean_ctrl(payload.get("id") or "", 256)
        group_id = _clean_ctrl(payload.get("group_openid") or "", 160)
        data_obj = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        resolved = data_obj.get("resolved") if isinstance(data_obj.get("resolved"), dict) else {}
        author = payload.get("author") if isinstance(payload.get("author"), dict) else {}

        sender_id = _clean_ctrl(
            payload.get("group_member_openid")
            or payload.get("user_openid")
            or resolved.get("user_id")
            or author.get("member_openid")
            or author.get("user_openid")
            or author.get("id")
            or "",
            160,
        )
        if not group_id and sender_id:
            if not self._is_dm_sender_allowed(sender_id):
                return
            group_id = f"c2c:{sender_id}"
        button_data = _clean_ctrl(resolved.get("button_data") or data_obj.get("button_data") or "", 256)
        button_id = _clean_ctrl(resolved.get("button_id") or data_obj.get("button_id") or "", 128)

        if interaction_id:
            try:
                await self.ack_interaction(interaction_id)
            except Exception as exc:
                logger.warning("Failed to ACK QQ interaction (%s)", type(exc).__name__)

        if self._on_interaction is not None and group_id and sender_id and button_data:
            await self._on_interaction(
                InteractionEvent(
                    interaction_id=interaction_id,
                    group_id=group_id,
                    sender_id=sender_id,
                    button_data=button_data,
                    button_id=button_id,
                    timestamp=_parse_qq_timestamp(payload.get("timestamp")),
                )
            )


__all__ = [
    "ChunkedUploadHook",
    "HttpRequester",
    "InboundCallback",
    "InteractionCallback",
    "MAX_MESSAGE_LENGTH",
    "MAX_SINGLE_UPLOAD_BYTES",
    "OP_CALLBACK_VALIDATION",
    "OP_DISPATCH",
    "OP_HEARTBEAT",
    "OP_HEARTBEAT_ACK",
    "OP_HELLO",
    "OP_HTTP_CALLBACK_ACK",
    "OP_IDENTIFY",
    "OP_INVALID_SESSION",
    "OP_RECONNECT",
    "OP_RESUME",
    "QQApiError",
    "QQOfficialGateway",
    "QQRestClient",
    "QQWebSocketTransport",
    "QQWebhookEd25519Crypto",
    "QQWebhookTransport",
    "WebhookCryptoProtocol",
    "_clean_ctrl",
    "_default_http_requester",
    "_extract_reply_to_id",
    "_normalize_ref_value",
    "_parse_qq_timestamp",
    "_strip_markdown_to_plain",
    "collect_mention_info",
    "derive_qq_ed25519_seed",
    "extract_message_auth_token",
    "extract_native_reference_id",
    "parse_attachments",
    "parse_c2c_event_payload",
    "parse_group_event_payload",
    "split_qq_message_chunks",
]
