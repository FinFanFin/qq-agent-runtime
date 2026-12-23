"""QQ 官方 Bot API v2 REST 客户端（OAuth 单飞鉴权、出站引用解耦、Markdown 降级与富媒体发送）。"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import mimetypes
import time
import urllib.error
import urllib.request
import uuid
from collections import OrderedDict
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple

from group_history import (
    GroupHistoryStore,
    get_staged_quote_selection,
    is_safe_download_url,
    mark_quote_selection_consumed,
)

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
    _strip_markdown_to_plain,
    extract_native_reference_id,
    split_qq_message_chunks,
)

logger = logging.getLogger(__name__)

_PROACTIVE_QUOTA_CODES = {"304023", "304024", "40054002", "22009", "304022"}
_EXPIRED_MSG_ID_CODES = {"40034005", "304103"}


class QQApiError(RuntimeError):
    """QQ REST API 调用错误（仅保留状态码、官方错误码与脱敏错误描述）。"""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 0,
        api_code: str = "",
        uncertain_delivery: bool = False,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.api_code = api_code
        self.uncertain_delivery = uncertain_delivery


HttpRequester = Callable[
    [str, str, Dict[str, str], Optional[Dict[str, Any]]],
    Awaitable[Tuple[int, Any]],
]
InboundCallback = Callable[[InboundGroupEvent], Awaitable[None]]
InteractionCallback = Callable[[InteractionEvent], Awaitable[None]]
ChunkedUploadHook = Callable[[str, Path, int], Awaitable[str]]


async def _default_http_requester(
    method: str,
    url: str,
    headers: Dict[str, str],
    json_body: Optional[Dict[str, Any]],
) -> Tuple[int, Any]:
    data = json.dumps(json_body, ensure_ascii=False).encode("utf-8") if json_body is not None else None
    req_headers = dict(headers)
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")

    try:
        import httpx  # type: ignore

        timeout = httpx.Timeout(connect=10.0, read=45.0, write=30.0, pool=10.0)
        async with httpx.AsyncClient(timeout=timeout) as client:
            resp = await client.request(method.upper(), url, content=data, headers=req_headers)
            try:
                parsed = resp.json()
            except Exception:
                parsed = resp.text
            return int(resp.status_code), parsed
    except ImportError:
        pass
    except Exception as exc:
        if "timeout" in type(exc).__name__.lower() or isinstance(exc, asyncio.TimeoutError):
            raise QQApiError(
                f"QQ REST request timed out ({method} {url})",
                uncertain_delivery=True,
            ) from exc
        raise

    def _sync_urllib() -> Tuple[int, Any]:
        req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=45.0) as resp:
                raw_bytes = resp.read()
                status = int(getattr(resp, "status", 200))
        except urllib.error.HTTPError as exc:
            status = int(exc.code)
            raw_bytes = exc.read()
        except TimeoutError as exc:
            raise QQApiError(
                f"QQ REST request timed out ({method} {url})",
                uncertain_delivery=True,
            ) from exc
        text = raw_bytes.decode("utf-8", errors="replace")
        try:
            return status, json.loads(text)
        except json.JSONDecodeError:
            return status, text

    return await asyncio.to_thread(_sync_urllib)


class QQRestClient:
    """QQ 官方 REST 客户端：单飞 OAuth Token 刷新 + 幂等账本出站发送。"""

    def __init__(
        self,
        config: QQGatewayConfig,
        history_store: GroupHistoryStore,
        *,
        http_requester: Optional[HttpRequester] = None,
        chunked_upload_hook: Optional[ChunkedUploadHook] = None,
        clock: Callable[[], float] = time.time,
        bot_username_getter: Optional[Callable[[], str]] = None,
    ) -> None:
        self.config = config
        self.history_store = history_store
        self._http = http_requester or _default_http_requester
        self._chunked_upload_hook = chunked_upload_hook
        self._clock = clock
        self._bot_username_getter = bot_username_getter or (lambda: config.bot_name)

        self._token_lock = asyncio.Lock()
        self._access_token: str = ""
        self._token_expires_at: float = 0.0

        self._msg_seq_counters: "OrderedDict[str, int]" = OrderedDict()
        self._msg_seq_max_size = 2048

    async def get_access_token(self, *, force_refresh: bool = False) -> str:
        now = self._clock()
        if not force_refresh and self._access_token and (self._token_expires_at - now) > 60.0:
            return self._access_token

        async with self._token_lock:
            now = self._clock()
            if not force_refresh and self._access_token and (self._token_expires_at - now) > 60.0:
                return self._access_token

            status, data = await self._http(
                "POST",
                self.config.token_url,
                {},
                {
                    "appId": self.config.app_id,
                    "clientSecret": self.config.client_secret,
                },
            )
            if status >= 400 or not isinstance(data, dict) or not data.get("access_token"):
                code = str(data.get("code", "")) if isinstance(data, dict) else ""
                msg = (
                    _clean_ctrl(data.get("message", "token_fetch_failed"))
                    if isinstance(data, dict)
                    else "token_fetch_failed"
                )
                raise QQApiError(
                    f"Failed to obtain QQ access token (HTTP {status} code={code} msg={msg})",
                    status_code=status,
                    api_code=code,
                )

            token = str(data["access_token"]).strip()
            expires_in = float(data.get("expires_in", 7200) or 7200)
            self._access_token = token
            self._token_expires_at = self._clock() + max(120.0, expires_in)
            return self._access_token

    async def api_request(
        self,
        method: str,
        path: str,
        body: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        token = await self.get_access_token()
        url = path if path.startswith("http") else f"{self.config.api_base}{path}"
        headers = {"Authorization": f"QQBot {token}"}
        status, data = await self._http(method, url, headers, body)
        if status == 401:
            token = await self.get_access_token(force_refresh=True)
            headers = {"Authorization": f"QQBot {token}"}
            status, data = await self._http(method, url, headers, body)

        if status >= 400:
            api_code = str(data.get("code", "")) if isinstance(data, dict) else ""
            err_msg = (
                _clean_ctrl(data.get("message") or data.get("msg") or f"HTTP {status}")
                if isinstance(data, dict)
                else _clean_ctrl(data or f"HTTP {status}")
            )
            raise QQApiError(
                f"QQ API {method} {path} failed [{status}] code={api_code}: {err_msg}",
                status_code=status,
                api_code=api_code,
            )
        return data if isinstance(data, dict) else {"raw": data}

    async def get_gateway_url(self) -> str:
        data = await self.api_request("GET", "/gateway")
        ws_url = str(data.get("url") or "").strip()
        if not ws_url:
            raise QQApiError("QQ /gateway response missing 'url'")
        return ws_url

    async def ack_interaction(self, interaction_id: str) -> None:
        iid = str(interaction_id or "").strip()
        if not iid:
            return
        await self.api_request("PUT", f"/interactions/{iid}", {"code": 0})

    def _next_msg_seq(self, msg_id: str) -> int:
        seq = self._msg_seq_counters.get(msg_id, 0) + 1
        self._msg_seq_counters[msg_id] = seq
        self._msg_seq_counters.move_to_end(msg_id)
        while len(self._msg_seq_counters) > self._msg_seq_max_size:
            self._msg_seq_counters.popitem(last=False)
        return seq

    @staticmethod
    def _is_proactive_quota_error(exc: QQApiError) -> bool:
        if exc.status_code == 429 or exc.api_code in _PROACTIVE_QUOTA_CODES:
            return True
        low = str(exc).lower()
        return any(k in low for k in ("quota", "主动消息", "frequency", "rate limit", "超出限制"))

    @staticmethod
    def _is_expired_msg_id_error(exc: QQApiError) -> bool:
        if exc.api_code in _EXPIRED_MSG_ID_CODES:
            return True
        low = str(exc).lower()
        return "msg_id已过期" in low or "消息id已过期" in low

    @staticmethod
    def _is_markdown_or_keyboard_rejected(exc: QQApiError) -> bool:
        if exc.uncertain_delivery:
            return False
        if exc.status_code not in (400, 403):
            return False
        low = str(exc).lower()
        return any(
            k in low
            for k in ("markdown", "keyboard", "msg_type", "权限", "permission", "not allowed", "template")
        )

    @staticmethod
    def _messages_endpoint(chat_id: str) -> str:
        cid = str(chat_id or "").strip()
        if cid.startswith("c2c:"):
            return f"/v2/users/{cid[4:]}/messages"
        return f"/v2/groups/{cid}/messages"

    @staticmethod
    def _files_endpoint(chat_id: str) -> str:
        cid = str(chat_id or "").strip()
        if cid.startswith("c2c:"):
            return f"/v2/users/{cid[4:]}/files"
        return f"/v2/groups/{cid}/files"

    async def _post_single_text_chunk(
        self,
        *,
        group_id: str,
        chunk: str,
        reply_to_msg_id: str = "",
        reference_id: str = "",
        use_markdown: bool = True,
        keyboard: Optional[InlineKeyboard] = None,
    ) -> Dict[str, Any]:
        passive_mid = str(reply_to_msg_id or "").strip()
        endpoint = self._messages_endpoint(group_id)

        def _make_body(md: bool, include_passive: bool, include_kb: bool) -> Dict[str, Any]:
            if md:
                body: Dict[str, Any] = {
                    "msg_type": 2,
                    "markdown": {"content": chunk},
                }
                if include_kb and keyboard is not None:
                    body["keyboard"] = keyboard.to_qq_dict()
            else:
                body = {
                    "msg_type": 0,
                    "content": _strip_markdown_to_plain(chunk),
                }
            if include_passive and passive_mid:
                body["msg_id"] = passive_mid
                body["msg_seq"] = self._next_msg_seq(passive_mid)
            if reference_id:
                body["message_reference"] = {"message_id": reference_id}
            return body

        want_md = bool(use_markdown and self.config.markdown_support)
        want_kb = bool(keyboard is not None and self.config.use_approval_keyboard and want_md)

        try:
            return await self.api_request(
                "POST",
                endpoint,
                _make_body(want_md, True, want_kb),
            )
        except QQApiError as exc:
            if exc.uncertain_delivery:
                raise
            if want_md and self._is_markdown_or_keyboard_rejected(exc):
                logger.info("QQ Markdown/Keyboard rejected; falling back to plain text msg_type=0")
                return await self.api_request(
                    "POST",
                    endpoint,
                    _make_body(False, True, False),
                )
            if passive_mid and self._is_expired_msg_id_error(exc):
                logger.warning("QQ passive msg_id expired; retrying once without msg_id")
                return await self.api_request(
                    "POST",
                    endpoint,
                    _make_body(want_md, False, want_kb),
                )
            raise

    def _persist_outbound_native_ref(self, row_id: int, native_ref: str) -> None:
        try:
            with self.history_store._connection() as conn:
                conn.execute(
                    "UPDATE group_messages SET native_reference_id = COALESCE(native_reference_id, ?) WHERE id = ?",
                    (native_ref, int(row_id)),
                )
        except Exception:
            pass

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
        """分段发送群文本/Markdown 回复，联动 staged qq_quote 与账本外发状态机。"""
        chunks = split_qq_message_chunks(text, MAX_MESSAGE_LENGTH)
        if not chunks:
            return SendResult(success=False, error="Empty outbound text")

        staged_quote: Optional[Dict[str, Any]] = None
        first_ref_id = str(explicit_reference_id or "").strip()
        if apply_staged_quote and not first_ref_id and reply_to_msg_id:
            try:
                staged_quote = get_staged_quote_selection(
                    self.history_store.path,
                    platform="qqbot",
                    group_id=group_id,
                    current_message_id=reply_to_msg_id,
                )
                if staged_quote:
                    first_ref_id = str(staged_quote.get("target_reference_id") or "").strip()
            except Exception as exc:
                logger.warning("Failed to check staged quote selection (%s)", type(exc).__name__)

        last_mid = ""
        last_ref = ""
        sent_count = 0
        bot_name = self._bot_username_getter()

        for idx, chunk in enumerate(chunks):
            ref_for_chunk = first_ref_id if idx == 0 else ""
            req_id = f"qq_{uuid.uuid4().hex}"
            self.history_store.begin_outbound_delivery(
                request_id=req_id,
                platform="qqbot",
                group_id=group_id,
                content=chunk,
                reply_to_id=reply_to_msg_id,
                reference_to_id=ref_for_chunk,
            )
            try:
                resp = await self._post_single_text_chunk(
                    group_id=group_id,
                    chunk=chunk,
                    reply_to_msg_id=reply_to_msg_id,
                    reference_id=ref_for_chunk,
                    use_markdown=self.config.markdown_support,
                    keyboard=keyboard if idx == 0 else None,
                )
            except QQApiError as exc:
                self.history_store.fail_outbound_delivery(request_id=req_id, error=str(exc))
                quota_hit = self._is_proactive_quota_error(exc)
                return SendResult(
                    success=False,
                    error=str(exc),
                    status_code=exc.status_code,
                    retryable=False if exc.uncertain_delivery else (exc.status_code >= 500),
                    quota_exceeded=quota_hit,
                    chunks_sent=sent_count,
                )
            except Exception as exc:
                self.history_store.fail_outbound_delivery(
                    request_id=req_id, error=f"{type(exc).__name__}: {exc}"
                )
                return SendResult(
                    success=False,
                    error=f"{type(exc).__name__}: {exc}",
                    retryable=False,
                    chunks_sent=sent_count,
                )

            last_mid = str(resp.get("id") or "").strip()
            last_ref = extract_native_reference_id(resp)
            bot_row_id = self.history_store.complete_outbound_delivery(
                request_id=req_id,
                platform="qqbot",
                group_id=group_id,
                content=chunk,
                provider_message_id=last_mid,
                reply_to_id=ref_for_chunk or reply_to_msg_id,
                bot_name=bot_name,
                sent_at=self._clock(),
            )
            if last_ref and bot_row_id:
                self._persist_outbound_native_ref(bot_row_id, last_ref)

            sent_count += 1
            if idx == 0 and staged_quote is not None:
                mark_quote_selection_consumed(
                    self.history_store.path,
                    platform="qqbot",
                    group_id=group_id,
                    current_message_id=reply_to_msg_id,
                    outbound_message_id=last_mid,
                )

        return SendResult(
            success=True,
            message_id=last_mid,
            native_reference_id=last_ref,
            chunks_sent=sent_count,
        )

    async def send_approval_message(
        self,
        group_id: str,
        prompt_text: str,
        keyboard: InlineKeyboard,
        *,
        reply_to_msg_id: str = "",
    ) -> SendResult:
        return await self.send_group_text(
            group_id,
            prompt_text,
            reply_to_msg_id=reply_to_msg_id,
            keyboard=keyboard,
            apply_staged_quote=False,
        )

    async def send_proactive_group_message(self, group_id: str, text: str) -> SendResult:
        """显式主动推送（Cron / 后台长任务完成回推）：不带 msg_id 并明确捕获上报主动配额超限错误。"""
        result = await self.send_group_text(group_id, text, reply_to_msg_id="")
        if not result.success and result.quota_exceeded:
            logger.warning(
                "QQ proactive group push blocked by platform quota for group=%s: %s",
                group_id,
                result.error,
            )
        return result

    @staticmethod
    def _guess_qq_file_type(filename: str, mime_type: str = "") -> int:
        """QQ 富媒体 file_type: 1=图片, 2=视频, 3=语音, 4=文件。"""
        mime = (mime_type or mimetypes.guess_type(filename)[0] or "").lower()
        if mime.startswith("image/"):
            return 1
        if mime.startswith("video/"):
            return 2
        if mime.startswith("audio/"):
            return 3
        return 1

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
        """上传富媒体（POST /v2/groups/{id}/files）并发送 msg_type=7 消息。"""
        upload_body: Dict[str, Any] = {"srv_send_msg": False}
        file_info = ""
        summary_label = "[图片]"

        if local_path is not None:
            p = Path(local_path).expanduser().resolve()
            if not p.is_file():
                return SendResult(success=False, error=f"Media file not found: {p.name}")
            size = p.stat().st_size
            eff_type = file_type or self._guess_qq_file_type(p.name)
            summary_label = f"[媒体: {p.name}]"
            if size > MAX_SINGLE_UPLOAD_BYTES:
                if self._chunked_upload_hook is not None:
                    file_info = await self._chunked_upload_hook(group_id, p, eff_type)
                else:
                    return SendResult(
                        success=False,
                        error=(
                            f"Media file {p.name} ({size} bytes) exceeds 10 MiB single-upload limit; "
                            "chunked upload hook is not configured."
                        ),
                    )
            else:
                upload_body["file_type"] = eff_type
                upload_body["file_data"] = base64.b64encode(p.read_bytes()).decode("ascii")
        elif url:
            clean_url = str(url).strip()
            if not is_safe_download_url(clean_url):
                return SendResult(success=False, error="Media URL blocked by SSRF safety policy")
            eff_type = file_type or self._guess_qq_file_type(clean_url)
            upload_body["file_type"] = eff_type
            upload_body["url"] = clean_url
        else:
            return SendResult(success=False, error="Either local_path or url is required")

        try:
            if not file_info:
                up_resp = await self.api_request(
                    "POST", self._files_endpoint(group_id), upload_body
                )
                file_info = str(up_resp.get("file_info") or "").strip()
                if not file_info:
                    return SendResult(success=False, error="QQ file upload returned empty file_info")

            msg_body: Dict[str, Any] = {
                "msg_type": 7,
                "content": caption.strip() or " ",
                "media": {"file_info": file_info},
            }
            if reply_to_msg_id:
                msg_body["msg_id"] = reply_to_msg_id
                msg_body["msg_seq"] = self._next_msg_seq(reply_to_msg_id)

            req_id = f"qq_media_{uuid.uuid4().hex}"
            recorded_text = f"{caption.strip()} {summary_label}".strip()
            self.history_store.begin_outbound_delivery(
                request_id=req_id,
                platform="qqbot",
                group_id=group_id,
                content=recorded_text,
                reply_to_id=reply_to_msg_id,
            )
            try:
                send_resp = await self.api_request(
                    "POST", self._messages_endpoint(group_id), msg_body
                )
            except Exception as send_exc:
                self.history_store.fail_outbound_delivery(request_id=req_id, error=str(send_exc))
                raise

            mid = str(send_resp.get("id") or "").strip()
            self.history_store.complete_outbound_delivery(
                request_id=req_id,
                platform="qqbot",
                group_id=group_id,
                content=recorded_text,
                provider_message_id=mid,
                reply_to_id=reply_to_msg_id,
                bot_name=self._bot_username_getter(),
                sent_at=self._clock(),
            )
            return SendResult(success=True, message_id=mid, chunks_sent=1)
        except QQApiError as exc:
            return SendResult(
                success=False,
                error=str(exc),
                status_code=exc.status_code,
                quota_exceeded=self._is_proactive_quota_error(exc),
            )
        except Exception as exc:
            return SendResult(success=False, error=f"{type(exc).__name__}: {exc}")
