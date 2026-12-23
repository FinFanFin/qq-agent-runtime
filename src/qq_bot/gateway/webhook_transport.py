"""官方 QQ Bot API v2 HTTP Webhook 回调传输服务（纯标准库 asyncio HTTP/1.1 + Ed25519 验签）。

严格遵循 QQ 开放平台 Webhook v2 规范与安全红线：
1. 32 字节 Ed25519 私钥种子派生：将 `client_secret` UTF-8 字节循环重复拼接至长度 `>= 32` 后截取前 32 字节；
2. 优先使用 `cryptography`，备选 `PyNaCl`，支持测试注入 `crypto=`；
3. 仅响应 `POST <webhook.path>`，严格读取原始 HTTP Body 字节流（支持 `Content-Length` 与 `chunked`），
   限制 Header 行数/行长与 `max_body_bytes`（超限返回 `413`）；
4. 严禁在任何日志或错误响应中打印原始请求体、`client_secret` 或 `message_scene.ext`；
5. `op == 13`（回调地址验证）：使用私钥对 `(event_ts + plain_token)` 签名并返回 `{"plain_token", "signature"}`；
6. `op == 0`（事件推送）：强制通过 Ed25519 验签与时间戳偏差校验（失败返回 `401`），
   将 `gateway.handle_dispatch(t, d)` 放入后台受追踪 `asyncio.Task` 异步执行并立即返回 `{"op": 12}` ACK。
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import time
import urllib.parse
from http import HTTPStatus
from typing import Any, Awaitable, Callable, Dict, Optional, Protocol, Set, Tuple, runtime_checkable

from qq_bot.config import QQGatewayConfig, QQWebhookConfig

logger = logging.getLogger(__name__)

OP_DISPATCH = 0
OP_HTTP_CALLBACK_ACK = 12
OP_CALLBACK_VALIDATION = 13

_MAX_HEADER_LINES = 64
_MAX_HEADER_LINE_BYTES = 8192
# 严格约束 op=13 回调验证参数字符集，彻底阻断未认证调用者借 op=13 构造 JSON 正文签名预言机（Signing Oracle）
_OP13_EVENT_TS_RE = re.compile(r"^\d{1,20}$")
_OP13_PLAIN_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def derive_qq_ed25519_seed(client_secret: str) -> bytes:
    """按 QQ 官方 Webhook v2 规范由 AppSecret 派生 32 字节 Ed25519 私钥种子。"""
    raw = str(client_secret or "").encode("utf-8")
    if not raw:
        raise ValueError("QQ client_secret must not be empty for Ed25519 seed derivation")
    seed = raw
    while len(seed) < 32:
        seed = seed + raw
    return seed[:32]


@runtime_checkable
class WebhookCryptoProtocol(Protocol):
    def sign(self, message: bytes) -> bytes: ...

    def verify(self, signature: bytes, message: bytes) -> bool: ...


class QQWebhookEd25519Crypto:
    """标准 Ed25519 签名/验签封装（优先 `cryptography`，备选 `PyNaCl`）。"""

    def __init__(self, seed: bytes) -> None:
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise ValueError("Ed25519 seed must be exactly 32 bytes")
        raw_seed = bytes(seed)
        self.backend = ""
        self._sign_fn: Callable[[bytes], bytes]
        self._verify_fn: Callable[[bytes, bytes], bool]
        self._pub_bytes: bytes

        try:
            from cryptography.exceptions import InvalidSignature  # type: ignore
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # type: ignore
                Ed25519PrivateKey,
            )
            from cryptography.hazmat.primitives.serialization import (  # type: ignore
                Encoding,
                PublicFormat,
            )

            priv = Ed25519PrivateKey.from_private_bytes(raw_seed)
            pub = priv.public_key()
            self._pub_bytes = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)

            def _crypto_sign(msg: bytes) -> bytes:
                return bytes(priv.sign(msg))

            def _crypto_verify(sig: bytes, msg: bytes) -> bool:
                if len(sig) != 64:
                    return False
                try:
                    pub.verify(sig, msg)
                    return True
                except InvalidSignature:
                    return False

            self._sign_fn = _crypto_sign
            self._verify_fn = _crypto_verify
            self.backend = "cryptography"
            return
        except ImportError:
            pass

        try:
            from nacl.exceptions import BadSignatureError  # type: ignore
            from nacl.signing import SigningKey  # type: ignore

            sk = SigningKey(raw_seed)
            vk = sk.verify_key
            self._pub_bytes = bytes(vk)

            def _nacl_sign(msg: bytes) -> bytes:
                return bytes(sk.sign(msg).signature)

            def _nacl_verify(sig: bytes, msg: bytes) -> bool:
                if len(sig) != 64:
                    return False
                try:
                    vk.verify(msg, sig)
                    return True
                except BadSignatureError:
                    return False

            self._sign_fn = _nacl_sign
            self._verify_fn = _nacl_verify
            self.backend = "pynacl"
            return
        except ImportError as exc:
            raise RuntimeError(
                "QQ Webhook Ed25519 signing/verification requires 'cryptography' (or 'PyNaCl'). "
                "Install it via: pip install 'cryptography>=42.0.0'"
            ) from exc

    @classmethod
    def from_client_secret(cls, client_secret: str) -> "QQWebhookEd25519Crypto":
        return cls(derive_qq_ed25519_seed(client_secret))

    def public_key_bytes(self) -> bytes:
        return self._pub_bytes

    def sign(self, message: bytes) -> bytes:
        return self._sign_fn(bytes(message))

    def sign_hex(self, message: bytes) -> str:
        return self.sign(message).hex().lower()

    def verify(self, signature: bytes, message: bytes) -> bool:
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 64:
            return False
        return self._verify_fn(bytes(signature), bytes(message))


class _HTTPWebhookError(Exception):
    def __init__(
        self,
        status: int,
        error_code: str,
        message: str,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.status = status
        self.error_code = error_code
        self.http_message = message
        self.extra_headers = extra_headers or {}
        super().__init__(message)


class QQWebhookTransport:
    """纯标准库 asyncio HTTP/1.1 QQ 官方 Webhook 回调传输服务。"""

    def __init__(
        self,
        config: QQGatewayConfig,
        *,
        on_dispatch: Callable[[str, Dict[str, Any]], Awaitable[None]],
        on_seq: Optional[Callable[[int], None]] = None,
        crypto: Optional[WebhookCryptoProtocol] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self._on_dispatch = on_dispatch
        self._on_seq = on_seq
        self._crypto: Optional[WebhookCryptoProtocol] = crypto
        self._clock = clock

        self._server: Optional[asyncio.AbstractServer] = None
        self._stop_event: Optional[asyncio.Event] = None
        self._stopping = False
        self._bound_port: int = int(config.webhook.port)
        self._dispatch_tasks: Set[asyncio.Task[Any]] = set()

    @property
    def webhook_config(self) -> QQWebhookConfig:
        return self.config.webhook

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def endpoint_url(self) -> str:
        host = self.webhook_config.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self._bound_port}{self.webhook_config.path}"

    def _get_or_init_crypto(self) -> WebhookCryptoProtocol:
        if self._crypto is None:
            self._crypto = QQWebhookEd25519Crypto.from_client_secret(self.config.client_secret)
        return self._crypto

    async def start(self) -> None:
        if self._server is not None:
            return
        if self.webhook_config.verify_signature:
            self._get_or_init_crypto()

        self._stopping = False
        self._stop_event = asyncio.Event()
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.webhook_config.host,
            port=self.webhook_config.port,
        )
        sockets = self._server.sockets or []
        if sockets:
            sockname = sockets[0].getsockname()
            if isinstance(sockname, tuple) and len(sockname) >= 2:
                self._bound_port = int(sockname[1])
        logger.info(
            "QQWebhookTransport listening on %s (verify_signature=%s, max_skew=%ds)",
            self.endpoint_url,
            self.webhook_config.verify_signature,
            self.webhook_config.max_timestamp_skew_seconds,
        )

    def request_stop(self) -> None:
        self._stopping = True
        if self._stop_event is not None:
            self._stop_event.set()
        if self._server is not None:
            self._server.close()

    async def run_forever(self) -> None:
        await self.start()
        assert self._stop_event is not None
        try:
            if not self._stopping:
                await self._stop_event.wait()
        finally:
            await self.stop()

    async def stop(self) -> None:
        self.request_stop()
        srv = self._server
        self._server = None
        if srv is not None:
            srv.close()
            try:
                await asyncio.wait_for(srv.wait_closed(), timeout=3.0)
            except Exception:
                pass

        if self._dispatch_tasks:
            pending = list(self._dispatch_tasks)
            _, still_pending = await asyncio.wait(pending, timeout=5.0)
            for task in still_pending:
                task.cancel()
            if still_pending:
                await asyncio.gather(*still_pending, return_exceptions=True)

    # ------------------------------------------------------------------
    # HTTP/1.1 原始字节流解析与响应工具
    # ------------------------------------------------------------------

    async def _read_http_request(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> Optional[Tuple[str, str, Dict[str, str], bytes]]:
        try:
            req_line_raw = await asyncio.wait_for(reader.readline(), timeout=15.0)
        except asyncio.TimeoutError as exc:
            raise _HTTPWebhookError(408, "request_timeout", "Request timeout") from exc

        if not req_line_raw:
            return None
        if len(req_line_raw) > _MAX_HEADER_LINE_BYTES:
            raise _HTTPWebhookError(431, "request_line_too_long", "Request line too long")

        req_line = req_line_raw.decode("iso-8859-1", errors="replace").strip()
        parts = req_line.split()
        if len(parts) < 2:
            raise _HTTPWebhookError(400, "bad_request", "Malformed HTTP request line")
        method = parts[0].upper()
        raw_target = parts[1]

        headers: Dict[str, str] = {}
        for _ in range(_MAX_HEADER_LINES):
            try:
                hline = await asyncio.wait_for(reader.readline(), timeout=10.0)
            except asyncio.TimeoutError as exc:
                raise _HTTPWebhookError(408, "header_timeout", "Header read timeout") from exc
            if not hline:
                raise _HTTPWebhookError(400, "bad_request", "Unexpected EOF in HTTP headers")
            if len(hline) > _MAX_HEADER_LINE_BYTES:
                raise _HTTPWebhookError(431, "header_too_large", "Header line too large")
            if hline in (b"\r\n", b"\n"):
                break
            decoded = hline.decode("iso-8859-1", errors="replace")
            if ":" not in decoded:
                continue
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        else:
            raise _HTTPWebhookError(431, "too_many_headers", "Too many HTTP headers")

        # 路由先行校验：避免向无关路径或错误方法读取大请求体
        path = urllib.parse.urlsplit(raw_target).path
        if path != self.webhook_config.path:
            raise _HTTPWebhookError(404, "not_found", "Not found")
        if method != "POST":
            raise _HTTPWebhookError(
                405,
                "method_not_allowed",
                "Method not allowed",
                extra_headers={"Allow": "POST"},
            )

        if "100-continue" in headers.get("expect", "").lower():
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            await writer.drain()

        max_bytes = max(1, int(self.webhook_config.max_body_bytes))
        te = headers.get("transfer-encoding", "").lower()
        if "chunked" in te:
            raw_body = await self._read_chunked_body(reader, max_bytes=max_bytes)
        elif "content-length" in headers:
            try:
                clen = int(headers["content-length"])
            except ValueError as exc:
                raise _HTTPWebhookError(400, "bad_request", "Invalid Content-Length") from exc
            if clen < 0:
                raise _HTTPWebhookError(400, "bad_request", "Negative Content-Length")
            if clen > max_bytes:
                raise _HTTPWebhookError(413, "payload_too_large", "Payload too large")
            try:
                raw_body = (
                    await asyncio.wait_for(reader.readexactly(clen), timeout=15.0)
                    if clen
                    else b""
                )
            except asyncio.TimeoutError as exc:
                raise _HTTPWebhookError(408, "body_timeout", "Body read timeout") from exc
            except asyncio.IncompleteReadError as exc:
                raise _HTTPWebhookError(400, "bad_request", "Incomplete request body") from exc
        else:
            raw_body = b""

        return method, path, headers, raw_body

    async def _read_chunked_body(
        self,
        reader: asyncio.StreamReader,
        *,
        max_bytes: int,
    ) -> bytes:
        buf = bytearray()
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not size_line:
                raise _HTTPWebhookError(400, "bad_request", "Incomplete chunked encoding")
            if len(size_line) > _MAX_HEADER_LINE_BYTES:
                raise _HTTPWebhookError(400, "bad_request", "Chunk size line too long")
            size_token = size_line.decode("ascii", errors="replace").split(";", 1)[0].strip()
            try:
                chunk_size = int(size_token, 16)
            except ValueError as exc:
                raise _HTTPWebhookError(400, "bad_request", "Invalid chunk size") from exc
            if chunk_size < 0:
                raise _HTTPWebhookError(400, "bad_request", "Negative chunk size")
            if chunk_size == 0:
                # 读取 chunked 终止空行（或可选 trailer headers）
                for _ in range(_MAX_HEADER_LINES):
                    trailer = await asyncio.wait_for(reader.readline(), timeout=5.0)
                    if not trailer or trailer in (b"\r\n", b"\n"):
                        break
                break
            if len(buf) + chunk_size > max_bytes:
                raise _HTTPWebhookError(413, "payload_too_large", "Chunked payload too large")
            try:
                chunk_data = await asyncio.wait_for(reader.readexactly(chunk_size), timeout=15.0)
                crlf = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
            except asyncio.IncompleteReadError as exc:
                raise _HTTPWebhookError(400, "bad_request", "Incomplete chunk body") from exc
            if crlf != b"\r\n":
                raise _HTTPWebhookError(400, "bad_request", "Malformed chunk delimiter")
            buf.extend(chunk_data)
        return bytes(buf)

    async def _write_json_response(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        payload: Dict[str, Any],
        *,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        try:
            phrase = HTTPStatus(status_code).phrase
        except ValueError:
            phrase = "Response"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hdr_lines = [
            f"HTTP/1.1 {status_code} {phrase}",
            "Content-Type: application/json; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
            "Connection: close",
        ]
        if extra_headers:
            for k, v in extra_headers.items():
                hdr_lines.append(f"{k}: {v}")
        head = ("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii")
        writer.write(head + body)
        await writer.drain()

    # ------------------------------------------------------------------
    # Ed25519 验签与 QQ Webhook OP 码分发
    # ------------------------------------------------------------------

    def _verify_ed25519_headers(self, headers: Dict[str, str], raw_body: bytes) -> bool:
        sig_hex = headers.get("x-signature-ed25519", "").strip()
        ts_str = headers.get("x-signature-timestamp", "").strip()
        if not sig_hex or not ts_str:
            return False
        if len(sig_hex) != 128:
            return False
        try:
            sig_bytes = bytes.fromhex(sig_hex)
        except ValueError:
            return False
        if len(sig_bytes) != 64:
            return False

        try:
            req_ts = int(ts_str)
        except ValueError:
            return False

        max_skew = int(self.webhook_config.max_timestamp_skew_seconds)
        if max_skew > 0:
            now_ts = self._clock()
            if abs(now_ts - req_ts) > max_skew:
                return False

        crypto = self._get_or_init_crypto()
        signed_msg = ts_str.encode("utf-8") + raw_body
        return bool(crypto.verify(sig_bytes, signed_msg))

    async def _run_dispatch_safe(self, event_type: str, payload: Dict[str, Any]) -> None:
        try:
            await self._on_dispatch(event_type, payload)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Unhandled error in QQ Webhook async dispatch handler for %s (%s)",
                event_type,
                type(exc).__name__,
            )

    def _spawn_dispatch_task(self, event_type: str, payload: Dict[str, Any]) -> None:
        task = asyncio.create_task(self._run_dispatch_safe(event_type, payload))
        self._dispatch_tasks.add(task)
        task.add_done_callback(self._dispatch_tasks.discard)

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            parsed = await self._read_http_request(reader, writer)
            if parsed is None:
                return
            _method, _path, headers, raw_body = parsed

            verify_required = bool(self.webhook_config.verify_signature)
            has_sig_headers = (
                "x-signature-ed25519" in headers or "x-signature-timestamp" in headers
            )
            if verify_required and has_sig_headers:
                if not self._verify_ed25519_headers(headers, raw_body):
                    raise _HTTPWebhookError(401, "unauthorized", "Invalid Ed25519 signature")

            if not raw_body:
                if verify_required and not has_sig_headers:
                    raise _HTTPWebhookError(401, "unauthorized", "Missing Ed25519 signature headers")
                raise _HTTPWebhookError(400, "bad_request", "Empty webhook body")

            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except Exception as exc:
                if verify_required and not has_sig_headers:
                    raise _HTTPWebhookError(401, "unauthorized", "Missing Ed25519 signature headers") from exc
                raise _HTTPWebhookError(400, "bad_request", "Invalid JSON payload") from exc

            if not isinstance(payload, dict) or not isinstance(payload.get("op"), int):
                if verify_required and not has_sig_headers:
                    raise _HTTPWebhookError(401, "unauthorized", "Missing Ed25519 signature headers")
                raise _HTTPWebhookError(400, "bad_request", "Webhook payload missing integer 'op'")

            op = int(payload["op"])

            if op == OP_CALLBACK_VALIDATION:
                d = payload.get("d")
                if not isinstance(d, dict):
                    raise _HTTPWebhookError(400, "bad_request", "Missing callback validation object 'd'")
                plain_token = str(d.get("plain_token") or "").strip()
                event_ts = str(d.get("event_ts") or "").strip()
                if not plain_token or not event_ts:
                    raise _HTTPWebhookError(
                        400,
                        "bad_request",
                        "Callback validation requires non-empty plain_token and event_ts",
                    )
                if not _OP13_EVENT_TS_RE.fullmatch(event_ts) or not _OP13_PLAIN_TOKEN_RE.fullmatch(
                    plain_token
                ):
                    raise _HTTPWebhookError(
                        400,
                        "bad_request",
                        "Invalid callback validation plain_token or event_ts format",
                    )
                sig_bytes = self._get_or_init_crypto().sign(
                    (event_ts + plain_token).encode("utf-8")
                )
                await self._write_json_response(
                    writer,
                    200,
                    {
                        "plain_token": plain_token,
                        "signature": sig_bytes.hex().lower(),
                    },
                )
                return

            # 除 op=13 外，所有事件推送在开启 verify_signature 时必须具备并通过前面验签
            if verify_required and not has_sig_headers:
                raise _HTTPWebhookError(401, "unauthorized", "Missing Ed25519 signature headers")

            if op == OP_DISPATCH:
                seq = payload.get("s")
                if isinstance(seq, int) and self._on_seq is not None:
                    self._on_seq(seq)
                event_type = str(payload.get("t") or "").strip()
                event_data = payload.get("d") if isinstance(payload.get("d"), dict) else {}
                self._spawn_dispatch_task(event_type, event_data)
                await self._write_json_response(writer, 200, {"op": OP_HTTP_CALLBACK_ACK})
                return

            raise _HTTPWebhookError(400, "unsupported_opcode", f"Unsupported webhook op={op}")
        except _HTTPWebhookError as he:
            try:
                await self._write_json_response(
                    writer,
                    he.status,
                    {"error": he.error_code, "message": he.http_message},
                    extra_headers=he.extra_headers,
                )
            except Exception:
                pass
        except Exception as exc:
            logger.warning("QQWebhookTransport handler error (%s)", type(exc).__name__)
            try:
                await self._write_json_response(
                    writer,
                    500,
                    {"error": "internal_error", "message": "Internal server error"},
                )
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass
