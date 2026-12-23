"""零外部依赖的纯标准库 asyncio HTTP/1.1 宿主机 CLI 桥接服务（CLIBridgeServer）。

端点：
- GET  /health
- POST /v1/turns                       (Transfer-Encoding: chunked NDJSON 流式事件)
- POST /v1/turns/<turn_id>/permission  (回传 QQ 发起人审批结果)
- POST /v1/turns/<turn_id>/cancel      (立即触发 ACP session/cancel)
- POST /v1/sessions/reset              (关闭并清除持久化的 external_session_id)
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import urllib.parse
import uuid
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from qq_bot.config import CLIBridgeServerConfig

from .base import (
    CLIBackendError,
    CLIFileInput,
    CLIImageInput,
    CLIPermissionDecision,
    CLIPermissionRequest,
    CLITurnRequest,
    clamp_permission_policy,
    sanitize_error_message,
)
from .session_pool import ACPSessionPool

logger = logging.getLogger(__name__)

_MAX_HEADER_LINES = 64
_MAX_HEADER_LINE_BYTES = 8192
_MAX_BODY_BYTES = 48 * 1024 * 1024  # 48 MiB（容纳多张 Base64 图片与文档附件输入）
_MAX_BRIDGE_FILES_PER_TURN = 4
_MAX_BRIDGE_FILE_BYTES = 20 * 1024 * 1024
_MAX_BRIDGE_TOTAL_FILE_BYTES = 25 * 1024 * 1024


@dataclass
class _ActiveBridgeTurn:
    turn_id: str
    agent_name: str
    conversation_key: str
    pending_permissions: Dict[str, asyncio.Future[CLIPermissionDecision]] = field(
        default_factory=dict
    )


class _HTTPParseError(Exception):
    def __init__(self, status: int, message: str) -> None:
        self.status = status
        self.http_message = message
        super().__init__(message)


class CLIBridgeServer:
    """运行在宿主机的轻量级 CLI 进程池 HTTP 桥接守护服务。"""

    def __init__(
        self,
        config: CLIBridgeServerConfig,
        *,
        pool: Optional[ACPSessionPool] = None,
        host_env: Optional[Mapping[str, str]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.config = config
        if pool is not None:
            self.pool = pool
        else:
            pool_kwargs: Dict[str, Any] = {
                "max_concurrent_processes": config.max_concurrent_processes,
                "acquire_timeout_seconds": config.acquire_timeout_seconds,
                "state_file": config.state_file,
                "host_env": host_env,
            }
            if clock is not None:
                pool_kwargs["clock"] = clock
            self.pool = ACPSessionPool(config.agents, **pool_kwargs)

        self._server: Optional[asyncio.AbstractServer] = None
        self._active_turns: Dict[str, _ActiveBridgeTurn] = {}
        self._stop_event: Optional[asyncio.Event] = None
        self._bound_port: int = int(config.port)

    @property
    def port(self) -> int:
        return self._bound_port

    @property
    def base_url(self) -> str:
        host = self.config.host
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        return f"http://{host}:{self._bound_port}"

    async def start(self) -> None:
        if not self.config.secret:
            raise CLIBackendError(
                code="missing_bridge_secret",
                message=f"CLI Bridge 启动失败：未设置鉴权密钥 {self.config.secret_env}",
            )
        if self._server is not None:
            return

        self._stop_event = asyncio.Event()
        self.pool.start()
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.config.host,
            port=self.config.port,
        )
        sockets = self._server.sockets or []
        if sockets:
            sockname = sockets[0].getsockname()
            if isinstance(sockname, tuple) and len(sockname) >= 2:
                self._bound_port = int(sockname[1])
        logger.info(
            "CLIBridgeServer listening on %s (agents=%s, max_procs=%d)",
            self.base_url,
            ",".join(sorted(self.pool.agents.keys())),
            self.pool.max_concurrent_processes,
        )

    def request_stop(self) -> None:
        if self._stop_event is not None:
            self._stop_event.set()

    async def serve_forever(self) -> None:
        await self.start()
        assert self._stop_event is not None
        await self._stop_event.wait()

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

        for turn in list(self._active_turns.values()):
            for fut in list(turn.pending_permissions.values()):
                if not fut.done():
                    fut.set_result(CLIPermissionDecision(approved=False, reason="server_stopping"))
        self._active_turns.clear()

        await self.pool.close()

    # ------------------------------------------------------------------
    # HTTP/1.1 解析与响应工具
    # ------------------------------------------------------------------

    def _verify_bearer(self, headers: Dict[str, str]) -> bool:
        expected = self.config.secret
        if not expected:
            return False
        auth = headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return False
        provided = auth[7:].strip()
        if not provided:
            return False
        return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))

    async def _read_http_request(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> Optional[Tuple[str, str, Dict[str, str], bytes]]:
        try:
            req_line_raw = await asyncio.wait_for(reader.readline(), timeout=30.0)
        except asyncio.TimeoutError as exc:
            raise _HTTPParseError(408, "Request timeout") from exc

        if not req_line_raw:
            return None
        if len(req_line_raw) > _MAX_HEADER_LINE_BYTES:
            raise _HTTPParseError(431, "Request line too long")

        req_line = req_line_raw.decode("iso-8859-1", errors="replace").strip()
        parts = req_line.split()
        if len(parts) < 2:
            raise _HTTPParseError(400, "Malformed HTTP request line")
        method = parts[0].upper()
        raw_target = parts[1]

        headers: Dict[str, str] = {}
        for _ in range(_MAX_HEADER_LINES):
            hline = await asyncio.wait_for(reader.readline(), timeout=15.0)
            if not hline:
                raise _HTTPParseError(400, "Unexpected EOF in HTTP headers")
            if len(hline) > _MAX_HEADER_LINE_BYTES:
                raise _HTTPParseError(431, "Header line too large")
            if hline in (b"\r\n", b"\n"):
                break
            decoded = hline.decode("iso-8859-1", errors="replace")
            if ":" not in decoded:
                continue
            k, v = decoded.split(":", 1)
            headers[k.strip().lower()] = v.strip()
        else:
            raise _HTTPParseError(431, "Too many HTTP headers")

        if "100-continue" in headers.get("expect", "").lower():
            writer.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            await writer.drain()

        te = headers.get("transfer-encoding", "").lower()
        if "chunked" in te:
            body = await self._read_chunked_body(reader)
        elif "content-length" in headers:
            try:
                clen = int(headers["content-length"])
            except ValueError as exc:
                raise _HTTPParseError(400, "Invalid Content-Length") from exc
            if clen < 0:
                raise _HTTPParseError(400, "Negative Content-Length")
            if clen > _MAX_BODY_BYTES:
                raise _HTTPParseError(413, "Payload too large")
            try:
                body = await asyncio.wait_for(reader.readexactly(clen), timeout=60.0) if clen else b""
            except asyncio.IncompleteReadError as exc:
                raise _HTTPParseError(400, "Incomplete request body") from exc
        else:
            body = b""

        return method, raw_target, headers, body

    async def _read_chunked_body(self, reader: asyncio.StreamReader) -> bytes:
        buf = bytearray()
        while True:
            size_line = await asyncio.wait_for(reader.readline(), timeout=30.0)
            if not size_line:
                raise _HTTPParseError(400, "Incomplete chunked encoding")
            size_token = size_line.decode("ascii", errors="replace").split(";", 1)[0].strip()
            try:
                chunk_size = int(size_token, 16)
            except ValueError as exc:
                raise _HTTPParseError(400, "Invalid chunk size") from exc
            if chunk_size == 0:
                await asyncio.wait_for(reader.readline(), timeout=10.0)
                break
            if len(buf) + chunk_size > _MAX_BODY_BYTES:
                raise _HTTPParseError(413, "Chunked payload too large")
            chunk_data = await asyncio.wait_for(reader.readexactly(chunk_size), timeout=60.0)
            buf.extend(chunk_data)
            await asyncio.wait_for(reader.readexactly(2), timeout=10.0)
        return bytes(buf)

    async def _write_json_response(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        payload: Dict[str, Any],
    ) -> None:
        try:
            phrase = HTTPStatus(status_code).phrase
        except ValueError:
            phrase = "Response"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        head = (
            f"HTTP/1.1 {status_code} {phrase}\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Cache-Control: no-store\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
        writer.write(head + body)
        await writer.drain()

    async def _handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            parsed = await self._read_http_request(reader, writer)
            if parsed is None:
                return
            method, raw_target, headers, body = parsed

            if not self._verify_bearer(headers):
                await self._write_json_response(
                    writer,
                    401,
                    {"ok": False, "error": "unauthorized", "message": "Invalid or missing Bearer token"},
                )
                return

            path = urllib.parse.urlsplit(raw_target).path
            if method == "GET" and path == "/health":
                st = self.pool.stats()
                await self._write_json_response(
                    writer,
                    200,
                    {
                        "ok": True,
                        "agents": st["agents"],
                        "active_processes": st["active_processes"],
                        "busy_processes": st["busy_processes"],
                        "max_concurrent_processes": st["max_concurrent_processes"],
                    },
                )
                return

            if method == "POST" and path == "/v1/turns":
                await self._handle_post_turns(writer, body)
                return

            if method == "POST" and path == "/v1/sessions/reset":
                await self._handle_post_session_reset(writer, body)
                return

            if method == "POST" and path.startswith("/v1/turns/"):
                rest = path[len("/v1/turns/") :]
                if "/" in rest:
                    raw_tid, sub_action = rest.rsplit("/", 1)
                    turn_id = urllib.parse.unquote(raw_tid).strip()
                    if sub_action == "permission" and turn_id:
                        await self._handle_post_permission(writer, turn_id, body)
                        return
                    if sub_action == "cancel" and turn_id:
                        await self._handle_post_cancel(writer, turn_id, body)
                        return

            await self._write_json_response(
                writer,
                404,
                {"ok": False, "error": "not_found", "message": f"Unknown endpoint {method} {path}"},
            )
        except _HTTPParseError as he:
            try:
                await self._write_json_response(
                    writer,
                    he.status,
                    {"ok": False, "error": "bad_request", "message": he.http_message},
                )
            except Exception:
                pass
        except Exception as exc:
            logger.warning("CLIBridgeServer connection handler error (%s)", type(exc).__name__)
            try:
                await self._write_json_response(
                    writer,
                    500,
                    {
                        "ok": False,
                        "error": "internal_error",
                        "message": sanitize_error_message(exc, extra_secrets=[self.config.secret]),
                    },
                )
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _parse_json_body(self, body: bytes) -> Dict[str, Any]:
        if not body:
            return {}
        try:
            obj = json.loads(body.decode("utf-8"))
        except Exception as exc:
            raise _HTTPParseError(400, "Invalid JSON body") from exc
        if not isinstance(obj, dict):
            raise _HTTPParseError(400, "JSON body must be an object")
        return obj

    async def _handle_post_turns(self, writer: asyncio.StreamWriter, body: bytes) -> None:
        data = self._parse_json_body(body)
        agent_name = str(data.get("agent") or "").strip()
        conversation_key = str(data.get("conversation_key") or "").strip()
        prompt = str(data.get("prompt") or "")
        if not agent_name or not conversation_key:
            await self._write_json_response(
                writer,
                400,
                {"ok": False, "error": "invalid_request", "message": "agent and conversation_key are required"},
            )
            return

        host_agent = self.pool.agents.get(agent_name)
        if host_agent is None:
            await self._write_json_response(
                writer,
                404,
                {
                    "ok": False,
                    "error": "unknown_agent",
                    "message": f"未在宿主机 cli-bridge 中配置 agent: {agent_name}",
                },
            )
            return

        turn_id = str(data.get("turn_id") or f"turn_{uuid.uuid4().hex[:12]}").strip()
        requested_policy = str(data.get("permission_policy") or host_agent.permission_policy).strip().lower()
        effective_policy = clamp_permission_policy(requested_policy, host_agent.permission_policy)

        raw_images = data.get("images")
        images: List[CLIImageInput] = []
        if isinstance(raw_images, list):
            for item in raw_images:
                if not isinstance(item, dict):
                    continue
                b64 = str(item.get("data_base64") or item.get("data") or "").strip()
                if not b64:
                    continue
                images.append(
                    CLIImageInput(
                        mime_type=str(item.get("mime_type") or item.get("mimeType") or "image/png"),
                        data_base64=b64,
                        filename=str(item.get("filename") or ""),
                        size_bytes=int(item.get("size_bytes") or (len(b64) * 3 // 4)),
                    )
                )

        raw_files = data.get("files")
        files: List[CLIFileInput] = []
        if isinstance(raw_files, list) and host_agent.send_files:
            max_files = min(_MAX_BRIDGE_FILES_PER_TURN, max(0, int(host_agent.max_files)))
            max_total = min(
                _MAX_BRIDGE_TOTAL_FILE_BYTES,
                max(0, int(host_agent.max_total_file_bytes)),
            )
            used_file_bytes = 0
            for item in raw_files:
                if len(files) >= max_files:
                    break
                if not isinstance(item, dict):
                    continue
                b64 = str(item.get("data_base64") or item.get("data") or "").strip()
                if not b64:
                    continue
                est_bytes = int(item.get("size_bytes") or (len(b64) * 3 // 4))
                if est_bytes <= 0 or est_bytes > _MAX_BRIDGE_FILE_BYTES:
                    continue
                if used_file_bytes + est_bytes > max_total:
                    continue
                used_file_bytes += est_bytes
                files.append(
                    CLIFileInput(
                        filename=str(item.get("filename") or "attachment.bin"),
                        mime_type=str(
                            item.get("mime_type")
                            or item.get("mimeType")
                            or "application/octet-stream"
                        ),
                        data_base64=b64,
                        size_bytes=est_bytes,
                        row_id=int(item.get("row_id") or 0),
                        source=str(item.get("source") or "").strip(),
                    )
                )

        raw_turn_ctx = data.get("turn_context")
        turn_context = dict(raw_turn_ctx) if isinstance(raw_turn_ctx, dict) else {}

        raw_timeout = data.get("timeout_seconds")
        timeout_seconds = float(raw_timeout) if raw_timeout is not None else None

        turn_req = CLITurnRequest(
            turn_id=turn_id,
            agent_name=agent_name,
            conversation_key=conversation_key,
            prompt=prompt,
            system_context=str(data.get("system_context") or ""),
            force_system_context=bool(data.get("force_system_context", False)),
            images=images,
            files=files,
            turn_context=turn_context,
            permission_policy=effective_policy,
            timeout_seconds=timeout_seconds,
        )

        # 开启 HTTP/1.1 Chunked NDJSON 流式响应
        stream_head = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: application/x-ndjson; charset=utf-8\r\n"
            b"Transfer-Encoding: chunked\r\n"
            b"Cache-Control: no-cache, no-store\r\n"
            b"X-Accel-Buffering: no\r\n"
            b"Connection: close\r\n"
            b"\r\n"
        )
        writer.write(stream_head)
        await writer.drain()

        chunk_lock = asyncio.Lock()
        client_disconnected = False

        async def _write_ndjson_event(ev_payload: Dict[str, Any]) -> None:
            nonlocal client_disconnected
            line = (json.dumps(ev_payload, ensure_ascii=False) + "\n").encode("utf-8")
            chunk = f"{len(line):x}\r\n".encode("ascii") + line + b"\r\n"
            async with chunk_lock:
                if client_disconnected:
                    return
                try:
                    writer.write(chunk)
                    await writer.drain()
                except (ConnectionError, OSError):
                    client_disconnected = True
                    raise

        active_turn = _ActiveBridgeTurn(
            turn_id=turn_id,
            agent_name=agent_name,
            conversation_key=conversation_key,
        )
        self._active_turns[turn_id] = active_turn

        async def _bridge_permission_handler(perm_req: CLIPermissionRequest) -> CLIPermissionDecision:
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[CLIPermissionDecision] = loop.create_future()
            active_turn.pending_permissions[perm_req.request_id] = fut
            try:
                await _write_ndjson_event(
                    {
                        "event": "permission_request",
                        "turn_id": turn_id,
                        "request_id": perm_req.request_id,
                        "agent": perm_req.agent_name,
                        "conversation_key": perm_req.conversation_key,
                        "session_id": perm_req.session_id,
                        "tool_call_id": perm_req.tool_call_id,
                        "title": perm_req.title,
                        "kind": perm_req.kind,
                        "display_name": perm_req.display_name,
                        "raw_input": perm_req.raw_input,
                        "summary": perm_req.summary,
                        "options": perm_req.options,
                    }
                )
                return await fut
            except (ConnectionError, OSError):
                return CLIPermissionDecision(approved=False, reason="client_disconnected")
            finally:
                active_turn.pending_permissions.pop(perm_req.request_id, None)

        try:
            await _write_ndjson_event(
                {
                    "event": "started",
                    "turn_id": turn_id,
                    "agent": agent_name,
                    "conversation_key": conversation_key,
                    "effective_permission_policy": effective_policy,
                }
            )
            result = await self.pool.run_turn(
                turn_req,
                permission_handler=_bridge_permission_handler,
            )
            await _write_ndjson_event(
                {
                    "event": "done",
                    "turn_id": turn_id,
                    "reply_text": result.reply_text,
                    "external_session_id": result.external_session_id,
                    "stop_reason": result.stop_reason,
                    "cancelled": result.cancelled,
                    "tool_calls_count": result.tool_calls_count,
                    "agent": result.agent_name,
                    "session_was_recreated": result.session_was_recreated,
                    "outbound_images": [
                        {
                            "data_base64": img.data_base64,
                            "mime_type": img.mime_type,
                            "filename": img.filename,
                            "url": img.url,
                            "caption": img.caption,
                        }
                        for img in result.outbound_images
                    ],
                }
            )
        except CLIBackendError as exc:
            if not client_disconnected:
                try:
                    await _write_ndjson_event(
                        {
                            "event": "error",
                            "turn_id": turn_id,
                            "code": exc.code,
                            "message": sanitize_error_message(
                                exc.message,
                                extra_secrets=[self.config.secret],
                            ),
                            "retryable": exc.retryable,
                        }
                    )
                except Exception:
                    pass
        except (ConnectionError, OSError):
            client_disconnected = True
            await self.pool.cancel_turn(turn_id)
        except Exception as exc:
            if not client_disconnected:
                try:
                    await _write_ndjson_event(
                        {
                            "event": "error",
                            "turn_id": turn_id,
                            "code": "bridge_internal_error",
                            "message": sanitize_error_message(
                                f"{type(exc).__name__}: {exc}",
                                extra_secrets=[self.config.secret],
                            ),
                            "retryable": False,
                        }
                    )
                except Exception:
                    pass
        finally:
            self._active_turns.pop(turn_id, None)
            for fut in list(active_turn.pending_permissions.values()):
                if not fut.done():
                    fut.set_result(CLIPermissionDecision(approved=False, reason="turn_finished"))
            active_turn.pending_permissions.clear()
            if not client_disconnected:
                async with chunk_lock:
                    try:
                        writer.write(b"0\r\n\r\n")
                        await writer.drain()
                    except Exception:
                        pass

    async def _handle_post_permission(
        self,
        writer: asyncio.StreamWriter,
        turn_id: str,
        body: bytes,
    ) -> None:
        data = self._parse_json_body(body)
        req_id = str(data.get("request_id") or "").strip()
        approved = bool(data.get("approved", False))
        reason = str(data.get("reason") or "").strip()

        active_turn = self._active_turns.get(turn_id)
        if active_turn is None:
            await self._write_json_response(
                writer,
                404,
                {"ok": False, "error": "turn_not_found", "message": f"Active turn {turn_id!r} not found"},
            )
            return

        fut = active_turn.pending_permissions.get(req_id)
        if fut is None or fut.done():
            await self._write_json_response(
                writer,
                404,
                {
                    "ok": False,
                    "error": "permission_request_not_found",
                    "message": f"Pending permission {req_id!r} not found",
                },
            )
            return

        fut.set_result(CLIPermissionDecision(approved=approved, reason=reason))
        await self._write_json_response(writer, 200, {"ok": True})

    async def _handle_post_cancel(
        self,
        writer: asyncio.StreamWriter,
        turn_id: str,
        body: bytes,
    ) -> None:
        data = self._parse_json_body(body)
        conversation_key = str(data.get("conversation_key") or "").strip()
        agent_name = str(data.get("agent") or "").strip()

        active_turn = self._active_turns.get(turn_id)
        if active_turn is not None:
            for fut in list(active_turn.pending_permissions.values()):
                if not fut.done():
                    fut.set_result(CLIPermissionDecision(approved=False, reason="cancelled"))

        cancelled = False
        if turn_id and turn_id != "_":
            cancelled = await self.pool.cancel_turn(turn_id)
        if not cancelled and conversation_key:
            cancelled = await self.pool.cancel(conversation_key, agent_name=agent_name)

        await self._write_json_response(writer, 200, {"ok": True, "cancelled": bool(cancelled)})

    async def _handle_post_session_reset(
        self,
        writer: asyncio.StreamWriter,
        body: bytes,
    ) -> None:
        data = self._parse_json_body(body)
        agent_name = str(data.get("agent") or "").strip()
        conversation_key = str(data.get("conversation_key") or "").strip()
        if not agent_name or not conversation_key:
            await self._write_json_response(
                writer,
                400,
                {"ok": False, "error": "invalid_request", "message": "agent and conversation_key are required"},
            )
            return

        existed = await self.pool.reset_session(agent_name, conversation_key)
        await self._write_json_response(writer, 200, {"ok": True, "existed": bool(existed)})
