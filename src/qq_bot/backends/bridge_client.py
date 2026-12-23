"""CLI 后端客户端实现：
1. `RemoteCLIBridgeBackend`：调用宿主机 `CLIBridgeServer`（优先使用 `httpx.AsyncClient.stream`，
   无第三方库时无缝回退纯标准库 `http.client` 流式分块读取，均绕过环境代理直连宿主机回环）；
2. `LocalACPBackend`：原生部署模式在进程内直接封装 `ACPSessionPool`；
3. `CLIBackendRouter`：按 `BotConfig.cli_agents[name].mode` 自动路由到 `remote_bridge` 或 `local_acp`。
"""

from __future__ import annotations

import asyncio
import http.client
import json
import logging
import threading
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from qq_bot.config import BotConfig, CLIAgentConfig, CLIBridgeConfig

from .base import (
    CLIBackend,
    CLIBackendError,
    CLIOutboundImage,
    CLIPermissionDecision,
    CLIPermissionRequest,
    CLITurnRequest,
    CLITurnResult,
    PermissionHandler,
    sanitize_error_message,
)
from .session_pool import ACPSessionPool

logger = logging.getLogger(__name__)

try:
    import httpx  # type: ignore

    _HAS_HTTPX = True
except Exception:  # pragma: no cover
    httpx = None
    _HAS_HTTPX = False


class LocalACPBackend:
    """非容器原生部署下的进程内 ACP 后端（零 HTTP 开销，共享同一套 ACPSessionPool）。"""

    def __init__(
        self,
        pool: ACPSessionPool,
    ) -> None:
        self.pool = pool

    @classmethod
    def from_agents(
        cls,
        agents: Mapping[str, CLIAgentConfig],
        *,
        state_file: Optional[Path] = None,
        max_concurrent_processes: int = 2,
        acquire_timeout_seconds: float = 30.0,
        host_env: Optional[Mapping[str, str]] = None,
    ) -> "LocalACPBackend":
        pool = ACPSessionPool(
            agents,
            max_concurrent_processes=max_concurrent_processes,
            acquire_timeout_seconds=acquire_timeout_seconds,
            state_file=state_file,
            host_env=host_env,
        )
        return cls(pool)

    async def run_turn(
        self,
        request: CLITurnRequest,
        *,
        permission_handler: Optional[PermissionHandler] = None,
    ) -> CLITurnResult:
        return await self.pool.run_turn(request, permission_handler=permission_handler)

    async def cancel_turn(
        self,
        *,
        turn_id: str = "",
        conversation_key: str = "",
        agent_name: str = "",
    ) -> bool:
        if turn_id:
            if await self.pool.cancel_turn(turn_id):
                return True
        if conversation_key:
            return await self.pool.cancel(conversation_key, agent_name=agent_name)
        return False

    async def reset_session(
        self,
        *,
        agent_name: str,
        conversation_key: str,
    ) -> bool:
        return await self.pool.reset_session(agent_name, conversation_key)

    async def health(self, *, agent_name: str = "") -> Dict[str, Any]:
        return {"ok": True, "mode": "local_acp", **self.pool.stats()}

    async def close(self) -> None:
        await self.pool.close()


class RemoteCLIBridgeBackend:
    """跨容器/回环 HTTP NDJSON 流式桥接客户端（支持 httpx 与纯标准库 http.client 双引擎）。"""

    def __init__(
        self,
        bridge_config: CLIBridgeConfig,
        *,
        cli_agents: Optional[Mapping[str, CLIAgentConfig]] = None,
        prefer_httpx: Optional[bool] = None,
    ) -> None:
        self.config = bridge_config
        self.cli_agents: Dict[str, CLIAgentConfig] = dict(cli_agents or {})
        if prefer_httpx is None:
            self._use_httpx = _HAS_HTTPX
        elif prefer_httpx and not _HAS_HTTPX:
            raise RuntimeError("httpx is not installed in the current Python environment")
        else:
            self._use_httpx = bool(prefer_httpx)

        # (conversation_key) -> active turn_id
        self._active_conv_turns: Dict[str, str] = {}

    @property
    def uses_httpx(self) -> bool:
        return self._use_httpx

    def _resolve_remote_agent(self, agent_name: str) -> str:
        cfg = self.cli_agents.get(agent_name)
        if cfg is not None and cfg.remote_agent:
            return cfg.remote_agent
        return agent_name

    def _headers(self, *, json_content: bool = True) -> Dict[str, str]:
        hdrs: Dict[str, str] = {
            "Accept": "application/json, application/x-ndjson",
        }
        if json_content:
            hdrs["Content-Type"] = "application/json; charset=utf-8"
        if self.config.secret:
            hdrs["Authorization"] = f"Bearer {self.config.secret}"
        return hdrs

    def _extra_secrets(self) -> list[str]:
        return [self.config.secret] if self.config.secret else []

    def _parse_base_url(self) -> Tuple[str, str, int, str]:
        raw = str(self.config.base_url or "").strip().rstrip("/")
        parsed = urllib.parse.urlsplit(raw)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise CLIBackendError(
                code="invalid_bridge_url",
                message=f"无效的 cli_bridge.base_url: {raw!r}",
                extra_secrets=self._extra_secrets(),
            )
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        base_path = parsed.path.rstrip("/")
        return parsed.scheme, parsed.hostname, int(port), base_path

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        timeout: float = 15.0,
    ) -> Tuple[int, Dict[str, Any]]:
        if not self.config.secret:
            raise CLIBackendError(
                code="missing_bridge_secret",
                message=f"未配置宿主机桥接密钥（环境变量 {self.config.secret_env}）",
            )

        url = self.config.base_url.rstrip("/") + path
        headers = self._headers(json_content=json_body is not None)

        if self._use_httpx and httpx is not None:
            try:
                async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
                    resp = await client.request(method, url, headers=headers, json=json_body)
                    try:
                        data = resp.json()
                    except Exception:
                        data = {"ok": False, "message": resp.text[:240]}
                    return resp.status_code, (data if isinstance(data, dict) else {"data": data})
            except Exception as exc:
                raise CLIBackendError(
                    code="bridge_unreachable",
                    message=f"无法连接宿主机 CLI 桥接服务 ({type(exc).__name__}): {exc}",
                    retryable=True,
                    extra_secrets=self._extra_secrets(),
                ) from exc

        scheme, host, port, base_path = self._parse_base_url()
        full_path = f"{base_path}{path}"

        def _sync_json_call() -> Tuple[int, Dict[str, Any]]:
            conn_cls = (
                http.client.HTTPSConnection
                if scheme == "https"
                else http.client.HTTPConnection
            )
            conn = conn_cls(host, port, timeout=timeout)
            try:
                raw_body = (
                    json.dumps(json_body, ensure_ascii=False).encode("utf-8")
                    if json_body is not None
                    else None
                )
                conn.request(method, full_path, body=raw_body, headers=headers)
                resp = conn.getresponse()
                resp_bytes = resp.read()
                try:
                    parsed = json.loads(resp_bytes.decode("utf-8", errors="replace"))
                except Exception:
                    parsed = {"ok": False, "message": resp_bytes.decode("utf-8", errors="replace")[:240]}
                return int(resp.status), (parsed if isinstance(parsed, dict) else {"data": parsed})
            finally:
                try:
                    conn.close()
                except Exception:
                    pass

        try:
            return await asyncio.to_thread(_sync_json_call)
        except Exception as exc:
            raise CLIBackendError(
                code="bridge_unreachable",
                message=f"无法连接宿主机 CLI 桥接服务 ({type(exc).__name__}): {exc}",
                retryable=True,
                extra_secrets=self._extra_secrets(),
            ) from exc

    async def run_turn(
        self,
        request: CLITurnRequest,
        *,
        permission_handler: Optional[PermissionHandler] = None,
    ) -> CLITurnResult:
        if not self.config.secret:
            raise CLIBackendError(
                code="missing_bridge_secret",
                message=f"未配置宿主机桥接密钥（环境变量 {self.config.secret_env}）",
                agent_name=request.agent_name,
            )

        agent_cfg = self.cli_agents.get(request.agent_name)
        remote_agent = self._resolve_remote_agent(request.agent_name)
        turn_id = str(request.turn_id or f"turn_{uuid.uuid4().hex[:12]}").strip()
        eff_turn_timeout = (
            request.timeout_seconds
            if (request.timeout_seconds is not None and request.timeout_seconds > 0)
            else (agent_cfg.turn_timeout_seconds if agent_cfg else None)
        )
        http_read_timeout = max(
            float(self.config.timeout_seconds or 240.0),
            float(eff_turn_timeout or 120.0) + 30.0,
        )

        payload: Dict[str, Any] = {
            "turn_id": turn_id,
            "agent": remote_agent,
            "conversation_key": request.conversation_key,
            "prompt": request.prompt,
            "system_context": request.system_context,
            "force_system_context": request.force_system_context,
            "images": [
                {
                    "mime_type": img.mime_type,
                    "data_base64": img.data_base64,
                    "filename": img.filename,
                    "size_bytes": img.size_bytes,
                }
                for img in request.images
            ],
            "files": [
                {
                    "filename": f.filename,
                    "mime_type": f.mime_type,
                    "data_base64": f.data_base64,
                    "size_bytes": f.size_bytes,
                    "row_id": f.row_id,
                    "source": f.source,
                }
                for f in request.files
            ],
            "turn_context": dict(request.turn_context or {}),
            "permission_policy": (
                request.permission_policy
                or (agent_cfg.permission_policy if agent_cfg else "readonly")
            ),
            "timeout_seconds": eff_turn_timeout,
        }

        self._active_conv_turns[request.conversation_key] = turn_id
        try:
            if self._use_httpx and httpx is not None:
                return await self._stream_turn_httpx(
                    request=request,
                    turn_id=turn_id,
                    payload=payload,
                    http_read_timeout=http_read_timeout,
                    permission_handler=permission_handler,
                )
            return await self._stream_turn_stdlib(
                request=request,
                turn_id=turn_id,
                payload=payload,
                http_read_timeout=http_read_timeout,
                permission_handler=permission_handler,
            )
        finally:
            if self._active_conv_turns.get(request.conversation_key) == turn_id:
                self._active_conv_turns.pop(request.conversation_key, None)

    def _raise_for_http_status(self, status_code: int, raw_body: bytes, agent_name: str) -> None:
        msg = f"HTTP {status_code}"
        err_code = "bridge_http_error"
        try:
            obj = json.loads(raw_body.decode("utf-8", errors="replace"))
            if isinstance(obj, dict):
                msg = str(obj.get("message") or obj.get("error") or msg)
                if obj.get("error"):
                    err_code = str(obj["error"])
        except Exception:
            txt = raw_body.decode("utf-8", errors="replace").strip()
            if txt:
                msg = txt[:240]

        if status_code == 401:
            raise CLIBackendError(
                code="bridge_auth_failed",
                message="宿主机 CLI 桥接鉴权失败（CLI_BRIDGE_SECRET 不匹配）",
                agent_name=agent_name,
                extra_secrets=self._extra_secrets(),
            )
        raise CLIBackendError(
            code=err_code,
            message=f"宿主机 CLI 桥接拒绝请求 ({status_code}): {msg}",
            agent_name=agent_name,
            extra_secrets=self._extra_secrets(),
        )

    async def _handle_stream_event(
        self,
        ev: Dict[str, Any],
        *,
        request: CLITurnRequest,
        default_turn_id: str,
        permission_handler: Optional[PermissionHandler],
    ) -> Optional[CLITurnResult]:
        ev_type = str(ev.get("event") or "").strip()
        active_tid = str(ev.get("turn_id") or default_turn_id).strip()

        if ev_type == "started":
            if active_tid:
                self._active_conv_turns[request.conversation_key] = active_tid
            return None

        if ev_type == "permission_request":
            req_id = str(ev.get("request_id") or "").strip()
            approved = False
            reason = "no_permission_handler"
            if permission_handler is not None:
                perm_req = CLIPermissionRequest(
                    request_id=req_id,
                    turn_id=active_tid,
                    agent_name=request.agent_name,
                    conversation_key=str(ev.get("conversation_key") or request.conversation_key),
                    session_id=str(ev.get("session_id") or ""),
                    tool_call_id=str(ev.get("tool_call_id") or ""),
                    title=str(ev.get("title") or ""),
                    kind=str(ev.get("kind") or ""),
                    display_name=str(ev.get("display_name") or f"cli:{request.agent_name}"),
                    raw_input=ev.get("raw_input", {}),
                    summary=str(ev.get("summary") or ""),
                    options=list(ev.get("options") or []),
                )
                try:
                    decision = await permission_handler(perm_req)
                    if isinstance(decision, CLIPermissionDecision):
                        approved = bool(decision.approved)
                        reason = decision.reason
                    else:
                        approved = bool(decision)
                        reason = "approved" if approved else "denied"
                except Exception as exc:
                    logger.warning("Permission callback error (%s); denying", type(exc).__name__)
                    approved = False
                    reason = "handler_error"

            encoded_tid = urllib.parse.quote(active_tid, safe="")
            try:
                await self._request_json(
                    "POST",
                    f"/v1/turns/{encoded_tid}/permission",
                    json_body={
                        "request_id": req_id,
                        "approved": approved,
                        "reason": reason,
                    },
                    timeout=15.0,
                )
            except CLIBackendError as exc:
                logger.warning("Failed to post CLI permission decision (%s: %s)", exc.code, exc.message)
            return None

        if ev_type == "done":
            raw_out_imgs = ev.get("outbound_images")
            out_imgs: list[CLIOutboundImage] = []
            if isinstance(raw_out_imgs, list):
                for item in raw_out_imgs[:6]:
                    if not isinstance(item, dict):
                        continue
                    b64 = str(item.get("data_base64") or "").strip()
                    url = str(item.get("url") or "").strip()
                    if not b64 and not url:
                        continue
                    out_imgs.append(
                        CLIOutboundImage(
                            data_base64=b64,
                            mime_type=str(item.get("mime_type") or "image/png"),
                            filename=str(item.get("filename") or ""),
                            url=url,
                            caption=str(item.get("caption") or ""),
                        )
                    )
            return CLITurnResult(
                reply_text=str(ev.get("reply_text") or ""),
                external_session_id=str(ev.get("external_session_id") or ""),
                stop_reason=str(ev.get("stop_reason") or "end_turn"),
                cancelled=bool(ev.get("cancelled", False)),
                tool_calls_count=int(ev.get("tool_calls_count", 0)),
                agent_name=request.agent_name,
                session_was_recreated=bool(ev.get("session_was_recreated", False)),
                outbound_images=out_imgs,
            )

        if ev_type == "error":
            raise CLIBackendError(
                code=str(ev.get("code") or "bridge_turn_error"),
                message=str(ev.get("message") or "CLI 桥接执行失败"),
                agent_name=request.agent_name,
                retryable=bool(ev.get("retryable", False)),
                extra_secrets=self._extra_secrets(),
            )

        return None

    async def _stream_turn_httpx(
        self,
        *,
        request: CLITurnRequest,
        turn_id: str,
        payload: Dict[str, Any],
        http_read_timeout: float,
        permission_handler: Optional[PermissionHandler],
    ) -> CLITurnResult:
        assert httpx is not None
        url = self.config.base_url.rstrip("/") + "/v1/turns"
        timeout = httpx.Timeout(connect=10.0, read=http_read_timeout, write=30.0, pool=10.0)
        try:
            async with httpx.AsyncClient(timeout=timeout, trust_env=False) as client:
                async with client.stream(
                    "POST",
                    url,
                    headers=self._headers(json_content=True),
                    json=payload,
                ) as resp:
                    if resp.status_code != 200:
                        err_bytes = await resp.aread()
                        self._raise_for_http_status(resp.status_code, err_bytes, request.agent_name)

                    async for raw_line in resp.aiter_lines():
                        line = raw_line.strip()
                        if not line:
                            continue
                        try:
                            ev = json.loads(line)
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(ev, dict):
                            continue
                        result = await self._handle_stream_event(
                            ev,
                            request=request,
                            default_turn_id=turn_id,
                            permission_handler=permission_handler,
                        )
                        if result is not None:
                            return result
        except CLIBackendError:
            raise
        except Exception as exc:
            raise CLIBackendError(
                code="bridge_unreachable",
                message=f"宿主机 CLI 桥接连接中断 ({type(exc).__name__}): {exc}",
                agent_name=request.agent_name,
                retryable=True,
                extra_secrets=self._extra_secrets(),
            ) from exc

        raise CLIBackendError(
            code="bridge_incomplete_stream",
            message="宿主机 CLI 桥接流式响应提前结束（未收到完成事件）",
            agent_name=request.agent_name,
            extra_secrets=self._extra_secrets(),
        )

    async def _stream_turn_stdlib(
        self,
        *,
        request: CLITurnRequest,
        turn_id: str,
        payload: Dict[str, Any],
        http_read_timeout: float,
        permission_handler: Optional[PermissionHandler],
    ) -> CLITurnResult:
        scheme, host, port, base_path = self._parse_base_url()
        full_path = f"{base_path}/v1/turns"
        headers = self._headers(json_content=True)
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[Tuple[str, Any]] = asyncio.Queue()
        conn_cls = (
            http.client.HTTPSConnection
            if scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(host, port, timeout=http_read_timeout)
        abort_flag = threading.Event()

        def _push(tag: str, val: Any) -> None:
            if not loop.is_closed():
                try:
                    loop.call_soon_threadsafe(queue.put_nowait, (tag, val))
                except RuntimeError:
                    pass

        def _reader_thread() -> None:
            try:
                conn.request("POST", full_path, body=body_bytes, headers=headers)
                resp = conn.getresponse()
                if resp.status != 200:
                    err_body = resp.read()
                    _push("http_error", (int(resp.status), err_body))
                    return
                while not abort_flag.is_set():
                    raw_line = resp.readline()
                    if not raw_line:
                        break
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if line:
                        _push("line", line)
            except Exception as exc:
                if not abort_flag.is_set():
                    _push("exc", exc)
            finally:
                try:
                    conn.close()
                except Exception:
                    pass
                _push("eof", None)

        worker = threading.Thread(target=_reader_thread, name=f"cli-bridge-stream-{turn_id}", daemon=True)
        worker.start()

        try:
            while True:
                tag, item = await queue.get()
                if tag == "http_error":
                    st_code, raw_err = item
                    self._raise_for_http_status(st_code, raw_err, request.agent_name)
                elif tag == "exc":
                    raise CLIBackendError(
                        code="bridge_unreachable",
                        message=f"宿主机 CLI 桥接连接失败 ({type(item).__name__}): {item}",
                        agent_name=request.agent_name,
                        retryable=True,
                        extra_secrets=self._extra_secrets(),
                    ) from item
                elif tag == "line":
                    try:
                        ev = json.loads(item)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(ev, dict):
                        continue
                    result = await self._handle_stream_event(
                        ev,
                        request=request,
                        default_turn_id=turn_id,
                        permission_handler=permission_handler,
                    )
                    if result is not None:
                        return result
                elif tag == "eof":
                    break
        finally:
            abort_flag.set()
            try:
                if getattr(conn, "sock", None) is not None:
                    conn.sock.close()
            except Exception:
                pass
            try:
                conn.close()
            except Exception:
                pass

        raise CLIBackendError(
            code="bridge_incomplete_stream",
            message="宿主机 CLI 桥接流式响应提前结束（未收到完成事件）",
            agent_name=request.agent_name,
            extra_secrets=self._extra_secrets(),
        )

    async def cancel_turn(
        self,
        *,
        turn_id: str = "",
        conversation_key: str = "",
        agent_name: str = "",
    ) -> bool:
        eff_tid = str(turn_id or self._active_conv_turns.get(conversation_key, "") or "_").strip()
        encoded_tid = urllib.parse.quote(eff_tid, safe="")
        remote_agent = self._resolve_remote_agent(agent_name) if agent_name else ""
        status, data = await self._request_json(
            "POST",
            f"/v1/turns/{encoded_tid}/cancel",
            json_body={
                "conversation_key": conversation_key,
                "agent": remote_agent,
            },
            timeout=10.0,
        )
        if status != 200:
            return False
        return bool(data.get("cancelled", False))

    async def reset_session(
        self,
        *,
        agent_name: str,
        conversation_key: str,
    ) -> bool:
        remote_agent = self._resolve_remote_agent(agent_name)
        status, data = await self._request_json(
            "POST",
            "/v1/sessions/reset",
            json_body={
                "agent": remote_agent,
                "conversation_key": conversation_key,
            },
            timeout=10.0,
        )
        if status != 200:
            self._raise_for_http_status(
                status,
                json.dumps(data, ensure_ascii=False).encode("utf-8"),
                agent_name,
            )
        return bool(data.get("existed", False))

    async def health(self, *, agent_name: str = "") -> Dict[str, Any]:
        try:
            status, data = await self._request_json("GET", "/health", json_body=None, timeout=5.0)
            if status == 200 and data.get("ok"):
                return {"ok": True, "mode": "remote_bridge", **data}
            return {
                "ok": False,
                "mode": "remote_bridge",
                "error": sanitize_error_message(
                    data.get("message") or f"HTTP {status}",
                    extra_secrets=self._extra_secrets(),
                ),
            }
        except CLIBackendError as exc:
            return {"ok": False, "mode": "remote_bridge", "error": exc.message}

    async def close(self) -> None:
        self._active_conv_turns.clear()


class CLIBackendRouter:
    """根据 BotConfig.cli_agents.<name>.mode 自动分发到 RemoteCLIBridgeBackend 或 LocalACPBackend。"""

    def __init__(
        self,
        config: BotConfig,
        *,
        prefer_httpx: Optional[bool] = None,
        host_env: Optional[Mapping[str, str]] = None,
    ) -> None:
        self.config = config
        self.remote_backend = RemoteCLIBridgeBackend(
            config.cli_bridge,
            cli_agents=config.cli_agents,
            prefer_httpx=prefer_httpx,
        )
        local_agents = {
            k: v for k, v in config.cli_agents.items() if v.mode == "local_acp"
        }
        self._local_backend: Optional[LocalACPBackend] = (
            LocalACPBackend.from_agents(
                local_agents,
                state_file=config.data_dir / "cli_sessions.json",
                host_env=host_env,
            )
            if local_agents
            else None
        )

    def _backend_for(self, agent_name: str) -> CLIBackend:
        cfg = self.config.cli_agents.get(agent_name)
        if cfg is None:
            raise CLIBackendError(
                code="unknown_agent",
                message=f"未配置 CLI Agent: {agent_name!r}",
                agent_name=agent_name,
            )
        if cfg.mode == "local_acp":
            assert self._local_backend is not None
            return self._local_backend
        return self.remote_backend

    async def run_turn(
        self,
        request: CLITurnRequest,
        *,
        permission_handler: Optional[PermissionHandler] = None,
    ) -> CLITurnResult:
        backend = self._backend_for(request.agent_name)
        return await backend.run_turn(request, permission_handler=permission_handler)

    async def cancel_turn(
        self,
        *,
        turn_id: str = "",
        conversation_key: str = "",
        agent_name: str = "",
    ) -> bool:
        if agent_name and agent_name in self.config.cli_agents:
            return await self._backend_for(agent_name).cancel_turn(
                turn_id=turn_id,
                conversation_key=conversation_key,
                agent_name=agent_name,
            )
        cancelled = False
        if self._local_backend is not None:
            cancelled = await self._local_backend.cancel_turn(
                turn_id=turn_id,
                conversation_key=conversation_key,
                agent_name=agent_name,
            )
        if not cancelled and self.config.cli_bridge.secret:
            try:
                cancelled = await self.remote_backend.cancel_turn(
                    turn_id=turn_id,
                    conversation_key=conversation_key,
                    agent_name=agent_name,
                )
            except CLIBackendError:
                pass
        return cancelled

    async def reset_session(
        self,
        *,
        agent_name: str,
        conversation_key: str,
    ) -> bool:
        return await self._backend_for(agent_name).reset_session(
            agent_name=agent_name,
            conversation_key=conversation_key,
        )

    async def health(self, *, agent_name: str = "") -> Dict[str, Any]:
        if agent_name and agent_name in self.config.cli_agents:
            return await self._backend_for(agent_name).health(agent_name=agent_name)
        if self._local_backend is not None and not self.config.cli_bridge.secret:
            return await self._local_backend.health()
        return await self.remote_backend.health()

    async def close(self) -> None:
        await self.remote_backend.close()
        if self._local_backend is not None:
            await self._local_backend.close()
