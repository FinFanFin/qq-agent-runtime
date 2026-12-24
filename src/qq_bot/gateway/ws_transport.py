"""QQ 官方 Bot API v2 WebSocket 长连接传输层。

支持：
1. Hello(op=10) -> Identify(op=2) / Resume(op=6) -> Heartbeat(op=1)/ACK(op=11)
   -> Reconnect(op=7) / Invalid Session(op=9) 状态机与指数退避重连；
2. `stop()` 通过 `asyncio.Event` 立即唤醒阻塞在 `recv()`、心跳或重连退避中的空闲连接并主动关闭底层 WS；
3. `READY` / `RESUMED` 同步处理，其余 `OP_DISPATCH` 事件作为受追踪异步任务并发派发，
   确保单群慢模型或挂起审批绝不阻塞其他群、心跳或同群 `/stop` / `/approve` 绿色通道。
"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import time
from typing import Any, Awaitable, Callable, Dict, Optional, Set

from qq_bot.config import QQGatewayConfig

logger = logging.getLogger(__name__)

OP_DISPATCH = 0
OP_HEARTBEAT = 1
OP_IDENTIFY = 2
OP_RESUME = 6
OP_RECONNECT = 7
OP_INVALID_SESSION = 9
OP_HELLO = 10
OP_HEARTBEAT_ACK = 11


class QQWebSocketTransport:
    """QQ 官方 WebSocket 传输引擎。"""

    def __init__(
        self,
        config: QQGatewayConfig,
        *,
        token_getter: Callable[[], Awaitable[str]],
        gateway_url_getter: Callable[[], Awaitable[str]],
        on_dispatch: Callable[[str, Dict[str, Any]], Awaitable[None]],
        ws_connector: Optional[Callable[[str], Any]] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self._get_access_token = token_getter
        self._get_gateway_url = gateway_url_getter
        self._on_dispatch = on_dispatch
        self.ws_connector = ws_connector
        self._clock = clock

        self.session_id: str = ""
        self.last_seq: Optional[int] = None
        self.last_heartbeat_ack: float = 0.0

        self._stopping = False
        self._stop_event: Optional[asyncio.Event] = None
        self._active_ws: Any = None
        self._dispatch_tasks: Set[asyncio.Task[Any]] = set()

    @staticmethod
    def _default_ws_connect(ws_url: str) -> Any:
        try:
            import websockets  # type: ignore

            return websockets.connect(ws_url, ping_interval=None, max_size=4 * 1024 * 1024)
        except ImportError as exc:
            raise RuntimeError(
                "websockets package is required for live QQ WebSocket connection"
            ) from exc

    def _ensure_stop_event(self) -> asyncio.Event:
        if self._stop_event is None:
            self._stop_event = asyncio.Event()
        if self._stopping and not self._stop_event.is_set():
            self._stop_event.set()
        return self._stop_event

    async def run_forever(self) -> None:
        self._stopping = False
        self._stop_event = asyncio.Event()
        try:
            await self._reconnect_loop()
        finally:
            # 回合可能在等待下一条连接上的审批或 /stop；仅在传输层退出时收尾，
            # 包括在重连退避期间停止或被取消的情况。
            await self._drain_dispatch_tasks()

    async def _drain_dispatch_tasks(self) -> None:
        tasks = tuple(self._dispatch_tasks)
        if not tasks:
            return
        try:
            await asyncio.wait(tasks, timeout=0.25)
        finally:
            pending = [task for task in tasks if not task.done()]
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

    async def _reconnect_loop(self) -> None:
        backoff = 1.0
        while not self._stopping:
            started_at = self._clock()
            try:
                ws_url = await self._get_gateway_url()
                if self._stopping:
                    break
                connector = self.ws_connector or self._default_ws_connect
                async with connector(ws_url) as ws:
                    should_reset = await self.serve_ws_connection(ws)
                    if should_reset:
                        backoff = 1.0
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                if not self._stopping:
                    logger.warning("QQ WS connection closed (%s); reconnecting...", type(exc).__name__)

            if self._stopping:
                break
            elapsed = self._clock() - started_at
            if elapsed >= 30.0:
                backoff = 1.0
            else:
                backoff = min(60.0, backoff * 2.0)

            stop_ev = self._ensure_stop_event()
            try:
                await asyncio.wait_for(stop_ev.wait(), timeout=backoff)
                break
            except asyncio.TimeoutError:
                pass

    def stop(self) -> None:
        self._stopping = True
        if self._stop_event is not None:
            self._stop_event.set()

    async def _run_dispatch_safe(self, event_type: str, payload: Dict[str, Any]) -> None:
        try:
            await self._on_dispatch(event_type, payload)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning(
                "Unhandled error in QQ WS async dispatch handler for %s (%s)",
                event_type,
                type(exc).__name__,
            )

    def _spawn_dispatch_task(self, event_type: str, payload: Dict[str, Any]) -> None:
        task = asyncio.create_task(self._run_dispatch_safe(event_type, payload))
        self._dispatch_tasks.add(task)
        task.add_done_callback(self._dispatch_tasks.discard)

    async def serve_ws_connection(self, ws: Any) -> bool:
        """处理单次 WS 连接周期（可在离线单测中直接传入 FakeWS 验证协议帧）。"""
        stop_ev = self._ensure_stop_event()
        if self._stopping:
            return False

        self._active_ws = ws
        recv_task: Optional[asyncio.Task[Any]] = None
        heartbeat_task: Optional[asyncio.Task[None]] = None
        stop_task: asyncio.Task[bool] = asyncio.create_task(stop_ev.wait())
        connected_healthy = False

        try:
            while not self._stopping:
                recv_task = asyncio.create_task(ws.recv())
                waiters = {recv_task, stop_task}
                if heartbeat_task is not None:
                    waiters.add(heartbeat_task)
                done, _pending = await asyncio.wait(waiters, return_when=asyncio.FIRST_COMPLETED)
                if stop_task in done:
                    break
                if heartbeat_task is not None and heartbeat_task in done:
                    # 心跳发送失败时 recv() 仍可能阻塞，立即交给外层重连。
                    heartbeat_task.result()
                    break

                raw_frame = recv_task.result()
                if raw_frame is None:
                    break
                frame = json.loads(raw_frame) if isinstance(raw_frame, (str, bytes)) else raw_frame
                if not isinstance(frame, dict):
                    continue

                op = int(frame.get("op", -1))
                seq = frame.get("s")
                if isinstance(seq, int):
                    self.last_seq = seq

                if op == OP_HELLO:
                    d = frame.get("d") if isinstance(frame.get("d"), dict) else {}
                    interval_ms = int(d.get("heartbeat_interval", 41250) or 41250)
                    token = await self._get_access_token()
                    self.last_heartbeat_ack = self._clock()
                    if self.session_id and self.last_seq is not None:
                        await ws.send(
                            json.dumps(
                                {
                                    "op": OP_RESUME,
                                    "d": {
                                        "token": f"QQBot {token}",
                                        "session_id": self.session_id,
                                        "seq": self.last_seq,
                                    },
                                }
                            )
                        )
                    else:
                        await ws.send(
                            json.dumps(
                                {
                                    "op": OP_IDENTIFY,
                                    "d": {
                                        "token": f"QQBot {token}",
                                        "intents": int(self.config.intents),
                                        "shard": [0, 1],
                                        "properties": {
                                            "$os": "linux",
                                            "$browser": "qq-group-bot",
                                            "$device": "qq-group-bot",
                                        },
                                    },
                                }
                            )
                        )
                    if heartbeat_task is not None:
                        heartbeat_task.cancel()
                    heartbeat_task = asyncio.create_task(
                        self._heartbeat_loop(ws, max(5.0, interval_ms / 1000.0))
                    )

                elif op == OP_HEARTBEAT_ACK:
                    self.last_heartbeat_ack = self._clock()

                elif op == OP_RECONNECT:
                    logger.info("QQ gateway requested reconnect (op=7); resuming session")
                    return connected_healthy

                elif op == OP_INVALID_SESSION:
                    logger.warning("QQ gateway reported invalid session (op=9); clearing session_id")
                    self.session_id = ""
                    self.last_seq = None
                    return False

                elif op == OP_DISPATCH:
                    event_type = str(frame.get("t") or "").strip()
                    payload = frame.get("d") if isinstance(frame.get("d"), dict) else {}
                    if event_type in ("READY", "RESUMED"):
                        connected_healthy = True
                        await self._on_dispatch(event_type, payload)
                    else:
                        self._spawn_dispatch_task(event_type, payload)
        finally:
            self._active_ws = None
            tasks = [t for t in (stop_task, recv_task, heartbeat_task) if t is not None]
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

            if self._stopping and hasattr(ws, "close"):
                try:
                    close_res = ws.close()
                    if inspect.isawaitable(close_res):
                        await asyncio.wait_for(close_res, timeout=0.25)
                except Exception:
                    pass

            if self._stopping:
                await self._drain_dispatch_tasks()

        return connected_healthy

    async def _heartbeat_loop(self, ws: Any, interval_seconds: float) -> None:
        stop_ev = self._ensure_stop_event()
        while not self._stopping:
            try:
                await asyncio.wait_for(stop_ev.wait(), timeout=interval_seconds)
                break
            except asyncio.TimeoutError:
                pass
            if self._stopping:
                break
            await ws.send(json.dumps({"op": OP_HEARTBEAT, "d": self.last_seq}))
