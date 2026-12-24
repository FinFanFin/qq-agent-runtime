"""官方 QQ Bot v2 网关全离线单元测试。

覆盖：
1. 单飞 OAuth Token 获取与提前 60s 自动刷新；
2. WebSocket Hello(op=10) -> Identify(op=2, intents=1<<25) / Resume(op=6) / Invalid Session(op=9)；
3. @all / @全体成员 拦截 vs @all + @Bot 显式点名放行；
4. REFIDX 提取（message_scene.msg_idx / ref_idx / ext[]）与零原始 payload/token 日志泄漏；
5. 去重滑动窗口与 GROUP_MESSAGE_CREATE -> GROUP_AT_MESSAGE_CREATE 同 ID 升级；
6. INTERACTION_CREATE 即时 PUT /interactions/{id} ACK；
7. 出站 msg_id/msg_seq 与历史 REFIDX message_reference 解耦、首块成功后消费 quote、Markdown 失败降级纯文本、
   富媒体上传发送（含 >10MB 清晰拦截）、超时不确定失败不盲目重发、主动推送配额超限明确上报。
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
import tempfile
import unittest
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, AsyncIterator, Dict, List, Optional, Tuple
from unittest.mock import AsyncMock, patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import qq_bot  # noqa: F401,E402
from group_history import (  # noqa: E402
    GroupHistoryStore,
    get_staged_quote_selection,
    stage_quote_selection,
)
from qq_bot.config import QQGatewayConfig  # noqa: E402
from qq_bot.gateway.qq_official import (  # noqa: E402
    OP_DISPATCH,
    OP_HEARTBEAT_ACK,
    OP_HELLO,
    OP_IDENTIFY,
    OP_INVALID_SESSION,
    OP_RECONNECT,
    OP_RESUME,
    QQApiError,
    QQOfficialGateway,
    QQWebSocketTransport,
    extract_native_reference_id,
)
from qq_bot.middleware.approval import build_approval_keyboard  # noqa: E402
from qq_bot.types import InboundGroupEvent, InteractionEvent  # noqa: E402


class _FakeWebSocket:
    def __init__(self, frames_to_recv: List[Dict[str, Any]]) -> None:
        self._incoming = [json.dumps(f) for f in frames_to_recv]
        self.sent: List[Dict[str, Any]] = []

    async def recv(self) -> Optional[str]:
        if not self._incoming:
            return None
        await asyncio.sleep(0)
        return self._incoming.pop(0)

    async def send(self, data: str) -> None:
        self.sent.append(json.loads(data))


class _LogCaptureHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__()
        self.messages: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(self.format(record))


class _IdleWebSocket(_FakeWebSocket):
    def __init__(self) -> None:
        super().__init__([{"op": OP_HELLO}])
        self.receiving = asyncio.Event()
        self.recv_finished = asyncio.Event()

    async def recv(self) -> Optional[str]:
        if self._incoming:
            return await super().recv()
        self.receiving.set()
        try:
            await asyncio.Future()
        finally:
            self.recv_finished.set()


class TestWebSocketLifecycle(unittest.IsolatedAsyncioTestCase):
    async def test_reconnect_does_not_wait_for_dispatch_needing_next_connection(self) -> None:
        decision = asyncio.Event()
        finished = asyncio.Event()
        first = _FakeWebSocket([
            {"op": OP_HELLO},
            {"op": OP_DISPATCH, "t": "READY", "s": 41},
            {"op": OP_DISPATCH, "t": "GROUP_AT_MESSAGE_CREATE", "s": 42},
            {"op": OP_RECONNECT},
        ])
        second = _FakeWebSocket([
            {"op": OP_HELLO},
            {"op": OP_DISPATCH, "t": "RESUMED", "s": 43},
            {"op": OP_DISPATCH, "t": "INTERACTION_CREATE", "s": 44},
        ])
        connections = iter((first, second))

        @asynccontextmanager
        async def connect(_url: str) -> AsyncIterator[_FakeWebSocket]:
            yield next(connections)

        async def dispatch(event_type: str, payload: Dict[str, Any]) -> None:
            if event_type == "READY":
                transport.session_id = "offline-session"
            elif event_type == "GROUP_AT_MESSAGE_CREATE":
                await decision.wait()
                finished.set()
            elif event_type == "INTERACTION_CREATE":
                decision.set()

        transport = QQWebSocketTransport(
            QQGatewayConfig(),
            token_getter=self._getter,
            gateway_url_getter=self._getter,
            on_dispatch=dispatch,
            ws_connector=connect,
        )
        runner = asyncio.create_task(transport.run_forever())
        try:
            # 旧回合只能由重连后的交互解除；允许正常的重连退避。
            await asyncio.wait_for(finished.wait(), timeout=5.0)
            self.assertEqual(second.sent[0]["op"], OP_RESUME)
            self.assertEqual(second.sent[0]["d"]["seq"], 42)
        finally:
            decision.set()
            transport.stop()
            await asyncio.wait_for(runner, timeout=1.0)

    async def test_stop_during_backoff_cleans_up_previous_dispatch(self) -> None:
        await self._check_stop_during_backoff(cancel_during_drain=False)

    async def test_cancel_during_shutdown_still_reaps_dispatch(self) -> None:
        await self._check_stop_during_backoff(cancel_during_drain=True)

    async def _check_stop_during_backoff(self, *, cancel_during_drain: bool) -> None:
        disconnected = asyncio.Event()
        started = asyncio.Event()
        cleaned_up = asyncio.Event()

        @asynccontextmanager
        async def connect(_url: str) -> AsyncIterator[_FakeWebSocket]:
            yield _FakeWebSocket([
                {"op": OP_DISPATCH, "t": "GROUP_AT_MESSAGE_CREATE"},
                {"op": OP_RECONNECT},
            ])
            disconnected.set()

        async def dispatch(event_type: str, payload: Dict[str, Any]) -> None:
            started.set()
            try:
                await asyncio.Future()
            finally:
                cleaned_up.set()

        transport = QQWebSocketTransport(
            QQGatewayConfig(),
            token_getter=self._getter,
            gateway_url_getter=self._getter,
            on_dispatch=dispatch,
            ws_connector=connect,
        )
        runner = asyncio.create_task(transport.run_forever())
        try:
            await asyncio.wait_for(started.wait(), timeout=1.0)
            await asyncio.wait_for(disconnected.wait(), timeout=1.0)
            self.assertFalse(cleaned_up.is_set())
            if cancel_during_drain:
                # 在旧连接已退出、传输层正等待回合自然结束时取消，不依赖 sleep 的时序。
                waiting = asyncio.Event()
                original_wait = asyncio.wait

                async def observe_wait(*args: Any, **kwargs: Any) -> Any:
                    waiting.set()
                    return await original_wait(*args, **kwargs)

                with patch.object(asyncio, "wait", observe_wait):
                    transport.stop()
                    await asyncio.wait_for(waiting.wait(), timeout=1.0)
                    runner.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await asyncio.wait_for(runner, timeout=1.0)
        finally:
            transport.stop()
            if not runner.cancelled():
                await asyncio.wait_for(runner, timeout=1.0)
        self.assertTrue(cleaned_up.is_set())

    async def test_cancelling_connection_reaps_blocked_recv(self) -> None:
        ws = _IdleWebSocket()
        transport = QQWebSocketTransport(
            QQGatewayConfig(),
            token_getter=self._getter,
            gateway_url_getter=self._getter,
            on_dispatch=AsyncMock(),
        )
        connection = asyncio.create_task(transport.serve_ws_connection(ws))
        try:
            await asyncio.wait_for(ws.receiving.wait(), timeout=1.0)
        finally:
            connection.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asyncio.wait_for(connection, timeout=1.0)
        self.assertTrue(ws.recv_finished.is_set())

    async def test_heartbeat_failure_interrupts_idle_recv(self) -> None:
        async def fail_heartbeat(ws: _IdleWebSocket, interval_seconds: float) -> None:
            await ws.receiving.wait()
            raise ConnectionError("heartbeat send failed")

        transport = QQWebSocketTransport(
            QQGatewayConfig(),
            token_getter=self._getter,
            gateway_url_getter=self._getter,
            on_dispatch=AsyncMock(),
        )
        ws = _IdleWebSocket()
        with patch.object(transport, "_heartbeat_loop", fail_heartbeat):
            connection = asyncio.create_task(transport.serve_ws_connection(ws))
            try:
                with self.assertRaisesRegex(ConnectionError, "heartbeat send failed"):
                    await asyncio.wait_for(asyncio.shield(connection), timeout=1.0)
            finally:
                transport.stop()
                await asyncio.wait_for(asyncio.gather(connection, return_exceptions=True), timeout=1.0)
        self.assertTrue(ws.recv_finished.is_set())

    async def _getter(self) -> str:
        return "offline"


class TestQQOfficialGateway(unittest.IsolatedAsyncioTestCase):
    async def test_singleflight_oauth_refresh_and_ws_identify_resume(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = GroupHistoryStore(Path(td) / "gh.sqlite3")
            now = [1_000_000.0]
            token_calls = 0

            async def fake_http(
                method: str, url: str, headers: Dict[str, str], body: Optional[Dict[str, Any]]
            ) -> Tuple[int, Any]:
                nonlocal token_calls
                if url.endswith("/getAppAccessToken"):
                    await asyncio.sleep(0.02)
                    token_calls += 1
                    return 200, {"access_token": f"tok_{token_calls}", "expires_in": 7200}
                if url.endswith("/gateway"):
                    return 200, {"url": "wss://api.sgroup.qq.com/websocket"}
                return 200, {}

            cfg = QQGatewayConfig(app_id="app_test", client_secret="sec_test", intents=1 << 25)
            gw = QQOfficialGateway(cfg, store, http_requester=fake_http, clock=lambda: now[0])

            # 10 并发协程请求 token 应仅发起 1 次 HTTP 调用（单飞锁）
            tokens = await asyncio.gather(*(gw.get_access_token() for _ in range(10)))
            self.assertEqual(set(tokens), {"tok_1"})
            self.assertEqual(token_calls, 1)

            # 距离过期不足 60s 时自动刷新
            now[0] += 7200 - 30
            tok2 = await gw.get_access_token()
            self.assertEqual(tok2, "tok_2")
            self.assertEqual(token_calls, 2)

            # 首次 WS 连接：Hello -> Identify(intents=1<<25) -> READY -> Reconnect(op=7)
            ws1 = _FakeWebSocket(
                [
                    {"op": OP_HELLO, "d": {"heartbeat_interval": 60000}},
                    {
                        "op": OP_DISPATCH,
                        "s": 42,
                        "t": "READY",
                        "d": {
                            "session_id": "sess_abc",
                            "user": {"id": "app_test", "member_openid": "bot_oid_1", "username": "TestBot"},
                        },
                    },
                    {"op": OP_HEARTBEAT_ACK},
                    {"op": OP_RECONNECT},
                ]
            )
            healthy = await gw._serve_ws_connection(ws1)
            self.assertTrue(healthy)
            self.assertEqual(ws1.sent[0]["op"], OP_IDENTIFY)
            self.assertEqual(ws1.sent[0]["d"]["intents"], 1 << 25)
            self.assertEqual(gw.session_id, "sess_abc")
            self.assertEqual(gw.last_seq, 42)
            self.assertIn("bot_oid_1", gw.bot_ids)

            # 断线重连：已有 session_id 与 seq 时发送 Resume(op=6)，遇到 Invalid Session(op=9) 清空
            ws2 = _FakeWebSocket(
                [
                    {"op": OP_HELLO, "d": {"heartbeat_interval": 60000}},
                    {"op": OP_INVALID_SESSION, "d": False},
                ]
            )
            await gw._serve_ws_connection(ws2)
            self.assertEqual(ws2.sent[0]["op"], OP_RESUME)
            self.assertEqual(ws2.sent[0]["d"]["session_id"], "sess_abc")
            self.assertEqual(ws2.sent[0]["d"]["seq"], 42)
            self.assertEqual(gw.session_id, "")
            self.assertIsNone(gw.last_seq)

    async def test_broadcast_filtering_refidx_dedup_interaction_and_zero_raw_payload_log(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = GroupHistoryStore(Path(td) / "gh.sqlite3")
            inbound_events: List[InboundGroupEvent] = []
            interactions: List[InteractionEvent] = []
            api_calls: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []

            async def fake_http(
                method: str, url: str, headers: Dict[str, str], body: Optional[Dict[str, Any]]
            ) -> Tuple[int, Any]:
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "tok_ok", "expires_in": 7200}
                api_calls.append((method, url, body))
                return 200, {"code": 0}

            cfg = QQGatewayConfig(app_id="app_1", client_secret="sec_1")
            gw = QQOfficialGateway(
                cfg,
                store,
                on_inbound=lambda ev: _append_async(inbound_events, ev),
                on_interaction=lambda ie: _append_async(interactions, ie),
                http_requester=fake_http,
            )
            gw.bot_id = "BOT_OPENID_99"
            gw.bot_ids.add("BOT_OPENID_99")

            # 挂载日志捕获器校验绝无敏感字段泄漏
            capture = _LogCaptureHandler()
            gw_logger = logging.getLogger("qq_bot.gateway.qq_official")
            old_level = gw_logger.level
            gw_logger.setLevel(logging.DEBUG)
            gw_logger.addHandler(capture)
            try:
                # 1. 纯 @all（即便 QQ 网关误推 GROUP_AT_MESSAGE_CREATE 且 is_you=True）必须判定 mentions_bot=False
                await gw.handle_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    {
                        "id": "msg_all_only",
                        "group_openid": "grp_1",
                        "content": "<@!all> 今晚停机维护",
                        "mention_everyone": True,
                        "mentions": [{"id": "all", "username": "全体成员", "is_you": True}],
                        "author": {"member_openid": "u_admin", "username": "管理员"},
                        "message_scene": {
                            "ext": [
                                "ref_idx=REFIDX_ALL_1",
                                "auth_token=SUPER_SECRET_MEDIA_AUTH_TOKEN_XYZ",
                            ]
                        },
                        "attachments": [
                            {
                                "filename": "notice.png",
                                "content_type": "image/png",
                                "url": "https://cdn.qq-test.example/notice.png?secret=PRIVATE_URL_SECRET_777",
                            }
                        ],
                    },
                )
                self.assertEqual(len(inbound_events), 1)
                self.assertFalse(inbound_events[0].mentions_bot)
                self.assertTrue(inbound_events[0].is_broadcast_only)
                self.assertEqual(inbound_events[0].native_reference_id, "REFIDX_ALL_1")
                self.assertEqual(
                    inbound_events[0].private_attachments[0].auth_token,
                    "SUPER_SECRET_MEDIA_AUTH_TOKEN_XYZ",
                )

                # repr 与日志中绝不能出现 auth_token 或私密下载 URL
                joined_logs = "\n".join(capture.messages) + "\n" + repr(inbound_events[0])
                self.assertNotIn("SUPER_SECRET_MEDIA_AUTH_TOKEN_XYZ", joined_logs)
                self.assertNotIn("PRIVATE_URL_SECRET_777", joined_logs)

                # 2. @all + 显式 @Bot -> 放行唤醒 (mentions_bot=True)
                await gw.handle_dispatch(
                    "GROUP_MESSAGE_CREATE",
                    {
                        "id": "msg_all_plus_bot",
                        "group_openid": "grp_1",
                        "content": "<@!all> <@!BOT_OPENID_99> 帮大家记一下",
                        "mention_everyone": True,
                        "mentions": [
                            {"id": "all", "username": "全体成员"},
                            {"id": "BOT_OPENID_99", "username": "QQBot", "is_you": True},
                        ],
                        "author": {"member_openid": "u_admin", "username": "管理员"},
                        "message_scene": {"ext": [{"key": "msg_idx", "value": "msg_idx=REFIDX_2"}]},
                    },
                )
                self.assertEqual(len(inbound_events), 2)
                self.assertTrue(inbound_events[1].mentions_bot)
                self.assertFalse(inbound_events[1].is_broadcast_only)
                self.assertEqual(inbound_events[1].native_reference_id, "REFIDX_2")
                self.assertEqual(inbound_events[1].clean_text, "帮大家记一下")

                # 3. 重复投递同一 message_id 被去重拦截；但 passive -> mention 升级允许补触发一次
                await gw.handle_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    {
                        "id": "msg_all_plus_bot",
                        "group_openid": "grp_1",
                        "content": "<@!BOT_OPENID_99> 帮大家记一下",
                        "author": {"member_openid": "u_admin"},
                    },
                )
                self.assertEqual(len(inbound_events), 2)  # 已作为 mention 处理过，不重复派发

                await gw.handle_dispatch(
                    "GROUP_MESSAGE_CREATE",
                    {
                        "id": "msg_race_1",
                        "group_openid": "grp_1",
                        "content": "查下状态",
                        "author": {"member_openid": "u_1"},
                    },
                )
                await gw.handle_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    {
                        "id": "msg_race_1",
                        "group_openid": "grp_1",
                        "content": "@QQBot 查下状态",
                        "author": {"member_openid": "u_1"},
                    },
                )
                self.assertEqual(len(inbound_events), 4)
                self.assertFalse(inbound_events[2].mentions_bot)
                self.assertTrue(inbound_events[3].mentions_bot)

                # 3b. 线上 QQ 踩坑回归：纯 @all 广播附带 is_you=True 且无字面 <@!bot_id> 时绝不误唤醒
                await gw.handle_dispatch(
                    "GROUP_MESSAGE_CREATE",
                    {
                        "id": "msg_all_is_you_quirk",
                        "group_openid": "grp_1",
                        "content": "<@!all> 明早 10 点全员同步",
                        "mentions": [
                            {"id": "BOT_GROUP_OPENID_777", "username": "QQBot", "is_you": True},
                        ],
                        "author": {"member_openid": "u_admin", "username": "管理员"},
                    },
                )
                self.assertEqual(len(inbound_events), 5)
                self.assertFalse(inbound_events[4].mentions_bot)
                self.assertTrue(inbound_events[4].is_broadcast_only)

                # 3c. 回归：剥离前导 <@!BOT> 后绝不误删正文中的 @其他群友 或 @decorator
                await gw.handle_dispatch(
                    "GROUP_AT_MESSAGE_CREATE",
                    {
                        "id": "msg_keep_other_at",
                        "group_openid": "grp_1",
                        "content": "<@!BOT_OPENID_99> @张三 请一起看这个 PR",
                        "mentions": [
                            {"id": "BOT_OPENID_99", "username": "QQBot", "is_you": True},
                        ],
                        "author": {"member_openid": "u_2", "username": "李四"},
                    },
                )
                self.assertEqual(len(inbound_events), 6)
                self.assertTrue(inbound_events[5].mentions_bot)
                self.assertEqual(inbound_events[5].clean_text, "@张三 请一起看这个 PR")

                # 4. INTERACTION_CREATE 必须先 PUT /interactions/{id} ACK 再回调业务
                await gw.handle_dispatch(
                    "INTERACTION_CREATE",
                    {
                        "id": "inter_9001",
                        "group_openid": "grp_1",
                        "group_member_openid": "u_alice",
                        "data": {"resolved": {"button_data": "approve:APR-12345678", "button_id": "btn_1"}},
                    },
                )
                self.assertEqual(len(interactions), 1)
                self.assertEqual(interactions[0].sender_id, "u_alice")
                self.assertEqual(interactions[0].button_data, "approve:APR-12345678")
                self.assertTrue(
                    any(m == "PUT" and u.endswith("/interactions/inter_9001") for m, u, _ in api_calls)
                )
            finally:
                gw_logger.removeHandler(capture)
                gw_logger.setLevel(old_level)

        # 验证多种 REFIDX 格式提取
        self.assertEqual(
            extract_native_reference_id({"message_scene": {"ref_idx": "ref_idx=REFIDX_DIRECT"}}),
            "REFIDX_DIRECT",
        )
        self.assertEqual(
            extract_native_reference_id({"ext_info": {"ref_idx": "REFIDX_OUTBOUND"}}),
            "REFIDX_OUTBOUND",
        )

    async def test_outbound_decoupled_quote_markdown_fallback_media_and_proactive_quota(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = GroupHistoryStore(root / "gh.sqlite3")
            r_old = store.record_inbound_message(
                platform="qqbot",
                group_id="grp_1",
                message_id="m_old",
                content="早期需要被引用的提案",
                sender_id="u_1",
                native_reference_id="REFIDX_OLD_TARGET",
            )
            store.record_inbound_message(
                platform="qqbot",
                group_id="grp_1",
                message_id="m_trigger",
                content="@Bot 引用回复上面那条提案",
                sender_id="u_2",
                mentions_bot=True,
            )
            stage_quote_selection(
                store.path,
                platform="qqbot",
                group_id="grp_1",
                current_message_id="m_trigger",
                target_row_id=r_old,
            )

            posted_bodies: List[Tuple[str, Dict[str, Any]]] = []
            reject_markdown = False
            fail_first_with_timeout = False
            simulate_quota_limit = False

            async def fake_http(
                method: str, url: str, headers: Dict[str, str], body: Optional[Dict[str, Any]]
            ) -> Tuple[int, Any]:
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "tok_out", "expires_in": 7200}
                assert body is not None
                posted_bodies.append((url, dict(body)))
                if fail_first_with_timeout:
                    raise QQApiError("ReadTimeout", uncertain_delivery=True)
                if simulate_quota_limit:
                    return 429, {"code": 304023, "message": "主动消息配额已用尽"}
                if reject_markdown and body.get("msg_type") == 2:
                    return 403, {"code": 304014, "message": "markdown template permission not allowed"}
                if url.endswith("/files"):
                    return 200, {"file_info": "FILE_INFO_TOKEN_1"}
                return 200, {"id": f"out_{len(posted_bodies)}", "ext_info": {"ref_idx": "REFIDX_BOT_OUT"}}

            gw = QQOfficialGateway(
                QQGatewayConfig(app_id="app", client_secret="sec", markdown_support=True),
                store,
                http_requester=fake_http,
            )

            # 1. 不确定网络超时：标记 failed，绝不盲目重发，且 staged quote 保持未消费
            fail_first_with_timeout = True
            res_timeout = await gw.send_group_text(
                "grp_1", "超时测试文本", reply_to_msg_id="m_trigger"
            )
            self.assertFalse(res_timeout.success)
            self.assertFalse(res_timeout.retryable)
            self.assertEqual(len(posted_bodies), 1)
            self.assertIsNotNone(
                get_staged_quote_selection(
                    store.path, platform="qqbot", group_id="grp_1", current_message_id="m_trigger"
                )
            )
            fail_first_with_timeout = False
            posted_bodies.clear()

            # 1b. 审批提示卡片绝不能提前消费 staged quote
            res_appr_pre = await gw.send_approval_message(
                "grp_1", "请审批写入", build_approval_keyboard("APR-00001111"), reply_to_msg_id="m_trigger"
            )
            self.assertTrue(res_appr_pre.success)
            self.assertNotIn("message_reference", posted_bodies[0][1])
            self.assertIsNotNone(
                get_staged_quote_selection(
                    store.path, platform="qqbot", group_id="grp_1", current_message_id="m_trigger"
                )
            )
            posted_bodies.clear()

            # 2. 超长两段回复：首块同时携带 msg_id + 单调 msg_seq + 历史 REFIDX message_reference，
            #    次块仅携带 msg_id + 递增 msg_seq（不再重复带历史引用），且首块成功后自动消费 staged quote
            long_text = ("第一段内容 " * 450) + "\n\n" + ("第二段内容 " * 450)
            res_ok = await gw.send_group_text("grp_1", long_text, reply_to_msg_id="m_trigger")
            self.assertTrue(res_ok.success)
            self.assertEqual(res_ok.chunks_sent, 2)
            self.assertEqual(len(posted_bodies), 2)

            b1 = posted_bodies[0][1]
            b2 = posted_bodies[1][1]
            self.assertEqual(b1["msg_type"], 2)
            self.assertEqual(b1["msg_id"], "m_trigger")
            self.assertEqual(b1["message_reference"], {"message_id": "REFIDX_OLD_TARGET"})
            self.assertEqual(b2["msg_id"], "m_trigger")
            self.assertEqual(b2["msg_seq"], b1["msg_seq"] + 1)
            self.assertNotIn("message_reference", b2)
            self.assertIsNone(
                get_staged_quote_selection(
                    store.path, platform="qqbot", group_id="grp_1", current_message_id="m_trigger"
                )
            )

            # 3. Markdown / Keyboard 权限被拒时自动降级到 msg_type=0 纯文本
            posted_bodies.clear()
            reject_markdown = True
            kb = build_approval_keyboard("APR-11223344")
            res_fb = await gw.send_approval_message(
                "grp_1", "**请审批** `/approve APR-11223344`", kb, reply_to_msg_id="m_trigger"
            )
            self.assertTrue(res_fb.success)
            self.assertEqual(posted_bodies[0][1]["msg_type"], 2)
            self.assertIn("keyboard", posted_bodies[0][1])
            self.assertEqual(posted_bodies[1][1]["msg_type"], 0)
            self.assertIn("/approve APR-11223344", posted_bodies[1][1]["content"])
            reject_markdown = False

            # 4. 本地图片上传（msg_type=7）与 >10 MiB 清晰错误拦截
            posted_bodies.clear()
            small_img = root / "chart.png"
            small_img.write_bytes(b"\x89PNG\r\n\x1a\nSMALL")
            res_media = await gw.send_group_media(
                "grp_1", local_path=small_img, caption="统计图", reply_to_msg_id="m_trigger"
            )
            self.assertTrue(res_media.success)
            self.assertTrue(posted_bodies[0][0].endswith("/v2/groups/grp_1/files"))
            self.assertEqual(posted_bodies[0][1]["file_type"], 1)
            self.assertFalse(posted_bodies[0][1]["srv_send_msg"])
            self.assertEqual(posted_bodies[1][1]["msg_type"], 7)
            self.assertEqual(posted_bodies[1][1]["media"]["file_info"], "FILE_INFO_TOKEN_1")

            oversize_img = root / "big.bin"
            oversize_img.write_bytes(b"X" * (10 * 1024 * 1024 + 10))
            res_big = await gw.send_group_media("grp_1", local_path=oversize_img)
            self.assertFalse(res_big.success)
            self.assertIn("10 MiB", res_big.error)

            # 5. 主动推送（无 msg_id）触发 QQ 主动配额限制时明确返回 quota_exceeded=True
            posted_bodies.clear()
            simulate_quota_limit = True
            res_proactive = await gw.send_proactive_group_message("grp_1", "定时播报")
            self.assertFalse(res_proactive.success)
            self.assertTrue(res_proactive.quota_exceeded)
            self.assertNotIn("msg_id", posted_bodies[0][1])

    async def test_c2c_dm_allowlist_and_user_endpoints(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            store = GroupHistoryStore(root / "gh.sqlite3")
            inbound_events: List[Any] = []
            posted: List[Tuple[str, str, Optional[Dict[str, Any]]]] = []

            async def fake_http(
                method: str, url: str, headers: Dict[str, str], body: Optional[Dict[str, Any]]
            ) -> Tuple[int, Any]:
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "tok_dm", "expires_in": 7200}
                posted.append((method, url, body))
                if url.endswith("/files"):
                    return 200, {"file_info": "DM_FILE_INFO"}
                return 200, {"id": "dm_out_1"}

            gw = QQOfficialGateway(
                QQGatewayConfig(
                    app_id="app",
                    client_secret="sec",
                    dm_policy="allowlist",
                    dm_allowed_users=["OWNER_OPENID_1"],
                    dm_profile="work",
                ),
                store,
                http_requester=fake_http,
                on_inbound=lambda ev: _append_async(inbound_events, ev),
            )

            # 陌生人私聊必须被拦截
            await gw.handle_dispatch(
                "C2C_MESSAGE_CREATE",
                {
                    "id": "dm_stranger_1",
                    "content": "你好",
                    "author": {"user_openid": "STRANGER_999"},
                },
            )
            self.assertEqual(len(inbound_events), 0)

            # 白名单本人私聊正常派发，且群 ID 归一化为 c2c:<user_openid>、默认 mentions_bot=True
            await gw.handle_dispatch(
                "C2C_MESSAGE_CREATE",
                {
                    "id": "dm_owner_1",
                    "content": "查一下最近 PR",
                    "author": {"user_openid": "OWNER_OPENID_1"},
                },
            )
            self.assertEqual(len(inbound_events), 1)
            self.assertEqual(inbound_events[0].group_id, "c2c:OWNER_OPENID_1")
            self.assertTrue(inbound_events[0].mentions_bot)
            self.assertEqual(inbound_events[0].clean_text, "查一下最近 PR")

            # 出站文本与媒体自动路由到 /v2/users/{user_openid}/messages 和 /files
            res_txt = await gw.send_group_text(
                "c2c:OWNER_OPENID_1", "已查询完成", reply_to_msg_id="dm_owner_1"
            )
            self.assertTrue(res_txt.success)
            self.assertTrue(posted[0][1].endswith("/v2/users/OWNER_OPENID_1/messages"))

            img = root / "dm.png"
            img.write_bytes(b"\x89PNG\r\n\x1a\nDM")
            res_img = await gw.send_group_media(
                "c2c:OWNER_OPENID_1", local_path=img, reply_to_msg_id="dm_owner_1"
            )
            self.assertTrue(res_img.success)
            self.assertTrue(posted[1][1].endswith("/v2/users/OWNER_OPENID_1/files"))
            self.assertTrue(posted[2][1].endswith("/v2/users/OWNER_OPENID_1/messages"))


async def _append_async(target: list, item: Any) -> None:
    target.append(item)


if __name__ == "__main__":
    unittest.main()
