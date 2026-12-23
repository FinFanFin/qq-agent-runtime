"""编排器全链路、双场景 Profile、防抖与同群 FIFO、12h 轮换、精确预取与工具集集成测试。"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import qq_bot  # noqa: F401,E402
from group_history import FetchedMedia, run_history_action  # noqa: E402
from qq_bot.config import load_config_from_dict  # noqa: E402
from qq_bot.core.orchestrator import GroupChatOrchestrator  # noqa: E402
from qq_bot.drivers.base import (  # noqa: E402
    LLMRequest,
    LLMResponse,
    ModelCapabilities,
    ToolCall,
)
from qq_bot.drivers.registry import DriverRegistry  # noqa: E402
from qq_bot.gateway.qq_official import QQOfficialGateway  # noqa: E402
from qq_bot.tools.mcp_bridge import RemoteMCPTool  # noqa: E402
from qq_bot.tools.web_tool import fetch_url_safely  # noqa: E402
from qq_bot.types import AttachmentMeta, InboundGroupEvent, TurnContext  # noqa: E402


class _FakeMCPMemorySession:
    def __init__(self) -> None:
        self.calls: List[Tuple[str, Dict[str, Any]]] = []

    async def list_tools(self) -> List[RemoteMCPTool]:
        return [
            RemoteMCPTool(
                name="list_repositories",
                description="List repositories",
                input_schema={"type": "object", "properties": {}},
            ),
            RemoteMCPTool(
                name="create_repo_issue",
                description="Create issue",
                input_schema={"type": "object", "properties": {"title": {"type": "string"}}},
            ),
            RemoteMCPTool(
                name="unlisted_dangerous_delete",
                description="Should be filtered out by include_tools allowlist",
                input_schema={"type": "object", "properties": {}},
            ),
        ]

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Any:
        self.calls.append((tool_name, dict(arguments)))
        return {"content": [{"type": "text", "text": json.dumps({"tool": tool_name, "ok": True})}]}

    async def close(self) -> None:
        return None


class _CallbackDriver:
    def __init__(self, handler, capabilities: Optional[ModelCapabilities] = None) -> None:
        self._handler = handler
        self._caps = capabilities or ModelCapabilities(vision=True, tool_role_images=False)
        self.requests: List[LLMRequest] = []

    @property
    def capabilities(self) -> ModelCapabilities:
        return self._caps

    async def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        res = self._handler(request)
        if asyncio.iscoroutine(res):
            res = await res
        return res


def _make_test_config(root: Path, *, debounce_seconds: float = 0.0):
    skill_dir = root / "skills" / "ops-sop"
    skill_dir.mkdir(parents=True, exist_ok=True)
    (skill_dir / "SKILL.md").write_text(
        "---\nname: ops-sop\ndescription: 研发排障 SOP\nprofiles: [work]\n---\n详细排障步骤 1-2-3",
        encoding="utf-8",
    )
    common_skill = root / "skills" / "common-fun"
    common_skill.mkdir(parents=True, exist_ok=True)
    (common_skill / "SKILL.md").write_text(
        "---\nname: common-fun\ndescription: 通用群聊指南\n---\n通用指南正文",
        encoding="utf-8",
    )

    return load_config_from_dict(
        {
            "data_dir": str(root / "data"),
            "skills_dir": str(root / "skills"),
            "qq": {
                "app_id": "app_test",
                "client_secret": "secret_test",
                "group_policy": "allowlist",
                "allowed_groups": ["grp_casual", "grp_work"],
                "debounce_seconds": debounce_seconds,
            },
            "models": {
                "main": {"driver": "openai_chat", "model": "gpt-5.4", "api_key": "k"},
                "fast": {"driver": "openai_chat", "model": "gpt-5-mini", "api_key": "k"},
            },
            "mcp_servers": {
                "forge_mcp": {
                    "enabled": False,
                    "transport": "stdio",
                    "command": "dummy",
                    "include_tools": ["list_repositories", "create_repo_issue"],
                    "approval_required_tools": ["create_repo_issue"],
                }
            },
            "profiles": {
                "casual": {
                    "model": "main",
                    "summary_model": "fast",
                    "builtin_tools": ["qq_history", "qq_media", "qq_quote", "group_memory", "load_skill", "cron_manage"],
                    "mcp_servers": [],
                    "workspace": {"enabled": False},
                    "system_prompt_extra": "闲聊群风格",
                },
                "work": {
                    "model": "main",
                    "summary_model": "fast",
                    "builtin_tools": [
                        "qq_history",
                        "qq_media",
                        "qq_quote",
                        "group_memory",
                        "load_skill",
                        "cron_manage",
                        "workspace_exec",
                        "background_task",
                    ],
                    "mcp_servers": ["forge_mcp"],
                    "workspace": {"enabled": True, "scope": "work", "allow_script_exec": True},
                    "system_prompt_extra": "研发群风格",
                },
            },
            "default_profile": "casual",
            "groups": {
                "grp_casual": {"profile": "casual"},
                "grp_work": {"profile": "work"},
            },
        },
        base_dir=root,
    )


class TestOrchestratorToolsAndMigration(unittest.IsolatedAsyncioTestCase):
    async def test_profile_isolation_12h_rotation_reset_and_exact_reply_image_prefetch(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_test_config(root, debounce_seconds=0.0)
            sent_messages: List[Tuple[str, Dict[str, Any]]] = []

            async def fake_http(method: str, url: str, headers: dict, body: Optional[dict]):
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "t", "expires_in": 7200}
                if body is not None:
                    sent_messages.append((url, dict(body)))
                return 200, {"id": f"out_{len(sent_messages)}"}

            driver_reg = DriverRegistry()
            drv = _CallbackDriver(lambda req: LLMResponse(text=f"收到 ({len(req.tools)} tools)"))
            driver_reg.set_instance("main", drv)
            driver_reg.set_instance("fast", drv)

            media_fetches: List[str] = []

            def fake_media_fetcher(url: str, _hdrs: dict, _limit: int) -> FetchedMedia:
                media_fetches.append(url)
                return FetchedMedia(data=b"\x89PNG\r\n\x1a\nPREFETCH_BYTES", content_type="image/png")

            orch = GroupChatOrchestrator(
                cfg,
                driver_registry=driver_reg,
                media_fetcher=fake_media_fetcher,
            )
            orch.media_store.dns_resolver = lambda _h: ["93.184.216.34"]
            orch.gateway = QQOfficialGateway(cfg.qq, orch.history_store, http_requester=fake_http)
            orch.gateway.set_handlers(
                on_inbound=orch.handle_inbound_event,
                on_interaction=orch.handle_interaction_event,
            )

            fake_mcp = _FakeMCPMemorySession()
            orch.mcp_bridge.inject_session("forge_mcp", fake_mcp)
            await orch.initialize_mcp()

            t0 = 1_710_000_000.0
            # 1. 未在白名单内的群消息直接丢弃
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_unauthorized",
                    message_id="m_unauth",
                    sender_id="u_x",
                    content="@Bot hi",
                    clean_text="hi",
                    mentions_bot=True,
                    sent_at=t0,
                )
            )
            self.assertEqual(len(drv.requests), 0)

            # 2. casual 群 vs work 群：工具白名单、MCP 白名单（过滤掉 unlisted_dangerous_delete）与 SKILL 可见性完全隔离
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_MESSAGE_CREATE",
                    group_id="grp_casual",
                    message_id="c_passive_1",
                    sender_id="u_1",
                    sender_name="小王",
                    content="今天天气真好",
                    sent_at=t0 + 1,
                    private_attachments=[
                        AttachmentMeta(
                            filename="scenery.png",
                            content_type="image/png",
                            size_bytes=20,
                            download_url="https://cdn.example.com/scenery.png",
                        )
                    ],
                )
            )
            # 无 reply_to_id 的普通 @ 不得模糊预取上一条图片！
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_casual",
                    message_id="c_at_1",
                    sender_id="u_2",
                    sender_name="小李",
                    content="@Bot 聊聊",
                    clean_text="聊聊",
                    mentions_bot=True,
                    sent_at=t0 + 10,
                )
            )
            self.assertEqual(len(media_fetches), 0)  # 无 reply_to_id 零模糊预取
            casual_req = drv.requests[-1]
            casual_tools = {t.name for t in casual_req.tools}
            self.assertNotIn("workspace_exec", casual_tools)
            self.assertNotIn("mcp__forge_mcp__list_repositories", casual_tools)
            self.assertIn("common-fun", casual_req.messages[0]["content"])
            self.assertNotIn("ops-sop", casual_req.messages[0]["content"])
            self.assertIn("今天天气真好", str(casual_req.messages[1]["content"]))

            # 明确带 reply_to_id="c_passive_1" 时精确预取该图片并以原生多模态附带在当前 user 消息中
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_casual",
                    message_id="c_at_2",
                    sender_id="u_2",
                    sender_name="小李",
                    content="@Bot 这张风景照是哪",
                    clean_text="这张风景照是哪",
                    mentions_bot=True,
                    reply_to_id="c_passive_1",
                    sent_at=t0 + 20,
                )
            )
            self.assertEqual(len(media_fetches), 1)
            reply_user_msg = drv.requests[-1].messages[-1]
            self.assertIsInstance(reply_user_msg["content"], list)
            self.assertEqual(reply_user_msg["content"][1]["type"], "image_url")

            # work 群具备 workspace_exec、ops-sop 技能与白名单过滤后的 MCP 工具
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_work",
                    message_id="w_at_1",
                    sender_id="u_dev",
                    sender_name="张工",
                    content="@Bot 查看研发工具",
                    clean_text="查看研发工具",
                    mentions_bot=True,
                    sent_at=t0 + 30,
                )
            )
            work_req = drv.requests[-1]
            work_tools = {t.name for t in work_req.tools}
            self.assertIn("workspace_exec", work_tools)
            self.assertIn("mcp__forge_mcp__list_repositories", work_tools)
            self.assertIn("mcp__forge_mcp__create_repo_issue", work_tools)
            self.assertNotIn("mcp__forge_mcp__unlisted_dangerous_delete", work_tools)
            self.assertIn("ops-sop", work_req.messages[0]["content"])

            # 3. 超过 12h 触发会话轮换，自动携带上一会话最后一次问答交接（Handoff）
            old_work_sess_id = orch._sessions["grp_work"].session_id
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_work",
                    message_id="w_at_next_day",
                    sender_id="u_dev",
                    sender_name="张工",
                    content="@Bot 第二天继续",
                    clean_text="第二天继续",
                    mentions_bot=True,
                    sent_at=t0 + 30 + 13 * 3600,
                )
            )
            new_work_sess_id = orch._sessions["grp_work"].session_id
            self.assertNotEqual(old_work_sess_id, new_work_sess_id)
            rotated_msgs = drv.requests[-1].messages
            self.assertIn("上一会话最近一次问答交接", str(rotated_msgs[1]["content"]))

            # 4. /reset 推进自动边界并清空当前会话，但手动 qq_history 检索仍能查到早期记录
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_casual",
                    message_id="c_reset",
                    sender_id="u_2",
                    content="@Bot /reset",
                    clean_text="/reset",
                    mentions_bot=True,
                    sent_at=t0 + 40,
                )
            )
            self.assertNotIn("grp_casual", orch._sessions)
            hist_check = run_history_action(
                orch.history_store.path,
                platform="qqbot",
                group_id="grp_casual",
                args={"action": "search", "query": "天气真好"},
            )
            self.assertEqual(hist_check["returned"], 1)

            await orch.shutdown()

    async def test_debounce_coalescing_and_per_group_fifo_serialization(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_test_config(root, debounce_seconds=0.06)

            async def fake_http(method: str, url: str, headers: dict, body: Optional[dict]):
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "t", "expires_in": 7200}
                return 200, {"id": "out_1"}

            execution_trace: List[str] = []

            async def slow_driver_fn(req: LLMRequest) -> LLMResponse:
                user_txt = str(req.messages[-1]["content"])
                tag = "work" if "WORK_TURN" in user_txt else "casual"
                execution_trace.append(f"start:{tag}:{user_txt[-12:]}")
                await asyncio.sleep(0.05)
                execution_trace.append(f"end:{tag}:{user_txt[-12:]}")
                return LLMResponse(text="ok")

            dreg = DriverRegistry()
            drv = _CallbackDriver(slow_driver_fn)
            dreg.set_instance("main", drv)
            dreg.set_instance("fast", drv)

            orch = GroupChatOrchestrator(cfg, driver_registry=dreg)
            orch.gateway = QQOfficialGateway(cfg.qq, orch.history_store, http_requester=fake_http)

            # 1. 同一发送者紧邻连发 2 条 @ 消息 -> 防抖合并为单次 LLM 调用
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_casual",
                    message_id="db_1",
                    sender_id="u_alice",
                    content="@Bot 第一句补充",
                    clean_text="第一句补充",
                    mentions_bot=True,
                )
            )
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="grp_casual",
                    message_id="db_2",
                    sender_id="u_alice",
                    content="@Bot 第二句完整问题",
                    clean_text="第二句完整问题",
                    mentions_bot=True,
                )
            )
            await asyncio.sleep(0.18)
            if orch._active_turn_tasks:
                await asyncio.wait(list(orch._active_turn_tasks), timeout=2.0)
            self.assertEqual(len(drv.requests), 1)
            merged_prompt = str(drv.requests[0].messages[-1]["content"])
            self.assertIn("第一句补充\n第二句完整问题", merged_prompt)

            # 2. 同群两个父回合严格 FIFO 串行（绝不交错 start->start），跨群回合允许并发
            execution_trace.clear()
            ev_w1 = InboundGroupEvent(
                event_type="GROUP_AT_MESSAGE_CREATE",
                group_id="grp_work",
                message_id="w_fifo_1",
                sender_id="u_1",
                content="@Bot WORK_TURN_A1",
                clean_text="WORK_TURN_A1",
                mentions_bot=True,
            )
            ev_w2 = InboundGroupEvent(
                event_type="GROUP_AT_MESSAGE_CREATE",
                group_id="grp_work",
                message_id="w_fifo_2",
                sender_id="u_2",
                content="@Bot WORK_TURN_A2",
                clean_text="WORK_TURN_A2",
                mentions_bot=True,
            )
            ev_w1.persisted_row_id = orch.history_store.record_inbound_message(
                platform="qqbot", group_id="grp_work", message_id="w_fifo_1", content="A1", mentions_bot=True
            )
            ev_w2.persisted_row_id = orch.history_store.record_inbound_message(
                platform="qqbot", group_id="grp_work", message_id="w_fifo_2", content="A2", mentions_bot=True
            )
            await asyncio.gather(
                orch._dispatch_batch([ev_w1]),
                orch._dispatch_batch([ev_w2]),
            )
            # 同群必须严格 start A1 -> end A1 -> start A2 -> end A2
            self.assertEqual(
                execution_trace,
                [
                    "start:work:WORK_TURN_A1",
                    "end:work:WORK_TURN_A1",
                    "start:work:WORK_TURN_A2",
                    "end:work:WORK_TURN_A2",
                ],
            )
            await orch.shutdown()

    async def test_skills_memory_cron_web_and_background_task(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg = _make_test_config(root, debounce_seconds=0.0)
            proactive_pushes: List[Tuple[str, str]] = []

            async def fake_http(method: str, url: str, headers: dict, body: Optional[dict]):
                if url.endswith("/getAppAccessToken"):
                    return 200, {"access_token": "t", "expires_in": 7200}
                if body is not None and "msg_id" not in body and url.endswith("/messages"):
                    content = (
                        body["markdown"]["content"]
                        if body.get("msg_type") == 2
                        else body.get("content", "")
                    )
                    grp = url.split("/groups/")[1].split("/")[0]
                    proactive_pushes.append((grp, content))
                return 200, {"id": "out_p"}

            dreg = DriverRegistry()
            bg_drv = _CallbackDriver(
                lambda req: (
                    LLMResponse(
                        tool_calls=[
                            ToolCall(id="bg_tc", name="load_skill", arguments={"name": "ops-sop"})
                        ]
                    )
                    if not any(m.get("role") == "tool" for m in req.messages)
                    else LLMResponse(text="后台只读调研结论：已按 ops-sop 核查完毕")
                )
            )
            dreg.set_instance("main", bg_drv)
            dreg.set_instance("fast", bg_drv)

            orch = GroupChatOrchestrator(cfg, driver_registry=dreg)
            orch.gateway = QQOfficialGateway(cfg.qq, orch.history_store, http_requester=fake_http)
            orch.cron_scheduler.set_proactive_sender(orch.gateway.send_proactive_group_message)
            orch.background_tasks.set_proactive_sender(orch.gateway.send_proactive_group_message)

            ctx_work = TurnContext("qqbot", "grp_work", "work", "u_1", "Dev", 1, "m1")
            ctx_casual = TurnContext("qqbot", "grp_casual", "casual", "u_2", "User", 2, "m2")

            # 1. SKILL.md 按需加载与 Profile 权限隔离
            r_skill_ok = await orch.tool_registry.execute(
                qq_bot.middleware.ToolInvocation("1", "load_skill", {"name": "ops-sop"}, ctx_work)
            )
            self.assertFalse(r_skill_ok.is_error)
            self.assertIn("详细排障步骤 1-2-3", r_skill_ok.content)

            r_skill_denied = await orch.tool_registry.execute(
                qq_bot.middleware.ToolInvocation("2", "load_skill", {"name": "ops-sop"}, ctx_casual)
            )
            self.assertTrue(r_skill_denied.is_error)

            # 2. group_memory 按群物理隔离
            await orch.tool_registry.execute(
                qq_bot.middleware.ToolInvocation(
                    "3", "group_memory", {"action": "append", "content": "研发群主分支为 main"}, ctx_work
                )
            )
            self.assertIn("研发群主分支为 main", orch.memory_store.read("grp_work"))
            self.assertEqual(orch.memory_store.read("grp_casual"), "")

            # 3. cron_scheduler 到期触发 + 跨群删改硬隔离
            c_res = await orch.tool_registry.execute(
                qq_bot.middleware.ToolInvocation(
                    "4",
                    "cron_manage",
                    {
                        "action": "create",
                        "name": "站会提醒",
                        "kind": "once",
                        "schedule": "+60",
                        "message": "10 分钟后开始站会",
                    },
                    ctx_work,
                )
            )
            job_id = json.loads(c_res.content)["job"]["job_id"]

            # casual 群尝试删除 work 群定时任务 -> 必须失败
            del_cross = await orch.tool_registry.execute(
                qq_bot.middleware.ToolInvocation(
                    "5", "cron_manage", {"action": "delete", "job_id": job_id}, ctx_casual
                )
            )
            self.assertTrue(del_cross.is_error)

            # 时间推进 65s 触发到期推送
            fired = await orch.cron_scheduler.tick_once(now=orch.cron_scheduler._clock() + 65.0)
            self.assertEqual(fired, 1)
            self.assertEqual(len(proactive_pushes), 1)
            self.assertEqual(proactive_pushes[0][0], "grp_work")
            self.assertIn("站会提醒", proactive_pushes[0][1])

            # 4. background_task 异步只读调研并主动回推原群
            proactive_pushes.clear()
            bg_start = await orch.tool_registry.execute(
                qq_bot.middleware.ToolInvocation(
                    "6",
                    "background_task",
                    {"action": "start", "title": "SOP核查", "goal": "请加载 ops-sop 并输出核查结论"},
                    ctx_work,
                )
            )
            self.assertFalse(bg_start.is_error)
            await orch.background_tasks.wait_all(timeout=5.0)
            self.assertEqual(len(proactive_pushes), 1)
            self.assertEqual(proactive_pushes[0][0], "grp_work")
            self.assertIn("后台只读调研结论", proactive_pushes[0][1])
            # 验证后台子任务仅暴露了 read_only 工具（不包含 workspace_exec / qq_quote 等写工具）
            bg_exposed_tools = {t.name for t in bg_drv.requests[0].tools}
            self.assertIn("load_skill", bg_exposed_tools)
            self.assertNotIn("workspace_exec", bg_exposed_tools)
            self.assertNotIn("qq_quote", bg_exposed_tools)

            # 5. web_fetch SSRF 拦截与 HTML 正文提取
            with self.assertRaises(ValueError):
                await fetch_url_safely("http://127.0.0.1:8000/admin")

            async def fake_web_get(_url: str):
                html_doc = (
                    "<html><head><title>测试页面</title><style>.x{}</style></head>"
                    "<body><h1>标题</h1><script>alert(1)</script><p>正文第一段 &amp; 第二段</p></body></html>"
                )
                return 200, {"content-type": "text/html"}, html_doc.encode("utf-8")

            fetched_page = await fetch_url_safely(
                "https://docs.example.com/guide",
                http_getter=fake_web_get,
                dns_resolver=lambda _h: ["93.184.216.34"],
            )
            self.assertEqual(fetched_page["title"], "测试页面")
            self.assertIn("正文第一段 & 第二段", fetched_page["content"])
            self.assertNotIn("alert(1)", fetched_page["content"])

            await orch.shutdown()

    async def test_qq_tools_and_live_stdio_mcp_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # 构造一个最小真实 Python stdio MCP Server 脚本，验证 stdio JSON-RPC 桥接与专属密钥隔离注入
            mcp_script = root / "mini_mcp_server.py"
            mcp_script.write_text(
                """import json, os, sys
for raw in sys.stdin:
    msg = json.loads(raw)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "mini", "version": "0.1.0"}}}) + "\\n")
        sys.stdout.flush()
    elif method == "tools/list":
        tools = [
            {"name": "ping_env", "description": "Check injected MCP token", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "blocked_tool", "description": "Not in include_tools", "inputSchema": {"type": "object", "properties": {}}},
        ]
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"tools": tools}}) + "\\n")
        sys.stdout.flush()
    elif method == "tools/call":
        has_tok = bool(os.environ.get("TEST_MCP_ONLY_TOKEN"))
        has_qq_sec = bool(os.environ.get("QQ_CLIENT_SECRET"))
        out = json.dumps({"has_mcp_token": has_tok, "leaked_qq_secret": has_qq_sec})
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": out}]}}) + "\\n")
        sys.stdout.flush()
""",
                encoding="utf-8",
            )

            cfg_dict = {
                "data_dir": str(root / "data"),
                "skills_dir": str(root / "skills"),
                "qq": {
                    "app_id": "app1",
                    "client_secret": "sec1",
                    "group_policy": "open",
                    "debounce_seconds": 0.0,
                },
                "models": {
                    "main": {"driver": "openai_chat", "model": "gpt-5.4", "api_key": "k"},
                },
                "mcp_servers": {
                    "mini": {
                        "enabled": True,
                        "transport": "stdio",
                        "command": sys.executable,
                        "args": ["-u", str(mcp_script)],
                        "env_from_env": {"TEST_MCP_ONLY_TOKEN": "HOST_MCP_TOKEN_SRC"},
                        "include_tools": ["ping_env"],
                    }
                },
                "profiles": {
                    "work": {
                        "model": "main",
                        "builtin_tools": ["qq_history", "qq_media", "qq_quote", "qq_send_image"],
                        "mcp_servers": ["mini"],
                        "workspace": {"enabled": True, "scope": "work"},
                    }
                },
                "default_profile": "work",
            }
            cfg = load_config_from_dict(cfg_dict, base_dir=root)
            orch = GroupChatOrchestrator(cfg)
            orch.media_store.dns_resolver = lambda _h: ["93.184.216.34"]

            import os
            from unittest.mock import patch

            with patch.dict(
                os.environ,
                {"HOST_MCP_TOKEN_SRC": "mcp_tok_value", "QQ_CLIENT_SECRET": "qq_top_secret"},
                clear=False,
            ):
                await orch.initialize_mcp()
                try:
                    self.assertIn("mcp__mini__ping_env", orch.tool_registry.names())
                    self.assertNotIn("mcp__mini__blocked_tool", orch.tool_registry.names())

                    r1 = orch.history_store.record_inbound_message(
                        platform="qqbot",
                        group_id="g_test",
                        message_id="m_old_q",
                        content="需要引用的历史发言",
                        sender_id="u_a",
                        native_reference_id="REFIDX_Q1",
                    )
                    r2 = orch.history_store.record_inbound_message(
                        platform="qqbot",
                        group_id="g_test",
                        message_id="m_cur_q",
                        content="@Bot 引用并调 MCP",
                        sender_id="u_b",
                        mentions_bot=True,
                    )
                    ctx = TurnContext("qqbot", "g_test", "work", "u_b", "Bob", r2, "m_cur_q")

                    # 调用真实 stdio MCP 工具：只拿到专属 MCP Token，绝不拿到宿主 QQ_CLIENT_SECRET
                    mcp_res = await orch.tool_registry.execute(
                        qq_bot.middleware.ToolInvocation("c1", "mcp__mini__ping_env", {}, ctx)
                    )
                    self.assertFalse(mcp_res.is_error, msg=str(mcp_res.content))
                    mcp_data = json.loads(mcp_res.content)
                    self.assertTrue(mcp_data["has_mcp_token"])
                    self.assertFalse(mcp_data["leaked_qq_secret"])

                    # 调用 qq_quote 暂存原生引用
                    q_res = await orch.tool_registry.execute(
                        qq_bot.middleware.ToolInvocation("c2", "qq_quote", {"row_id": r1}, ctx)
                    )
                    self.assertFalse(q_res.is_error)
                    self.assertEqual(json.loads(q_res.content)["target_reference_id"], "REFIDX_Q1")

                    # 调用 qq_send_image：沙盒外路径拒绝，沙盒内图片排队成功
                    ws_dir = cfg.workspace_dir_for(cfg.profiles["work"], "g_test")
                    ws_dir.mkdir(parents=True, exist_ok=True)
                    ok_img = ws_dir / "plot.png"
                    ok_img.write_bytes(b"\x89PNG\r\n\x1a\nPLOT")
                    outside_img = root / "outside.png"
                    outside_img.write_bytes(b"\x89PNG\r\n\x1a\nOUT")

                    bad_img_res = await orch.tool_registry.execute(
                        qq_bot.middleware.ToolInvocation(
                            "c3", "qq_send_image", {"local_path": str(outside_img)}, ctx
                        )
                    )
                    self.assertTrue(bad_img_res.is_error)

                    good_img_res = await orch.tool_registry.execute(
                        qq_bot.middleware.ToolInvocation(
                            "c4", "qq_send_image", {"local_path": str(ok_img), "caption": "趋势图"}, ctx
                        )
                    )
                    self.assertFalse(good_img_res.is_error)
                    self.assertEqual(len(good_img_res.outbound_images), 1)
                finally:
                    await orch.shutdown()


if __name__ == "__main__":
    unittest.main()
