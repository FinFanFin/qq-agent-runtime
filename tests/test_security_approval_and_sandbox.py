"""写操作审批门禁（ApprovalMiddleware）与工作区零密钥沙盒（WorkspaceSandbox）安全单元测试。"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Tuple
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import qq_bot  # noqa: F401,E402
from qq_bot.middleware import (  # noqa: E402
    ApprovalMiddleware,
    ApprovalTicket,
    MiddlewarePipeline,
    ToolInvocation,
    ToolResultRedactionMiddleware,
    summarize_tool_args,
)
from qq_bot.tools import (  # noqa: E402
    SandboxViolationError,
    ToolDefinition,
    ToolRegistry,
    WorkspaceSandbox,
)
from qq_bot.types import InlineKeyboard, InteractionEvent, TurnContext  # noqa: E402


class TestApprovalAndSandboxSecurity(unittest.IsolatedAsyncioTestCase):
    async def test_approval_middleware_read_allow_write_gate_initiator_check_and_redaction(self) -> None:
        # 1. 参数脱敏摘要校验
        fake_sk = "sk" + "-test-fake-12345"
        summary = summarize_tool_args(
            {
                "org": "demo_org",
                "access_token": "SUPER_SECRET_FORGE_TOKEN",
                "api_key": fake_sk,
                "description": "这是一段很长的 Issue 正文描述" * 30,
                "title": "修复登录超时",
            }
        )
        self.assertNotIn("SUPER_SECRET_FORGE_TOKEN", summary)
        self.assertNotIn(fake_sk, summary)
        self.assertIn("access_token=<已隐藏>", summary)
        self.assertIn("api_key=<已隐藏>", summary)
        self.assertIn("字符/项>", summary)
        self.assertIn("title=修复登录超时", summary)

        # 2. 注册只读工具与需审批写工具
        executed_calls: List[Tuple[str, Dict[str, Any]]] = []
        reg = ToolRegistry()
        reg.register(
            ToolDefinition(
                name="mcp__forge_mcp__list_repositories",
                description="Read repositories",
                parameters={"type": "object", "properties": {}},
                handler=lambda a, _c: (executed_calls.append(("list", a)) or {"items": ["repo1"]}),
                read_only=True,
            )
        )
        reg.register(
            ToolDefinition(
                name="mcp__forge_mcp__create_issue",
                description="Create issue",
                parameters={"type": "object", "properties": {"title": {"type": "string"}}},
                handler=lambda a, _c: (
                    executed_calls.append(("create_issue", a))
                    or {"issue_id": 42, "leaked": "Authorization: Bearer TOP_SECRET_BEARER_999"}
                ),
                read_only=False,
            )
        )
        reg.register(
            ToolDefinition(
                name="workspace_exec",
                description="Exec",
                parameters={"type": "object", "properties": {}},
                handler=lambda a, _c: (executed_calls.append(("exec", a)) or {"ok": True}),
                read_only=False,
            )
        )

        notified: List[Tuple[ApprovalTicket, InlineKeyboard, str]] = []

        async def _on_prompt(ticket: ApprovalTicket, kb: InlineKeyboard, text: str) -> None:
            notified.append((ticket, kb, text))

        approval = ApprovalMiddleware(
            required_patterns=["mcp__forge_mcp__create_*"],
            blocked_bypass_markers=["api.internal-forge.example", "forge_mcp_access_token"],
            ttl_seconds=300,
            wait_for_decision=True,
            wait_timeout_seconds=5.0,
            notifier=_on_prompt,
        )
        pipeline = MiddlewarePipeline([approval, ToolResultRedactionMiddleware()])
        ctx_alice = TurnContext(
            platform="qqbot",
            group_id="grp_work",
            profile_name="work",
            sender_id="user_alice",
            sender_name="Alice",
            trigger_row_id=5,
            origin_message_id="msg_5",
        )

        # 只读工具直接放行，不弹审批
        r_read = await reg.execute(
            ToolInvocation("c1", "mcp__forge_mcp__list_repositories", {}, ctx_alice),
            pipeline=pipeline,
        )
        self.assertFalse(r_read.is_error)
        self.assertEqual(len(notified), 0)
        self.assertEqual(len(executed_calls), 1)

        # 拦截通过 workspace_exec 直连受控外部 API 或读取密钥环境变量的绕过行为
        r_bypass = await reg.execute(
            ToolInvocation(
                "c_bypass",
                "workspace_exec",
                {"action": "run_script", "code": "curl https://api.internal-forge.example/repos"},
                ctx_alice,
            ),
            pipeline=pipeline,
        )
        self.assertTrue(r_bypass.is_error)
        self.assertIn("direct_access_blocked", str(r_bypass.content))
        self.assertEqual(len(executed_calls), 1)

        # 写操作挂起：先让路人 user_bob 尝试点击批准按钮与发送 /approve -> 必须全部拒绝！再由发起人 user_alice 批准 -> 放行执行
        async def _approve_flow() -> None:
            while not notified:
                await asyncio.sleep(0.01)
            ticket = notified[-1][0]

            # 他人按钮点击越权尝试
            bad_btn = approval.resolve_interaction(
                InteractionEvent(
                    interaction_id="i1",
                    group_id="grp_work",
                    sender_id="user_bob",
                    button_data=f"approve:{ticket.code}",
                )
            )
            self.assertFalse(bad_btn.accepted)
            self.assertEqual(bad_btn.reason, "not_initiator")

            # 他人文本指令越权尝试
            bad_txt = approval.resolve_text_command(
                group_id="grp_work",
                sender_id="user_bob",
                text=f"/approve {ticket.code}",
            )
            assert bad_txt is not None
            self.assertFalse(bad_txt.accepted)
            self.assertEqual(bad_txt.reason, "not_initiator")
            self.assertEqual(len(executed_calls), 1)  # 工具仍未执行！

            # 跨群发起人越权尝试
            bad_grp = approval.resolve_text_command(
                group_id="grp_other",
                sender_id="user_alice",
                text=f"/approve {ticket.code}",
            )
            assert bad_grp is not None
            self.assertFalse(bad_grp.accepted)

            # 本轮真实发起人 user_alice 批准
            good = approval.resolve_interaction(
                InteractionEvent(
                    interaction_id="i2",
                    group_id="grp_work",
                    sender_id="user_alice",
                    button_data=f"approve:{ticket.code}",
                )
            )
            self.assertTrue(good.accepted)
            self.assertTrue(good.approved)

        flow_task = asyncio.create_task(_approve_flow())
        r_write = await reg.execute(
            ToolInvocation(
                "c2",
                "mcp__forge_mcp__create_issue",
                {"title": "新需求", "access_token": "DO_NOT_SHOW_IN_PROMPT"},
                ctx_alice,
            ),
            pipeline=pipeline,
        )
        await flow_task

        self.assertFalse(r_write.is_error)
        self.assertEqual(len(executed_calls), 2)
        self.assertNotIn("DO_NOT_SHOW_IN_PROMPT", notified[0][2])
        # 验证 ToolResultRedactionMiddleware 自动脱敏了工具返回值里的 Bearer Token
        self.assertNotIn("TOP_SECRET_BEARER_999", str(r_write.content))
        self.assertIn("<REDACTED>", str(r_write.content))

        # 发起人发送 /deny 拒绝写操作
        async def _deny_flow() -> None:
            while len(notified) < 2:
                await asyncio.sleep(0.01)
            ticket2 = notified[-1][0]
            outcome = approval.resolve_text_command(
                group_id="grp_work",
                sender_id="user_alice",
                text=f"/deny {ticket2.code}",
            )
            assert outcome is not None and outcome.accepted and outcome.approved is False

        deny_task = asyncio.create_task(_deny_flow())
        r_denied = await reg.execute(
            ToolInvocation(
                "c3",
                "mcp__forge_mcp__create_issue",
                {"title": "应被拒绝的操作"},
                ctx_alice,
            ),
            pipeline=pipeline,
        )
        await deny_task
        self.assertTrue(r_denied.is_error)
        self.assertIn("approval_denied", str(r_denied.content))
        self.assertEqual(len(executed_calls), 2)

    async def test_workspace_sandbox_path_isolation_zero_secret_env_and_bypass_block(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            rw_dir = root / "workspace_work"
            ro_cache = root / "media_cache"
            outside_dir = root / "outside_secrets"
            ro_cache.mkdir(parents=True)
            outside_dir.mkdir(parents=True)

            (ro_cache / "doc.txt").write_text("只读附件内容", encoding="utf-8")
            secret_file = outside_dir / "host_secret.txt"
            secret_file.write_text("TOP_SECRET_HOST_FILE", encoding="utf-8")

            sandbox = WorkspaceSandbox(
                allowed_rw_roots=[rw_dir],
                allowed_ro_roots=[ro_cache],
                allow_script_exec=True,
                script_timeout_seconds=15,
                extra_forbidden_markers=("api.internal-forge.example", "forge_mcp_access_token"),
            )

            # 1. 允许读写 rw_dir，允许只读读取 ro_cache，但禁止向 ro_cache 写入或通过 .. 越界
            sandbox.write_file("notes/todo.md", "hello workspace")
            self.assertEqual(sandbox.read_file("notes/todo.md")["content"], "hello workspace")
            self.assertEqual(sandbox.read_file(str(ro_cache / "doc.txt"))["content"], "只读附件内容")

            with self.assertRaises(SandboxViolationError):
                sandbox.write_file(str(ro_cache / "tamper.txt"), "evil")
            with self.assertRaises(SandboxViolationError):
                sandbox.read_file("../outside_secrets/host_secret.txt")
            with self.assertRaises(SandboxViolationError):
                sandbox.write_file("../../escape.txt", "evil")
            with self.assertRaises(SandboxViolationError):
                sandbox.read_file(str(secret_file))

            # 2. 子进程环境变量硬白名单：向宿主 os.environ 注入敏感密钥，验证子进程内零泄漏
            injected_secrets = {
                "QQ_APP_ID": "1020304050",
                "QQ_CLIENT_SECRET": "SUPER_SECRET_QQ_APP_SECRET",
                "LLM_API_KEY": "sk" + "-test-fake-super-secret-llm-key",
                "FORGE_MCP_ACCESS_TOKEN": "forge_pat_super_secret_token",
                "CUSTOM_INTERNAL_TOKEN": "internal_secret_999",
            }
            with patch.dict(os.environ, injected_secrets, clear=False):
                res = await sandbox.run_script(
                    runner="python",
                    code="import json, os; print(json.dumps(dict(os.environ)))",
                )
            self.assertEqual(res["exit_code"], 0, msg=res.get("stderr"))
            child_env: Dict[str, str] = json.loads(res["stdout"].strip())
            for secret_key, secret_val in injected_secrets.items():
                self.assertNotIn(secret_key, child_env)
                self.assertNotIn(secret_val, res["stdout"])
            # HOME 必须被重写锚定到沙盒目录，而非宿主机用户主目录
            self.assertEqual(Path(child_env["HOME"]).resolve(), rw_dir.resolve())

            # 3. 静态绕过扫描拦截（默认底线 + 配置驱动标记）
            with self.assertRaises(SandboxViolationError):
                await sandbox.run_script(
                    runner="python",
                    code="import urllib.request; urllib.request.urlopen('https://api.internal-forge.example/v1/repos')",
                )
            with self.assertRaises(SandboxViolationError):
                await sandbox.run_script(
                    runner="python",
                    code="open('/proc/self/environ').read()",
                )

            # 4. 未开启 allow_script_exec 的沙盒禁止执行任何脚本
            ro_sandbox = WorkspaceSandbox(
                allowed_rw_roots=[rw_dir],
                allowed_ro_roots=[ro_cache],
                allow_script_exec=False,
            )
            with self.assertRaises(SandboxViolationError):
                await ro_sandbox.run_script(runner="python", code="print(1)")


if __name__ == "__main__":
    unittest.main()
