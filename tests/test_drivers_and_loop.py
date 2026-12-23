"""三种 ModelDriver 序列化、ModelCapabilities 自动适配、上下文摘要压缩与 Tool Loop 护栏测试。"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

import qq_bot  # noqa: F401,E402
from qq_bot.core.llm_loop import (  # noqa: E402
    LLMLoop,
    LLMLoopConfig,
    compress_conversation_if_needed,
)
from qq_bot.drivers import (  # noqa: E402
    AnthropicMessagesDriver,
    LLMRequest,
    LLMResponse,
    ModelCapabilities,
    OpenAIChatDriver,
    OpenAIResponsesDriver,
    ToolCall,
    ToolSpec,
    make_image_data_url_part,
    make_text_part,
)
from qq_bot.middleware.pipeline import MiddlewarePipeline, ToolResult  # noqa: E402
from qq_bot.tools.registry import ToolDefinition, ToolRegistry  # noqa: E402
from qq_bot.types import TurnContext  # noqa: E402


class _ScriptedDriver:
    def __init__(
        self,
        capabilities: ModelCapabilities,
        responses: List[LLMResponse],
    ) -> None:
        self._capabilities = capabilities
        self._responses = list(responses)
        self.seen_requests: List[LLMRequest] = []

    @property
    def capabilities(self) -> ModelCapabilities:
        return self._capabilities

    async def complete(self, request: LLMRequest) -> LLMResponse:
        self.seen_requests.append(request)
        if not self._responses:
            return LLMResponse(text="默认收尾回复")
        return self._responses.pop(0)


class TestDriversAndLLMLoop(unittest.IsolatedAsyncioTestCase):
    async def test_three_drivers_serialization_and_parsing(self) -> None:
        tools = [
            ToolSpec(
                name="qq_history",
                description="Search history",
                parameters={"type": "object", "properties": {"action": {"type": "string"}}},
            )
        ]
        img_part = make_image_data_url_part(b"PNGDATA", "image/png")
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": "系统提示词"},
            {"role": "user", "content": [make_text_part("看看图"), img_part]},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{"id": "tc_1", "name": "qq_history", "arguments": {"action": "range"}}],
            },
            {"role": "tool", "tool_call_id": "tc_1", "name": "qq_history", "content": '{"returned": 1}'},
        ]

        # 1. OpenAIChatDriver
        captured_chat: List[Dict[str, Any]] = []
        chat_caps = ModelCapabilities(vision=True, reasoning_effort="medium")
        chat_driver = OpenAIChatDriver(
            model="gpt-5.4",
            capabilities=chat_caps,
            transport=lambda payload: (
                captured_chat.append(payload)
                or {
                    "model": "gpt-5.4",
                    "choices": [
                        {
                            "finish_reason": "tool_calls",
                            "message": {
                                "content": "",
                                "tool_calls": [
                                    {
                                        "id": "c_next",
                                        "type": "function",
                                        "function": {"name": "qq_history", "arguments": '{"action":"search"}'},
                                    }
                                ],
                            },
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 120,
                        "completion_tokens": 30,
                        "prompt_tokens_details": {"cached_tokens": 64},
                    },
                }
            ),
        )
        r_chat = await chat_driver.complete(
            LLMRequest(model="gpt-5.4", messages=messages, tools=tools, capabilities=chat_caps)
        )
        self.assertEqual(captured_chat[0]["reasoning_effort"], "medium")
        self.assertEqual(captured_chat[0]["tools"][0]["function"]["name"], "qq_history")
        self.assertEqual(r_chat.tool_calls[0].name, "qq_history")
        self.assertEqual(r_chat.tool_calls[0].arguments, {"action": "search"})
        self.assertEqual(r_chat.usage.cached_tokens, 64)

        # 2. OpenAIResponsesDriver
        captured_resp: List[Dict[str, Any]] = []
        resp_caps = ModelCapabilities(vision=True, reasoning_effort="high")
        resp_driver = OpenAIResponsesDriver(
            model="gpt-5.4",
            capabilities=resp_caps,
            transport=lambda payload: (
                captured_resp.append(payload)
                or {
                    "model": "gpt-5.4",
                    "status": "completed",
                    "output": [
                        {
                            "type": "message",
                            "content": [{"type": "output_text", "text": "Responses API 回复"}],
                        },
                        {
                            "type": "function_call",
                            "call_id": "fc_9",
                            "name": "qq_history",
                            "arguments": '{"action":"around"}',
                        },
                    ],
                    "usage": {
                        "input_tokens": 200,
                        "output_tokens": 40,
                        "input_tokens_details": {"cached_tokens": 100},
                    },
                }
            ),
        )
        r_resp = await resp_driver.complete(
            LLMRequest(model="gpt-5.4", messages=messages, tools=tools, capabilities=resp_caps)
        )
        self.assertEqual(captured_resp[0]["instructions"], "系统提示词")
        self.assertEqual(captured_resp[0]["reasoning"], {"effort": "high"})
        self.assertEqual(captured_resp[0]["input"][0]["content"][1]["type"], "input_image")
        self.assertEqual(captured_resp[0]["input"][1]["type"], "function_call")
        self.assertEqual(captured_resp[0]["input"][2]["type"], "function_call_output")
        self.assertEqual(r_resp.text, "Responses API 回复")
        self.assertEqual(r_resp.tool_calls[0].arguments, {"action": "around"})

        # 3. AnthropicMessagesDriver（含 cache_control、base64 图片转换、thinking 块过滤）
        captured_anth: List[Dict[str, Any]] = []
        anth_caps = ModelCapabilities(
            vision=True,
            tool_role_images=True,
            prompt_cache=True,
            reasoning_effort="low",
        )
        anth_driver = AnthropicMessagesDriver(
            model="claude-sonnet-4-5",
            capabilities=anth_caps,
            transport=lambda payload: (
                captured_anth.append(payload)
                or {
                    "model": "claude-sonnet-4-5",
                    "stop_reason": "tool_use",
                    "content": [
                        {"type": "thinking", "thinking": "内部隐藏推理过程绝不外发"},
                        {"type": "text", "text": "可见正文"},
                        {"type": "tool_use", "id": "tu_1", "name": "qq_history", "input": {"action": "range"}},
                    ],
                    "usage": {
                        "input_tokens": 50,
                        "output_tokens": 25,
                        "cache_read_input_tokens": 150,
                    },
                }
            ),
        )
        r_anth = await anth_driver.complete(
            LLMRequest(model="claude-sonnet-4-5", messages=messages, tools=tools, capabilities=anth_caps)
        )
        p_anth = captured_anth[0]
        self.assertEqual(p_anth["system"][0]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(p_anth["tools"][-1]["cache_control"], {"type": "ephemeral"})
        self.assertEqual(p_anth["thinking"], {"type": "enabled", "budget_tokens": 2048})
        self.assertEqual(p_anth["messages"][0]["content"][1]["type"], "image")
        self.assertEqual(p_anth["messages"][0]["content"][1]["source"]["type"], "base64")
        self.assertEqual(p_anth["messages"][2]["content"][0]["type"], "tool_result")
        self.assertEqual(r_anth.text, "可见正文")
        self.assertNotIn("内部隐藏推理", r_anth.text)
        self.assertEqual(r_anth.tool_calls[0].name, "qq_history")
        self.assertEqual(r_anth.usage.cached_tokens, 150)

    async def test_capabilities_tool_image_promotion_vision_strip_and_empty_retry(self) -> None:
        reg = ToolRegistry()
        reg.register(
            ToolDefinition(
                name="mock_img_tool",
                description="Returns multimodal image",
                parameters={"type": "object", "properties": {}},
                handler=lambda _a, _c: ToolResult(
                    content=[
                        make_text_part('{"status":"cached"}'),
                        make_image_data_url_part(b"PIXELS", "image/png"),
                    ]
                ),
            )
        )
        ctx = TurnContext(
            platform="qqbot",
            group_id="g1",
            profile_name="casual",
            sender_id="u1",
            sender_name="Alice",
            trigger_row_id=10,
            origin_message_id="m10",
        )
        loop = LLMLoop(
            tool_registry=reg,
            pipeline=MiddlewarePipeline(),
            loop_config=LLMLoopConfig(empty_reply_max_retries=2),
        )

        # Case A: tool_role_images=False -> 自动把 role=tool 的图片提升为紧随其后的 role=user 多模态消息
        drv_no_tool_img = _ScriptedDriver(
            ModelCapabilities(vision=True, tool_role_images=False),
            [
                LLMResponse(tool_calls=[ToolCall(id="c1", name="mock_img_tool", arguments={})]),
                LLMResponse(text="我看到了提升到 user 消息里的图片像素"),
            ],
        )
        out_a, _ = await loop.run(
            driver=drv_no_tool_img,
            model_name="relay-model",
            system_prompt="sys",
            session_history=[],
            current_user_message={"role": "user", "content": "看图"},
            turn_context=ctx,
            allowed_tool_names=["mock_img_tool"],
        )
        self.assertEqual(out_a.reply_text, "我看到了提升到 user 消息里的图片像素")
        second_wire = drv_no_tool_img.seen_requests[1].messages
        self.assertEqual([m["role"] for m in second_wire], ["system", "user", "assistant", "tool", "user"])
        self.assertIsInstance(second_wire[3]["content"], str)
        self.assertEqual(second_wire[4]["content"][1]["type"], "image_url")

        # Case B: tool_role_images=True -> 保持在 role=tool 内直传，不额外插 user 消息
        drv_native_tool_img = _ScriptedDriver(
            ModelCapabilities(vision=True, tool_role_images=True),
            [
                LLMResponse(tool_calls=[ToolCall(id="c1", name="mock_img_tool", arguments={})]),
                LLMResponse(text="原生 tool 图片直读成功"),
            ],
        )
        await loop.run(
            driver=drv_native_tool_img,
            model_name="native-model",
            system_prompt="sys",
            session_history=[],
            current_user_message={"role": "user", "content": "看图"},
            turn_context=ctx,
            allowed_tool_names=["mock_img_tool"],
        )
        wire_b = drv_native_tool_img.seen_requests[1].messages
        self.assertEqual([m["role"] for m in wire_b], ["system", "user", "assistant", "tool"])
        self.assertIsInstance(wire_b[3]["content"], list)

        # Case C: vision=False -> 剥离图片并留下清晰文字说明
        drv_blind = _ScriptedDriver(
            ModelCapabilities(vision=False),
            [LLMResponse(text="无视觉模式回复")],
        )
        await loop.run(
            driver=drv_blind,
            model_name="text-only",
            system_prompt="sys",
            session_history=[],
            current_user_message={
                "role": "user",
                "content": [make_text_part("这是什么"), make_image_data_url_part(b"123", "image/png")],
            },
            turn_context=ctx,
            allowed_tool_names=[],
        )
        user_wire_c = drv_blind.seen_requests[0].messages[1]["content"]
        self.assertIn("未开启视觉能力", str(user_wire_c))

        # Case D: 空回复与诊断噪声自动重试，耗尽后降噪为单条友好提示
        drv_empty = _ScriptedDriver(
            ModelCapabilities(),
            [
                LLMResponse(text=""),
                LLMResponse(text="⚠️ Empty response from model (attempt 2)"),
                LLMResponse(text="   "),
            ],
        )
        out_empty, _ = await loop.run(
            driver=drv_empty,
            model_name="flaky",
            system_prompt="sys",
            session_history=[],
            current_user_message={"role": "user", "content": "你好"},
            turn_context=ctx,
            allowed_tool_names=[],
        )
        self.assertEqual(len(drv_empty.seen_requests), 3)
        self.assertEqual(out_empty.reply_text, "⚠️ 这次未能生成回复，请稍后再试。")

    async def test_context_compression_and_tool_loop_circuit_breaker(self) -> None:
        # 1. 上下文压缩：保护首轮与末尾 2 轮，将中间轮次摘要折叠
        long_history: List[Dict[str, Any]] = []
        for idx in range(6):
            long_history.append({"role": "user", "content": f"Turn-{idx} 提问 " + ("背景细节 " * 120)})
            long_history.append({"role": "assistant", "content": f"Turn-{idx} 结论 " + ("详细说明 " * 120)})

        sum_driver = _ScriptedDriver(
            ModelCapabilities(vision=False),
            [LLMResponse(text="Turn-1 至 Turn-3 确定了端口改为 6186 与仓库归属。")],
        )
        compressed, did_compress = await compress_conversation_if_needed(
            long_history,
            trigger_tokens=800,
            summary_driver=sum_driver,
            summary_model_name="gpt-5-mini",
            protect_head_turns=1,
            protect_tail_turns=2,
        )
        self.assertTrue(did_compress)
        self.assertEqual(len(sum_driver.seen_requests), 1)
        self.assertIn("Turn-0 提问", compressed[0]["content"])
        self.assertIn("[历史会话压缩摘要", compressed[2]["content"])
        self.assertIn("端口改为 6186", compressed[2]["content"])
        self.assertIn("Turn-4 提问", compressed[4]["content"])
        self.assertIn("Turn-5 结论", compressed[-1]["content"])

        # 2. 死循环护栏：同一工具相同参数连续重复调用触发熔断并收敛输出
        call_counter = [0]
        reg = ToolRegistry()
        reg.register(
            ToolDefinition(
                name="echo_tool",
                description="Echo",
                parameters={"type": "object", "properties": {"q": {"type": "string"}}},
                handler=lambda a, _c: (call_counter.__setitem__(0, call_counter[0] + 1) or {"q": a.get("q")}),
            )
        )
        loop_drv = _ScriptedDriver(
            ModelCapabilities(),
            [
                LLMResponse(tool_calls=[ToolCall(id="1", name="echo_tool", arguments={"q": "same"})]),
                LLMResponse(tool_calls=[ToolCall(id="2", name="echo_tool", arguments={"q": "same"})]),
                LLMResponse(tool_calls=[ToolCall(id="3", name="echo_tool", arguments={"q": "same"})]),
                LLMResponse(text="熔断后直接总结输出"),
            ],
        )
        loop = LLMLoop(
            tool_registry=reg,
            pipeline=MiddlewarePipeline(),
            loop_config=LLMLoopConfig(max_identical_tool_calls=2),
        )
        ctx = TurnContext("qqbot", "g1", "work", "u1", "Bob", 1, "m1")
        out_cb, _ = await loop.run(
            driver=loop_drv,
            model_name="m",
            system_prompt="s",
            session_history=[],
            current_user_message={"role": "user", "content": "test"},
            turn_context=ctx,
            allowed_tool_names=["echo_tool"],
        )
        self.assertEqual(call_counter[0], 2)  # 第 3 次相同调用被护栏直接拦截，不再执行底层 handler
        self.assertEqual(out_cb.reply_text, "熔断后直接总结输出")
        self.assertEqual(loop_drv.seen_requests[-1].tools, [])


if __name__ == "__main__":
    unittest.main()
