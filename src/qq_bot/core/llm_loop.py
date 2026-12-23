"""薄自控 Tool Loop：ModelCapabilities 自适应、首尾保护上下文摘要压缩、死循环护栏与空回复重试降噪。"""

from __future__ import annotations

import copy
import json
import logging
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from group_history import (
    promote_tool_images_to_user_messages,
    sanitize_empty_or_diagnostic_reply,
)

from qq_bot.core.compressor import (
    DEFAULT_TOOL_OUTPUT_PRUNE_CHARS,
    REQUIRED_SUMMARY_SECTIONS,
    SUMMARY_MARKER,
    TOOL_PRUNED_MARKER,
    align_tool_call_boundary,
    compress_conversation_if_needed,
    estimate_messages_tokens,
    group_messages_into_turns,
    prune_old_tool_outputs,
)
from qq_bot.drivers.base import (
    LLMRequest,
    LLMResponse,
    ModelCapabilities,
    ModelDriver,
    ToolSpec,
    strip_images_for_non_vision,
)
from qq_bot.middleware.approval import canonical_args_sha256
from qq_bot.middleware.pipeline import MiddlewarePipeline, ToolInvocation
from qq_bot.tools.registry import ToolRegistry
from qq_bot.types import OutboundImage, TurnContext, TurnOutput

logger = logging.getLogger(__name__)

FINAL_EMPTY_SENTINEL = "⚠️ No reply: the model returned empty content after retries"


def prepare_wire_messages_for_capabilities(
    messages: Sequence[Dict[str, Any]],
    capabilities: ModelCapabilities,
) -> List[Dict[str, Any]]:
    """根据 ModelCapabilities 执行多模态降级或 tool->user 升图变换。"""
    working = [copy.deepcopy(m) for m in messages]
    if not capabilities.vision:
        return strip_images_for_non_vision(working)
    if not capabilities.tool_role_images:
        return promote_tool_images_to_user_messages(working)
    return working


@dataclass
class LLMLoopConfig:
    max_tool_iterations: int = 15
    max_identical_tool_calls: int = 3
    max_consecutive_tool_errors: int = 3
    empty_reply_max_retries: int = 2
    max_output_tokens: int = 4096
    temperature: Optional[float] = None
    compress_trigger_tokens: int = 80_000
    protect_head_turns: int = 1
    protect_tail_turns: int = 2


class LLMLoop:
    """无第三方框架黑盒依赖的可控 Agent 工具循环。"""

    def __init__(
        self,
        *,
        tool_registry: ToolRegistry,
        pipeline: MiddlewarePipeline,
        loop_config: Optional[LLMLoopConfig] = None,
    ) -> None:
        self.tool_registry = tool_registry
        self.pipeline = pipeline
        self.cfg = loop_config or LLMLoopConfig()

    async def run(
        self,
        *,
        driver: ModelDriver,
        model_name: str,
        system_prompt: str,
        session_history: List[Dict[str, Any]],
        current_user_message: Dict[str, Any],
        turn_context: TurnContext,
        allowed_tool_names: Sequence[str],
        approval_patterns: Sequence[str] = (),
        summary_driver: Optional[ModelDriver] = None,
        summary_model_name: Optional[str] = None,
        read_only_tools_only: bool = False,
    ) -> Tuple[TurnOutput, List[Dict[str, Any]]]:
        """执行一轮完整推理与工具调用循环，返回 (TurnOutput, 更新后的 session_history)。"""
        caps = driver.capabilities
        eff_trigger = min(
            self.cfg.compress_trigger_tokens,
            max(2000, int(caps.max_context_tokens * 0.75)),
        )
        compressed_history, _ = await compress_conversation_if_needed(
            session_history,
            trigger_tokens=eff_trigger,
            summary_driver=summary_driver or driver,
            summary_model_name=summary_model_name or model_name,
            protect_head_turns=self.cfg.protect_head_turns,
            protect_tail_turns=self.cfg.protect_tail_turns,
        )

        working_messages: List[Dict[str, Any]] = [
            *copy.deepcopy(compressed_history),
            copy.deepcopy(current_user_message),
        ]
        tool_specs: List[ToolSpec] = self.tool_registry.list_specs(
            allowed_tool_names,
            read_only_only=read_only_tools_only,
        )

        outbound_images: List[OutboundImage] = []
        total_tool_calls = 0
        called_tool_names: set[str] = set()
        identical_call_counts: Dict[str, int] = {}
        consecutive_errors_by_tool: Dict[str, int] = {}
        empty_retries_used = 0
        final_raw_text = ""
        reply_succeeded = False

        iteration = 0
        while iteration < self.cfg.max_tool_iterations:
            iteration += 1
            full_messages = [
                {"role": "system", "content": system_prompt},
                *working_messages,
            ]
            wire_messages = prepare_wire_messages_for_capabilities(full_messages, caps)

            request = LLMRequest(
                model=model_name,
                messages=wire_messages,
                tools=tool_specs,
                temperature=self.cfg.temperature,
                max_output_tokens=self.cfg.max_output_tokens,
                capabilities=caps,
            )
            response: LLMResponse = await self.pipeline.run_llm(request, driver.complete)

            if response.tool_calls:
                assistant_msg: Dict[str, Any] = {
                    "role": "assistant",
                    "content": response.text or None,
                    "tool_calls": [
                        {
                            "id": tc.id or f"call_{iteration}_{i}",
                            "type": "function",
                            "function": {
                                "name": tc.name,
                                "arguments": tc.raw_arguments
                                or json.dumps(tc.arguments, ensure_ascii=False),
                            },
                        }
                        for i, tc in enumerate(response.tool_calls, 1)
                    ],
                }
                working_messages.append(assistant_msg)

                circuit_broken = False
                for i, tc in enumerate(response.tool_calls, 1):
                    call_id = tc.id or f"call_{iteration}_{i}"
                    sig = f"{tc.name}:{canonical_args_sha256(tc.arguments)}"
                    identical_call_counts[sig] = identical_call_counts.get(sig, 0) + 1

                    if identical_call_counts[sig] > self.cfg.max_identical_tool_calls:
                        circuit_broken = True
                        working_messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call_id,
                                "name": tc.name,
                                "content": json.dumps(
                                    {
                                        "error": "tool_loop_circuit_breaker",
                                        "message": (
                                            f"Tool {tc.name!r} was called repeatedly with identical arguments "
                                            "without progress. Stop calling tools and answer the user directly."
                                        ),
                                    },
                                    ensure_ascii=False,
                                ),
                            }
                        )
                        continue

                    total_tool_calls += 1
                    called_tool_names.add(tc.name)
                    inv = ToolInvocation(
                        call_id=call_id,
                        tool_name=tc.name,
                        arguments=tc.arguments,
                        turn_context=turn_context,
                        approval_patterns=approval_patterns,
                    )
                    t_res = await self.tool_registry.execute(
                        inv,
                        allowed_names=[s.name for s in tool_specs],
                        pipeline=self.pipeline,
                    )
                    if t_res.outbound_images:
                        outbound_images.extend(t_res.outbound_images)

                    if t_res.is_error:
                        err_cnt = consecutive_errors_by_tool.get(tc.name, 0) + 1
                        consecutive_errors_by_tool[tc.name] = err_cnt
                        if err_cnt >= self.cfg.max_consecutive_tool_errors:
                            circuit_broken = True
                    else:
                        consecutive_errors_by_tool[tc.name] = 0

                    working_messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": call_id,
                            "name": tc.name,
                            "content": t_res.content,
                        }
                    )

                if circuit_broken:
                    # 禁用后续工具定义，要求模型基于已有结果直接收尾回复
                    tool_specs = []
                continue

            # 无工具调用：检查是否为空回复或内部重试诊断噪声
            candidate = sanitize_empty_or_diagnostic_reply(response.text)
            if candidate is not None:
                final_raw_text = candidate
                reply_succeeded = True
                working_messages.append({"role": "assistant", "content": final_raw_text})
                break

            if empty_retries_used < self.cfg.empty_reply_max_retries:
                empty_retries_used += 1
                logger.warning(
                    "Empty or diagnostic LLM reply in group=%s (retry %d/%d)",
                    turn_context.group_id,
                    empty_retries_used,
                    self.cfg.empty_reply_max_retries,
                )
                # 不向 working_messages 追加重试噪声，直接重跑一次补全
                continue

            logger.error(
                "LLM returned empty content after %d retries in group=%s",
                empty_retries_used,
                turn_context.group_id,
            )
            final_raw_text = (
                sanitize_empty_or_diagnostic_reply(FINAL_EMPTY_SENTINEL)
                or "⚠️ 这次未能生成回复，请稍后再试。"
            )
            working_messages.append({"role": "assistant", "content": final_raw_text})
            break
        else:
            # 达到最大工具迭代上限：执行一次不带工具的最终总结补全
            full_messages = [
                {"role": "system", "content": system_prompt},
                *working_messages,
                {
                    "role": "user",
                    "content": "[系统提示：工具调用步数已达上限，请立即根据上方已获得的信息给出最终回复]",
                },
            ]
            wire_messages = prepare_wire_messages_for_capabilities(full_messages, caps)
            final_resp = await self.pipeline.run_llm(
                LLMRequest(
                    model=model_name,
                    messages=wire_messages,
                    tools=[],
                    max_output_tokens=self.cfg.max_output_tokens,
                    capabilities=caps,
                ),
                driver.complete,
            )
            cleaned_final = sanitize_empty_or_diagnostic_reply(final_resp.text)
            if cleaned_final is not None:
                final_raw_text = cleaned_final
                reply_succeeded = True
            else:
                final_raw_text = (
                    sanitize_empty_or_diagnostic_reply(FINAL_EMPTY_SENTINEL)
                    or "⚠️ 这次未能生成回复，请稍后再试。"
                )
            working_messages.append({"role": "assistant", "content": final_raw_text})

        suggest_codify = bool(
            not read_only_tools_only
            and "skill_manage" in allowed_tool_names
            and total_tool_calls >= 5
            and "skill_manage" not in called_tool_names
            and reply_succeeded
        )

        return (
            TurnOutput(
                reply_text=final_raw_text,
                outbound_images=outbound_images,
                tool_calls_count=total_tool_calls,
                model_name=model_name,
                suggest_skill_codification=suggest_codify,
            ),
            working_messages,
        )
