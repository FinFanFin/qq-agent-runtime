"""两阶段结构化上下文压缩器（对照 Hermes context_compressor.py 取长补短）。

核心机制：
1. 阶段一（零成本零延迟）：优先裁剪保护尾窗之外的旧 `role=tool` 大输出（> 600 字符），
   替换为保留首尾预览与原长度标记的精简占位；若裁剪后已低于阈值，直接跳过 LLM 摘要调用；
2. 严格对齐 Tool-Call 边界：任何切分边界绝不落在 `assistant(tool_calls)` 与对应 `role=tool` 回执之间；
3. 阶段二（迭代式结构化交接摘要）：若历史中已存在 `[CONVERSATION_SUMMARY]`，将其与新增中间轮次迭代合并，
   强制按固定 5 栏目结构输出（总体目标 / 安全与约束（原样保留） / 已确认事实与结论 / 关键引用 / 未完成待办）。
"""

from __future__ import annotations

import copy
import json
import logging
import re
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from qq_bot.drivers.base import LLMRequest, ModelDriver

logger = logging.getLogger(__name__)

SUMMARY_MARKER = "[CONVERSATION_SUMMARY]"
LEGACY_SUMMARY_MARKER = "[历史会话压缩摘要"
TOOL_PRUNED_MARKER = "[TOOL_OUTPUT_PRUNED"
DEFAULT_TOOL_OUTPUT_PRUNE_CHARS = 600

REQUIRED_SUMMARY_SECTIONS: Tuple[str, ...] = (
    "## 总体目标",
    "## 安全与约束（原样保留）",
    "## 已确认事实与结论",
    "## 关键引用（文件/链接/DB行号）",
    "## 未完成待办",
)

STRUCTURED_SUMMARY_SYSTEM_PROMPT = """你是群聊会话上下文压缩器。请将待归档对话（以及可能存在的前序摘要）客观合并浓缩为一份结构化交接摘要。
必须严格按以下 5 个二级标题栏目输出（标题文字原样保留，无内容时写“- 无”）：

## 总体目标
## 安全与约束（原样保留）
## 已确认事实与结论
## 关键引用（文件/链接/DB行号）
## 未完成待办

硬性规则：
1. 若输入包含前序 `[CONVERSATION_SUMMARY]`，必须在其基础上增量更新，绝不丢失前序中仍然有效的目标、安全红线、关键引用与未完成事项；
2. 用户或系统明确提出的禁止事项、审批要求、路径/环境约束必须在「安全与约束（原样保留）」中原样保留；
3. 精确保留关键人物、`DB#` 行号、文件路径、URL、仓库/PR/Issue 编号，严禁编造事实。"""


def estimate_messages_tokens(messages: Sequence[Dict[str, Any]]) -> int:
    """轻量零依赖 Token 估算（兼顾中英文与多模态图片块开销）。"""
    total_chars = 0
    image_tokens = 0
    for msg in messages:
        content = msg.get("content")
        if isinstance(content, str):
            total_chars += len(content)
        elif isinstance(content, list):
            for part in content:
                if not isinstance(part, dict):
                    continue
                ptype = str(part.get("type") or "").lower()
                if ptype in ("image_url", "input_image", "image"):
                    image_tokens += 850
                else:
                    total_chars += len(str(part.get("text") or ""))
        for tc in msg.get("tool_calls") or []:
            total_chars += len(json.dumps(tc, ensure_ascii=False, default=str))
    return max(1, total_chars // 2) + image_tokens


def _extract_tool_call_ids(msg: Dict[str, Any]) -> Set[str]:
    ids: Set[str] = set()
    for tc in msg.get("tool_calls") or []:
        if isinstance(tc, dict):
            tid = str(tc.get("id") or "").strip()
            if tid:
                ids.add(tid)
    return ids


def find_tool_call_spans(messages: Sequence[Dict[str, Any]]) -> List[Tuple[int, int]]:
    """找出所有 `[assistant_with_tool_calls_idx, last_matching_tool_idx]` 不可拆断区间。"""
    spans: List[Tuple[int, int]] = []
    n = len(messages)
    i = 0
    while i < n:
        msg = messages[i]
        if msg.get("role") == "assistant" and msg.get("tool_calls"):
            expected_ids = _extract_tool_call_ids(msg)
            end = i
            j = i + 1
            while j < n:
                nxt = messages[j]
                nxt_role = str(nxt.get("role") or "")
                if nxt_role == "tool":
                    end = j
                    tc_id = str(nxt.get("tool_call_id") or "").strip()
                    expected_ids.discard(tc_id)
                    j += 1
                    continue
                break
            spans.append((i, end))
            i = end + 1
        else:
            i += 1
    return spans


def align_tool_call_boundary(
    messages: Sequence[Dict[str, Any]],
    split_index: int,
    *,
    prefer: str = "left",
) -> int:
    """确保消息切分下标绝不拆散 assistant(tool_calls) 与其紧随的 role=tool 回执。"""
    n = len(messages)
    idx = max(0, min(n, int(split_index)))
    if idx in (0, n):
        return idx

    spans = find_tool_call_spans(messages)
    changed = True
    while changed:
        changed = False
        if 0 < idx < n and str(messages[idx].get("role") or "") == "tool":
            idx = idx - 1 if prefer == "left" else idx + 1
            changed = True
            continue
        for start, end in spans:
            if start < idx <= end:
                idx = start if prefer == "left" else (end + 1)
                changed = True
                break
    return max(0, min(n, idx))


def group_messages_into_turns(messages: Sequence[Dict[str, Any]]) -> List[List[Dict[str, Any]]]:
    """将非 system 对话列表切分为原子轮次块（确保 assistant.tool_calls 与全部 role=tool 永不被拆断）。"""
    turns: List[List[Dict[str, Any]]] = []
    current: List[Dict[str, Any]] = []
    pending_tool_calls = False

    for msg in messages:
        role = str(msg.get("role") or "")
        if role == "user":
            if current and not pending_tool_calls:
                turns.append(current)
                current = []
            current.append(msg)
            pending_tool_calls = False
        elif role == "assistant":
            current.append(msg)
            if msg.get("tool_calls"):
                pending_tool_calls = True
            else:
                pending_tool_calls = False
                turns.append(current)
                current = []
        elif role == "tool":
            current.append(msg)
        else:
            current.append(msg)

    if current:
        turns.append(current)
    return turns


def _compact_single_tool_content(
    content: Any,
    *,
    max_chars: int = DEFAULT_TOOL_OUTPUT_PRUNE_CHARS,
) -> Tuple[Any, bool]:
    """若单个旧 role=tool 输出超过阈值（或含多模态大块），压缩为带首尾预览与原长度标记的精简文本。"""
    if isinstance(content, list):
        texts: List[str] = []
        img_count = 0
        for part in content:
            if not isinstance(part, dict):
                continue
            ptype = str(part.get("type") or "").lower()
            if ptype in ("image_url", "input_image", "image"):
                img_count += 1
            else:
                t = str(part.get("text") or "").strip()
                if t:
                    texts.append(t)
        joined = "\n".join(texts).strip()
        if len(joined) > max_chars:
            pruned_str, _ = _compact_single_tool_content(joined, max_chars=max_chars)
            if img_count:
                pruned_str = f"{pruned_str}\n[已折叠 {img_count} 张历史工具图片]"
            return pruned_str, True
        if img_count:
            return (
                f"{joined}\n{TOOL_PRUNED_MARKER}: 已释放 {img_count} 张早期工具图片载荷]".strip(),
                True,
            )
        return joined, True

    text = str(content or "")
    if len(text) <= max_chars or (TOOL_PRUNED_MARKER in text and len(text) <= max_chars + 120):
        return content, False

    orig_len = len(text)
    head_keep = max(80, min(220, max_chars // 3))
    tail_keep = max(60, min(160, max_chars // 4))
    omitted = max(0, orig_len - head_keep - tail_keep)
    compacted = (
        f"{text[:head_keep]}\n"
        f"... {TOOL_PRUNED_MARKER}: 原工具输出共 {orig_len} 字符，已裁剪中间 {omitted} 字符] ...\n"
        f"{text[-tail_keep:]}"
    )
    return compacted, True


def prune_old_tool_outputs(
    messages: Sequence[Dict[str, Any]],
    *,
    protect_tail_turns: int = 2,
    tool_output_max_chars: int = DEFAULT_TOOL_OUTPUT_PRUNE_CHARS,
) -> Tuple[List[Dict[str, Any]], int]:
    """阶段一（免费零延迟）：仅裁剪尾部保护窗口之外的旧 `role=tool` 超长输出，保持 tool_call_id 配对完整。"""
    turns = group_messages_into_turns(messages)
    if not turns:
        return list(messages), 0

    eff_tail = max(0, int(protect_tail_turns))
    if eff_tail > 0 and len(turns) <= eff_tail:
        return [copy.deepcopy(m) for m in messages], 0

    protected_tail_msg_count = (
        sum(len(t) for t in turns[-eff_tail:]) if eff_tail > 0 else 0
    )
    raw_cutoff = len(messages) - protected_tail_msg_count
    safe_cutoff = align_tool_call_boundary(messages, raw_cutoff, prefer="left")

    updated: List[Dict[str, Any]] = []
    pruned_count = 0
    for idx, msg in enumerate(messages):
        cloned = copy.deepcopy(msg)
        if idx < safe_cutoff and cloned.get("role") == "tool":
            new_content, changed = _compact_single_tool_content(
                cloned.get("content"),
                max_chars=tool_output_max_chars,
            )
            if changed:
                cloned["content"] = new_content
                pruned_count += 1
        updated.append(cloned)
    return updated, pruned_count


def _is_summary_turn(turn: Sequence[Dict[str, Any]]) -> bool:
    if not turn:
        return False
    first = turn[0]
    if first.get("role") != "user":
        return False
    content = first.get("content")
    if not isinstance(content, str):
        return False
    stripped = content.lstrip()
    return stripped.startswith(SUMMARY_MARKER) or stripped.startswith(LEGACY_SUMMARY_MARKER)


def _extract_summary_body(turn: Sequence[Dict[str, Any]]) -> str:
    content = str(turn[0].get("content") or "").strip()
    lines = content.splitlines()
    if lines and (
        lines[0].lstrip().startswith(SUMMARY_MARKER)
        or lines[0].lstrip().startswith(LEGACY_SUMMARY_MARKER)
    ):
        return "\n".join(lines[1:]).strip()
    return content


def _extract_section_from_markdown(markdown: str, heading: str) -> str:
    pattern = re.compile(
        rf"^{re.escape(heading)}\s*\n(.*?)(?=^##\s+|\Z)",
        flags=re.MULTILINE | re.DOTALL,
    )
    m = pattern.search(str(markdown or ""))
    return m.group(1).strip() if m else ""


def ensure_structured_summary_sections(
    raw_summary: str,
    *,
    prior_summary: str = "",
) -> str:
    """确保最终交接摘要包含全部 5 个标准栏目，并在模型漏输出时无损保留前序安全约束。"""
    body = str(raw_summary or "").strip()
    prior_constraints = _extract_section_from_markdown(
        prior_summary, "## 安全与约束（原样保留）"
    )

    if not body:
        body = "（早期多轮对话已折叠；如需精确历史记录请使用 qq_history 工具检索）"

    has_any_heading = any(h in body for h in REQUIRED_SUMMARY_SECTIONS)
    if not has_any_heading:
        constraints_val = prior_constraints or "- 严格遵守群聊系统安全规则与写操作审批门禁"
        return (
            f"## 总体目标\n- 延续当前会话上下文解答群友请求\n\n"
            f"## 安全与约束（原样保留）\n{constraints_val}\n\n"
            f"## 已确认事实与结论\n{body}\n\n"
            f"## 关键引用（文件/链接/DB行号）\n- 按需通过 qq_history 检索精确行号\n\n"
            f"## 未完成待办\n- 无"
        )

    # 若模型已输出部分标准栏目，补齐缺失栏目并在安全栏目为空时回填前序原样约束
    rebuilt_parts: List[str] = []
    for heading in REQUIRED_SUMMARY_SECTIONS:
        sec_content = _extract_section_from_markdown(body, heading)
        if heading == "## 安全与约束（原样保留）" and (
            not sec_content or sec_content in ("- 无", "无")
        ) and prior_constraints:
            sec_content = prior_constraints
        if not sec_content:
            sec_content = "- 无"
        rebuilt_parts.append(f"{heading}\n{sec_content}")
    return "\n\n".join(rebuilt_parts)


def render_turns_for_summary(
    turns: Sequence[Sequence[Dict[str, Any]]],
    max_chars: int = 24_000,
) -> str:
    lines: List[str] = []
    used = 0
    for turn in turns:
        for msg in turn:
            role = str(msg.get("role") or "user")
            content = msg.get("content")
            if isinstance(content, list):
                texts = [
                    str(p.get("text") or "")
                    for p in content
                    if isinstance(p, dict) and p.get("type") in ("text", "input_text")
                ]
                img_cnt = sum(
                    1
                    for p in content
                    if isinstance(p, dict)
                    and p.get("type") in ("image_url", "input_image", "image")
                )
                body = " ".join(texts).strip()
                if img_cnt:
                    body = f"{body} [含 {img_cnt} 张图片]".strip()
            else:
                body = str(content or "").strip()
            if msg.get("tool_calls"):
                names = [
                    str((tc.get("function") or tc).get("name") or "")
                    for tc in (msg.get("tool_calls") or [])
                ]
                body = f"{body} [调用工具: {', '.join(n for n in names if n)}]".strip()
            if len(body) > 1000:
                body = body[:997] + "..."
            line = f"[{role}] {body}"
            if used + len(line) > max_chars:
                lines.append("...(早期内容截断)...")
                return "\n".join(lines)
            lines.append(line)
            used += len(line) + 1
    return "\n".join(lines)


async def compress_conversation_if_needed(
    history_messages: List[Dict[str, Any]],
    *,
    trigger_tokens: int,
    summary_driver: ModelDriver,
    summary_model_name: str,
    protect_head_turns: int = 1,
    protect_tail_turns: int = 2,
    tool_output_max_chars: int = DEFAULT_TOOL_OUTPUT_PRUNE_CHARS,
) -> Tuple[List[Dict[str, Any]], bool]:
    """两阶段上下文压缩：先裁剪旧 tool 大输出，仍超预算再执行迭代式结构化摘要。"""
    if estimate_messages_tokens(history_messages) <= trigger_tokens:
        return history_messages, False

    # 阶段一：免费裁剪尾部保护窗外的旧 role=tool 大输出
    stage1_messages, pruned_cnt = prune_old_tool_outputs(
        history_messages,
        protect_tail_turns=protect_tail_turns,
        tool_output_max_chars=tool_output_max_chars,
    )
    if pruned_cnt > 0 and estimate_messages_tokens(stage1_messages) <= trigger_tokens:
        return stage1_messages, True

    # 阶段二：切分 head / prior_summary / middle / tail（严格按原子轮次与 tool_calls 边界对齐）
    turns = group_messages_into_turns(stage1_messages)
    eff_head = max(0, int(protect_head_turns))
    eff_tail = max(0, int(protect_tail_turns))

    has_prior_summary = any(
        _is_summary_turn(t)
        for t in (turns[: len(turns) - eff_tail] if eff_tail > 0 else turns)
    )
    min_turns_required = eff_head + eff_tail + (2 if has_prior_summary else 2)
    if len(turns) < min_turns_required:
        return stage1_messages, pruned_cnt > 0

    tail_turns = turns[-eff_tail:] if eff_tail > 0 else []
    non_tail_turns = turns[: len(turns) - eff_tail] if eff_tail > 0 else list(turns)

    prior_summaries: List[str] = []
    regular_early_turns: List[List[Dict[str, Any]]] = []
    for t in non_tail_turns:
        if _is_summary_turn(t):
            extracted = _extract_summary_body(t)
            if extracted:
                prior_summaries.append(extracted)
        else:
            regular_early_turns.append(t)

    head_turns = regular_early_turns[:eff_head]
    middle_turns = regular_early_turns[eff_head:]
    if not middle_turns:
        return stage1_messages, pruned_cnt > 0

    prior_joined = "\n\n".join(prior_summaries).strip()
    transcript_text = render_turns_for_summary(middle_turns)
    if prior_joined:
        user_payload = (
            f"[前序已归档摘要 {SUMMARY_MARKER}]\n{prior_joined}\n\n"
            f"[新增待合并早期对话轮次]\n{transcript_text}"
        )
    else:
        user_payload = f"[待归档早期对话轮次]\n{transcript_text}"

    sum_req = LLMRequest(
        model=summary_model_name,
        messages=[
            {"role": "system", "content": STRUCTURED_SUMMARY_SYSTEM_PROMPT},
            {"role": "user", "content": user_payload},
        ],
        max_output_tokens=1200,
        capabilities=summary_driver.capabilities,
    )
    try:
        sum_resp = await summary_driver.complete(sum_req)
        raw_summary = sum_resp.text.strip()
    except Exception as exc:
        logger.warning("Context summarization failed (%s); keeping structured fallback", type(exc).__name__)
        raw_summary = ""

    structured_body = ensure_structured_summary_sections(
        raw_summary,
        prior_summary=prior_joined,
    )
    summary_turn: List[Dict[str, Any]] = [
        {
            "role": "user",
            "content": (
                f"{SUMMARY_MARKER}[历史会话压缩摘要 - 仅作前文事实参考]\n{structured_body}"
            ),
        },
        {
            "role": "assistant",
            "content": "已了解上述早期会话摘要，将继续严格遵守约束并结合最新上下文回答。",
        },
    ]

    rebuilt: List[Dict[str, Any]] = []
    for t in head_turns:
        rebuilt.extend(copy.deepcopy(t))
    rebuilt.extend(summary_turn)
    for t in tail_turns:
        rebuilt.extend(copy.deepcopy(t))
    return rebuilt, True
