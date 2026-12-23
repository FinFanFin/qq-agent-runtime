"""聊天内快捷斜杠指令处理器（与 GroupChatOrchestrator 解耦，支持可选扩展指令动态注册）。

支持核心指令：
- /help                 : 列出可用快捷指令简表
- /status               : 展示 Profile、引擎（CLI / 内置 API）、搜索引擎、会话状态、上下文文件、账本、记忆与后台任务数
- /stop | /cancel       : 立即中断当前群/私聊正在运行的 CLI 任务（发起人或管理员可用，走入站绿色通道）
- /reset | /new         : 推进上下文边界、清空当前内存会话、同步关闭上游 CLI 会话并刷新冻结快照（保留 90 天账本）
- /reload               : 热重载当前会话的 SOUL.md、AGENTS.md、冻结记忆与技能目录（仅管理员或私聊可用，免重启）
- /model [name|reset]   : 内置引擎下查看/切换模型；CLI 引擎下提示由服务器配置文件托管
- /memory [reload]      : 查看本群长期记忆与个人偏好摘要；`reload` 立即刷新当前会话群级冻结记忆快照
- /skills               : 列出当前 Profile 可用的内置与用户自建技能目录
- /cron                 : 列出当前群/私聊已配置的定时任务清单
- /tasks                : 列出当前群/私聊运行中与最近完成的后台子任务状态
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, FrozenSet, List, Tuple

from qq_bot.backends.base import CLIBackendError
from qq_bot.config import ProfileConfig
from qq_bot.core.context_files import load_context_files_snapshot
from qq_bot.extensions import get_extensions
from qq_bot.types import OutboundImage

if TYPE_CHECKING:
    from qq_bot.core.orchestrator import GroupChatOrchestrator

SLASH_COMMANDS = frozenset(
    {
        "/help",
        "/reload",
        "/model",
        "/memory",
        "/skills",
        "/cron",
        "/tasks",
    }
)

ASYNC_SLASH_COMMANDS = frozenset(
    {
        "/status",
        "/gh_status",
        "/reset",
        "/new",
        "/gh_reset",
    }
)


@dataclass(frozen=True)
class CommandResult:
    handled: bool
    reply_text: str = ""
    suppress_reason: str = ""
    outbound_images: Tuple[OutboundImage, ...] = ()


def _all_sync_commands() -> FrozenSet[str]:
    cmds = set(SLASH_COMMANDS)
    for ext in get_extensions():
        cmds.update(ext.slash_commands)
    return frozenset(cmds)


def _all_async_commands() -> FrozenSet[str]:
    cmds = set(ASYNC_SLASH_COMMANDS)
    for ext in get_extensions():
        cmds.update(ext.async_slash_commands)
    return frozenset(cmds)


def is_slash_command(text: str) -> bool:
    stripped = str(text or "").strip()
    if not stripped.startswith("/"):
        return False
    first = stripped.split(None, 1)[0].lower()
    return first in _all_sync_commands() or first in _all_async_commands()


def _preview_entry(entry: str, limit: int = 80) -> str:
    one_line = " ".join(str(entry or "").split())
    if len(one_line) <= limit:
        return one_line
    return one_line[: limit - 3] + "..."


def handle_slash_command(
    orch: "GroupChatOrchestrator",
    *,
    group_id: str,
    platform: str,
    sender_id: str,
    sender_name: str,
    text: str,
    profile: ProfileConfig,
) -> CommandResult:
    stripped = str(text or "").strip()
    if not stripped.startswith("/"):
        return CommandResult(handled=False)

    parts = stripped.split(None, 1)
    cmd = parts[0].lower()
    arg_str = parts[1].strip() if len(parts) > 1 else ""

    if cmd not in _all_sync_commands():
        return CommandResult(handled=False)

    if cmd == "/help":
        help_msg = (
            "📖 **快捷斜杠指令简表**\n"
            "- `/help`：显示本指令帮助清单\n"
            "- `/status`：查看当前 Profile、对话引擎（CLI / 内置 API）、搜索引擎、已加载上下文文件、会话与账本概览\n"
            "- `/stop`（或 `/cancel`）：立即停止当前正在运行的 CLI 任务（发起人或管理员可用）\n"
            "- `/reset`（或 `/new`）：推进自动上下文边界、同步重置 CLI/内存会话并刷新上下文与记忆快照（保留 90 天历史账本）\n"
            "- `/reload`：热刷新当前会话的 `SOUL.md`、`AGENTS.md`、群级冻结记忆快照与技能索引（仅管理员或私聊可用，无需重启）\n"
            "- `/model`：查看当前引擎或模型清单（内置引擎下管理员可用 `/model <名称>` 临时切换，CLI 引擎由服务器配置托管）\n"
            "- `/memory`：查看本群长期笔记与个人偏好概览；`/memory reload` 立即刷新当前会话群级冻结记忆快照\n"
            "- `/skills`：列出当前 Profile 可用的内置与自进化技能目录\n"
            "- `/cron`：列出当前群/私聊已配置的定时推送任务\n"
            "- `/tasks`：查看当前群/私聊运行中与最近完成的后台调研子任务"
        )
        for ext in get_extensions():
            if ext.format_help_section is not None:
                extra_help = ext.format_help_section(orch, profile)
                if extra_help:
                    help_msg += extra_help
        return CommandResult(handled=True, reply_text=help_msg, suppress_reason="slash_help")

    if cmd == "/reload":
        if not orch.config.is_admin_user(sender_id, group_id=group_id):
            return CommandResult(
                handled=True,
                reply_text="⛔ 权限不足：仅管理员或私聊会话可执行 `/reload` 热重载上下文与技能。",
                suppress_reason="slash_reload_denied",
            )
        snap = orch.reload_session_context(
            group_id,
            profile=profile,
            sender_id=sender_id,
        )
        visible_skills = orch.skills_loader.list_entries(profile_name=profile.name)
        grp_cnt = len(orch.memory_store.list_entries(target="group", key=group_id))
        usr_cnt = (
            len(orch.memory_store.list_entries(target="user", key=sender_id))
            if sender_id
            else 0
        )
        loaded_desc = (
            ", ".join(f"`{p}`" for p in snap.loaded_files)
            if snap.loaded_files
            else "无"
        )
        lines = [
            "🔄 **已热重载当前会话上下文与技能目录（无需重启容器）**",
            f"- 已加载规范文件（{len(snap.loaded_files)}）：{loaded_desc}",
        ]
        if snap.blocked_files:
            lines.append(
                f"- 安全拦截文件（{len(snap.blocked_files)}）："
                + ", ".join(f"`{p}`" for p in snap.blocked_files)
            )
        if snap.truncated_files:
            lines.append(
                f"- 预算截断文件（{len(snap.truncated_files)}）："
                + ", ".join(f"`{p}`" for p in snap.truncated_files)
            )
        lines.append(f"- 长期记忆状态：群冻结档案 {grp_cnt} 条 | 当前发言人偏好 {usr_cnt} 条（逐轮实时加载）")
        lines.append(f"- 当前 Profile (`{profile.name}`) 可用技能：{len(visible_skills)} 项")
        if profile.backend == "cli":
            lines.append(f"- CLI 引擎 (`{profile.cli_agent}`)：已标记下一轮自动重新注入最新人设与上下文")
        return CommandResult(
            handled=True,
            reply_text="\n".join(lines),
            suppress_reason="slash_reload",
        )

    if cmd == "/model":
        if profile.backend == "cli":
            agent_cfg = orch.config.cli_agents.get(profile.cli_agent)
            mode_note = f"（模式：`{agent_cfg.mode}`，权限策略：`{agent_cfg.permission_policy}`）" if agent_cfg else ""
            return CommandResult(
                handled=True,
                reply_text=(
                    f"🤖 当前会话使用服务器配置的 CLI 引擎（`{profile.cli_agent}`）{mode_note}，"
                    "引擎与模型仅在服务器配置文件中调整，不支持在聊天内切换。"
                ),
                suppress_reason="slash_model_cli_managed",
            )

        eff_key, is_override = orch.resolve_effective_model_key(group_id, profile)
        if not arg_str:
            lines: List[str] = ["🤖 **已配置模型清单**"]
            for m_key, m_cfg in sorted(orch.config.models.items()):
                tags: List[str] = []
                if m_key == eff_key:
                    tags.append("当前生效" + ("·临时覆盖" if is_override else ""))
                if m_key == profile.model:
                    tags.append("Profile默认")
                suffix = f" （{' / '.join(tags)}）" if tags else ""
                lines.append(f"- `{m_key}`：`{m_cfg.model}` (`{m_cfg.driver}`){suffix}")
            lines.append("提示：管理员或私聊可发送 `/model <模型名>` 临时切换，`/model reset` 恢复默认。")
            return CommandResult(
                handled=True,
                reply_text="\n".join(lines),
                suppress_reason="slash_model_list",
            )

        if not orch.config.is_admin_user(sender_id, group_id=group_id):
            return CommandResult(
                handled=True,
                reply_text="⛔ 权限不足：仅管理员或私聊会话可执行 `/model` 模型切换。",
                suppress_reason="slash_model_denied",
            )

        target_arg = arg_str.split()[0].strip()
        if target_arg.lower() == "reset":
            orch.clear_model_override(group_id)
            def_cfg = orch.config.models[profile.model]
            return CommandResult(
                handled=True,
                reply_text=f"✅ 已恢复为 Profile `{profile.name}` 默认模型：`{profile.model}` (`{def_cfg.model}`)。",
                suppress_reason="slash_model_reset",
            )

        if target_arg not in orch.config.models:
            valid = ", ".join(f"`{k}`" for k in sorted(orch.config.models.keys()))
            return CommandResult(
                handled=True,
                reply_text=f"⚠️ 未找到模型配置 `{target_arg}`。可选模型：{valid}（或 `/model reset`）。",
                suppress_reason="slash_model_invalid",
            )

        orch.set_model_override(group_id, target_arg)
        chosen = orch.config.models[target_arg]
        return CommandResult(
            handled=True,
            reply_text=(
                f"✅ 已将当前会话模型临时切换为：`{target_arg}` (`{chosen.model}` / `{chosen.driver}`)。\n"
                "发送 `/model reset` 可随时恢复 Profile 默认模型。"
            ),
            suppress_reason="slash_model_switch",
        )

    if cmd == "/memory":
        sub = arg_str.strip().lower()
        if sub == "reload":
            orch.reload_session_memory(group_id)
            grp_info = orch.memory_store.read_target(target="group", key=group_id)
            usr_cnt = (
                len(orch.memory_store.list_entries(target="user", key=sender_id))
                if sender_id
                else 0
            )
            return CommandResult(
                handled=True,
                reply_text=(
                    f"🔄 已刷新当前会话群级冻结记忆快照（群档案 {grp_info['entry_count']} 条）；"
                    f"你的个人偏好（{usr_cnt} 条）按发言人逐轮动态生效，下一轮对话起立即应用最新群档案。"
                ),
                suppress_reason="slash_memory_reload",
            )

        grp_info = orch.memory_store.read_target(target="group", key=group_id)
        usr_info: dict[str, Any] = (
            orch.memory_store.read_target(target="user", key=sender_id)
            if sender_id
            else {
                "entry_count": 0,
                "chars_used": 0,
                "char_limit": orch.memory_store.user_char_limit,
                "usage_pct": 0.0,
                "entries": [],
            }
        )
        lines = [
            "🧠 **双层长期记忆概览**",
            (
                f"**1. 本群长期档案 (`group`，按会话冻结以保护缓存)**：{grp_info['entry_count']} 条 "
                f"（{grp_info['chars_used']}/{grp_info['char_limit']} 字，{grp_info['usage_pct']}%）"
            ),
        ]
        if grp_info["entries"]:
            for e in grp_info["entries"][:5]:
                lines.append(f"  - {_preview_entry(e)}")
            if len(grp_info["entries"]) > 5:
                lines.append(f"  - ...（其余 {len(grp_info['entries']) - 5} 条已省略）")
        else:
            lines.append("  - （暂无记录）")

        speaker_label = sender_name or sender_id or "当前用户"
        lines.append(
            f"**2. 个人偏好 (`user`: {speaker_label}，按当轮发言人实时注入)**：{usr_info['entry_count']} 条 "
            f"（{usr_info['chars_used']}/{usr_info['char_limit']} 字，{usr_info['usage_pct']}%）"
        )
        if usr_info["entries"]:
            for e in usr_info["entries"][:5]:
                lines.append(f"  - {_preview_entry(e)}")
            if len(usr_info["entries"]) > 5:
                lines.append(f"  - ...（其余 {len(usr_info['entries']) - 5} 条已省略）")
        else:
            lines.append("  - （暂无记录）")

        sess = orch._sessions.get(group_id)
        if sess is not None:
            lines.append(
                "提示：群共享档案使用会话冻结快照以保持 Prompt Cache 命中（发送 `/memory reload` 可立即刷新）；个人偏好每轮按发言人动态装配互不串用。"
            )
        return CommandResult(
            handled=True,
            reply_text="\n".join(lines),
            suppress_reason="slash_memory",
        )

    if cmd == "/skills":
        entries = orch.skills_loader.list_entries(profile_name=profile.name)
        if not entries:
            return CommandResult(
                handled=True,
                reply_text=f"🧩 当前 Profile (`{profile.name}`) 暂无已注册技能。",
                suppress_reason="slash_skills",
            )
        lines = [f"🧩 **可用技能目录（Profile: `{profile.name}`，共 {len(entries)} 项）**"]
        for entry in entries:
            if entry.source == "user":
                tag = "自建·覆盖内置" if entry.overrides_bundled else "自建"
            else:
                tag = "内置"
            if getattr(entry, "category", ""):
                tag = f"{tag}·{entry.category}"
            lines.append(f"- `{entry.name}` [{tag}]：{entry.description}")
        return CommandResult(
            handled=True,
            reply_text="\n".join(lines),
            suppress_reason="slash_skills",
        )

    if cmd == "/cron":
        jobs = orch.cron_scheduler.list_jobs(group_id=group_id)
        if not jobs:
            return CommandResult(
                handled=True,
                reply_text="⏰ 当前会话暂无已配置的定时推送任务。",
                suppress_reason="slash_cron",
            )
        lines = [f"⏰ **已配置定时任务（共 {len(jobs)} 项）**"]
        for job in jobs:
            state_icon = "🟢 启用" if job["enabled"] else "⚪ 暂停"
            nxt = job.get("next_run_at") or "-"
            lines.append(
                f"- `#{job['job_id']}` **{job['name']}** [{state_icon} | `{job['kind']}` `{job['schedule']}`] 下次：{nxt}"
            )
        return CommandResult(
            handled=True,
            reply_text="\n".join(lines),
            suppress_reason="slash_cron",
        )

    if cmd == "/tasks":
        records = orch.background_tasks.list_group_records(group_id)
        if not records:
            return CommandResult(
                handled=True,
                reply_text="📋 当前会话暂无运行中或最近完成的后台调研任务。",
                suppress_reason="slash_tasks",
            )
        lines = [f"📋 **后台子任务状态（最近 {len(records)} 条）**"]
        status_icons = {"running": "⏳ 运行中", "completed": "✅ 已完成", "failed": "❌ 失败"}
        for rec in records[:10]:
            st = status_icons.get(rec["status"], rec["status"])
            el = f" ({rec['elapsed_seconds']}s)" if rec.get("elapsed_seconds") is not None else ""
            dm = f" [{rec['delivery_mode']}]" if rec.get("delivery_mode") else ""
            line = f"- `{rec['task_id']}` **{rec['title']}**：{st}{el}{dm}"
            if rec["status"] == "failed" and rec.get("error"):
                line += f" — {rec['error'][:100]}"
            elif rec["status"] == "completed" and rec.get("result_preview"):
                line += f" — {_preview_entry(rec['result_preview'], 70)}"
            lines.append(line)
        return CommandResult(
            handled=True,
            reply_text="\n".join(lines),
            suppress_reason="slash_tasks",
        )

    for ext in get_extensions():
        if cmd in ext.slash_commands and ext.handle_slash_command is not None:
            res = ext.handle_slash_command(
                orch,
                cmd=cmd,
                arg_str=arg_str,
                group_id=group_id,
                sender_id=sender_id,
                sender_name=sender_name,
                profile=profile,
                platform=platform,
            )
            if isinstance(res, CommandResult) and res.handled:
                return res

    return CommandResult(handled=False)


async def handle_async_slash_command(
    orch: "GroupChatOrchestrator",
    *,
    group_id: str,
    sender_id: str,
    sender_name: str,
    text: str,
    profile: ProfileConfig,
    platform: str = "qqbot",
) -> CommandResult:
    """异步快捷指令处理器（承载 /status、/reset(/new) CLI 会话同步及可选扩展指令）。"""
    stripped = str(text or "").strip()
    if not stripped.startswith("/"):
        return CommandResult(handled=False)

    parts = stripped.split(None, 1)
    cmd = parts[0].lower()
    arg_str = parts[1].strip() if len(parts) > 1 else ""

    if cmd not in _all_async_commands():
        return CommandResult(handled=False)

    if cmd in ("/reset", "/new", "/gh_reset"):
        boundary_row = orch.history_store.set_context_boundary(
            platform=platform,
            group_id=group_id,
        )
        orch.reset_group_session(group_id)
        orch.skills_loader.refresh()

        cli_note = ""
        if profile.backend == "cli" and profile.cli_agent:
            try:
                await orch.cli_backend.reset_session(
                    agent_name=profile.cli_agent,
                    conversation_key=group_id,
                )
                cli_note = f"上游 CLI 会话（`{profile.cli_agent}`）已同步关闭并重置；"
            except CLIBackendError as exc:
                cli_note = f"（提示：本地会话已重置，但通知 CLI 桥接重置失败：{exc.message}）"

        msg = (
            f"🔄 已重置当前对话上下文边界（`DB#{boundary_row}`），{cli_note}"
            "内存会话已清空并将在下一轮重新加载 `SOUL.md / AGENTS.md` 与冻结记忆快照；"
            "90 天历史消息仍完整保留于本地账本。"
        )
        return CommandResult(handled=True, reply_text=msg, suppress_reason="slash_reset")

    if cmd in ("/status", "/gh_status"):
        stats = orch.history_store.get_group_stats(platform=platform, group_id=group_id)
        sess = orch._sessions.get(group_id)

        if profile.backend == "cli":
            agent_cfg = orch.config.cli_agents.get(profile.cli_agent)
            mode_str = agent_cfg.mode if agent_cfg else "unknown"
            pol_str = agent_cfg.permission_policy if agent_cfg else "readonly"
            health = await orch.cli_backend.health(agent_name=profile.cli_agent)
            health_desc = (
                f"正常（活跃进程 {health.get('active_processes', 0)}/{health.get('max_concurrent_processes', '-')}）"
                if health.get("ok")
                else f"异常（{health.get('error') or '不可达'}）"
            )
            ext_sid = (
                sess.last_external_session_id
                if (sess is not None and sess.last_external_session_id)
                else "待初始化"
            )
            engine_lines = (
                f"- 引擎: CLI ({profile.cli_agent}, {mode_str}) [`cli:{profile.cli_agent}` | 权限 `{pol_str}`]\n"
                f"- CLI 会话：`{ext_sid}` | 桥接健康：{health_desc}"
            )
        else:
            eff_key, is_override = orch.resolve_effective_model_key(group_id, profile)
            model_cfg = orch.config.models[eff_key]
            override_note = f"（临时覆盖，默认：`{profile.model}`）" if is_override else ""
            engine_lines = (
                f"- 引擎: 内置 API ({eff_key}) [`builtin:{eff_key}` -> `{model_cfg.model}` / `{model_cfg.driver}`]{override_note}"
            )

        grp_entries = orch.memory_store.list_entries(target="group", key=group_id)
        usr_entries = (
            orch.memory_store.list_entries(target="user", key=sender_id)
            if sender_id
            else []
        )
        running_bg = orch.background_tasks.active_count(group_id)
        search_desc = orch.search_router.describe_status()
        ctx_snap = (
            sess.frozen_context_files
            if (sess is not None and sess.frozen_context_files is not None)
            else load_context_files_snapshot(orch.config, profile, group_id)
        )
        ctx_files_desc = (
            ", ".join(f"`{p}`" for p in ctx_snap.loaded_files)
            if ctx_snap.loaded_files
            else "未配置"
        )
        ctx_notes: List[str] = []
        if ctx_snap.blocked_files:
            ctx_notes.append(
                "已拦截 " + ", ".join(f"`{p}`" for p in ctx_snap.blocked_files)
            )
        if ctx_snap.truncated_files:
            ctx_notes.append(
                "已截断 " + ", ".join(f"`{p}`" for p in ctx_snap.truncated_files)
            )
        if ctx_notes:
            ctx_files_desc += f"（{'；'.join(ctx_notes)}）"

        status_msg = (
            f"📊 **群运行状态**\n"
            f"- Profile：`{profile.name}`\n"
            f"{engine_lines}\n"
            f"- 联网搜索引擎：`{search_desc}`\n"
            f"- 当前会话：`{sess.session_id if sess else '待初始化'}`（轮次数：{len(sess.transcript) // 2 if sess else 0}）\n"
            f"- 上下文文件（SOUL/AGENTS）：{ctx_files_desc}\n"
            f"- 本地账本消息数：{stats['total_messages']}（入站 {stats['inbound_messages']} / 回复 {stats['bot_messages']}）\n"
            f"- 自动上下文边界：`DB#{stats['context_boundary_id']}` | 会话轮换阈值：{stats['session_idle_hours']}h\n"
            f"- 长期记忆：群档案 {len(grp_entries)} 条 | 个人偏好 {len(usr_entries)} 条\n"
            f"- 运行中后台任务：{running_bg} 个\n"
            f"- 工作区沙盒：{'已启用' if profile.workspace.enabled else '已禁用'} | MCP：{', '.join(profile.mcp_servers) or '无'}"
        )
        return CommandResult(handled=True, reply_text=status_msg, suppress_reason="slash_status")

    for ext in get_extensions():
        if cmd in ext.async_slash_commands and ext.handle_async_slash_command is not None:
            res = await ext.handle_async_slash_command(
                orch,
                cmd=cmd,
                arg_str=arg_str,
                group_id=group_id,
                sender_id=sender_id,
                sender_name=sender_name,
                profile=profile,
                platform=platform,
            )
            if isinstance(res, CommandResult) and res.handled:
                return res

    return CommandResult(handled=False)
