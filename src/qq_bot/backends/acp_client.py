"""通用标准 ACP v1 (protocolVersion: 1) JSON-RPC 2.0 over stdio 客户端。

支持 Antigravity CLI (`agy acp`)、Gemini CLI (`gemini --acp`)、OpenCode (`opencode acp`)、
Claude Code (`@agentclientprotocol/claude-agent-acp`)、Codex CLI (`@agentclientprotocol/codex-acp`) 等标准 ACP Agent。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Collection, Dict, List, Mapping, Optional, Sequence, Tuple

from qq_bot import __version__
from qq_bot.config import CLIAgentConfig, effective_forbidden_cli_subprocess_env_keys
from qq_bot.middleware.approval import summarize_tool_args

from .base import (
    CLIBackendError,
    CLIImageInput,
    CLIPermissionDecision,
    CLIPermissionRequest,
    CLITurnResult,
    PermissionHandler,
    clamp_permission_policy,
    is_readonly_tool_kind,
    sanitize_error_message,
)

logger = logging.getLogger(__name__)

ACP_STDIO_LINE_LIMIT_BYTES = 16 * 1024 * 1024  # 16 MiB，避免默认 64 KiB StreamReader LimitOverrunError
ACP_STDERR_RING_BYTES = 8 * 1024               # 8 KiB 有界 stderr 环形诊断缓冲

WINDOWS_ENV_WHITELIST = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "TEMP",
    "TMP",
    "PATHEXT",
)

POSIX_ENV_WHITELIST = (
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "LC_ALL",
    "TERM",
    "TMPDIR",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
    "DBUS_SESSION_BUS_ADDRESS",
    "GNOME_KEYRING_CONTROL",
)


def build_cli_subprocess_env(
    agent: CLIAgentConfig,
    *,
    host_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """构建严格白名单过滤的 CLI 子进程环境变量，并仅向子进程按需注入代理。"""
    src = os.environ if host_env is None else host_env
    forbidden_upper = {k.upper() for k in effective_forbidden_cli_subprocess_env_keys()}
    whitelist_upper = {
        k.upper() for k in (WINDOWS_ENV_WHITELIST if os.name == "nt" else POSIX_ENV_WHITELIST)
    }

    child_env: Dict[str, str] = {}
    for k, v in src.items():
        ku = str(k).upper()
        if ku in whitelist_upper and ku not in forbidden_upper and v:
            child_env[str(k)] = str(v)

    child_env["PYTHONUTF8"] = "1"

    # 叠加 Agent 显式配置的 env 与 env_from_env（resolve_extra_env 已剔除禁止透传的秘钥）
    for k, v in agent.resolve_extra_env(src).items():
        if k.upper() not in forbidden_upper:
            child_env[k] = v

    # 仅在配置了 proxy_url 时向该 CLI 子进程注入代理（绝不污染父进程 os.environ）
    if agent.proxy_url:
        for pk in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
            child_env[pk] = agent.proxy_url
        if agent.no_proxy:
            child_env["NO_PROXY"] = agent.no_proxy
            child_env["no_proxy"] = agent.no_proxy
    else:
        for pk in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
            child_env.pop(pk, None)

    # 纵深防御：二次清理任何潜在敏感键名
    for existing_key in list(child_env.keys()):
        if existing_key.upper() in forbidden_upper:
            child_env.pop(existing_key, None)

    return child_env


@dataclass(frozen=True)
class ACPAgentCapabilities:
    load_session: bool = False
    supports_image: bool = False
    supports_close: bool = False
    auth_methods: List[str] = field(default_factory=list)


@dataclass
class _TurnCollector:
    turn_id: str
    conversation_key: str
    session_id: str
    permission_policy: str
    permission_handler: Optional[PermissionHandler] = None
    allowed_mcp_tools: Dict[str, set[str]] = field(default_factory=dict)
    chunks: List[str] = field(default_factory=list)
    last_message_id: str = ""
    has_non_empty_text: bool = False
    tool_calls_count: int = 0
    cancelled: bool = False
    denied_tools: List[str] = field(default_factory=list)
    responded_perm_ids: set[Any] = field(default_factory=set)
    perm_tasks: Dict[Any, asyncio.Task[None]] = field(default_factory=dict)

    def add_message_chunk(self, text: str, message_id: str = "") -> None:
        if text == "":
            return
        mid = str(message_id or "").strip()
        if (
            self.has_non_empty_text
            and mid
            and self.last_message_id
            and mid != self.last_message_id
            and text.strip()
        ):
            cur_tail = "".join(self.chunks[-2:]) if self.chunks else ""
            if not cur_tail.endswith("\n\n"):
                self.chunks.append("\n\n")
        self.chunks.append(text)
        if text.strip():
            self.has_non_empty_text = True
            if mid:
                self.last_message_id = mid

    def joined_text(self) -> str:
        return "".join(self.chunks).strip()


def _is_allowed_mcp_tool_call(
    tool_call: Mapping[str, Any],
    allowed_mcp_tools: Mapping[str, Collection[str]],
) -> bool:
    """严格白名单校验：仅放行显式注册的内置受控 MCP 服务器与工具名，绝不放开通用命令或写文件。"""
    if not allowed_mcp_tools:
        return False

    raw_input = tool_call.get("rawInput", tool_call.get("raw_input"))
    if isinstance(raw_input, dict):
        srv = str(
            raw_input.get("ServerName")
            or raw_input.get("server_name")
            or raw_input.get("server")
            or ""
        ).strip()
        tname = str(
            raw_input.get("ToolName")
            or raw_input.get("tool_name")
            or raw_input.get("tool")
            or ""
        ).strip()
        if srv and tname:
            allowed_for_srv = allowed_mcp_tools.get(srv)
            if allowed_for_srv and tname in allowed_for_srv:
                return True

    tc_name = str(tool_call.get("name") or "").strip()
    if tc_name.startswith("mcp__"):
        parts = tc_name.split("__", 2)
        if len(parts) == 3:
            srv, tname = parts[1].strip(), parts[2].strip()
            allowed_for_srv = allowed_mcp_tools.get(srv)
            if allowed_for_srv and tname in allowed_for_srv:
                return True

    return False


def _select_permission_option_id(options: Sequence[Dict[str, Any]], *, allow: bool) -> Optional[str]:
    """根据 ACP 规范的 option.kind 精确选取单次授权或单次拒绝的 optionId。"""
    normalized: List[Tuple[str, str]] = []
    for item in options:
        if not isinstance(item, dict):
            continue
        opt_id = str(item.get("optionId") or item.get("option_id") or "").strip()
        kind = str(item.get("kind") or "").strip().lower()
        if opt_id:
            normalized.append((opt_id, kind))

    if allow:
        for opt_id, kind in normalized:
            if kind == "allow_once":
                return opt_id
        for opt_id, kind in normalized:
            if kind.startswith("allow"):
                return opt_id
        for opt_id, _ in normalized:
            if opt_id.lower() in ("allow_once", "allow"):
                return opt_id
    else:
        for opt_id, kind in normalized:
            if kind == "reject_once":
                return opt_id
        for opt_id, kind in normalized:
            if kind.startswith("reject") or kind.startswith("deny"):
                return opt_id
        for opt_id, _ in normalized:
            if opt_id.lower() in ("reject_once", "reject", "deny"):
                return opt_id
    return None


def _is_acp_auth_error(error_obj: Any) -> bool:
    if not isinstance(error_obj, dict):
        return False
    code = error_obj.get("code")
    msg = str(error_obj.get("message") or "").lower()
    data_str = ""
    if error_obj.get("data") is not None:
        try:
            data_str = json.dumps(error_obj.get("data"), ensure_ascii=False).lower()
        except Exception:
            data_str = str(error_obj.get("data")).lower()
    combined = f"{msg} {data_str}".strip()
    if any(
        marker in combined
        for marker in (
            "authentication required",
            "auth_required",
            "unauthenticated",
            "not logged in",
            "not signed in",
            "login required",
            "unauthorized",
        )
    ):
        return True
    # JSON-RPC -32000 为实现自定义错误码段，仅在无附加错误说明时按认证失败兜底
    if code == -32000 and not combined:
        return True
    return False


class _JsonRpcRemoteError(Exception):
    def __init__(self, error_obj: Dict[str, Any]) -> None:
        self.error_obj = error_obj
        self.code = error_obj.get("code")
        self.rpc_message = str(error_obj.get("message") or "ACP JSON-RPC error")
        super().__init__(self.rpc_message)


class ACPClient:
    """单个 ACP v1 CLI 子进程客户端实例。"""

    def __init__(
        self,
        config: CLIAgentConfig,
        *,
        host_env: Optional[Mapping[str, str]] = None,
        rpc_timeout_seconds: float = 30.0,
    ) -> None:
        self.config = config
        self._host_env = host_env
        self._rpc_timeout_seconds = max(2.0, float(rpc_timeout_seconds))
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._write_lock = asyncio.Lock()
        self._req_seq = 0
        self._pending_rpcs: Dict[Any, asyncio.Future[Dict[str, Any]]] = {}
        self._stdout_task: Optional[asyncio.Task[None]] = None
        self._stderr_task: Optional[asyncio.Task[None]] = None
        self._stderr_ring = bytearray()
        self._closing = False

        self.capabilities = ACPAgentCapabilities()
        self._authenticated = False
        self._resolved_cwd = ""
        self._active_session_id = ""
        self._suppress_updates = False
        self._active_collector: Optional[_TurnCollector] = None
        self._active_prompt_rpc_id: Optional[int] = None

    @property
    def is_alive(self) -> bool:
        return self._proc is not None and self._proc.returncode is None and not self._closing

    @property
    def active_session_id(self) -> str:
        return self._active_session_id

    def stderr_tail(self) -> str:
        if not self._stderr_ring:
            return ""
        raw = bytes(self._stderr_ring).decode("utf-8", errors="replace").strip()
        return sanitize_error_message(raw, max_chars=240) if raw else ""

    async def connect(self) -> None:
        """启动子进程并完成 ACP v1 initialize（及可选预认证）。"""
        if self.is_alive:
            return

        if self.config.cwd:
            cwd_path = Path(self.config.cwd).expanduser().resolve()
            if self.config.create_cwd:
                cwd_path.mkdir(parents=True, exist_ok=True)
            elif not cwd_path.is_dir():
                raise CLIBackendError(
                    code="cwd_not_found",
                    message=f"CLI 工作目录不存在: {cwd_path}",
                    agent_name=self.config.name,
                )
            self._resolved_cwd = str(cwd_path)
        else:
            self._resolved_cwd = str(Path.cwd().resolve())

        if not self.config.command:
            raise CLIBackendError(
                code="invalid_command",
                message="未配置 CLI 启动命令",
                agent_name=self.config.name,
            )

        exe = shutil.which(self.config.command) or self.config.command
        child_env = build_cli_subprocess_env(self.config, host_env=self._host_env)

        try:
            self._proc = await asyncio.create_subprocess_exec(
                exe,
                *self.config.args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=self._resolved_cwd,
                env=child_env,
                limit=ACP_STDIO_LINE_LIMIT_BYTES,
            )
        except OSError as exc:
            raise CLIBackendError(
                code="spawn_failed",
                message=f"无法启动 CLI 进程 ({self.config.command}): {exc}",
                agent_name=self.config.name,
            ) from exc

        self._closing = False
        self._stderr_ring.clear()
        self._stdout_task = asyncio.create_task(self._read_stdout_loop())
        self._stderr_task = asyncio.create_task(self._read_stderr_loop())

        try:
            init_res = await self._rpc(
                "initialize",
                {
                    "protocolVersion": 1,
                    "clientCapabilities": {},
                    "clientInfo": {
                        "name": "qq-group-bot-acp",
                        "version": __version__,
                    },
                },
                timeout=self._rpc_timeout_seconds,
            )
            self.capabilities = self._parse_capabilities(init_res or {})

            if self.config.auth_method:
                await self._authenticate()
        except Exception:
            await self.close(force=True)
            raise

    @staticmethod
    def _parse_capabilities(init_res: Dict[str, Any]) -> ACPAgentCapabilities:
        caps = init_res.get("agentCapabilities") or init_res.get("agent_capabilities") or {}
        if not isinstance(caps, dict):
            caps = {}
        load_sess = bool(caps.get("loadSession", caps.get("load_session", False)))

        p_caps = caps.get("promptCapabilities") or caps.get("prompt_capabilities") or {}
        supports_img = bool(p_caps.get("image", False)) if isinstance(p_caps, dict) else False

        s_caps = caps.get("sessionCapabilities") or caps.get("session_capabilities") or {}
        supports_close = (
            isinstance(s_caps, dict)
            and "close" in s_caps
            and s_caps.get("close") is not False
            and s_caps.get("close") is not None
        )

        raw_methods = init_res.get("authMethods") or init_res.get("auth_methods") or []
        methods: List[str] = []
        if isinstance(raw_methods, list):
            for m in raw_methods:
                if isinstance(m, dict):
                    mid = str(m.get("id") or m.get("methodId") or "").strip()
                    if mid:
                        methods.append(mid)
                elif isinstance(m, str) and m.strip():
                    methods.append(m.strip())

        return ACPAgentCapabilities(
            load_session=load_sess,
            supports_image=supports_img,
            supports_close=supports_close,
            auth_methods=methods,
        )

    async def _authenticate(self) -> None:
        if not self.config.auth_method:
            raise CLIBackendError(
                code="auth_required",
                message="CLI 尚未登录或凭证已失效，请在服务器完成登录后重试",
                agent_name=self.config.name,
            )
        try:
            await self._rpc(
                "authenticate",
                {"methodId": self.config.auth_method},
                timeout=self._rpc_timeout_seconds,
            )
            self._authenticated = True
        except _JsonRpcRemoteError as exc:
            raise CLIBackendError(
                code="auth_required",
                message="CLI 尚未登录或凭证已失效，请在服务器完成登录后重试",
                agent_name=self.config.name,
            ) from exc

    async def _rpc_with_auth_retry(
        self,
        method: str,
        params: Dict[str, Any],
        *,
        timeout: Optional[float] = None,
    ) -> Any:
        try:
            return await self._rpc(method, params, timeout=timeout)
        except _JsonRpcRemoteError as exc:
            if _is_acp_auth_error(exc.error_obj):
                if self.config.auth_method and not self._authenticated:
                    await self._authenticate()
                    try:
                        return await self._rpc(method, params, timeout=timeout)
                    except _JsonRpcRemoteError as retry_exc:
                        if _is_acp_auth_error(retry_exc.error_obj):
                            raise CLIBackendError(
                                code="auth_required",
                                message="CLI 尚未登录或凭证已失效，请在服务器完成登录后重试",
                                agent_name=self.config.name,
                            ) from retry_exc
                        raise self._translate_rpc_error(method, retry_exc) from retry_exc
                raise CLIBackendError(
                    code="auth_required",
                    message="CLI 尚未登录或凭证已失效，请在服务器完成登录后重试",
                    agent_name=self.config.name,
                ) from exc
            raise self._translate_rpc_error(method, exc) from exc

    def _translate_rpc_error(self, method: str, exc: _JsonRpcRemoteError) -> CLIBackendError:
        detail = sanitize_error_message(exc.rpc_message)
        return CLIBackendError(
            code="acp_rpc_error",
            message=f"ACP {method} 调用失败 (code={exc.code}): {detail}",
            agent_name=self.config.name,
        )

    async def create_session(
        self,
        *,
        extra_mcp_servers: Sequence[Dict[str, Any]] = (),
    ) -> str:
        mcp_servers = [*self.config.mcp_servers, *extra_mcp_servers]
        res = await self._rpc_with_auth_retry(
            "session/new",
            {
                "cwd": self._resolved_cwd,
                "mcpServers": mcp_servers,
            },
            timeout=self._rpc_timeout_seconds,
        )
        if not isinstance(res, dict):
            raise CLIBackendError(
                code="invalid_session",
                message="CLI session/new 返回格式无效",
                agent_name=self.config.name,
            )
        sid = str(res.get("sessionId") or res.get("session_id") or "").strip()
        if not sid:
            raise CLIBackendError(
                code="invalid_session",
                message="CLI session/new 未返回有效 sessionId",
                agent_name=self.config.name,
            )
        self._active_session_id = sid
        await self._apply_session_settings(sid)
        return sid

    async def _apply_session_settings(self, session_id: str) -> None:
        for cfg_id, cfg_val in self.config.config_options.items():
            opt_params: Dict[str, Any] = {
                "sessionId": session_id,
                "configId": str(cfg_id),
                "value": cfg_val,
            }
            if isinstance(cfg_val, bool):
                opt_params["type"] = "boolean"
            await self._rpc_with_auth_retry(
                "session/set_config_option",
                opt_params,
                timeout=self._rpc_timeout_seconds,
            )

        eff_mode = (
            self.config.acp_mode
            or (
                self.config.mode
                if self.config.mode not in ("remote_bridge", "local_acp")
                else ""
            )
        ).strip()
        if eff_mode and "mode" not in self.config.config_options:
            await self._rpc_with_auth_retry(
                "session/set_mode",
                {
                    "sessionId": session_id,
                    "modeId": eff_mode,
                },
                timeout=self._rpc_timeout_seconds,
            )

    async def ensure_session(
        self,
        stored_session_id: Optional[str] = None,
        *,
        extra_mcp_servers: Sequence[Dict[str, Any]] = (),
    ) -> Tuple[str, bool, bool]:
        """确保获得可用 ACP 会话，返回 (session_id, is_new_session, session_was_recreated)。"""
        if not self.is_alive:
            await self.connect()

        wanted = str(stored_session_id or "").strip()
        if self._active_session_id and (not wanted or self._active_session_id == wanted):
            return self._active_session_id, False, False

        mcp_servers = [*self.config.mcp_servers, *extra_mcp_servers]

        if wanted:
            if self.config.resume_sessions and self.capabilities.load_session:
                self._suppress_updates = True
                try:
                    await self._rpc_with_auth_retry(
                        "session/load",
                        {
                            "sessionId": wanted,
                            "cwd": self._resolved_cwd,
                            "mcpServers": mcp_servers,
                        },
                        timeout=self._rpc_timeout_seconds,
                    )
                except CLIBackendError as exc:
                    if exc.code == "auth_required":
                        raise
                    logger.warning(
                        "ACP session/load failed for agent=%s sid=%s (%s); recreating session",
                        self.config.name,
                        wanted,
                        exc.code,
                    )
                    new_sid = await self.create_session(extra_mcp_servers=extra_mcp_servers)
                    return new_sid, True, True
                finally:
                    self._suppress_updates = False

                self._active_session_id = wanted
                await self._apply_session_settings(wanted)
                return wanted, False, False

            # 上游不支持 loadSession 或禁用了 resume_sessions -> 重建新会话并通知上层重注系统上下文
            new_sid = await self.create_session(extra_mcp_servers=extra_mcp_servers)
            return new_sid, True, True

        new_sid = await self.create_session(extra_mcp_servers=extra_mcp_servers)
        return new_sid, True, False

    async def prompt(
        self,
        *,
        session_id: str,
        prompt_text: str,
        images: Sequence[CLIImageInput] = (),
        permission_policy: str = "readonly",
        permission_handler: Optional[PermissionHandler] = None,
        allowed_mcp_tools: Optional[Mapping[str, Collection[str]]] = None,
        turn_id: str = "",
        conversation_key: str = "",
        timeout_seconds: Optional[float] = None,
        session_was_recreated: bool = False,
    ) -> CLITurnResult:
        if not self.is_alive:
            raise CLIBackendError(
                code="process_not_running",
                message="CLI 子进程未运行",
                agent_name=self.config.name,
            )

        effective_policy = clamp_permission_policy(permission_policy, self.config.permission_policy)
        eff_text = str(prompt_text or "")
        image_blocks: List[Dict[str, Any]] = []

        if images and self.config.send_images:
            if self.capabilities.supports_image:
                used_bytes = 0
                for img in images:
                    if len(image_blocks) >= self.config.max_images:
                        break
                    est_bytes = img.size_bytes or (len(img.data_base64) * 3 // 4)
                    if used_bytes + est_bytes > self.config.max_total_image_bytes:
                        continue
                    used_bytes += est_bytes
                    image_blocks.append(
                        {
                            "type": "image",
                            "mimeType": img.mime_type,
                            "data": img.data_base64,
                        }
                    )
            else:
                eff_text = (
                    f"{eff_text}\n\n"
                    f"[提示：用户附带了 {len(images)} 张图片，当前 CLI 不支持直接视觉输入]"
                )

        content_blocks: List[Dict[str, Any]] = [{"type": "text", "text": eff_text}, *image_blocks]

        collector = _TurnCollector(
            turn_id=turn_id or f"turn_{uuid.uuid4().hex[:12]}",
            conversation_key=conversation_key,
            session_id=session_id,
            permission_policy=effective_policy,
            permission_handler=permission_handler,
            allowed_mcp_tools={
                str(srv): {str(t) for t in tools}
                for srv, tools in (allowed_mcp_tools or {}).items()
            },
        )
        self._active_collector = collector
        eff_timeout = float(timeout_seconds or self.config.turn_timeout_seconds or 120.0)

        try:
            res = await self._rpc_with_auth_retry(
                "session/prompt",
                {
                    "sessionId": session_id,
                    "prompt": content_blocks,
                },
                timeout=eff_timeout,
            )
        except asyncio.TimeoutError as exc:
            await self.cancel_active_prompt()
            raise CLIBackendError(
                code="turn_timeout",
                message=f"CLI 执行超时（超过 {eff_timeout:.0f}s 已自动中止）",
                agent_name=self.config.name,
                retryable=True,
            ) from exc
        except CLIBackendError:
            if collector.cancelled:
                return CLITurnResult(
                    reply_text=collector.joined_text(),
                    external_session_id=session_id,
                    stop_reason="cancelled",
                    cancelled=True,
                    tool_calls_count=collector.tool_calls_count,
                    agent_name=self.config.name,
                    session_was_recreated=session_was_recreated,
                )
            raise
        finally:
            await self._cancel_pending_permissions(collector)
            if self._active_collector is collector:
                self._active_collector = None
            self._active_prompt_rpc_id = None

        stop_reason = "end_turn"
        if isinstance(res, dict):
            stop_reason = str(res.get("stopReason") or res.get("stop_reason") or "end_turn")

        if stop_reason == "cancelled" or collector.cancelled:
            return CLITurnResult(
                reply_text=collector.joined_text(),
                external_session_id=session_id,
                stop_reason="cancelled",
                cancelled=True,
                tool_calls_count=collector.tool_calls_count,
                agent_name=self.config.name,
                session_was_recreated=session_was_recreated,
            )

        final_text = collector.joined_text()
        if stop_reason == "max_tokens" and final_text:
            final_text = f"{final_text}\n\n[提示：回复达到单轮输出长度上限，可继续追问]"

        if not final_text:
            if collector.denied_tools:
                denied_desc = "、".join(collector.denied_tools[:3])
                hint = (
                    "如需查看网页或 GitHub 链接，可直接调用只读工具 `web_fetch`。"
                    if collector.permission_policy == "readonly"
                    else "如需执行写操作或命令，请在确认弹窗中批准或检查权限策略。"
                )
                return CLITurnResult(
                    reply_text=(
                        f"⛔ 当前场景（`{collector.permission_policy}`）拒绝了受限工具调用（{denied_desc}），任务未继续执行。\n"
                        f"{hint}"
                    ),
                    external_session_id=session_id,
                    stop_reason=stop_reason,
                    cancelled=False,
                    tool_calls_count=collector.tool_calls_count,
                    agent_name=self.config.name,
                    session_was_recreated=session_was_recreated,
                )
            raise CLIBackendError(
                code="empty_response",
                message="CLI 返回了空回复",
                agent_name=self.config.name,
            )

        return CLITurnResult(
            reply_text=final_text,
            external_session_id=session_id,
            stop_reason=stop_reason,
            cancelled=False,
            tool_calls_count=collector.tool_calls_count,
            agent_name=self.config.name,
            session_was_recreated=session_was_recreated,
        )

    async def cancel_active_prompt(self, *, wait_seconds: float = 5.0) -> bool:
        """发送 ACP session/cancel 通知，立即取消所有挂起审批，超时未停则强杀子进程释放槽位。"""
        collector = self._active_collector
        if collector is None:
            return False

        collector.cancelled = True
        await self._cancel_pending_permissions(collector)

        if self.is_alive and collector.session_id:
            try:
                await self._write_json(
                    {
                        "jsonrpc": "2.0",
                        "method": "session/cancel",
                        "params": {"sessionId": collector.session_id},
                    }
                )
            except Exception:
                pass

        rpc_id = self._active_prompt_rpc_id
        fut = self._pending_rpcs.get(rpc_id) if rpc_id is not None else None
        if fut is not None and not fut.done() and wait_seconds > 0:
            try:
                await asyncio.wait_for(asyncio.shield(fut), timeout=wait_seconds)
            except (asyncio.TimeoutError, Exception):
                if not fut.done():
                    await self.close(force=True)
        return True

    async def close_session(self, session_id: Optional[str] = None) -> None:
        sid = str(session_id or self._active_session_id or "").strip()
        if sid and self._active_session_id == sid:
            self._active_session_id = ""
        if not sid or not self.is_alive or not self.capabilities.supports_close:
            return
        try:
            await self._rpc("session/close", {"sessionId": sid}, timeout=2.5)
        except Exception:
            pass

    async def close(self, *, force: bool = False) -> None:
        self._closing = True
        collector = self._active_collector
        if collector is not None:
            collector.cancelled = True
            await self._cancel_pending_permissions(collector)

        if self._active_session_id and not force and self.capabilities.supports_close:
            try:
                await self.close_session(self._active_session_id)
            except Exception:
                pass
        self._active_session_id = ""

        proc = self._proc
        self._proc = None
        if proc is not None:
            if proc.stdin is not None:
                try:
                    proc.stdin.close()
                except Exception:
                    pass

            if proc.returncode is None:
                if not force:
                    try:
                        proc.terminate()
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except Exception:
                        pass
                if proc.returncode is None:
                    try:
                        proc.kill()
                    except Exception:
                        pass
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=2.0)
                    except Exception:
                        pass

        for task in (self._stdout_task, self._stderr_task):
            if task is not None and not task.done():
                try:
                    await asyncio.wait_for(task, timeout=1.0)
                except Exception:
                    task.cancel()
                    try:
                        await task
                    except (asyncio.CancelledError, Exception):
                        pass
        self._stdout_task = None
        self._stderr_task = None

        self._fail_all_pending_rpcs(
            CLIBackendError(
                code="process_closed",
                message="CLI 进程已关闭",
                agent_name=self.config.name,
            )
        )

    # ------------------------------------------------------------------
    # 底层 JSON-RPC 2.0 读写循环与通知/反向请求分发
    # ------------------------------------------------------------------

    async def _write_json(self, obj: Dict[str, Any]) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or proc.returncode is not None:
            raise CLIBackendError(
                code="process_exited",
                message=self._format_exit_error("CLI 子进程已退出"),
                agent_name=self.config.name,
            )
        raw = (json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8")
        async with self._write_lock:
            try:
                proc.stdin.write(raw)
                await proc.stdin.drain()
            except (BrokenPipeError, ConnectionResetError, OSError) as exc:
                raise CLIBackendError(
                    code="process_exited",
                    message=self._format_exit_error(f"CLI 标准输入管道断开: {exc}"),
                    agent_name=self.config.name,
                ) from exc

    async def _rpc(
        self,
        method: str,
        params: Dict[str, Any],
        *,
        timeout: Optional[float] = None,
    ) -> Any:
        if not self.is_alive:
            raise CLIBackendError(
                code="process_exited",
                message=self._format_exit_error("CLI 子进程未运行"),
                agent_name=self.config.name,
            )
        self._req_seq += 1
        req_id = self._req_seq
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
        self._pending_rpcs[req_id] = fut
        if method == "session/prompt":
            self._active_prompt_rpc_id = req_id

        try:
            await self._write_json(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": method,
                    "params": params,
                }
            )
            eff_timeout = float(timeout if timeout is not None else self._rpc_timeout_seconds)
            msg = await asyncio.wait_for(fut, timeout=eff_timeout)
        finally:
            self._pending_rpcs.pop(req_id, None)

        if "error" in msg and msg["error"] is not None:
            err_obj = msg["error"] if isinstance(msg["error"], dict) else {"message": str(msg["error"])}
            raise _JsonRpcRemoteError(err_obj)
        return msg.get("result")

    def _format_exit_error(self, prefix: str) -> str:
        tail = self.stderr_tail()
        if tail:
            return f"{prefix} (stderr: {tail})"
        return prefix

    def _fail_all_pending_rpcs(self, exc: Exception) -> None:
        for fut in list(self._pending_rpcs.values()):
            if not fut.done():
                fut.set_exception(exc)
        self._pending_rpcs.clear()

    async def _read_stderr_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stderr is None:
            return
        try:
            while True:
                chunk = await proc.stderr.read(2048)
                if not chunk:
                    break
                self._stderr_ring.extend(chunk)
                if len(self._stderr_ring) > ACP_STDERR_RING_BYTES:
                    del self._stderr_ring[: len(self._stderr_ring) - ACP_STDERR_RING_BYTES]
        except (asyncio.CancelledError, Exception):
            return

    async def _read_stdout_loop(self) -> None:
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        exit_exc: Optional[Exception] = None
        try:
            while True:
                try:
                    raw_line = await proc.stdout.readline()
                except (asyncio.LimitOverrunError, ValueError) as overrun_exc:
                    exit_exc = CLIBackendError(
                        code="protocol_overrun",
                        message=f"CLI 输出单行超过 16 MiB 上限: {overrun_exc}",
                        agent_name=self.config.name,
                    )
                    break

                if not raw_line:
                    break

                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(msg, dict):
                    continue

                if "method" in msg:
                    method = str(msg.get("method") or "")
                    params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                    if "id" in msg and msg["id"] is not None:
                        req_id = msg["id"]
                        if method == "session/request_permission":
                            self._spawn_permission_task(req_id, params)
                        else:
                            asyncio.create_task(
                                self._send_method_not_found(req_id, method)
                            )
                    else:
                        if method == "session/update":
                            self._on_session_update(params)
                elif "id" in msg:
                    fut = self._pending_rpcs.pop(msg["id"], None)
                    if fut is not None and not fut.done():
                        fut.set_result(msg)
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            exit_exc = CLIBackendError(
                code="stdout_read_error",
                message=self._format_exit_error(f"读取 CLI 输出异常: {exc}"),
                agent_name=self.config.name,
            )
        finally:
            if not self._closing:
                # 稍微让 stderr 读取协程吸纳最后的报错尾部
                await asyncio.sleep(0.02)
            err = exit_exc or CLIBackendError(
                code="process_exited",
                message=self._format_exit_error("CLI 子进程意外退出"),
                agent_name=self.config.name,
            )
            self._fail_all_pending_rpcs(err)

    async def _send_method_not_found(self, req_id: Any, method: str) -> None:
        try:
            await self._write_json(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": f"Method not supported by client: {method}",
                    },
                }
            )
        except Exception:
            pass

    def _on_session_update(self, params: Dict[str, Any]) -> None:
        if self._suppress_updates:
            return
        collector = self._active_collector
        if collector is None or collector.cancelled:
            return

        update = params.get("update")
        if not isinstance(update, dict):
            return

        kind = str(update.get("sessionUpdate") or update.get("session_update") or "").strip()
        if kind == "agent_message_chunk":
            content = update.get("content")
            if isinstance(content, dict) and content.get("type") == "text":
                text = str(content.get("text") or "")
                mid = str(update.get("messageId") or update.get("message_id") or "")
                collector.add_message_chunk(text, mid)
        elif kind == "agent_thought_chunk":
            # 思考流严禁混入发往 QQ 群的正文
            return
        elif kind == "tool_call":
            collector.tool_calls_count += 1

    def _spawn_permission_task(self, req_id: Any, params: Dict[str, Any]) -> None:
        collector = self._active_collector
        task = asyncio.create_task(self._handle_permission_request(req_id, params, collector))
        if collector is not None:
            collector.perm_tasks[req_id] = task
            task.add_done_callback(lambda _t, rid=req_id: collector.perm_tasks.pop(rid, None))

    async def _send_permission_outcome(
        self,
        collector: Optional[_TurnCollector],
        req_id: Any,
        outcome: Dict[str, Any],
    ) -> None:
        if collector is not None:
            if req_id in collector.responded_perm_ids:
                return
            collector.responded_perm_ids.add(req_id)
        try:
            await self._write_json(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"outcome": outcome},
                }
            )
        except Exception:
            pass

    async def _cancel_pending_permissions(self, collector: _TurnCollector) -> None:
        pending_items = list(collector.perm_tasks.items())
        for req_id, task in pending_items:
            if not task.done():
                task.cancel()
            await self._send_permission_outcome(collector, req_id, {"outcome": "cancelled"})
        for _, task in pending_items:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass

    async def _handle_permission_request(
        self,
        req_id: Any,
        params: Dict[str, Any],
        collector: Optional[_TurnCollector],
    ) -> None:
        if collector is None or collector.cancelled:
            await self._send_permission_outcome(collector, req_id, {"outcome": "cancelled"})
            return

        tool_call = params.get("toolCall") or params.get("tool_call") or {}
        if not isinstance(tool_call, dict):
            tool_call = {}
        options_raw = params.get("options")
        options = [x for x in options_raw if isinstance(x, dict)] if isinstance(options_raw, list) else []

        kind = str(tool_call.get("kind") or "").strip().lower()
        title = str(tool_call.get("title") or tool_call.get("name") or kind or "tool").strip()
        tool_call_id = str(tool_call.get("toolCallId") or tool_call.get("tool_call_id") or "").strip()
        raw_input = tool_call.get("rawInput", tool_call.get("raw_input", {}))
        policy = collector.permission_policy

        approved = False
        is_allowed_mcp = _is_allowed_mcp_tool_call(tool_call, collector.allowed_mcp_tools)
        if policy == "deny_all":
            approved = False
        elif policy == "readonly":
            approved = is_readonly_tool_kind(kind) or is_allowed_mcp
        elif policy == "allow_all":
            approved = True
        elif policy == "approve_writes":
            if is_readonly_tool_kind(kind) or is_allowed_mcp:
                approved = True
            elif collector.permission_handler is not None:
                display_name = f"cli:{self.config.name}:{kind or 'tool'}"
                arg_dict = raw_input if isinstance(raw_input, dict) else ({"input": raw_input} if raw_input else {})
                arg_summary = summarize_tool_args(arg_dict)
                summary = f"[{kind or 'tool'}] {title}" + (
                    f" ({arg_summary})" if arg_summary and arg_summary != "无参数" else ""
                )
                perm_req = CLIPermissionRequest(
                    request_id=f"perm_{req_id}_{uuid.uuid4().hex[:6]}",
                    turn_id=collector.turn_id,
                    agent_name=self.config.name,
                    conversation_key=collector.conversation_key,
                    session_id=str(params.get("sessionId") or collector.session_id),
                    tool_call_id=tool_call_id,
                    title=title,
                    kind=kind,
                    display_name=display_name,
                    raw_input=raw_input,
                    summary=sanitize_error_message(summary, max_chars=360),
                    options=options,
                )
                try:
                    decision = await collector.permission_handler(perm_req)
                    if isinstance(decision, CLIPermissionDecision):
                        approved = bool(decision.approved)
                    else:
                        approved = bool(decision)
                except asyncio.CancelledError:
                    await self._send_permission_outcome(collector, req_id, {"outcome": "cancelled"})
                    raise
                except Exception as exc:
                    logger.warning("CLI permission handler failed (%s); denying by default", type(exc).__name__)
                    approved = False
            else:
                approved = False

        if collector.cancelled:
            await self._send_permission_outcome(collector, req_id, {"outcome": "cancelled"})
            return

        if not approved:
            label = sanitize_error_message(f"{kind or 'tool'}: {title}", max_chars=80)
            if label and label not in collector.denied_tools and len(collector.denied_tools) < 5:
                collector.denied_tools.append(label)

        chosen_opt = _select_permission_option_id(options, allow=approved)
        if chosen_opt:
            await self._send_permission_outcome(
                collector,
                req_id,
                {"outcome": "selected", "optionId": chosen_opt},
            )
        else:
            await self._send_permission_outcome(
                collector,
                req_id,
                {"outcome": "cancelled"},
            )
