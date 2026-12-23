"""配置常量、未知配置键诊断、占位符检测与结构化 Schema 数据模型。"""

from __future__ import annotations

import os
import re
import urllib.parse
import zoneinfo
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Set, Tuple

from qq_bot.drivers.base import ModelCapabilities
from qq_bot.extensions import (
    registered_forbidden_subprocess_env_keys,
    registered_qq_mcp_config_keys,
    registered_top_level_config_keys,
)

SUPPORTED_DRIVERS = {"openai_chat", "openai_responses", "anthropic"}
SUPPORTED_GROUP_POLICIES = {"open", "allowlist"}
SUPPORTED_DM_POLICIES = {"disabled", "allowlist", "open"}
SUPPORTED_QQ_TRANSPORTS = {"websocket", "webhook"}
SUPPORTED_MCP_TRANSPORTS = {"stdio", "streamable_http", "http"}
SUPPORTED_PROFILE_BACKENDS = {"builtin", "cli"}
SUPPORTED_CLI_AGENT_MODES = {"remote_bridge", "local_acp"}
SUPPORTED_CLI_PROTOCOLS = {"acp"}
SUPPORTED_CLI_PERMISSION_POLICIES = {"deny_all", "readonly", "approve_writes", "allow_all"}
FORBIDDEN_CLI_SUBPROCESS_ENV_KEYS = frozenset(
    {
        "CLI_BRIDGE_SECRET",
        "QQ_CLIENT_SECRET",
        "QQ_APP_ID",
        "LLM_API_KEY",
    }
)
SUPPORTED_WEB_SEARCH_PROVIDERS = {
    "auto",
    "tavily",
    "bocha",
    "brave",
    "searxng",
    "bing_cn",
    "none",
}

DEFAULT_CASUAL_BUILTIN_TOOLS = (
    "qq_history",
    "qq_media",
    "qq_quote",
    "qq_send_image",
    "group_memory",
    "load_skill",
    "web_search",
    "web_fetch",
    "cron_manage",
)
DEFAULT_WORK_BUILTIN_TOOLS = (
    "qq_history",
    "qq_media",
    "qq_quote",
    "qq_send_image",
    "group_memory",
    "load_skill",
    "skill_manage",
    "web_search",
    "web_fetch",
    "cron_manage",
    "workspace_exec",
    "background_task",
)

# ------------------------------------------------------------------
# 已知合法配置键集合（用于拼写错误与未知配置键精确诊断）
# ------------------------------------------------------------------

KNOWN_TOP_LEVEL_KEYS: FrozenSet[str] = frozenset(
    {
        "data_dir",
        "skills_dir",
        "timezone",
        "approval_ttl_seconds",
        "qq",
        "models",
        "mcp_servers",
        "profiles",
        "default_profile",
        "groups",
        "web_search",
        "cli_bridge",
        "cli_agents",
        "security",
        "extensions",
    }
)
KNOWN_QQ_KEYS: FrozenSet[str] = frozenset(
    {
        "app_id_env",
        "client_secret_env",
        "app_id",
        "client_secret",
        "api_base",
        "token_url",
        "intents",
        "markdown_support",
        "use_approval_keyboard",
        "group_policy",
        "allowed_groups",
        "dm_policy",
        "dm_allowed_users",
        "admin_users",
        "dm_profile",
        "debounce_seconds",
        "bot_name",
        "history",
        "transport",
        "webhook",
    }
)
KNOWN_QQ_HISTORY_KEYS: FrozenSet[str] = frozenset(
    {
        "retention_days",
        "max_messages_per_group",
        "session_idle_hours",
        "session_bootstrap_hours",
        "media_cache_retention_hours",
        "media_approval_bytes",
        "media_absolute_max_bytes",
    }
)
KNOWN_QQ_WEBHOOK_KEYS: FrozenSet[str] = frozenset(
    {
        "host",
        "port",
        "path",
        "max_body_bytes",
        "verify_signature",
        "max_timestamp_skew_seconds",
    }
)
KNOWN_MODEL_KEYS: FrozenSet[str] = frozenset(
    {
        "driver",
        "model",
        "base_url_env",
        "api_key_env",
        "base_url",
        "api_key",
        "temperature",
        "max_output_tokens",
        "timeout_seconds",
        "capabilities",
    }
)
KNOWN_MODEL_CAPABILITY_KEYS: FrozenSet[str] = frozenset(
    {
        "vision",
        "pdf_native",
        "tool_role_images",
        "prompt_cache",
        "reasoning_effort",
        "max_context_tokens",
        "use_max_completion_tokens",
    }
)
KNOWN_MCP_SERVER_KEYS: FrozenSet[str] = frozenset(
    {
        "enabled",
        "transport",
        "command",
        "args",
        "url",
        "url_env",
        "env_from_env",
        "headers_from_env",
        "include_tools",
        "approval_required_tools",
        "timeout_seconds",
    }
)
KNOWN_PROFILE_KEYS: FrozenSet[str] = frozenset(
    {
        "model",
        "summary_model",
        "builtin_tools",
        "mcp_servers",
        "approval_required_tools",
        "workspace",
        "system_prompt_extra",
        "max_tool_iterations",
        "compress_trigger_tokens",
        "backend",
        "cli_agent",
    }
)
KNOWN_WORKSPACE_KEYS: FrozenSet[str] = frozenset(
    {
        "enabled",
        "scope",
        "allow_script_exec",
        "script_timeout_seconds",
        "max_output_bytes",
    }
)
KNOWN_GROUP_BINDING_KEYS: FrozenSet[str] = frozenset(
    {
        "profile",
        "name",
        "system_prompt_extra",
    }
)
KNOWN_WEB_SEARCH_KEYS: FrozenSet[str] = frozenset(
    {
        "provider",
        "cache_ttl_seconds",
        "fallback_to_keyless",
        "jina_fallback",
        "base_url_env",
        "searxng_url_env",
        "api_key_env",
        "base_url",
        "searxng_url",
        "api_key",
        "tavily_api_key_env",
        "bocha_api_key_env",
        "brave_api_key_env",
        "jina_api_key_env",
        "tavily_api_key",
        "bocha_api_key",
        "brave_api_key",
        "jina_api_key",
    }
)
KNOWN_SECURITY_KEYS: FrozenSet[str] = frozenset(
    {
        "blocked_bypass_markers",
    }
)
KNOWN_CLI_BRIDGE_KEYS: FrozenSet[str] = frozenset(
    {
        "base_url_env",
        "base_url",
        "secret_env",
        "secret",
        "timeout_seconds",
    }
)
KNOWN_CLI_AGENT_KEYS: FrozenSet[str] = frozenset(
    {
        "mode",
        "remote_agent",
        "protocol",
        "command",
        "args",
        "cwd",
        "create_cwd",
        "proxy_url",
        "proxy_url_env",
        "no_proxy",
        "auth_method",
        "config_options",
        "acp_mode",
        "session_mode",
        "permission_policy",
        "resume_sessions",
        "idle_timeout_seconds",
        "turn_timeout_seconds",
        "send_images",
        "max_images",
        "max_total_image_bytes",
        "send_files",
        "max_files",
        "max_total_file_bytes",
        "attachment_ttl_hours",
        "qq_mcp",
        "env",
        "env_from_env",
        "mcp_servers",
    }
)
KNOWN_CLI_AGENT_QQ_MCP_KEYS: FrozenSet[str] = frozenset(
    {
        "enabled",
        "data_dir",
        "skills_dir",
        "profile",
        "tools",
        "extensions",
    }
)
KNOWN_BRIDGE_TOP_LEVEL_KEYS: FrozenSet[str] = frozenset(
    {
        "server",
        "agents",
        "extensions",
    }
)
KNOWN_BRIDGE_SERVER_KEYS: FrozenSet[str] = frozenset(
    {
        "host",
        "port",
        "secret_env",
        "secret",
        "state_file",
        "max_concurrent_processes",
        "acquire_timeout_seconds",
    }
)

_PLACEHOLDER_SECRET_PATTERNS = (
    re.compile(r"^your_[a-z0-9_]*_here$", re.IGNORECASE),
    re.compile(r"^replace_with_[a-z0-9_]+$", re.IGNORECASE),
    re.compile(r"^<[^>]+>$"),
    re.compile(r"^(?:changeme|placeholder|todo|xxx+|your-api-key|your_api_key)$", re.IGNORECASE),
)
_PLACEHOLDER_ID_RE = re.compile(
    r"(?:PLACEHOLDER|YOUR_GROUP|YOUR_USER|REPLACE_ME|^<[^>]+>$|^example_)",
    re.IGNORECASE,
)


def effective_forbidden_cli_subprocess_env_keys() -> FrozenSet[str]:
    return FORBIDDEN_CLI_SUBPROCESS_ENV_KEYS | registered_forbidden_subprocess_env_keys()


def is_placeholder_secret(value: str) -> bool:
    """判断非空密钥值是否仍为未修改的模板占位符（如 your_qq_bot_app_id_here）。"""
    s = str(value or "").strip()
    if not s:
        return False
    return any(pat.match(s) for pat in _PLACEHOLDER_SECRET_PATTERNS)


def is_placeholder_recipient_id(value: str) -> bool:
    """判断群或用户 OpenID 是否为空或示例占位符（如 GROUP_OPENID_PLACEHOLDER_CASUAL）。"""
    s = str(value or "").strip()
    if not s:
        return True
    return bool(_PLACEHOLDER_ID_RE.search(s))


class ConfigError(ValueError):
    """配置缺失、格式错误或引用不一致时抛出的可读异常。"""


# ------------------------------------------------------------------
# 未知配置键检测
# ------------------------------------------------------------------


def _collect_unknown_mapping_keys(
    mapping: Any,
    allowed: Set[str] | FrozenSet[str],
    prefix: str,
    out: List[str],
) -> None:
    if not isinstance(mapping, Mapping):
        return
    for raw_k in mapping.keys():
        k = str(raw_k)
        if k not in allowed:
            out.append(f"{prefix}.{k}" if prefix else k)


def _collect_unknown_cli_agent_keys(
    a_dict: Any,
    prefix: str,
    allowed_qq_mcp: Set[str] | FrozenSet[str],
    out: List[str],
) -> None:
    if not isinstance(a_dict, Mapping):
        return
    _collect_unknown_mapping_keys(a_dict, KNOWN_CLI_AGENT_KEYS, prefix, out)
    qq_mcp_val = a_dict.get("qq_mcp")
    if isinstance(qq_mcp_val, Mapping):
        _collect_unknown_mapping_keys(qq_mcp_val, allowed_qq_mcp, f"{prefix}.qq_mcp", out)


def detect_unknown_bot_config_keys(raw: Mapping[str, Any]) -> List[str]:
    """扫描机器人主配置字典，返回所有未知/拼写错误的点分路径列表。"""
    unknown: List[str] = []
    allowed_top = set(KNOWN_TOP_LEVEL_KEYS) | set(registered_top_level_config_keys())
    allowed_qq_mcp = set(KNOWN_CLI_AGENT_QQ_MCP_KEYS) | set(registered_qq_mcp_config_keys())

    _collect_unknown_mapping_keys(raw, allowed_top, "", unknown)

    qq_val = raw.get("qq")
    if isinstance(qq_val, Mapping):
        _collect_unknown_mapping_keys(qq_val, KNOWN_QQ_KEYS, "qq", unknown)
        hist_val = qq_val.get("history")
        if isinstance(hist_val, Mapping):
            _collect_unknown_mapping_keys(hist_val, KNOWN_QQ_HISTORY_KEYS, "qq.history", unknown)
        webhook_val = qq_val.get("webhook")
        if isinstance(webhook_val, Mapping):
            _collect_unknown_mapping_keys(webhook_val, KNOWN_QQ_WEBHOOK_KEYS, "qq.webhook", unknown)

    models_val = raw.get("models")
    if isinstance(models_val, Mapping):
        for m_name, m_dict in models_val.items():
            if isinstance(m_dict, Mapping):
                _collect_unknown_mapping_keys(m_dict, KNOWN_MODEL_KEYS, f"models.{m_name}", unknown)
                cap_val = m_dict.get("capabilities")
                if isinstance(cap_val, Mapping):
                    _collect_unknown_mapping_keys(
                        cap_val,
                        KNOWN_MODEL_CAPABILITY_KEYS,
                        f"models.{m_name}.capabilities",
                        unknown,
                    )

    mcp_val = raw.get("mcp_servers")
    if isinstance(mcp_val, Mapping):
        for s_name, s_dict in mcp_val.items():
            if isinstance(s_dict, Mapping):
                _collect_unknown_mapping_keys(
                    s_dict,
                    KNOWN_MCP_SERVER_KEYS,
                    f"mcp_servers.{s_name}",
                    unknown,
                )

    profiles_val = raw.get("profiles")
    if isinstance(profiles_val, Mapping):
        for p_name, p_dict in profiles_val.items():
            if isinstance(p_dict, Mapping):
                _collect_unknown_mapping_keys(p_dict, KNOWN_PROFILE_KEYS, f"profiles.{p_name}", unknown)
                ws_val = p_dict.get("workspace")
                if isinstance(ws_val, Mapping):
                    _collect_unknown_mapping_keys(
                        ws_val,
                        KNOWN_WORKSPACE_KEYS,
                        f"profiles.{p_name}.workspace",
                        unknown,
                    )

    groups_val = raw.get("groups")
    if isinstance(groups_val, Mapping):
        for gid, g_dict in groups_val.items():
            if isinstance(g_dict, Mapping):
                _collect_unknown_mapping_keys(
                    g_dict,
                    KNOWN_GROUP_BINDING_KEYS,
                    f"groups.{gid}",
                    unknown,
                )

    ws_search_val = raw.get("web_search")
    if isinstance(ws_search_val, Mapping):
        _collect_unknown_mapping_keys(ws_search_val, KNOWN_WEB_SEARCH_KEYS, "web_search", unknown)

    sec_val = raw.get("security")
    if isinstance(sec_val, Mapping):
        _collect_unknown_mapping_keys(sec_val, KNOWN_SECURITY_KEYS, "security", unknown)

    cb_val = raw.get("cli_bridge")
    if isinstance(cb_val, Mapping):
        _collect_unknown_mapping_keys(cb_val, KNOWN_CLI_BRIDGE_KEYS, "cli_bridge", unknown)

    cli_agents_val = raw.get("cli_agents")
    if isinstance(cli_agents_val, Mapping):
        for a_name, a_dict in cli_agents_val.items():
            _collect_unknown_cli_agent_keys(
                a_dict,
                f"cli_agents.{a_name}",
                allowed_qq_mcp,
                unknown,
            )

    return sorted(set(unknown))


def detect_unknown_cli_bridge_config_keys(raw: Mapping[str, Any]) -> List[str]:
    """扫描 cli-bridge.yaml 配置字典，返回所有未知/拼写错误的点分路径列表。"""
    unknown: List[str] = []
    allowed_qq_mcp = set(KNOWN_CLI_AGENT_QQ_MCP_KEYS) | set(registered_qq_mcp_config_keys())

    _collect_unknown_mapping_keys(raw, KNOWN_BRIDGE_TOP_LEVEL_KEYS, "", unknown)

    srv_val = raw.get("server")
    if isinstance(srv_val, Mapping):
        _collect_unknown_mapping_keys(srv_val, KNOWN_BRIDGE_SERVER_KEYS, "server", unknown)

    agents_val = raw.get("agents")
    if isinstance(agents_val, Mapping):
        for a_name, a_dict in agents_val.items():
            _collect_unknown_cli_agent_keys(
                a_dict,
                f"agents.{a_name}",
                allowed_qq_mcp,
                unknown,
            )

    return sorted(set(unknown))


# ------------------------------------------------------------------
# 结构化配置数据模型
# ------------------------------------------------------------------


@dataclass(frozen=True)
class HistoryConfig:
    retention_days: int = 90
    max_messages_per_group: int = 100_000
    session_idle_hours: float = 12.0
    session_bootstrap_hours: float = 12.0
    media_cache_retention_hours: float = 72.0
    media_approval_bytes: int = 20 * 1024 * 1024
    media_absolute_max_bytes: int = 512 * 1024 * 1024


@dataclass(frozen=True)
class QQWebhookConfig:
    host: str = "127.0.0.1"
    port: int = 18760
    path: str = "/qq/webhook"
    max_body_bytes: int = 2 * 1024 * 1024
    verify_signature: bool = True
    max_timestamp_skew_seconds: int = 300


@dataclass(frozen=True)
class QQGatewayConfig:
    app_id_env: str = "QQ_APP_ID"
    client_secret_env: str = "QQ_CLIENT_SECRET"
    app_id: str = field(default="", repr=False)
    client_secret: str = field(default="", repr=False)
    api_base: str = "https://api.sgroup.qq.com"
    token_url: str = "https://bots.qq.com/app/getAppAccessToken"
    intents: int = 1 << 25  # 33554432 (GROUP_AND_C2C_EVENT)
    markdown_support: bool = True
    use_approval_keyboard: bool = True
    group_policy: str = "allowlist"  # open | allowlist
    allowed_groups: List[str] = field(default_factory=list)
    dm_policy: str = "disabled"  # disabled | allowlist | open
    dm_allowed_users: List[str] = field(default_factory=list)
    admin_users: List[str] = field(default_factory=list)
    dm_profile: str = ""
    debounce_seconds: float = 1.5
    bot_name: str = "QQBot"
    history: HistoryConfig = field(default_factory=HistoryConfig)
    transport: str = "websocket"  # websocket | webhook
    webhook: QQWebhookConfig = field(default_factory=QQWebhookConfig)


@dataclass(frozen=True)
class ModelEndpointConfig:
    name: str
    driver: str  # openai_chat | openai_responses | anthropic
    model: str
    base_url_env: str = ""
    api_key_env: str = ""
    base_url: str = ""
    api_key: str = field(default="", repr=False)
    temperature: Optional[float] = None
    max_output_tokens: int = 4096
    timeout_seconds: float = 120.0
    capabilities: ModelCapabilities = field(default_factory=ModelCapabilities)


@dataclass(frozen=True)
class MCPServerConfig:
    name: str
    enabled: bool = False
    transport: str = "stdio"  # stdio | streamable_http | http
    command: str = ""
    args: List[str] = field(default_factory=list)
    url: str = ""
    env_from_env: Dict[str, str] = field(default_factory=dict)
    headers_from_env: Dict[str, str] = field(default_factory=dict)
    include_tools: List[str] = field(default_factory=list)
    approval_required_tools: List[str] = field(default_factory=list)
    timeout_seconds: float = 60.0

    def resolve_secret_env(self, environ: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        env_src = os.environ if environ is None else environ
        resolved: Dict[str, str] = {}
        for target_key, source_env_name in self.env_from_env.items():
            val = str(env_src.get(source_env_name, "") or "").strip()
            if val:
                resolved[target_key] = val
        return resolved

    def resolve_secret_headers(self, environ: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        env_src = os.environ if environ is None else environ
        resolved: Dict[str, str] = {}
        for header_name, source_env_name in self.headers_from_env.items():
            val = str(env_src.get(source_env_name, "") or "").strip()
            if val:
                resolved[header_name] = val
        return resolved


@dataclass(frozen=True)
class WorkspaceConfig:
    enabled: bool = False
    scope: str = "default"
    allow_script_exec: bool = False
    script_timeout_seconds: int = 60
    max_output_bytes: int = 32_768


@dataclass(frozen=True)
class ProfileConfig:
    name: str
    model: str = ""
    summary_model: Optional[str] = None
    builtin_tools: List[str] = field(default_factory=list)
    mcp_servers: List[str] = field(default_factory=list)
    approval_required_tools: List[str] = field(default_factory=list)
    workspace: WorkspaceConfig = field(default_factory=WorkspaceConfig)
    system_prompt_extra: str = ""
    max_tool_iterations: int = 15
    compress_trigger_tokens: int = 80_000
    backend: str = "builtin"  # builtin | cli
    cli_agent: str = ""


@dataclass(frozen=True)
class GroupBindingConfig:
    group_id: str
    profile: str
    name: str = ""
    system_prompt_extra: str = ""


@dataclass(frozen=True)
class WebSearchConfig:
    provider: str = "auto"  # auto | tavily | bocha | brave | searxng | bing_cn | none
    cache_ttl_seconds: float = 300.0
    fallback_to_keyless: bool = True
    jina_fallback: bool = False
    base_url_env: str = "SEARXNG_URL"
    api_key_env: str = ""
    base_url: str = ""
    api_key: str = field(default="", repr=False)
    tavily_api_key: str = field(default="", repr=False)
    bocha_api_key: str = field(default="", repr=False)
    brave_api_key: str = field(default="", repr=False)
    searxng_url: str = ""
    jina_api_key: str = field(default="", repr=False)


@dataclass(frozen=True)
class SecurityConfig:
    blocked_bypass_markers: List[str] = field(default_factory=list)


@dataclass(frozen=True)
class CLIBridgeConfig:
    base_url_env: str = "CLI_BRIDGE_BASE_URL"
    base_url: str = "http://127.0.0.1:18766"
    secret_env: str = "CLI_BRIDGE_SECRET"
    secret: str = field(default="", repr=False)
    timeout_seconds: float = 240.0


@dataclass(frozen=True)
class CLIAgentConfig:
    name: str
    mode: str = "local_acp"  # remote_bridge | local_acp
    remote_agent: str = ""
    protocol: str = "acp"
    command: str = ""
    args: List[str] = field(default_factory=list)
    cwd: str = ""
    create_cwd: bool = True
    proxy_url: str = ""
    no_proxy: str = "127.0.0.1,localhost"
    auth_method: str = ""
    config_options: Dict[str, Any] = field(default_factory=dict)
    acp_mode: str = ""
    permission_policy: str = "readonly"  # deny_all | readonly | approve_writes | allow_all
    resume_sessions: bool = True
    idle_timeout_seconds: float = 900.0
    turn_timeout_seconds: float = 120.0
    send_images: bool = True
    max_images: int = 4
    max_total_image_bytes: int = 10 * 1024 * 1024
    send_files: bool = True
    max_files: int = 3
    max_total_file_bytes: int = 20 * 1024 * 1024
    attachment_ttl_hours: float = 6.0
    qq_mcp_enabled: bool = False
    qq_mcp_data_dir: str = ""
    qq_mcp_skills_dir: str = ""
    qq_mcp_profile: str = ""
    qq_mcp_tools: List[str] = field(default_factory=list)
    qq_mcp_extensions: Dict[str, Any] = field(default_factory=dict, repr=False)
    env: Dict[str, str] = field(default_factory=dict, repr=False)
    env_from_env: Dict[str, str] = field(default_factory=dict)
    mcp_servers: List[Dict[str, Any]] = field(default_factory=list)

    def resolve_extra_env(self, environ: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
        """解析显式注入给 CLI 子进程的环境变量（硬拦截宿主机与机器人核心密钥）。"""
        env_src = os.environ if environ is None else environ
        forbidden_upper = {k.upper() for k in effective_forbidden_cli_subprocess_env_keys()}
        resolved: Dict[str, str] = {}
        for k, v in self.env.items():
            key = str(k).strip()
            if key and key.upper() not in forbidden_upper and v is not None:
                resolved[key] = str(v)
        for target_key, source_env_name in self.env_from_env.items():
            t_key = str(target_key).strip()
            s_key = str(source_env_name).strip()
            if not t_key or not s_key:
                continue
            if t_key.upper() in forbidden_upper or s_key.upper() in forbidden_upper:
                continue
            val = str(env_src.get(s_key, "") or "").strip()
            if val:
                resolved[t_key] = val
        return resolved


@dataclass(frozen=True)
class CLIBridgeServerConfig:
    host: str = "127.0.0.1"
    port: int = 18766
    secret_env: str = "CLI_BRIDGE_SECRET"
    secret: str = field(default="", repr=False)
    state_file: Optional[Path] = None
    max_concurrent_processes: int = 2
    acquire_timeout_seconds: float = 30.0
    agents: Dict[str, CLIAgentConfig] = field(default_factory=dict)
    extensions: Dict[str, Any] = field(default_factory=dict)
    unknown_keys: Tuple[str, ...] = ()

    def validate(
        self,
        *,
        require_secrets: bool = False,
        reject_unknown_keys: bool = False,
    ) -> List[str]:
        errors: List[str] = []
        if reject_unknown_keys and self.unknown_keys:
            errors.append(
                "Unknown or misspelled configuration keys: " + ", ".join(self.unknown_keys)
            )
        if not self.host:
            errors.append("server.host must not be empty")
        if not (0 <= int(self.port) <= 65535):
            errors.append(f"server.port={self.port} must be in 0..65535")
        if self.max_concurrent_processes < 1:
            errors.append("server.max_concurrent_processes must be >= 1")
        if self.acquire_timeout_seconds <= 0:
            errors.append("server.acquire_timeout_seconds must be > 0")
        if require_secrets:
            if not self.secret:
                errors.append(f"Missing CLI bridge secret environment variable: {self.secret_env}")
            elif is_placeholder_secret(self.secret):
                errors.append(
                    f"CLI bridge secret ({self.secret_env}) still uses an example placeholder value"
                )
        if not self.agents:
            errors.append("At least one CLI agent must be configured under 'agents'")
        for a_name, a_cfg in self.agents.items():
            if a_cfg.protocol not in SUPPORTED_CLI_PROTOCOLS:
                errors.append(
                    f"agents.{a_name}.protocol={a_cfg.protocol!r} unsupported "
                    f"(expected {sorted(SUPPORTED_CLI_PROTOCOLS)})"
                )
            if not a_cfg.command:
                errors.append(f"agents.{a_name}.command must not be empty")
            if a_cfg.permission_policy not in SUPPORTED_CLI_PERMISSION_POLICIES:
                errors.append(
                    f"agents.{a_name}.permission_policy={a_cfg.permission_policy!r} unsupported "
                    f"(expected {sorted(SUPPORTED_CLI_PERMISSION_POLICIES)})"
                )
            if a_cfg.turn_timeout_seconds <= 0:
                errors.append(f"agents.{a_name}.turn_timeout_seconds must be > 0")
            if a_cfg.idle_timeout_seconds <= 0:
                errors.append(f"agents.{a_name}.idle_timeout_seconds must be > 0")
        return errors


@dataclass(frozen=True)
class BotConfig:
    data_dir: Path
    skills_dir: Path
    qq: QQGatewayConfig
    models: Dict[str, ModelEndpointConfig]
    mcp_servers: Dict[str, MCPServerConfig]
    profiles: Dict[str, ProfileConfig]
    default_profile: str = "casual"
    groups: Dict[str, GroupBindingConfig] = field(default_factory=dict)
    approval_ttl_seconds: int = 300
    web_search: WebSearchConfig = field(default_factory=WebSearchConfig)
    security: SecurityConfig = field(default_factory=SecurityConfig)
    cli_bridge: CLIBridgeConfig = field(default_factory=CLIBridgeConfig)
    cli_agents: Dict[str, CLIAgentConfig] = field(default_factory=dict)
    extensions: Dict[str, Any] = field(default_factory=dict)
    unknown_keys: Tuple[str, ...] = ()
    skills_dir_source: str = "configured"
    timezone: str = ""

    @property
    def history_db_path(self) -> Path:
        return self.data_dir / "group_history.sqlite3"

    @property
    def media_cache_dir(self) -> Path:
        return self.data_dir / "cache" / "qq-group-media"

    @property
    def cron_db_path(self) -> Path:
        return self.data_dir / "cron.sqlite3"

    @property
    def memories_dir(self) -> Path:
        return self.data_dir / "memories"

    @property
    def user_skills_dir(self) -> Path:
        return self.data_dir / "skills"

    @property
    def workspaces_root(self) -> Path:
        return self.data_dir / "workspace"

    @property
    def builtin_sessions_path(self) -> Path:
        return self.data_dir / "builtin_sessions.json"

    def effective_blocked_bypass_markers(self) -> Tuple[str, ...]:
        """自动汇总配置驱动的 MCP 密钥环境变量名与 security.blocked_bypass_markers 供沙盒/审批/写前扫描共用。"""
        markers: List[str] = []
        seen: Set[str] = set()

        def _add(raw_item: str) -> None:
            cleaned = str(raw_item or "").strip().lower()
            if len(cleaned) >= 4 and cleaned not in seen:
                seen.add(cleaned)
                markers.append(cleaned)

        for item in self.security.blocked_bypass_markers:
            _add(item)

        _add(self.qq.app_id_env)
        _add(self.qq.client_secret_env)
        _add(self.cli_bridge.secret_env)
        for m_cfg in self.models.values():
            if m_cfg.api_key_env:
                _add(m_cfg.api_key_env)

        for s_cfg in self.mcp_servers.values():
            for target_env, source_env in s_cfg.env_from_env.items():
                _add(target_env)
                _add(source_env)
            for _hdr, source_env in s_cfg.headers_from_env.items():
                _add(source_env)
            if s_cfg.url:
                parsed = urllib.parse.urlparse(s_cfg.url)
                if parsed.hostname and parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
                    _add(parsed.hostname)

        return tuple(markers)

    def detect_placeholder_secrets(self) -> List[str]:
        """检测已配置但仍保留模板示例占位符（如 your_qq_bot_app_id_here）的凭据项。"""
        issues: List[str] = []
        if is_placeholder_secret(self.qq.app_id):
            issues.append(
                f"QQ AppID ({self.qq.app_id_env}) contains example placeholder {self.qq.app_id!r}"
            )
        if is_placeholder_secret(self.qq.client_secret):
            issues.append(
                f"QQ ClientSecret ({self.qq.client_secret_env}) contains an example placeholder value"
            )
        has_builtin = (not self.profiles) or any(
            p.backend == "builtin" for p in self.profiles.values()
        )
        if has_builtin:
            for m_name, m_cfg in self.models.items():
                if is_placeholder_secret(m_cfg.api_key):
                    env_note = f" ({m_cfg.api_key_env})" if m_cfg.api_key_env else ""
                    issues.append(
                        f"models.{m_name}.api_key{env_note} contains an example placeholder value"
                    )
        uses_remote_bridge = any(
            p.backend == "cli"
            and p.cli_agent in self.cli_agents
            and self.cli_agents[p.cli_agent].mode == "remote_bridge"
            for p in self.profiles.values()
        )
        if uses_remote_bridge and is_placeholder_secret(self.cli_bridge.secret):
            issues.append(
                f"cli_bridge.secret ({self.cli_bridge.secret_env}) contains an example placeholder value"
            )
        return issues

    def has_effective_recipients(self) -> bool:
        """检查当前访问策略下是否至少存在一个非占位符的有效接收群或私聊对象。"""
        if self.qq.group_policy == "open":
            return True
        if self.qq.dm_policy == "open":
            return True

        real_groups = [
            gid
            for gid in (*self.qq.allowed_groups, *self.groups.keys())
            if not is_placeholder_recipient_id(gid)
        ]
        if real_groups:
            return True

        if self.qq.dm_policy == "allowlist":
            real_dm_users = [
                uid for uid in self.qq.dm_allowed_users if not is_placeholder_recipient_id(uid)
            ]
            if real_dm_users:
                return True

        return False

    def is_admin_user(self, user_openid: str, *, group_id: str = "") -> bool:
        gid = str(group_id or "").strip()
        if gid.startswith("c2c:"):
            return True
        uid = str(user_openid or "").strip()
        if not uid:
            return False
        admins = set(self.qq.admin_users) | set(self.qq.dm_allowed_users)
        return uid in admins

    def is_dm_allowed(self, user_openid: str) -> bool:
        uid = str(user_openid or "").strip()
        if not uid:
            return False
        if self.qq.dm_policy == "disabled":
            return False
        if self.qq.dm_policy == "open":
            return True
        return uid in set(self.qq.dm_allowed_users)

    def is_group_allowed(self, group_id: str) -> bool:
        gid = str(group_id or "").strip()
        if not gid:
            return False
        if gid.startswith("c2c:"):
            return self.is_dm_allowed(gid[4:])
        if self.qq.group_policy == "open":
            return True
        allowed = set(self.qq.allowed_groups) | set(self.groups.keys())
        return gid in allowed

    def resolve_profile(self, group_id: str) -> ProfileConfig:
        gid = str(group_id or "").strip()
        binding = self.groups.get(gid)
        if binding:
            profile_name = binding.profile
        elif gid.startswith("c2c:") and self.qq.dm_profile:
            profile_name = self.qq.dm_profile
        else:
            profile_name = self.default_profile
        if profile_name not in self.profiles:
            raise ConfigError(f"Unknown profile {profile_name!r} for group {gid!r}")
        return self.profiles[profile_name]

    def resolve_group_prompt_extra(self, group_id: str) -> str:
        binding = self.groups.get(str(group_id or "").strip())
        return binding.system_prompt_extra if binding else ""

    def workspace_dir_for(self, profile: ProfileConfig, group_id: str) -> Path:
        scope = re.sub(r"[^A-Za-z0-9_.-]+", "_", profile.workspace.scope or profile.name).strip("_")
        if not scope or scope == "per_group":
            safe_gid = re.sub(r"[^A-Za-z0-9_.-]+", "_", str(group_id)).strip("_") or "default"
            return (self.workspaces_root / safe_gid).resolve()
        return (self.workspaces_root / scope).resolve()

    def validate(
        self,
        *,
        require_secrets: bool = False,
        reject_unknown_keys: bool = False,
    ) -> List[str]:
        errors: List[str] = []
        if reject_unknown_keys and self.unknown_keys:
            errors.append(
                "Unknown or misspelled configuration keys: " + ", ".join(self.unknown_keys)
            )

        if self.timezone:
            tz_str = str(self.timezone).strip()
            if not tz_str or tz_str.startswith(("/", "\\")) or ".." in tz_str:
                errors.append(f"timezone={self.timezone!r} is not a valid IANA timezone")
            else:
                from qq_bot.tools.cron_scheduler import resolve_cron_tzinfo

                try:
                    resolve_cron_tzinfo(tz_str)
                except ValueError as exc:
                    errors.append(f"timezone={self.timezone!r}: {exc}")

        if self.qq.transport not in SUPPORTED_QQ_TRANSPORTS:
            errors.append(
                f"qq.transport={self.qq.transport!r} must be one of {sorted(SUPPORTED_QQ_TRANSPORTS)}"
            )
        wh = self.qq.webhook
        if not str(wh.host or "").strip():
            errors.append("qq.webhook.host must not be empty")
        if not (0 <= int(wh.port) <= 65535):
            errors.append(f"qq.webhook.port={wh.port} must be in 0..65535")
        if not wh.path or not str(wh.path).startswith("/"):
            errors.append(f"qq.webhook.path={wh.path!r} must start with '/'")
        if int(wh.max_body_bytes) <= 0:
            errors.append("qq.webhook.max_body_bytes must be > 0")
        if int(wh.max_timestamp_skew_seconds) < 0:
            errors.append("qq.webhook.max_timestamp_skew_seconds must be >= 0")

        if self.qq.group_policy not in SUPPORTED_GROUP_POLICIES:
            errors.append(f"qq.group_policy must be one of {sorted(SUPPORTED_GROUP_POLICIES)}")
        if self.qq.dm_policy not in SUPPORTED_DM_POLICIES:
            errors.append(f"qq.dm_policy must be one of {sorted(SUPPORTED_DM_POLICIES)}")
        if self.qq.dm_profile and self.qq.dm_profile not in self.profiles:
            errors.append(f"qq.dm_profile={self.qq.dm_profile!r} not found in 'profiles'")
        if require_secrets:
            if not self.qq.app_id:
                errors.append(f"Missing QQ AppID environment variable: {self.qq.app_id_env}")
            elif is_placeholder_secret(self.qq.app_id):
                errors.append(
                    f"QQ AppID ({self.qq.app_id_env}) still uses example placeholder {self.qq.app_id!r}"
                )
            if not self.qq.client_secret:
                errors.append(f"Missing QQ ClientSecret environment variable: {self.qq.client_secret_env}")
            elif is_placeholder_secret(self.qq.client_secret):
                errors.append(
                    f"QQ ClientSecret ({self.qq.client_secret_env}) still uses an example placeholder value"
                )

        has_builtin_profile = (not self.profiles) or any(
            p.backend == "builtin" for p in self.profiles.values()
        )
        if not self.models and has_builtin_profile:
            errors.append("At least one model must be configured under 'models'")
        for m_name, m_cfg in self.models.items():
            if m_cfg.driver not in SUPPORTED_DRIVERS:
                errors.append(
                    f"models.{m_name}.driver={m_cfg.driver!r} unsupported (expected {sorted(SUPPORTED_DRIVERS)})"
                )
            if not m_cfg.model:
                errors.append(f"models.{m_name}.model must not be empty")
            if require_secrets and has_builtin_profile:
                if m_cfg.api_key_env and not m_cfg.api_key:
                    errors.append(f"models.{m_name} missing API key env: {m_cfg.api_key_env}")
                elif is_placeholder_secret(m_cfg.api_key):
                    errors.append(
                        f"models.{m_name} API key still uses an example placeholder value"
                    )

        parsed_bridge_url = urllib.parse.urlparse(self.cli_bridge.base_url or "")
        if parsed_bridge_url.scheme not in ("http", "https") or not parsed_bridge_url.netloc:
            errors.append(
                f"cli_bridge.base_url={self.cli_bridge.base_url!r} must start with http:// or https://"
            )
        if self.cli_bridge.timeout_seconds <= 0:
            errors.append("cli_bridge.timeout_seconds must be > 0")

        for a_name, a_cfg in self.cli_agents.items():
            if a_cfg.mode not in SUPPORTED_CLI_AGENT_MODES:
                errors.append(
                    f"cli_agents.{a_name}.mode={a_cfg.mode!r} unsupported "
                    f"(expected {sorted(SUPPORTED_CLI_AGENT_MODES)})"
                )
            if a_cfg.protocol not in SUPPORTED_CLI_PROTOCOLS:
                errors.append(
                    f"cli_agents.{a_name}.protocol={a_cfg.protocol!r} unsupported "
                    f"(expected {sorted(SUPPORTED_CLI_PROTOCOLS)})"
                )
            if a_cfg.mode == "local_acp" and not a_cfg.command:
                errors.append(f"cli_agents.{a_name}.command required when mode='local_acp'")
            if a_cfg.permission_policy not in SUPPORTED_CLI_PERMISSION_POLICIES:
                errors.append(
                    f"cli_agents.{a_name}.permission_policy={a_cfg.permission_policy!r} unsupported "
                    f"(expected {sorted(SUPPORTED_CLI_PERMISSION_POLICIES)})"
                )
            if a_cfg.turn_timeout_seconds <= 0:
                errors.append(f"cli_agents.{a_name}.turn_timeout_seconds must be > 0")
            if a_cfg.idle_timeout_seconds <= 0:
                errors.append(f"cli_agents.{a_name}.idle_timeout_seconds must be > 0")

        for s_name, s_cfg in self.mcp_servers.items():
            if s_cfg.transport not in SUPPORTED_MCP_TRANSPORTS:
                errors.append(
                    f"mcp_servers.{s_name}.transport={s_cfg.transport!r} unsupported"
                )
            if s_cfg.enabled:
                if s_cfg.transport == "stdio" and not s_cfg.command:
                    errors.append(f"mcp_servers.{s_name}.command required for stdio transport")
                if s_cfg.transport in ("streamable_http", "http") and not s_cfg.url:
                    errors.append(f"mcp_servers.{s_name}.url required for HTTP transport")

        if not self.profiles:
            errors.append("At least one profile must be configured under 'profiles'")
        if self.default_profile not in self.profiles:
            errors.append(f"default_profile={self.default_profile!r} not found in 'profiles'")

        uses_remote_cli_bridge = False
        for p_name, p_cfg in self.profiles.items():
            if p_cfg.backend not in SUPPORTED_PROFILE_BACKENDS:
                errors.append(
                    f"profiles.{p_name}.backend={p_cfg.backend!r} unsupported "
                    f"(expected {sorted(SUPPORTED_PROFILE_BACKENDS)})"
                )
            elif p_cfg.backend == "cli":
                if not p_cfg.cli_agent:
                    errors.append(f"profiles.{p_name}.cli_agent must not be empty when backend='cli'")
                elif p_cfg.cli_agent not in self.cli_agents:
                    errors.append(
                        f"profiles.{p_name}.cli_agent={p_cfg.cli_agent!r} not found in 'cli_agents'"
                    )
                else:
                    if self.cli_agents[p_cfg.cli_agent].mode == "remote_bridge":
                        uses_remote_cli_bridge = True
            else:
                if p_cfg.model not in self.models:
                    errors.append(f"profiles.{p_name}.model={p_cfg.model!r} not found in 'models'")
                if p_cfg.summary_model and p_cfg.summary_model not in self.models:
                    errors.append(
                        f"profiles.{p_name}.summary_model={p_cfg.summary_model!r} not found in 'models'"
                    )
            for mcp_ref in p_cfg.mcp_servers:
                if mcp_ref not in self.mcp_servers:
                    errors.append(
                        f"profiles.{p_name}.mcp_servers references unknown server {mcp_ref!r}"
                    )

        if require_secrets and uses_remote_cli_bridge:
            if not self.cli_bridge.secret:
                errors.append(
                    f"Missing CLI bridge secret environment variable: {self.cli_bridge.secret_env}"
                )
            elif is_placeholder_secret(self.cli_bridge.secret):
                errors.append(
                    f"CLI bridge secret ({self.cli_bridge.secret_env}) still uses an example placeholder value"
                )

        for gid, g_cfg in self.groups.items():
            if g_cfg.profile not in self.profiles:
                errors.append(f"groups.{gid}.profile={g_cfg.profile!r} not found in 'profiles'")

        if self.web_search.provider not in SUPPORTED_WEB_SEARCH_PROVIDERS:
            errors.append(
                f"web_search.provider={self.web_search.provider!r} unsupported "
                f"(expected {sorted(SUPPORTED_WEB_SEARCH_PROVIDERS)})"
            )

        return errors
