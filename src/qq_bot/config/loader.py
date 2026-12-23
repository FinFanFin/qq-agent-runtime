"""YAML + 环境变量配置装配器、内置技能目录探测与 cli-bridge 配置加载。"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

from qq_bot.drivers.base import ModelCapabilities
from qq_bot.extensions import get_extensions

from .schema import (
    DEFAULT_CASUAL_BUILTIN_TOOLS,
    DEFAULT_WORK_BUILTIN_TOOLS,
    SUPPORTED_CLI_AGENT_MODES,
    BotConfig,
    CLIAgentConfig,
    CLIBridgeConfig,
    CLIBridgeServerConfig,
    ConfigError,
    GroupBindingConfig,
    HistoryConfig,
    MCPServerConfig,
    ModelEndpointConfig,
    ProfileConfig,
    QQGatewayConfig,
    QQWebhookConfig,
    SecurityConfig,
    WebSearchConfig,
    WorkspaceConfig,
    detect_unknown_bot_config_keys,
    detect_unknown_cli_bridge_config_keys,
)
from .yaml_compat import load_dotenv_file, parse_yaml_text

logger = logging.getLogger(__name__)


def discover_bundled_skills_dir() -> Optional[Path]:
    """按优先级探测内置技能目录（容器 /opt/app/skills -> 包源码同级 skills/ -> 包内 skills/）。"""
    # 注意：本模块位于 <root>/src/qq_bot/config/loader.py（或 <site-packages>/qq_bot/config/loader.py）
    pkg_dir = Path(__file__).resolve().parents[1]  # .../qq_bot
    candidates: List[Path] = [Path("/opt/app/skills")]
    if len(pkg_dir.parents) >= 2:
        candidates.append(pkg_dir.parents[1] / "skills")  # <repo_or_app>/skills
    candidates.append(pkg_dir / "skills")  # <site-packages>/qq_bot/skills
    for cand in candidates:
        try:
            if cand.is_dir():
                return cand.resolve()
        except OSError:
            continue
    return None


def resolve_skills_dir_with_fallback(
    raw_skills_value: Any,
    *,
    anchor: Path,
) -> Tuple[Path, str]:
    """解析 skills_dir：未显式指定或默认 ./skills 在配置同目录不存在（如 /opt/data/config.yaml）时自动回退内置技能目录。"""
    raw_str = str(raw_skills_value).strip() if raw_skills_value is not None else ""
    is_default_rel = raw_str in ("", "./skills", "skills", ".\\skills")

    if raw_str:
        raw_p = Path(raw_str).expanduser()
        configured_target = (raw_p if raw_p.is_absolute() else (anchor / raw_p)).resolve()
    else:
        configured_target = (anchor / "skills").resolve()

    if configured_target.is_dir():
        return configured_target, ("default_anchor" if not raw_str else "configured")

    if is_default_rel:
        bundled = discover_bundled_skills_dir()
        if bundled is not None and bundled.is_dir():
            return bundled, "bundled_fallback"

    return configured_target, ("default_missing" if not raw_str else "configured_missing")


def _as_dict(val: Any, label: str) -> Dict[str, Any]:
    if val is None:
        return {}
    if not isinstance(val, dict):
        raise ConfigError(f"Expected mapping for {label}, got {type(val).__name__}")
    return val


def _as_str_list(val: Any) -> List[str]:
    if val is None:
        return []
    if isinstance(val, list):
        return [str(x).strip() for x in val if str(x).strip()]
    raise ConfigError(f"Expected list of strings, got {type(val).__name__}")


def _parse_optional_bool(val: Any, label: str) -> Optional[bool]:
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("true", "1", "yes"):
        return True
    if s in ("false", "0", "no"):
        return False
    if s in ("null", "none", "~", ""):
        return None
    raise ConfigError(f"Expected boolean or null for {label}, got {val!r}")


def load_config_from_dict(
    raw: Dict[str, Any],
    *,
    base_dir: Optional[Path] = None,
    environ: Optional[Mapping[str, str]] = None,
    strict_keys: bool = False,
) -> BotConfig:
    if not isinstance(raw, dict):
        raise ConfigError("Top-level configuration must be a mapping")
    env = os.environ if environ is None else environ
    anchor = (base_dir or Path.cwd()).resolve()

    unknown_keys = tuple(detect_unknown_bot_config_keys(raw))
    if unknown_keys and not strict_keys:
        logger.warning(
            "Unknown or misspelled configuration keys detected: %s",
            ", ".join(unknown_keys),
        )

    raw_data_dir = Path(str(raw.get("data_dir") or "./data")).expanduser()
    data_dir = (raw_data_dir if raw_data_dir.is_absolute() else (anchor / raw_data_dir)).resolve()

    skills_dir, skills_dir_source = resolve_skills_dir_with_fallback(
        raw.get("skills_dir"),
        anchor=anchor,
    )
    timezone_val = str(raw.get("timezone") or "").strip()

    qq_raw = _as_dict(raw.get("qq"), "qq")
    hist_raw = _as_dict(qq_raw.get("history"), "qq.history")
    history_cfg = HistoryConfig(
        retention_days=int(hist_raw.get("retention_days", 90)),
        max_messages_per_group=int(hist_raw.get("max_messages_per_group", 100_000)),
        session_idle_hours=float(hist_raw.get("session_idle_hours", 12.0)),
        session_bootstrap_hours=float(hist_raw.get("session_bootstrap_hours", 12.0)),
        media_cache_retention_hours=float(hist_raw.get("media_cache_retention_hours", 72.0)),
        media_approval_bytes=int(hist_raw.get("media_approval_bytes", 20 * 1024 * 1024)),
        media_absolute_max_bytes=int(hist_raw.get("media_absolute_max_bytes", 512 * 1024 * 1024)),
    )

    wh_raw = _as_dict(qq_raw.get("webhook"), "qq.webhook")
    raw_wh_path = wh_raw.get("path", "/qq/webhook")
    raw_wh_host = wh_raw.get("host", "127.0.0.1")
    webhook_cfg = QQWebhookConfig(
        host=str(raw_wh_host if raw_wh_host is not None else "").strip(),
        port=int(wh_raw.get("port", 18760)),
        path=str(raw_wh_path if raw_wh_path is not None else "").strip(),
        max_body_bytes=int(wh_raw.get("max_body_bytes", 2 * 1024 * 1024)),
        verify_signature=bool(wh_raw.get("verify_signature", True)),
        max_timestamp_skew_seconds=int(wh_raw.get("max_timestamp_skew_seconds", 300)),
    )

    app_id_env = str(qq_raw.get("app_id_env") or "QQ_APP_ID").strip()
    secret_env = str(qq_raw.get("client_secret_env") or "QQ_CLIENT_SECRET").strip()
    transport_val = str(qq_raw.get("transport") or "websocket").strip().lower()
    qq_cfg = QQGatewayConfig(
        app_id_env=app_id_env,
        client_secret_env=secret_env,
        app_id=str(qq_raw.get("app_id") or env.get(app_id_env, "") or "").strip(),
        client_secret=str(qq_raw.get("client_secret") or env.get(secret_env, "") or "").strip(),
        api_base=str(qq_raw.get("api_base") or "https://api.sgroup.qq.com").rstrip("/"),
        token_url=str(qq_raw.get("token_url") or "https://bots.qq.com/app/getAppAccessToken").strip(),
        intents=int(qq_raw.get("intents", 1 << 25)),
        markdown_support=bool(qq_raw.get("markdown_support", True)),
        use_approval_keyboard=bool(qq_raw.get("use_approval_keyboard", True)),
        group_policy=str(qq_raw.get("group_policy") or "allowlist").strip().lower(),
        allowed_groups=_as_str_list(qq_raw.get("allowed_groups")),
        dm_policy=str(qq_raw.get("dm_policy") or "disabled").strip().lower(),
        dm_allowed_users=_as_str_list(qq_raw.get("dm_allowed_users")),
        admin_users=_as_str_list(qq_raw.get("admin_users")),
        dm_profile=str(qq_raw.get("dm_profile") or "").strip(),
        debounce_seconds=max(0.0, float(qq_raw.get("debounce_seconds", 1.5))),
        bot_name=str(qq_raw.get("bot_name") or "QQBot").strip() or "QQBot",
        history=history_cfg,
        transport=transport_val,
        webhook=webhook_cfg,
    )

    models_raw = _as_dict(raw.get("models"), "models")
    models: Dict[str, ModelEndpointConfig] = {}
    for m_name, m_val in models_raw.items():
        m_dict = _as_dict(m_val, f"models.{m_name}")
        cap_dict = _as_dict(m_dict.get("capabilities"), f"models.{m_name}.capabilities")
        effort = cap_dict.get("reasoning_effort")
        use_mct = _parse_optional_bool(
            cap_dict.get("use_max_completion_tokens"),
            f"models.{m_name}.capabilities.use_max_completion_tokens",
        )
        caps = ModelCapabilities(
            vision=bool(cap_dict.get("vision", True)),
            pdf_native=bool(cap_dict.get("pdf_native", False)),
            tool_role_images=bool(cap_dict.get("tool_role_images", False)),
            prompt_cache=bool(cap_dict.get("prompt_cache", False)),
            reasoning_effort=str(effort).strip().lower() if effort else None,
            max_context_tokens=int(cap_dict.get("max_context_tokens", 128_000)),
            use_max_completion_tokens=use_mct,
        )
        b_env = str(m_dict.get("base_url_env") or "").strip()
        k_env = str(m_dict.get("api_key_env") or "").strip()
        base_url = str(m_dict.get("base_url") or (env.get(b_env, "") if b_env else "") or "").strip()
        api_key = str(m_dict.get("api_key") or (env.get(k_env, "") if k_env else "") or "").strip()
        temp_raw = m_dict.get("temperature")
        models[str(m_name)] = ModelEndpointConfig(
            name=str(m_name),
            driver=str(m_dict.get("driver") or "openai_chat").strip().lower(),
            model=str(m_dict.get("model") or "").strip(),
            base_url_env=b_env,
            api_key_env=k_env,
            base_url=base_url,
            api_key=api_key,
            temperature=float(temp_raw) if temp_raw is not None else None,
            max_output_tokens=int(m_dict.get("max_output_tokens", 4096)),
            timeout_seconds=float(m_dict.get("timeout_seconds", 120.0)),
            capabilities=caps,
        )

    mcp_raw = _as_dict(raw.get("mcp_servers"), "mcp_servers")
    mcp_servers: Dict[str, MCPServerConfig] = {}
    for s_name, s_val in mcp_raw.items():
        s_dict = _as_dict(s_val, f"mcp_servers.{s_name}")
        env_map = {
            str(k): str(v)
            for k, v in _as_dict(s_dict.get("env_from_env"), f"mcp_servers.{s_name}.env_from_env").items()
        }
        hdr_map = {
            str(k): str(v)
            for k, v in _as_dict(
                s_dict.get("headers_from_env"), f"mcp_servers.{s_name}.headers_from_env"
            ).items()
        }
        url_env = str(s_dict.get("url_env") or "").strip()
        url_val = str(s_dict.get("url") or (env.get(url_env, "") if url_env else "") or "").strip()
        mcp_servers[str(s_name)] = MCPServerConfig(
            name=str(s_name),
            enabled=bool(s_dict.get("enabled", False)),
            transport=str(s_dict.get("transport") or "stdio").strip().lower(),
            command=str(s_dict.get("command") or "").strip(),
            args=[str(a) for a in (s_dict.get("args") or [])],
            url=url_val,
            env_from_env=env_map,
            headers_from_env=hdr_map,
            include_tools=_as_str_list(s_dict.get("include_tools")),
            approval_required_tools=_as_str_list(s_dict.get("approval_required_tools")),
            timeout_seconds=float(s_dict.get("timeout_seconds", 60.0)),
        )

    profiles_raw = _as_dict(raw.get("profiles"), "profiles")
    profiles: Dict[str, ProfileConfig] = {}
    for p_name, p_val in profiles_raw.items():
        p_dict = _as_dict(p_val, f"profiles.{p_name}")
        ws_dict = _as_dict(p_dict.get("workspace"), f"profiles.{p_name}.workspace")
        ws_cfg = WorkspaceConfig(
            enabled=bool(ws_dict.get("enabled", False)),
            scope=str(ws_dict.get("scope") or p_name).strip(),
            allow_script_exec=bool(ws_dict.get("allow_script_exec", False)),
            script_timeout_seconds=min(180, max(1, int(ws_dict.get("script_timeout_seconds", 60)))),
            max_output_bytes=max(1024, int(ws_dict.get("max_output_bytes", 32_768))),
        )
        sum_model = str(p_dict.get("summary_model") or "").strip() or None
        raw_builtins = p_dict.get("builtin_tools")
        if raw_builtins is None:
            default_builtins = (
                DEFAULT_WORK_BUILTIN_TOOLS
                if str(p_name) == "work"
                else DEFAULT_CASUAL_BUILTIN_TOOLS
            )
            eff_builtins = list(default_builtins)
        else:
            eff_builtins = _as_str_list(raw_builtins)
        default_max_iters = 4 if str(p_name) == "casual" else 15
        backend = str(p_dict.get("backend") or "builtin").strip().lower()
        cli_agent = str(p_dict.get("cli_agent") or "").strip()
        profiles[str(p_name)] = ProfileConfig(
            name=str(p_name),
            model=str(p_dict.get("model") or "").strip(),
            summary_model=sum_model,
            builtin_tools=eff_builtins,
            mcp_servers=_as_str_list(p_dict.get("mcp_servers")),
            approval_required_tools=_as_str_list(p_dict.get("approval_required_tools")),
            workspace=ws_cfg,
            system_prompt_extra=str(p_dict.get("system_prompt_extra") or "").strip(),
            max_tool_iterations=max(1, int(p_dict.get("max_tool_iterations", default_max_iters))),
            compress_trigger_tokens=max(2000, int(p_dict.get("compress_trigger_tokens", 80_000))),
            backend=backend,
            cli_agent=cli_agent,
        )

    groups_raw = _as_dict(raw.get("groups"), "groups")
    groups: Dict[str, GroupBindingConfig] = {}
    for gid, g_val in groups_raw.items():
        if isinstance(g_val, str):
            groups[str(gid)] = GroupBindingConfig(group_id=str(gid), profile=g_val.strip())
        else:
            g_dict = _as_dict(g_val, f"groups.{gid}")
            groups[str(gid)] = GroupBindingConfig(
                group_id=str(gid),
                profile=str(g_dict.get("profile") or raw.get("default_profile") or "casual").strip(),
                name=str(g_dict.get("name") or "").strip(),
                system_prompt_extra=str(g_dict.get("system_prompt_extra") or "").strip(),
            )

    ws_search_raw = _as_dict(raw.get("web_search"), "web_search")
    ws_provider = str(ws_search_raw.get("provider") or "auto").strip().lower()
    ws_b_env = str(
        ws_search_raw.get("base_url_env")
        or ws_search_raw.get("searxng_url_env")
        or "SEARXNG_URL"
    ).strip()
    ws_k_env = str(ws_search_raw.get("api_key_env") or "").strip()
    ws_base_url = str(
        ws_search_raw.get("base_url")
        or ws_search_raw.get("searxng_url")
        or (env.get(ws_b_env, "") if ws_b_env else "")
        or env.get("SEARXNG_URL", "")
        or ""
    ).strip()
    ws_api_key = str(
        ws_search_raw.get("api_key")
        or (env.get(ws_k_env, "") if ws_k_env else "")
        or ""
    ).strip()

    tavily_env = str(ws_search_raw.get("tavily_api_key_env") or "TAVILY_API_KEY").strip()
    bocha_env = str(ws_search_raw.get("bocha_api_key_env") or "BOCHA_API_KEY").strip()
    brave_env = str(ws_search_raw.get("brave_api_key_env") or "BRAVE_API_KEY").strip()
    jina_env = str(ws_search_raw.get("jina_api_key_env") or "JINA_API_KEY").strip()

    web_search = WebSearchConfig(
        provider=ws_provider,
        cache_ttl_seconds=max(0.0, float(ws_search_raw.get("cache_ttl_seconds", 300.0))),
        fallback_to_keyless=bool(ws_search_raw.get("fallback_to_keyless", True)),
        jina_fallback=bool(ws_search_raw.get("jina_fallback", False)),
        base_url_env=ws_b_env,
        api_key_env=ws_k_env,
        base_url=ws_base_url,
        api_key=ws_api_key,
        tavily_api_key=str(
            ws_search_raw.get("tavily_api_key")
            or env.get(tavily_env, "")
            or (ws_api_key if ws_provider == "tavily" else "")
            or ""
        ).strip(),
        bocha_api_key=str(
            ws_search_raw.get("bocha_api_key")
            or env.get(bocha_env, "")
            or (ws_api_key if ws_provider == "bocha" else "")
            or ""
        ).strip(),
        brave_api_key=str(
            ws_search_raw.get("brave_api_key")
            or env.get(brave_env, "")
            or (ws_api_key if ws_provider == "brave" else "")
            or ""
        ).strip(),
        searxng_url=str(
            ws_search_raw.get("searxng_url")
            or ws_base_url
            or ""
        ).strip(),
        jina_api_key=str(
            ws_search_raw.get("jina_api_key")
            or env.get(jina_env, "")
            or ""
        ).strip(),
    )

    sec_raw = _as_dict(raw.get("security"), "security")
    security = SecurityConfig(
        blocked_bypass_markers=_as_str_list(sec_raw.get("blocked_bypass_markers")),
    )

    cb_raw = _as_dict(raw.get("cli_bridge"), "cli_bridge")
    cb_base_env = str(cb_raw.get("base_url_env") or "CLI_BRIDGE_BASE_URL").strip()
    cb_sec_env = str(cb_raw.get("secret_env") or "CLI_BRIDGE_SECRET").strip()
    raw_cb_url = str(cb_raw.get("base_url") or "").strip()
    env_cb_url = str(env.get(cb_base_env, "") if cb_base_env else "").strip()
    if raw_cb_url and (raw_cb_url != "http://127.0.0.1:18766" and "base_url_env" not in cb_raw):
        eff_cb_url = raw_cb_url
    else:
        eff_cb_url = env_cb_url or raw_cb_url or "http://127.0.0.1:18766"
    cli_bridge = CLIBridgeConfig(
        base_url_env=cb_base_env,
        base_url=eff_cb_url.rstrip("/"),
        secret_env=cb_sec_env,
        secret=str(
            cb_raw.get("secret")
            or (env.get(cb_sec_env, "") if cb_sec_env else "")
            or ""
        ).strip(),
        timeout_seconds=float(cb_raw.get("timeout_seconds", 240.0)),
    )

    cli_agents_raw = _as_dict(raw.get("cli_agents"), "cli_agents")
    cli_agents: Dict[str, CLIAgentConfig] = {}
    for a_name, a_val in cli_agents_raw.items():
        a_dict = _as_dict(a_val, f"cli_agents.{a_name}")
        cli_agents[str(a_name)] = _parse_cli_agent_dict(
            str(a_name),
            a_dict,
            anchor=anchor,
            env=env,
            default_mode="remote_bridge",
            is_bridge_server=False,
        )

    extensions_dict: Dict[str, Any] = dict(_as_dict(raw.get("extensions"), "extensions"))
    for ext in get_extensions():
        if ext.parse_bot_extension_config is not None:
            parsed_ext = ext.parse_bot_extension_config(raw, env, anchor)
            if parsed_ext:
                extensions_dict.update(parsed_ext)

    cfg = BotConfig(
        data_dir=data_dir,
        skills_dir=skills_dir,
        qq=qq_cfg,
        models=models,
        mcp_servers=mcp_servers,
        profiles=profiles,
        default_profile=str(raw.get("default_profile") or "casual").strip(),
        groups=groups,
        approval_ttl_seconds=max(30, int(raw.get("approval_ttl_seconds", 300))),
        web_search=web_search,
        security=security,
        cli_bridge=cli_bridge,
        cli_agents=cli_agents,
        extensions=extensions_dict,
        unknown_keys=unknown_keys,
        skills_dir_source=skills_dir_source,
        timezone=timezone_val,
    )
    errs = cfg.validate(require_secrets=False, reject_unknown_keys=strict_keys)
    if errs:
        raise ConfigError("Configuration validation failed:\n  - " + "\n  - ".join(errs))
    return cfg


def _parse_cli_agent_dict(
    name: str,
    a_dict: Dict[str, Any],
    *,
    anchor: Path,
    env: Mapping[str, str],
    default_mode: str,
    is_bridge_server: bool,
) -> CLIAgentConfig:
    raw_cwd = str(a_dict.get("cwd") or "").strip()
    if raw_cwd:
        cwd_p = Path(raw_cwd).expanduser()
        resolved_cwd = str((cwd_p if cwd_p.is_absolute() else (anchor / cwd_p)).resolve())
    else:
        resolved_cwd = ""

    proxy_env = str(a_dict.get("proxy_url_env") or "").strip()
    proxy_url = str(
        a_dict.get("proxy_url")
        or (env.get(proxy_env, "") if proxy_env else "")
        or ""
    ).strip()

    raw_mode = str(a_dict.get("mode") or "").strip()
    if is_bridge_server:
        if raw_mode.lower() in SUPPORTED_CLI_AGENT_MODES:
            eff_mode = raw_mode.lower()
            acp_mode = str(a_dict.get("acp_mode") or a_dict.get("session_mode") or "").strip()
        else:
            eff_mode = "local_acp"
            acp_mode = str(a_dict.get("acp_mode") or a_dict.get("session_mode") or raw_mode).strip()
    else:
        eff_mode = (raw_mode or default_mode).lower()
        acp_mode = str(a_dict.get("acp_mode") or a_dict.get("session_mode") or "").strip()

    cfg_opts_raw = _as_dict(a_dict.get("config_options"), f"agents.{name}.config_options")
    env_raw = {
        str(k): str(v)
        for k, v in _as_dict(a_dict.get("env"), f"agents.{name}.env").items()
        if v is not None
    }
    env_from_raw = {
        str(k): str(v)
        for k, v in _as_dict(a_dict.get("env_from_env"), f"agents.{name}.env_from_env").items()
        if v is not None
    }
    raw_mcps = a_dict.get("mcp_servers")
    if raw_mcps is None:
        mcp_list: List[Dict[str, Any]] = []
    elif isinstance(raw_mcps, list):
        mcp_list = [_as_dict(x, f"agents.{name}.mcp_servers[]") for x in raw_mcps]
    else:
        raise ConfigError(f"Expected list for agents.{name}.mcp_servers, got {type(raw_mcps).__name__}")

    raw_args = a_dict.get("args")
    if raw_args is None:
        args_list: List[str] = []
    elif isinstance(raw_args, list):
        args_list = [str(x) for x in raw_args]
    else:
        raise ConfigError(f"Expected list for agents.{name}.args, got {type(raw_args).__name__}")

    qq_mcp_raw = _as_dict(a_dict.get("qq_mcp"), f"agents.{name}.qq_mcp")
    qq_mcp_enabled = bool(qq_mcp_raw.get("enabled", False))
    raw_mcp_data = str(qq_mcp_raw.get("data_dir") or "").strip()
    if raw_mcp_data:
        md_p = Path(raw_mcp_data).expanduser()
        resolved_mcp_data = str((md_p if md_p.is_absolute() else (anchor / md_p)).resolve())
    else:
        resolved_mcp_data = ""
    raw_mcp_skills = str(qq_mcp_raw.get("skills_dir") or "").strip()
    if raw_mcp_skills:
        resolved_mcp_skills_path, _ = resolve_skills_dir_with_fallback(raw_mcp_skills, anchor=anchor)
        resolved_mcp_skills = str(resolved_mcp_skills_path)
    else:
        resolved_mcp_skills = ""
    qq_mcp_profile = str(qq_mcp_raw.get("profile") or "").strip()
    qq_mcp_tools = _as_str_list(qq_mcp_raw.get("tools"))

    qq_mcp_ext_dict: Dict[str, Any] = dict(
        _as_dict(qq_mcp_raw.get("extensions"), f"agents.{name}.qq_mcp.extensions")
    )
    for ext in get_extensions():
        if ext.parse_qq_mcp_extension_config is not None:
            parsed_mcp_ext = ext.parse_qq_mcp_extension_config(qq_mcp_raw, env, anchor)
            if parsed_mcp_ext:
                qq_mcp_ext_dict.update(parsed_mcp_ext)

    return CLIAgentConfig(
        name=name,
        mode=eff_mode,
        remote_agent=str(a_dict.get("remote_agent") or name).strip(),
        protocol=str(a_dict.get("protocol") or "acp").strip().lower(),
        command=str(a_dict.get("command") or "").strip(),
        args=args_list,
        cwd=resolved_cwd,
        create_cwd=bool(a_dict.get("create_cwd", True)),
        proxy_url=proxy_url,
        no_proxy=str(a_dict.get("no_proxy", "127.0.0.1,localhost") or "").strip(),
        auth_method=str(a_dict.get("auth_method") or "").strip(),
        config_options=dict(cfg_opts_raw),
        acp_mode=acp_mode,
        permission_policy=str(a_dict.get("permission_policy") or "readonly").strip().lower(),
        resume_sessions=bool(a_dict.get("resume_sessions", True)),
        idle_timeout_seconds=float(a_dict.get("idle_timeout_seconds", 900.0)),
        turn_timeout_seconds=float(a_dict.get("turn_timeout_seconds", 120.0)),
        send_images=bool(a_dict.get("send_images", True)),
        max_images=max(0, int(a_dict.get("max_images", 4))),
        max_total_image_bytes=max(0, int(a_dict.get("max_total_image_bytes", 10 * 1024 * 1024))),
        send_files=bool(a_dict.get("send_files", True)),
        max_files=max(0, int(a_dict.get("max_files", 3))),
        max_total_file_bytes=max(0, int(a_dict.get("max_total_file_bytes", 20 * 1024 * 1024))),
        attachment_ttl_hours=max(0.05, float(a_dict.get("attachment_ttl_hours", 6.0))),
        qq_mcp_enabled=qq_mcp_enabled,
        qq_mcp_data_dir=resolved_mcp_data,
        qq_mcp_skills_dir=resolved_mcp_skills,
        qq_mcp_profile=qq_mcp_profile,
        qq_mcp_tools=qq_mcp_tools,
        qq_mcp_extensions=qq_mcp_ext_dict,
        env=env_raw,
        env_from_env=env_from_raw,
        mcp_servers=mcp_list,
    )


def load_cli_bridge_config_from_dict(
    raw: Dict[str, Any],
    *,
    base_dir: Optional[Path] = None,
    environ: Optional[Mapping[str, str]] = None,
    require_secrets: bool = False,
    strict_keys: bool = False,
) -> CLIBridgeServerConfig:
    if not isinstance(raw, dict):
        raise ConfigError("Top-level CLI bridge configuration must be a mapping")
    env = os.environ if environ is None else environ
    anchor = (base_dir or Path.cwd()).resolve()

    unknown_keys = tuple(detect_unknown_cli_bridge_config_keys(raw))
    if unknown_keys and not strict_keys:
        logger.warning(
            "Unknown or misspelled CLI bridge configuration keys detected: %s",
            ", ".join(unknown_keys),
        )

    srv_raw = _as_dict(raw.get("server"), "server")
    sec_env = str(srv_raw.get("secret_env") or "CLI_BRIDGE_SECRET").strip()
    secret = str(
        srv_raw.get("secret")
        or (env.get(sec_env, "") if sec_env else "")
        or ""
    ).strip()

    raw_state = str(srv_raw.get("state_file") or "").strip()
    if raw_state:
        sp = Path(raw_state).expanduser()
        state_file: Optional[Path] = (sp if sp.is_absolute() else (anchor / sp)).resolve()
    else:
        state_file = None

    agents_raw = _as_dict(raw.get("agents"), "agents")
    agents: Dict[str, CLIAgentConfig] = {}
    for a_name, a_val in agents_raw.items():
        a_dict = _as_dict(a_val, f"agents.{a_name}")
        agents[str(a_name)] = _parse_cli_agent_dict(
            str(a_name),
            a_dict,
            anchor=anchor,
            env=env,
            default_mode="local_acp",
            is_bridge_server=True,
        )

    extensions_dict: Dict[str, Any] = dict(_as_dict(raw.get("extensions"), "extensions"))

    cfg = CLIBridgeServerConfig(
        host=str(srv_raw.get("host") or "127.0.0.1").strip(),
        port=int(srv_raw.get("port", 18766)),
        secret_env=sec_env,
        secret=secret,
        state_file=state_file,
        max_concurrent_processes=int(srv_raw.get("max_concurrent_processes", 2)),
        acquire_timeout_seconds=float(srv_raw.get("acquire_timeout_seconds", 30.0)),
        agents=agents,
        extensions=extensions_dict,
        unknown_keys=unknown_keys,
    )
    errs = cfg.validate(require_secrets=require_secrets, reject_unknown_keys=strict_keys)
    if errs:
        raise ConfigError("CLI bridge configuration validation failed:\n  - " + "\n  - ".join(errs))
    return cfg


def load_cli_bridge_config(
    config_path: str | Path,
    *,
    dotenv_path: Optional[str | Path] = None,
    environ: Optional[Mapping[str, str]] = None,
    require_secrets: bool = False,
    strict_keys: bool = False,
) -> CLIBridgeServerConfig:
    path = Path(config_path).expanduser().resolve()
    if not path.is_file():
        raise ConfigError(f"CLI bridge configuration file not found: {path}")
    if dotenv_path is not None:
        load_dotenv_file(dotenv_path)
    elif environ is None and (path.parent / ".env").is_file():
        load_dotenv_file(path.parent / ".env")

    raw = parse_yaml_text(path.read_text(encoding="utf-8"))
    return load_cli_bridge_config_from_dict(
        raw,
        base_dir=path.parent,
        environ=environ,
        require_secrets=require_secrets,
        strict_keys=strict_keys,
    )


def load_config(
    config_path: str | Path,
    *,
    dotenv_path: Optional[str | Path] = None,
    environ: Optional[Mapping[str, str]] = None,
    strict_keys: bool = False,
) -> BotConfig:
    path = Path(config_path).expanduser().resolve()
    if not path.is_file():
        raise ConfigError(f"Configuration file not found: {path}")
    if dotenv_path is not None:
        load_dotenv_file(dotenv_path)
    elif environ is None and (path.parent / ".env").is_file():
        load_dotenv_file(path.parent / ".env")

    raw = parse_yaml_text(path.read_text(encoding="utf-8"))
    return load_config_from_dict(
        raw,
        base_dir=path.parent,
        environ=environ,
        strict_keys=strict_keys,
    )
