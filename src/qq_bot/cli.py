"""qq-agent-runtime (`qq_bot`) 标准命令行入口（run / cli-bridge / doctor / prune-media / qq-mcp）。"""

from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import logging
import shutil
import signal
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from qq_bot import GROUP_HISTORY_DIR, ensure_group_history_importable

ensure_group_history_importable()

from group_history import GroupMediaStore  # noqa: E402
from qq_bot.backends import CLIBridgeServer, QQBotMCPServer  # noqa: E402
from qq_bot.config import BotConfig, ConfigError, load_cli_bridge_config, load_config  # noqa: E402
from qq_bot.core.orchestrator import GroupChatOrchestrator  # noqa: E402
from qq_bot.extensions import get_extensions  # noqa: E402
from qq_bot.tools.skills_loader import SkillsLoader  # noqa: E402


def _default_base_dir() -> Path:
    """优先使用当前工作目录中的配置文件；在源码布局下回退到项目根目录。"""
    cwd = Path.cwd().resolve()
    pkg_parent = Path(__file__).resolve().parents[2]
    if (pkg_parent / "config.example.yaml").is_file() or (pkg_parent / "pyproject.toml").is_file():
        return pkg_parent
    return cwd


def _default_config_file(filename: str, *, base_dir: Optional[Path] = None) -> str:
    cwd_candidate = (Path.cwd() / filename).resolve()
    if cwd_candidate.is_file():
        return str(cwd_candidate)
    anchor = (base_dir or _default_base_dir()).resolve()
    return str(anchor / filename)


def _dedupe_keep_order(items: List[str]) -> List[str]:
    seen: set[str] = set()
    out: List[str] = []
    for item in items:
        s = str(item or "").strip()
        if s and s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _is_executable_available(command: str) -> bool:
    cmd = str(command or "").strip()
    if not cmd:
        return False
    if shutil.which(cmd) is not None:
        return True
    p = Path(cmd).expanduser()
    return p.is_file()


def evaluate_doctor_report(
    cfg: BotConfig,
    *,
    require_readiness: bool = False,
    pkg_overrides: Optional[Dict[str, bool]] = None,
) -> Dict[str, Any]:
    """评估配置有效性（config_valid）与实际运行就绪状态（ready_to_run）。"""
    optional_pkgs = (
        "yaml",
        "httpx",
        "websockets",
        "cryptography",
        "nacl",
        "openai",
        "anthropic",
        "mcp",
    )
    pkg_status = {
        pkg: (
            bool(pkg_overrides[pkg])
            if (pkg_overrides is not None and pkg in pkg_overrides)
            else (importlib.util.find_spec(pkg) is not None)
        )
        for pkg in optional_pkgs
    }

    config_errors: List[str] = []
    readiness_issues: List[str] = []
    remediation_hints: List[str] = []

    # 1. 未知/拼写错误配置键检查
    if cfg.unknown_keys:
        config_errors.append(
            "Unknown or misspelled configuration keys: " + ", ".join(cfg.unknown_keys)
        )
        remediation_hints.append(
            "Fix or remove misspelled keys in your YAML file (custom plugin fields belong under top-level 'extensions:')."
        )

    # 2. 已填入模板占位符密钥检查（如直接复制 .env.example 未修改）
    placeholder_secret_errors = cfg.detect_placeholder_secrets()
    if placeholder_secret_errors:
        config_errors.extend(placeholder_secret_errors)
        remediation_hints.append(
            "Replace example placeholder values (e.g. 'your_qq_bot_app_id_here', 'your_llm_api_key_here') in .env with real credentials."
        )

    # 3. skills_dir 目录存在性检查
    skills_dir_exists = cfg.skills_dir.is_dir()
    if not skills_dir_exists:
        config_errors.append(f"Configured skills_dir does not exist: {cfg.skills_dir}")
        remediation_hints.append(
            f"Create {cfg.skills_dir} or omit 'skills_dir' so it automatically falls back to bundled skills."
        )

    # 4. local_acp CLI 可执行文件检查
    missing_cli_binaries: Dict[str, str] = {}
    for a_name, a_cfg in cfg.cli_agents.items():
        if a_cfg.mode == "local_acp" and not _is_executable_available(a_cfg.command):
            missing_cli_binaries[a_name] = a_cfg.command
            config_errors.append(
                f"cli_agents.{a_name}: local_acp executable not found on PATH or disk: {a_cfg.command!r}"
            )
            remediation_hints.append(
                f"Install CLI binary {a_cfg.command!r} or configure its full path in cli_agents.{a_name}.command."
            )

    # 5. 运行期必需依赖包检查（按 qq.transport 精准区分 WebSocket vs Webhook 依赖）
    missing_required_packages: List[str] = []
    if cfg.qq.transport == "webhook":
        if not (pkg_status.get("cryptography", False) or pkg_status.get("nacl", False)):
            missing_required_packages.append("cryptography")
            readiness_issues.append(
                "Missing required runtime package 'cryptography' (or 'PyNaCl') for Official QQ Webhook Ed25519 signing/verification"
            )
            remediation_hints.append(
                "Install Webhook dependencies: pip install 'cryptography>=42.0.0' (or pip install 'qq-agent-runtime[webhook]')."
            )
    else:
        if not pkg_status.get("websockets", False):
            missing_required_packages.append("websockets")
            readiness_issues.append(
                "Missing required runtime package 'websockets' (required for Official QQ WebSocket gateway)"
            )
            remediation_hints.append(
                "Install runtime dependencies: pip install -r requirements.txt (or pip install 'websockets>=12.0')."
            )

    # 6. 环境变量密钥就绪检查
    secret_errors = cfg.validate(require_secrets=True)
    for err in secret_errors:
        if err not in config_errors and err not in readiness_issues:
            readiness_issues.append(err)
    if secret_errors and not placeholder_secret_errors:
        remediation_hints.append(
            "Copy .env.example to .env and provide QQ_APP_ID, QQ_CLIENT_SECRET, and your model API key (or CLI_BRIDGE_SECRET)."
        )

    # 7. 有效接收对象检查（防止 allowlist 全空/全是占位符且私聊关闭导致静默丢弃全部消息）
    recipients_ready = cfg.has_effective_recipients()
    if not recipients_ready:
        readiness_issues.append(
            "No effective recipients configured: qq.group_policy='allowlist' has no non-placeholder groups and qq.dm_policy does not allow any real users"
        )
        remediation_hints.append(
            "Configure real group OpenIDs in 'groups' / 'qq.allowed_groups' (replace GROUP_OPENID_PLACEHOLDER_*), set qq.group_policy='open' temporarily to obtain your first OpenID, or enable 'qq.dm_policy'."
        )

    skills = (
        SkillsLoader(cfg.skills_dir, user_skills_dir=cfg.user_skills_dir).scan()
        if skills_dir_exists
        else {}
    )

    config_valid = len(config_errors) == 0
    all_readiness_blockers = _dedupe_keep_order([*config_errors, *readiness_issues])
    ready_to_run = len(all_readiness_blockers) == 0
    effective_errors = all_readiness_blockers if require_readiness else list(config_errors)
    ok = ready_to_run if require_readiness else config_valid

    return {
        "ok": ok,
        "config_valid": config_valid,
        "ready_to_run": ready_to_run,
        "group_history_source": str(GROUP_HISTORY_DIR),
        "data_dir": str(cfg.data_dir),
        "skills_dir": str(cfg.skills_dir),
        "skills_dir_source": cfg.skills_dir_source,
        "skills_dir_exists": skills_dir_exists,
        "user_skills_dir": str(cfg.user_skills_dir),
        "discovered_skills": sorted(skills.keys()),
        "web_search_provider": cfg.web_search.provider,
        "models": {
            k: {"driver": v.driver, "model": v.model, "api_key_present": bool(v.api_key)}
            for k, v in cfg.models.items()
        },
        "cli_bridge": {
            "base_url": cfg.cli_bridge.base_url,
            "secret_env": cfg.cli_bridge.secret_env,
            "secret_present": bool(cfg.cli_bridge.secret),
            "timeout_seconds": cfg.cli_bridge.timeout_seconds,
        },
        "cli_agents": {
            k: {
                "mode": v.mode,
                "remote_agent": v.remote_agent or k,
                "permission_policy": v.permission_policy,
                "command": v.command,
                "executable_found": (
                    _is_executable_available(v.command) if v.mode == "local_acp" else None
                ),
            }
            for k, v in cfg.cli_agents.items()
        },
        "profiles": sorted(cfg.profiles.keys()),
        "profile_backends": {
            k: {"backend": p.backend, "cli_agent": p.cli_agent, "model": p.model}
            for k, p in cfg.profiles.items()
        },
        "default_profile": cfg.default_profile,
        "enabled_mcp_servers": [k for k, s in cfg.mcp_servers.items() if s.enabled],
        "qq_transport": cfg.qq.transport,
        "qq_webhook": {
            "host": cfg.qq.webhook.host,
            "port": cfg.qq.webhook.port,
            "path": cfg.qq.webhook.path,
            "verify_signature": cfg.qq.webhook.verify_signature,
        },
        "timezone": cfg.timezone or "local",
        "qq_credentials_present": bool(cfg.qq.app_id and cfg.qq.client_secret),
        "has_effective_recipients": recipients_ready,
        "unknown_keys": list(cfg.unknown_keys),
        "missing_required_packages": missing_required_packages,
        "missing_cli_binaries": missing_cli_binaries,
        "optional_packages": pkg_status,
        "config_errors": config_errors,
        "readiness_issues": all_readiness_blockers,
        "remediation_hints": _dedupe_keep_order(remediation_hints),
        "validation_errors": effective_errors,
    }


def _cmd_doctor(args: argparse.Namespace) -> int:
    require_readiness = bool(args.require_secrets or getattr(args, "ready", False))
    try:
        cfg = load_config(args.config, dotenv_path=args.env_file)
    except ConfigError as exc:
        if args.json:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "config_valid": False,
                        "ready_to_run": False,
                        "validation_errors": [str(exc)],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
        else:
            print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    report = evaluate_doctor_report(cfg, require_readiness=require_readiness)

    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        if not report["ok"]:
            status_tag = "[FAIL]"
            headline = "configuration or readiness check failed"
        elif report["ready_to_run"]:
            status_tag = "[OK]"
            headline = "configuration valid and ready to run"
        else:
            status_tag = "[WARN]"
            headline = "config syntax valid, NOT ready to run (pass --require-secrets to enforce)"

        print(f"{status_tag} qq-agent-runtime doctor: {headline}")
        print(f"  config_valid  : {report['config_valid']}")
        print(f"  ready_to_run  : {report['ready_to_run']}")
        print(f"  group_history : {report['group_history_source']}")
        print(f"  data_dir      : {report['data_dir']}")
        print(
            f"  skills_dir    : {report['skills_dir']} "
            f"(source={report['skills_dir_source']}, exists={report['skills_dir_exists']})"
        )
        print(
            f"  profiles      : {', '.join(report['profiles'])} "
            f"(default={report['default_profile']})"
        )
        models_desc = (
            ", ".join(f"{k}({v['driver']})" for k, v in report["models"].items()) or "(none)"
        )
        print(f"  models        : {models_desc}")
        if report["cli_agents"]:
            cli_desc = ", ".join(
                f"{k}({v['mode']}:{v['permission_policy']})"
                for k, v in report["cli_agents"].items()
            )
            print(f"  cli_agents    : {cli_desc} (bridge={cfg.cli_bridge.base_url})")
        print(f"  skills        : {', '.join(report['discovered_skills']) or '(none)'}")
        print(f"  qq_transport  : {report['qq_transport']}")
        print(
            f"  qq_creds      : "
            f"{'configured' if report['qq_credentials_present'] else 'not set in env'}"
        )
        print(
            f"  recipients    : "
            f"{'ready' if report['has_effective_recipients'] else 'none (allowlist empty/placeholder & DM disabled)'}"
        )

        for err in report["validation_errors"]:
            print(f"  [ERROR] {err}", file=sys.stderr)
        if report["ok"] and not report["ready_to_run"]:
            for issue in report["readiness_issues"]:
                print(f"  [NOT READY] {issue}", file=sys.stderr)
        if report["remediation_hints"] and (not report["ok"] or not report["ready_to_run"]):
            for hint in report["remediation_hints"]:
                print(f"  [HINT] {hint}", file=sys.stderr)

    return 0 if report["ok"] else 1


def _cmd_run(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    try:
        cfg = load_config(args.config, dotenv_path=args.env_file, strict_keys=True)
    except ConfigError as exc:
        logging.error("Configuration check failed: %s", exc)
        return 1

    report = evaluate_doctor_report(cfg, require_readiness=True)
    if not report["ready_to_run"]:
        for e in report["readiness_issues"]:
            logging.error("Readiness check failed: %s", e)
        for hint in report["remediation_hints"]:
            logging.error("Hint: %s", hint)
        return 1

    orchestrator = GroupChatOrchestrator(cfg)

    async def _serve() -> None:
        loop = asyncio.get_running_loop()
        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    loop.add_signal_handler(sig, orchestrator.gateway.stop)
                except NotImplementedError:
                    pass
        try:
            await orchestrator.start()
        finally:
            await orchestrator.shutdown()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_cli_bridge(args: argparse.Namespace) -> int:
    logging.basicConfig(
        level=getattr(logging, str(args.log_level).upper(), logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    try:
        bridge_cfg = load_cli_bridge_config(
            args.config,
            dotenv_path=args.env_file,
            require_secrets=True,
            strict_keys=True,
        )
    except ConfigError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1

    server = CLIBridgeServer(bridge_cfg)

    async def _serve_bridge() -> None:
        loop = asyncio.get_running_loop()
        for sig_name in ("SIGINT", "SIGTERM"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    loop.add_signal_handler(sig, server.request_stop)
                except NotImplementedError:
                    pass
        try:
            await server.serve_forever()
        finally:
            await server.stop()

    try:
        asyncio.run(_serve_bridge())
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_qq_mcp(args: argparse.Namespace) -> int:
    # MCP stdio 协议严格要求 stdout 仅输出 JSON-RPC，所有日志定向到 stderr
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.WARNING,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    tools_list = [t.strip() for t in str(args.tools or "").split(",") if t.strip()]
    core_arg_names = {
        "command",
        "func",
        "data_dir",
        "skills_dir",
        "staging_dir",
        "agent_cwd",
        "group_id",
        "profile",
        "turn_context_file",
        "tools",
        "platform",
    }
    ext_opts = {
        k: v for k, v in vars(args).items() if k not in core_arg_names and v is not None
    }
    server = QQBotMCPServer(
        data_dir=args.data_dir,
        skills_dir=args.skills_dir,
        staging_dir=args.staging_dir,
        agent_cwd=args.agent_cwd or None,
        group_id=args.group_id,
        profile_name=args.profile,
        allowed_tools=tools_list,
        turn_context_file=args.turn_context_file,
        platform=args.platform,
        extension_options=ext_opts,
    )
    try:
        asyncio.run(server.serve_stdio())
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_prune_media(args: argparse.Namespace) -> int:
    cfg = load_config(args.config, dotenv_path=args.env_file)
    store = GroupMediaStore(
        cfg.history_db_path,
        cfg.media_cache_dir,
        cache_ttl_hours=cfg.qq.history.media_cache_retention_hours,
    )
    cleaned = store.cleanup_expired()
    print(
        json.dumps(
            {
                "cleaned_expired_attachments": cleaned,
                "cache_dir": str(cfg.media_cache_dir),
            }
        )
    )
    return 0


def build_parser(*, base_dir: Optional[Path] = None) -> argparse.ArgumentParser:
    eff_base = (base_dir or _default_base_dir()).resolve()
    parser = argparse.ArgumentParser(
        prog="qq-agent-runtime",
        description="官方 QQ Bot API v2 高扩展多 Profile 群聊与私聊 Agent Runtime",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="启动 QQ 官方网关（WebSocket 或 Webhook）与群聊 Agent 服务")
    p_run.add_argument(
        "--config",
        default=_default_config_file("config.yaml", base_dir=eff_base),
        help="YAML 配置文件路径",
    )
    p_run.add_argument("--env-file", default=None, help="可选 .env 文件路径")
    p_run.add_argument("--log-level", default="INFO", help="日志级别 (DEBUG/INFO/WARNING/ERROR)")
    p_run.set_defaults(func=_cmd_run)

    p_bridge = sub.add_parser("cli-bridge", help="启动宿主机轻量 CLI Agent (ACP) 进程池 HTTP 桥接守护服务")
    p_bridge.add_argument(
        "--config",
        default=_default_config_file("cli-bridge.yaml", base_dir=eff_base),
        help="宿主机 cli-bridge YAML 配置文件路径",
    )
    p_bridge.add_argument("--env-file", default=None, help="可选 .env 文件路径（读取 CLI_BRIDGE_SECRET 等）")
    p_bridge.add_argument("--log-level", default="INFO", help="日志级别 (DEBUG/INFO/WARNING/ERROR)")
    p_bridge.set_defaults(func=_cmd_cli_bridge)

    p_doc = sub.add_parser("doctor", help="校验配置文件语法、未知键、技能目录、运行时依赖包与运行就绪状态")
    p_doc.add_argument(
        "--config",
        default=_default_config_file("config.example.yaml", base_dir=eff_base),
        help="YAML 配置文件路径",
    )
    p_doc.add_argument("--env-file", default=None, help="可选 .env 文件路径")
    p_doc.add_argument(
        "--require-secrets",
        action="store_true",
        help="严格检查运行就绪状态（密钥非空非占位符、按传输模式检查 websockets 或 cryptography、有效接收群/用户等）",
    )
    p_doc.add_argument(
        "--ready",
        action="store_true",
        help="同 --require-secrets：要求具备完整实际运行条件，否则返回非零退出码",
    )
    p_doc.add_argument("--json", action="store_true", help="输出 JSON 诊断报告")
    p_doc.set_defaults(func=_cmd_doctor)

    for ext in get_extensions():
        if ext.register_cli_subcommands is not None:
            ext.register_cli_subcommands(sub, eff_base)

    p_prune = sub.add_parser("prune-media", help="清理超过 TTL 的本地媒体缓存文件")
    p_prune.add_argument(
        "--config",
        default=_default_config_file("config.yaml", base_dir=eff_base),
        help="YAML 配置文件路径",
    )
    p_prune.add_argument("--env-file", default=None, help="可选 .env 文件路径")
    p_prune.set_defaults(func=_cmd_prune_media)

    p_mcp = sub.add_parser("qq-mcp", help="启动按群隔离的内置 QQ 工具 MCP stdio 服务（由 cli-bridge 自动拉起）")
    p_mcp.add_argument("--data-dir", required=True, help="机器人数据目录路径")
    p_mcp.add_argument("--skills-dir", required=True, help="内置技能目录路径")
    p_mcp.add_argument("--staging-dir", required=True, help="文档附件只读暂存目录路径")
    p_mcp.add_argument("--agent-cwd", default="", help="CLI Agent 工作目录路径")
    p_mcp.add_argument("--group-id", required=True, help="物理锁定的群/会话 ID")
    p_mcp.add_argument("--profile", default="casual", help="物理锁定的 Profile 名称")
    p_mcp.add_argument("--turn-context-file", required=True, help="当前回合冻结上下文 JSON 文件路径")
    p_mcp.add_argument("--tools", default="", help="逗号分隔的允许工具白名单")
    p_mcp.add_argument("--platform", default="qqbot", help="平台标识")
    for ext in get_extensions():
        if ext.register_qq_mcp_cli_args is not None:
            ext.register_qq_mcp_cli_args(p_mcp)
    p_mcp.set_defaults(func=_cmd_qq_mcp)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
