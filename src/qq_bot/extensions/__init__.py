"""轻量运行时扩展注册表（Extensions API）。

用于在不污染核心模块的前提下按需挂载可选扩展能力（自定义配置节点、内置工具、斜杠命令、
`qq-mcp` 扩展工具及额外 CLI 子命令）。`qq_bot/extensions/*_ext.py` 模块仅在文件存在时自动发现加载。
"""

from __future__ import annotations

import importlib
import logging
import pkgutil
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RuntimeExtension:
    """单个可选运行时扩展声明。"""

    name: str
    top_level_config_keys: FrozenSet[str] = frozenset()
    qq_mcp_config_keys: FrozenSet[str] = frozenset()
    forbidden_subprocess_env_keys: FrozenSet[str] = frozenset()
    parse_bot_extension_config: Optional[
        Callable[[Mapping[str, Any], Mapping[str, str], Path], Dict[str, Any]]
    ] = None
    parse_qq_mcp_extension_config: Optional[
        Callable[[Mapping[str, Any], Mapping[str, str], Path], Dict[str, Any]]
    ] = None
    extract_secret_values: Optional[Callable[[Any], List[str]]] = None
    setup_orchestrator: Optional[Callable[[Any], None]] = None
    adjust_profile_tools: Optional[Callable[[Any, Any, List[str]], List[str]]] = None
    slash_commands: FrozenSet[str] = frozenset()
    async_slash_commands: FrozenSet[str] = frozenset()
    format_help_section: Optional[Callable[[Any, Any], str]] = None
    handle_slash_command: Optional[Callable[..., Any]] = None
    handle_async_slash_command: Optional[Callable[..., Awaitable[Any]]] = None
    qq_mcp_supported_tools: FrozenSet[str] = frozenset()
    qq_mcp_default_casual_tools: Tuple[str, ...] = ()
    register_qq_mcp_cli_args: Optional[Callable[[Any], None]] = None
    prepare_qq_mcp_spawn: Optional[
        Callable[[Any, List[str], List[Dict[str, str]]], None]
    ] = None
    setup_qq_mcp_tools: Optional[
        Callable[[Any, Mapping[str, Any]], Tuple[Dict[str, Any], List[str]]]
    ] = None
    register_cli_subcommands: Optional[Callable[[Any, Path], None]] = None


_EXTENSIONS: Dict[str, RuntimeExtension] = {}
_DISCOVERED = False


def register_extension(ext: RuntimeExtension) -> None:
    """注册一个运行时扩展（同名覆盖以支持测试重注册）。"""
    _EXTENSIONS[ext.name] = ext


def ensure_extensions_loaded() -> List[RuntimeExtension]:
    """自动发现并导入当前包下所有 `*_ext.py` 可选扩展模块。"""
    global _DISCOVERED
    if not _DISCOVERED:
        _DISCOVERED = True
        pkg_dir = Path(__file__).resolve().parent
        for mod_info in sorted(pkgutil.iter_modules([str(pkg_dir)]), key=lambda m: m.name):
            if not mod_info.name.endswith("_ext"):
                continue
            full_name = f"{__name__}.{mod_info.name}"
            try:
                importlib.import_module(full_name)
            except Exception as exc:
                logger.warning(
                    "Optional extension %s skipped (%s: %s)",
                    full_name,
                    type(exc).__name__,
                    exc,
                )
    return list(_EXTENSIONS.values())


def get_extensions() -> List[RuntimeExtension]:
    return ensure_extensions_loaded()


def registered_top_level_config_keys() -> FrozenSet[str]:
    keys: set[str] = set()
    for ext in ensure_extensions_loaded():
        keys.update(ext.top_level_config_keys)
    return frozenset(keys)


def registered_qq_mcp_config_keys() -> FrozenSet[str]:
    keys: set[str] = set()
    for ext in ensure_extensions_loaded():
        keys.update(ext.qq_mcp_config_keys)
    return frozenset(keys)


def registered_forbidden_subprocess_env_keys() -> FrozenSet[str]:
    keys: set[str] = set()
    for ext in ensure_extensions_loaded():
        keys.update(ext.forbidden_subprocess_env_keys)
    return frozenset(keys)
