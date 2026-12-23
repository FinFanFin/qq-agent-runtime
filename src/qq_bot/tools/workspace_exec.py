"""工作区路径沙盒文件读写与零密钥白名单子进程脚本执行（workspace_exec）。"""

from __future__ import annotations

import asyncio
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from qq_bot.config import BotConfig
from qq_bot.types import TurnContext

from .registry import ToolDefinition, json_tool_result

# 子进程环境变量硬白名单（彻底阻断宿主进程 API Key / AppSecret / MCP Token 泄漏）
STRICT_ENV_WHITELIST = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "TMPDIR",
    "PYTHONUTF8",
    "UV_CACHE_DIR",
)

DEFAULT_FORBIDDEN_SCRIPT_MARKERS = (
    "qq_client_secret",
    "qq_app_id",
    "llm_api_key",
    "cli_bridge_secret",
    "/proc/self/environ",
    "/proc/1/environ",
)

MAX_SCRIPT_TIMEOUT_SECONDS = 180
DEFAULT_SCRIPT_TIMEOUT_SECONDS = 60


class SandboxViolationError(PermissionError):
    """沙盒越界、未授权写操作或敏感绕过指令拦截异常。"""


def build_sanitized_subprocess_env(
    workspace_root: Path,
    *,
    host_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """从零构造子进程环境变量字典，仅保留硬白名单键，并将 HOME/TMPDIR 锚定到沙盒目录。"""
    src = os.environ if host_env is None else host_env
    clean: Dict[str, str] = {}
    for key in STRICT_ENV_WHITELIST:
        val = src.get(key)
        if val:
            clean[key] = str(val)

    tmp_dir = (workspace_root / ".tmp").resolve()
    tmp_dir.mkdir(parents=True, exist_ok=True)
    clean["HOME"] = str(workspace_root.resolve())
    clean["TMPDIR"] = str(tmp_dir)
    clean["PYTHONUTF8"] = "1"

    # Windows Python C 运行时加载系统 DLL 必需 SystemRoot（不含任何应用密钥）
    if os.name == "nt" and src.get("SystemRoot"):
        clean["SystemRoot"] = str(src["SystemRoot"])
        clean["TEMP"] = str(tmp_dir)
        clean["TMP"] = str(tmp_dir)
    return clean


def scan_script_bypass_markers(
    *texts: Any,
    extra_markers: Sequence[str] = (),
) -> Optional[str]:
    joined = "\n".join(str(t or "") for t in texts).lower()
    for marker in DEFAULT_FORBIDDEN_SCRIPT_MARKERS:
        if marker in joined:
            return marker
    for raw_extra in extra_markers:
        cleaned = str(raw_extra or "").strip().lower()
        if cleaned and cleaned in joined:
            return cleaned
    return None


@dataclass
class WorkspaceSandbox:
    """单个回合绑定的受限文件读写与脚本执行沙盒实例。"""

    allowed_rw_roots: List[Path]
    allowed_ro_roots: List[Path]
    allow_script_exec: bool = False
    script_timeout_seconds: int = DEFAULT_SCRIPT_TIMEOUT_SECONDS
    max_output_bytes: int = 32_768
    extra_forbidden_markers: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        self.allowed_rw_roots = [p.expanduser().resolve() for p in self.allowed_rw_roots]
        self.allowed_ro_roots = [p.expanduser().resolve() for p in self.allowed_ro_roots]
        for rw in self.allowed_rw_roots:
            rw.mkdir(parents=True, exist_ok=True, mode=0o700)

    @property
    def primary_rw_root(self) -> Path:
        if not self.allowed_rw_roots:
            raise SandboxViolationError("No writable workspace root is configured")
        return self.allowed_rw_roots[0]

    def _resolve_for_read(self, raw_path: str) -> Path:
        text = str(raw_path or ".").strip()
        candidate_raw = Path(text).expanduser()
        all_roots = [*self.allowed_rw_roots, *self.allowed_ro_roots]
        if not all_roots:
            raise SandboxViolationError("No workspace roots are configured")
        if not candidate_raw.is_absolute():
            anchor = self.allowed_rw_roots[0] if self.allowed_rw_roots else self.allowed_ro_roots[0]
            candidate = (anchor / candidate_raw).resolve()
        else:
            candidate = candidate_raw.resolve()

        if not any(candidate == root or candidate.is_relative_to(root) for root in all_roots):
            raise SandboxViolationError(
                f"Path {raw_path!r} resolves outside allowed workspace/read-only roots"
            )
        return candidate

    def _resolve_for_write(self, raw_path: str) -> Path:
        text = str(raw_path or "").strip()
        if not text:
            raise SandboxViolationError("Target file path is required for write_file")
        candidate_raw = Path(text).expanduser()
        if not candidate_raw.is_absolute():
            candidate = (self.primary_rw_root / candidate_raw).resolve()
        else:
            candidate = candidate_raw.resolve()

        if not any(candidate != root and candidate.is_relative_to(root) for root in self.allowed_rw_roots):
            raise SandboxViolationError(
                f"Write path {raw_path!r} resolves outside writable workspace roots"
            )
        return candidate

    def read_file(self, path: str, *, max_chars: int = 32_000) -> Dict[str, Any]:
        resolved = self._resolve_for_read(path)
        if not resolved.is_file():
            raise FileNotFoundError(f"File not found: {path}")
        raw_bytes = resolved.read_bytes()
        truncated = len(raw_bytes) > max_chars * 4
        text = raw_bytes[: max_chars * 4].decode("utf-8", errors="replace")
        if len(text) > max_chars:
            text = text[:max_chars]
            truncated = True
        return {
            "action": "read_file",
            "path": str(resolved),
            "size_bytes": len(raw_bytes),
            "truncated": truncated,
            "content": text,
        }

    def write_file(self, path: str, content: str, *, append: bool = False) -> Dict[str, Any]:
        resolved = self._resolve_for_write(path)
        resolved.parent.mkdir(parents=True, exist_ok=True)
        # 二次校验父目录未通过符号链接逃逸
        real_parent = resolved.parent.resolve()
        if not any(
            real_parent == root or real_parent.is_relative_to(root)
            for root in self.allowed_rw_roots
        ):
            raise SandboxViolationError("Parent directory escaped writable workspace via symlink")

        mode = "a" if append else "w"
        with open(resolved, mode, encoding="utf-8", newline="\n") as fp:
            fp.write(str(content or ""))
        return {
            "action": "write_file",
            "path": str(resolved),
            "bytes_written": len(str(content or "").encode("utf-8")),
            "append": append,
        }

    def list_dir(self, path: str = ".") -> Dict[str, Any]:
        resolved = self._resolve_for_read(path)
        if not resolved.is_dir():
            raise NotADirectoryError(f"Directory not found: {path}")
        entries: List[Dict[str, Any]] = []
        for item in sorted(resolved.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))[:200]:
            if item.name == ".tmp":
                continue
            # 隐藏指向沙盒外部的悬空或逃逸符号链接
            try:
                item_real = item.resolve()
                all_roots = [*self.allowed_rw_roots, *self.allowed_ro_roots]
                if not any(item_real == r or item_real.is_relative_to(r) for r in all_roots):
                    continue
            except OSError:
                continue
            entries.append(
                {
                    "name": item.name,
                    "type": "dir" if item.is_dir() else "file",
                    "size_bytes": item.stat().st_size if item.is_file() else None,
                }
            )
        return {
            "action": "list_dir",
            "path": str(resolved),
            "entries": entries,
        }

    async def run_script(
        self,
        *,
        runner: str = "python3",
        code: str = "",
        script_path: str = "",
        args: Optional[Sequence[str]] = None,
        timeout_seconds: Optional[int] = None,
    ) -> Dict[str, Any]:
        if not self.allow_script_exec:
            raise SandboxViolationError("Script execution is disabled for this group profile")

        eff_runner = str(runner or "python3").strip().lower()
        if eff_runner not in ("python3", "python", "bash", "uv"):
            raise SandboxViolationError("runner must be one of: python3, python, bash, uv")

        extra_args = [str(a) for a in (args or [])]
        script_content_for_scan = ""
        resolved_script: Optional[Path] = None
        if script_path:
            resolved_script = self._resolve_for_read(script_path)
            if not resolved_script.is_file():
                raise FileNotFoundError(f"Script file not found: {script_path}")
            script_content_for_scan = resolved_script.read_text(encoding="utf-8", errors="replace")

        marker = scan_script_bypass_markers(
            code,
            script_path,
            script_content_for_scan,
            *extra_args,
            extra_markers=self.extra_forbidden_markers,
        )
        if marker is not None:
            raise SandboxViolationError(
                f"Blocked forbidden direct API or credential marker in script: {marker!r}"
            )

        if not code and resolved_script is None:
            raise ValueError("Either 'code' or 'script_path' is required for run_script")

        cmd: List[str]
        if eff_runner in ("python3", "python"):
            py_bin = shutil.which("python3") if eff_runner == "python3" and os.name != "nt" else None
            py_exe = py_bin or sys.executable
            if resolved_script is not None:
                cmd = [py_exe, str(resolved_script), *extra_args]
            else:
                cmd = [py_exe, "-c", code, *extra_args]
        elif eff_runner == "bash":
            bash_bin = shutil.which("bash")
            if not bash_bin:
                raise RuntimeError("bash executable is not available on this host")
            if resolved_script is not None:
                cmd = [bash_bin, str(resolved_script), *extra_args]
            else:
                cmd = [bash_bin, "-c", code, "workspace_bash", *extra_args]
        else:  # uv
            uv_bin = shutil.which("uv")
            if not uv_bin:
                raise RuntimeError("uv executable is not available on this host")
            if resolved_script is not None:
                cmd = [uv_bin, "run", str(resolved_script), *extra_args]
            else:
                cmd = [uv_bin, "run", "python", "-c", code, *extra_args]

        eff_timeout = min(
            MAX_SCRIPT_TIMEOUT_SECONDS,
            max(1, int(timeout_seconds or self.script_timeout_seconds)),
        )
        cwd = self.primary_rw_root
        clean_env = build_sanitized_subprocess_env(cwd)

        def _exec_sync() -> Dict[str, Any]:
            try:
                completed = subprocess.run(
                    cmd,
                    cwd=str(cwd),
                    env=clean_env,
                    capture_output=True,
                    timeout=float(eff_timeout),
                    check=False,
                )
                out_bytes = completed.stdout or b""
                err_bytes = completed.stderr or b""
                trunc = (len(out_bytes) > self.max_output_bytes) or (
                    len(err_bytes) > self.max_output_bytes
                )
                return {
                    "action": "run_script",
                    "exit_code": int(completed.returncode),
                    "timed_out": False,
                    "truncated": trunc,
                    "stdout": out_bytes[: self.max_output_bytes].decode("utf-8", errors="replace"),
                    "stderr": err_bytes[: self.max_output_bytes].decode("utf-8", errors="replace"),
                }
            except subprocess.TimeoutExpired as exc:
                out_b = exc.stdout if isinstance(exc.stdout, bytes) else b""
                err_b = exc.stderr if isinstance(exc.stderr, bytes) else b""
                return {
                    "action": "run_script",
                    "exit_code": -1,
                    "timed_out": True,
                    "timeout_seconds": eff_timeout,
                    "stdout": out_b[: self.max_output_bytes].decode("utf-8", errors="replace"),
                    "stderr": err_b[: self.max_output_bytes].decode("utf-8", errors="replace"),
                }

        return await asyncio.to_thread(_exec_sync)


def build_workspace_exec_tool(
    config: BotConfig,
    *,
    sandbox_factory: Optional[Callable[[TurnContext], WorkspaceSandbox]] = None,
) -> ToolDefinition:
    def _default_sandbox(ctx: TurnContext) -> WorkspaceSandbox:
        profile = config.profiles[ctx.profile_name]
        if not profile.workspace.enabled:
            raise SandboxViolationError(f"Workspace is disabled for profile {ctx.profile_name!r}")
        ws_dir = config.workspace_dir_for(profile, ctx.group_id)
        ro_roots = [config.media_cache_dir]
        if config.skills_dir.exists():
            ro_roots.append(config.skills_dir)
        if config.user_skills_dir.exists():
            ro_roots.append(config.user_skills_dir)
        return WorkspaceSandbox(
            allowed_rw_roots=[ws_dir],
            allowed_ro_roots=ro_roots,
            allow_script_exec=profile.workspace.allow_script_exec,
            script_timeout_seconds=profile.workspace.script_timeout_seconds,
            max_output_bytes=profile.workspace.max_output_bytes,
            extra_forbidden_markers=config.effective_blocked_bypass_markers(),
        )

    make_sb = sandbox_factory or _default_sandbox

    async def _handler(args: Dict[str, Any], ctx: TurnContext) -> Any:
        action = str(args.get("action") or "").strip().lower()
        try:
            sb = make_sb(ctx)
            if action == "read_file":
                return json_tool_result(
                    sb.read_file(
                        str(args.get("path") or ""),
                        max_chars=int(args.get("max_chars", 32_000) or 32_000),
                    )
                )
            if action == "write_file":
                return json_tool_result(
                    sb.write_file(
                        str(args.get("path") or ""),
                        str(args.get("content") or ""),
                        append=bool(args.get("append", False)),
                    )
                )
            if action == "list_dir":
                return json_tool_result(sb.list_dir(str(args.get("path") or ".")))
            if action == "run_script":
                res = await sb.run_script(
                    runner=str(args.get("runner") or "python3"),
                    code=str(args.get("code") or ""),
                    script_path=str(args.get("script_path") or ""),
                    args=args.get("args") if isinstance(args.get("args"), list) else None,
                    timeout_seconds=(
                        int(args["timeout_seconds"])
                        if args.get("timeout_seconds") is not None
                        else None
                    ),
                )
                return json_tool_result(res, is_error=(res.get("exit_code", 0) != 0))
            return json_tool_result(
                {
                    "error": "invalid_action",
                    "message": "action must be read_file, write_file, list_dir, or run_script",
                },
                is_error=True,
            )
        except SandboxViolationError as exc:
            return json_tool_result({"error": "sandbox_violation", "message": str(exc)}, is_error=True)
        except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
            return json_tool_result({"error": type(exc).__name__, "message": str(exc)}, is_error=True)

    return ToolDefinition(
        name="workspace_exec",
        description=(
            "在当前 Profile 隔离工作区沙盒中读写文件、列目录或执行无密钥隔离脚本（action=read_file|write_file|list_dir|run_script）。"
            "也可通过 read_file 只读读取 qq_media 下载到本地缓存目录的文档文件。"
        ),
        parameters={
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["read_file", "write_file", "list_dir", "run_script"],
                },
                "path": {"type": "string", "description": "相对工作区路径或允许的只读缓存路径"},
                "content": {"type": "string", "description": "write_file 写入内容"},
                "append": {"type": "boolean"},
                "max_chars": {"type": "integer", "minimum": 100, "maximum": 100000},
                "runner": {"type": "string", "enum": ["python3", "python", "bash", "uv"]},
                "code": {"type": "string", "description": "run_script 内联代码"},
                "script_path": {"type": "string", "description": "run_script 脚本文件路径"},
                "args": {"type": "array", "items": {"type": "string"}},
                "timeout_seconds": {"type": "integer", "minimum": 1, "maximum": 180},
            },
            "required": ["action"],
        },
        handler=_handler,
        read_only=False,
    )


def build_readonly_workspace_tool(
    config: BotConfig,
    *,
    sandbox_factory: Optional[Callable[[TurnContext], WorkspaceSandbox]] = None,
) -> ToolDefinition:
    """构建供后台调研子任务使用的纯只读工作区工具（仅开放 read_file 与 list_dir，物理禁用写入与脚本执行）。"""

    def _default_ro_sandbox(ctx: TurnContext) -> WorkspaceSandbox:
        profile = config.profiles[ctx.profile_name]
        if not profile.workspace.enabled:
            raise SandboxViolationError(f"Workspace is disabled for profile {ctx.profile_name!r}")
        ws_dir = config.workspace_dir_for(profile, ctx.group_id)
        ws_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        ro_roots = [ws_dir, config.media_cache_dir]
        if config.skills_dir.exists():
            ro_roots.append(config.skills_dir)
        if config.user_skills_dir.exists():
            ro_roots.append(config.user_skills_dir)
        return WorkspaceSandbox(
            allowed_rw_roots=[],
            allowed_ro_roots=ro_roots,
            allow_script_exec=False,
            max_output_bytes=profile.workspace.max_output_bytes,
        )

    make_sb = sandbox_factory or _default_ro_sandbox

    def _ro_handler(args: Dict[str, Any], ctx: TurnContext) -> Any:
        action = str(args.get("action") or "").strip().lower()
        try:
            if action not in ("read_file", "list_dir"):
                raise SandboxViolationError(
                    "Background subagent workspace tool is strictly read-only (allowed: read_file, list_dir)"
                )
            sb = make_sb(ctx)
            if action == "read_file":
                return json_tool_result(
                    sb.read_file(
                        str(args.get("path") or ""),
                        max_chars=int(args.get("max_chars", 32_000) or 32_000),
                    )
                )
            return json_tool_result(sb.list_dir(str(args.get("path") or ".")))
        except SandboxViolationError as exc:
            return json_tool_result(
                {"error": "sandbox_violation", "message": str(exc)}, is_error=True
            )
        except (FileNotFoundError, NotADirectoryError, ValueError) as exc:
            return json_tool_result(
                {"error": type(exc).__name__, "message": str(exc)}, is_error=True
            )

    return ToolDefinition(
        name="workspace_read",
        description="只读列举或读取当前工作区与媒体缓存中的文本文件（action=read_file|list_dir，无写入或执行权限）。",
        parameters={
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["read_file", "list_dir"]},
                "path": {"type": "string", "description": "相对工作区路径或只读缓存路径"},
                "max_chars": {"type": "integer", "minimum": 100, "maximum": 100000},
            },
            "required": ["action"],
        },
        handler=_ro_handler,
        read_only=True,
    )
