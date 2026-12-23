"""标准 MCP Client 桥接层（stdio / Streamable HTTP），支持按 Profile 白名单过滤与写操作审批联动。"""

from __future__ import annotations

import asyncio
import inspect
import json
import logging
import os
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional, Protocol

from qq_bot.config import MCPServerConfig
from qq_bot.types import TurnContext

from .registry import ToolDefinition, ToolRegistry, json_tool_result
from .workspace_exec import STRICT_ENV_WHITELIST

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class RemoteMCPTool:
    name: str
    description: str
    input_schema: Dict[str, Any]


class MCPClientSessionLike(Protocol):
    async def list_tools(self) -> List[RemoteMCPTool]: ...

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Any: ...

    async def close(self) -> None: ...


def format_mcp_tool_name(server_name: str, remote_tool_name: str) -> str:
    return f"mcp__{server_name}__{remote_tool_name}"


def _build_mcp_subprocess_env(
    cfg: MCPServerConfig,
    *,
    host_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """仅向该 MCP Server 注入基础白名单环境 + 该 Server 专属声明密钥（绝不混入其他服务密钥）。"""
    src = os.environ if host_env is None else host_env
    clean: Dict[str, str] = {}
    for key in STRICT_ENV_WHITELIST:
        if src.get(key):
            clean[key] = str(src[key])
    if os.name == "nt" and src.get("SystemRoot"):
        clean["SystemRoot"] = str(src["SystemRoot"])
    clean.update(cfg.resolve_secret_env(src))
    return clean


def _normalize_mcp_call_result(raw: Any) -> tuple[str, bool]:
    """将 MCP CallToolResult 对象或 JSON-RPC result 字典归一化为 (text, is_error)。"""
    if isinstance(raw, dict):
        is_err = bool(raw.get("isError", raw.get("is_error", False)))
    else:
        v2_err = getattr(raw, "is_error", None)
        is_err = bool(v2_err if v2_err is not None else getattr(raw, "isError", False))
    content = raw.get("content") if isinstance(raw, dict) else getattr(raw, "content", None)
    if isinstance(content, list):
        parts: List[str] = []
        for item in content:
            itype = item.get("type") if isinstance(item, dict) else getattr(item, "type", "")
            if itype == "text":
                t = item.get("text") if isinstance(item, dict) else getattr(item, "text", "")
                parts.append(str(t or ""))
            else:
                parts.append(
                    json.dumps(item if isinstance(item, dict) else str(item), ensure_ascii=False)
                )
        return "\n".join(p for p in parts if p), is_err
    if isinstance(raw, str):
        return raw, is_err
    return json.dumps(raw, ensure_ascii=False, default=str), is_err


class _StdioJsonRpcSession:
    """内置零依赖 MCP stdio JSON-RPC 2.0 客户端（当未安装官方 mcp SDK 时无缝兜底）。"""

    def __init__(self, cfg: MCPServerConfig) -> None:
        self.cfg = cfg
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._lock = asyncio.Lock()
        self._req_id = 0

    async def connect(self) -> None:
        env = _build_mcp_subprocess_env(self.cfg)
        self._proc = await asyncio.create_subprocess_exec(
            self.cfg.command,
            *self.cfg.args,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        await self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "qq-group-bot", "version": "0.1.0"},
            },
        )
        await self._notify("notifications/initialized", {})

    async def _notify(self, method: str, params: Dict[str, Any]) -> None:
        if self._proc is None or self._proc.stdin is None:
            raise RuntimeError("MCP stdio process not connected")
        line = json.dumps({"jsonrpc": "2.0", "method": method, "params": params}) + "\n"
        self._proc.stdin.write(line.encode("utf-8"))
        await self._proc.stdin.drain()

    async def _rpc(self, method: str, params: Dict[str, Any]) -> Any:
        async with self._lock:
            if self._proc is None or self._proc.stdin is None or self._proc.stdout is None:
                raise RuntimeError("MCP stdio process not connected")
            self._req_id += 1
            rid = self._req_id
            req_line = (
                json.dumps({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
                + "\n"
            )
            self._proc.stdin.write(req_line.encode("utf-8"))
            await self._proc.stdin.drain()

            while True:
                raw_line = await asyncio.wait_for(
                    self._proc.stdout.readline(),
                    timeout=self.cfg.timeout_seconds,
                )
                if not raw_line:
                    raise RuntimeError(f"MCP server {self.cfg.name!r} closed stdout unexpectedly")
                text = raw_line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                try:
                    msg = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if msg.get("id") != rid:
                    continue
                if "error" in msg:
                    raise RuntimeError(f"MCP RPC error: {msg['error']}")
                return msg.get("result")

    async def list_tools(self) -> List[RemoteMCPTool]:
        res = await self._rpc("tools/list", {})
        tools: List[RemoteMCPTool] = []
        for item in (res or {}).get("tools") or []:
            tools.append(
                RemoteMCPTool(
                    name=str(item.get("name") or ""),
                    description=str(item.get("description") or ""),
                    input_schema=item.get("inputSchema") or {"type": "object", "properties": {}},
                )
            )
        return tools

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Any:
        return await self._rpc("tools/call", {"name": tool_name, "arguments": arguments})

    async def close(self) -> None:
        if self._proc is not None:
            try:
                if self._proc.stdin is not None:
                    self._proc.stdin.close()
                self._proc.terminate()
                await asyncio.wait_for(self._proc.wait(), timeout=3.0)
            except Exception:
                try:
                    self._proc.kill()
                except Exception:
                    pass
            self._proc = None


class _HttpJsonRpcSession:
    """内置轻量 Streamable HTTP MCP JSON-RPC 2.0 客户端。"""

    def __init__(self, cfg: MCPServerConfig) -> None:
        self.cfg = cfg
        self._req_id = 0
        self._session_id: str = ""
        self._headers = cfg.resolve_secret_headers()

    async def connect(self) -> None:
        await self._rpc(
            "initialize",
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": {"name": "qq-group-bot", "version": "0.1.0"},
            },
        )

    async def _rpc(self, method: str, params: Dict[str, Any]) -> Any:
        self._req_id += 1
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": self._req_id, "method": method, "params": params},
            ensure_ascii=False,
        ).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            **self._headers,
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id

        def _post() -> Dict[str, Any]:
            req = urllib.request.Request(self.cfg.url, data=payload, headers=headers, method="POST")
            with urllib.request.urlopen(req, timeout=self.cfg.timeout_seconds) as resp:
                sid = resp.headers.get("Mcp-Session-Id")
                if sid:
                    self._session_id = sid
                raw_text = resp.read().decode("utf-8", errors="replace").strip()
                # 兼容 text/event-stream 单帧 data: {...}
                for line in raw_text.splitlines():
                    if line.startswith("data:"):
                        raw_text = line[5:].strip()
                        break
                return json.loads(raw_text)

        try:
            msg = await asyncio.to_thread(_post)
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"MCP HTTP {exc.code}: {exc.reason}") from exc
        if "error" in msg:
            raise RuntimeError(f"MCP HTTP RPC error: {msg['error']}")
        return msg.get("result")

    async def list_tools(self) -> List[RemoteMCPTool]:
        res = await self._rpc("tools/list", {})
        return [
            RemoteMCPTool(
                name=str(item.get("name") or ""),
                description=str(item.get("description") or ""),
                input_schema=item.get("inputSchema") or {"type": "object", "properties": {}},
            )
            for item in ((res or {}).get("tools") or [])
        ]

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Any:
        return await self._rpc("tools/call", {"name": tool_name, "arguments": arguments})

    async def close(self) -> None:
        return None


class _OfficialSDKSession:
    """封装官方 `mcp` Python SDK（当环境安装了 `mcp` 包时优先使用）。"""

    def __init__(self, cfg: MCPServerConfig) -> None:
        self.cfg = cfg
        self._cm_transport: Any = None
        self._cm_session: Any = None
        self._session: Any = None
        self._owned_http_client: Any = None

    async def connect(self) -> None:
        from mcp import ClientSession  # type: ignore

        try:
            if self.cfg.transport == "stdio":
                from mcp import StdioServerParameters  # type: ignore
                from mcp.client.stdio import stdio_client  # type: ignore

                params = StdioServerParameters(
                    command=self.cfg.command,
                    args=list(self.cfg.args),
                    env=_build_mcp_subprocess_env(self.cfg),
                )
                self._cm_transport = stdio_client(params)
                read_stream, write_stream = await self._cm_transport.__aenter__()
            else:
                try:
                    from mcp.client.streamable_http import streamable_http_client as http_client_fn  # type: ignore
                except ImportError:
                    from mcp.client.streamable_http import streamablehttp_client as http_client_fn  # type: ignore

                secret_headers = self.cfg.resolve_secret_headers()
                sig = inspect.signature(http_client_fn)
                params_map = sig.parameters
                has_var_kw = any(
                    p.kind == inspect.Parameter.VAR_KEYWORD for p in params_map.values()
                )

                if "http_client" in params_map and "headers" not in params_map:
                    import httpx  # type: ignore

                    self._owned_http_client = httpx.AsyncClient(
                        headers=secret_headers or None,
                        timeout=self.cfg.timeout_seconds,
                    )
                    self._cm_transport = http_client_fn(
                        self.cfg.url,
                        http_client=self._owned_http_client,
                    )
                elif "headers" in params_map or has_var_kw:
                    call_kwargs: Dict[str, Any] = {}
                    if secret_headers or "headers" in params_map:
                        call_kwargs["headers"] = secret_headers
                    if "timeout" in params_map:
                        call_kwargs["timeout"] = self.cfg.timeout_seconds
                    self._cm_transport = http_client_fn(self.cfg.url, **call_kwargs)
                else:
                    self._cm_transport = http_client_fn(self.cfg.url)

                streams = await self._cm_transport.__aenter__()
                read_stream, write_stream = streams[0], streams[1]

            self._cm_session = ClientSession(read_stream, write_stream)
            self._session = await self._cm_session.__aenter__()
            await asyncio.wait_for(self._session.initialize(), timeout=self.cfg.timeout_seconds)
        except Exception:
            await self.close()
            raise

    async def list_tools(self) -> List[RemoteMCPTool]:
        res = await asyncio.wait_for(self._session.list_tools(), timeout=self.cfg.timeout_seconds)
        out: List[RemoteMCPTool] = []
        for t in (res.tools or []):
            raw_schema = getattr(t, "input_schema", None)
            if raw_schema is None:
                raw_schema = getattr(t, "inputSchema", None)
            out.append(
                RemoteMCPTool(
                    name=str(t.name),
                    description=str(t.description or ""),
                    input_schema=dict(raw_schema) if raw_schema else {"type": "object", "properties": {}},
                )
            )
        return out

    async def call_tool(self, tool_name: str, arguments: Dict[str, Any]) -> Any:
        return await asyncio.wait_for(
            self._session.call_tool(tool_name, arguments),
            timeout=self.cfg.timeout_seconds,
        )

    async def close(self) -> None:
        if self._cm_session is not None:
            try:
                await self._cm_session.__aexit__(None, None, None)
            except Exception:
                pass
            self._cm_session = None
        if self._cm_transport is not None:
            try:
                await self._cm_transport.__aexit__(None, None, None)
            except Exception:
                pass
            self._cm_transport = None
        if self._owned_http_client is not None:
            try:
                await self._owned_http_client.aclose()
            except Exception:
                pass
            self._owned_http_client = None


class MCPBridgeManager:
    """管理多个 MCP Server 连接，按 include_tools 白名单注册工具并向 ApprovalMiddleware 输出审批模式。"""

    def __init__(self, servers: Mapping[str, MCPServerConfig]) -> None:
        self.server_configs: Dict[str, MCPServerConfig] = dict(servers)
        self._sessions: Dict[str, MCPClientSessionLike] = {}
        self._server_tool_names: Dict[str, List[str]] = {}

    def inject_session(self, server_name: str, session: MCPClientSessionLike) -> None:
        """用于离线单元测试直接注入内存 Fake MCP Session。"""
        self._sessions[server_name] = session

    async def _create_live_session(self, cfg: MCPServerConfig) -> MCPClientSessionLike:
        try:
            import mcp  # type: ignore  # noqa: F401

            sdk_sess = _OfficialSDKSession(cfg)
            await sdk_sess.connect()
            return sdk_sess
        except ImportError:
            pass

        if cfg.transport == "stdio":
            stdio_sess = _StdioJsonRpcSession(cfg)
            await stdio_sess.connect()
            return stdio_sess
        http_sess = _HttpJsonRpcSession(cfg)
        await http_sess.connect()
        return http_sess

    async def connect_and_register_all(self, registry: ToolRegistry) -> List[str]:
        """连接所有 enabled（或已注入测试 session）的 MCP Server 并将白名单工具注册进 ToolRegistry。"""
        approval_patterns: List[str] = []
        for sname, cfg in self.server_configs.items():
            session = self._sessions.get(sname)
            if session is None:
                if not cfg.enabled:
                    continue
                try:
                    session = await self._create_live_session(cfg)
                    self._sessions[sname] = session
                except Exception as exc:
                    logger.error("Failed to connect MCP server %r (%s): %s", sname, type(exc).__name__, exc)
                    continue

            try:
                remote_tools = await session.list_tools()
            except Exception as exc:
                logger.error("Failed to list tools from MCP server %r (%s): %s", sname, type(exc).__name__, exc)
                if sname in self._sessions:
                    try:
                        await self._sessions.pop(sname).close()
                    except Exception:
                        pass
                continue
            allow_set = set(cfg.include_tools) if cfg.include_tools else None
            req_approval_set = set(cfg.approval_required_tools)
            registered_for_server: List[str] = []

            for pat in cfg.approval_required_tools:
                approval_patterns.append(
                    pat if pat.startswith("mcp__") else format_mcp_tool_name(sname, pat)
                )

            for rtool in remote_tools:
                if not rtool.name:
                    continue
                if allow_set is not None and rtool.name not in allow_set:
                    continue
                full_name = format_mcp_tool_name(sname, rtool.name)
                needs_approval = (rtool.name in req_approval_set) or (full_name in req_approval_set)

                async def _call_mcp(
                    args: Dict[str, Any],
                    _ctx: TurnContext,
                    _sess: MCPClientSessionLike = session,
                    _rname: str = rtool.name,
                ) -> Any:
                    raw = await _sess.call_tool(_rname, args)
                    text, is_err = _normalize_mcp_call_result(raw)
                    return json_tool_result(text, is_error=is_err)

                registry.register(
                    ToolDefinition(
                        name=full_name,
                        description=f"[MCP:{sname}] {rtool.description}".strip(),
                        parameters=rtool.input_schema,
                        handler=_call_mcp,
                        read_only=not needs_approval,
                        requires_approval=needs_approval,
                        source="mcp",
                    )
                )
                registered_for_server.append(full_name)

            self._server_tool_names[sname] = registered_for_server
        return approval_patterns

    def tool_names_for_servers(self, server_names: List[str]) -> List[str]:
        names: List[str] = []
        for sname in server_names:
            names.extend(self._server_tool_names.get(sname, ()))
        return names

    async def close_all(self) -> None:
        for sess in list(self._sessions.values()):
            try:
                await sess.close()
            except Exception:
                pass
        self._sessions.clear()
