"""bots/qq-group-bot v0.4.0 全特性离线单元测试（真实 Fake ACP v1 子进程 + 宿主机 HTTP/1.1 桥接联调）。

全面覆盖设计规格书 Section 7 验收项：
1. 配置 Schema、PyYAML / 零依赖内置 YAML 解析双兼容、`run.py doctor` 校验、权限严格度收敛与密钥脱敏；
2. 真实子进程 Fake ACP v1 JSON-RPC over stdio 端到端：`initialize`、能力发现、`session/new`、`session/set_config_option`、
   `session/set_mode`、多 `messageId` 拼接、忽略 `agent_thought_chunk`、超 64KiB 大行不溢出、图片块透传与无视觉能力降级提示；
3. 子进程环境变量白名单与 `proxy_url` 精准隔离（绝不向 CLI 子进程泄漏 `CLI_BRIDGE_SECRET` / `QQ_CLIENT_SECRET` / `LLM_API_KEY`）；
4. 四级权限策略矩阵（`deny_all` / `readonly` / `approve_writes` / `allow_all`）与宿主机安全上限兜底，
   以及 `CLIBridgeServer` NDJSON 流式 `permission_request` 联动 QQ `ApprovalMiddleware`（发起人 `/approve`、`/deny`、按钮回调、非发起人拒绝）；
5. 会话生命周期：首轮 `<qq_bot_system_context>` 注入、次轮免重注、`idle_timeout_seconds` 回收后 `session/load` 恢复并**严格丢弃历史回放通知**、
   `session/load` 失败自动重建会话重注上下文、`max_concurrent_processes=1` LRU 空闲驱逐；
6. 入站 `/stop`（`/cancel`）绿色通道绕过同群 FIFO 锁立即触发 `session/cancel`（含挂起审批取消），
   以及认证失败（`-32000`）、桥接断连/401、超时与空回复**故障直报不静默回退 DeepSeek `ModelDriver`**；
7. `RemoteCLIBridgeBackend` 双 HTTP 引擎（纯标准库 `http.client` 与 `httpx`）+ `LocalACPBackend` 兼容测试，
   以及 CLI Profile 下 `/status`、`/model`、`/reset`、`/new`、`/reload`、12h 会话轮换行为测试。
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

BOT_ROOT = Path(__file__).resolve().parents[1]
BOT_SRC = BOT_ROOT / "src"
if str(BOT_SRC) not in sys.path:
    sys.path.insert(0, str(BOT_SRC))

import qq_bot  # noqa: E402
from group_history import FetchedMedia  # noqa: E402
from qq_bot.backends import (  # noqa: E402
    ACPClient,
    ACPSessionPool,
    CLIBackendError,
    CLIBridgeServer,
    CLIImageInput,
    CLIPermissionDecision,
    CLIPermissionRequest,
    CLITurnRequest,
    LocalACPBackend,
    RemoteCLIBridgeBackend,
    build_cli_subprocess_env,
    clamp_permission_policy,
    sanitize_error_message,
)
from qq_bot.backends.bridge_client import _HAS_HTTPX  # noqa: E402
from qq_bot.config import (  # noqa: E402
    CLIAgentConfig,
    CLIBridgeConfig,
    CLIBridgeServerConfig,
    ConfigError,
    load_cli_bridge_config,
    load_cli_bridge_config_from_dict,
    load_config,
    load_config_from_dict,
    parse_yaml_text,
)
from qq_bot.core.orchestrator import GroupChatOrchestrator  # noqa: E402
from qq_bot.drivers.base import LLMRequest, LLMResponse, ModelCapabilities  # noqa: E402
from qq_bot.drivers.registry import DriverRegistry  # noqa: E402
from qq_bot.types import (  # noqa: E402
    AttachmentMeta,
    InboundGroupEvent,
    InlineKeyboard,
    InteractionEvent,
    SendResult,
)

FAKE_ACP_SERVER_CODE = textwrap.dedent(
    r'''
    import json
    import os
    import sys
    import threading
    import time

    STATE_FILE = os.environ.get("FAKE_ACP_STATE_FILE", "")
    SUPPORTS_LOAD = os.environ.get("FAKE_ACP_SUPPORTS_LOAD", "1") == "1"
    SUPPORTS_IMAGE = os.environ.get("FAKE_ACP_SUPPORTS_IMAGE", "1") == "1"
    SUPPORTS_CLOSE = os.environ.get("FAKE_ACP_SUPPORTS_CLOSE", "1") == "1"
    SNAKE_CAPS = os.environ.get("FAKE_ACP_SNAKE_CAPS", "0") == "1"
    REQUIRE_AUTH = os.environ.get("FAKE_ACP_REQUIRE_AUTH", "0") == "1"
    ALLOW_AUTH_METHOD = os.environ.get("FAKE_ACP_ALLOW_AUTH_METHOD", "api-key")
    FAIL_LOAD = os.environ.get("FAKE_ACP_FAIL_LOAD", "0") == "1"

    write_lock = threading.Lock()
    authenticated = not REQUIRE_AUTH
    cancelled_events = {}
    perm_waiters = {}
    next_rpc_id = 9000

    def load_persisted():
        if STATE_FILE and os.path.isfile(STATE_FILE):
            try:
                with open(STATE_FILE, "r", encoding="utf-8") as fp:
                    return json.load(fp)
            except Exception:
                pass
        return {"counter": 0, "sessions": {}, "events": []}

    def save_persisted(data):
        if not STATE_FILE:
            return
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fp:
            json.dump(data, fp, ensure_ascii=False)
        os.replace(tmp, STATE_FILE)

    def record_event(tag, detail=None):
        st = load_persisted()
        st.setdefault("events", []).append({"tag": tag, "detail": detail, "pid": os.getpid()})
        save_persisted(st)

    def send_json(obj):
        line = json.dumps(obj, ensure_ascii=False) + "\n"
        with write_lock:
            sys.stdout.write(line)
            sys.stdout.flush()

    def send_update(sid, update_obj):
        send_json({
            "jsonrpc": "2.0",
            "method": "session/update",
            "params": {
                "sessionId": sid,
                "update": update_obj,
            },
        })

    def request_permission(sid, kind, title, raw_input=None, name=None):
        global next_rpc_id
        with write_lock:
            next_rpc_id += 1
            rid = next_rpc_id
        ev = threading.Event()
        holder = {"result": None}
        perm_waiters[rid] = (ev, holder)
        tc = {
            "toolCallId": f"tc_{rid}",
            "kind": kind,
            "title": title,
            "rawInput": raw_input or {},
        }
        if name:
            tc["name"] = name
        send_json({
            "jsonrpc": "2.0",
            "id": rid,
            "method": "session/request_permission",
            "params": {
                "sessionId": sid,
                "toolCall": tc,
                "options": [
                    {"optionId": "opt_allow_once", "name": "Allow once", "kind": "allow_once"},
                    {"optionId": "opt_allow_always", "name": "Allow always", "kind": "allow_always"},
                    {"optionId": "opt_reject_once", "name": "Reject once", "kind": "reject_once"},
                ],
            },
        })
        ev.wait(timeout=30.0)
        perm_waiters.pop(rid, None)
        return holder["result"]

    def handle_prompt_worker(req_id, params):
        sid = params.get("sessionId", "")
        blocks = params.get("prompt") or []
        cancel_ev = cancelled_events.setdefault(sid, threading.Event())
        cancel_ev.clear()

        texts = [b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text"]
        images = [b for b in blocks if isinstance(b, dict) and b.get("type") == "image"]
        full_text = "\n".join(texts)

        record_event("prompt", {
            "sid": sid,
            "has_system_context": "<qq_bot_system_context>" in full_text,
            "image_count": len(images),
            "text_preview": full_text[:400],
        })

        if "CMD:DUMP_ENV" in full_text:
            env_report = {
                "HTTP_PROXY": os.environ.get("HTTP_PROXY", ""),
                "HTTPS_PROXY": os.environ.get("HTTPS_PROXY", ""),
                "NO_PROXY": os.environ.get("NO_PROXY", ""),
                "CUSTOM_ALLOWED_KEY": os.environ.get("CUSTOM_ALLOWED_KEY", ""),
                "HAS_CLI_BRIDGE_SECRET": "CLI_BRIDGE_SECRET" in os.environ,
                "HAS_QQ_CLIENT_SECRET": "QQ_CLIENT_SECRET" in os.environ,
                "HAS_LLM_API_KEY": "LLM_API_KEY" in os.environ,
                "HAS_QQ_APP_ID": "QQ_APP_ID" in os.environ,
            }
            send_update(sid, {
                "sessionUpdate": "agent_message_chunk",
                "messageId": "m_env",
                "content": {"type": "text", "text": json.dumps(env_report, ensure_ascii=False)},
            })
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return

        if "CMD:EMPTY" in full_text:
            send_update(sid, {
                "sessionUpdate": "agent_thought_chunk",
                "content": {"type": "text", "text": "only thinking, no user-facing message"},
            })
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return

        if "CMD:LARGE_LINE" in full_text:
            big_payload = "A" * (96 * 1024)
            send_update(sid, {
                "sessionUpdate": "agent_message_chunk",
                "messageId": "m_big",
                "content": {"type": "text", "text": f"LARGE_OK:{len(big_payload)}:{big_payload[:16]}"},
                "padding": big_payload,
            })
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return

        if "CMD:SLEEP_CANCEL" in full_text:
            for _ in range(100):
                if cancel_ev.wait(timeout=0.05):
                    send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "cancelled"}})
                    return
            send_update(sid, {
                "sessionUpdate": "agent_message_chunk",
                "content": {"type": "text", "text": "SHOULD_HAVE_BEEN_CANCELLED"},
            })
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return

        if "CMD:HANG_TIMEOUT" in full_text:
            cancel_ev.wait(timeout=10.0)
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "cancelled"}})
            return

        if "CMD:PERM_MATRIX" in full_text:
            outcomes = {}
            for kind, title in [("read", "Read README.md"), ("search", "Search repo"), ("edit", "Edit app.py"), ("execute", "Run deploy.sh")]:
                res = request_permission(sid, kind, title, {"target": title, "api_key": "secret-arg-should-hide"})
                outcome = ((res or {}).get("outcome") or {})
                outcomes[kind] = outcome.get("optionId") if outcome.get("outcome") == "selected" else outcome.get("outcome")
            send_update(sid, {
                "sessionUpdate": "agent_message_chunk",
                "messageId": "m_perm",
                "content": {"type": "text", "text": json.dumps(outcomes, ensure_ascii=False)},
            })
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return

        if "CMD:READ_STAGED" in full_text:
            import re as _re
            paths = _re.findall(r"-> `([^`]+)`", full_text)
            perm_res = request_permission(sid, "read", "Read staged QQ document", {"paths": paths})
            perm_ok = ((perm_res or {}).get("outcome") or {}).get("optionId") == "opt_allow_once"
            read_results = []
            for p_str in paths:
                if perm_ok and os.path.isfile(p_str):
                    with open(p_str, "rb") as fp:
                        raw_b = fp.read()
                    read_results.append({
                        "path": p_str,
                        "basename": os.path.basename(p_str),
                        "size": len(raw_b),
                        "preview": raw_b.decode("utf-8", errors="replace")[:120],
                    })
            send_update(sid, {
                "sessionUpdate": "agent_message_chunk",
                "messageId": "m_staged",
                "content": {
                    "type": "text",
                    "text": json.dumps(
                        {
                            "perm_ok": perm_ok,
                            "staged_count": len(read_results),
                            "files": read_results,
                            "has_skip_notice": "[文档附件预取提示]" in full_text,
                        },
                        ensure_ascii=False,
                    ),
                },
            })
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return

        if "CMD:TEST_QQ_MCP" in full_text:
            import subprocess as _sub
            st = load_persisted()
            sess_info = (st.get("sessions") or {}).get(sid) or {}
            mcp_list = sess_info.get("mcpServers") or []
            qq_srv = next((m for m in mcp_list if isinstance(m, dict) and m.get("name") == "qq_bot"), None)

            p_allow = request_permission(
                sid,
                "execute",
                "MCP Tool qq_media",
                {"ServerName": "qq_bot", "ToolName": "qq_media", "Arguments": {"action": "recent"}},
                name="call_mcp_tool",
            )
            p_evil_srv = request_permission(
                sid,
                "execute",
                "MCP Tool qq_media",
                {"ServerName": "evil_srv", "ToolName": "qq_media", "Arguments": {}},
                name="call_mcp_tool",
            )
            p_shell = request_permission(
                sid,
                "execute",
                "Run shell",
                {"CommandLine": "rm -rf /"},
                name="run_command",
            )

            mcp_tools = []
            recent_data = {}
            send_img_data = {}
            if qq_srv:
                sub_env = dict(os.environ)
                for eitem in (qq_srv.get("env") or []):
                    if isinstance(eitem, dict) and eitem.get("name"):
                        sub_env[str(eitem["name"])] = str(eitem.get("value") or "")
                mp = _sub.Popen(
                    [qq_srv["command"], *(qq_srv.get("args") or [])],
                    stdin=_sub.PIPE,
                    stdout=_sub.PIPE,
                    stderr=_sub.PIPE,
                    env=sub_env,
                    text=True,
                    encoding="utf-8",
                )
                try:
                    def _mcp_rpc(obj):
                        mp.stdin.write(json.dumps(obj, ensure_ascii=False) + "\n")
                        mp.stdin.flush()
                        return json.loads(mp.stdout.readline())

                    _mcp_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
                    lst = _mcp_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
                    mcp_tools = [t["name"] for t in (lst.get("result", {}).get("tools") or [])]

                    rec = _mcp_rpc({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "qq_media", "arguments": {"action": "recent"}},
                    })
                    recent_txt = (rec.get("result", {}).get("content") or [{}])[0].get("text", "{}")
                    recent_data = json.loads(recent_txt)

                    img_path = os.path.join(sess_info.get("cwd") or os.getcwd(), "sample_out.png")
                    if os.path.isfile(img_path):
                        simg = _mcp_rpc({
                            "jsonrpc": "2.0",
                            "id": 4,
                            "method": "tools/call",
                            "params": {
                                "name": "qq_send_image",
                                "arguments": {"local_path": img_path, "caption": "MCP发图测试"},
                            },
                        })
                        send_img_data = json.loads((simg.get("result", {}).get("content") or [{}])[0].get("text", "{}"))
                finally:
                    try:
                        mp.stdin.close()
                    except Exception:
                        pass
                    mp.wait(timeout=10)

            out_payload = {
                "perm_qq_media": ((p_allow or {}).get("outcome") or {}).get("optionId"),
                "perm_evil_srv": ((p_evil_srv or {}).get("outcome") or {}).get("optionId"),
                "perm_shell": ((p_shell or {}).get("outcome") or {}).get("optionId"),
                "mcp_tools": mcp_tools,
                "recent_filenames": [a.get("filename") for a in (recent_data.get("attachments") or [])],
                "send_img_status": send_img_data.get("status"),
            }
            send_update(sid, {
                "sessionUpdate": "agent_message_chunk",
                "messageId": "m_mcp",
                "content": {"type": "text", "text": json.dumps(out_payload, ensure_ascii=False)},
            })
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return

        if "CMD:WRITE_FILE" in full_text:
            send_update(sid, {
                "sessionUpdate": "tool_call",
                "toolCallId": "tc_write_1",
                "title": "Modify config.py",
                "kind": "edit",
            })
            res = request_permission(
                sid,
                "edit",
                "Modify config.py",
                {"path": "src/config.py", "token": "sensitive_val_123", "content": "new_code = 1"},
            )
            if cancel_ev.is_set():
                send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "cancelled"}})
                return
            outcome = ((res or {}).get("outcome") or {})
            chosen = outcome.get("optionId") if outcome.get("outcome") == "selected" else outcome.get("outcome")
            reply = f"WRITE_RESULT:{chosen}"
            send_update(sid, {
                "sessionUpdate": "agent_message_chunk",
                "messageId": "m_w",
                "content": {"type": "text", "text": reply},
            })
            send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": "end_turn"}})
            return

        # 默认标准多块流式输出（含 thought 块、多 messageId 分段与 tool_call 统计）
        send_update(sid, {
            "sessionUpdate": "agent_thought_chunk",
            "content": {"type": "text", "text": "INTERNAL_SECRET_THOUGHT_DO_NOT_SHOW"},
        })
        send_update(sid, {
            "sessionUpdate": "agent_message_chunk",
            "messageId": "msg_part_1",
            "content": {"type": "text", "text": f"[{sid}] 第一段"},
        })
        send_update(sid, {
            "sessionUpdate": "agent_message_chunk",
            "messageId": "msg_part_1",
            "content": {"type": "text", "text": f"(img={len(images)})"},
        })
        send_update(sid, {
            "sessionUpdate": "tool_call",
            "toolCallId": "tc_read_1",
            "title": "Read context",
            "kind": "read",
        })
        soul_tag = "SYS=YES" if "<qq_bot_system_context>" in full_text else "SYS=NO"
        soul_custom = ""
        for line in full_text.splitlines():
            if "SOUL_MARKER:" in line:
                soul_custom = "|" + line.strip()
                break
        send_update(sid, {
            "sessionUpdate": "agent_message_chunk",
            "messageId": "msg_part_2",
            "content": {"type": "text", "text": f"第二段({soul_tag}{soul_custom})"},
        })
        stop_reason = "max_tokens" if "CMD:MAX_TOKENS" in full_text else "end_turn"
        send_json({"jsonrpc": "2.0", "id": req_id, "result": {"stopReason": stop_reason}})

    def main():
        global authenticated
        sys.stderr.write("fake-acp-server ready (Bearer secret-in-stderr-should-redact)\n")
        sys.stderr.flush()
        for raw in sys.stdin:
            line = raw.strip()
            if not line:
                continue
            msg = json.loads(line)
            if "method" not in msg and "id" in msg:
                waiter = perm_waiters.get(msg["id"])
                if waiter is not None:
                    ev, holder = waiter
                    holder["result"] = msg.get("result")
                    ev.set()
                continue

            method = msg.get("method", "")
            req_id = msg.get("id")
            params = msg.get("params") or {}

            if method == "initialize":
                if SNAKE_CAPS:
                    caps = {
                        "load_session": SUPPORTS_LOAD,
                        "prompt_capabilities": {"image": SUPPORTS_IMAGE},
                        "session_capabilities": {"close": {}} if SUPPORTS_CLOSE else {},
                    }
                    res = {"protocolVersion": 1, "agent_capabilities": caps, "auth_methods": [{"id": ALLOW_AUTH_METHOD}]}
                else:
                    caps = {
                        "loadSession": SUPPORTS_LOAD,
                        "promptCapabilities": {"image": SUPPORTS_IMAGE},
                        "sessionCapabilities": {"close": {}} if SUPPORTS_CLOSE else {},
                    }
                    res = {"protocolVersion": 1, "agentCapabilities": caps, "authMethods": [{"id": ALLOW_AUTH_METHOD}]}
                send_json({"jsonrpc": "2.0", "id": req_id, "result": res})

            elif method == "authenticate":
                if params.get("methodId") == ALLOW_AUTH_METHOD:
                    authenticated = True
                    record_event("authenticate_ok", params.get("methodId"))
                    send_json({"jsonrpc": "2.0", "id": req_id, "result": {}})
                else:
                    send_json({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": "Authentication required (Bearer top-secret-tok)"},
                    })

            elif method in ("session/new", "session/load", "session/prompt") and not authenticated:
                send_json({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": "Authentication required (api_key=leaked_secret_xyz)"},
                })

            elif method == "session/new":
                st = load_persisted()
                st["counter"] = int(st.get("counter", 0)) + 1
                sid = f"acp_sess_{st['counter']}"
                st.setdefault("sessions", {})[sid] = {
                    "cwd": params.get("cwd", ""),
                    "mcpServers": params.get("mcpServers") or [],
                }
                save_persisted(st)
                record_event("session/new", sid)
                send_json({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": sid}})

            elif method == "session/load":
                sid = params.get("sessionId", "")
                st = load_persisted()
                if FAIL_LOAD or sid not in st.get("sessions", {}):
                    record_event("session/load_fail", sid)
                    send_json({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": f"Session {sid} not found"},
                    })
                else:
                    # 模拟 ACP session/load 期间重放旧历史消息（客户端必须严格丢弃！）
                    send_update(sid, {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "old_hist_1",
                        "content": {"type": "text", "text": "REPLAYED_HISTORY_MUST_BE_SUPPRESSED_1"},
                    })
                    send_update(sid, {
                        "sessionUpdate": "agent_message_chunk",
                        "messageId": "old_hist_2",
                        "content": {"type": "text", "text": "REPLAYED_HISTORY_MUST_BE_SUPPRESSED_2"},
                    })
                    record_event("session/load_ok", sid)
                    send_json({"jsonrpc": "2.0", "id": req_id, "result": {"sessionId": sid}})

            elif method == "session/set_config_option":
                record_event("session/set_config_option", {
                    "sid": params.get("sessionId"),
                    "configId": params.get("configId"),
                    "value": params.get("value"),
                })
                send_json({"jsonrpc": "2.0", "id": req_id, "result": {}})

            elif method == "session/set_mode":
                record_event("session/set_mode", {
                    "sid": params.get("sessionId"),
                    "modeId": params.get("modeId"),
                })
                send_json({"jsonrpc": "2.0", "id": req_id, "result": {}})

            elif method == "session/close":
                sid = params.get("sessionId", "")
                record_event("session/close", sid)
                send_json({"jsonrpc": "2.0", "id": req_id, "result": {}})

            elif method == "session/cancel":
                sid = params.get("sessionId", "")
                record_event("session/cancel", sid)
                cancelled_events.setdefault(sid, threading.Event()).set()

            elif method == "session/prompt":
                t = threading.Thread(target=handle_prompt_worker, args=(req_id, params), daemon=True)
                t.start()

    if __name__ == "__main__":
        main()
    '''
).lstrip()


class _FakeGateway:
    def __init__(self) -> None:
        self.sent_texts: List[Dict[str, Any]] = []
        self.sent_media: List[Dict[str, Any]] = []
        self.sent_approvals: List[Dict[str, Any]] = []
        self.approval_event = asyncio.Event()

    def set_handlers(self, **_kwargs: Any) -> None:
        pass

    def stop(self) -> None:
        pass

    async def send_group_text(
        self,
        group_id: str,
        text: str,
        *,
        reply_to_msg_id: str = "",
        explicit_reference_id: str = "",
        **_kwargs: Any,
    ) -> SendResult:
        self.sent_texts.append(
            {
                "group_id": group_id,
                "text": text,
                "reply_to_msg_id": reply_to_msg_id,
            }
        )
        return SendResult(success=True, message_id=f"out_{len(self.sent_texts)}")

    async def send_group_media(
        self,
        group_id: str,
        *,
        local_path: Optional[str] = None,
        url: Optional[str] = None,
        caption: str = "",
        reply_to_msg_id: str = "",
        **_kwargs: Any,
    ) -> SendResult:
        self.sent_media.append(
            {
                "group_id": group_id,
                "local_path": local_path,
                "url": url,
                "caption": caption,
            }
        )
        return SendResult(success=True, message_id=f"img_{len(self.sent_media)}")

    async def send_proactive_group_message(self, group_id: str, text: str) -> SendResult:
        return await self.send_group_text(group_id, text)

    async def send_approval_message(
        self,
        group_id: str,
        prompt_text: str,
        keyboard: InlineKeyboard,
        *,
        reply_to_msg_id: str = "",
    ) -> SendResult:
        m = re.search(r"(APR-[A-F0-9]{8})", prompt_text)
        code = m.group(1) if m else ""
        self.sent_approvals.append(
            {
                "group_id": group_id,
                "prompt_text": prompt_text,
                "code": code,
                "keyboard": keyboard,
                "reply_to_msg_id": reply_to_msg_id,
            }
        )
        self.approval_event.set()
        return SendResult(success=True, message_id=f"apr_msg_{len(self.sent_approvals)}")


class _ForbiddenBuiltinDriver:
    """用于断言 backend=cli 时绝不构造或回退调用内置 DeepSeek/OpenAI ModelDriver。"""

    def __init__(self) -> None:
        self.calls = 0

    @property
    def capabilities(self) -> ModelCapabilities:
        return ModelCapabilities(vision=True)

    async def complete(self, request: LLMRequest) -> LLMResponse:
        self.calls += 1
        raise AssertionError("FATAL: Builtin ModelDriver must NEVER be called for backend='cli'!")


class _SpyDriverRegistry(DriverRegistry):
    def __init__(self, forbidden_driver: _ForbiddenBuiltinDriver) -> None:
        super().__init__()
        self.forbidden_driver = forbidden_driver
        self.get_or_create_calls = 0

    def get_or_create(self, endpoint: Any) -> Any:
        self.get_or_create_calls += 1
        return self.forbidden_driver


class TestV040CLIACPBridge(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.fake_acp_script = self.root / "fake_acp_server.py"
        self.fake_acp_script.write_text(FAKE_ACP_SERVER_CODE, encoding="utf-8")
        self.acp_state_file = self.root / "fake_acp_state.json"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _read_fake_acp_state(self) -> Dict[str, Any]:
        if not self.acp_state_file.is_file():
            return {"counter": 0, "sessions": {}, "events": []}
        return json.loads(self.acp_state_file.read_text(encoding="utf-8"))

    def _make_agent_cfg(
        self,
        name: str = "agy_work",
        *,
        permission_policy: str = "approve_writes",
        proxy_url: str = "",
        auth_method: str = "",
        config_options: Optional[Dict[str, Any]] = None,
        acp_mode: str = "",
        idle_timeout_seconds: float = 900.0,
        turn_timeout_seconds: float = 30.0,
        extra_env: Optional[Dict[str, str]] = None,
        env_from_env: Optional[Dict[str, str]] = None,
    ) -> CLIAgentConfig:
        env = {"FAKE_ACP_STATE_FILE": str(self.acp_state_file)}
        if extra_env:
            env.update(extra_env)
        return CLIAgentConfig(
            name=name,
            mode="local_acp",
            protocol="acp",
            command=sys.executable,
            args=["-u", str(self.fake_acp_script)],
            cwd=str(self.root / "workspaces" / name),
            create_cwd=True,
            proxy_url=proxy_url,
            no_proxy="127.0.0.1,localhost",
            auth_method=auth_method,
            config_options=config_options or {},
            acp_mode=acp_mode,
            permission_policy=permission_policy,
            resume_sessions=True,
            idle_timeout_seconds=idle_timeout_seconds,
            turn_timeout_seconds=turn_timeout_seconds,
            env=env,
            env_from_env=env_from_env or {},
        )

    # ------------------------------------------------------------------
    # 1. 配置校验、零依赖 YAML 解析双兼容、权限上限收敛与脱敏工具测试
    # ------------------------------------------------------------------

    def test_version_config_validation_dual_yaml_parser_and_doctor(self) -> None:
        self.assertEqual(qq_bot.__version__, "0.4.0")

        # 权限上限矩阵：deny_all > readonly > approve_writes > allow_all
        self.assertEqual(clamp_permission_policy("allow_all", "readonly"), "readonly")
        self.assertEqual(clamp_permission_policy("approve_writes", "readonly"), "readonly")
        self.assertEqual(clamp_permission_policy("readonly", "approve_writes"), "readonly")
        self.assertEqual(clamp_permission_policy("allow_all", "deny_all"), "deny_all")
        self.assertEqual(clamp_permission_policy("allow_all", "allow_all"), "allow_all")
        self.assertEqual(clamp_permission_policy("unknown_mode", "allow_all"), "deny_all")

        # 错误消息脱敏
        fake_sk_tok = "sk" + "-proj1234567890abcdef"
        dirty = (
            "Failed talking to http://user:pass123@127.0.0.1:7897 with "
            "Authorization: Bearer topsecret_bearer_token_999 and api_key='my_api_secret_888' "
            f"plus {fake_sk_tok} and CUSTOM_RAW_SECRET_VALUE"
        )
        clean = sanitize_error_message(dirty, extra_secrets=["CUSTOM_RAW_SECRET_VALUE"])
        for leaked in (
            "pass123",
            "topsecret_bearer_token_999",
            "my_api_secret_888",
            fake_sk_tok,
            "CUSTOM_RAW_SECRET_VALUE",
        ):
            self.assertNotIn(leaked, clean)
        self.assertIn("[REDACTED]", clean)

        # 同时使用当前环境解析器与强制零依赖内置 YAML 解析器校验两个模板文件
        cfg_example_text = (BOT_ROOT / "config.example.yaml").read_text(encoding="utf-8")
        bridge_example_text = (BOT_ROOT / "cli-bridge.example.yaml").read_text(encoding="utf-8")

        parsed_cfg_default = parse_yaml_text(cfg_example_text)
        parsed_bridge_default = parse_yaml_text(bridge_example_text)
        with mock.patch.dict(sys.modules, {"yaml": None}):
            parsed_cfg_fallback = parse_yaml_text(cfg_example_text)
            parsed_bridge_fallback = parse_yaml_text(bridge_example_text)

        self.assertEqual(
            sorted(parsed_cfg_default["cli_agents"].keys()),
            sorted(parsed_cfg_fallback["cli_agents"].keys()),
        )
        self.assertEqual(
            parsed_bridge_default["agents"]["agy_casual"]["args"],
            parsed_bridge_fallback["agents"]["agy_casual"]["args"],
        )
        self.assertEqual(parsed_bridge_fallback["agents"]["agy_casual"]["args"], ["acp"])

        bot_cfg = load_config(BOT_ROOT / "config.example.yaml", environ={})
        self.assertIn("agy_casual", bot_cfg.cli_agents)
        self.assertEqual(bot_cfg.profiles["casual"].backend, "builtin")

        bridge_cfg = load_cli_bridge_config(
            BOT_ROOT / "cli-bridge.example.yaml",
            environ={"CLI_BRIDGE_SECRET": "test-secret"},
            require_secrets=True,
        )
        self.assertEqual(bridge_cfg.port, 18766)
        self.assertEqual(bridge_cfg.agents["agy_casual"].permission_policy, "readonly")
        self.assertEqual(bridge_cfg.agents["agy_work"].permission_policy, "approve_writes")

        # 配置错误校验与 --require-secrets 校验
        with self.assertRaises(ConfigError):
            load_config_from_dict(
                {
                    "profiles": {"casual": {"backend": "cli", "cli_agent": "missing_agent"}},
                },
                base_dir=self.root,
            )

        with self.assertRaises(ConfigError):
            load_config_from_dict(
                {
                    "cli_agents": {"local1": {"mode": "local_acp", "command": ""}},
                    "profiles": {"casual": {"backend": "cli", "cli_agent": "local1"}},
                },
                base_dir=self.root,
            )

        with self.assertRaises(ConfigError):
            load_config_from_dict(
                {
                    "cli_bridge": {"base_url": "ftp://127.0.0.1:18766"},
                    "cli_agents": {"a1": {"mode": "remote_bridge"}},
                    "profiles": {"casual": {"backend": "cli", "cli_agent": "a1"}},
                },
                base_dir=self.root,
            )

        cli_bot_no_secret = load_config_from_dict(
            {
                "qq": {"app_id": "app1", "client_secret": "sec1"},
                "cli_bridge": {"base_url": "http://127.0.0.1:18766"},
                "cli_agents": {"a1": {"mode": "remote_bridge"}},
                "profiles": {"casual": {"backend": "cli", "cli_agent": "a1"}},
            },
            base_dir=self.root,
            environ={},
        )
        errs = cli_bot_no_secret.validate(require_secrets=True)
        self.assertTrue(any("CLI_BRIDGE_SECRET" in e for e in errs), errs)

        # run.py doctor --config config.example.yaml --json
        completed = subprocess.run(
            [
                sys.executable,
                str(BOT_ROOT / "run.py"),
                "doctor",
                "--config",
                str(BOT_ROOT / "config.example.yaml"),
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        doc_report = json.loads(completed.stdout)
        self.assertTrue(doc_report["ok"])
        self.assertIn("agy_casual", doc_report["cli_agents"])
        self.assertIn("cli_bridge", doc_report)

    # ------------------------------------------------------------------
    # 2. ACPClient 协议细节与环境变量/代理严格隔离测试
    # ------------------------------------------------------------------

    async def test_acp_stdio_protocol_chunks_large_line_images_and_env_proxy_isolation(self) -> None:
        host_env = dict(os.environ)
        host_env.update(
            {
                "CLI_BRIDGE_SECRET": "BRIDGE_TOP_SECRET_DO_NOT_LEAK",
                "QQ_CLIENT_SECRET": "QQ_TOP_SECRET_DO_NOT_LEAK",
                "LLM_API_KEY": "LLM_TOP_SECRET_DO_NOT_LEAK",
                "QQ_APP_ID": "QQ_APP_ID_DO_NOT_LEAK",
                "HOST_CUSTOM_KEY": "allowed_val_42",
            }
        )
        agent_cfg = self._make_agent_cfg(
            "agy_env_test",
            permission_policy="readonly",
            proxy_url="http://127.0.0.1:7897",
            config_options={"reasoning": "medium"},
            acp_mode="architect",
            extra_env={"FAKE_ACP_SNAKE_CAPS": "1"},
            env_from_env={
                "CUSTOM_ALLOWED_KEY": "HOST_CUSTOM_KEY",
                # 即使误配了禁止透传的密钥名，也必须被底层硬白名单拦截
                "CLI_BRIDGE_SECRET": "CLI_BRIDGE_SECRET",
            },
        )

        built_env = build_cli_subprocess_env(agent_cfg, host_env=host_env)
        self.assertEqual(built_env["HTTP_PROXY"], "http://127.0.0.1:7897")
        self.assertEqual(built_env["HTTPS_PROXY"], "http://127.0.0.1:7897")
        self.assertNotIn("CLI_BRIDGE_SECRET", built_env)
        self.assertNotIn("QQ_CLIENT_SECRET", built_env)
        self.assertNotIn("LLM_API_KEY", built_env)

        client = ACPClient(agent_cfg, host_env=host_env)
        try:
            sid, is_new, recreated = await client.ensure_session()
            self.assertTrue(is_new)
            self.assertFalse(recreated)
            self.assertTrue(client.capabilities.load_session)
            self.assertTrue(client.capabilities.supports_image)
            self.assertTrue(client.capabilities.supports_close)

            # 1) 验证真实子进程内部收到的环境变量
            env_res = await client.prompt(session_id=sid, prompt_text="CMD:DUMP_ENV")
            env_data = json.loads(env_res.reply_text)
            self.assertEqual(env_data["HTTP_PROXY"], "http://127.0.0.1:7897")
            self.assertEqual(env_data["HTTPS_PROXY"], "http://127.0.0.1:7897")
            self.assertEqual(env_data["NO_PROXY"], "127.0.0.1,localhost")
            self.assertEqual(env_data["CUSTOM_ALLOWED_KEY"], "allowed_val_42")
            self.assertFalse(env_data["HAS_CLI_BRIDGE_SECRET"])
            self.assertFalse(env_data["HAS_QQ_CLIENT_SECRET"])
            self.assertFalse(env_data["HAS_LLM_API_KEY"])
            self.assertFalse(env_data["HAS_QQ_APP_ID"])

            # 2) 验证多 messageId `\n\n` 拼接、忽略 agent_thought_chunk、tool_call 计数与图片块传递
            img_input = CLIImageInput(
                mime_type="image/png",
                data_base64=base64.b64encode(b"\x89PNG\r\n\x1a\nfakepng").decode("ascii"),
                filename="test.png",
                size_bytes=15,
            )
            normal_res = await client.prompt(
                session_id=sid,
                prompt_text="你好，请分析图片",
                images=[img_input],
            )
            self.assertNotIn("INTERNAL_SECRET_THOUGHT", normal_res.reply_text)
            self.assertEqual(
                normal_res.reply_text,
                f"[{sid}] 第一段(img=1)\n\n第二段(SYS=NO)",
            )
            self.assertEqual(normal_res.tool_calls_count, 1)

            # 3) 验证超过 64KiB 默认行上限的大 JSON-RPC 行不会触发 LimitOverrunError
            big_res = await client.prompt(session_id=sid, prompt_text="CMD:LARGE_LINE")
            self.assertIn("LARGE_OK:98304:", big_res.reply_text)

            # 4) 验证 max_tokens 附带截断提示
            max_res = await client.prompt(session_id=sid, prompt_text="CMD:MAX_TOKENS")
            self.assertIn("单轮输出长度上限", max_res.reply_text)

            # 校验 session/set_config_option 与 session/set_mode 已调用
            st = self._read_fake_acp_state()
            tags = [e["tag"] for e in st["events"]]
            self.assertIn("session/set_config_option", tags)
            self.assertIn("session/set_mode", tags)
        finally:
            await client.close()

        # 5) 验证不支持图片的 CLI 自动降级为文本附加提示
        no_img_cfg = self._make_agent_cfg(
            "agy_no_img",
            extra_env={"FAKE_ACP_SUPPORTS_IMAGE": "0"},
        )
        client2 = ACPClient(no_img_cfg)
        try:
            sid2, _, _ = await client2.ensure_session()
            res2 = await client2.prompt(
                session_id=sid2,
                prompt_text="看图说话",
                images=[
                    CLIImageInput(
                        mime_type="image/png",
                        data_base64=base64.b64encode(b"1234").decode("ascii"),
                        size_bytes=4,
                    )
                ],
            )
            self.assertIn("(img=0)", res2.reply_text)
            st2 = self._read_fake_acp_state()
            last_prompt = [e["detail"] for e in st2["events"] if e["tag"] == "prompt"][-1]
            self.assertEqual(last_prompt["image_count"], 0)
            self.assertIn("当前 CLI 不支持直接视觉输入", last_prompt["text_preview"])
        finally:
            await client2.close()

    # ------------------------------------------------------------------
    # 3. 会话生命周期、空闲回收、session/load 重放抑制与 max_concurrent_processes=1 LRU 驱逐
    # ------------------------------------------------------------------

    async def test_session_pool_idle_reap_load_replay_suppression_recreate_and_lru_eviction(
        self,
    ) -> None:
        now = 1000.0

        def _clock() -> float:
            return now

        pool_state_path = self.root / "data" / "cli_sessions.json"
        agent_a = self._make_agent_cfg("agy_a", permission_policy="readonly", idle_timeout_seconds=60.0)
        agent_b = self._make_agent_cfg("agy_b", permission_policy="readonly", idle_timeout_seconds=60.0)

        pool = ACPSessionPool(
            {"agy_a": agent_a, "agy_b": agent_b},
            max_concurrent_processes=1,
            acquire_timeout_seconds=5.0,
            state_file=pool_state_path,
            clock=_clock,
        )
        try:
            # 第 1 轮：新建会话，注入 <qq_bot_system_context>
            r1 = await pool.run_turn(
                CLITurnRequest(
                    agent_name="agy_a",
                    conversation_key="grp_1",
                    prompt="第一轮提问",
                    system_context="SOUL_MARKER:V1",
                )
            )
            sid_g1 = r1.external_session_id
            self.assertTrue(sid_g1.startswith("acp_sess_"))
            self.assertIn("第二段(SYS=YES|SOUL_MARKER:V1)", r1.reply_text)
            self.assertEqual(pool.active_process_count(), 1)

            # 第 2 轮（同进程续聊）：不应重复注入 <qq_bot_system_context>
            now += 5.0
            r2 = await pool.run_turn(
                CLITurnRequest(
                    agent_name="agy_a",
                    conversation_key="grp_1",
                    prompt="第二轮追问",
                    system_context="SOUL_MARKER:V1",
                )
            )
            self.assertEqual(r2.external_session_id, sid_g1)
            self.assertIn("第二段(SYS=NO)", r2.reply_text)

            # 模拟空闲超过 60s 触发回收：进程关闭释放内存，但 cli_sessions.json 仍保留 sid_g1
            now += 120.0
            reaped = await pool.reap_idle_once(now)
            self.assertEqual(reaped, 1)
            self.assertEqual(pool.active_process_count(), 0)
            self.assertEqual(pool.get_session_id("agy_a", "grp_1"), sid_g1)
            self.assertTrue(pool_state_path.is_file())

            # 第 3 轮：新拉起子进程并通过 session/load 恢复 sid_g1；
            # Fake ACP 会在 session/load 期间重放两条 REPLAYED_HISTORY_MUST_BE_SUPPRESSED，必须被完全丢弃！
            r3 = await pool.run_turn(
                CLITurnRequest(
                    agent_name="agy_a",
                    conversation_key="grp_1",
                    prompt="空闲恢复后的第三轮",
                    system_context="SOUL_MARKER:V1",
                )
            )
            self.assertEqual(r3.external_session_id, sid_g1)
            self.assertNotIn("REPLAYED_HISTORY_MUST_BE_SUPPRESSED", r3.reply_text)
            self.assertIn("第二段(SYS=NO)", r3.reply_text)

            # 验证 max_concurrent_processes=1 下的 LRU 空闲驱逐：请求 grp_2 会驱逐空闲的 grp_1 进程但保留其 session_id
            now += 2.0
            r_b1 = await pool.run_turn(
                CLITurnRequest(
                    agent_name="agy_b",
                    conversation_key="grp_2",
                    prompt="另一群请求触发 LRU 驱逐",
                    system_context="SOUL_MARKER:B1",
                )
            )
            self.assertNotEqual(r_b1.external_session_id, sid_g1)
            self.assertEqual(pool.active_process_count(), 1)
            self.assertEqual(pool.get_session_id("agy_a", "grp_1"), sid_g1)

            # 再次请求 grp_1：自动驱逐 grp_2 并再次 session/load 恢复 sid_g1
            now += 2.0
            r4 = await pool.run_turn(
                CLITurnRequest(
                    agent_name="agy_a",
                    conversation_key="grp_1",
                    prompt="LRU 切回 grp_1",
                    system_context="SOUL_MARKER:V1",
                )
            )
            self.assertEqual(r4.external_session_id, sid_g1)
            self.assertNotIn("REPLAYED_HISTORY_MUST_BE_SUPPRESSED", r4.reply_text)
        finally:
            await pool.close()

        # 验证 session/load 失败（如上游会话已过期清理）自动回退 session/new 并重注 <qq_bot_system_context>
        fail_load_agent = self._make_agent_cfg(
            "agy_a",
            permission_policy="readonly",
            extra_env={"FAKE_ACP_FAIL_LOAD": "1"},
        )
        pool2 = ACPSessionPool(
            {"agy_a": fail_load_agent},
            max_concurrent_processes=1,
            state_file=pool_state_path,  # 复用已持久化的 sid_g1
        )
        try:
            r_recreated = await pool2.run_turn(
                CLITurnRequest(
                    agent_name="agy_a",
                    conversation_key="grp_1",
                    prompt="上游会话丢失后自动重建",
                    system_context="SOUL_MARKER:RECREATED",
                )
            )
            self.assertTrue(r_recreated.session_was_recreated)
            self.assertNotEqual(r_recreated.external_session_id, sid_g1)
            self.assertIn("第二段(SYS=YES|SOUL_MARKER:RECREATED)", r_recreated.reply_text)
        finally:
            await pool2.close()

    # ------------------------------------------------------------------
    # 4. 权限矩阵、宿主机上限防越权、桥接流式审批与双 HTTP 客户端（stdlib + httpx）联调
    # ------------------------------------------------------------------

    async def _run_bridge_end_to_end_suite(self, *, prefer_httpx: bool) -> None:
        bridge_secret = "bridge-shared-secret-token-v040"
        bridge_cfg = CLIBridgeServerConfig(
            host="127.0.0.1",
            port=0,
            secret=bridge_secret,
            state_file=self.root / f"bridge_sessions_{prefer_httpx}.json",
            max_concurrent_processes=2,
            acquire_timeout_seconds=10.0,
            agents={
                "agy_casual": self._make_agent_cfg("agy_casual", permission_policy="readonly"),
                "agy_deny": self._make_agent_cfg("agy_deny", permission_policy="deny_all"),
                "agy_work": self._make_agent_cfg("agy_work", permission_policy="approve_writes"),
            },
        )
        server = CLIBridgeServer(bridge_cfg)
        await server.start()
        try:
            # 1) 错误密钥必须 401 鉴权失败，且错误信息不得泄露密钥本身
            bad_client = RemoteCLIBridgeBackend(
                CLIBridgeConfig(base_url=server.base_url, secret="wrong-secret-val"),
                prefer_httpx=prefer_httpx,
            )
            with self.assertRaises(CLIBackendError) as bad_ctx:
                await bad_client.run_turn(
                    CLITurnRequest(
                        agent_name="agy_casual",
                        conversation_key="grp_c",
                        prompt="hello",
                    )
                )
            self.assertEqual(bad_ctx.exception.code, "bridge_auth_failed")
            self.assertNotIn("wrong-secret-val", bad_ctx.exception.message)
            self.assertNotIn(bridge_secret, bad_ctx.exception.message)

            # 2) 宿主机权限硬上限：客户端传 allow_all 给 casual，宿主机必须强制收敛为 readonly
            client = RemoteCLIBridgeBackend(
                CLIBridgeConfig(base_url=server.base_url, secret=bridge_secret),
                prefer_httpx=prefer_httpx,
            )
            self.assertEqual(client.uses_httpx, prefer_httpx)

            health = await client.health()
            self.assertTrue(health["ok"])
            self.assertIn("agy_casual", health["agents"])

            ro_res = await client.run_turn(
                CLITurnRequest(
                    agent_name="agy_casual",
                    conversation_key="grp_casual",
                    prompt="CMD:PERM_MATRIX",
                    permission_policy="allow_all",  # 企图越权
                )
            )
            ro_outcomes = json.loads(ro_res.reply_text)
            self.assertEqual(ro_outcomes["read"], "opt_allow_once")
            self.assertEqual(ro_outcomes["search"], "opt_allow_once")
            self.assertEqual(ro_outcomes["edit"], "opt_reject_once")
            self.assertEqual(ro_outcomes["execute"], "opt_reject_once")

            # 3) deny_all 全部拒绝（包括 read）
            deny_res = await client.run_turn(
                CLITurnRequest(
                    agent_name="agy_deny",
                    conversation_key="grp_deny",
                    prompt="CMD:PERM_MATRIX",
                    permission_policy="allow_all",
                )
            )
            deny_outcomes = json.loads(deny_res.reply_text)
            for k in ("read", "search", "edit", "execute"):
                self.assertEqual(deny_outcomes[k], "opt_reject_once")

            # 4) Orchestrator + RemoteCLIBridgeBackend + ApprovalMiddleware 全链路联调
            bot_data = self.root / f"bot_data_{prefer_httpx}"
            (bot_data / "SOUL.md").parent.mkdir(parents=True, exist_ok=True)
            (bot_data / "SOUL.md").write_text("SOUL_MARKER:INITIAL_PERSONA", encoding="utf-8")

            bot_cfg = load_config_from_dict(
                {
                    "data_dir": str(bot_data),
                    "skills_dir": str(BOT_ROOT / "skills"),
                    "qq": {
                        "app_id": "app_040",
                        "client_secret": "qq_sec_040",
                        "group_policy": "allowlist",
                        "allowed_groups": ["grp_casual", "grp_work"],
                        "dm_policy": "allowlist",
                        "dm_allowed_users": ["u_dm_owner"],
                        "admin_users": ["u_admin"],
                        "dm_profile": "work",
                        "debounce_seconds": 0.0,
                    },
                    "cli_bridge": {
                        "base_url": server.base_url,
                        "secret": bridge_secret,
                        "timeout_seconds": 60.0,
                    },
                    "cli_agents": {
                        "agy_casual": {
                            "mode": "remote_bridge",
                            "remote_agent": "agy_casual",
                            "permission_policy": "readonly",
                        },
                        "agy_work": {
                            "mode": "remote_bridge",
                            "remote_agent": "agy_work",
                            "permission_policy": "approve_writes",
                        },
                    },
                    "models": {
                        "main_work": {
                            "driver": "openai_chat",
                            "model": "deepseek-never-call",
                            "api_key": "k_unused",
                        }
                    },
                    "profiles": {
                        "casual": {
                            "backend": "cli",
                            "cli_agent": "agy_casual",
                            "model": "main_work",
                        },
                        "work": {
                            "backend": "cli",
                            "cli_agent": "agy_work",
                            "model": "main_work",
                            "workspace": {"enabled": True, "scope": "work"},
                        },
                    },
                    "groups": {
                        "grp_casual": {"profile": "casual"},
                        "grp_work": {"profile": "work"},
                    },
                },
                base_dir=self.root,
            )

            gw = _FakeGateway()
            forbidden_drv = _ForbiddenBuiltinDriver()
            spy_reg = _SpyDriverRegistry(forbidden_drv)
            orch = GroupChatOrchestrator(
                bot_cfg,
                gateway=gw,  # type: ignore[arg-type]
                driver_registry=spy_reg,
                cli_backend=client,
            )
            try:
                t0 = 1_700_000_000.0
                # 4a) work 群发起写文件操作 -> 触发 QQ 审批单 -> 非发起人尝试批准被拒 -> 发起人 /approve 放行
                gw.approval_event.clear()
                turn_task = asyncio.create_task(
                    orch.handle_inbound_event(
                        InboundGroupEvent(
                            event_type="GROUP_AT_MESSAGE_CREATE",
                            group_id="grp_work",
                            message_id="m_w1",
                            sender_id="u_alice",
                            sender_name="Alice",
                            content="@Bot CMD:WRITE_FILE",
                            clean_text="CMD:WRITE_FILE",
                            mentions_bot=True,
                            sent_at=t0,
                        )
                    )
                )
                await asyncio.wait_for(gw.approval_event.wait(), timeout=8.0)
                self.assertEqual(len(gw.sent_approvals), 1)
                apr_code = gw.sent_approvals[-1]["code"]
                self.assertTrue(apr_code.startswith("APR-"))
                # 参数摘要必须隐藏 token
                self.assertNotIn("sensitive_val_123", gw.sent_approvals[-1]["prompt_text"])

                # 旁人 Bob 尝试抢点按钮与发 /approve 均必须被拒绝
                await orch.handle_interaction_event(
                    InteractionEvent(
                        interaction_id="inter_bob",
                        group_id="grp_work",
                        sender_id="u_bob",
                        button_data=f"approve:{apr_code}",
                    )
                )
                self.assertIn("只有发起本轮请求的成员", gw.sent_texts[-1]["text"])

                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_bob_try",
                        sender_id="u_bob",
                        sender_name="Bob",
                        content=f"@Bot /approve {apr_code}",
                        clean_text=f"/approve {apr_code}",
                        mentions_bot=True,
                        sent_at=t0 + 1.0,
                    )
                )
                self.assertIn("只有发起本轮请求的成员", gw.sent_texts[-1]["text"])

                # 发起人 Alice 发送 /approve APR-XXXXXXXX（绕过同群 FIFO 锁绿色通道！）
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_alice_ok",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content=f"@Bot /approve {apr_code}",
                        clean_text=f"/approve {apr_code}",
                        mentions_bot=True,
                        sent_at=t0 + 2.0,
                    )
                )
                await asyncio.wait_for(turn_task, timeout=8.0)
                self.assertIn("WRITE_RESULT:opt_allow_once", gw.sent_texts[-1]["text"])

                # 4b) 第二次写操作 -> 发起人发送 /deny APR-XXXXXXXX -> ACP 收到 opt_reject_once
                gw.approval_event.clear()
                turn_task_deny = asyncio.create_task(
                    orch.handle_inbound_event(
                        InboundGroupEvent(
                            event_type="GROUP_AT_MESSAGE_CREATE",
                            group_id="grp_work",
                            message_id="m_w2",
                            sender_id="u_alice",
                            sender_name="Alice",
                            content="@Bot CMD:WRITE_FILE",
                            clean_text="CMD:WRITE_FILE",
                            mentions_bot=True,
                            sent_at=t0 + 10.0,
                        )
                    )
                )
                await asyncio.wait_for(gw.approval_event.wait(), timeout=8.0)
                deny_code = gw.sent_approvals[-1]["code"]
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_alice_deny",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content=f"@Bot /deny {deny_code}",
                        clean_text=f"/deny {deny_code}",
                        mentions_bot=True,
                        sent_at=t0 + 11.0,
                    )
                )
                await asyncio.wait_for(turn_task_deny, timeout=8.0)
                self.assertIn("WRITE_RESULT:opt_reject_once", gw.sent_texts[-1]["text"])

                # 4c) /stop 绿色通道绕过同群 FIFO 锁立即取消慢任务（同时测试非发起人被拒、发起人成功取消）
                slow_task = asyncio.create_task(
                    orch.handle_inbound_event(
                        InboundGroupEvent(
                            event_type="GROUP_AT_MESSAGE_CREATE",
                            group_id="grp_work",
                            message_id="m_slow",
                            sender_id="u_alice",
                            sender_name="Alice",
                            content="@Bot CMD:SLEEP_CANCEL",
                            clean_text="CMD:SLEEP_CANCEL",
                            mentions_bot=True,
                            sent_at=t0 + 20.0,
                        )
                    )
                )
                for _ in range(50):
                    if "grp_work" in orch._active_cli_turns:
                        break
                    await asyncio.sleep(0.02)
                self.assertIn("grp_work", orch._active_cli_turns)

                # 普通旁人发 /stop 被拒
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_stop_bob",
                        sender_id="u_bob",
                        sender_name="Bob",
                        content="@Bot /stop",
                        clean_text="/stop",
                        mentions_bot=True,
                        sent_at=t0 + 21.0,
                    )
                )
                self.assertIn("权限不足", gw.sent_texts[-1]["text"])

                # 管理员（或发起人）发 /stop 立即中断任务
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_stop_admin",
                        sender_id="u_admin",
                        sender_name="Admin",
                        content="@Bot /stop",
                        clean_text="/stop",
                        mentions_bot=True,
                        sent_at=t0 + 22.0,
                    )
                )
                await asyncio.wait_for(slow_task, timeout=8.0)
                recent_texts = "\n".join(x["text"] for x in gw.sent_texts[-3:])
                self.assertIn("已发送停止信号", recent_texts)
                self.assertIn("⏹️ 已取消当前 CLI 任务", recent_texts)

                # 空闲时再发 /stop 提示当前无任务
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_stop_idle",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content="@Bot /stop",
                        clean_text="/stop",
                        mentions_bot=True,
                        sent_at=t0 + 25.0,
                    )
                )
                self.assertIn("当前没有正在运行的任务", gw.sent_texts[-1]["text"])

                # 4d) 斜杠指令验证：/help、/status、/model、/reload、/reset、12h 会话轮换与图片预取透传
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_help",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content="@Bot /help",
                        clean_text="/help",
                        mentions_bot=True,
                        sent_at=t0 + 30.0,
                    )
                )
                self.assertIn("/stop", gw.sent_texts[-1]["text"])

                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_status",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content="@Bot /status",
                        clean_text="/status",
                        mentions_bot=True,
                        sent_at=t0 + 31.0,
                    )
                )
                self.assertIn("CLI (agy_work, remote_bridge)", gw.sent_texts[-1]["text"])
                self.assertIn("桥接健康：正常", gw.sent_texts[-1]["text"])

                # /model 在 CLI Profile 下即使管理员调用也提示服务器配置托管，严禁群内切引擎
                for m_cmd in ("/model", "/model main_work"):
                    await orch.handle_inbound_event(
                        InboundGroupEvent(
                            event_type="GROUP_AT_MESSAGE_CREATE",
                            group_id="grp_work",
                            message_id=f"m_mod_{m_cmd}",
                            sender_id="u_admin",
                            sender_name="Admin",
                            content=f"@Bot {m_cmd}",
                            clean_text=m_cmd,
                            mentions_bot=True,
                            sent_at=t0 + 32.0,
                        )
                    )
                    self.assertIn("服务器配置的 CLI 引擎", gw.sent_texts[-1]["text"])

                # 修改 SOUL.md 后管理员执行 /reload -> 下一轮对话在同一会话上强制重注最新 SOUL_MARKER
                (bot_data / "SOUL.md").write_text("SOUL_MARKER:HOT_RELOADED_V2", encoding="utf-8")
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_reload",
                        sender_id="u_admin",
                        sender_name="Admin",
                        content="@Bot /reload",
                        clean_text="/reload",
                        mentions_bot=True,
                        sent_at=t0 + 35.0,
                    )
                )
                self.assertIn("已热重载", gw.sent_texts[-1]["text"])

                fake_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRfake"
                orch.media_store.dns_resolver = lambda _h: ["93.184.216.34"]
                orch._media_fetcher = lambda _url, _hdrs, _limit: FetchedMedia(
                    data=fake_png,
                    content_type="image/png",
                )
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_after_reload",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content="@Bot 热重载后带图提问",
                        clean_text="热重载后带图提问",
                        mentions_bot=True,
                        private_attachments=[
                            AttachmentMeta(
                                filename="arch.png",
                                content_type="image/png",
                                size_bytes=len(fake_png),
                                download_url="https://multimedia.nt.qq.com.cn/download?appid=1",
                            )
                        ],
                        sent_at=t0 + 40.0,
                    )
                )
                reload_reply = gw.sent_texts[-1]["text"]
                self.assertIn("(img=1)", reload_reply)
                self.assertIn("SYS=YES|SOUL_MARKER:HOT_RELOADED_V2", reload_reply)
                sid_before_reset = server.pool.get_session_id("agy_work", "grp_work")
                self.assertIsNotNone(sid_before_reset)

                # /reset 异步重置上游 CLI 会话并清除持久化 session_id
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_reset",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content="@Bot /reset",
                        clean_text="/reset",
                        mentions_bot=True,
                        sent_at=t0 + 50.0,
                    )
                )
                self.assertIn("上游 CLI 会话", gw.sent_texts[-1]["text"])
                self.assertIsNone(server.pool.get_session_id("agy_work", "grp_work"))

                # 重置后新一轮获得全新 session_id，再模拟 >12h 会话轮换同样重置上游 session_id
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_new_s1",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content="@Bot 新会话第一句",
                        clean_text="新会话第一句",
                        mentions_bot=True,
                        sent_at=t0 + 60.0,
                    )
                )
                sid_after_reset = server.pool.get_session_id("agy_work", "grp_work")
                self.assertIsNotNone(sid_after_reset)
                self.assertNotEqual(sid_after_reset, sid_before_reset)

                # 推进 13 小时 (>12h) 触发会话自动轮换 -> 同步重建上游 CLI 会话
                await orch.handle_inbound_event(
                    InboundGroupEvent(
                        event_type="GROUP_AT_MESSAGE_CREATE",
                        group_id="grp_work",
                        message_id="m_after_13h",
                        sender_id="u_alice",
                        sender_name="Alice",
                        content="@Bot 十三小时后的提问",
                        clean_text="十三小时后的提问",
                        mentions_bot=True,
                        sent_at=t0 + 60.0 + 13 * 3600.0,
                    )
                )
                sid_after_13h = server.pool.get_session_id("agy_work", "grp_work")
                self.assertIsNotNone(sid_after_13h)
                self.assertNotEqual(sid_after_13h, sid_after_reset)

                # 全程内置 ModelDriver 零调用！
                self.assertEqual(spy_reg.get_or_create_calls, 0)
                self.assertEqual(forbidden_drv.calls, 0)
            finally:
                await orch.shutdown()
        finally:
            await server.stop()

    async def test_bridge_end_to_end_stdlib_http_client(self) -> None:
        await self._run_bridge_end_to_end_suite(prefer_httpx=False)

    @unittest.skipUnless(_HAS_HTTPX, "httpx not installed in pure-stdlib environment")
    async def test_bridge_end_to_end_httpx_streaming_client(self) -> None:
        await self._run_bridge_end_to_end_suite(prefer_httpx=True)

    # ------------------------------------------------------------------
    # 5. LocalACPBackend 进程内直连模式 + 认证/超时/断连/空回复故障直报（零静默回退）
    # ------------------------------------------------------------------

    async def test_local_acp_mode_auth_timeout_empty_disconnect_zero_fallback(self) -> None:
        # 1) 验证配置了正确 auth_method 时自动通过 authenticate 握手
        auth_ok_cfg = self._make_agent_cfg(
            "agy_auth_ok",
            permission_policy="readonly",
            auth_method="api-key",
            extra_env={
                "FAKE_ACP_REQUIRE_AUTH": "1",
                "FAKE_ACP_ALLOW_AUTH_METHOD": "api-key",
            },
        )
        local_ok = LocalACPBackend.from_agents({"agy_auth_ok": auth_ok_cfg})
        try:
            ok_res = await local_ok.run_turn(
                CLITurnRequest(
                    agent_name="agy_auth_ok",
                    conversation_key="c2c:u_owner",
                    prompt="认证后正常对话",
                )
            )
            self.assertIn("第一段", ok_res.reply_text)
        finally:
            await local_ok.close()

        # 2) Orchestrator 挂载各种异常 CLI Agent（未登录 -32000、空回复、执行超时、桥接断连），
        #    断言全部直报脱敏中文错误，且绝不调用内置 DeepSeek ModelDriver！
        bot_cfg = load_config_from_dict(
            {
                "data_dir": str(self.root / "err_bot_data"),
                "skills_dir": str(BOT_ROOT / "skills"),
                "qq": {
                    "group_policy": "open",
                    "debounce_seconds": 0.0,
                },
                "cli_bridge": {
                    "base_url": "http://127.0.0.1:1",  # 故意不可达端口
                    "secret": "SECRET_BRIDGE_KEY_NEVER_SHOW",
                    "timeout_seconds": 3.0,
                },
                "cli_agents": {
                    "cli_unauth": {
                        "mode": "local_acp",
                        "command": sys.executable,
                        "args": ["-u", str(self.fake_acp_script)],
                        "permission_policy": "readonly",
                        "env": {
                            "FAKE_ACP_STATE_FILE": str(self.acp_state_file),
                            "FAKE_ACP_REQUIRE_AUTH": "1",
                        },
                    },
                    "cli_fast_timeout": {
                        "mode": "local_acp",
                        "command": sys.executable,
                        "args": ["-u", str(self.fake_acp_script)],
                        "permission_policy": "readonly",
                        "turn_timeout_seconds": 0.35,
                        "env": {"FAKE_ACP_STATE_FILE": str(self.acp_state_file)},
                    },
                    "cli_dead_bridge": {
                        "mode": "remote_bridge",
                        "remote_agent": "agy_casual",
                        "permission_policy": "readonly",
                    },
                },
                "models": {
                    "fallback_trap": {
                        "driver": "openai_chat",
                        "model": "deepseek-chat",
                        "api_key": "trap_key",
                    }
                },
                "profiles": {
                    "p_unauth": {"backend": "cli", "cli_agent": "cli_unauth", "model": "fallback_trap"},
                    "p_timeout": {"backend": "cli", "cli_agent": "cli_fast_timeout", "model": "fallback_trap"},
                    "p_dead": {"backend": "cli", "cli_agent": "cli_dead_bridge", "model": "fallback_trap"},
                },
                "default_profile": "p_unauth",
                "groups": {
                    "g_unauth": {"profile": "p_unauth"},
                    "g_timeout": {"profile": "p_timeout"},
                    "g_dead": {"profile": "p_dead"},
                },
            },
            base_dir=self.root,
        )

        gw = _FakeGateway()
        forbidden_drv = _ForbiddenBuiltinDriver()
        spy_reg = _SpyDriverRegistry(forbidden_drv)
        orch = GroupChatOrchestrator(
            bot_cfg,
            gateway=gw,  # type: ignore[arg-type]
            driver_registry=spy_reg,
        )
        try:
            # 2a) -32000 Authentication required -> 脱敏提示服务器登录，不泄露 leaked_secret_xyz
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="g_unauth",
                    message_id="m_e1",
                    sender_id="u1",
                    sender_name="U1",
                    content="@Bot 你好",
                    clean_text="你好",
                    mentions_bot=True,
                )
            )
            msg_unauth = gw.sent_texts[-1]["text"]
            self.assertIn("⚠️ CLI 引擎（cli_unauth）调用失败", msg_unauth)
            self.assertIn("尚未登录或凭证已失效", msg_unauth)
            self.assertNotIn("leaked_secret_xyz", msg_unauth)

            # 2b) 空回复 -> 直报空回复错误
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="g_timeout",
                    message_id="m_e2",
                    sender_id="u1",
                    sender_name="U1",
                    content="@Bot CMD:EMPTY",
                    clean_text="CMD:EMPTY",
                    mentions_bot=True,
                )
            )
            msg_empty = gw.sent_texts[-1]["text"]
            self.assertIn("⚠️ CLI 引擎（cli_fast_timeout）调用失败", msg_empty)
            self.assertIn("空回复", msg_empty)

            # 2c) 回合执行超时 -> 自动触发取消并直报超时
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="g_timeout",
                    message_id="m_e3",
                    sender_id="u1",
                    sender_name="U1",
                    content="@Bot CMD:HANG_TIMEOUT",
                    clean_text="CMD:HANG_TIMEOUT",
                    mentions_bot=True,
                )
            )
            msg_timeout = gw.sent_texts[-1]["text"]
            self.assertIn("⚠️ CLI 引擎（cli_fast_timeout）调用失败", msg_timeout)
            self.assertIn("超时", msg_timeout)

            # 2d) 桥接服务不可达 -> 直报连接失败且绝不泄露 CLI_BRIDGE_SECRET
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="g_dead",
                    message_id="m_e4",
                    sender_id="u1",
                    sender_name="U1",
                    content="@Bot 测试断连",
                    clean_text="测试断连",
                    mentions_bot=True,
                )
            )
            msg_dead = gw.sent_texts[-1]["text"]
            self.assertIn("⚠️ CLI 引擎（cli_dead_bridge）调用失败", msg_dead)
            self.assertNotIn("SECRET_BRIDGE_KEY_NEVER_SHOW", msg_dead)

            # 核心红线断言：任何故障场景下内置 DeepSeek/OpenAI ModelDriver 调用次数必须严格为 0！
            self.assertEqual(spy_reg.get_or_create_calls, 0)
            self.assertEqual(forbidden_drv.calls, 0)
        finally:
            await orch.shutdown()

    async def test_cli_document_prefetch_bridge_staging_sanitization_and_ttl(self) -> None:
        """端到端验证：QQ 独立上传 PDF（content_type='file'）-> 增量时间线自动预取 -> 桥接安全落盘 -> readonly ACP 读取 -> 路径穿越防卫 -> 过期清理。"""
        from qq_bot.core.orchestrator import is_readable_document_attachment

        self.assertTrue(is_readable_document_attachment("sleep_is_all_you_need(1).pdf", "file"))
        self.assertTrue(is_readable_document_attachment("notes.md", "application/octet-stream"))
        self.assertFalse(is_readable_document_attachment("clip.mp4", "file"))
        self.assertFalse(is_readable_document_attachment("pic.png", "image/png", is_image=True))

        agent_cwd = self.root / "casual_ws"
        agent_cwd.mkdir(parents=True, exist_ok=True)
        base_ts = 1_760_000_000.0
        fake_now = [base_ts]

        bridge_cfg = load_cli_bridge_config_from_dict(
            {
                "server": {
                    "host": "127.0.0.1",
                    "port": 0,
                    "secret": "BRIDGE_DOC_TEST_SECRET",
                    "state_file": str(self.root / "bridge_doc_sessions.json"),
                },
                "agents": {
                    "agy_casual": {
                        "protocol": "acp",
                        "command": sys.executable,
                        "args": ["-u", str(self.fake_acp_script)],
                        "cwd": str(agent_cwd),
                        "permission_policy": "readonly",
                        "attachment_ttl_hours": 1.0,
                        "env": {"FAKE_ACP_STATE_FILE": str(self.acp_state_file)},
                    }
                },
            },
            base_dir=self.root,
        )
        bridge_srv = CLIBridgeServer(bridge_cfg, clock=lambda: fake_now[0])
        await bridge_srv.start()

        bot_cfg = load_config_from_dict(
            {
                "data_dir": str(self.root / "bot_doc_data"),
                "skills_dir": str(BOT_ROOT / "skills"),
                "qq": {
                    "app_id": "app_doc",
                    "client_secret": "sec_doc",
                    "group_policy": "open",
                    "debounce_seconds": 0.0,
                },
                "cli_bridge": {
                    "base_url": bridge_srv.base_url,
                    "secret": "BRIDGE_DOC_TEST_SECRET",
                },
                "cli_agents": {
                    "agy_casual": {
                        "mode": "remote_bridge",
                        "remote_agent": "agy_casual",
                        "permission_policy": "readonly",
                    }
                },
                "models": {
                    "fallback_unused": {"driver": "openai_chat", "model": "deepseek-flash", "api_key": "k"}
                },
                "profiles": {
                    "casual": {
                        "backend": "cli",
                        "cli_agent": "agy_casual",
                        "model": "fallback_unused",
                    }
                },
                "default_profile": "casual",
            },
            base_dir=self.root,
        )

        pdf_bytes = b"%PDF-1.4\nSleep Is All You Need - Paper Abstract Test Content\n%%EOF"
        evil_bytes = b"# Quoted Traversal Note\nSafe inside staging dir!"

        def _fake_media_fetcher(url: str, headers: Dict[str, str], max_bytes: int) -> FetchedMedia:
            if "sleep.pdf" in url:
                return FetchedMedia(data=pdf_bytes, content_type="application/octet-stream")
            if "evil.md" in url:
                return FetchedMedia(data=evil_bytes, content_type="file")
            raise AssertionError(f"Unexpected media URL fetched: {url}")

        gw = _FakeGateway()
        orch = GroupChatOrchestrator(
            bot_cfg,
            gateway=gw,  # type: ignore[arg-type]
            media_fetcher=_fake_media_fetcher,
        )
        orch.media_store.dns_resolver = lambda _h: ["93.184.216.34"]
        try:
            # 1) 群友单独上传 PDF（mentions_bot=False, content_type='file'）+ 同时发了一个 mp4（应被忽略）+ 超大 PDF（应出跳过提示）
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_MESSAGE_CREATE",
                    group_id="g_doc_1",
                    message_id="m_pdf_1",
                    sender_id="u_alice",
                    sender_name="Alice",
                    content="",
                    clean_text="",
                    mentions_bot=False,
                    attachment_summary="[附件: sleep_is_all_you_need(1).pdf]\n[附件: huge.pdf]\n[附件: demo.mp4]",
                    private_attachments=[
                        AttachmentMeta(
                            filename="sleep_is_all_you_need(1).pdf",
                            content_type="file",
                            size_bytes=len(pdf_bytes),
                            download_url="https://cdn.example.com/sleep.pdf",
                            source="message",
                        ),
                        AttachmentMeta(
                            filename="huge.pdf",
                            content_type="file",
                            size_bytes=18 * 1024 * 1024,
                            download_url="https://cdn.example.com/huge.pdf",
                            source="message",
                        ),
                        AttachmentMeta(
                            filename="demo.mp4",
                            content_type="file",
                            size_bytes=5 * 1024 * 1024,
                            download_url="https://cdn.example.com/demo.mp4",
                            source="message",
                        ),
                    ],
                    sent_at=base_ts,
                )
            )
            # 另有一条早先带恶意路径遍历文件名的消息，随后被显式引用
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_MESSAGE_CREATE",
                    group_id="g_doc_1",
                    message_id="m_evil_quote",
                    sender_id="u_bob",
                    sender_name="Bob",
                    content="旧文档",
                    clean_text="旧文档",
                    mentions_bot=False,
                    attachment_summary="[附件: ../../evil.md]",
                    private_attachments=[
                        AttachmentMeta(
                            filename="../../evil.md",
                            content_type="file",
                            size_bytes=len(evil_bytes),
                            download_url="https://cdn.example.com/evil.md",
                            source="message",
                        )
                    ],
                    sent_at=base_ts - 5_000.0,  # 超过 30 分钟，仅靠 reply_to_id 命中
                )
            )

            # 2) 未引用最近 PDF 直接闲聊（不应触发自动下载！防止误下载无关文档）
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="g_doc_1",
                    message_id="m_unrelated_chat",
                    sender_id="u_alice",
                    sender_name="Alice",
                    content="@Bot CMD:READ_STAGED 今天天气怎么样",
                    clean_text="CMD:READ_STAGED 今天天气怎么样",
                    mentions_bot=True,
                    sent_at=base_ts + 30.0,
                )
            )
            unrelated_json = json.loads(gw.sent_texts[-1]["text"])
            self.assertEqual(unrelated_json["staged_count"], 0)

            # 3) 显式引用旧文档（含路径遍历文件名）+ 本条直带 PDF/超大文档 -> 精确预取、安全消毒并跳过超大文件
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="g_doc_1",
                    message_id="m_ask_doc",
                    sender_id="u_alice",
                    sender_name="Alice",
                    content="@Bot CMD:READ_STAGED 帮我总结这些文档",
                    clean_text="CMD:READ_STAGED 帮我总结这些文档",
                    mentions_bot=True,
                    reply_to_id="m_evil_quote",
                    attachment_summary="[附件: sleep_is_all_you_need(1).pdf]\n[附件: huge.pdf]",
                    private_attachments=[
                        AttachmentMeta(
                            filename="sleep_is_all_you_need(1).pdf",
                            content_type="file",
                            size_bytes=len(pdf_bytes),
                            download_url="https://cdn.example.com/sleep.pdf",
                            source="message",
                        ),
                        AttachmentMeta(
                            filename="huge.pdf",
                            content_type="file",
                            size_bytes=18 * 1024 * 1024,
                            download_url="https://cdn.example.com/huge.pdf",
                            source="message",
                        ),
                    ],
                    sent_at=base_ts + 90.0,
                )
            )

            reply_json = json.loads(gw.sent_texts[-1]["text"])
            self.assertTrue(reply_json["perm_ok"])
            self.assertEqual(reply_json["staged_count"], 2)
            self.assertTrue(reply_json["has_skip_notice"])

            staged_paths = [Path(f["path"]).resolve() for f in reply_json["files"]]
            staging_root = (agent_cwd / "qq_attachments").resolve()
            for sp in staged_paths:
                self.assertTrue(sp.is_relative_to(staging_root))
                self.assertTrue(sp.is_file())
                self.assertNotIn("..", sp.name)

            joined_previews = " ".join(f["preview"] for f in reply_json["files"])
            self.assertIn("Sleep Is All You Need", joined_previews)
            self.assertIn("Quoted Traversal Note", joined_previews)

            # 4) 额外验证真实 QQ 场景：msg_elements 带 msg_idx 的内联引用附件（即使无 message_reference 也能命中）
            from qq_bot.gateway.qq_official import _extract_reply_to_id

            self.assertEqual(
                _extract_reply_to_id(
                    {
                        "msg_elements": [
                            {
                                "msg_idx": "REFIDX_TEST_QUOTED_PDF",
                                "attachments": [{"filename": "sleep_is_all_you_need(1).pdf", "content_type": "file"}],
                            }
                        ]
                    }
                ),
                "REFIDX_TEST_QUOTED_PDF",
            )
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="g_doc_1",
                    message_id="m_inline_quoted_pdf",
                    sender_id="u_alice",
                    sender_name="Alice",
                    content="@Bot CMD:READ_STAGED 这下看得到不",
                    clean_text="CMD:READ_STAGED 这下看得到不",
                    mentions_bot=True,
                    reply_to_id="",  # 故意置空，验证 ev.persisted_row_id 上的 source='quoted' 仍能直接预取
                    private_attachments=[
                        AttachmentMeta(
                            filename="sleep_is_all_you_need(1).pdf",
                            content_type="file",
                            size_bytes=len(pdf_bytes),
                            download_url="https://cdn.example.com/sleep.pdf",
                            source="quoted",
                            quoted_message_id="REFIDX_TEST_QUOTED_PDF",
                        )
                    ],
                    sent_at=base_ts + 120.0,
                )
            )
            inline_json = json.loads(gw.sent_texts[-1]["text"])
            self.assertTrue(inline_json["perm_ok"])
            self.assertEqual(inline_json["staged_count"], 1)
            self.assertIn("Sleep Is All You Need", inline_json["files"][0]["preview"])

            # 5) 验证 TTL 清理：推进时钟超过 1 小时后调用 cleanup_expired_attachments 自动清理
            for sp in staged_paths:
                os.utime(sp, (fake_now[0] - 4000.0, fake_now[0] - 4000.0))
            removed = bridge_srv.pool.cleanup_expired_attachments(
                bridge_cfg.agents["agy_casual"],
                now=fake_now[0],
            )
            self.assertEqual(removed, 2)
            for sp in staged_paths:
                self.assertFalse(sp.exists())
        finally:
            await orch.shutdown()
            await bridge_srv.stop()

    async def test_qq_bot_builtin_mcp_parity_isolation_permissions_and_outbound_images(self) -> None:
        """端到端验证 CLI 对齐 API 能力的内置 qq_bot MCP：按群隔离、qq_media 落盘、qq_history/quote/memory/skill/cron、readonly 精确放行与 qq_send_image 跨桥发图。"""
        from qq_bot.backends import QQBotMCPServer
        from group_history import GroupHistoryStore, get_staged_quote_selection

        data_dir = self.root / "mcp_parity_data"
        data_dir.mkdir(parents=True, exist_ok=True)
        agent_cwd = self.root / "mcp_casual_ws"
        agent_cwd.mkdir(parents=True, exist_ok=True)
        staging_dir = agent_cwd / "qq_attachments" / "unit_stage"
        turn_ctx_file = self.root / "unit_turn_ctx.json"
        outbound_file = self.root / "unit_turn_out.json"

        # 写入测试 PNG 供 qq_send_image 测试
        tiny_png = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII="
        )
        (agent_cwd / "sample_out.png").write_bytes(tiny_png)

        # 写入两个群的账本数据，验证严格群隔离（g_mcp_1 绝不能看到 g_other_secret 的消息或附件）
        hstore = GroupHistoryStore(data_dir / "group_history.sqlite3")
        base_ts = 1_760_100_000.0
        r_doc = hstore.record_inbound_message(
            platform="qqbot",
            group_id="g_mcp_1",
            message_id="m_g1_pdf",
            sender_id="u_xinge",
            sender_name="幸鸽",
            content="分享一篇论文",
            attachment_summary="[附件: sleep_is_all_you_need(1).pdf]",
            native_reference_id="REFIDX_G1_PDF_001",
            private_attachments=[
                {
                    "filename": "sleep_is_all_you_need(1).pdf",
                    "content_type": "file",
                    "size_bytes": 64,
                    "download_url": "https://cdn.example.com/g1_sleep.pdf",
                    "auth_token": "PRIVATE_TOK_NEVER_LEAK",
                    "source": "message",
                }
            ],
            sent_at=base_ts,
        )
        hstore.record_inbound_message(
            platform="qqbot",
            group_id="g_other_secret",
            message_id="m_other_1",
            sender_id="u_boss",
            sender_name="Boss",
            content="机密财务报表",
            attachment_summary="[附件: top_secret_payroll.pdf]",
            private_attachments=[
                {
                    "filename": "top_secret_payroll.pdf",
                    "content_type": "file",
                    "size_bytes": 100,
                    "download_url": "https://cdn.example.com/secret.pdf",
                    "source": "message",
                }
            ],
            sent_at=base_ts + 5.0,
        )
        r_trigger = hstore.record_inbound_message(
            platform="qqbot",
            group_id="g_mcp_1",
            message_id="m_g1_ask",
            sender_id="u_me",
            sender_name="Me",
            content="@Bot 查下论文",
            mentions_bot=True,
            sent_at=base_ts + 60.0,
        )

        # Part A: 直接单元测试 QQBotMCPServer 全量工具与群隔离
        turn_ctx_file.write_text(
            json.dumps(
                {
                    "platform": "qqbot",
                    "group_id": "g_other_secret",  # 故意篡改，验证 MCP 仍死锁在 --group-id g_mcp_1
                    "profile_name": "casual",
                    "sender_id": "u_me",
                    "sender_name": "Me",
                    "trigger_row_id": r_trigger,
                    "origin_message_id": "m_g1_ask",
                    "outbound_file": str(outbound_file),
                }
            ),
            encoding="utf-8",
        )
        pdf_bytes = b"%PDF-1.5\nMCP On-Demand Paper Content\n%%EOF"
        mcp_srv = QQBotMCPServer(
            data_dir=data_dir,
            skills_dir=BOT_ROOT / "skills",
            staging_dir=staging_dir,
            agent_cwd=agent_cwd,
            group_id="g_mcp_1",
            profile_name="casual",
            allowed_tools=[
                "qq_history",
                "qq_media",
                "qq_quote",
                "qq_send_image",
                "group_memory",
                "load_skill",
                "cron_manage",
            ],
            turn_context_file=turn_ctx_file,
            media_fetcher=lambda _url, _hdrs, _lim: FetchedMedia(data=pdf_bytes, content_type="file"),
            dns_resolver=lambda _h: ["93.184.216.34"],
        )

        list_resp = await mcp_srv.handle_rpc_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        assert list_resp is not None
        listed_names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertEqual(
            listed_names,
            {"qq_history", "qq_media", "qq_quote", "qq_send_image", "group_memory", "load_skill", "cron_manage"},
        )

        # 1) qq_media(recent) 仅返回 g_mcp_1 的 PDF，绝不泄漏 g_other_secret 或 URL/Token
        rec_resp = await mcp_srv.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "qq_media", "arguments": {"action": "recent"}}}
        )
        rec_txt = rec_resp["result"]["content"][0]["text"]  # type: ignore[index]
        self.assertIn("sleep_is_all_you_need(1).pdf", rec_txt)
        self.assertNotIn("top_secret_payroll.pdf", rec_txt)
        self.assertNotIn("PRIVATE_TOK_NEVER_LEAK", rec_txt)
        self.assertNotIn("cdn.example.com", rec_txt)
        att_id = json.loads(rec_txt)["attachments"][0]["attachment_id"]

        # 2) qq_media(fetch) 下载并安全落盘到 staging_dir 供 read_file 直接读取
        fetch_resp = await mcp_srv.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "qq_media", "arguments": {"action": "fetch", "attachment_id": att_id}}}
        )
        fetch_obj = json.loads(fetch_resp["result"]["content"][0]["text"])  # type: ignore[index]
        self.assertTrue(fetch_obj["staged_for_read_file"])
        staged_pdf = Path(fetch_obj["local_path"]).resolve()
        self.assertTrue(staged_pdf.is_relative_to(staging_dir.resolve()))
        self.assertIn(b"MCP On-Demand Paper Content", staged_pdf.read_bytes())

        # 3) qq_history(search) 只能搜到本群，搜不到机密群
        hist_resp = await mcp_srv.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "qq_history", "arguments": {"action": "search", "query": "机密财务"}}}
        )
        hist_txt = hist_resp["result"]["content"][0]["text"]  # type: ignore[index]
        self.assertNotIn("机密财务报表", hist_txt)
        hist_ok = await mcp_srv.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 41, "method": "tools/call", "params": {"name": "qq_history", "arguments": {"action": "search", "query": "论文"}}}
        )
        self.assertIn("分享一篇论文", hist_ok["result"]["content"][0]["text"])  # type: ignore[index]

        # 4) qq_quote 暂存原生引用
        q_resp = await mcp_srv.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "qq_quote", "arguments": {"row_id": r_doc}}}
        )
        self.assertFalse(q_resp["result"]["isError"])  # type: ignore[index]
        staged_q = get_staged_quote_selection(data_dir / "group_history.sqlite3", platform="qqbot", group_id="g_mcp_1", current_message_id="m_g1_ask")
        self.assertIsNotNone(staged_q)

        # 5) group_memory & cron_manage
        mem_resp = await mcp_srv.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "group_memory", "arguments": {"action": "add", "target": "group", "content": "本群每周五晚上开黑"}}}
        )
        self.assertFalse(mem_resp["result"]["isError"])  # type: ignore[index]
        cron_resp = await mcp_srv.handle_rpc_message(
            {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "cron_manage", "arguments": {"action": "create", "name": "喝水提醒", "kind": "once", "schedule": "+3600", "message": "记得喝水"}}}
        )
        self.assertFalse(cron_resp["result"]["isError"])  # type: ignore[index]

        # Part B: 全链路 Bridge -> ACPSessionPool -> FakeACP -> 真实 run.py qq-mcp 子进程 -> 跨桥发图 & readonly 门禁验证
        bridge_cfg = load_cli_bridge_config_from_dict(
            {
                "server": {
                    "host": "127.0.0.1",
                    "port": 0,
                    "secret": "BRIDGE_MCP_PARITY_SECRET",
                    "state_file": str(self.root / "bridge_mcp_sessions.json"),
                },
                "agents": {
                    "agy_casual": {
                        "protocol": "acp",
                        "command": sys.executable,
                        "args": ["-u", str(self.fake_acp_script)],
                        "cwd": str(agent_cwd),
                        "permission_policy": "readonly",
                        "qq_mcp": {
                            "enabled": True,
                            "data_dir": str(data_dir),
                            "skills_dir": str(BOT_ROOT / "skills"),
                            "profile": "casual",
                            "tools": ["qq_history", "qq_media", "qq_quote", "qq_send_image", "group_memory", "load_skill", "cron_manage"],
                        },
                        "env": {"FAKE_ACP_STATE_FILE": str(self.acp_state_file)},
                    }
                },
            },
            base_dir=self.root,
        )
        bridge_srv = CLIBridgeServer(bridge_cfg)
        await bridge_srv.start()

        bot_cfg = load_config_from_dict(
            {
                "data_dir": str(data_dir),
                "skills_dir": str(BOT_ROOT / "skills"),
                "qq": {"app_id": "app_m", "client_secret": "sec_m", "group_policy": "open", "debounce_seconds": 0.0},
                "cli_bridge": {"base_url": bridge_srv.base_url, "secret": "BRIDGE_MCP_PARITY_SECRET"},
                "cli_agents": {"agy_casual": {"mode": "remote_bridge", "remote_agent": "agy_casual", "permission_policy": "readonly"}},
                "models": {"unused": {"driver": "openai_chat", "model": "deepseek-flash", "api_key": "k"}},
                "profiles": {"casual": {"backend": "cli", "cli_agent": "agy_casual", "model": "unused"}},
                "default_profile": "casual",
            },
            base_dir=self.root,
        )
        gw = _FakeGateway()
        orch = GroupChatOrchestrator(bot_cfg, gateway=gw)  # type: ignore[arg-type]
        try:
            await orch.handle_inbound_event(
                InboundGroupEvent(
                    event_type="GROUP_AT_MESSAGE_CREATE",
                    group_id="g_mcp_1",
                    message_id="m_e2e_mcp_1",
                    sender_id="u_me",
                    sender_name="Me",
                    content="@Bot CMD:TEST_QQ_MCP",
                    clean_text="CMD:TEST_QQ_MCP",
                    mentions_bot=True,
                    sent_at=base_ts + 120.0,
                )
            )
            res = json.loads(gw.sent_texts[-1]["text"])
            # readonly 门禁：白名单 qq_bot:qq_media 必须放行，非法 MCP 与 run_command 必须严格拒绝！
            self.assertEqual(res["perm_qq_media"], "opt_allow_once")
            self.assertEqual(res["perm_evil_srv"], "opt_reject_once")
            self.assertEqual(res["perm_shell"], "opt_reject_once")
            self.assertIn("qq_media", res["mcp_tools"])
            self.assertIn("qq_history", res["mcp_tools"])
            self.assertIn("sleep_is_all_you_need(1).pdf", res["recent_filenames"])
            self.assertNotIn("top_secret_payroll.pdf", res["recent_filenames"])
            self.assertEqual(res["send_img_status"], "queued_for_send")
            # 跨桥回传的 qq_send_image 图片已由网关真实发送
            self.assertEqual(len(gw.sent_media), 1)
            self.assertEqual(gw.sent_media[0]["caption"], "MCP发图测试")
            self.assertTrue(Path(gw.sent_media[0]["local_path"]).is_file())
        finally:
            await orch.shutdown()
            await bridge_srv.stop()


if __name__ == "__main__":
    unittest.main()
