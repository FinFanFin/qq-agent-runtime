# ACP v1 通用 CLI Agent 桥接与内置 `qq_bot` MCP 指南

`qq-agent-runtime` 原生实现了 **Agent Client Protocol (ACP v1, `protocolVersion: 1`)** 客户端与宿主机进程池桥接服务，使你可以在不修改任何代码的前提下，将 **Claude Code**、**OpenAI Codex CLI**、**Google Gemini CLI**、**OpenCode** 或 **Antigravity CLI** 作为任意 QQ 群或私聊 Profile 的对话与协作引擎。

---

## 1. 两种部署拓扑

### 模式 A：容器机器人 + 宿主机 `cli-bridge`（推荐生产使用）

- `qq-agent-runtime run` 运行在 `--read-only`、无特权的容器内，仅挂载 `/opt/data`；
- 宿主机通过 `qq-agent-runtime cli-bridge --config cli-bridge.yaml` 启动轻量级纯标准库 `asyncio` HTTP/1.1 守护进程，**仅监听回环地址 `127.0.0.1:18766`**；
- 容器与宿主机之间通过常量时间比对（`hmac.compare_digest`）的 `Authorization: Bearer <CLI_BRIDGE_SECRET>` 鉴权，并以 **NDJSON chunked 流** 双向传递回合请求、实时权限审批回调（`permission_request`）与取消信号。

### 模式 B：宿主机进程内直连（`mode: local_acp`）

- 当机器人直接在宿主机 Python 虚拟环境中运行时，可将 `config.yaml` 中 `cli_agents.<name>.mode` 设为 `local_acp` 并直接填写 `command` 与 `args`，无需额外部署 `cli-bridge` 进程，底层复用同一套 `ACPSessionPool`。

---

## 2. 进程池管理、空闲回收与会话续聊

云服务器内存通常较为紧张，`ACPSessionPool` 提供了三层资源治理：

1. **并发子进程硬上限（`max_concurrent_processes`，默认 `2`）**：
   - 池满且存在空闲 CLI 子进程时，按 **LRU（最久未使用）** 自动优雅关闭空闲进程释放内存，同时将 `(agent_name, conversation_key) -> external_session_id` 持久化至 `state_file`（如 `./data/cli_sessions.json`）；
   - 下次该群再次发言时，新拉起的子进程自动通过 ACP `session/load` 恢复历史会话，并在 `session/load` 期间自动抑制上游历史消息回放（`suppress_updates`），避免旧消息混入本轮回复。
2. **定时空闲回收（`idle_timeout_seconds`，默认 `900s`）**：
   - 超过 15 分钟无新发言的 CLI 子进程由后台协程自动关闭，同时清理超过 `attachment_ttl_hours`（默认 6h）的只读暂存附件副本。
3. **系统人设单次注入与热刷新**：
   - 新会话首轮、`session/load` 失败自动重建、或管理员在群内发送 `/reload` / `/memory reload` 后，自动向当轮提示注入 `<qq_bot_system_context>`（含群规则、`SOUL.md`、`AGENTS.md` 与群级冻结记忆）；同会话后续轮次不再重复发送冗长系统上下文。

---

## 3. 四级权限硬上限与 QQ 群内同发起人审批

宿主机 `cli-bridge.yaml` 中的 `permission_policy` 是**不可越权的硬安全上限**（严格度：`deny_all > readonly > approve_writes > allow_all`）：

| 策略 | 适用场景 | 行为说明 |
| :--- | :--- | :--- |
| `deny_all` | 纯文本问答 | 拒绝 CLI 发起的一切工具与文件读取请求 |
| `readonly` | `casual` 日常群 | 自动放行 `read` / `search` / `fetch` / `think` 及白名单内的本群 `qq_bot` MCP 工具；**自动拒绝**一切写文件、改代码、Shell 命令与未授权外部 MCP |
| `approve_writes` | `work` 研发群 | 只读操作自动放行；遇到 `edit` / `write` / `execute` 等非只读请求时，实时暂停并在 QQ 群内弹出审批卡片（`APR-XXXXXXXX`），**仅本轮发起人**点击批准按钮或发送 `/approve APR-XXXXXXXX` 后才单次放行（`allow_once`） |
| `allow_all` | 仅限全隔离个人沙盒 | 自动单次放行所有工具请求（请勿在多人共享群开启） |

此外，在任务执行或等待审批期间，当轮发起人或管理员可随时在群内发送 **`/stop`**（或 **`/cancel`**），走入站绿色通道立即触发 ACP `session/cancel` 并解除所有挂起审批。

---

## 4. 按群物理锁定的内置 `qq_bot` MCP 服务

当 `cli-bridge.yaml` 中某 Agent 开启 `qq_mcp.enabled: true` 时，`ACPSessionPool` 会在创建或恢复该群会话时自动注入标准 stdio MCP 配置：

```text
<sys.executable> -u -m qq_bot qq-mcp --group-id <locked_conversation_key> --profile <profile> ...
```

- **跨群零越权**：`--group-id` 在 MCP 子进程启动参数中硬锁定，大模型在工具参数中传入任何其他群号均会被忽略；
- **开箱即用支持源码与 Wheel 模式**：源码直接运行时自动向 MCP 子进程补充模块搜索路径，`pip install` 安装后直接通过包模块启动，无需依赖外部脚本路径；
- **共享数据卷要求**：请确保 `qq_mcp.data_dir` 与机器人主进程的 `data_dir`（或容器 `/opt/data` 的宿主机挂载源目录）指向**同一物理目录**，以便 `qq_history`、`qq_media`、`qq_quote`、`group_memory` 与 `cron_manage` 读写同一份群账本与缓存。

---

## 5. 主流 ACP CLI 接入速查

| CLI 工具 | `command` | `args` | 备注 |
| :--- | :--- | :--- | :--- |
| **Claude Code** | `npx` | `["-y", "@agentclientprotocol/claude-agent-acp"]` | 可通过 `env_from_env` 注入 `ANTHROPIC_API_KEY` 或复用宿主机登录态 |
| **OpenAI Codex CLI** | `npx` | `["-y", "@agentclientprotocol/codex-acp"]` | 可通过 `env_from_env` 注入 `OPENAI_API_KEY` |
| **Gemini CLI** | `gemini` | `["--acp"]` | 支持宿主机 OAuth 登录态或 `GEMINI_API_KEY` |
| **OpenCode** | `opencode` | `["acp"]` | 原生支持 ACP 子命令 |
| **Antigravity CLI** | `agy` | `["acp"]` | 原生支持 ACP v1 与多模态图片块输入 |

环境变量与代理隔离：所有 CLI 子进程均使用独立构建的系统基础变量白名单，**自动剥离** `CLI_BRIDGE_SECRET`、`QQ_CLIENT_SECRET`、`QQ_APP_ID` 与 `LLM_API_KEY`；`proxy_url` 默认为空 `""`，仅在显式配置时注入该 CLI 子进程，不影响 QQ 官方网关直连。
