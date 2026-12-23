# `qq-agent-runtime`

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB.svg)](./pyproject.toml)

**English Summary** — `qq-agent-runtime` is a lightweight, security-hardened, multi-profile AI Agent runtime purpose-built for the **Official QQ Bot API v2** (`bots.qq.com` / `api.sgroup.qq.com`). Without pulling in heavy web or agent frameworks, it provides per-group profile isolation (`casual` vs `work`), a local SQLite FTS5 group ledger with 12-hour session rotation, cross-mount relative attachment caching with SSRF protection, two-tier memory (session-frozen group memory + dynamic per-speaker preferences), progressive `SKILL.md` loading, initiator-bound write approval (`ApprovalMiddleware`) for MCP tools, and a first-class **ACP v1 CLI Agent Bridge** supporting **Claude Code**, **OpenAI Codex CLI**, **Gemini CLI**, **OpenCode**, and **Antigravity CLI**.

> **Disclaimer / 非官方项目声明**
> `qq-agent-runtime` 是一个独立的社区开源项目（MIT 协议），**非腾讯公司或 QQ 官方出品、背书或关联项目**。本项目仅使用公开的 [QQ 开放平台官方机器人 API v2](https://bot.q.qq.com/wiki/) 协议进行标准客户端对接，不包含任何客户端逆向、协议破解或非官方钩子。使用者须自行在 QQ 开放平台注册机器人并遵守平台开发者规范。

---

## 架构概览（Architecture）

```mermaid
flowchart LR
    QQ["Official QQ Platform v2 (WS / Webhook + REST)"] <--> GW["QQOfficialGateway (WS + Ed25519 Webhook + OAuth Singleflight)"]
    GW --> LEDGER["SQLite Group Ledger (FTS5 Trigram + Relative Media Cache)"]
    GW --> PIPE["5-Stage Middleware Pipeline (Approval + Secret Redaction)"]
    PIPE --> ORCH["GroupChatOrchestrator (Per-Group FIFO + Profile Isolation)"]
    ORCH -->|"backend: builtin"| LOOP["LLMLoop (OpenAI Chat / Responses / Anthropic)"]
    ORCH -->|"backend: cli"| ACP["ACP v1 CLI Bridge (127.0.0.1:18766 / local_acp)"]
    LOOP --> TOOLS["Built-in Tools + Skills + MCP Client + Workspace Sandbox"]
    ACP --> CLI["Claude Code / Codex / Gemini CLI / OpenCode / Antigravity"]
    CLI <-->|"stdio: python -m qq_bot qq-mcp"| QQMCP["Per-Group Locked qq_bot MCP"]
    QQMCP --> LEDGER
```

---

## 核心特性

1. **官方 QQ Bot API v2 原生语义全覆盖（WebSocket / HTTP Webhook 双传输模式）**
   - **双接入传输任选**：支持 `qq.transport: websocket` 长连接（`Identify / Resume / Heartbeat / 指数退避重连` + 异步非阻塞跨群并发派发）与 `qq.transport: webhook` 官方 HTTP 回调模式（零重型框架纯标准库 `asyncio` HTTP/1.1 服务、32 字节派生 Ed25519 验签与防重放时间窗、`op=13` 回调地址验证、`op=0` 异步派发与即时 `{"op": 12}` ACK）；
   - 单飞 OAuth Token 自动刷新 + 全量群消息（`GROUP_MESSAGE_CREATE`）静默入库构建完整上下文时间线，**严格仅在显式 `@Bot`（或白名单 `C2C` 私聊）时触发推理**，自动拦截 `@all` / `@全体成员` 广播误唤醒；
   - 原生 `REFIDX` 历史消息引用（`qq_quote`）与被动回复凭据（`msg_id` + 单调 `msg_seq`）解耦，支持 Markdown 自动降级纯文本与富媒体图片发送。
2. **标准 ACP v1 通用 CLI Agent 引擎（零改代码接入主流编程 CLI）**
   - 原生实现 Agent Client Protocol (`protocolVersion: 1`) JSON-RPC 2.0 over stdio 客户端与宿主机轻量 HTTP/1.1 NDJSON 进程池桥接服务（`cli-bridge`）；
   - 平级支持 **Claude Code**、**Codex CLI**、**Gemini CLI**、**OpenCode** 与 **Antigravity CLI**；
   - 自动通过 `python -m qq_bot qq-mcp` 为每个群会话动态挂载**物理锁定该群 ID** 的内置 `qq_bot` MCP 服务，让 CLI Agent 无缝拥有查群历史、读群 PDF/Office 附件、发图、原生引用与定时提醒能力；
   - 四级宿主机权限硬上限（`deny_all > readonly > approve_writes > allow_all`）+ QQ 群内发起人审批联动 + `/stop` 绿色通道即时中断。
3. **双场景 Per-Group Profile 隔离与防串味双层长期记忆**
   - 同一进程按 `group_openid` 绑定 `casual`（日常闲聊，限制迭代步数、关闭工作区）或 `work`（研发协作，开放 MCP、受控沙盒与后台只读调研子任务）；
   - **群级冻结 + 个人动态双层记忆**：群共享事实（`target="group"`）按会话冻结在 System Prompt 中以 **100% 保护 Prompt Prefix Cache**；当前发言者的个人偏好（`target="user"`）按 `sender_id` **逐轮动态注入当轮用户消息**，同群多人交替对话绝不串味。
4. **三层 `SOUL.md` 人设、`AGENTS.md` 规范发现与渐进式 `SKILL.md` 技能生态**
   - 支持全局 → Profile → 单群/私聊三层 `SOUL.md` 叠加与工作区 `AGENTS.md` / `CLAUDE.md` 自动发现（内置提示词注入扫描），管理员发送 `/reload` 免重启热生效；
   - 内置 4 项精选分类技能（`web-deep-brief`、`code-and-pr-review`、`weekly-report`、`group-chat-games`），支持 `skill_manage` 在用户层安全演进配套模板与参考手册。
5. **纵深安全边界、会话持久化与诚实的 `doctor` 预检**
   - 内置 LLM 引擎支持跨重启短期会话与 `/model` 覆盖原子持久化（`data/builtin_sessions.json`，落盘前自动剥离 Base64 大图片与个人 `<user_memory>` 块防止膨胀或串味）；
   - `cron_manage` 定时提醒支持顶层显式 IANA 时区配置（如 `timezone: Asia/Shanghai`）与跨世纪闰日周期计算；
   - `ApprovalMiddleware` 写操作同发起人绑定审批、逐跳 SSRF 私网拦截、子进程环境变量硬白名单、`allow_script_exec: false` 安全默认；
   - `qq-agent-runtime doctor` 精确检测未知/拼写错误配置键、模板占位符密钥、按传输模式区分运行时依赖（`websocket` 检查 `websockets`，`webhook` 检查 `cryptography` / `PyNaCl`）、空接收白名单与缺失 CLI 二进制文件。

---

## 数据流与隐私安全说明（Data Flow & Privacy）

部署前请了解运行时的数据存储与外发边界：

1. **本地群消息账本与附件缓存（仅存于本地 `data_dir`）**
   - 为支撑“刚才群里聊了什么”与跨天检索，所有白名单群的入站消息默认写入本地 SQLite（`data/group_history.sqlite3`，默认保留 90 天，可通过 `qq.history.retention_days` 调整）。
   - 群图片与文档**不会**全量自动下载；仅在当前 `@Bot` 消息直附、明确引用（`reply_to_id`）或模型显式调用 `qq_media(action="fetch")` 时按需拉取至 `data/cache/qq-group-media/`（以相对路径记录，默认 72 小时自动过期物理删除，超 20 MiB 需同一发起人确认码放行）。
   - 附件原始下载 URL 与平台鉴权 Token 仅保存在本地 SQLite 私密列中，**永不**传给大模型或写入日志。
2. **发送给大模型 / CLI Agent 的上下文**
   - 仅当群成员显式 `@Bot`（或白名单私聊）时，本轮增量群聊时间线、群级记忆、当前发言者个人偏好与关联图片/文档才会发送至你在 `models` 中配置的 LLM API 端点或 `cli_agents` 中配置的本地 CLI 工具。
3. **联网搜索与网页抓取回退流向**
   - 当 Profile 启用 `web_search` 工具且模型发起搜索时，`AutoSearchRouter` 按配置优先级调用 `Tavily` / `Bocha` / `Brave` / 自建 `SearXNG`；若未配置任何搜索 API Key 且 `web_search.fallback_to_keyless: true`（默认），搜索查询词将发往免 Key 的 `cn.bing.com` 解析公开网页摘要。如希望禁止回退至公共搜索引擎，请将 `web_search.fallback_to_keyless` 设为 `false` 或将 `web_search.provider` 设为 `searxng` / `none`。
   - `web_fetch` 默认仅从你的服务器直接请求目标公网 URL（默认 `jina_fallback: false`）；仅当你主动开启 `jina_fallback: true` 且目标页反爬/空壳时，才会将通过 SSRF 校验的公开 URL 转发至 `https://r.jina.ai/` 提取正文。

---

## 5 分钟纯 Python 快速启动（Quickstart）

### 1. 环境要求与安装

需要 **Python 3.10 或更高版本**（推荐 3.11 / 3.12）：

```bash
git clone https://github.com/FinFanFin/qq-agent-runtime.git
cd qq-agent-runtime

python3 -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

pip install -r requirements.txt
pip install --no-deps .
```

验证命令行已就绪：

```bash
qq-agent-runtime --help
```

### 2. 配置密钥与配置文件

```bash
cp .env.example .env
cp config.example.yaml config.yaml
chmod 600 .env
```

编辑 `.env`，填入你在 [QQ 开放平台](https://q.qq.com) 创建机器人后获得的 `QQ_APP_ID`、`QQ_CLIENT_SECRET`，以及你的模型接口 `LLM_BASE_URL` 和 `LLM_API_KEY`。

### 3. 首次获取群 `group_openid` / 用户 `user_openid`

QQ 官方 Bot API v2 不使用传统数字群号，而是使用每个机器人独立的哈希 `group_openid` 与 `user_openid`。首次接入新群可按以下三步拿到 OpenID：

1. 在 QQ 开放平台后台将该机器人添加到你的测试沙箱群（或开启私聊沙箱），确保已勾选群消息事件权限；
2. 临时将 `config.yaml` 中的 `qq.group_policy` 设为 `open`（或 `qq.dm_policy: open`），启动机器人：
   ```bash
   qq-agent-runtime run --config config.yaml --log-level INFO
   ```
3. 在测试群内 `@机器人 /status` 发送一条消息，终端日志（或 `sqlite3 data/group_history.sqlite3 "SELECT DISTINCT group_id, sender_id FROM group_messages;"`）即会显示该群的 `group_openid` 与你的 `sender_id`。将其填入 `config.yaml` 的 `groups:` 与 `qq.admin_users:` 中，并将 `qq.group_policy` **改回 `allowlist`**！

### 4. 运行 `doctor` 预检并正式启动

```bash
# 严格校验配置语法、未知键、密钥非占位符、运行时依赖与有效接收对象
qq-agent-runtime doctor --config config.yaml --require-secrets

# 正式启动服务
qq-agent-runtime run --config config.yaml
```

> **使用官方 HTTP Webhook 回调模式（替代 WebSocket）**：
> 安装可选验签依赖 `pip install 'cryptography>=42.0.0'`（或 `pip install '.[webhook]'`），复制 [`examples/config.webhook.yaml`](./examples/config.webhook.yaml) 为 `config.yaml`，将本机 `127.0.0.1:18760` 通过 Caddy 或 Nginx 在公网 `443` HTTPS 端口反代暴露为 `https://your-domain.example/qq/webhook`，在 QQ 开放平台后台填入该回调地址即可自动完成 `op=13` 地址签名验证与 `op=0` 事件接收。

---

## Docker / Rootless Podman 容器部署

项目内置纯 Python 轻量级 `Containerfile`（默认不安装 Node.js，非特权 `qqbot` UID 1000 运行，支持只读根文件系统 `--read-only`）：

```bash
mkdir -p data
cp examples/config.container.yaml data/config.yaml
cp .env.example .env
# 编辑 .env 与 data/config.yaml 后构建并启动：

cp docker-compose.example.yml docker-compose.yml
docker compose up -d --build
```

- **容器路径约定**：容器内工作目录为 `/opt/app`（内置技能位于 `/opt/app/skills`），持久化卷挂载于 `/opt/data`（配置文件位于 `/opt/data/config.yaml`）。即使配置文件中未显式指定 `skills_dir` 或保留了 `./skills`，运行时也会自动回退发现 `/opt/app/skills`。
- **可选安装 Node.js（供容器内直接运行 `npx` stdio MCP）**：构建时传入 `--build-arg INSTALL_NODE=1`（或优先使用纯 HTTP 的 `transport: streamable_http` MCP，详见 [`examples/mcp-github.yaml`](./examples/mcp-github.yaml)）。
- **Rootless Podman + systemd 守护**：参考 [`systemd/qq-group-bot.service.example`](./systemd/qq-group-bot.service.example)。

---

## 接入 ACP v1 CLI Agent（Claude Code / Codex / Gemini CLI / OpenCode / Antigravity）

你可以把任意群 Profile（如研发群 `work` 或日常群 `casual`）的推理后端切换为宿主机上的标准 ACP v1 CLI Agent：

1. 在宿主机安装目标 CLI 并完成登录或配置 API Key，复制桥接模板：
   ```bash
   cp cli-bridge.example.yaml cli-bridge.yaml
   ```
2. 在宿主机与机器人各自的 `.env` 中设置**相同**的强随机令牌 `CLI_BRIDGE_SECRET`（容器访问宿主机 `127.0.0.1:18766` 时，Rootless Podman 设 `CLI_BRIDGE_BASE_URL=http://10.0.2.2:18766`，Docker 设 `http://host.docker.internal:18766`）；
3. 确保 `cli-bridge.yaml` 中 `agents.<name>.qq_mcp.data_dir` 指向与机器人**相同**的宿主机 `data` 目录；
4. 启动宿主机桥接进程池：
   ```bash
   qq-agent-runtime cli-bridge --config cli-bridge.yaml --env-file .env
   ```
5. 在 `config.yaml` 中将目标 Profile 设为 `backend: cli` 与 `cli_agent: claude_code`（或 `codex_cli` / `gemini_cli` / `opencode_cli` / `agy_work`），重启机器人即可。完整协议与权限矩阵说明详见 [`docs/cli-acp-bridge.md`](./docs/cli-acp-bridge.md)。

---

## 聊天内快捷斜杠指令

| 指令 | 权限 | 说明 |
| :--- | :--- | :--- |
| `/help` | 全体成员 | 查看当前可用斜杠指令清单 |
| `/status` | 全体成员 | 查看当前 Profile、引擎/桥接健康度、搜索引擎、已加载 `SOUL/AGENTS` 文件与账本统计 |
| `/stop`（或 `/cancel`） | 当轮发起人 / 管理员 | 绕过同群排队锁，立即中断正在运行的 CLI 回合与挂起审批 |
| `/reset`（或 `/new`） | 全体成员 | 推进上下文边界、重置内存与上游 CLI 会话并刷新冻结快照（保留 90 天历史账本） |
| `/reload` | 管理员 / 私聊 | 免重启热重载 `SOUL.md`、`AGENTS.md`、群级冻结记忆快照与技能目录 |
| `/model [name\|reset]` | 查看：全体；切换：管理员 | 内置引擎下查看或临时切换模型；CLI 引擎下提示由服务器配置托管 |
| `/memory [reload]` | 全体成员 | 查看群共享长期档案与个人偏好摘要；`reload` 立即刷新群级冻结记忆快照 |
| `/skills` | 全体成员 | 列出当前 Profile 可见的内置与用户层自建技能 |
| `/cron` | 全体成员 | 列出当前会话已配置的定时提醒任务 |
| `/tasks` | 全体成员 | 查看当前会话运行中与最近完成的后台只读调研子任务 |

---

## 进阶文档与配置示例

- 架构与五段洋葱中间件设计：[`docs/architecture.md`](./docs/architecture.md)
- ACP v1 CLI 进程池桥接与内置 `qq_bot` MCP 详解：[`docs/cli-acp-bridge.md`](./docs/cli-acp-bridge.md)
- 容器部署配置示例：[`examples/config.container.yaml`](./examples/config.container.yaml)
- 官方 HTTP Webhook 回调模式与 Caddy/Nginx 反代示例：[`examples/config.webhook.yaml`](./examples/config.webhook.yaml)
- 研发群挂载外部 MCP 与写审批完整示例：[`examples/config.work-mcp.yaml`](./examples/config.work-mcp.yaml)、[`examples/mcp-github.yaml`](./examples/mcp-github.yaml)
- 安全策略与漏洞上报：[`SECURITY.md`](./SECURITY.md)
- 贡献指南与本地单测：[`CONTRIBUTING.md`](./CONTRIBUTING.md)
- 第三方依赖许可与设计致谢：[`NOTICE.md`](./NOTICE.md)

## License

Released under the [MIT License](./LICENSE).
