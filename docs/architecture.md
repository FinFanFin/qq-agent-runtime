# `qq-agent-runtime` 架构设计说明

> **核心设计原则**：**稳定底座自研做薄**（官方 QQ v2 协议 + 群聊 SQLite FTS5 账本 + 作用域与写操作审批护栏），**易变能力标准化外置**（多模型 `ModelDriver` & `ModelCapabilities` + 标准 MCP 工具 + 渐进式 `SKILL.md` + 标准 ACP v1 CLI Agent 桥接）。

---

## 1. 目录与模块分层

```text
qq-agent-runtime/
├── pyproject.toml                  # 标准 PEP 621 打包定义（入口命令 qq-agent-runtime）
├── requirements.txt                # 轻量核心运行依赖（无重型 Web/Agent 框架）
├── Containerfile                   # 纯 Python 非特权轻量镜像（可选 INSTALL_NODE=1）
├── config.example.yaml             # 机器人主配置模板（安全默认 allow_script_exec: false）
├── cli-bridge.example.yaml         # 宿主机 ACP v1 CLI 进程池桥接服务配置模板
├── examples/                       # 容器、HTTP Webhook 反代、研发群与 GitHub MCP 场景配置示例
├── skills/                         # 内置分类技能包（general / dev / fun）及配套模板
├── src/
│   ├── group_history/              # 框架无关的群聊持久化账本、只读 FTS5 检索与媒体缓存库
│   │   ├── ledger.py               # SQLite WAL 账本、12h 会话轮换、外发审计状态机、原生引用暂存
│   │   ├── reader.py               # 物理锁定 (platform, group_id, as_of_row_id) 的只读检索引擎
│   │   ├── media.py                # 相对路径媒体缓存、逐跳 SSRF 防护、72h TTL 清理、20MiB 审批
│   │   └── guards.py               # 纯 @all 广播过滤、tool->user 多模态升图、空回复诊断降噪
│   └── qq_bot/
│       ├── cli.py / __main__.py    # CLI 入口（run / cli-bridge / doctor / prune-media / qq-mcp）
│       ├── config/                 # 配置子包（yaml_compat 零依赖解析、schema 校验诊断、loader 装配）
│       ├── gateway/                # 官方 QQ Bot API v2 网关（qq_official 门面、parser 脱敏解析、rest_client、ws_transport、webhook_transport）
│       ├── drivers/                # OpenAI Chat / OpenAI Responses / Anthropic 驱动与能力适配
│       ├── middleware/             # 5 段洋葱管线、同发起人写操作审批门禁、工具输出敏感信息脱敏
│       ├── core/                   # 群聊编排器、会话持久化(session_store)、精确附件预取(prefetch)、两阶段压缩、斜杠指令、SOUL/AGENTS 加载
│       ├── tools/                  # QQ 工具、双层长期记忆、技能加载与管理、多源搜索、沙盒、IANA 时区定时与后台子任务、MCP 客户端
│       └── extensions/             # 轻量可选运行时扩展注册接口（RuntimeExtension）
└── tests/                          # 100% 离线可重复运行的 unittest 单元测试集
```

---

## 2. 五段洋葱中间件管线与回合生命周期

每条入站消息严格经过五段式管线，确保多群隔离、不可信输入边界与出站幂等：

1. **Stage 1 — Inbound（双传输接入、入站归一化与绿色通道）**
   - **WebSocket 与 HTTP Webhook 双传输统一收敛**：
     - `ws_transport` 长连接模式下，`READY` / `RESUMED` 同步更新会话，`OP_DISPATCH` 事件放入受追踪后台任务并发派发，`stop()` 通过 `asyncio.Event` 即时唤醒空闲连接；
     - `webhook_transport` 回调模式下，纯标准库 `asyncio` HTTP/1.1 服务直接读取原始请求体字节流，基于 `client_secret` 循环派生的 32 字节 Ed25519 种子对 `X-Signature-Timestamp + raw_body` 强制验签并检查时间戳重放窗口；`op=13` 回调地址验证同步返回私钥签名，`op=0` 事件推送放入受追踪后台任务异步执行并立即返回 `{"op": 12}` ACK，杜绝慢模型推理引发平台回调超时重推；
   - 校验群/私聊白名单（`group_policy` / `dm_policy`），滑动窗口去重 `message_id`，提取 `message_scene` 原生引用索引（`REFIDX`）与私密附件元数据（绝不日志打印原始 payload 或鉴权字段）；
   - **全量群消息静默落库**（含未 `@Bot` 的普通群聊），随后执行严格 `@Bot` 唤醒判定（自动过滤纯 `@all` 广播）；
   - `/approve APR-XXXXXXXX`、`/deny APR-XXXXXXXX` 与 `/stop`（`/cancel`）走**入站绿色通道**，绕过同群 FIFO 锁即时响应，杜绝挂起等待审批或长耗时 CLI 任务时发生死锁；
   - 同一发送者在 `debounce_seconds`（默认 1.5s）内的紧邻连发自动合并为单次推理回合。

2. **Stage 2 — Context（同群串行锁与上下文装配）**
   - 每个 `group_id` 拥有独立 `asyncio.Lock`，保证同群回合严格 FIFO 串行，跨群回合完全并发；
   - `GroupHistoryStore.prepare_turn_context()` 计算是否超过 `session_idle_hours`（默认 12h）触发自动会话轮换，提取上一会话末尾一组问答交接（Handoff）与本轮增量未 `@` 群聊时间线；
   - **精确附件预取**：仅预取本条消息直附或明确 `reply_to_id` 引用的图片/可读文档，绝不对历史附件做模糊盲猜；
   - **防串味双层记忆装配**：
     - 群共享事实（`target="group"`）按会话拍取冻结快照放入 System Prompt，中途写盘不破坏当前会话的 **LLM Prompt Prefix Cache**；
     - 当前发言者的个人偏好（`target="user"`）按当轮 `turn_ctx.sender_id` **逐轮动态读取并注入当轮用户消息上下文**（同时覆盖 Builtin LLM 引擎与 CLI 引擎），保证同群不同成员交替发言互不串味。

3. **Stage 3 — LLM Loop / CLI Backend（双推理引擎）**
   - **Builtin API 引擎（`backend: builtin`）**：
     - 按 `ModelCapabilities` 声明式处理多模态与协议差异：当 `tool_role_images: false` 时自动将工具返回的图片提升至紧随其后的 `user` 消息；当 `vision: false` 时安全剥离图片并附文字说明；在 `OpenAIChatDriver` 中支持 `use_max_completion_tokens` 自动判定（`gpt-5*` / `o1*` / `o3*` / `o4*` 及开启 `reasoning_effort` 的模型自动使用 `max_completion_tokens`）与显式布尔覆盖；
     - **两阶段上下文压缩**：超阈值时先零成本裁剪保护尾窗外的旧超长 `tool` 输出（严格对齐 `assistant(tool_calls)` 边界），仍超阈值时再调用轻量摘要模型生成五栏结构化迭代摘要；
     - **隐私安全短期会话持久化**：每轮 Builtin 对话、`/model` 切换与 `/reset` 均以 `0600` 原子替换方式同步至 `data/builtin_sessions.json`；落盘前自动剥离所有 Base64 图片载荷（替换为 `[已发送图片]`）与旧消息中的 `<user_memory>` 动态个人偏好块，启动时自动跳过超过 `session_idle_hours` 的过期会话。
   - **ACP v1 CLI 引擎（`backend: cli`）**：
     - 直连本地或宿主机 `CLIBridgeServer` 管理的标准 ACP v1 CLI 进程池；发生故障时直接返回脱敏可读错误，**绝不静默降级至其他模型**，确保权限与数据流预期一致。

4. **Stage 4 — Tool Execution（审批门禁与敏感脱敏）**
   - `ApprovalMiddleware` 拦截所有声明在 `approval_required_tools` 中的写操作工具，同时自动汇总 `mcp_servers.*.env_from_env` 密钥变量名与 `security.blocked_bypass_markers`，阻断通过 `workspace_exec` 脚本直连受控外部 API 或探测宿主环境变量的绕过行为；
   - `ToolResultRedactionMiddleware` 对所有工具返回值执行已知密钥字面量与通用 `Authorization` / `*_token` / `*_secret` / `*_api_key` 正则脱敏。

5. **Stage 5 — Outbound（引用解耦与幂等外发）**
   - 严格解耦 QQ 被动回复凭据（`msg_id` + 单调递增 `msg_seq`）与原生历史消息引用（`message_reference: {"message_id": staged_refidx}`）；
   - 当平台未开通 Markdown 模板或按钮权限时自动无缝降级为纯文本消息，确保审批码与回复不丢失。

---

## 3. 容器与宿主机共享媒体缓存设计

在“只读容器运行机器人 + 宿主机运行 `cli-bridge`”的混合部署模式下，同一物理数据目录在容器内（如 `/opt/data`）与宿主机上（如 `/srv/qq-bot/data`）往往具有不同的挂载根路径：

- `GroupMediaStore` 在 SQLite `group_attachments.cache_path` 列中统一存储**相对于 `media_cache_dir` 的 POSIX 相对路径**（如 `att_42_9f8e7d6c.pdf`）；
- 读取缓存时通过 `_safe_cache_path()` 将相对路径锚定到当前进程的 `media_cache_dir.resolve()` 并严格校验 `is_relative_to(root)` 防路径穿越，同时向后兼容旧库历史绝对路径安全回落，实现容器预取附件与宿主机 `qq-mcp` 子进程零重复下载无缝共享。
