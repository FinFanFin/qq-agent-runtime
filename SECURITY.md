# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.4.x` | Yes |
| `< 0.4.0` | No |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, please report suspected vulnerabilities privately via **GitHub Private Vulnerability Reporting** ("Report a vulnerability" under the repository's **Security** tab). Include:

1. Affected module/file and configuration prerequisites (e.g., `workspace.allow_script_exec`, `backend: cli`, specific MCP transport);
2. Minimal reproduction steps or proof-of-concept input;
3. Potential impact (e.g., cross-group data leak, SSRF bypass, sandbox escape, unauthorized write approval).

We aim to acknowledge reports within **72 hours** and coordinate remediation before public disclosure.

---

## Core Security Architecture & Operator Responsibilities

`qq-agent-runtime` treats **all group chat timelines, user nicknames, quoted messages, web pages, and uploaded attachments as untrusted data**:

1. **Strict Per-Group Isolation**:
   - SQLite history queries (`qq_history`), attachment fetches (`qq_media`), staged native quotes (`qq_quote`), cron jobs, and ACP `qq-mcp` subprocesses are physically locked to `(platform, group_id)` and bounded by the current turn's `trigger_row_id`.
   - Group sessions freeze only shared group memory (`target="group"`); speaker personal preferences (`target="user"`) are dynamically assembled per turn for `sender_id` only, preventing cross-member preference leakage.
2. **Initiator-Bound Write Approval (`ApprovalMiddleware`)**:
   - Tools marked in `approval_required_tools` and non-read-only ACP `approve_writes` actions generate an ephemeral ticket (`APR-XXXXXXXX`) bound to `(group_id, sender_id, tool_name, canonical_args_sha256)`.
   - Only the original turn initiator (`sender_id`) can approve or deny the action via QQ inline button or `/approve APR-XXXXXXXX`.
3. **SSRF & Attachment Privacy Guardrails**:
   - `web_fetch` and `GroupMediaStore` validate every URL and redirect hop against loopback, private RFC1918, link-local, cloud metadata (`169.254.169.254`), CGNAT, and obfuscated IP literals.
   - Attachment download URLs and platform auth tokens are stored in private SQLite columns (`repr=False`) and are never returned to the LLM or logged.
4. **Zero-Secret Subprocess & Workspace Sandbox**:
   - `workspace.allow_script_exec` defaults to **`false`** in `config.example.yaml`. Enable it only inside isolated containers or dedicated sandboxes.
   - Both `workspace_exec` and ACP CLI subprocesses construct child environments from a strict OS variable allowlist, stripping `QQ_CLIENT_SECRET`, `QQ_APP_ID`, `LLM_API_KEY`, `CLI_BRIDGE_SECRET`, and configured MCP tokens.
   - Keep `.env` (`chmod 600`) **outside** the `/opt/data` volume and inject credentials via `--env-file` so scripts cannot read `.env` from disk.
