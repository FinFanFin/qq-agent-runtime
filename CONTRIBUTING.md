# Contributing to `qq-agent-runtime`

Thank you for your interest in contributing to `qq-agent-runtime`!

## Design Philosophy & Boundaries

To keep the runtime lightweight, auditable, and easy to self-host on low-memory Linux servers or containers, please follow these core constraints:

1. **Zero Heavy Frameworks**: Do not introduce heavy web/agent frameworks (`FastAPI`, `LangChain`, `Pydantic`, `aiosqlite`, headless browsers). Core storage and HTTP/RPC bridges rely on Python's standard library (`sqlite3`, `asyncio`, `urllib`) plus minimal optional SDKs (`websockets`, `httpx`, `PyYAML`, `openai`).
2. **Stdlib-Testable Core**: All unit tests must run **100% offline** using `python -m unittest` without live network calls or external credentials.
3. **Security First**:
   - Never log raw QQ gateway payloads, `message_scene.ext`, attachment download URLs, or bearer tokens.
   - Enforce `(platform, group_id)` and `as_of_row_id` visibility boundaries on every history/media query.
   - Never commit real OpenIDs, API keys, `.env`, `config.yaml`, or SQLite files.

---

## Local Development Setup

Requires **Python 3.10+**:

```bash
python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows PowerShell
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
pip install -e . --no-deps
```

## Running Checks Before Submitting a PR

1. **Run the full offline test suite**:
   ```bash
   python -m unittest discover -s tests -v
   ```
2. **Run configuration & doctor preflight**:
   ```bash
   qq-agent-runtime doctor --config config.example.yaml
   ```
3. **Extension points**:
   - New model protocol -> implement `ModelDriver` under `src/qq_bot/drivers/`;
   - New external service integration -> prefer standard MCP (`examples/mcp-github.yaml`) or a `SKILL.md` package under `skills/`;
   - Custom runtime commands/tools -> register a `RuntimeExtension` via `src/qq_bot/extensions/`.
