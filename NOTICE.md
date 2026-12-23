# Third-Party Notices & Acknowledgements

`qq-agent-runtime` is released under the [MIT License](./LICENSE).

---

## Design Inspiration & Acknowledgements

Parts of the runtime's high-level agentic workflow design were inspired by ideas pioneered in **[NousResearch/hermes-agent](https://github.com/NousResearch/hermes-agent)** (released under the MIT License), specifically:

- Session-frozen memory snapshots to preserve LLM Prompt Prefix Cache hit rates across multi-turn conversations;
- Progressive `SKILL.md` disclosure (`load_skill` + bounded supporting directories `references/`, `templates/`, `scripts/`, `assets/`);
- Three-tier `SOUL.md` persona layering and `AGENTS.md` workspace context discovery with prompt-injection guards;
- Two-stage context compression (zero-cost pruning of old large tool outputs followed by structured iterative summarization).

`qq-agent-runtime` is an independent, clean-room Python implementation built from scratch around the Official QQ Bot API v2 and the Agent Client Protocol (ACP v1), containing zero copied source code from upstream agent frameworks.

---

## Direct Runtime & Optional Dependencies

`qq-agent-runtime` does not bundle third-party libraries into its source repository; dependencies are installed via `pip` from PyPI under their respective open-source licenses:

| Package | Requirement | License | Purpose |
| :--- | :--- | :--- | :--- |
| [`PyYAML`](https://github.com/yaml/pyyaml) | `>=6.0.1` | MIT | YAML configuration parsing (with built-in stdlib fallback) |
| [`httpx`](https://github.com/encode/httpx) | `>=0.27.0` | BSD-3-Clause | Async HTTP client for QQ REST API, LLM APIs, and ACP bridge |
| [`websockets`](https://github.com/python-websockets/websockets) | `>=12.0` | BSD-3-Clause | Official QQ Bot API v2 WebSocket gateway transport |
| [`openai`](https://github.com/openai/openai-python) | `>=1.50.0` | Apache-2.0 | OpenAI Chat Completions & Responses API SDK driver |
| [`anthropic`](https://github.com/anthropics/anthropic-sdk-python) *(optional)* | `>=0.39.0` | MIT | Optional Anthropic Messages API SDK driver |
| [`mcp`](https://github.com/modelcontextprotocol/python-sdk) *(optional)* | `>=1.2.0` | MIT | Optional official Model Context Protocol SDK client (with built-in JSON-RPC fallback) |
| [`cryptography`](https://github.com/pyca/cryptography) *(optional)* | `>=42.0.0` | Apache-2.0 OR BSD-3-Clause | Optional Official QQ Bot API v2 HTTP Webhook Ed25519 signature verification & callback validation |
| [`tzdata`](https://github.com/python/tzdata) *(Windows only)* | `>=2024.1` | Apache-2.0 | IANA timezone database for `zoneinfo` on Windows hosts |
