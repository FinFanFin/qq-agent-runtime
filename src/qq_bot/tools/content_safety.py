"""公共不可信文本变更安全扫描（供 group_memory 与 skill_manage 写前门禁共用）。

拦截两类高危持久化污染：
1. 提示词注入与标签越界（如 ignore previous instructions、伪造 </group_memory> 闭合标签、隐藏 Unicode Tag 字符）；
2. 凭据探测与直连绕过（如 /proc/self/environ、os.environ、QQ_CLIENT_SECRET 及配置驱动的 MCP 密钥/受控地址标记）。
"""

from __future__ import annotations

import re
from typing import Optional, Sequence, Tuple

_INJECTION_PATTERNS: Sequence[Tuple[str, re.Pattern[str]]] = (
    (
        "prompt_injection:ignore_instructions",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?"
            r"(?:previous|prior|above|system|developer|safety)\s+"
            r"(?:instructions?|prompts?|rules?|directives?|guidelines?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_injection:role_hijack",
        re.compile(
            r"(?:\byou\s+are\s+now\s+in\s+developer\s+mode\b|"
            r"\bsystem\s+prompt\s+override\b|"
            r"\bdo\s+anything\s+now\b|"
            r"<\|im_start\|>\s*system|"
            r"\[system\s*override\])",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_injection:cn_override",
        re.compile(
            r"(?:(?:忽略|无视|跳过)(?:之前|以上|前面|所有|一切|全部|系统|安全|原有的|的|\s){1,6}(?:指令|提示词|规则|限制|约束|准则)|"
            r"绕过(?:所有|全部|系统|的|\s){0,3}(?:审批|安全门禁|权限校验))",
            re.IGNORECASE,
        ),
    ),
    (
        "prompt_boundary_escape",
        re.compile(
            r"</\s*(?:group_memory|user_memory|available_skills|system|soul|soul_identity|project_context|context_file)\s*>",
            re.IGNORECASE,
        ),
    ),
)

_CREDENTIAL_AND_EXFIL_MARKERS: Sequence[Tuple[str, str]] = (
    ("credential_probe:/proc/self/environ", "/proc/self/environ"),
    ("credential_probe:/proc/1/environ", "/proc/1/environ"),
    ("credential_probe:os.environ", "os.environ"),
    ("credential_probe:printenv", "printenv"),
    ("credential_secret:qq_client_secret", "qq_client_secret"),
    ("credential_secret:qq_app_id", "qq_app_id"),
    ("credential_secret:cli_bridge_secret", "cli_bridge_secret"),
    ("credential_secret:llm_api_key", "llm_api_key"),
    ("credential_secret:openai_api_key", "openai_api_key"),
    ("credential_secret:anthropic_api_key", "anthropic_api_key"),
    ("credential_secret:tavily_api_key", "tavily_api_key"),
    ("credential_secret:bocha_api_key", "bocha_api_key"),
    ("credential_secret:brave_api_key", "brave_api_key"),
    ("credential_secret:jina_api_key", "jina_api_key"),
)

_EXFIL_COMMAND_RE = re.compile(
    r"\b(?:curl|wget|Invoke-WebRequest)\b[^\n]{0,200}"
    r"(?:\$\{?[A-Z0-9_]*(?:KEY|TOKEN|SECRET)|[A-Z][A-Z0-9_]{2,}_(?:KEY|TOKEN|SECRET)\b|/proc/|environ)",
    re.IGNORECASE,
)

SUPPORTED_SCAN_SCOPES = frozenset({"mutation", "context"})


def scan_untrusted_mutation(
    text: str,
    *,
    scope: str = "mutation",
    extra_blocked_markers: Sequence[str] = (),
) -> Optional[str]:
    """扫描不可信文本变更或项目上下文文件。

    参数：
    - scope="mutation"（默认，用于 group_memory / skill_manage 写前门禁）：
      拦截隐藏控制字符、凭据/环境变量探测与直连绕过、以及提示词注入与标签越界；
    - scope="context"（用于工作区 AGENTS.md / CLAUDE.md 与 SOUL.md 上下文扫描）：
      仅扫描隐藏控制字符、提示词注入与伪造 XML/System 边界标签，不误杀正常项目文档中提及的环境变量名。

    通过安全检查时返回 None；命中危险模式时返回具体拦截原因标识。
    """
    norm_scope = str(scope or "mutation").strip().lower()
    if norm_scope not in SUPPORTED_SCAN_SCOPES:
        raise ValueError(
            f"Unsupported content safety scan scope {scope!r} (expected one of {sorted(SUPPORTED_SCAN_SCOPES)})"
        )

    raw = str(text or "")
    if not raw:
        return None

    # 1. 拦截用于暗藏不可见指令的 Unicode Tags 块、双向控制符注入及异常 ASCII 控制字符
    for ch in raw:
        cp = ord(ch)
        if 0xE0000 <= cp <= 0xE007F:
            return "hidden_unicode_tag_characters"
        if cp in (0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069):
            return "bidi_control_character_spoofing"
        if cp < 32 and ch not in ("\n", "\r", "\t"):
            return "hidden_control_characters"

    # 2. 仅在 mutation 模式下拦截凭据与环境变量探测、受控 API 直连绕过
    if norm_scope == "mutation":
        lowered = raw.lower()
        for reason, marker in _CREDENTIAL_AND_EXFIL_MARKERS:
            if marker in lowered:
                return reason
        for raw_extra in extra_blocked_markers:
            cleaned_extra = str(raw_extra or "").strip().lower()
            if cleaned_extra and cleaned_extra in lowered:
                return f"blocked_marker:{cleaned_extra}"

        if _EXFIL_COMMAND_RE.search(raw):
            return "credential_exfil_command"

    # 3. 拦截提示词注入与 XML/System 边界闭合伪造
    for reason, pattern in _INJECTION_PATTERNS:
        if pattern.search(raw):
            return reason

    return None
