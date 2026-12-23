"""通用 CLI Agent (ACP v1) 客户端、会话池与宿主机 HTTP 桥接层。"""

from .acp_client import (
    ACP_STDERR_RING_BYTES,
    ACP_STDIO_LINE_LIMIT_BYTES,
    ACPAgentCapabilities,
    ACPClient,
    POSIX_ENV_WHITELIST,
    WINDOWS_ENV_WHITELIST,
    build_cli_subprocess_env,
)
from .base import (
    PERMISSION_POLICY_SEVERITY,
    READONLY_TOOL_KINDS,
    CLIBackend,
    CLIBackendError,
    CLIFileInput,
    CLIImageInput,
    CLIOutboundImage,
    CLIPermissionDecision,
    CLIPermissionRequest,
    CLITurnRequest,
    CLITurnResult,
    PermissionHandler,
    clamp_permission_policy,
    is_readonly_tool_kind,
    permission_policy_rank,
    sanitize_error_message,
)
from .bridge_client import (
    CLIBackendRouter,
    LocalACPBackend,
    RemoteCLIBridgeBackend,
)
from .bridge_server import CLIBridgeServer
from .qq_mcp_server import (
    ALL_SUPPORTED_QQ_MCP_TOOLS,
    DEFAULT_CASUAL_MCP_TOOLS,
    DEFAULT_WORK_MCP_TOOLS,
    QQBotMCPServer,
)
from .session_pool import ACPSessionPool

__all__ = [
    "ACP_STDERR_RING_BYTES",
    "ACP_STDIO_LINE_LIMIT_BYTES",
    "ACPAgentCapabilities",
    "ACPClient",
    "ACPSessionPool",
    "ALL_SUPPORTED_QQ_MCP_TOOLS",
    "CLIBackend",
    "CLIBackendError",
    "CLIBackendRouter",
    "CLIBridgeServer",
    "CLIFileInput",
    "CLIImageInput",
    "CLIOutboundImage",
    "CLIPermissionDecision",
    "CLIPermissionRequest",
    "CLITurnRequest",
    "CLITurnResult",
    "DEFAULT_CASUAL_MCP_TOOLS",
    "DEFAULT_WORK_MCP_TOOLS",
    "LocalACPBackend",
    "PERMISSION_POLICY_SEVERITY",
    "POSIX_ENV_WHITELIST",
    "PermissionHandler",
    "QQBotMCPServer",
    "READONLY_TOOL_KINDS",
    "RemoteCLIBridgeBackend",
    "WINDOWS_ENV_WHITELIST",
    "build_cli_subprocess_env",
    "clamp_permission_policy",
    "is_readonly_tool_kind",
    "permission_policy_rank",
    "sanitize_error_message",
]
