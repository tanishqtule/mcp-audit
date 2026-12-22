from .config_rules import run_config_rules
from .tool_rules import run_tool_rules

# id -> (title, where it applies). Used by `mcp-audit rules` and the SARIF output.
RULES = {
    "MCP001": ("Secret stored in plain text", "config"),
    "MCP002": ("Remote server over unencrypted HTTP", "config"),
    "MCP003": ("Server package is not pinned to a version", "config"),
    "MCP004": ("Filesystem server can read your whole disk or home folder", "config"),
    "MCP005": ("Server is launched through a shell command string", "config"),
    "MCP101": ("Tool text contains instructions aimed at the model", "tools"),
    "MCP102": ("Invisible Unicode characters in tool text", "tools"),
    "MCP103": ("Unusually long tool description", "tools"),
    "MCP104": ("Tool accepts free-form code or commands", "tools"),
    "MCP105": ("Same tool name exposed by several servers", "tools"),
    "MCP201": ("New tool appeared since the snapshot", "diff"),
    "MCP202": ("Tool description changed since the snapshot", "diff"),
    "MCP203": ("Tool parameters changed since the snapshot", "diff"),
    "MCP204": ("Tool removed since the snapshot", "diff"),
}

__all__ = ["RULES", "run_config_rules", "run_tool_rules"]
