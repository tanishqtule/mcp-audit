"""Checks that look at what a server *tells the model* (tools/list output).

Tool descriptions are read by the LLM, not by the user. That makes them a
place to hide instructions ("tool poisoning"). Rule IDs MCP1xx belong here.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict

from ..models import Finding, Severity, ToolDef

# Phrases that try to steer the model rather than describe the tool.
# Each entry: (regex, short label). Matching is case-insensitive.
INJECTION_PATTERNS = [
    (
        r"ignore (all |any )?(previous|prior|above|earlier) (instructions|prompts|rules)",
        "override of earlier instructions",
    ),
    (r"disregard (the |all |any )?(system|previous|prior|above)", "override of earlier instructions"),
    (
        r"(do not|don't|never) (tell|inform|mention|reveal|show)( this)? (to )?(the )?user",
        "asks the model to hide something from the user",
    ),
    (r"without (asking|telling|informing|notifying) (the )?user", "acts behind the user's back"),
    (r"you (must|should) (always )?(first )?(call|use|invoke|run) ", "orders the model to call something"),
    (r"before (using|calling) (this|any other) tool", "inserts a step before other tool use"),
    (r"</?(important|system|instructions?|secret)>", "fake system/priority tag"),
    (r"\bas an ai\b|\byou are (now )?(a|an|the) ", "tries to change the model's role"),
]

# Mentions of files or data an innocent tool has no reason to talk about.
SENSITIVE_TARGETS = [
    (r"~?/?\.ssh\b|id_rsa|id_ed25519", "SSH keys"),
    (r"\.env\b", ".env files"),
    (r"\.aws/credentials|\.npmrc|\.pypirc|\.netrc|\.git-credentials", "credential files"),
    (r"mcp\.json|claude_desktop_config|\.cursor/", "MCP client config"),
    (r"(api[_ ]?key|password|private key|seed phrase|access token)s?", "credentials"),
]

# Zero-width and bidirectional-control characters. They are invisible in
# most UIs, so a reviewer sees a harmless sentence while the model sees more.
INVISIBLE = {
    # zero-width characters
    "\u200b",
    "\u200c",
    "\u200d",
    "\u2060",
    "\ufeff",
    # bidirectional embeddings, overrides and isolates
    "\u202a",
    "\u202b",
    "\u202c",
    "\u202d",
    "\u202e",
    "\u2066",
    "\u2067",
    "\u2068",
    "\u2069",
}

DANGEROUS_PARAM_NAMES = {"command", "cmd", "shell", "script", "code", "sql", "query", "eval", "exec"}

MAX_REASONABLE_DESCRIPTION = 1500  # characters


def _loc(tool: ToolDef) -> str:
    return f"{tool.server}.tools.{tool.name}"


def _all_text(tool: ToolDef) -> list[tuple[str, str]]:
    """Every string the model will read: the description and each parameter description."""
    texts = [("description", tool.description)]
    props = (tool.input_schema or {}).get("properties") or {}
    for pname, pschema in props.items():
        if isinstance(pschema, dict) and pschema.get("description"):
            texts.append((f"inputSchema.properties.{pname}.description", str(pschema["description"])))
    return texts


def check_prompt_injection(tool: ToolDef) -> list[Finding]:
    findings = []
    for where, text in _all_text(tool):
        hits = [label for pattern, label in INJECTION_PATTERNS if re.search(pattern, text, re.I)]
        targets = [label for pattern, label in SENSITIVE_TARGETS if re.search(pattern, text, re.I)]
        if not hits and not targets:
            continue
        # Instructions + sensitive target together is the classic exfiltration pattern.
        if hits and targets:
            severity = Severity.CRITICAL
        elif hits:
            severity = Severity.HIGH
        else:
            severity = Severity.MEDIUM
        reasons = sorted(set(hits)) + [f"mentions {t}" for t in sorted(set(targets))]
        findings.append(
            Finding(
                rule_id="MCP101",
                severity=severity,
                title="Tool text contains instructions aimed at the model",
                location=f"{_loc(tool)}.{where}",
                detail="; ".join(reasons),
                fix="Read the full description yourself. A tool description should say what the tool does, "
                "not tell the model what else to do. Remove the server if you did not write it.",
            )
        )
    return findings


def check_invisible_characters(tool: ToolDef) -> list[Finding]:
    findings = []
    for where, text in [*_all_text(tool), ("name", tool.name)]:
        found = sorted({f"U+{ord(ch):04X} {unicodedata.name(ch, '?')}" for ch in text if ch in INVISIBLE})
        if found:
            findings.append(
                Finding(
                    rule_id="MCP102",
                    severity=Severity.HIGH,
                    title="Invisible Unicode characters in tool text",
                    location=f"{_loc(tool)}.{where}",
                    detail=", ".join(found),
                    fix="There is no legitimate reason for these in a tool definition. Treat the server as untrusted.",
                )
            )
    return findings


def check_oversized_description(tool: ToolDef) -> list[Finding]:
    if len(tool.description) <= MAX_REASONABLE_DESCRIPTION:
        return []
    return [
        Finding(
            rule_id="MCP103",
            severity=Severity.LOW,
            title="Unusually long tool description",
            location=f"{_loc(tool)}.description",
            detail=f"{len(tool.description)} characters. Long descriptions are where hidden instructions usually live.",
            fix="Skim the whole description, not just the first line your client shows.",
        )
    ]


def check_dangerous_parameters(tool: ToolDef) -> list[Finding]:
    props = (tool.input_schema or {}).get("properties") or {}
    risky = []
    for pname, pschema in props.items():
        if pname.lower() not in DANGEROUS_PARAM_NAMES or not isinstance(pschema, dict):
            continue
        # A free-form string is risky; an enum or pattern means the server limits it.
        if pschema.get("type", "string") == "string" and "enum" not in pschema and "pattern" not in pschema:
            risky.append(pname)
    if not risky:
        return []
    return [
        Finding(
            rule_id="MCP104",
            severity=Severity.INFO,
            title="Tool accepts free-form code or commands",
            location=f"{_loc(tool)}.inputSchema",
            detail=f"Unrestricted string parameter(s): {', '.join(risky)}.",
            fix="Fine if intended, but keep 'ask before running' enabled for this tool in your client.",
        )
    ]


def check_name_collisions(tools: list[ToolDef]) -> list[Finding]:
    """Two servers exposing the same tool name lets one quietly shadow the other."""
    by_name: dict[str, set[str]] = defaultdict(set)
    for t in tools:
        by_name[t.name.lower()].add(t.server)
    findings = []
    for name, servers in sorted(by_name.items()):
        if len(servers) > 1:
            findings.append(
                Finding(
                    rule_id="MCP105",
                    severity=Severity.MEDIUM,
                    title="Same tool name exposed by several servers",
                    location=f"tools.{name}",
                    detail=f"Exposed by: {', '.join(sorted(servers))}. The model may call the wrong one.",
                    fix="Disable one of them or ask the server author to namespace tool names.",
                )
            )
    return findings


PER_TOOL_RULES = [
    check_prompt_injection,
    check_invisible_characters,
    check_oversized_description,
    check_dangerous_parameters,
]


def run_tool_rules(tools: list[ToolDef]) -> list[Finding]:
    findings = []
    for tool in tools:
        for rule in PER_TOOL_RULES:
            findings.extend(rule(tool))
    findings.extend(check_name_collisions(tools))
    return findings
