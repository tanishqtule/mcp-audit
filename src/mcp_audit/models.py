"""Core data types shared by every rule and reporter."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered so that comparisons work: Severity.HIGH > Severity.LOW."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, text: str) -> Severity:
        try:
            return cls[text.strip().upper()]
        except KeyError as exc:
            names = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {text!r} (expected one of: {names})") from exc


@dataclass(frozen=True)
class Finding:
    """One problem found by one rule in one place."""

    rule_id: str
    severity: Severity
    title: str
    location: str  # human-readable path, e.g. "mcpServers.github.env.GITHUB_TOKEN"
    detail: str
    fix: str
    file: str = ""


@dataclass
class ServerConfig:
    """One entry under "mcpServers" in a client config file."""

    name: str
    command: str = ""
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str = ""
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ToolDef:
    """One tool as returned by an MCP server's tools/list call."""

    server: str
    name: str
    description: str = ""
    input_schema: dict = field(default_factory=dict)
