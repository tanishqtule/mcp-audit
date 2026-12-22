"""Find MCP client config files on this machine.

Locations (checked against each client's documentation, Nov 2026):

  Claude Desktop  macOS:   ~/Library/Application Support/Claude/claude_desktop_config.json
                  Windows: %APPDATA%\\Claude\\claude_desktop_config.json
  Claude Code     user + per-project ("local") servers in ~/.claude.json
                  project servers in .mcp.json at a project root
  Cursor          ~/.cursor/mcp.json, and .cursor/mcp.json in a project
  VS Code         .vscode/mcp.json in a project (uses "servers", not "mcpServers")
  Windsurf        ~/.codeium/windsurf/mcp_config.json

~/.claude.json holds a lot more than MCP settings, so it gets special handling:
its top-level "mcpServers" and each "projects.<path>.mcpServers" are reported
as separate sources.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .loader import LoadError, parse_config, read_json
from .models import ServerConfig


@dataclass(frozen=True)
class Source:
    client: str
    path: Path
    section: str = ""  # e.g. 'projects["/home/me/app"]' inside ~/.claude.json

    @property
    def label(self) -> str:
        return f"{self.path}" + (f" ({self.section})" if self.section else "")


def candidate_paths(home: Path, project: Path, appdata: Path | None = None) -> list[tuple[str, Path]]:
    appdata = appdata or (Path(os.environ["APPDATA"]) if "APPDATA" in os.environ else home / "AppData" / "Roaming")
    return [
        ("Claude Desktop", home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json"),
        ("Claude Desktop", appdata / "Claude" / "claude_desktop_config.json"),
        ("Claude Code", home / ".claude.json"),
        ("Claude Code", project / ".mcp.json"),
        ("Cursor", home / ".cursor" / "mcp.json"),
        ("Cursor", project / ".cursor" / "mcp.json"),
        ("VS Code", project / ".vscode" / "mcp.json"),
        ("Windsurf", home / ".codeium" / "windsurf" / "mcp_config.json"),
    ]


def _servers_in_claude_json(data: dict, path: Path) -> list[tuple[Source, list[ServerConfig]]]:
    found = []
    if isinstance(data.get("mcpServers"), dict) and data["mcpServers"]:
        found.append((Source("Claude Code", path, "user"), parse_config({"mcpServers": data["mcpServers"]}, str(path))))
    projects = data.get("projects")
    if isinstance(projects, dict):
        for proj, cfg in sorted(projects.items()):
            if isinstance(cfg, dict) and isinstance(cfg.get("mcpServers"), dict) and cfg["mcpServers"]:
                src = Source("Claude Code", path, f'projects["{proj}"]')
                found.append((src, parse_config({"mcpServers": cfg["mcpServers"]}, str(path))))
    return found


def discover(
    home: Path | None = None, project: Path | None = None, appdata: Path | None = None
) -> tuple[list[tuple[Source, list[ServerConfig]]], list[str]]:
    """Return ([(source, servers)], [problems]). Missing files are skipped silently; broken ones are reported."""
    home = home or Path.home()
    project = project or Path.cwd()
    results: list[tuple[Source, list[ServerConfig]]] = []
    problems: list[str] = []
    seen: set[Path] = set()

    for client, path in candidate_paths(home, project, appdata):
        resolved = path.resolve()
        if resolved in seen or not path.is_file():
            continue
        seen.add(resolved)
        try:
            data = read_json(path)
        except LoadError as exc:
            problems.append(str(exc))
            continue
        try:
            if path.name == ".claude.json":
                results.extend(_servers_in_claude_json(data, path))
            elif isinstance(data, dict) and ("mcpServers" in data or "servers" in data):
                results.append((Source(client, path), parse_config(data, str(path))))
        except LoadError as exc:
            problems.append(str(exc))
    return results, problems
