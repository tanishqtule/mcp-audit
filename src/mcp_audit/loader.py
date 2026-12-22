"""Read MCP client config files and tools/list dumps into our data types.

Supported inputs
----------------
* Client config (Claude Desktop, Cursor, VS Code style)::

      {"mcpServers": {"name": {"command": "...", "args": [...], "env": {...}}}}

  VS Code uses "servers" instead of "mcpServers"; both are accepted.

* Tool dump: either the raw JSON-RPC result of tools/list ({"tools": [...]})
  or a mapping of server name -> that result, so several servers can be
  checked together for name clashes.
"""

from __future__ import annotations

import json
from pathlib import Path

from .models import ServerConfig, ToolDef

MAX_FILE_BYTES = 10 * 1024 * 1024  # real configs are a few KB; refuse anything absurd


class LoadError(Exception):
    """Raised when an input file is not in a shape we understand."""


def read_json(path: str | Path):
    path = Path(path)
    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise LoadError(f"{path}: larger than {MAX_FILE_BYTES // (1024 * 1024)} MB, refusing to read")
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise LoadError(f"{path}: invalid JSON ({exc.msg} at line {exc.lineno})") from exc
    except (OSError, UnicodeDecodeError, RecursionError) as exc:
        raise LoadError(f"{path}: could not read ({exc.__class__.__name__}: {exc})") from exc


def _as_str_list(value, where: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise LoadError(f"{where}: expected a list")
    return [str(v) for v in value]


def _as_str_dict(value, where: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise LoadError(f"{where}: expected an object")
    return {str(k): str(v) for k, v in value.items()}


def parse_config(data: dict, source: str = "<config>") -> list[ServerConfig]:
    if not isinstance(data, dict):
        raise LoadError(f"{source}: top level must be a JSON object")
    servers = data.get("mcpServers", data.get("servers"))
    if servers is None:
        raise LoadError(f"{source}: no 'mcpServers' (or 'servers') key found")
    if not isinstance(servers, dict):
        raise LoadError(f"{source}: 'mcpServers' must be an object")

    result = []
    for name, raw in servers.items():
        where = f"{source}: mcpServers.{name}"
        if not isinstance(raw, dict):
            raise LoadError(f"{where}: server entry must be an object")
        result.append(
            ServerConfig(
                name=name,
                command=str(raw.get("command", "")),
                args=_as_str_list(raw.get("args"), where + ".args"),
                env=_as_str_dict(raw.get("env"), where + ".env"),
                url=str(raw.get("url", raw.get("serverUrl", ""))),
                headers=_as_str_dict(raw.get("headers"), where + ".headers"),
            )
        )
    return result


def _tools_from_list(server: str, tools, source: str) -> list[ToolDef]:
    if not isinstance(tools, list):
        raise LoadError(f"{source}: 'tools' must be a list")
    out = []
    for i, t in enumerate(tools):
        if not isinstance(t, dict) or "name" not in t:
            raise LoadError(f"{source}: tools[{i}] has no 'name'")
        out.append(
            ToolDef(
                server=server,
                name=str(t["name"]),
                description=str(t.get("description", "")),
                input_schema=t.get("inputSchema") or {},
            )
        )
    return out


def parse_tools(data, source: str = "<tools>") -> list[ToolDef]:
    # Unwrap a full JSON-RPC response if someone saved that.
    if isinstance(data, dict) and isinstance(data.get("result"), dict):
        data = data["result"]

    if isinstance(data, dict) and "tools" in data:
        return _tools_from_list(Path(source).stem, data["tools"], source)

    if isinstance(data, dict):
        out = []
        for server, payload in data.items():
            tools = payload.get("tools") if isinstance(payload, dict) else payload
            out.extend(_tools_from_list(server, tools, f"{source}:{server}"))
        return out

    raise LoadError(f"{source}: expected {{'tools': [...]}} or {{server: {{'tools': [...]}}}}")


def load_config(path: str | Path) -> list[ServerConfig]:
    path = Path(path)
    return parse_config(read_json(path), str(path))


def load_tools(path: str | Path) -> list[ToolDef]:
    path = Path(path)
    return parse_tools(read_json(path), str(path))
