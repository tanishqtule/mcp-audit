"""Detect "rug pulls": a server changing its tools after you approved them.

Most MCP clients ask you to approve a server once. A malicious (or hijacked)
server can then change a tool's description later, for example adding hidden
instructions in an update. Scanning once can't catch that.

The fix is the same idea as a package lock file:

    mcp-audit snapshot tools/*.json -o mcp-tools.lock.json   # record what you reviewed
    mcp-audit diff mcp-tools.lock.json tools/*.json          # later: what changed since?

Each tool is stored with a SHA-256 hash of its description and of its input
schema, plus the description text itself so a diff can show exactly what changed.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .loader import LoadError, read_json
from .models import Finding, Severity, ToolDef

LOCK_VERSION = 1


def _hash(obj) -> str:
    # Canonical JSON (sorted keys, no spaces) so that key order doesn't change the hash.
    text = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def key(tool: ToolDef) -> str:
    return f"{tool.server}/{tool.name}"


def make_lock(tools: list[ToolDef]) -> dict:
    entries = {}
    for t in sorted(tools, key=key):
        entries[key(t)] = {
            "description_sha256": _hash(t.description),
            "schema_sha256": _hash(t.input_schema),
            "description": t.description,
        }
    return {
        "lock_version": LOCK_VERSION,
        "created_by": f"mcp-audit {__version__}",
        "created_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "tools": entries,
    }


def write_lock(tools: list[ToolDef], path: str | Path) -> dict:
    lock = make_lock(tools)
    Path(path).write_text(json.dumps(lock, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return lock


def read_lock(path: str | Path) -> dict:
    data = read_json(path)
    if (
        not isinstance(data, dict)
        or data.get("lock_version") != LOCK_VERSION
        or not isinstance(data.get("tools"), dict)
    ):
        raise LoadError(f"{path}: not an mcp-audit lock file (expected lock_version {LOCK_VERSION})")
    return data


def _text_diff(old: str, new: str, max_lines: int = 12) -> str:
    lines = list(difflib.unified_diff(old.splitlines(), new.splitlines(), "approved", "now", lineterm="", n=1))
    if len(lines) > max_lines:
        lines = [*lines[:max_lines], f"... ({len(lines) - max_lines} more diff lines)"]
    return "\n".join(lines)


def diff(lock: dict, tools: list[ToolDef], lock_file: str = "") -> list[Finding]:
    old = lock["tools"]
    now = {key(t): t for t in tools}
    findings: list[Finding] = []

    for k in sorted(now.keys() - old.keys()):
        findings.append(
            Finding(
                rule_id="MCP201",
                severity=Severity.MEDIUM,
                title="New tool appeared since the snapshot",
                location=k,
                detail="This tool wasn't there when you reviewed the server.",
                fix="Review it (mcp-audit tools ...), then re-run `mcp-audit snapshot` to approve it.",
                file=lock_file,
            )
        )

    for k in sorted(old.keys() & now.keys()):
        t, was = now[k], old[k]
        if _hash(t.description) != was["description_sha256"]:
            findings.append(
                Finding(
                    rule_id="MCP202",
                    severity=Severity.HIGH,
                    title="Tool description changed since the snapshot",
                    location=f"{k}.description",
                    detail="The text the model reads is different from what you approved:\n"
                    + _text_diff(was.get("description", ""), t.description),
                    fix="Read the change. If you didn't expect an update from this server, disable it.",
                    file=lock_file,
                )
            )
        if _hash(t.input_schema) != was["schema_sha256"]:
            findings.append(
                Finding(
                    rule_id="MCP203",
                    severity=Severity.MEDIUM,
                    title="Tool parameters changed since the snapshot",
                    location=f"{k}.inputSchema",
                    detail="The tool now accepts different arguments than when you approved it.",
                    fix="Check the new parameters, especially new free-form string fields.",
                    file=lock_file,
                )
            )

    for k in sorted(old.keys() - now.keys()):
        findings.append(
            Finding(
                rule_id="MCP204",
                severity=Severity.INFO,
                title="Tool removed since the snapshot",
                location=k,
                detail="Not necessarily a problem; servers drop tools between versions.",
                fix="Re-run `mcp-audit snapshot` to update the lock file.",
                file=lock_file,
            )
        )
    return findings
