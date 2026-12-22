"""Glue between loading files and running rules."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .loader import load_config, load_tools
from .models import Finding
from .rules import run_config_rules, run_tool_rules


def scan_config_file(path: str | Path) -> list[Finding]:
    findings = run_config_rules(load_config(path))
    return [replace(f, file=str(path)) for f in findings]


def scan_tools_files(paths: list[str | Path]) -> list[Finding]:
    # All tool files are scanned together so name clashes across servers are caught.
    tools: list = []
    origin: dict[str, str] = {}
    for p in paths:
        for t in load_tools(p):
            tools.append(t)
            origin.setdefault(t.server, str(p))
    findings = run_tool_rules(tools)
    out = []
    for f in findings:
        server = f.location.split(".", 1)[0]
        out.append(replace(f, file=origin.get(server, "")))
    return out
