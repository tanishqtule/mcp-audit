"""Turn a list of findings into text, JSON or SARIF."""

from __future__ import annotations

import json
import os
import sys
from typing import Any

from . import __version__
from .models import Finding, Severity
from .rules import RULES

_COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_RESET = "\033[0m"


def _use_color(stream) -> bool:
    return hasattr(stream, "isatty") and stream.isatty() and "NO_COLOR" not in os.environ


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.rule_id, f.location))


def to_text(findings: list[Finding], color: bool | None = None) -> str:
    if color is None:
        color = _use_color(sys.stdout)
    if not findings:
        return "No issues found."

    lines = []
    for f in sort_findings(findings):
        label = f"{f.severity.name:<8}"
        if color:
            label = _COLORS[f.severity] + label + _RESET
        lines.append(f"{label} {f.rule_id}  {f.title}")
        lines.append(f"         at   {f.file + ': ' if f.file else ''}{f.location}")
        detail_lines = f.detail.splitlines() or [""]
        lines.append(f"         why  {detail_lines[0]}")
        lines.extend(f"              {extra}" for extra in detail_lines[1:])
        lines.append(f"         fix  {f.fix}")
        lines.append("")

    counts = dict.fromkeys(Severity, 0)
    for f in findings:
        counts[f.severity] += 1
    summary = ", ".join(f"{n} {s.name.lower()}" for s, n in sorted(counts.items(), reverse=True) if n)
    lines.append(f"{len(findings)} finding(s): {summary}")
    return "\n".join(lines)


def to_json(findings: list[Finding]) -> str:
    return json.dumps(
        [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.name.lower(),
                "title": f.title,
                "file": f.file,
                "location": f.location,
                "detail": f.detail,
                "fix": f.fix,
            }
            for f in sort_findings(findings)
        ],
        indent=2,
    )


# SARIF is the format GitHub code scanning reads, so findings can show up
# in a repository's Security tab.
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_sarif(findings: list[Finding]) -> str:
    rules = [{"id": rid, "name": rid, "shortDescription": {"text": title}} for rid, (title, _scope) in RULES.items()]
    results = []
    for f in sort_findings(findings):
        result: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": _SARIF_LEVEL[f.severity],
            "message": {"text": f"{f.title}: {f.detail} ({f.location}). Fix: {f.fix}"},
        }
        if f.file:
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": f.file}}}]
        results.append(result)

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "mcp-audit", "version": __version__, "rules": rules}},
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)
