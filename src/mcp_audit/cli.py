"""Command-line entry point.

mcp-audit config FILE...              check client config files
mcp-audit discover                    find config files on this machine and check them
mcp-audit tools FILE...               check saved tools/list output
mcp-audit snapshot FILE... -o LOCK    record tool descriptions you've reviewed
mcp-audit diff LOCK FILE...           report what changed since the snapshot
mcp-audit rules                       list every rule
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import replace
from pathlib import Path

from . import __version__
from .discover import discover
from .loader import LoadError, load_tools
from .models import Severity
from .report import to_json, to_sarif, to_text
from .rules import RULES, run_config_rules
from .scanner import scan_config_file, scan_tools_files
from .snapshot import diff, read_lock, write_lock

FORMATTERS = {"text": to_text, "json": to_json, "sarif": to_sarif}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mcp-audit",
        description="Static security checks for MCP (Model Context Protocol) setups.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p):
        p.add_argument("--format", choices=FORMATTERS, default="text", help="output format (default: text)")
        p.add_argument(
            "--fail-on",
            default="high",
            metavar="SEVERITY",
            help="exit with code 1 if any finding is at least this severe (default: high; use 'none' to never fail)",
        )
        p.add_argument("--min-severity", default="info", metavar="SEVERITY", help="hide findings below this level")

    p_cfg = sub.add_parser("config", help="check client config files (claude_desktop_config.json, mcp.json, ...)")
    p_cfg.add_argument("files", nargs="+")
    add_common(p_cfg)

    p_tools = sub.add_parser("tools", help="check saved tools/list output from one or more servers")
    p_tools.add_argument("files", nargs="+")
    add_common(p_tools)

    p_disc = sub.add_parser(
        "discover", help="find MCP config files for Claude, Cursor, VS Code, Windsurf and check them"
    )
    p_disc.add_argument("--list", action="store_true", help="only list the files found, don't check them")
    p_disc.add_argument("--home", type=Path, help=argparse.SUPPRESS)  # for tests
    p_disc.add_argument("--project", type=Path, help="project folder to look in (default: current folder)")
    add_common(p_disc)

    p_snap = sub.add_parser("snapshot", help="save a lock file of tool descriptions you've reviewed")
    p_snap.add_argument("files", nargs="+")
    p_snap.add_argument(
        "-o", "--output", default="mcp-tools.lock.json", help="lock file to write (default: mcp-tools.lock.json)"
    )

    p_diff = sub.add_parser("diff", help="compare current tools/list output with a lock file")
    p_diff.add_argument("lock")
    p_diff.add_argument("files", nargs="+")
    add_common(p_diff)

    sub.add_parser("rules", help="list every rule")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    if args.command == "rules":
        for rid, (title, scope) in RULES.items():
            print(f"{rid}  [{scope:<6}] {title}")
        return 0

    if args.command == "snapshot":
        try:
            tools = [t for path in args.files for t in load_tools(path)]
            write_lock(tools, args.output)
        except (LoadError, OSError) as exc:
            print(f"mcp-audit: {exc}", file=sys.stderr)
            return 2
        n_servers = len({t.server for t in tools})
        print(f"Saved {len(tools)} tool(s) from {n_servers} server(s) to {args.output}")
        return 0

    try:
        min_sev = Severity.parse(args.min_severity)
        fail_on = None if args.fail_on.lower() == "none" else Severity.parse(args.fail_on)
    except ValueError as exc:
        print(f"mcp-audit: {exc}", file=sys.stderr)
        return 2

    try:
        if args.command == "config":
            findings = [f for path in args.files for f in scan_config_file(path)]
        elif args.command == "tools":
            findings = scan_tools_files(args.files)
        elif args.command == "diff":
            lock = read_lock(args.lock)
            tools = [t for path in args.files for t in load_tools(path)]
            findings = diff(lock, tools, args.lock)
        else:  # discover
            sources, problems = discover(home=args.home, project=args.project)
            for problem in problems:
                print(f"mcp-audit: warning: {problem}", file=sys.stderr)
            if args.list or not sources:
                if not sources:
                    print("No MCP config files found.")
                for src, servers in sources:
                    print(f"{src.client:<15} {len(servers):>2} server(s)  {src.label}")
                return 0
            findings = []
            for src, servers in sources:
                findings += [replace(f, file=src.label) for f in run_config_rules(servers)]
            if args.format == "text":
                print(f"Checked {len(sources)} config source(s): " + ", ".join(sorted({s.client for s, _ in sources})))
                print()
    except (LoadError, OSError) as exc:
        print(f"mcp-audit: {exc}", file=sys.stderr)
        return 2

    findings = [f for f in findings if f.severity >= min_sev]
    print(FORMATTERS[args.format](findings))

    if fail_on is not None and any(f.severity >= fail_on for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
