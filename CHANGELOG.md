# Changelog

## 0.2.0 (2026-11-03)
- `snapshot` / `diff`: record reviewed tool descriptions in a lock file and detect later changes ("rug pulls"), with a line-by-line diff. New rules MCP201–MCP204.
- `discover`: find and check MCP configs for Claude Desktop, Claude Code (`~/.claude.json`, `.mcp.json`), Cursor, VS Code and Windsurf.
- Rug-pull example in `examples/rugpull/`.
- Lint (ruff), type checks (mypy) and a 90% coverage floor in CI.

## 0.1.0 (2026-11-02)
- First version: config rules MCP001–MCP005, tool rules MCP101–MCP105, text/JSON/SARIF output.
