# mcp-audit

**A dependency-free static security checker for Model Context Protocol (MCP) configurations and tool definitions.**

MCP connects AI applications to external tools and data sources. That creates risks in both the configuration used to launch a server and the descriptions that an AI model reads before calling its tools. `mcp-audit` checks configuration files, tool metadata and changes to previously reviewed tool definitions—without connecting to the servers.

## Threats covered

- **Configuration exposure:** secrets placed directly in environment, header or argument fields.
- **Transport and launch risks:** remote plain-HTTP endpoints, unpinned package launch commands and broad filesystem access.
- **Tool-description poisoning:** suspicious instructions directed at the model, hidden/invisible Unicode and other risky description patterns.
- **Tool shadowing:** duplicate tool names exposed by different servers.
- **Tool drift / rug pulls:** newly added, removed or modified tools compared with a reviewed snapshot.

## Quick start

Requires Python 3.10 or newer. There are no runtime dependencies.

```bash
git clone https://github.com/tanishqtule/mcp-audit.git
cd mcp-audit
python -m pip install -e .
```

## Usage

```bash
# Discover supported MCP configuration files
mcp-audit discover

# Inspect one or more client configuration files
mcp-audit config .cursor/mcp.json .vscode/mcp.json

# Inspect saved tools/list responses
mcp-audit tools github-tools.json slack-tools.json

# Snapshot reviewed tool definitions and detect later changes
mcp-audit snapshot github-tools.json -o tools.lock.json
mcp-audit diff tools.lock.json github-tools.json

# Emit SARIF for code-scanning workflows
mcp-audit config .cursor/mcp.json --format sarif > mcp-audit.sarif
```

`mcp-audit rules` lists the rule catalogue. Exit codes distinguish clean results, findings above the configured threshold and invalid input.

## Rule catalogue

| Family | Purpose |
|---|---|
| `MCP001–MCP005` | MCP server configuration checks: embedded secrets, insecure remote transport, unpinned launch commands, broad filesystem access and shell wrappers |
| `MCP101–MCP105` | Tool metadata checks: model-directed instruction patterns, invisible Unicode, long descriptions, broad free-form parameters and name collisions |
| `MCP201–MCP204` | Snapshot comparison: added, changed, modified-schema and removed tools |

Findings include severity, file/JSON path, rationale and remediation guidance. Detected secret values are masked in reports.

## Snapshot design

A snapshot stores canonicalised tool metadata and hashes of descriptions and input schemas. Canonical JSON makes key ordering irrelevant, while a changed description or schema remains detectable. A later `diff` reports the change and, for descriptions, displays a line-oriented comparison.

## Architecture

| Module | Responsibility |
|---|---|
| `loader.py` | Read and validate configuration/tool JSON |
| `discover.py` | Locate supported desktop and editor configuration paths |
| `rules/` | Configuration and tool-description rule implementations |
| `scanner.py` | Apply rules and collect findings |
| `snapshot.py` | Persist and compare reviewed tool definitions |
| `report.py` | Human-readable, JSON and SARIF output |
| `cli.py` | Command-line interface |

## Development and tests

```bash
python -m pip install -e ".[dev]"
pytest
```

The tests exercise the rule catalogue, CLI, discovery using isolated fixtures, and snapshot/diff behaviour. The CI workflow runs linting, typing and coverage checks.

## Limitations and security posture

This is a **heuristic static checker**, not a proof that an MCP server is safe. It does not call servers, inspect server source code, monitor network behaviour or observe tool execution. Tool descriptions can be malicious in ways a pattern-based rule set does not recognise; legitimate tools can also trigger false positives. A clean scan means no configured rule matched—not that a system is secure. Review findings and server permissions before use.

## Examples and documentation

- [`examples/`](examples/) contains representative safe and risky configurations and tool definitions.
- [`docs/LEARNING.md`](docs/LEARNING.md) explains the parser, rules and snapshot design.
- [`SECURITY.md`](SECURITY.md) explains how to report vulnerabilities.

## License

MIT. See [`LICENSE`](LICENSE).
