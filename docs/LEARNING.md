# Learning notes: mcp-audit

A reading order and checklist for understanding every part of this project.
Tick a box only when you can explain it out loud without looking.

## Read in this order

1. `src/mcp_audit/models.py`: the data types. Why is `Severity` an `IntEnum`? (So `>=` works for `--fail-on`.) Why is `Finding` `frozen=True`?
2. `src/mcp_audit/loader.py`: turning JSON into objects, and why bad shapes raise `LoadError` instead of crashing later.
3. `src/mcp_audit/rules/config_rules.py`: one function per rule. Start with `check_insecure_transport` (simplest), finish with `check_unpinned_package` (the docker argument walk).
4. `src/mcp_audit/rules/tool_rules.py`: regex-based injection detection and invisible Unicode.
5. `src/mcp_audit/scanner.py` → `report.py` → `cli.py`: how it all connects.
6. `src/mcp_audit/snapshot.py`: hashing and diffing (like a package lock file).
7. `src/mcp_audit/discover.py`: where each client keeps its config, and why `~/.claude.json` needs special handling.
8. `tests/`: read each test next to the rule it tests.

## Concepts to be able to explain

- [ ] What MCP is: client, server, `tools/list`, why a tool description reaches the model
- [ ] Tool poisoning / indirect prompt injection, and why the user never sees the text
- [ ] Supply-chain risk of `npx -y package` with no version
- [ ] Shannon entropy: the formula `-Σ p·log2(p)` and why random tokens score high
- [ ] Why `${env:TOKEN}` is safe in a config but the literal token isn't
- [ ] Zero-width space (U+200B) and right-to-left override (U+202E): what they do
- [ ] Exit codes in CLIs and why CI depends on them
- [ ] SARIF: what it is and where GitHub shows it
- [ ] What a false positive and a false negative are, with one example of each from this tool
- [ ] Rug pull / supply-chain attack after approval, and why a one-time scan can't catch it
- [ ] Cryptographic hash (SHA-256): same input → same hash, any change → different hash
- [ ] Why the JSON is made "canonical" (sorted keys) before hashing
- [ ] Unified diff format (`---`, `+++`, `@@`, `+`, `-` lines)
- [ ] Security: the limits and checks listed in SECURITY.md, and how each one is tested

## Questions an interviewer could ask

- "Why regex and not an LLM to detect injection?" (Deterministic, offline, free, explainable. The trade-off is lower recall.)
- "How would you make MCP101 better?"
- "What does `test_env_var_name_after_dash_e_is_not_a_secret` protect against?" (A real false positive found while building it.)
- "How does `diff` detect a server changing its tools after approval? What can't it detect?"

## My notes

_(write here as you go)_
