import json
from pathlib import Path

from mcp_audit.cli import main

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def test_risky_example_fails_and_safe_example_passes(capsys):
    assert main(["config", str(EXAMPLES / "risky_config.json")]) == 1
    assert main(["config", str(EXAMPLES / "safe_config.json")]) == 0
    assert "No issues found." in capsys.readouterr().out


def test_every_config_rule_fires_on_risky_example(capsys):
    main(["config", str(EXAMPLES / "risky_config.json"), "--format", "json"])
    rule_ids = {f["rule_id"] for f in json.loads(capsys.readouterr().out)}
    assert rule_ids == {"MCP001", "MCP002", "MCP003", "MCP004", "MCP005"}


def test_poisoned_tools_example(capsys):
    assert main(["tools", str(EXAMPLES / "poisoned_tools.json"), "--format", "json"]) == 1
    rule_ids = {f["rule_id"] for f in json.loads(capsys.readouterr().out)}
    assert {"MCP101", "MCP102", "MCP104", "MCP105"} <= rule_ids


def test_fail_on_none_always_exits_zero():
    assert main(["config", str(EXAMPLES / "risky_config.json"), "--fail-on", "none"]) == 0


def test_min_severity_filters(capsys):
    main(["tools", str(EXAMPLES / "poisoned_tools.json"), "--format", "json", "--min-severity", "high"])
    sev = {f["severity"] for f in json.loads(capsys.readouterr().out)}
    assert sev <= {"high", "critical"}


def test_sarif_is_valid_shape(capsys):
    main(["tools", str(EXAMPLES / "poisoned_tools.json"), "--format", "sarif"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0"
    assert doc["runs"][0]["results"][0]["ruleId"].startswith("MCP")


def test_bad_input_exits_2(tmp_path, capsys):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert main(["config", str(bad)]) == 2
    assert "invalid JSON" in capsys.readouterr().err


def test_bad_severity_exits_2():
    assert main(["config", str(EXAMPLES / "safe_config.json"), "--fail-on", "scary"]) == 2
