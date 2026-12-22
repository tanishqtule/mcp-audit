import pytest

from mcp_audit.loader import LoadError, parse_config
from mcp_audit.models import ServerConfig, Severity
from mcp_audit.rules.config_rules import (
    check_broad_filesystem,
    check_insecure_transport,
    check_plaintext_secrets,
    check_shell_wrapper,
    check_unpinned_package,
    shannon_entropy,
)

# Real-looking tokens are built at runtime so this file never contains one
# verbatim (GitHub push protection would block it, which is fair).
FAKE_GITHUB = "ghp" + "_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"


def ids(findings):
    return [f.rule_id for f in findings]


# --- MCP001 secrets ---------------------------------------------------------


def test_known_token_in_env_is_high():
    s = ServerConfig(name="gh", env={"ANYTHING": FAKE_GITHUB})
    out = check_plaintext_secrets(s)
    assert ids(out) == ["MCP001"]
    assert out[0].severity == Severity.HIGH
    assert FAKE_GITHUB not in out[0].detail  # never echo the secret back


def test_aws_key_in_args_after_flag():
    s = ServerConfig(name="aws", args=["--access-key", FAKE_AWS])
    assert ids(check_plaintext_secrets(s)) == ["MCP001"]


def test_flag_equals_value_form():
    s = ServerConfig(name="x", args=["--api-key=Zq81LmN0vXt5bKw7JhY3pDs"])
    assert ids(check_plaintext_secrets(s)) == ["MCP001"]


@pytest.mark.parametrize(
    "value", ["${env:GITHUB_TOKEN}", "$GITHUB_TOKEN", "<your-token-here>", "your_api_key", "xxxxxxxxxxxxxxxxxxxx"]
)
def test_placeholders_are_not_secrets(value):
    assert check_plaintext_secrets(ServerConfig(name="x", env={"GITHUB_TOKEN": value})) == []


def test_env_var_name_after_dash_e_is_not_a_secret():
    # docker run -e GITHUB_TOKEN image:tag  -> the image is not a secret
    s = ServerConfig(
        name="gh", command="docker", args=["run", "-e", "GITHUB_TOKEN", "ghcr.io/github/github-mcp-server:v1"]
    )
    assert check_plaintext_secrets(s) == []


def test_low_entropy_value_in_secret_named_var_is_ignored():
    s = ServerConfig(name="x", env={"PASSWORD_HINT": "aaaaaaaaaaaaaaaaaaaa"})
    assert check_plaintext_secrets(s) == []


def test_entropy_ordering():
    assert shannon_entropy("aaaaaaaa") == 0
    assert shannon_entropy("q8Zr2LmN0vXt5bKw") > shannon_entropy("passwordpassword")


# --- MCP002 transport -------------------------------------------------------


@pytest.mark.parametrize(
    "url,flagged",
    [
        ("http://example.com/mcp", True),
        ("https://example.com/mcp", False),
        ("http://localhost:8000/mcp", False),
        ("http://127.0.0.1:8000/mcp", False),
    ],
)
def test_insecure_transport(url, flagged):
    assert bool(check_insecure_transport(ServerConfig(name="r", url=url))) is flagged


# --- MCP003 pinning ---------------------------------------------------------


@pytest.mark.parametrize(
    "command,args,flagged",
    [
        ("npx", ["-y", "@modelcontextprotocol/server-github"], True),
        ("npx", ["-y", "@modelcontextprotocol/server-github@1.2.3"], False),
        ("npx", ["-y", "some-server@latest"], True),
        ("npx", ["some-server"], True),
        ("/usr/local/bin/npx", ["-y", "some-server@0.4.1"], False),
        ("uvx", ["mcp-server-fetch"], True),
        ("uvx", ["mcp-server-fetch==2025.4.7"], False),
        ("docker", ["run", "-i", "--rm", "mcp/fetch"], True),
        ("docker", ["run", "-i", "--rm", "mcp/fetch:latest"], True),
        ("docker", ["run", "-i", "--rm", "-e", "TOKEN", "mcp/fetch:1.0"], False),
        ("docker", ["run", "-i", "mcp/fetch@sha256:abc123"], False),
        ("docker", ["run", "-p", "8080:80", "localhost:5000/fetch"], True),
        ("python", ["server.py"], False),
    ],
)
def test_unpinned(command, args, flagged):
    out = check_unpinned_package(ServerConfig(name="s", command=command, args=args))
    assert bool(out) is flagged


# --- MCP004 filesystem ------------------------------------------------------


@pytest.mark.parametrize(
    "path,flagged",
    [
        ("/", True),
        ("~", True),
        ("/Users/me", True),
        ("/home/tanishq/", True),
        ("C:\\", True),
        ("C:\\Users\\me", True),
        ("/Users/me/projects/flux", False),
        ("./data", False),
    ],
)
def test_broad_filesystem(path, flagged):
    s = ServerConfig(name="fs", command="npx", args=["-y", "@modelcontextprotocol/server-filesystem@1.0.0", path])
    assert bool(check_broad_filesystem(s)) is flagged


def test_broad_path_on_non_filesystem_server_is_ignored():
    assert check_broad_filesystem(ServerConfig(name="git", args=["/"])) == []


# --- MCP005 shell -----------------------------------------------------------


def test_shell_wrapper():
    assert ids(check_shell_wrapper(ServerConfig(name="r", command="bash", args=["-c", "./run.sh"]))) == ["MCP005"]
    assert ids(check_shell_wrapper(ServerConfig(name="r", command="C:\\Windows\\cmd.exe", args=["/c", "run.bat"]))) == [
        "MCP005"
    ]
    assert check_shell_wrapper(ServerConfig(name="r", command="node", args=["server.js"])) == []


# --- loader -----------------------------------------------------------------


def test_parse_config_accepts_vscode_servers_key():
    servers = parse_config({"servers": {"a": {"command": "node", "args": ["x.js"]}}})
    assert servers[0].name == "a" and servers[0].args == ["x.js"]


@pytest.mark.parametrize(
    "bad", [[], {}, {"mcpServers": []}, {"mcpServers": {"a": "node"}}, {"mcpServers": {"a": {"args": "x"}}}]
)
def test_parse_config_rejects_bad_shapes(bad):
    with pytest.raises(LoadError):
        parse_config(bad)
