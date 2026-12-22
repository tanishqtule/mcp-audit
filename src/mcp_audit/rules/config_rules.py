"""Checks that look at how a server is *launched* (client config file).

Rule IDs MCP0xx belong here.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlparse

from ..models import Finding, ServerConfig, Severity

# Well-known token formats. Each pattern is specific enough that a match
# is almost certainly a real credential, so these are reported as HIGH.
KNOWN_SECRET_PATTERNS = {
    "GitHub token": re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    "OpenAI/Anthropic-style key": re.compile(r"\bsk-(ant-)?[A-Za-z0-9_\-]{20,}\b"),
    "AWS access key ID": re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
    "Slack token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "Google API key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "Stripe live key": re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{20,}\b"),
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}

# Variable names that usually hold a secret.
SECRET_NAME_HINT = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API[_-]?KEY|ACCESS[_-]?KEY|PRIVATE[_-]?KEY|CREDENTIAL)", re.I
)

# Values like "${env:GITHUB_TOKEN}", "$GITHUB_TOKEN" or "<your-token>" are references or
# placeholders, not secrets.
PLACEHOLDER = re.compile(r"^\s*(\$\{?[^}]+\}?|<[^>]+>|your[_\- ].*|x{4,}|\*{3,}|changeme|todo)\s*$", re.I)

SHELLS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}  # noqa: S104 (a list of hosts to recognise, not a bind)


def shannon_entropy(text: str) -> float:
    """Bits per character. Random 32-char tokens score ~4.5+, English words ~3."""
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def _looks_like_secret(name: str, value: str) -> str | None:
    """Return a short reason if value looks like a hard-coded secret, else None."""
    for label, pattern in KNOWN_SECRET_PATTERNS.items():
        if pattern.search(value):
            return label
    if PLACEHOLDER.match(value) or len(value) < 16:
        return None
    if SECRET_NAME_HINT.search(name) and shannon_entropy(value) >= 3.5:
        return "high-entropy value in a secret-named variable"
    return None


def _mask(value: str) -> str:
    return value[:4] + "…" + f"({len(value)} chars)" if len(value) > 8 else "****"


def check_plaintext_secrets(server: ServerConfig) -> list[Finding]:
    findings = []
    places = [(f"env.{k}", k, v) for k, v in server.env.items()]
    places += [(f"headers.{k}", k, v) for k, v in server.headers.items()]
    # In args the "name" is the flag before the value: ["--api-key", "abc"] or "--api-key=abc".
    for i, arg in enumerate(server.args):
        if arg.startswith("-") and "=" in arg:
            flag, _, value = arg.partition("=")
            places.append((f"args[{i}]", flag, value))
            continue
        prev = server.args[i - 1] if i > 0 else ""
        flag = prev if prev.startswith("-") else ""
        places.append((f"args[{i}]", flag, arg))

    for where, name, value in places:
        reason = _looks_like_secret(name, value)
        if reason:
            findings.append(
                Finding(
                    rule_id="MCP001",
                    severity=Severity.HIGH,
                    title="Secret stored in plain text",
                    location=f"mcpServers.{server.name}.{where}",
                    detail=f"{reason}: {_mask(value)}",
                    fix="Move the value to your OS keychain or an env var set outside this file, "
                    "and reference it (e.g. ${env:NAME}). Rotate the key if this file was ever shared.",
                )
            )
    return findings


def check_insecure_transport(server: ServerConfig) -> list[Finding]:
    if not server.url:
        return []
    parsed = urlparse(server.url)
    if parsed.scheme == "http" and (parsed.hostname or "") not in LOCAL_HOSTS:
        return [
            Finding(
                rule_id="MCP002",
                severity=Severity.HIGH,
                title="Remote server over unencrypted HTTP",
                location=f"mcpServers.{server.name}.url",
                detail=f"{server.url} sends tool calls and any auth headers in clear text.",
                fix="Use https://. Plain http is only acceptable for localhost.",
            )
        ]
    return []


def _npm_spec_pinned(spec: str) -> bool:
    # "@scope/pkg@1.2.3" or "pkg@1.2.3". A bare "@scope/pkg" is not pinned.
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    version = body.rsplit("@", 1)[1]
    return bool(version) and version not in {"latest", "next"}


def check_unpinned_package(server: ServerConfig) -> list[Finding]:
    cmd = server.command.rsplit("/", 1)[-1].lower()
    args = server.args
    package, pinned = None, True

    if cmd in {"npx", "bunx", "pnpx"}:
        positional = [a for a in args if not a.startswith("-")]
        if positional:
            package = positional[0]
            pinned = _npm_spec_pinned(package)
    elif cmd in {"uvx", "pipx"}:
        positional = [a for a in args if not a.startswith("-") and a != "run"]
        if positional:
            package = positional[0]
            pinned = "==" in package or "@" in package
    elif cmd in {"docker", "podman"} and "run" in args:
        # The image is the first positional argument after "run" and its flags.
        # Flags that take a value (-e X, -v X, --name X) are skipped together with it.
        takes_value = {"-e", "--env", "-v", "--volume", "--name", "-p", "--publish", "--network", "-w", "--workdir"}
        i, rest = args.index("run") + 1, None
        while i < len(args):
            a = args[i]
            if a in takes_value:
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            rest = a
            break
        if rest:
            package = rest
            image_name = rest.rsplit("/", 1)[-1]
            pinned = "@sha256:" in rest or (":" in image_name and not image_name.endswith(":latest"))

    if package and not pinned:
        return [
            Finding(
                rule_id="MCP003",
                severity=Severity.MEDIUM,
                title="Server package is not pinned to a version",
                location=f"mcpServers.{server.name}.args",
                detail=f"'{package}' will run whatever version is newest at launch time. "
                "A compromised or hijacked release would run on your machine automatically.",
                fix="Pin an exact version (npm: pkg@1.2.3, uvx: pkg==1.2.3, docker: image@sha256:…).",
            )
        ]
    return []


# Filesystem root, a whole drive, or a whole home folder (/home/me, /Users/me, C:\Users\me).
BROAD_PATHS = re.compile(
    r"^(/|~/?|\$HOME/?|%USERPROFILE%\\?|[A-Za-z]:\\?"
    r"|/home(/[^/]+)?/?|/Users(/[^/]+)?/?|[A-Za-z]:\\Users(\\[^\\]+)?\\?)$"
)


def check_broad_filesystem(server: ServerConfig) -> list[Finding]:
    is_fs = "filesystem" in server.name.lower() or any("server-filesystem" in a for a in server.args)
    if not is_fs:
        return []
    broad = [a for a in server.args if BROAD_PATHS.match(a)]
    if not broad:
        return []
    return [
        Finding(
            rule_id="MCP004",
            severity=Severity.HIGH,
            title="Filesystem server can read your whole disk or home folder",
            location=f"mcpServers.{server.name}.args",
            detail=f"Allowed roots: {', '.join(broad)}. This includes SSH keys, browser profiles and .env files.",
            fix="List only the project folders the assistant actually needs.",
        )
    ]


def check_shell_wrapper(server: ServerConfig) -> list[Finding]:
    cmd = server.command.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if cmd in SHELLS and any(a in {"-c", "/c", "-Command", "-command"} for a in server.args):
        return [
            Finding(
                rule_id="MCP005",
                severity=Severity.MEDIUM,
                title="Server is launched through a shell command string",
                location=f"mcpServers.{server.name}.command",
                detail="A shell string is harder to review and lets one edit to this file run any command.",
                fix="Call the server binary directly with an args list.",
            )
        ]
    return []


CONFIG_RULES = [
    check_plaintext_secrets,
    check_insecure_transport,
    check_unpinned_package,
    check_broad_filesystem,
    check_shell_wrapper,
]


def run_config_rules(servers: list[ServerConfig]) -> list[Finding]:
    findings = []
    for server in servers:
        for rule in CONFIG_RULES:
            findings.extend(rule(server))
    return findings
