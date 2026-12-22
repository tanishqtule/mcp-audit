# Security

## Reporting a problem

Please use GitHub's **private vulnerability reporting** for this repository (Security tab → "Report a vulnerability") rather than a public issue. This is a student project maintained in spare time, so there's no guaranteed response time.

## What's in place

- CI runs ruff's security rules (flake8-bandit) and `pip-audit` on the installed dependencies.
- Config files are only read, never executed. Files over 10 MB are refused.
- Secrets found in configs are masked in every report (first 4 characters and the length only).
- Rules that look for hidden text match invisible characters written as escapes in the source, so the source itself contains none (no "Trojan Source" characters).

Dependabot checks for updates to dependencies and GitHub Actions every week.
