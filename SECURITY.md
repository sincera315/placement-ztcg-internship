# Security Policy

This repository (`placement-ztcg-internship`) is an **isolated security lab**: tooling for secret
scanning, repo hygiene, and **synthetic** SIEM telemetry. It contains no production systems and no
real user data. We still treat vulnerabilities in the tooling seriously.

## Supported Versions

| Version / branch | Supported |
|------------------|-----------|
| `main` (latest)  | ✅ |
| Older tags / forks | ❌ |

## Scope

**In scope**

- `scripts/secret_scan.py`, `.gitleaks.toml`, `.githooks/*`: bypasses (patterns that should be caught but are not), ReDoS, or unsafe handling of scanned content.
- `siemgen/`: logic that leaks real data/secrets into output, path-traversal via `--out`, or non-determinism that breaks reproducibility guarantees.
- `.github/workflows/*`: privilege escalation, script injection, unpinned/untrusted actions, token over-permissioning.
- Accidentally committed credentials anywhere in the git history.

**Out of scope**

- The synthetic IPs, users, orders, and "attacks" in generated logs. They are fictitious (RFC 5737 ranges) by design.
- Findings that require physical access, social engineering of maintainers, or a compromised developer machine.
- Denial of service via unrealistic inputs (e.g. `--baseline-events 10**12`).
- Vulnerabilities in third-party tools (gitleaks, GitHub). Report those upstream.
- Automated-scanner output with no demonstrated impact.

## Reporting a Vulnerability

**Do not open a public issue or PR for a vulnerability.** Use either channel:

1. **Preferred:** GitHub **Private Vulnerability Reporting**: *Security → Report a vulnerability* on this repository.
2. **Email:** `security@REPLACE-ME.example` (maintainer: replace with a monitored mailbox before going public). Plain text; if you need encryption, ask for a key in a first message that contains no details.

Please include: affected file/commit, reproduction steps or PoC, impact, and any suggested fix.

If you find a **live secret** (token, key, password), report it privately and **do not use it**. We will
revoke and rotate first, then purge history if needed.

## Response SLA

| Stage | Target |
|-------|--------|
| Acknowledge receipt | within **2 business days** |
| Triage and severity (CVSS v3.1) | within **5 business days** |
| Fix or mitigation: Critical / High | within **14 days** |
| Fix or mitigation: Medium | within **30 days** |
| Fix or mitigation: Low | within **90 days** or next release |
| Leaked credential revocation | within **24 hours** of confirmation |

We will keep you updated at least every 7 days until resolution.

## Coordinated Disclosure

- We follow a **90-day disclosure window** from the initial report, shortened by mutual agreement once a fix ships, or extended if a fix is actively in progress.
- We will credit you in the advisory/release notes unless you prefer anonymity.
- Please give us a reasonable chance to fix before public disclosure and avoid accessing or modifying data that is not yours.

## Safe Harbor

Good-faith research that stays within the scope above, avoids privacy violations and service disruption,
and follows this policy will not be pursued legally by the maintainers. This does not extend to third-party
systems or GitHub infrastructure; follow their policies as well.

## Hardening in This Repo (for reviewers)

- Pre-commit/pre-push hooks: `.githooks/` (built-in scanner + gitleaks)
- CI secret scan on every push/PR: `.github/workflows/ci.yml`
- Recommended branch protection and GitHub-side push protection: [`docs/BRANCH_PROTECTION.md`](docs/BRANCH_PROTECTION.md)
