# placement-ztcg-internship: Security Lab

Isolated security lab: **secret-scanning guardrails**, a **vulnerability disclosure policy**, and a
**deterministic synthetic auth/API SIEM log generator**. Python 3.9+ stdlib only. No real data.

| Area | Files |
|---|---|
| Repo hygiene | `.gitignore`, `.env.example` |
| Secret scanning | `.gitleaks.toml`, `scripts/secret_scan.py`, `.githooks/`, `.pre-commit-config.yaml`, `.github/workflows/ci.yml` |
| Governance | [`SECURITY.md`](SECURITY.md), [`docs/BRANCH_PROTECTION.md`](docs/BRANCH_PROTECTION.md), `.github/CODEOWNERS`, `.github/branch-protection.json` |
| Telemetry | `siemgen/generate.py`, `tests/` |

## Quick start (reproducible)

```bash
git clone https://github.com/<you>/placement-ztcg-internship.git && cd placement-ztcg-internship
make hooks                 # git config core.hooksPath .githooks  (one-time per clone)
make test                  # 16 unit tests
make generate              # writes out/events.jsonl (git-ignored)
```

## 1. Secret scanning: how a leak is blocked

Defence in depth, three layers:

1. **Pre-commit hook** (`.githooks/pre-commit`): runs `scripts/secret_scan.py --staged` (no dependencies) and then `gitleaks` if installed.
2. **Pre-push hook**: rescans the tree and history, so `git commit --no-verify` is still caught.
3. **CI** (`secret-scan` job): gitleaks over full history; make it a *required* check (see [branch protection](docs/BRANCH_PROTECTION.md)).

What is blocked: `.env` / `.env.*` files (but **not** `.env.example`), `*.pem *.key *.p12 *.pfx id_rsa …`,
PEM/OpenSSH/PGP private-key headers, `Bearer <20+ char token>`, AWS/GitHub/Slack tokens, JWTs, and
`password = "…"`-style assignments. `.gitignore` stops most of these from being staged at all.
Reviewed false positive? Add an inline `gitleaks:allow` comment.

Try it yourself (fake values are built at runtime so this repo never contains one):

```bash
echo 'DB_PASSWORD=hunter2hunter2hunter2' > .env && git add -f .env && git commit -m x   # BLOCKED
python3 -c "print('Authorization: Bearer ' + 'Zm9vYmFyYmF6cXV4MTIzNDU2Nzg5')" > t.txt && git add t.txt && git commit -m x   # BLOCKED
git reset -q && rm -f .env t.txt
make scan                  # scan every tracked file + history (gitleaks if installed)
```

Install gitleaks (optional, recommended): https://github.com/gitleaks/gitleaks#installing

## 2. Synthetic telemetry

```bash
python3 -m siemgen.generate --out out/events.jsonl            # defaults: seed 1337, 1 day, ~4.3k events
python3 -m siemgen.generate --seed 7 --days 3 --baseline-events 20000 --campaigns 5 --out out/big.jsonl
python3 -m siemgen.generate --no-labels | head                 # unlabeled, for detection exercises
```

Deterministic: same flags => byte-identical output (no wall clock, no OS entropy). Verify:

```bash
python3 -m siemgen.generate 2>/dev/null | sha256sum
# default output sha256 (Python 3.12): 78713e0f791ebb01b488cbbbb44f2b0478e62df6b287467ee05378a347b40e17
```

| `scenario` | What it looks like | Detection idea |
|---|---|---|
| `baseline` | Diurnal business-hours sessions: login (4% typo/MFA fail then retry), then GET/POST on **own** orders/profile; rare 404/500 | normal reference |
| `brute_force` | One IP, one account, 0.2–1.4 s apart; 15× 401 `bad_password`, then 423 `account_locked` | >N failures / IP / account / min |
| `password_spray` | One IP, 25–35 accounts + `unknown_user` names, 15–75 s apart, maybe one success | many users / IP, low per-account count |
| `idor_probe` | Valid login, then sequential `GET /api/v1/orders/{id}`; 403 on others' IDs, ~12% leak as 200, 404 past range | many distinct IDs, `resource_owner != user` |

Schema (JSON Lines): `event_id, timestamp (UTC ms), event_type (auth.login|api.request), user, src_ip, user_agent, method, path, status, outcome, latency_ms, bytes, scenario, [failure_reason], [resource_owner]`.
All IPs are RFC 5737 documentation ranges; no credentials or tokens are ever logged.

## 3. Governance

See [`SECURITY.md`](SECURITY.md) (scope, 2-business-day ack SLA, 90-day coordinated disclosure, safe harbor)
and [`docs/BRANCH_PROTECTION.md`](docs/BRANCH_PROTECTION.md) (rules + `gh api` commands).
Before publishing: replace the placeholder mailbox in `SECURITY.md` and the username in `CODEOWNERS`.
