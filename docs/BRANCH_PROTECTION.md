# Branch Protection & Repo Security Recommendations

Apply to `main`. Replace `OWNER/REPO` with your repository.

## Recommended rules

| Setting | Value | Why |
|---|---|---|
| Require a pull request before merging | ✅, 1 approval (0 if solo lab, but still use PRs) | Review + CI gate |
| Dismiss stale approvals on new commits | ✅ | Prevents post-approval swaps |
| Require review from Code Owners | ✅ (`.github/CODEOWNERS`) | Security files get an owner |
| Require status checks to pass | ✅ `secret-scan`, `tests` | Blocks leaky or broken merges |
| Require branches to be up to date | ✅ | Tests the merge result |
| Require conversation resolution | ✅ | |
| Require signed commits | ✅ (recommended) | Authorship integrity |
| Require linear history | ✅ | Easier audit / revert |
| Restrict force-pushes and deletions | ✅ | Protects history (also keeps secret-purge deliberate) |
| Include administrators | ✅ | No silent bypass |

## GitHub-native secret protection

Enable in *Settings → Code security*: **Secret scanning**, **Push protection**,
**Private vulnerability reporting**, **Dependabot alerts/updates**.

```bash
gh api -X PATCH repos/OWNER/REPO \
  -f 'security_and_analysis[secret_scanning][status]=enabled' \
  -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
gh api -X PUT repos/OWNER/REPO/private-vulnerability-reporting
```

## Apply branch protection via CLI

```bash
gh api -X PUT repos/OWNER/REPO/branches/main/protection --input .github/branch-protection.json
```

## If a secret is ever pushed

1. **Revoke/rotate it first** (deleting the commit does not un-leak it).
2. Purge history (`git filter-repo --invert-paths --path <file>` or `--replace-text`), force-push with admin override, and ask GitHub Support to purge cached views if needed.
3. Add a regression pattern to `.gitleaks.toml` + a test in `tests/test_secret_scan.py`.
