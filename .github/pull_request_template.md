## What & why

## How I verified
```bash
make test
make scan
```

## Checklist
- [ ] No secrets, `.env`, keys, or real tokens (hooks enabled: `make hooks`)
- [ ] Synthetic data only; IPs from RFC 5737 ranges
- [ ] Docs updated (README / SECURITY.md) if behavior changed
