PY ?= python3
.PHONY: test generate scan hooks verify-hook
test:
	$(PY) -m unittest discover -s tests -v
generate:
	$(PY) -m siemgen.generate --out out/events.jsonl
scan:
	$(PY) scripts/secret_scan.py $$(git ls-files)
	@command -v gitleaks >/dev/null && gitleaks git --redact --no-banner -c .gitleaks.toml . || echo "gitleaks not installed (CI runs it)"
hooks:
	git config core.hooksPath .githooks
