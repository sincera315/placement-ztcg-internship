#!/usr/bin/env python3
"""Dependency-free secret scanner (defence in depth beside gitleaks).

Usage:
    python scripts/secret_scan.py --staged        # scan the git index (pre-commit)
    python scripts/secret_scan.py PATH [PATH...]  # scan files/dirs
Exit code 1 if anything is found. Matches are redacted in output.
Suppress a reviewed false positive with an inline `gitleaks:allow` comment.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath

CONTENT_RULES = {
    "pem-private-key": re.compile(
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
    ),
    "bearer-token": re.compile(r"(?i)\bbearer\s+[a-z0-9\-._~+/]{20,}=*"),
    "aws-access-key-id": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github-token": re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    "slack-token": re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    "generic-secret-assignment": re.compile(
        r"""(?i)\b(?:password|passwd|secret|api[_-]?key|token)\b["']?\s*[:=]\s*["'][A-Za-z0-9/+=_\-]{16,}["']"""
    ),
}

ENV_OK = re.compile(r"(^|/)\.env\.(example|sample|template)$")
ENV_BAD = re.compile(r"(^|/)\.env(\.[^/]+)?$")
KEYFILE_BAD = re.compile(
    r"(?i)(^|/)(id_(rsa|dsa|ecdsa|ed25519)|[^/]+\.(pem|key|p12|pfx|jks|keystore|ppk|kdbx))$"
)
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}
ALLOW_MARK = "gitleaks:allow"


def scan_path_name(name: str) -> list[str]:
    name = PurePosixPath(name.replace("\\", "/")).as_posix()
    if ENV_OK.search(name):
        return []
    if ENV_BAD.search(name):
        return ["dotenv-file"]
    if KEYFILE_BAD.search(name):
        return ["key-container-file"]
    return []


def scan_text(text: str) -> list[tuple[int, str, str]]:
    out = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if ALLOW_MARK in line:
            continue
        for rule, rx in CONTENT_RULES.items():
            m = rx.search(line)
            if m:
                s = m.group(0)
                out.append((lineno, rule, s[:6] + "…[REDACTED]"))
    return out


def staged_files() -> list[str]:
    r = subprocess.run(
        ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
        capture_output=True, check=True,
    )
    return [p for p in r.stdout.decode().split("\0") if p]


def staged_blob(path: str) -> bytes:
    return subprocess.run(["git", "show", f":{path}"], capture_output=True, check=True).stdout


def iter_paths(paths: list[str]):
    for p in paths:
        pp = Path(p)
        if pp.is_dir():
            for f in sorted(pp.rglob("*")):
                if f.is_file() and not (set(f.parts) & SKIP_DIRS):
                    yield f.as_posix(), f.read_bytes()
        elif pp.is_file():
            yield pp.as_posix(), pp.read_bytes()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--staged", action="store_true")
    ap.add_argument("paths", nargs="*")
    a = ap.parse_args(argv)

    if a.staged:
        items = ((p, staged_blob(p)) for p in staged_files())
    else:
        items = iter_paths(a.paths or ["."])

    findings = 0
    for name, blob in items:
        for rule in scan_path_name(name):
            print(f"[BLOCK] {name}: {rule}")
            findings += 1
        if b"\0" in blob[:4096]:
            continue
        for lineno, rule, red in scan_text(blob.decode("utf-8", "replace")):
            print(f"[BLOCK] {name}:{lineno}: {rule} ({red})")
            findings += 1
    if findings:
        print(f"\n{findings} potential secret(s) found. Commit/push blocked.", file=sys.stderr)
        return 1
    print("secret_scan: clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
