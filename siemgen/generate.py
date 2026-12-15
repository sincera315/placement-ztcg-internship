#!/usr/bin/env python3
"""Deterministic synthetic auth/API security log generator (JSON Lines).

Same (--seed, --start, --baseline-events, --campaigns) => byte-identical output.
No wall-clock or OS entropy is used. All IPs come from RFC 5737 documentation
ranges and all identities are fictitious, so output is safe to share.

Scenarios (ground-truth label in the `scenario` field; drop with --no-labels):
  baseline       diurnal business-hours sessions: login, then own-resource API calls
  brute_force    one IP hammering one account: 401s then 423 lockout
  password_spray one IP, one password, many accounts, low-and-slow
  idor_probe     authenticated user enumerating sequential /orders/{id} IDs
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import sys
from datetime import datetime, timedelta, timezone

DEFAULT_SEED = 1337
DEFAULT_START = "2026-01-05T00:00:00Z"  # fixed: never "now"

N_USERS = 40
ORDERS_PER_USER = 5
ORDER_BASE = 7000
USERS = [f"user{n:03d}" for n in range(1, N_USERS + 1)]
USER_ID = {u: 1000 + i for i, u in enumerate(USERS)}
ORDER_OWNER = {ORDER_BASE + i * ORDERS_PER_USER + k: u
               for i, u in enumerate(USERS) for k in range(ORDERS_PER_USER)}
MAX_ORDER = max(ORDER_OWNER)

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
]
TOOL_UAS = ["python-requests/2.31.0", "curl/8.4.0", "Go-http-client/1.1", "sqlmap/1.7"]
# Diurnal weights for hours 0..23 (business hours dominate)
HOUR_W = [1, 1, 1, 1, 1, 2, 4, 8, 14, 18, 18, 16, 12, 15, 18, 17, 14, 9, 6, 4, 3, 2, 1, 1]


def _ip(rng, block):
    return f"{block}.{rng.randint(2, 250)}"


class Gen:
    def __init__(self, seed, start, baseline_events, campaigns, days=1):
        self.rng = random.Random(seed)
        self.seed = seed
        self.start = start
        self.days = days
        self.baseline_events = baseline_events
        self.campaigns = campaigns
        self.events = []
        self.home_ip = {u: _ip(self.rng, self.rng.choice(["198.51.100", "203.0.113"])) for u in USERS}
        self.user_ua = {u: self.rng.choice(BROWSER_UAS) for u in USERS}

    # ---------- primitives ----------
    def emit(self, t, etype, user, ip, ua, method, path, status, outcome, scenario, **extra):
        e = {
            "timestamp": t, "event_type": etype, "user": user, "src_ip": ip,
            "user_agent": ua, "method": method, "path": path, "status": status,
            "outcome": outcome,
            "latency_ms": extra.pop("latency_ms", self.rng.randint(8, 90)),
            "bytes": extra.pop("bytes", self.rng.randint(200, 6000)),
            "scenario": scenario,
        }
        e.update({k: v for k, v in extra.items() if v is not None})
        self.events.append(e)

    def login(self, t, user, ip, ua, ok, scenario, reason=None, status=None):
        status = status or (200 if ok else 401)
        self.emit(t, "auth.login", user, ip, ua, "POST", "/api/v1/auth/login", status,
                  "success" if ok else "failure", scenario,
                  failure_reason=None if ok else reason,
                  latency_ms=self.rng.randint(60, 250) if ok else self.rng.randint(90, 400))

    def api(self, t, user, ip, ua, method, path, status, scenario, owner=None, **kw):
        outcome = "success" if status < 400 else ("denied" if status in (401, 403) else "error")
        self.emit(t, "api.request", user, ip, ua, method, path, status, outcome, scenario,
                  resource_owner=owner, **kw)

    # ---------- scenarios ----------
    def baseline(self):
        rng = self.rng
        t0 = self.start
        made = 0
        while made < self.baseline_events:
            day = rng.randrange(self.days)
            hour = rng.choices(range(24), HOUR_W)[0]
            t = t0 + timedelta(days=day, hours=hour, seconds=rng.uniform(0, 3599.999))
            u = rng.choice(USERS)
            ip, ua = self.home_ip[u], self.user_ua[u]
            before = len(self.events)
            if rng.random() < 0.04:  # fat-finger, then retry
                self.login(t, u, ip, ua, False, "baseline", rng.choice(["bad_password", "bad_password", "mfa_failed"]))
                t += timedelta(seconds=rng.uniform(4, 25))
            self.login(t, u, ip, ua, True, "baseline")
            for _ in range(rng.randint(1, 6)):
                t += timedelta(seconds=rng.uniform(1, 120))
                own = [o for o, ow in ORDER_OWNER.items() if ow == u]
                r = rng.random()
                if r < 0.50:
                    oid = rng.choice(own)
                    st = 404 if rng.random() < 0.02 else 200
                    self.api(t, u, ip, ua, "GET", f"/api/v1/orders/{oid}", st, "baseline", owner=u)
                elif r < 0.72:
                    self.api(t, u, ip, ua, "GET", "/api/v1/orders", 200, "baseline", owner=u)
                elif r < 0.88:
                    self.api(t, u, ip, ua, "GET", "/api/v1/profile", 200, "baseline", owner=u)
                elif r < 0.95:
                    self.api(t, u, ip, ua, "POST", "/api/v1/orders", 201, "baseline", owner=u)
                else:
                    st = 500 if rng.random() < 0.1 else 200
                    self.api(t, u, ip, ua, "PUT", "/api/v1/profile", st, "baseline", owner=u)
            made += len(self.events) - before

    def _when(self):
        # attacks cluster off-hours/evenings but at deterministic random offsets
        return self.start + timedelta(days=self.rng.randrange(self.days),
                                      seconds=self.rng.uniform(3600 * 1, 3600 * 22))

    def brute_force(self):
        rng = self.rng
        ip, ua = _ip(rng, "192.0.2"), rng.choice(TOOL_UAS)
        target = rng.choice(USERS)
        t = self._when()
        for i in range(rng.randint(45, 80)):
            t += timedelta(seconds=rng.uniform(0.2, 1.4))
            if i < 15:
                self.login(t, target, ip, ua, False, "brute_force", "bad_password")
            else:  # account lockout kicks in; attacker keeps hammering
                self.login(t, target, ip, ua, False, "brute_force", "account_locked", status=423)

    def password_spray(self):
        rng = self.rng
        ip, ua = _ip(rng, "192.0.2"), rng.choice(TOOL_UAS[:3])
        victims = rng.sample(USERS, rng.randint(25, 35))
        victims += [f"admin{n}" for n in range(rng.randint(1, 3))] + ["svc-backup", "jsmith"]
        rng.shuffle(victims)
        t = self._when()
        hit = rng.randrange(len(victims) // 2, len(victims)) if rng.random() < 0.7 else None
        for i, v in enumerate(victims):
            t += timedelta(seconds=rng.uniform(15, 75))  # low-and-slow, evades per-account lockout
            if i == hit and v in USER_ID:
                self.login(t, v, ip, ua, True, "password_spray")
            else:
                reason = "bad_password" if v in USER_ID else "unknown_user"
                self.login(t, v, ip, ua, False, "password_spray", reason)

    def idor_probe(self):
        rng = self.rng
        attacker = rng.choice(USERS)
        ip, ua = _ip(rng, "192.0.2"), rng.choice(TOOL_UAS)
        t = self._when()
        self.login(t, attacker, ip, ua, True, "idor_probe")
        start = rng.randint(ORDER_BASE - 5, MAX_ORDER - 60)
        for oid in range(start, start + rng.randint(40, 90)):  # sequential enumeration
            t += timedelta(seconds=rng.uniform(0.15, 0.9))
            owner = ORDER_OWNER.get(oid)
            if owner is None:
                st = 404
            elif owner == attacker:
                st = 200
            else:
                st = 200 if rng.random() < 0.12 else 403  # 12% = broken access control leak
            self.api(t, attacker, ip, ua, "GET", f"/api/v1/orders/{oid}", st, "idor_probe", owner=owner)

    # ---------- run ----------
    def run(self, labels=True):
        self.baseline()
        for _ in range(self.campaigns):
            self.brute_force()
            self.password_spray()
            self.idor_probe()
        self.events.sort(key=lambda e: e["timestamp"])
        out = []
        for i, e in enumerate(self.events):
            e = dict(e)
            e["timestamp"] = e["timestamp"].astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + \
                f"{e['timestamp'].microsecond // 1000:03d}Z"
            e = {"event_id": "evt-" + hashlib.sha1(f"{self.seed}:{i}".encode()).hexdigest()[:12], **e}
            if not labels:
                e.pop("scenario")
            out.append(e)
        return out


def parse_start(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def generate(seed=DEFAULT_SEED, start=DEFAULT_START, baseline_events=4000, campaigns=2, days=1, labels=True):
    return Gen(seed, parse_start(start), baseline_events, campaigns, days).run(labels)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Deterministic synthetic auth/API security log generator")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--start", default=DEFAULT_START, help="UTC start, e.g. 2026-01-05T00:00:00Z")
    ap.add_argument("--baseline-events", type=int, default=4000)
    ap.add_argument("--campaigns", type=int, default=2, help="attack campaigns per type")
    ap.add_argument("--days", type=int, default=1)
    ap.add_argument("--no-labels", action="store_true", help="omit ground-truth `scenario` field")
    ap.add_argument("--out", default="-", help="output path (default stdout)")
    a = ap.parse_args(argv)
    evs = generate(a.seed, a.start, a.baseline_events, a.campaigns, a.days, not a.no_labels)
    data = "".join(json.dumps(e, separators=(",", ":"), sort_keys=False) + "\n" for e in evs)
    if a.out == "-":
        sys.stdout.write(data)
    else:
        import os
        os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
        with open(a.out, "w", encoding="utf-8", newline="\n") as f:
            f.write(data)
    counts = {}
    for e in evs:
        counts[e.get("scenario", "?")] = counts.get(e.get("scenario", "?"), 0) + 1
    print(f"events={len(evs)} sha256={hashlib.sha256(data.encode()).hexdigest()} {counts}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
