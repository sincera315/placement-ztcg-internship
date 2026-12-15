import collections
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from siemgen.generate import generate  # noqa: E402
from scripts import secret_scan  # noqa: E402


def by(evs, s):
    return [e for e in evs if e["scenario"] == s]


class GeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.evs = generate()

    def test_deterministic_same_seed(self):
        self.assertEqual(self.evs, generate())

    def test_different_seed_differs(self):
        self.assertNotEqual(self.evs, generate(seed=2))

    def test_sorted_and_unique_ids(self):
        ts = [e["timestamp"] for e in self.evs]
        self.assertEqual(ts, sorted(ts))
        ids = [e["event_id"] for e in self.evs]
        self.assertEqual(len(ids), len(set(ids)))

    def test_baseline_is_mostly_healthy(self):
        b = by(self.evs, "baseline")
        logins = [e for e in b if e["event_type"] == "auth.login"]
        fail = sum(e["outcome"] == "failure" for e in logins) / len(logins)
        self.assertLess(fail, 0.08)
        self.assertGreater(fail, 0.0)  # realistic typo noise exists
        # business-hours skew
        hrs = collections.Counter(int(e["timestamp"][11:13]) for e in b)
        self.assertGreater(sum(hrs[h] for h in range(8, 18)), 0.5 * len(b))
        # users only touch their own objects at baseline
        for e in b:
            if e.get("resource_owner"):
                self.assertEqual(e["resource_owner"], e["user"])

    def test_brute_force_signature(self):
        bf = by(self.evs, "brute_force")
        self.assertTrue(bf)
        self.assertEqual(len({e["src_ip"] for e in bf}), 2)  # 2 campaigns
        ips = collections.Counter(e["src_ip"] for e in bf)
        self.assertTrue(all(n >= 45 for n in ips.values()))
        self.assertTrue(all(e["outcome"] == "failure" for e in bf))
        self.assertTrue(any(e["status"] == 423 for e in bf))

    def test_spray_signature(self):
        sp = by(self.evs, "password_spray")
        per_ip = collections.defaultdict(set)
        for e in sp:
            per_ip[e["src_ip"]].add(e["user"])
        self.assertTrue(all(len(u) >= 25 for u in per_ip.values()))
        self.assertTrue(any(e["failure_reason"] == "unknown_user" for e in sp if e["outcome"] == "failure"))

    def test_idor_signature(self):
        idor = [e for e in by(self.evs, "idor_probe") if e["event_type"] == "api.request"]
        users = {e["user"] for e in idor}
        for u in users:
            ids = [int(e["path"].rsplit("/", 1)[1]) for e in idor if e["user"] == u]
            self.assertGreaterEqual(len(ids), 40)
            self.assertEqual(ids, sorted(ids))
            self.assertEqual(ids, list(range(ids[0], ids[0] + len(ids))))  # sequential
        denied = sum(e["status"] == 403 for e in idor)
        self.assertGreater(denied, 0.5 * len(idor))
        self.assertTrue(any(e["status"] == 200 and e["resource_owner"] != e["user"] for e in idor))

    def test_no_labels_flag(self):
        self.assertNotIn("scenario", generate(labels=False)[0])

    def test_output_is_secret_free_and_json(self):
        blob = "\n".join(json.dumps(e) for e in self.evs)
        self.assertEqual(secret_scan.scan_text(blob), [])
        self.assertTrue(all(e["src_ip"].split(".")[0] in ("198", "203", "192") for e in self.evs))


if __name__ == "__main__":
    unittest.main()
