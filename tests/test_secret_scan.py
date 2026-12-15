import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from scripts import secret_scan as ss  # noqa: E402

# Fake secrets are assembled at runtime so this file itself never contains one.
PEM = "-----" + "BEGIN RSA PRIVATE " + "KEY-----"
BEARER = "Authorization: Bearer " + "a1B2c3D4e5F6g7H8i9J0kLmN"
AWS = "AKIA" + "ABCDEFGHIJKLMNOP"


class ScanTests(unittest.TestCase):
    def test_pem_detected(self):
        self.assertEqual(ss.scan_text(PEM)[0][1], "pem-private-key")

    def test_bearer_detected(self):
        self.assertEqual(ss.scan_text(BEARER)[0][1], "bearer-token")

    def test_aws_detected(self):
        self.assertTrue(ss.scan_text(f"key={AWS}"))

    def test_placeholder_bearer_ok(self):
        self.assertEqual(ss.scan_text("Authorization: Bearer <token>"), [])

    def test_inline_allow(self):
        self.assertEqual(ss.scan_text(BEARER + "  # gitleaks:allow"), [])

    def test_filenames(self):
        for bad in (".env", "app/.env.production", "certs/server.pem", "id_rsa", "k/x.p12"):
            self.assertTrue(ss.scan_path_name(bad), bad)
        for ok in (".env.example", "cfg/.env.sample", "README.md", "environment.py"):
            self.assertEqual(ss.scan_path_name(ok), [], ok)

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            clean = os.path.join(d, "ok.txt")
            dirty = os.path.join(d, "leak.txt")
            with open(clean, "w") as f:
                f.write("hello\n")
            with open(dirty, "w") as f:
                f.write(BEARER + "\n")
            self.assertEqual(ss.main([clean]), 0)
            self.assertEqual(ss.main([dirty]), 1)


if __name__ == "__main__":
    unittest.main()
