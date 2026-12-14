import json
import os
import subprocess
import sys
import tempfile
import unittest

from src.preflight import (
    check_sections,
    decide,
    evaluate,
    pass_hash,
    scan_payload,
)


class TestPreflight(unittest.TestCase):
    def setUp(self):
        self.maxDiff = None
        self.sample_draft = """# Goal
Description

## Read-Only Steps
- step

## Exec Steps
- step

## Boundaries
- none

## Evidence
- logs
"""

    def test_check_sections_all_present(self):
        missing = check_sections(self.sample_draft)
        self.assertEqual(missing, [])

    def test_check_sections_missing(self):
        draft = "# Goal\n"
        missing = check_sections(draft)
        self.assertCountEqual(missing, ["readonly_steps", "exec_steps", "boundaries", "evidence"])

    def test_scan_payload_real_hostname_excludes_example(self):
        txt = "Connect to myserver.com and example.com, also test.local"
        hits = scan_payload(txt)
        self.assertEqual(hits["real_hostname"], ["myserver.com"])

    def test_scan_payload_prod_path(self):
        txt = "/etc/passwd /home/example/file /tmp/notprod"
        hits = scan_payload(txt)
        self.assertCountEqual(hits["prod_path"], ["/etc/passwd", "/home/example/file"])

    def test_scan_payload_credential_var(self):
        txt = "AWS_SECRET DB_PASSWORD X_API_KEY NOT_MATCH"
        hits = scan_payload(txt)
        self.assertCountEqual(
            hits["credential_var"], ["AWS_SECRET", "DB_PASSWORD", "X_API_KEY"]
        )

    def test_scan_payload_live_channel(self):
        txt = "ssh user@host\ncurl http://example.com\nrsync -avz . /dest"
        hits = scan_payload(txt)
        self.assertCountEqual(
            hits["live_channel"], ["http://example.com", "rsync", "ssh"]
        )

    def test_decide_missing_sections(self):
        decision = decide(["goal"], {"real_hostname": [], "prod_path": []})
        self.assertEqual(decision["verdict"], "fail_sections")

    def test_decide_split_rule(self):
        hits = {
            "real_hostname": ["host.com"],
            "prod_path": ["/etc/passwd"],
            "credential_var": ["TOKEN"],
            "live_channel": [],
        }
        decision = decide([], hits)
        self.assertEqual(decision["verdict"], "fail_split")

    def test_decide_pass(self):
        hits = {
            "real_hostname": [],
            "prod_path": ["/etc/passwd"],
            "credential_var": ["TOKEN"],
            "live_channel": [],
        }
        decision = decide([], hits)
        self.assertEqual(decision["verdict"], "pass")

    def test_pass_hash_stable(self):
        h1 = pass_hash("same text")
        h2 = pass_hash("same text")
        h3 = pass_hash("different")
        self.assertEqual(h1, h2)
        self.assertNotEqual(h1, h3)

    def test_evaluate_pass(self):
        payload = "ssh\n/home/user/file"
        result = evaluate(self.sample_draft, payload)
        self.assertEqual(result["verdict"], "pass")
        self.assertIsNotNone(result["hash"])

    def test_evaluate_fail_sections(self):
        result = evaluate("no sections", "")
        self.assertEqual(result["verdict"], "fail_sections")
        self.assertIsNone(result["hash"])

    def _run_cli(self, draft_content, payload_content=""):
        with tempfile.TemporaryDirectory() as td:
            draft_path = os.path.join(td, "draft.md")
            with open(draft_path, "w", encoding="utf-8") as f:
                f.write(draft_content)
            args = [sys.executable, "-m", "src.cli", "--draft", draft_path]
            if payload_content:
                payload_path = os.path.join(td, "payload.txt")
                with open(payload_path, "w", encoding="utf-8") as f:
                    f.write(payload_content)
                args.extend(["--payload", payload_path])
            proc = subprocess.run(
                args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
            )
            return proc

    def test_cli_pass(self):
        proc = self._run_cli(self.sample_draft, "ssh")
        self.assertEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)
        self.assertEqual(out["verdict"], "pass")

    def test_cli_fail(self):
        proc = self._run_cli("no sections")
        self.assertNotEqual(proc.returncode, 0)
        out = json.loads(proc.stdout)
        self.assertEqual(out["verdict"], "fail_sections")


if __name__ == "__main__":
    unittest.main()
