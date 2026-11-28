"""Tests for the CLI and the human-readable report."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from cloudseeker.audit import audit_env
from cloudseeker.cli import main
from cloudseeker.config import example_env
from cloudseeker.report import render_text

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def run_cli(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = main(argv)
    return code, buf.getvalue()


class TestCli(unittest.TestCase):
    def test_version_flag(self):
        with self.assertRaises(SystemExit) as ctx:
            main(["--version"])
        self.assertEqual(ctx.exception.code, 0)

    def test_rules_lists_all(self):
        code, out = run_cli(["rules"])
        self.assertEqual(code, 0)
        for i in range(1, 17):
            self.assertIn(f"CS-{i:03d}", out)

    def test_simulate_insecure_fails_verdict(self):
        code, out = run_cli(["simulate"])
        self.assertEqual(code, 0)
        self.assertIn("FAIL", out)
        self.assertIn("CS-001", out)

    def test_simulate_secure_passes(self):
        code, out = run_cli(["simulate", "--secure"])
        self.assertEqual(code, 0)
        self.assertIn("PASS", out)
        self.assertIn("100/100", out)

    def test_simulate_json(self):
        code, out = run_cli(["simulate", "--secure", "--format", "json"])
        data = json.loads(out)
        self.assertEqual(data["score"], 100)
        self.assertEqual(data["source_kind"], "simulation")

    def test_audit_secure_example(self):
        code, out = run_cli(["audit", os.path.join(EXAMPLES, "secure-homelab.yaml")])
        self.assertEqual(code, 0)
        self.assertIn("grade A", out)

    def test_audit_insecure_example_exit_zero_without_fail_on(self):
        code, out = run_cli(["audit", os.path.join(EXAMPLES, "insecure-homelab.yaml")])
        self.assertEqual(code, 0)
        self.assertIn("grade F", out)

    def test_audit_fail_on_critical_exits_1(self):
        code, _ = run_cli(["audit", os.path.join(EXAMPLES, "insecure-homelab.yaml"),
                           "--fail-on", "critical"])
        self.assertEqual(code, 1)

    def test_audit_fail_on_passes_for_secure(self):
        code, _ = run_cli(["audit", os.path.join(EXAMPLES, "secure-homelab.yaml"),
                           "--fail-on", "critical"])
        self.assertEqual(code, 0)

    def test_audit_min_score(self):
        code, _ = run_cli(["audit", os.path.join(EXAMPLES, "insecure-homelab.yaml"),
                           "--min-score", "80"])
        self.assertEqual(code, 1)
        code, _ = run_cli(["audit", os.path.join(EXAMPLES, "secure-homelab.yaml"),
                           "--min-score", "80"])
        self.assertEqual(code, 0)

    def test_audit_json_output(self):
        code, out = run_cli(["audit", os.path.join(EXAMPLES, "secure-homelab.yaml"),
                             "--format", "json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["target"].endswith("secure-homelab.yaml"), True)
        self.assertEqual(len(data["findings"]), 16)

    def test_audit_plan_json(self):
        code, out = run_cli(["audit-plan", os.path.join(EXAMPLES, "sample-plan.json")])
        self.assertEqual(code, 0)
        self.assertIn("CS-001", out)

    def test_audit_plan_tf(self):
        code, out = run_cli(["audit-plan", os.path.join(EXAMPLES, "sample-plan.tf")])
        self.assertEqual(code, 0)
        self.assertIn("FAIL", out)

    def test_audit_missing_file_exits_2(self):
        code, _ = run_cli(["audit", "does-not-exist.yaml"])
        self.assertEqual(code, 2)

    def test_init_writes_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "env.yaml")
            code, out = run_cli(["init", "--output", out_path])
            self.assertEqual(code, 0)
            self.assertTrue(os.path.exists(out_path))
            code2, out2 = run_cli(["audit", out_path])
            self.assertEqual(code2, 0)
            self.assertIn("FAIL", out2)  # insecure starter by default

    def test_init_secure_writes_passing_config(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "env.yaml")
            run_cli(["init", "--secure", "--output", out_path])
            code, out = run_cli(["audit", out_path])
            self.assertEqual(code, 0)
            self.assertIn("grade A", out)

    def test_output_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_path = os.path.join(tmp, "report.txt")
            code, _ = run_cli(["audit", os.path.join(EXAMPLES, "secure-homelab.yaml"),
                               "--output", out_path])
            self.assertEqual(code, 0)
            self.assertIn("CloudSeeker", open(out_path).read())


class TestReport(unittest.TestCase):
    def test_text_report_contains_authorized_use(self):
        text = render_text(audit_env(example_env(True), "t", "s"))
        self.assertIn("Authorized use only", text)
        self.assertIn("audit only environments you own", text)

    def test_text_report_shows_fix_for_failures(self):
        text = render_text(audit_env(example_env(False), "t", "s"))
        self.assertIn("Fix:", text)
        self.assertIn("Evidence:", text)

    def test_text_report_sections(self):
        text = render_text(audit_env(example_env(False), "t", "s"))
        self.assertIn("FAILURES", text)
        self.assertIn("WARNINGS", text)
        self.assertIn("SKIPPED", text)
        secure_text = render_text(audit_env(example_env(True), "t", "s"))
        self.assertIn("PASSED", secure_text)


if __name__ == "__main__":
    unittest.main()
