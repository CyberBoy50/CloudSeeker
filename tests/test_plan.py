"""Tests for Terraform/OpenTofu plan parsing and secret scanning."""

import json
import os
import unittest

from cloudseeker.audit import audit_env
from cloudseeker.plan import load_plan, parse_plan_json, parse_plan_text
from cloudseeker.secrets import redact, scan_text

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


class TestSecrets(unittest.TestCase):
    def test_aws_key_detected(self):
        hits = scan_text("key = AKIAIOSFODNN7EXAMPLE")
        self.assertTrue(any(h["pattern"] == "aws-access-key" for h in hits))

    def test_digitalocean_token_detected(self):
        hits = scan_text("token=dop_v1_" + "a" * 40)
        self.assertTrue(any(h["pattern"] == "digitalocean-token" for h in hits))

    def test_github_token_detected(self):
        hits = scan_text("ghp_" + "A" * 30)
        self.assertTrue(any(h["pattern"] == "github-token" for h in hits))

    def test_private_key_detected(self):
        hits = scan_text("-----BEGIN RSA PRIVATE KEY-----\nMIIE...")
        self.assertTrue(any(h["pattern"] == "private-key-block" for h in hits))

    def test_clean_text_no_hits(self):
        self.assertEqual(scan_text("hello world, nothing here"), [])

    def test_redact_hides_middle(self):
        out = redact("AKIAIOSFODNN7EXAMPLE", 4)
        self.assertTrue(out.startswith("AKIA"))
        self.assertIn("***", out)
        self.assertNotIn("IOSFODNN7EX", out)

    def test_password_assignment_detected(self):
        hits = scan_text('password = "hunter2secret"')
        self.assertTrue(any(h["pattern"] == "password-assignment" for h in hits))


class TestPlanJson(unittest.TestCase):
    def test_sample_plan_json_loads(self):
        env = load_plan(os.path.join(EXAMPLES, "sample-plan.json"))
        self.assertEqual(env["provider"], "terraform")
        self.assertTrue(env["iac_managed"])
        ports = {str(r["port"]) for r in env["inbound_rules"]}
        self.assertIn("22", ports)
        self.assertIn("80", ports)

    def test_sample_plan_audit_fails_cs001_cs002(self):
        env = load_plan(os.path.join(EXAMPLES, "sample-plan.json"))
        report = audit_env(env, "plan", "plan")
        by_id = {f.rule_id: f for f in report.findings}
        self.assertEqual(by_id["CS-001"].status.value, "fail")
        self.assertEqual(by_id["CS-002"].status.value, "fail")

    def test_sample_plan_public_bucket(self):
        env = load_plan(os.path.join(EXAMPLES, "sample-plan.json"))
        self.assertTrue(env["storage_public"])

    def test_clean_plan_passes_network_rules(self):
        data = {"format_version": "1.2", "resource_changes": [
            {"type": "digitalocean_firewall", "change": {"after": {
                "inbound_rule": [{"port_range": "22", "protocol": "tcp",
                                  "source_addresses": ["10.0.0.0/8"]}]}}}]}
        env = parse_plan_json(data)
        from cloudseeker.config import public_inbound_rules
        self.assertEqual(public_inbound_rules(env), [])
        report = audit_env(env, "plan", "plan")
        by_id = {f.rule_id: f for f in report.findings}
        self.assertEqual(by_id["CS-001"].status.value, "pass")

    def test_aws_security_group_ingress(self):
        data = {"resource_changes": [
            {"type": "aws_security_group", "change": {"after": {
                "ingress": [{"from_port": 22, "to_port": 22,
                             "protocol": "tcp",
                             "cidr_blocks": ["0.0.0.0/0"]}]}}}]}
        env = parse_plan_json(data)
        self.assertTrue(any(str(r["port"]) == "22" for r in env["inbound_rules"]))

    def test_plan_with_secret_fails_cs003(self):
        data = {"resource_changes": [],
                "planned_values": {"root_module": {"resources": []}},
                "note": "token=dop_v1_" + "b" * 40}
        env = parse_plan_json(data)
        report = audit_env(env, "plan", "plan")
        by_id = {f.rule_id: f for f in report.findings}
        self.assertEqual(by_id["CS-003"].status.value, "fail")

    def test_empty_plan(self):
        env = parse_plan_json({})
        self.assertEqual(env["inbound_rules"], [])


class TestPlanText(unittest.TestCase):
    def test_sample_tf_loads(self):
        env = load_plan(os.path.join(EXAMPLES, "sample-plan.tf"))
        ports = {str(r["port"]) for r in env["inbound_rules"]}
        self.assertIn("22", ports)
        self.assertIn("80", ports)
        self.assertTrue(env["storage_public"])

    def test_tf_audit_fails_cs001(self):
        with open(os.path.join(EXAMPLES, "sample-plan.tf")) as fh:
            text = fh.read()
        env = parse_plan_text(text)
        report = audit_env(env, "tf", "plan")
        by_id = {f.rule_id: f for f in report.findings}
        self.assertEqual(by_id["CS-001"].status.value, "fail")

    def test_private_only_tf_passes(self):
        text = ('resource "digitalocean_firewall" "x" {\n'
                '  inbound_rule {\n    port_range = "22"\n'
                '    source_addresses = ["10.0.0.0/8"]\n  }\n}\n')
        env = parse_plan_text(text)
        self.assertEqual(env["inbound_rules"], [])

    def test_bare_public_cidr_counts(self):
        env = parse_plan_text('source_addresses = ["0.0.0.0/0"]\n')
        self.assertEqual(len(env["inbound_rules"]), 1)

    def test_secret_in_tf_text(self):
        env = parse_plan_text('token = "AKIAIOSFODNN7EXAMPLE"\n')
        self.assertTrue(env["secrets"]["hardcoded"])

    def test_from_to_port_range(self):
        text = ('ingress {\n  from_port = 20\n  to_port = 25\n'
                '  cidr_blocks = ["0.0.0.0/0"]\n}\n')
        env = parse_plan_text(text)
        self.assertEqual(env["inbound_rules"][0]["port"], "20-25")
        self.assertTrue(env["ssh_exposed"])


if __name__ == "__main__":
    unittest.main()
