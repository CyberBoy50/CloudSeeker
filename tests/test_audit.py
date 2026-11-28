"""Tests for the audit engine, rules catalogue and scoring."""

import unittest

from cloudseeker.audit import audit_env
from cloudseeker.config import example_env
from cloudseeker.model import Severity, Status
from cloudseeker.rules import BY_ID, RULES, list_rules


def findings_by_id(report):
    return {f.rule_id: f for f in report.findings}


class TestRulesCatalogue(unittest.TestCase):
    def test_sixteen_rules(self):
        self.assertEqual(len(RULES), 16)

    def test_ids_sequential_cs001_to_cs016(self):
        self.assertEqual([r.rule_id for r in RULES],
                         [f"CS-{i:03d}" for i in range(1, 17)])

    def test_ids_unique(self):
        self.assertEqual(len(BY_ID), 16)

    def test_every_rule_has_fix_and_description(self):
        for rule in RULES:
            self.assertTrue(rule.description.strip(), rule.rule_id)
            self.assertTrue(rule.fix.strip(), rule.rule_id)
            self.assertIsInstance(rule.severity, Severity)

    def test_list_rules_returns_copy_in_order(self):
        self.assertEqual(list_rules()[0].rule_id, "CS-001")
        self.assertEqual(list_rules()[-1].rule_id, "CS-016")

    def test_at_least_two_critical_rules(self):
        critical = [r for r in RULES if r.severity == Severity.CRITICAL]
        self.assertGreaterEqual(len(critical), 2)


class TestSecureExample(unittest.TestCase):
    def setUp(self):
        self.report = audit_env(example_env(True), "secure", "simulation")

    def test_score_100_grade_a(self):
        self.assertEqual(self.report.score, 100)
        self.assertEqual(self.report.grade, "A")

    def test_verdict_pass(self):
        self.assertEqual(self.report.verdict, "PASS")

    def test_all_sixteen_checks_run(self):
        self.assertEqual(len(self.report.findings), 16)

    def test_no_failures(self):
        self.assertEqual(self.report.failed, 0)
        self.assertEqual(self.report.warned, 0)

    def test_cs001_passes_with_no_inbound_rules(self):
        self.assertEqual(findings_by_id(self.report)["CS-001"].status, Status.PASS)

    def test_cs007_within_ceiling(self):
        self.assertEqual(findings_by_id(self.report)["CS-007"].status, Status.PASS)


class TestInsecureExample(unittest.TestCase):
    def setUp(self):
        self.report = audit_env(example_env(False), "insecure", "simulation")

    def test_score_zero_grade_f(self):
        self.assertEqual(self.report.score, 0)
        self.assertEqual(self.report.grade, "F")

    def test_verdict_mentions_critical(self):
        self.assertIn("critical", self.report.verdict.lower())

    def test_cs001_fails_on_public_ports(self):
        f = findings_by_id(self.report)["CS-001"]
        self.assertEqual(f.status, Status.FAIL)
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertIn("22", f.evidence)

    def test_cs002_fails_on_public_ssh(self):
        self.assertEqual(findings_by_id(self.report)["CS-002"].status, Status.FAIL)

    def test_cs003_fails_on_hardcoded_key(self):
        self.assertEqual(findings_by_id(self.report)["CS-003"].status, Status.FAIL)

    def test_cs004_fails_without_manager(self):
        self.assertEqual(findings_by_id(self.report)["CS-004"].status, Status.FAIL)

    def test_cs005_fails_with_ssl_vpn(self):
        f = findings_by_id(self.report)["CS-005"]
        self.assertEqual(f.status, Status.FAIL)
        self.assertIn("ssl-vpn", f.evidence.lower())

    def test_cs006_warns_when_no_gate(self):
        self.assertEqual(findings_by_id(self.report)["CS-006"].status, Status.WARN)

    def test_cs007_fails_over_ceiling(self):
        f = findings_by_id(self.report)["CS-007"]
        self.assertEqual(f.status, Status.FAIL)
        self.assertIn("45", f.evidence)

    def test_cs008_fails_without_mfa(self):
        self.assertEqual(findings_by_id(self.report)["CS-008"].status, Status.FAIL)

    def test_cs013_fails_on_public_storage(self):
        self.assertEqual(findings_by_id(self.report)["CS-013"].status, Status.FAIL)

    def test_cs016_fails_on_credential_in_text(self):
        self.assertEqual(findings_by_id(self.report)["CS-016"].status, Status.FAIL)

    def test_cs003_evidence_never_prints_full_secret(self):
        report = audit_env(example_env(False), "x", "simulation")
        evidence = findings_by_id(report)["CS-003"].evidence
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", evidence)
        self.assertNotIn("dop_v1_0123456789abcdef", evidence)

    def test_findings_carry_fix_guidance(self):
        for f in self.report.findings:
            if f.status == Status.FAIL:
                self.assertTrue(f.fix, f.rule_id)


class TestScoring(unittest.TestCase):
    def test_warn_deducts_less_than_fail(self):
        from cloudseeker.config import normalise
        base = example_env(True)
        warn_env = normalise({**base, "logging_enabled": False})
        warn_report = audit_env(warn_env, "w", "simulation")
        self.assertEqual(warn_report.score, 100 - 4)  # medium warn = 8//2
        self.assertEqual(warn_report.grade, "A")

    def test_single_critical_failure(self):
        from cloudseeker.config import normalise
        base = example_env(True)
        env = normalise({**base, "inbound_rules": [
            {"port": 443, "protocol": "tcp", "source": "0.0.0.0/0"}]})
        report = audit_env(env, "x", "simulation")
        self.assertEqual(findings_by_id(report)["CS-001"].status, Status.FAIL)
        self.assertEqual(findings_by_id(report)["CS-002"].status, Status.PASS)
        self.assertEqual(report.score, 75)

    def test_score_never_negative(self):
        self.assertGreaterEqual(audit_env(example_env(False), "x", "s").score, 0)

    def test_grade_boundaries(self):
        from cloudseeker.model import Report
        r = Report(target="t", source_kind="s", findings=[])
        self.assertEqual(r.score, 100)
        self.assertEqual(r.grade, "A")

    def test_json_serialises(self):
        import json
        data = json.loads(audit_env(example_env(True), "t", "s").to_json())
        self.assertEqual(data["tool"], "CloudSeeker")
        self.assertEqual(data["summary"]["total"], 16)
        self.assertEqual(data["findings"][0]["rule_id"], "CS-001")

    def test_cs015_skipped_without_ztna(self):
        from cloudseeker.config import normalise
        env = normalise({**example_env(True), "ztna": {"enabled": False},
                         "per_resource_access": False})
        report = audit_env(env, "x", "s")
        self.assertEqual(findings_by_id(report)["CS-015"].status, Status.SKIP)

    def test_cs007_skipped_without_estimate(self):
        from cloudseeker.config import normalise
        env = normalise({**example_env(True), "cost": {"ceiling_usd": 30,
                                                       "gate_enabled": True}})
        report = audit_env(env, "x", "s")
        self.assertEqual(findings_by_id(report)["CS-007"].status, Status.SKIP)


if __name__ == "__main__":
    unittest.main()
