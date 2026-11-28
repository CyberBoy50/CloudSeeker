"""Tests for the minimal YAML parser and config loading."""

import json
import os
import tempfile
import unittest

from cloudseeker.config import load_config, normalise, public_inbound_rules, ssh_public
from cloudseeker.yamlmini import YamlError, parse_yaml


class TestYamlMini(unittest.TestCase):
    def test_simple_map(self):
        self.assertEqual(parse_yaml("a: 1\nb: two\n"),
                         {"a": 1, "b": "two"})

    def test_booleans_and_null(self):
        data = parse_yaml("a: true\nb: false\nc: null\nd: yes\ne: no\n")
        self.assertEqual(data, {"a": True, "b": False, "c": None,
                                "d": True, "e": False})

    def test_numbers(self):
        self.assertEqual(parse_yaml("i: 30\nf: 1.5\n"), {"i": 30, "f": 1.5})

    def test_quoted_strings(self):
        self.assertEqual(parse_yaml('a: "hello world"\nb: \'x: y\'\n'),
                         {"a": "hello world", "b": "x: y"})

    def test_nested_map(self):
        data = parse_yaml("ztna:\n  enabled: true\n  provider: twingate\n")
        self.assertEqual(data, {"ztna": {"enabled": True, "provider": "twingate"}})

    def test_inline_empty_list(self):
        self.assertEqual(parse_yaml("rules: []\n"), {"rules": []})

    def test_inline_list(self):
        self.assertEqual(parse_yaml("tags: [a, b, c]\n"),
                         {"tags": ["a", "b", "c"]})

    def test_list_of_scalars(self):
        data = parse_yaml("hardcoded:\n  - AKIAIOSFODNN7EXAMPLE\n  - other\n")
        self.assertEqual(data["hardcoded"],
                         ["AKIAIOSFODNN7EXAMPLE", "other"])

    def test_list_of_maps(self):
        text = ("inbound_rules:\n"
                "  - port: 22\n"
                "    protocol: tcp\n"
                "    source: 0.0.0.0/0\n"
                "  - port: 80\n"
                "    protocol: tcp\n"
                "    source: 10.0.0.0/8\n")
        data = parse_yaml(text)
        self.assertEqual(len(data["inbound_rules"]), 2)
        self.assertEqual(data["inbound_rules"][0],
                         {"port": 22, "protocol": "tcp", "source": "0.0.0.0/0"})
        self.assertEqual(data["inbound_rules"][1]["source"], "10.0.0.0/8")

    def test_comments_and_blank_lines(self):
        data = parse_yaml("# comment\n\na: 1\n# another\nb: 2\n")
        self.assertEqual(data, {"a": 1, "b": 2})

    def test_empty_document(self):
        self.assertEqual(parse_yaml(""), {})

    def test_bad_line_raises(self):
        with self.assertRaises(YamlError):
            parse_yaml("just-a-string-without-colon\n")

    def test_deeply_nested(self):
        text = "cost:\n  monthly_estimate_usd: 12\n  ceiling_usd: 30\n"
        self.assertEqual(parse_yaml(text)["cost"]["ceiling_usd"], 30)


class TestConfigLoading(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _write(self, name, text):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_load_json(self):
        path = self._write("env.json", json.dumps(
            {"name": "x", "inbound_rules": [], "mfa_required": True}))
        env = load_config(path)
        self.assertEqual(env["name"], "x")
        self.assertTrue(env["mfa_required"])

    def test_load_yaml_example_secure(self):
        repo = os.path.join(os.path.dirname(__file__), "..", "examples",
                            "secure-homelab.yaml")
        env = load_config(os.path.abspath(repo))
        self.assertEqual(env["name"], "secure-homelab")
        self.assertEqual(env["inbound_rules"], [])
        self.assertTrue(env["ztna"]["enabled"])

    def test_load_yaml_example_insecure(self):
        repo = os.path.join(os.path.dirname(__file__), "..", "examples",
                            "insecure-homelab.yaml")
        env = load_config(os.path.abspath(repo))
        self.assertEqual(len(env["inbound_rules"]), 3)
        self.assertTrue(env["ssh_exposed"])

    def test_invalid_json_raises(self):
        path = self._write("bad.json", "{not json")
        with self.assertRaises(ValueError):
            load_config(path)

    def test_top_level_must_be_mapping(self):
        path = self._write("list.json", "[1, 2]")
        with self.assertRaises(ValueError):
            load_config(path)

    def test_missing_file_raises(self):
        with self.assertRaises(OSError):
            load_config(os.path.join(self.tmp.name, "nope.yaml"))

    def test_defaults_applied(self):
        env = normalise({})
        self.assertEqual(env["name"], "unnamed-environment")
        self.assertEqual(env["inbound_rules"], [])
        self.assertFalse(env["mfa_required"])

    def test_public_inbound_detection(self):
        env = normalise({"inbound_rules": [
            {"port": 22, "source": "0.0.0.0/0"},
            {"port": 443, "source": "10.0.0.0/8"},
            {"port": 80, "source": "::/0"},
        ]})
        self.assertEqual(len(public_inbound_rules(env)), 2)

    def test_ssh_public_via_rule(self):
        env = normalise({"inbound_rules": [
            {"port": 22, "source": "0.0.0.0/0"}]})
        self.assertTrue(ssh_public(env))

    def test_ssh_private_ok(self):
        env = normalise({"inbound_rules": [
            {"port": 22, "source": "10.0.0.0/8"}]})
        self.assertFalse(ssh_public(env))

    def test_ssh_port_range_covers_22(self):
        env = normalise({"inbound_rules": [
            {"port": "20-25", "source": "0.0.0.0/0"}]})
        self.assertTrue(ssh_public(env))

    def test_ssh_flag(self):
        self.assertTrue(ssh_public(normalise({"ssh_exposed": True})))


if __name__ == "__main__":
    unittest.main()
