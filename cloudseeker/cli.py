"""CloudSeeker command-line interface.

Usage:
    cloudseeker audit <config.yaml|json> [--format text|json] [--output FILE]
    cloudseeker audit-plan <plan.json|tf> [--format text|json]
    cloudseeker simulate [--secure | --insecure]
    cloudseeker init [--secure | --insecure] [--output FILE]
    cloudseeker rules
    cloudseeker --version
"""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .audit import audit_env
from .config import INSECURE_EXAMPLE, SECURE_EXAMPLE, example_env, load_config
from .plan import load_plan
from .report import render_text
from .rules import list_rules

AUTHORIZED_USE = ("Authorized use only — audit only environments you own "
                  "or have written permission to audit.")


def _emit(report, fmt: str, output: str | None):
    if fmt == "json":
        text = report.to_json()
    else:
        text = render_text(report)
    if output:
        with open(output, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        print(f"Report written to {output}")
    else:
        print(text)
    return report


def _exit_code(report, fail_on: str | None, min_score: int | None) -> int:
    if fail_on:
        order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        threshold = order[fail_on.lower()]
        for f in report.findings:
            if (f.status.value == "fail"
                    and order[f.severity.value] >= threshold):
                return 1
    if min_score is not None and report.score < min_score:
        return 1
    return 0


def _example_yaml(secure: bool) -> str:
    data = SECURE_EXAMPLE if secure else INSECURE_EXAMPLE
    lines = [f"# CloudSeeker example config — "
             f"{'secure' if secure else 'insecure'} simulation",
             f"# {AUTHORIZED_USE}",
             f"name: {data['name']}",
             f"provider: {data['provider']}"]
    lines.append("inbound_rules: []" if not data["inbound_rules"] else "inbound_rules:")
    for r in data["inbound_rules"]:
        lines.append(f"  - port: {r['port']}")
        lines.append(f"    protocol: {r['protocol']}")
        lines.append(f"    source: {r['source']}")
    lines.append(f"ssh_exposed: {'true' if data['ssh_exposed'] else 'false'}")
    lines.append("ztna:")
    lines.append(f"  enabled: {'true' if data['ztna'].get('enabled') else 'false'}")
    if data["ztna"].get("provider"):
        lines.append(f"  provider: {data['ztna']['provider']}")
    lines.append("vpn:")
    lines.append(f"  enabled: {'true' if data['vpn'].get('enabled') else 'false'}")
    if data["vpn"].get("type"):
        lines.append(f"  type: {data['vpn']['type']}")
    lines.append("secrets:")
    lines.append(f"  manager: {data['secrets'].get('manager') or 'null'}")
    lines.append("  hardcoded: []")
    lines.append("cost:")
    lines.append(f"  monthly_estimate_usd: {data['cost']['monthly_estimate_usd']}")
    lines.append(f"  ceiling_usd: {data['cost']['ceiling_usd']}")
    lines.append(f"  gate_enabled: {'true' if data['cost']['gate_enabled'] else 'false'}")
    for key in ("mfa_required", "logging_enabled", "backups_enabled",
                "firewall_default_deny", "iac_managed", "storage_public",
                "tls_enforced", "per_resource_access"):
        lines.append(f"{key}: {'true' if data[key] else 'false'}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cloudseeker",
        description="Cloud homelab security-posture auditor. " + AUTHORIZED_USE)
    p.add_argument("--version", action="version",
                   version=f"CloudSeeker {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="Audit a local YAML/JSON environment config.")
    a.add_argument("config", help="Path to a YAML or JSON config file.")
    a.add_argument("--format", choices=["text", "json"], default="text")
    a.add_argument("--output", help="Write the report to this file.")
    a.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                   help="Exit non-zero if a failure at this severity or above exists.")
    a.add_argument("--min-score", type=int, help="Exit non-zero below this score.")

    ap = sub.add_parser("audit-plan", help="Audit a Terraform/OpenTofu plan file.")
    ap.add_argument("plan", help="Plan file: `terraform show -json` output or raw .tf text.")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--output", help="Write the report to this file.")
    ap.add_argument("--fail-on", choices=["critical", "high", "medium", "low"])
    ap.add_argument("--min-score", type=int)

    s = sub.add_parser("simulate", help="Audit a built-in example environment (no cloud needed).")
    s.add_argument("--secure", action="store_true", help="Audit the secure example.")
    s.add_argument("--insecure", action="store_true", help="Audit the insecure example (default).")
    s.add_argument("--format", choices=["text", "json"], default="text")

    i = sub.add_parser("init", help="Write an example config file to start from.")
    i.add_argument("--secure", action="store_true")
    i.add_argument("--insecure", action="store_true")
    i.add_argument("--output", default="cloudseeker.yaml")

    sub.add_parser("rules", help="List all audit rules (CS-001..CS-016).")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "audit":
            env = load_config(args.config)
            report = audit_env(env, target=args.config, source_kind="config")
            _emit(report, args.format, args.output)
            return _exit_code(report, args.fail_on, args.min_score)

        if args.command == "audit-plan":
            env = load_plan(args.plan)
            report = audit_env(env, target=args.plan, source_kind="plan")
            _emit(report, args.format, args.output)
            return _exit_code(report, args.fail_on, args.min_score)

        if args.command == "simulate":
            secure = args.secure and not args.insecure
            env = example_env(secure)
            label = "secure-homelab (simulation)" if secure else "insecure-homelab (simulation)"
            report = audit_env(env, target=label, source_kind="simulation")
            _emit(report, args.format, None)
            return 0

        if args.command == "init":
            secure = args.secure and not args.insecure
            text = _example_yaml(secure)
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(text)
            print(f"Example config written to {args.output}")
            print("Edit it to describe your environment, then run:")
            print(f"  cloudseeker audit {args.output}")
            return 0

        if args.command == "rules":
            for rule in list_rules():
                print(f"{rule.rule_id} [{rule.severity.value.upper():8}] {rule.title}")
                print(f"    {rule.description}")
                print(f"    Fix: {rule.fix}")
                print()
            return 0
    except (OSError, ValueError) as exc:
        print(f"cloudseeker: error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
