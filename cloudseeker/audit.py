"""Audit engine: apply CS-001..CS-016 to a normalised env dict."""

from __future__ import annotations

from . import secrets as secret_scan
from .config import public_inbound_rules, ssh_public
from .model import Finding, Report, Severity, Status
from .rules import BY_ID


def _f(rule_id, status, evidence="", resource=""):
    rule = BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        title=rule.title,
        severity=rule.severity,
        status=status,
        description=rule.description,
        evidence=evidence,
        fix=rule.fix,
        resource=resource,
    )


def audit_env(env: dict, target: str, source_kind: str = "config") -> Report:
    """Run every rule against ``env`` and return a Report."""
    findings = []
    ztna = env.get("ztna") or {}
    vpn = env.get("vpn") or {}
    secrets_cfg = env.get("secrets") or {}
    cost = env.get("cost") or {}

    # CS-001 — No public inbound ports.
    public = public_inbound_rules(env)
    if public:
        detail = ", ".join(
            f"{r['protocol']}/{r['port']} from {r['source']}" for r in public)
        findings.append(_f("CS-001", Status.FAIL,
                           f"Public inbound rules: {detail}"))
    else:
        findings.append(_f("CS-001", Status.PASS,
                           "No inbound rule is open to the public internet."))

    # CS-002 — SSH not exposed.
    if ssh_public(env):
        findings.append(_f("CS-002", Status.FAIL,
                           "Port 22 (SSH) is reachable from the internet."))
    else:
        findings.append(_f("CS-002", Status.PASS,
                           "SSH is not exposed to the internet."))

    # CS-003 — No hardcoded secrets.
    hardcoded = list(secrets_cfg.get("hardcoded") or [])
    scanned = secret_scan.scan_text(env.get("raw_text") or "")
    # The raw blob contains the config itself; only count hits that look
    # like real secret material, not the word "hardcoded" in examples.
    secret_hits = [h for h in scanned
                   if h["pattern"] not in ("generic-secret-assignment",)]
    if hardcoded or secret_hits:
        shown = sorted({h["match"] for h in secret_hits} |
                       {secret_scan.redact(str(h)) for h in hardcoded})[:5]
        findings.append(_f(
            "CS-003", Status.FAIL,
            "Hardcoded secret material detected: " + ", ".join(shown)))
    else:
        findings.append(_f("CS-003", Status.PASS,
                           "No hardcoded secret patterns found."))

    # CS-004 — Secrets in a manager.
    manager = secrets_cfg.get("manager")
    if manager:
        findings.append(_f("CS-004", Status.PASS,
                           f"Secrets supplied by manager: {manager}."))
    else:
        findings.append(_f("CS-004", Status.FAIL,
                           "No secrets manager configured."))

    # CS-005 — Access only via ZTNA.
    if ztna.get("enabled"):
        findings.append(_f("CS-005", Status.PASS,
                           f"Access via ZTNA ({ztna.get('provider') or 'configured'}); "
                           "connectors dial out, nothing listens inbound."))
    elif vpn.get("enabled"):
        findings.append(_f(
            "CS-005", Status.FAIL,
            f"Access via {vpn.get('type') or 'VPN'} with a public listener; "
            "no ZTNA configured."))
    else:
        findings.append(_f("CS-005", Status.WARN,
                           "No ZTNA and no VPN configured — verify how "
                           "remote access works."))

    # CS-006 — Cost ceiling defined and enforced.
    ceiling = cost.get("ceiling_usd")
    gate = bool(cost.get("gate_enabled"))
    if ceiling is not None and gate:
        findings.append(_f("CS-006", Status.PASS,
                           f"Cost ceiling ${ceiling}/mo with CI cost gate enabled."))
    elif ceiling is not None:
        findings.append(_f("CS-006", Status.WARN,
                           f"Ceiling ${ceiling}/mo defined but no CI cost gate."))
    else:
        findings.append(_f("CS-006", Status.FAIL,
                           "No monthly cost ceiling defined."))

    # CS-007 — Spend within ceiling.
    estimate = cost.get("monthly_estimate_usd")
    if ceiling is not None and estimate is not None:
        if estimate <= ceiling:
            findings.append(_f("CS-007", Status.PASS,
                               f"Estimated ${estimate}/mo is within the "
                               f"${ceiling}/mo ceiling."))
        else:
            findings.append(_f(
                "CS-007", Status.FAIL,
                f"Estimated ${estimate}/mo exceeds the ${ceiling}/mo ceiling "
                f"by ${estimate - ceiling}."))
    elif estimate is not None:
        findings.append(_f("CS-007", Status.WARN,
                           f"Estimated ${estimate}/mo but no ceiling to compare."))
    else:
        findings.append(_f("CS-007", Status.SKIP,
                           "No cost estimate supplied; cannot check ceiling."))

    # CS-008 — MFA.
    findings.append(_f(
        "CS-008",
        Status.PASS if env.get("mfa_required") else Status.FAIL,
        "MFA required for admin access." if env.get("mfa_required")
        else "MFA is not required for admin access."))

    # CS-009 — Logging.
    findings.append(_f(
        "CS-009",
        Status.PASS if env.get("logging_enabled") else Status.WARN,
        "Logging/telemetry enabled." if env.get("logging_enabled")
        else "No central logging/telemetry configured."))

    # CS-010 — Backups.
    findings.append(_f(
        "CS-010",
        Status.PASS if env.get("backups_enabled") else Status.WARN,
        "Backups/versioned storage enabled." if env.get("backups_enabled")
        else "Backups/versioned storage not enabled."))

    # CS-011 — Default-deny firewall.
    findings.append(_f(
        "CS-011",
        Status.PASS if env.get("firewall_default_deny") else Status.FAIL,
        "Firewall defaults to deny inbound." if env.get("firewall_default_deny")
        else "Firewall does not default to deny inbound."))

    # CS-012 — IaC managed.
    findings.append(_f(
        "CS-012",
        Status.PASS if env.get("iac_managed") else Status.WARN,
        "Infrastructure managed as code." if env.get("iac_managed")
        else "Infrastructure is not fully managed as code (drift risk)."))

    # CS-013 — No public storage.
    findings.append(_f(
        "CS-013",
        Status.FAIL if env.get("storage_public") else Status.PASS,
        "Publicly readable storage detected." if env.get("storage_public")
        else "No publicly readable storage."))

    # CS-014 — TLS enforced.
    findings.append(_f(
        "CS-014",
        Status.PASS if env.get("tls_enforced") else Status.WARN,
        "TLS enforced on services." if env.get("tls_enforced")
        else "TLS enforcement not confirmed."))

    # CS-015 — Per-resource access.
    if ztna.get("enabled") and env.get("per_resource_access"):
        findings.append(_f("CS-015", Status.PASS,
                           "Access is granted per resource, not network-wide."))
    elif ztna.get("enabled"):
        findings.append(_f("CS-015", Status.WARN,
                           "ZTNA is on but per-resource access is not confirmed."))
    else:
        findings.append(_f("CS-015", Status.SKIP,
                           "No ZTNA configured; per-resource access not applicable."))

    # CS-016 — No credentials in plan/state/repo text.
    hits = secret_scan.scan_text(env.get("raw_text") or "")
    account_ids = [h for h in hits if h["pattern"] in (
        "aws-access-key", "digitalocean-token", "github-token")]
    if account_ids:
        findings.append(_f(
            "CS-016", Status.FAIL,
            "Credential material in scanned text: "
            + ", ".join(sorted({h['match'] for h in account_ids}))))
    else:
        findings.append(_f("CS-016", Status.PASS,
                           "No credential material found in scanned text."))

    from . import __version__
    return Report(target=target, source_kind=source_kind,
                  findings=findings, tool_version=__version__)
