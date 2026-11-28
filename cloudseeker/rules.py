"""Rule catalogue for CloudSeeker.

Every rule is numbered CS-001..CS-016, with a severity, a description and
fix guidance. The rules encode the zero-trust posture taught by the
original project this tool is inspired by (see README credits):
no public inbound ports, no SSH on the internet, secrets in a manager,
access only through ZTNA, and a hard cost ceiling enforced in CI.
"""

from __future__ import annotations

from dataclasses import dataclass

from .model import Severity


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    severity: Severity
    description: str
    fix: str


RULES: list = [
    Rule(
        "CS-001",
        "No public inbound ports",
        Severity.CRITICAL,
        "No resource may accept inbound traffic from the public internet "
        "(0.0.0.0/0 or ::/0). In the reference homelab, no droplet has a "
        "single public inbound port open.",
        "Remove every inbound firewall/security-group rule whose source is "
        "0.0.0.0/0 or ::/0. Allow inbound traffic only from a ZTNA "
        "connector tag, a private VPC CIDR, or a named trusted source.",
    ),
    Rule(
        "CS-002",
        "SSH is not exposed to the internet",
        Severity.CRITICAL,
        "Port 22 (SSH) must never be reachable from the public internet. "
        "SSH access goes through the zero-trust broker only, per host.",
        "Close port 22 to the internet. Reach hosts through your ZTNA "
        "provider (e.g. a per-host SSH resource) or a private network. "
        "Disable password SSH login; use key-only auth.",
    ),
    Rule(
        "CS-003",
        "No hardcoded secrets",
        Severity.CRITICAL,
        "No API token, password, private key or cloud credential may be "
        "hardcoded in config files, IaC, or scanned text.",
        "Move every secret into a secrets manager (e.g. Doppler, Vault) "
        "and reference it by name. Rotate any secret that was ever "
        "committed, then purge it from history.",
    ),
    Rule(
        "CS-004",
        "Secrets live in a secrets manager",
        Severity.HIGH,
        "All secrets must be supplied by a dedicated secrets manager, not "
        "by files, environment files checked into a repo, or CI variables "
        "pasted in plain text.",
        "Adopt a secrets manager and give the deploy pipeline a single "
        "read-only token. Nothing in the repo should itself be a credential.",
    ),
    Rule(
        "CS-005",
        "Access only via ZTNA (no public VPN/bastion listener)",
        Severity.HIGH,
        "Remote access must go through a zero-trust broker whose connectors "
        "dial out, so nothing listens inbound. A legacy VPN or bastion host "
        "listening on the internet is a public entry point.",
        "Use a ZTNA provider (e.g. Twingate) with per-resource policies. "
        "Remove public VPN/bastion listeners; if a VPN is truly needed, "
        "prefer WireGuard over an SSL-VPN appliance.",
    ),
    Rule(
        "CS-006",
        "Cost ceiling is defined and enforced",
        Severity.HIGH,
        "A monthly cost ceiling must be defined, and a CI cost gate must "
        "fail any change that would push planned spend above it.",
        "Set a monthly ceiling (e.g. $30) in your config and add a CI cost "
        "gate that compares the planned total against the approved total "
        "on every pull request.",
    ),
    Rule(
        "CS-007",
        "Planned spend is within the cost ceiling",
        Severity.HIGH,
        "The environment's estimated monthly cost must not exceed the "
        "defined ceiling.",
        "Downsize, stop, or remove resources until the estimate fits the "
        "ceiling, or raise the ceiling deliberately with a recorded "
        "decision — never silently.",
    ),
    Rule(
        "CS-008",
        "Multi-factor authentication required for admin access",
        Severity.HIGH,
        "Every administrative login (cloud console, IdP, ZTNA, CI) must "
        "require MFA. Single-factor admin access is how breaches start.",
        "Enable MFA (authenticator app or hardware key) on every admin "
        "account and enforce it in the identity provider policy.",
    ),
    Rule(
        "CS-009",
        "Logging and telemetry enabled",
        Severity.MEDIUM,
        "Hosts and the cloud control plane must ship logs to a central "
        "place (SIEM / log store) so incidents can be investigated.",
        "Enable cloud audit logs and host agents (e.g. auditd, a SIEM "
        "agent) forwarding to your log store; alert on auth failures.",
    ),
    Rule(
        "CS-010",
        "Backups and versioned storage enabled",
        Severity.MEDIUM,
        "Stateful data must be backed up, and object storage must be "
        "private and versioned so a mistake or ransomware cannot destroy "
        "the only copy.",
        "Enable scheduled backups/snapshots and turn on versioning on "
        "private buckets. Test a restore at least once.",
    ),
    Rule(
        "CS-011",
        "Firewall default-deny inbound",
        Severity.HIGH,
        "Firewalls must default to denying inbound traffic, with only "
        "explicit, named exceptions. A default-allow firewall is an "
        "open door.",
        "Set the firewall default inbound action to DROP/DENY and add "
        "only the specific rules the workload needs.",
    ),
    Rule(
        "CS-012",
        "Everything managed as code (IaC), no manual drift",
        Severity.MEDIUM,
        "All infrastructure must be defined in versioned IaC (Terraform / "
        "OpenTofu). Manual console changes drift from the reviewed code.",
        "Import any manually created resource into your IaC, then manage "
        "it only through reviewed pull requests and a human-confirmed apply.",
    ),
    Rule(
        "CS-013",
        "No publicly readable storage",
        Severity.HIGH,
        "Object storage buckets must not be publicly readable or writable.",
        "Block public access at the account and bucket level; serve public "
        "content through a CDN with signed URLs if needed.",
    ),
    Rule(
        "CS-014",
        "TLS enforced, no plaintext services",
        Severity.MEDIUM,
        "Services must not listen on plaintext HTTP or other unencrypted "
        "protocols on any reachable interface.",
        "Terminate TLS everywhere, redirect HTTP to HTTPS, and disable "
        "plaintext listeners.",
    ),
    Rule(
        "CS-015",
        "Per-resource access, not network-wide access",
        Severity.MEDIUM,
        "Access must be granted per resource (one host, one port), not as "
        "network-wide access after a single login — the core difference "
        "between ZTNA and a traditional VPN.",
        "Define per-resource policies in the ZTNA provider; never grant a "
        "whole VPC/subnet to a user or group.",
    ),
    Rule(
        "CS-016",
        "No credentials in IaC state, plans or repo files",
        Severity.HIGH,
        "Terraform/OpenTofu plan and state output must not contain account "
        "IDs, tokens or secrets, and tracked files must not contain them.",
        "Keep state in a remote encrypted backend, mark sensitive outputs "
        "as sensitive, never commit *.tfstate or plan files, and scan "
        "tracked files for account IDs and secrets in CI.",
    ),
]

BY_ID = {r.rule_id: r for r in RULES}


def list_rules() -> list:
    """Return the full rule catalogue in ID order."""
    return list(RULES)
