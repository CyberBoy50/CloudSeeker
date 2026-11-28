"""Terraform / OpenTofu plan auditing — text parsing, no cloud needed.

Two inputs are supported:

1. ``terraform show -json plan.tfplan`` output (JSON): resource changes
   are read from ``resource_changes`` / ``planned_values``.
2. Raw ``.tf`` / plan text (HCL-ish): ingress rules, ports and secrets
   are found with regular expressions.

Either input is normalised into the same env dict the config auditor
uses, so plan audits run the same CS-001..CS-016 rules.
"""

from __future__ import annotations

import json
import re

from . import secrets as secret_scan
from .config import PUBLIC_SOURCES, normalise, ssh_public

# Resource types whose rules describe network ingress.
FIREWALL_TYPES = {
    "digitalocean_firewall",
    "aws_security_group",
    "aws_security_group_rule",
    "aws_vpc_security_group_ingress_rule",
    "azurerm_network_security_group",
    "google_compute_firewall",
}

PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}


def _values_of(change: dict) -> dict:
    values = (change.get("change") or {}).get("after") or {}
    return values if isinstance(values, dict) else {}


def parse_plan_json(data: dict) -> dict:
    """Normalise a `terraform show -json` plan into an env dict."""
    env = {
        "name": "terraform-plan",
        "provider": "terraform",
        "inbound_rules": [],
        "ssh_exposed": False,
        "ztna": {"enabled": False},
        "vpn": {"enabled": False},
        "secrets": {"manager": None, "hardcoded": []},
        "cost": {},
        "mfa_required": False,
        "logging_enabled": False,
        "backups_enabled": False,
        "firewall_default_deny": False,
        "iac_managed": True,
        "storage_public": False,
        "tls_enforced": False,
        "per_resource_access": False,
    }
    raw_text = json.dumps(data, default=str)

    for change in data.get("resource_changes") or []:
        rtype = change.get("type", "")
        values = _values_of(change)
        if rtype in FIREWALL_TYPES or "firewall" in rtype or "security_group" in rtype:
            env["inbound_rules"].extend(_ingress_from_values(values))
        if rtype in ("aws_s3_bucket_public_access_block",
                     "aws_s3_bucket_acl", "google_storage_bucket",
                     "digitalocean_spaces_bucket"):
            if _bucket_is_public(values):
                env["storage_public"] = True
        if rtype == "digitalocean_spaces_bucket":
            if str(values.get("acl", "")).lower() in ("public-read", "public-read-write"):
                env["storage_public"] = True

    # Planned values can also carry firewall blocks and bucket ACLs.
    for res in _walk_resources(data.get("planned_values", {}).get("root_module", {})):
        rtype = res.get("type", "")
        values = res.get("values") or {}
        if rtype in FIREWALL_TYPES or "firewall" in rtype or "security_group" in rtype:
            env["inbound_rules"].extend(_ingress_from_values(values))
        if rtype in ("aws_s3_bucket_public_access_block",
                     "aws_s3_bucket_acl", "google_storage_bucket",
                     "digitalocean_spaces_bucket"):
            if _bucket_is_public(values):
                env["storage_public"] = True

    hits = secret_scan.scan_text(raw_text)
    env["secrets"]["hardcoded"] = [h["match"] for h in hits]
    env["raw_text"] = raw_text

    # Dedupe inbound rules.
    seen = set()
    deduped = []
    for r in env["inbound_rules"]:
        key = (r["port"], r["protocol"], r["source"])
        if key not in seen:
            seen.add(key)
            deduped.append(r)
    env["inbound_rules"] = deduped
    env["ssh_exposed"] = ssh_public(env)
    return normalise(env)


def _walk_resources(module: dict):
    if not isinstance(module, dict):
        return
    for res in module.get("resources") or []:
        yield res
    for child in module.get("child_modules") or []:
        yield from _walk_resources(child)


def _ingress_from_values(values: dict) -> list:
    rules = []
    for block in values.get("inbound_rule") or []:
        ports = str(block.get("port_range") or block.get("from_port") or "")
        sources = block.get("source_addresses") or block.get("source_droplet_ids") or []
        if isinstance(sources, str):
            sources = [sources]
        for src in sources:
            rules.append({"port": ports or "all",
                          "protocol": str(block.get("protocol") or "tcp").lower(),
                          "source": str(src)})
    # AWS-style ingress blocks.
    for block in values.get("ingress") or []:
        from_port = block.get("from_port")
        to_port = block.get("to_port")
        port = from_port if from_port == to_port else (
            f"{from_port}-{to_port}" if from_port is not None else "all")
        cidrs = block.get("cidr_blocks") or block.get("ipv6_cidr_blocks") or []
        for cidr in cidrs:
            rules.append({"port": port, "protocol": str(block.get("protocol") or "tcp").lower(),
                          "source": str(cidr)})
    return rules


def _bucket_is_public(values: dict) -> bool:
    if values.get("block_public_acls") is False:
        return True
    if str(values.get("acl", "")).lower() in ("public-read", "public-read-write"):
        return True
    return False


# ---------------------------------------------------------------------------
# Raw .tf / plan-text parsing
# ---------------------------------------------------------------------------

_CIDR_RE = re.compile(r'"(0\.0\.0\.0/0|::/0)"')
_PORT_RE = re.compile(r"port_range\s*=\s*\"([^\"]+)\"")
_FROM_PORT_RE = re.compile(r"from_port\s*=\s*(\d+)")
_TO_PORT_RE = re.compile(r"to_port\s*=\s*(\d+)")


def parse_plan_text(text: str) -> dict:
    """Parse raw .tf / `terraform show` text into an env dict."""
    env = {
        "name": "terraform-plan-text",
        "provider": "terraform",
        "inbound_rules": [],
        "ssh_exposed": False,
        "ztna": {"enabled": False},
        "vpn": {"enabled": False},
        "secrets": {"manager": None, "hardcoded": []},
        "cost": {},
        "mfa_required": False,
        "logging_enabled": False,
        "backups_enabled": False,
        "firewall_default_deny": False,
        "iac_managed": True,
        "storage_public": False,
        "tls_enforced": False,
        "per_resource_access": False,
    }
    # Each inbound_rule / ingress block that mentions a public CIDR.
    for block in re.findall(
            r"(?:inbound_rule|ingress)\s*\{(.*?)\}",
            text, flags=re.DOTALL | re.IGNORECASE):
        if not _CIDR_RE.search(block):
            continue
        port = "all"
        m = _PORT_RE.search(block)
        if m:
            port = m.group(1)
        else:
            fm = _FROM_PORT_RE.search(block)
            tm = _TO_PORT_RE.search(block)
            if fm and tm:
                port = fm.group(1) if fm.group(1) == tm.group(1) else (
                    f"{fm.group(1)}-{tm.group(1)}")
            elif fm:
                port = fm.group(1)
        env["inbound_rules"].append(
            {"port": port, "protocol": "tcp", "source": "0.0.0.0/0"})
    # Bare "0.0.0.0/0" anywhere in a firewall-ish file still counts if no
    # structured block matched — it is evidence of a public rule.
    if not env["inbound_rules"] and _CIDR_RE.search(text):
        env["inbound_rules"].append(
            {"port": "all", "protocol": "tcp", "source": "0.0.0.0/0"})
    if re.search(r"(?i)acl\s*=\s*\"public-read", text):
        env["storage_public"] = True
    hits = secret_scan.scan_text(text)
    env["secrets"]["hardcoded"] = [h["match"] for h in hits]
    env["raw_text"] = text
    env["ssh_exposed"] = ssh_public(env)
    return normalise(env)


def load_plan(path: str) -> dict:
    """Load a plan file (JSON from `terraform show -json`, or raw text)."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return parse_plan_text(text)
        if isinstance(data, dict) and ("resource_changes" in data
                                       or "planned_values" in data
                                       or "format_version" in data):
            return parse_plan_json(data)
        return parse_plan_text(text)
    return parse_plan_text(text)
