"""Load and normalise a CloudSeeker environment config (JSON or YAML).

The config describes a cloud/homelab environment in plain data — no cloud
account, no network calls. This is the FREE LOCAL SIMULATION mode: students
describe the environment they *would* build and the auditor grades it.
"""

from __future__ import annotations

import json
import os

from .yamlmini import YamlError, parse_yaml

PUBLIC_SOURCES = ("0.0.0.0/0", "::/0", "0.0.0.0", "*")


def load_config(path: str) -> dict:
    """Load a JSON or YAML config file and return a normalised env dict."""
    with open(path, "r", encoding="utf-8") as fh:
        text = fh.read()
    ext = os.path.splitext(path)[1].lower()
    if ext == ".json":
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}: invalid JSON: {exc}") from exc
    elif ext in (".yaml", ".yml"):
        try:
            raw = parse_yaml(text)
        except YamlError as exc:
            raise ValueError(f"{path}: invalid YAML: {exc}") from exc
    else:
        # Sniff: JSON starts with { or [.
        stripped = text.lstrip()
        if stripped.startswith("{"):
            raw = json.loads(text)
        else:
            raw = parse_yaml(text)
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: top level must be a mapping/object")
    return normalise(raw)


def normalise(raw: dict) -> dict:
    """Fill defaults and normalise types so every rule can rely on keys."""
    env = {
        "name": str(raw.get("name") or "unnamed-environment"),
        "provider": str(raw.get("provider") or "unknown"),
        "inbound_rules": [],
        "ssh_exposed": bool(raw.get("ssh_exposed", False)),
        "ztna": {},
        "vpn": {},
        "secrets": {},
        "cost": {},
        "mfa_required": bool(raw.get("mfa_required", False)),
        "logging_enabled": bool(raw.get("logging_enabled", False)),
        "backups_enabled": bool(raw.get("backups_enabled", False)),
        "firewall_default_deny": bool(raw.get("firewall_default_deny", False)),
        "iac_managed": bool(raw.get("iac_managed", False)),
        "storage_public": bool(raw.get("storage_public", False)),
        "tls_enforced": bool(raw.get("tls_enforced", False)),
        "per_resource_access": bool(raw.get("per_resource_access", False)),
        "raw_text": "",
    }
    # inbound_rules: list of {port, protocol, source}
    for rule in raw.get("inbound_rules") or []:
        if isinstance(rule, dict):
            env["inbound_rules"].append({
                "port": rule.get("port"),
                "protocol": str(rule.get("protocol") or "tcp").lower(),
                "source": str(rule.get("source") or ""),
            })
        elif isinstance(rule, (int, str)):
            env["inbound_rules"].append(
                {"port": rule, "protocol": "tcp", "source": "0.0.0.0/0"})
    for key in ("ztna", "vpn", "secrets", "cost"):
        if isinstance(raw.get(key), dict):
            env[key] = raw[key]
    if isinstance(env["secrets"].get("hardcoded"), str):
        env["secrets"]["hardcoded"] = [env["secrets"]["hardcoded"]]
    # Keep a searchable text blob of the whole config for secret scanning.
    env["raw_text"] = json.dumps(raw, default=str)
    return env


def is_public_source(source: str) -> bool:
    return str(source).strip() in PUBLIC_SOURCES


def public_inbound_rules(env: dict) -> list:
    """Inbound rules open to the whole internet."""
    return [r for r in env.get("inbound_rules", [])
            if is_public_source(r.get("source", ""))]


def ssh_public(env: dict) -> bool:
    """True when SSH (port 22) is reachable from the internet."""
    if env.get("ssh_exposed"):
        return True
    for r in public_inbound_rules(env):
        port = r.get("port")
        if port in (22, "22", "22/tcp") or str(port).strip() in ("22", "22/tcp"):
            return True
        if isinstance(port, str) and "-" in port:
            try:
                lo, hi = (int(x) for x in port.split("-", 1))
                if lo <= 22 <= hi:
                    return True
            except ValueError:
                pass
    return False


# ---------------------------------------------------------------------------
# Built-in example environments (simulation mode)
# ---------------------------------------------------------------------------

SECURE_EXAMPLE = {
    "name": "secure-homelab (simulation)",
    "provider": "digitalocean",
    "inbound_rules": [],
    "ssh_exposed": False,
    "ztna": {"enabled": True, "provider": "twingate"},
    "vpn": {"enabled": False},
    "secrets": {"manager": "doppler", "hardcoded": []},
    "cost": {"monthly_estimate_usd": 12, "ceiling_usd": 30,
             "gate_enabled": True},
    "mfa_required": True,
    "logging_enabled": True,
    "backups_enabled": True,
    "firewall_default_deny": True,
    "iac_managed": True,
    "storage_public": False,
    "tls_enforced": True,
    "per_resource_access": True,
}

INSECURE_EXAMPLE = {
    "name": "insecure-homelab (simulation)",
    "provider": "digitalocean",
    "inbound_rules": [
        {"port": 22, "protocol": "tcp", "source": "0.0.0.0/0"},
        {"port": 80, "protocol": "tcp", "source": "0.0.0.0/0"},
        {"port": 443, "protocol": "tcp", "source": "0.0.0.0/0"},
    ],
    "ssh_exposed": True,
    "ztna": {"enabled": False},
    "vpn": {"enabled": True, "type": "ssl-vpn-appliance"},
    "secrets": {"manager": None,
                "hardcoded": ["AKIAIOSFODNN7EXAMPLE",
                              "do_token=dop_v1_0123456789abcdef"]},
    "cost": {"monthly_estimate_usd": 45, "ceiling_usd": 30,
             "gate_enabled": False},
    "mfa_required": False,
    "logging_enabled": False,
    "backups_enabled": False,
    "firewall_default_deny": False,
    "iac_managed": False,
    "storage_public": True,
    "tls_enforced": False,
    "per_resource_access": False,
}


def example_env(secure: bool) -> dict:
    import copy
    return normalise(copy.deepcopy(SECURE_EXAMPLE if secure else INSECURE_EXAMPLE))
