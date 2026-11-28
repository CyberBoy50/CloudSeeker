# CloudSeeker

A cloud homelab **security-posture auditor** — a Python CLI (stdlib only, no
paid services, no real cloud account needed) that checks a cloud/homelab
setup for zero-trust posture.

> **Authorized use only — audit only environments you own or have written
> permission to audit.**

## What it checks

CloudSeeker runs 16 numbered rules (`CS-001`–`CS-016`), each with a
severity, description and fix guidance:

| Rule | Severity | Check |
|------|----------|-------|
| CS-001 | Critical | No public inbound ports (`0.0.0.0/0`, `::/0`) |
| CS-002 | Critical | SSH (port 22) not exposed to the internet |
| CS-003 | Critical | No hardcoded secrets |
| CS-004 | High | Secrets live in a secrets manager |
| CS-005 | High | Access only via ZTNA — no public VPN/bastion listener |
| CS-006 | High | Cost ceiling defined and enforced by a CI gate |
| CS-007 | High | Planned spend within the cost ceiling |
| CS-008 | High | MFA required for admin access |
| CS-009 | Medium | Logging / telemetry enabled |
| CS-010 | Medium | Backups and versioned storage enabled |
| CS-011 | High | Firewall default-deny inbound |
| CS-012 | Medium | Everything managed as code (IaC), no manual drift |
| CS-013 | High | No publicly readable storage |
| CS-014 | Medium | TLS enforced, no plaintext services |
| CS-015 | Medium | Per-resource access, not network-wide access |
| CS-016 | High | No credentials in IaC state, plans or repo files |

Each audit produces a **0–100 posture score**, a grade (A–F), a verdict, and
a human-readable report or JSON.

## Install

Requires Python 3.9+ and nothing else (standard library only).

```bash
git clone https://github.com/CyberBoy50/CloudSeeker.git
cd CloudSeeker
pip install -e .
```

Or run without installing:

```bash
python -m cloudseeker --help
```

## Usage

### Free local simulation (no cloud needed)

Audit a built-in example environment — students learn the posture rules
without paying a cloud bill:

```bash
cloudseeker simulate            # insecure example (default): see what fails
cloudseeker simulate --secure   # secure example: see a passing posture
```

### Audit your own config file (YAML or JSON)

Describe your environment in a file (see `examples/`), then audit it:

```bash
cloudseeker audit examples/secure-homelab.yaml
cloudseeker audit examples/insecure-homelab.yaml --format json
cloudseeker audit my-env.yaml --fail-on high --min-score 80
```

`--fail-on` exits non-zero when a failure at that severity or above exists
(useful in CI); `--min-score` exits non-zero below a score. `--output` writes
the report to a file instead of stdout.

Generate a starter config:

```bash
cloudseeker init                     # insecure starter
cloudseeker init --secure --output my-env.yaml
```

### Audit a Terraform / OpenTofu plan (no cloud needed)

```bash
terraform plan -out plan.tfplan
terraform show -json plan.tfplan > plan.json
cloudseeker audit-plan plan.json

# or audit raw .tf text directly
cloudseeker audit-plan examples/sample-plan.tf
```

Plan auditing is text parsing only — it never contacts a cloud provider.

### List the rules

```bash
cloudseeker rules
```

## Example output

```
====================================================================
CloudSeeker — Cloud Homelab Security-Posture Audit
====================================================================
Target      : insecure-homelab (simulation)
Source      : simulation
Score       : 0/100  (grade F)
Verdict     : FAIL — critical issues must be fixed before use
Summary     : 1 passed, 9 failed, 5 warnings, 1 skipped (of 16 checks)

--- FAILURES (fix these first) ---
[FAIL] CS-001 [CRITICAL] No public inbound ports
         Evidence: Public inbound rules: tcp/22 from 0.0.0.0/0, ...
         Fix: Remove every inbound firewall/security-group rule ...
```

## Config file format

```yaml
name: my-homelab
provider: digitalocean
inbound_rules:          # [] = no public inbound ports (the goal)
  - port: 22
    protocol: tcp
    source: 0.0.0.0/0   # public source — CS-001/CS-002 will fail
ssh_exposed: false
ztna:
  enabled: true
  provider: twingate
vpn:
  enabled: false
secrets:
  manager: doppler       # secrets manager name, or null
  hardcoded: []          # never put real secrets here
cost:
  monthly_estimate_usd: 12
  ceiling_usd: 30
  gate_enabled: true
mfa_required: true
logging_enabled: true
backups_enabled: true
firewall_default_deny: true
iac_managed: true
storage_public: false
tls_enforced: true
per_resource_access: true
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Credits

CloudSeeker is **original code**, written from the concept — no code was
copied from the original project. The idea (a locked-down, learn-by-building
cloud homelab: DigitalOcean via OpenTofu, Twingate ZTNA, no public inbound
ports, secrets via Doppler, CI cost gate) comes from:

- **Clouds Against Humanity** by **ChiefGyk3D** —
  https://github.com/ChiefGyk3D/Clouds-Against-Humanity (Apache-2.0)

## License

Apache License 2.0 — see [LICENSE](LICENSE).
