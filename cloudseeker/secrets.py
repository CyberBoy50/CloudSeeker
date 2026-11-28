"""Hardcoded-secret detection (pattern matching on text, stdlib only).

These patterns catch the common shapes of leaked credentials. A match is
evidence for CS-003 / CS-016 — the auditor never prints the full secret
value, only the pattern name and a short redacted preview.
"""

from __future__ import annotations

import re

PATTERNS = [
    ("aws-access-key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("aws-secret-key-assignment",
     re.compile(r"(?i)(aws_secret_access_key|aws_secret)\s*[:=]\s*['\"]?[A-Za-z0-9/+=]{20,}")),
    ("generic-api-key-assignment",
     re.compile(r"(?i)\b(api[_-]?key|apikey|access[_-]?token)\b\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]")),
    ("digitalocean-token",
     re.compile(r"\bdop_v1_[0-9a-f]{32,}\b")),
    ("github-token",
     re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("slack-token",
     re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("private-key-block",
     re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("password-assignment",
     re.compile(r"(?i)\b(password|passwd|pwd)\b\s*[:=]\s*['\"][^'\"]{6,}['\"]")),
    ("bearer-token",
     re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.]{20,}")),
    ("cloudflare-api-token",
     re.compile(r"(?i)(cloudflare[_-]?api[_-]?token|cf_api_token)\s*[:=]\s*['\"][A-Za-z0-9_\-]{20,}['\"]")),
    ("generic-secret-assignment",
     re.compile(r"(?i)\b(secret|token)\b\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]")),
]


def redact(value: str, keep: int = 4) -> str:
    """Show only the first/last few chars of a suspected secret."""
    value = value.strip()
    if len(value) <= keep * 2 + 3:
        return value[:keep] + "***"
    return value[:keep] + "***" + value[-keep:]


def scan_text(text: str) -> list:
    """Return a list of {pattern, match} hits (match redacted)."""
    hits = []
    for name, pattern in PATTERNS:
        for m in pattern.finditer(text or ""):
            hits.append({"pattern": name, "match": redact(m.group(0), 6)})
    return hits


def scan_value(value) -> list:
    """Scan a config value (string or list of strings)."""
    if isinstance(value, str):
        return scan_text(value)
    if isinstance(value, (list, tuple)):
        hits = []
        for item in value:
            hits.extend(scan_value(item))
        return hits
    return []
