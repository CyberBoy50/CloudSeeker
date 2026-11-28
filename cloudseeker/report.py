"""Human-readable report rendering."""

from __future__ import annotations

from .model import Report, Status

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_STATUS_ICON = {
    Status.PASS: "[PASS]",
    Status.FAIL: "[FAIL]",
    Status.WARN: "[WARN]",
    Status.SKIP: "[SKIP]",
}


def render_text(report: Report) -> str:
    lines = []
    lines.append("=" * 68)
    lines.append("CloudSeeker — Cloud Homelab Security-Posture Audit")
    lines.append("=" * 68)
    lines.append(f"Target      : {report.target}")
    lines.append(f"Source      : {report.source_kind}")
    lines.append(f"Score       : {report.score}/100  (grade {report.grade})")
    lines.append(f"Verdict     : {report.verdict}")
    lines.append(f"Summary     : {report.passed} passed, {report.failed} failed, "
                 f"{report.warned} warnings, {report.skipped} skipped "
                 f"(of {len(report.findings)} checks)")
    lines.append("")
    failures = [f for f in report.findings if f.status == Status.FAIL]
    warnings = [f for f in report.findings if f.status == Status.WARN]
    passes = [f for f in report.findings if f.status == Status.PASS]
    skipped = [f for f in report.findings if f.status == Status.SKIP]

    def _block(title, items):
        if not items:
            return
        lines.append(f"--- {title} ---")
        for f in sorted(items, key=lambda x: _SEV_ORDER[x.severity.value]):
            lines.append(f"{_STATUS_ICON[f.status]} {f.rule_id} "
                         f"[{f.severity.value.upper()}] {f.title}")
            if f.evidence:
                lines.append(f"         Evidence: {f.evidence}")
            if f.status in (Status.FAIL, Status.WARN) and f.fix:
                lines.append(f"         Fix: {f.fix}")
        lines.append("")

    _block("FAILURES (fix these first)", failures)
    _block("WARNINGS", warnings)
    _block("PASSED", passes)
    _block("SKIPPED", skipped)
    lines.append("Authorized use only — audit only environments you own or "
                 "have written permission to audit.")
    return "\n".join(lines)
