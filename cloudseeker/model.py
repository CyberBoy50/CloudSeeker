"""Core data model for CloudSeeker findings and reports."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def weight(self) -> int:
        """Score points deducted when a check of this severity fails."""
        return {
            Severity.CRITICAL: 25,
            Severity.HIGH: 15,
            Severity.MEDIUM: 8,
            Severity.LOW: 3,
            Severity.INFO: 0,
        }[self]


class Status(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"
    SKIP = "skip"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    status: Status
    description: str
    evidence: str = ""
    fix: str = ""
    resource: str = ""

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.value,
            "status": self.status.value,
            "description": self.description,
            "evidence": self.evidence,
            "fix": self.fix,
            "resource": self.resource,
        }


@dataclass
class Report:
    target: str
    source_kind: str  # "config" | "plan" | "simulation"
    findings: list = field(default_factory=list)
    tool_version: str = ""

    @property
    def passed(self) -> int:
        return sum(1 for f in self.findings if f.status == Status.PASS)

    @property
    def failed(self) -> int:
        return sum(1 for f in self.findings if f.status == Status.FAIL)

    @property
    def warned(self) -> int:
        return sum(1 for f in self.findings if f.status == Status.WARN)

    @property
    def skipped(self) -> int:
        return sum(1 for f in self.findings if f.status == Status.SKIP)

    @property
    def score(self) -> int:
        """0-100 posture score. Failures deduct by severity; warns deduct half."""
        score = 100
        for f in self.findings:
            if f.status == Status.FAIL:
                score -= f.severity.weight
            elif f.status == Status.WARN:
                score -= max(1, f.severity.weight // 2)
        return max(0, score)

    @property
    def grade(self) -> str:
        s = self.score
        if s >= 90:
            return "A"
        if s >= 80:
            return "B"
        if s >= 70:
            return "C"
        if s >= 50:
            return "D"
        return "F"

    @property
    def verdict(self) -> str:
        if any(f.status == Status.FAIL and f.severity == Severity.CRITICAL
               for f in self.findings):
            return "FAIL — critical issues must be fixed before use"
        if self.failed:
            return "FAIL — issues found"
        if self.warned:
            return "PASS WITH WARNINGS"
        return "PASS"

    def to_dict(self) -> dict:
        return {
            "tool": "CloudSeeker",
            "tool_version": self.tool_version,
            "target": self.target,
            "source_kind": self.source_kind,
            "score": self.score,
            "grade": self.grade,
            "verdict": self.verdict,
            "summary": {
                "total": len(self.findings),
                "passed": self.passed,
                "failed": self.failed,
                "warnings": self.warned,
                "skipped": self.skipped,
            },
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)
