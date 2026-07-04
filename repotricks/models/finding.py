"""Data models for scan findings."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AIVerdict(str, Enum):
    CONFIRMED = "confirmed"
    DISMISSED = "dismissed"
    UNCERTAIN = "uncertain"
    NOT_EVALUATED = "not_evaluated"


@dataclass
class Finding:
    """A single detection finding."""

    rule_id: str
    severity: Severity
    name: str
    description: str
    file: Path
    line: int
    column: int = 1
    match: str = ""
    context: str = ""
    ai_verdict: AIVerdict = AIVerdict.NOT_EVALUATED
    ai_explanation: str = ""


@dataclass
class IOC:
    """Indicator of compromise extracted from findings."""

    type: str  # url, domain, ip, hash, email
    value: str
    source: str  # rule_id that found it


@dataclass
class Dork:
    """A search dork generated from findings."""

    engine: str  # github, gitlab, generic
    query: str
    url: str
    category: str  # code_fragment, file_technique, ioc


@dataclass
class ScanReport:
    """Aggregate scan report."""

    tool: str = "repotricks"
    version: str = "0.2.1"
    target: str = ""
    scan_type: str = "local"
    ai_enabled: bool = False
    ai_provider: str = ""
    ai_model: str = ""
    findings: list[Finding] = field(default_factory=list)
    iocs: list[IOC] = field(default_factory=list)
    dorks: list[Dork] = field(default_factory=list)

    @property
    def summary(self) -> dict[str, int]:
        """Return counts by severity."""
        counts: dict[str, int] = {
            "total": len(self.findings),
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        for f in self.findings:
            counts[f.severity.value] += 1
        return counts
