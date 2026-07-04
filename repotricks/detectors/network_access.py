"""SH009 — network-access: curl, wget, fetch, Invoke-WebRequest in hook scripts."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class NetworkAccessDetector(DetectorBase):
    """Detects network access patterns (curl, wget, fetch) in hook scripts.

    Complements SH001 / shell-injection — catches bare network calls that
    aren't already caught by pipe-to-shell patterns.
    """

    @property
    def rule_id(self) -> str:
        return "SH009"

    @property
    def severity(self) -> Severity:
        return Severity.MEDIUM

    @property
    def name(self) -> str:
        return "network-access"

    @property
    def description(self) -> str:
        return "curl, wget, fetch calls in hook scripts (potential network access)"

    def applicable_files(self) -> list[str]:
        return ["*.sh", "*.ps1", "hooks/*"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[int, str]] = set()
        patterns = [
            # curl at start of line (catches bare curl and curl -o)
            r"^\s*curl\s+",
            # wget at start of line
            r"^\s*wget\s+",
            # fetch at start of line
            r"^\s*fetch\s+",
            # PowerShell Invoke-WebRequest / Invoke-RestMethod
            r"Invoke-(?:WebRequest|RestMethod)",
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                key = (line_num, match.group().strip())
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=self.severity,
                        name=self.name,
                        description=self.description,
                        file=filepath,
                        line=line_num,
                        match=match.group(),
                    )
                )
        return findings
