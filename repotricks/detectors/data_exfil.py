"""SH003 — data-exfiltration: POST/GET with secrets/env vars to remote servers."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class DataExfilDetector(DetectorBase):
    """Detects exfiltration of sensitive data via curl, wget, or PowerShell."""

    @property
    def rule_id(self) -> str:
        return "SH003"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    @property
    def name(self) -> str:
        return "data-exfiltration"

    @property
    def description(self) -> str:
        return "POST/GET with secrets or environment variables to remote servers"

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        patterns = [
            # curl POST with env var in data
            r"curl\s+(?:-d|--data)\s+['\"]\$",
            # curl with command substitution + http
            r"curl\s+.*\$\(.*\).*https?://",
            # curl sending $HOME to http endpoint
            r"curl\s+.*\$HOME.*https?://",
            # PowerShell exfiltrating env vars
            r"Invoke-RestMethod.*\$env:",
            # curl with --data containing secret keywords
            r'curl\s+.*--data\s+["\'][^"\']*(?:env|secret|key|token|passwd)[^"\']*["\']',
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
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

        # Higher-level heuristic: URL combined with env var references
        for line_num, line in enumerate(content.split("\n"), 1):
            if re.search(r"https?://\S+", line) and re.search(r"\$(\w+|{|\(|env:)", line):
                # Avoid double-counting if already caught by regex patterns
                already_found = any(
                    f.line == line_num and f.rule_id == self.rule_id
                    for f in findings
                )
                if not already_found:
                    findings.append(
                        Finding(
                            rule_id=self.rule_id,
                            severity=self.severity,
                            name=self.name,
                            description=self.description,
                            file=filepath,
                            line=line_num,
                            match=line.strip(),
                        )
                    )

        return findings
