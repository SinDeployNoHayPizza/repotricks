"""SH012 — sudo-usage: sudo, doas, su, runas in hook scripts."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class SudoUsageDetector(DetectorBase):
    """Detects privilege escalation commands (sudo, doas, su, runas) in hooks.

    These are unusual in automated hooks and may indicate an attempt to
    escalate privileges during CI or local execution.
    """

    @property
    def rule_id(self) -> str:
        return "SH012"

    @property
    def severity(self) -> Severity:
        return Severity.MEDIUM

    @property
    def name(self) -> str:
        return "sudo-usage"

    @property
    def description(self) -> str:
        return "Privilege escalation (sudo, doas, su, runas) in hook scripts"

    def applicable_files(self) -> list[str]:
        return ["*.sh", "hooks/*"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[int, str]] = set()
        patterns = [
            # sudo at start of line
            r"^\s*sudo\s+",
            # doas at start of line
            r"^\s*doas\s+",
            # su with options at start of line
            r"^\s*su\s+-",
            # Windows runas
            r"^\s*runas\s+",
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.MULTILINE):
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
