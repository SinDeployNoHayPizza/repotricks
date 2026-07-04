"""SH010 — filesystem-escape: rm -rf /, writing to system dirs, fork bombs."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class FilesystemEscapeDetector(DetectorBase):
    """Detects patterns that escape the repository boundary or damage the system.

    Flags dangerous filesystem operations like rm -rf /, writing to /etc/,
    chmod -R 777 /, and fork bombs.
    """

    @property
    def rule_id(self) -> str:
        return "SH010"

    @property
    def severity(self) -> Severity:
        return Severity.MEDIUM

    @property
    def name(self) -> str:
        return "filesystem-escape"

    @property
    def description(self) -> str:
        return "Dangerous filesystem operations (rm -rf /, writing to /etc/, fork bomb)"

    def applicable_files(self) -> list[str]:
        return ["*.sh", "hooks/*"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[int, str]] = set()
        patterns = [
            # rm -rf /
            r"rm\s+-rf\s+/\s*$",
            # rm -rf $HOME
            r"rm\s+-rf\s+\$HOME\/?\s*$",
            # rm -rf ~
            r"rm\s+-rf\s+~\/?\s*$",
            # redirect to /etc/
            r"(?:>|>>)\s+/etc/",
            # redirect to /opt/
            r"(?:>|>>)\s+/opt/",
            # redirect to /usr/
            r"(?:>|>>)\s+/usr/",
            # chmod -R 777 /
            r"chmod\s+-R\s+777\s+/",
            # fork bomb :() { ... : | ... }
            r":\(\)\s*\{[^}]*:\s*\|",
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
