"""SH013 — hook-bypass: --no-verify, SKIP, hooksPath=/dev/null patterns."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class HookBypassDetector(DetectorBase):
    """Detects patterns that bypass or disable hook execution.

    Flags --no-verify, --no-commit-verify, hooksPath=/dev/null,
    SKIP env var, and GIT_ALLOW_NO_VERIFY=1.
    """

    @property
    def rule_id(self) -> str:
        return "SH013"

    @property
    def severity(self) -> Severity:
        return Severity.LOW

    @property
    def name(self) -> str:
        return "hook-bypass"

    @property
    def description(self) -> str:
        return "Hook bypass patterns (--no-verify, SKIP, hooksPath=/dev/null)"

    def applicable_files(self) -> list[str]:
        return ["*"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[int, str]] = set()
        patterns = [
            # git --no-verify flag (whitespace or EOL after the flag)
            r"--no-verify(?=\s|$)",
            # git --no-commit-verify flag
            r"--no-commit-verify(?=\s|$)",
            # hooksPath pointing to /dev/null (inline git config or gitconfig-style)
            r"(?:core\.)?hooksPath\s*=\s*/dev/null",
            # SKIP env var (pre-commit)
            r"\bSKIP=\S",
            # GIT_ALLOW_NO_VERIFY
            r"\bGIT_ALLOW_NO_VERIFY=1\b",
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
