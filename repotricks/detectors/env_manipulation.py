"""SH011 — env-manipulation: LD_PRELOAD, PYTHONPATH, PATH, GIT_CONFIG."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class EnvManipulationDetector(DetectorBase):
    """Detects environment variable manipulation that could subvert security.

    Flags export/set of sensitive variables like LD_PRELOAD, PYTHONPATH
    (pointing outside), PATH (with current dir), and GIT_CONFIG_PARAMETERS.
    """

    @property
    def rule_id(self) -> str:
        return "SH011"

    @property
    def severity(self) -> Severity:
        return Severity.MEDIUM

    @property
    def name(self) -> str:
        return "env-manipulation"

    @property
    def description(self) -> str:
        return "Environment variable manipulation (LD_PRELOAD, PATH, PYTHONPATH)"

    def applicable_files(self) -> list[str]:
        return ["*"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[int, str]] = set()
        patterns = [
            # LD_PRELOAD (bash export)
            r"export\s+LD_PRELOAD=",
            # LD_PRELOAD (Windows set / cmd)
            r"set\s+LD_PRELOAD=",
            # PYTHONPATH pointing outside (contains parent-dir reference)
            r"export\s+PYTHONPATH=.*\.\.",
            # PYTHONPATH (Windows set / cmd)
            r"set\s+PYTHONPATH=.*\.\.",
            # PATH with current dir component
            r"export\s+PATH=.*(?::\.|\.:)(?=\s|$|#|;|:)",
            # GIT_CONFIG_PARAMETERS override
            r"export\s+GIT_CONFIG_PARAMETERS=",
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
