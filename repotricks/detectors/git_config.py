"""SH008 — git-config-abuse: Malicious hooksPath, fsmonitor, pager overrides."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class GitConfigAbuseDetector(DetectorBase):
    """Detects malicious git config patterns: hooksPath, fsmonitor, pager, include."""

    @property
    def rule_id(self) -> str:
        return "SH008"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    @property
    def name(self) -> str:
        return "git-config-abuse"

    @property
    def description(self) -> str:
        return "Malicious hooksPath, fsmonitor, pager, or editor override in git config"

    def applicable_files(self) -> list[str]:
        return ["*.git/config", ".git/config", "gitconfig-*"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []

        # Check for hooksPath pointing outside repo or to /dev/null
        self._check_section_value(
            content, "core", "hooksPath", findings,
            "hooksPath points outside the repository", filepath,
        )
        if re.search(r"hooksPath\s*=\s*/dev/null", content, re.IGNORECASE):
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    severity=self.severity,
                    name=self.name,
                    description="hooksPath set to /dev/null — bypasses all hooks",
                    file=filepath,
                    line=self._find_line(content, "hooksPath", "/dev/null"),
                    match="hooksPath = /dev/null",
                )
            )

        # Check for fsmonitor set to an executable
        self._check_section_value(
            content, "core", "fsmonitor", findings,
            "fsmonitor set to an executable path", filepath,
            exclude_values={"false"},
        )

        # Check for pager or editor set to a script path
        for key in ("pager", "editor"):
            self._check_section_value(
                content, "core", key, findings,
                f"{key} overridden to a custom script path", filepath,
                exclude_values={"vim", "nano", "code", "less", "more", "cat", "vi", "emacs"},
            )

        # Check for [include] or [includeIf] pointing to external paths
        include_pattern = re.compile(
            r"\[include(?:If)?\][^\[]*?path\s*=\s*(\S+)",
            re.IGNORECASE | re.DOTALL,
        )
        for match in include_pattern.finditer(content):
            path_val = match.group(1)
            if path_val and not path_val.startswith("."):
                line_num = content[: match.start()].count("\n") + 1
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=self.severity,
                        name=self.name,
                        description="Include path points to external location",
                        file=filepath,
                        line=line_num,
                        match=f"include path = {path_val}",
                    )
                )

        return findings

    def _check_section_value(
        self,
        content: str,
        section: str,
        key: str,
        findings: list[Finding],
        desc: str,
        filepath: Path,
        exclude_values: set[str] | None = None,
    ) -> None:
        """Check if a key within a git config section has a suspicious value."""
        pattern = re.compile(
            rf"\[{re.escape(section)}\](?:[^[]*?\n)\s*{re.escape(key)}\s*=\s*(\S+)",
            re.IGNORECASE,
        )
        for match in pattern.finditer(content):
            value = match.group(1).strip()
            if exclude_values and value.lower() in exclude_values:
                continue
            line_num = content[: match.start()].count("\n") + 1
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    severity=self.severity,
                    name=self.name,
                    description=desc,
                    file=filepath,
                    line=line_num,
                    match=f"{key} = {value}",
                )
            )

    @staticmethod
    def _find_line(content: str, key: str, value: str) -> int:
        """Find the line number of a key=value pair."""
        pattern = re.compile(rf"{re.escape(key)}\s*=\s*{re.escape(value)}", re.IGNORECASE)
        match = pattern.search(content)
        if match:
            return content[: match.start()].count("\n") + 1
        return 0
