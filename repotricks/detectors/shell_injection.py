"""SH001 — shell-injection: Remote code execution via pipe-to-shell patterns."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class ShellInjectionDetector(DetectorBase):
    """Detects remote code execution via curl|bash, wget|sh, iwr|iex patterns."""

    @property
    def rule_id(self) -> str:
        return "SH001"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    @property
    def name(self) -> str:
        return "shell-injection"

    @property
    def description(self) -> str:
        return "Remote code execution via curl|bash, wget|sh, iwr|iex patterns in hooks"

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[int, str]] = set()
        patterns = [
            # curl to bash/sh/zsh (with optional flags like -s, -sf, etc.)
            r"curl\s+(?:-[\w]+\s+)?(?:https?://\S+)\s*\|\s*(?:bash|sh|zsh)",
            # wget to shell (handles -qO-, -qO-, --output-document=-, etc.)
            r"wget\s+(?:-[\w-]+\s+)?(?:https?://\S+)\s*(?:\-O\s*-?\s*)?\|\s*(?:bash|sh|zsh)",
            # PowerShell remote download + execute
            r"(?:iwr|Invoke-WebRequest)\s+.*\|\s*(?:iex|IEX)",
            # Simpler curl|sh variants (with trailing boundary)
            r"curl\s+.*\|\s*sh\s",
            # eval with remote fetch (handles both eval(...) and eval "$(...)")
            r"eval\s*\(.*(?:https?://|curl|wget)",
            r"eval\s+.*(?:curl|wget).*https?://",
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, content, re.IGNORECASE | re.MULTILINE):
                line_num = content[: match.start()].count("\n") + 1
                key = (line_num, match.group().strip())
                if key in seen:
                    continue
                seen.add(key)
                context = self._get_context(content, match.start(), match.end())
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        severity=self.severity,
                        name=self.name,
                        description=self.description,
                        file=filepath,
                        line=line_num,
                        match=match.group(),
                        context=context,
                    )
                )
        return findings

    def _get_context(self, content: str, start: int, end: int, lines: int = 2) -> str:
        """Get surrounding context lines around a match."""
        lines_before = content[:start].split("\n")
        match_line_idx = len(lines_before) - 1
        all_lines = content.split("\n")
        ctx_start = max(0, match_line_idx - lines)
        ctx_end = min(len(all_lines), match_line_idx + lines + 1)
        return "\n".join(f"{i+1}: {all_lines[i]}" for i in range(ctx_start, ctx_end))
