"""SH005 — obfuscation/hidden-payload: Base64 decode+exec, high-entropy, homoglyphs.

Three independent detection layers:
  1. Regex patterns for base64 decode + execute/eval
  2. Shannon entropy > 4.5 on lines > 80 characters
  3. Homoglyph detection (Cyrillic codepoints in ASCII context)
"""

from __future__ import annotations

import math
import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


def shannon_entropy(s: str) -> float:
    """Calculate the Shannon entropy of a string."""
    if not s:
        return 0.0
    s = s.strip()
    if not s:
        return 0.0
    prob = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in prob)


# Cyrillic characters that visually resemble Latin ASCII
_CYRILLIC_HOMOGLYPHS: set[str] = {
    "\u0430",  # а  (Latin a)
    "\u0435",  # е  (Latin e)
    "\u043E",  # о  (Latin o)
    "\u0440",  # р  (Latin p)
    "\u0441",  # с  (Latin c)
    "\u0445",  # х  (Latin x)
    "\u0456",  # і  (Latin i)
    "\u0458",  # ј  (Latin j)
    "\u0432",  # в  (Latin b)
    "\u043D",  # н  (Latin h)
    "\u043A",  # к  (Latin k)
    "\u043C",  # м  (Latin m)
    "\u0422",  # Т  (Latin T)
}

_COMMENT_RE = re.compile(r"^\s*#.*$")
_SHEBANG_RE = re.compile(r"^#!")


class ObfuscationDetector(DetectorBase):
    """Detects obfuscated payloads via base64+exec, high-entropy, and homoglyphs."""

    @property
    def rule_id(self) -> str:
        return "SH005"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    @property
    def name(self) -> str:
        return "hidden-payload"

    @property
    def description(self) -> str:
        return "Obfuscated payload: base64 decode+exec, high-entropy lines, homoglyph characters"

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []

        # Layer 1 — Regex patterns
        patterns = [
            # echo <base64> | base64 -d | bash/sh
            r"echo\s+\S+\s*\|\s*base64\s*-d\s*\|\s*(?:bash|sh)",
            # base64 -d <<< or <
            r"base64\s*-d\s*(?:<<<|<\s*)",
            # eval with base64 (bash: eval "$(echo ... | base64 -d)"/JS: eval(atob(...)))
            r"eval\s*\(.*base64",
            r"eval\s+.*base64",
            # JS atob + exec/eval
            r"atob\(.*exec\b",
            r"atob\(.*eval\b",
            # Node Buffer.from base64
            r"Buffer\.from\(.*base64",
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

        # Layer 2 — Shannon entropy detection on long lines
        for line_num, line in enumerate(content.split("\n"), 1):
            stripped = line.strip()
            if len(stripped) > 80:
                # Skip comments, shebangs, and lines with git/shell builtins
                if _COMMENT_RE.match(stripped) or _SHEBANG_RE.match(stripped):
                    continue
                if re.search(r"\bgit\s+\S", stripped):
                    continue
                entropy = shannon_entropy(stripped)
                if entropy > 4.5:
                    # Avoid double-counting if already caught by regex layer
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
                                description=f"High-entropy line ({entropy:.2f}) > 4.5 threshold",
                                file=filepath,
                                line=line_num,
                                match=stripped[:120],
                            )
                        )

        # Layer 3 — Homoglyph detection (Cyrillic in ASCII-like code)
        for line_num, line in enumerate(content.split("\n"), 1):
            stripped = line.strip()
            if _COMMENT_RE.match(stripped) or _SHEBANG_RE.match(stripped):
                continue
            # Check if line has Cyrillic homoglyphs
            found_homoglyphs: list[str] = []
            for ch in stripped:
                if ch in _CYRILLIC_HOMOGLYPHS:
                    found_homoglyphs.append(f"U+{ord(ch):04X}")
            if found_homoglyphs:
                # Only flag if there's some actual code context (not just pure Cyrillic text)
                ascii_chars = sum(1 for c in stripped if c.isascii())
                if ascii_chars > len(stripped) * 0.3:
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
                                description=f"Homoglyph characters detected: {', '.join(found_homoglyphs[:5])}",
                                file=filepath,
                                line=line_num,
                                match=stripped[:120],
                            )
                        )

        return findings
