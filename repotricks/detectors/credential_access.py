"""SH004 — credential-access: Reading .ssh/, .aws/, .gnupg/, keychain, private keys."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class CredentialAccessDetector(DetectorBase):
    """Detects reading of credential stores (.ssh, .aws, .gnupg, keychain)."""

    @property
    def rule_id(self) -> str:
        return "SH004"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    @property
    def name(self) -> str:
        return "credential-access"

    @property
    def description(self) -> str:
        return "Reading .ssh/, .aws/, .gnupg/, keychain, or private key files"

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[int, str]] = set()
        patterns = [
            # Reading .ssh/
            r"(?:cat|type|Get-Content)\s+(?:~?\.ssh|~[/\\]\.ssh|\$HOME[/\\.]ssh|%USERPROFILE%[/\\]\.ssh)",
            # Reading .aws/
            r"(?:cat|type|Get-Content)\s+(?:~?\.aws|~[/\\]\.aws|\$HOME[/\\.]aws|%USERPROFILE%[/\\]\.aws)",
            # Reading .gnupg/
            r"(?:cat|type|Get-Content)\s+(?:~?\.gnupg|~[/\\]\.gnupg|\$HOME[/\\.]gnupg|%USERPROFILE%[/\\]\.gnupg)",
            # macOS keychain access
            r"security\s+find-generic-password",
            r"security\s+find-internet-password",
            # Private key files via cat/type
            r"(?:cat|type|Get-Content)\s+.*(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)",
            # Private key files via ssh-keygen or copy
            r"ssh-keygen.*-f\s+.*(?:id_rsa|id_dsa)",
            # Generic .pem reading
            r"(?:cat|type|Get-Content)\s+.*\.pem",
            # keychain dump
            r"keychain\s+(?:dump|export|list)",
            r"security\s+dump-keychain",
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
