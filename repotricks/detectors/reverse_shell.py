"""SH002 — reverse-shell: /dev/tcp, netcat, socat, ncat backdoor patterns."""

from __future__ import annotations

import re
from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity


class ReverseShellDetector(DetectorBase):
    """Detects reverse shell patterns including /dev/tcp, nc, socat, ncat."""

    @property
    def rule_id(self) -> str:
        return "SH002"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    @property
    def name(self) -> str:
        return "reverse-shell"

    @property
    def description(self) -> str:
        return "/dev/tcp, /dev/udp, netcat, socat, ncat backdoor patterns"

    def match(self, content: str, filepath: Path) -> list[Finding]:
        findings: list[Finding] = []
        patterns = [
            # /dev/tcp/<host>/<port>
            r"/dev/tcp/\S+/\d+",
            # /dev/udp/<host>/<port>
            r"/dev/udp/\S+/\d+",
            # bash -i >& /dev/tcp/
            r"bash\s+-i\s+>&?\s*/dev/tcp/",
            # nc -e (netcat with execute)
            r"nc\s+(?:-e\s+|[\w\.]+\s+\d+\s+-e\s+)",
            # socat with EXEC or tcp
            r"socat\s+\S+\s+EXEC:",
            r"socat\s+.*tcp\S*:",
            # ncat <host> <port>
            r"ncat\s+[\w\.]+\s+\d+",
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
        return findings
