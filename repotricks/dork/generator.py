"""Dork generation engine — creates search queries from scan findings.

The ``DorkGenerator`` takes findings and produces ``Dork`` objects
based on structural patterns (code fragments, file+technique, and
obfuscation boilerplate).  No IOC-based dorks are generated — URLs,
domains, and IPs change per-repo; the dork targets the mechanism
that enables the attack, not its destination.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from repotricks.dork.templates import boilerplate, code_fragment, file_technique
from repotricks.models.finding import Dork, Finding

logger = logging.getLogger("repotricks.dork")

# Severity threshold for dork generation: only generate dorks for
# findings at this level or above
_DEFAULT_MIN_SEVERITY = "medium"

# ── Obfuscation boilerplate patterns ──────────────────────────────────

_BOILERPLATE_PATTERNS: list[re.Pattern] = [
    re.compile(r"base64\s*-d\s*\|\s*(?:bash|sh|zsh)", re.IGNORECASE),
    re.compile(r"(?:curl|wget)\s+.*?(?:\||\||%7C)\s*(?:bash|sh|zsh|iex)", re.IGNORECASE),
    re.compile(r"exec\s+\d+[<>]/dev/tcp/", re.IGNORECASE),
    re.compile(r"Invoke-WebRequest.*?\|.*?Invoke-Expression", re.IGNORECASE),
    re.compile(r"IWR\s+.*?\s*\|\s*IEX", re.IGNORECASE),
]


# ── Generator ─────────────────────────────────────────────────────────


class DorkGenerator:
    """Generates search dorks from scan findings.

    Produces dorks across three categories:
      - **code_fragment**: exact snippet matches
      - **file_technique**: filename + technique keyword
      - **boilerplate**: common obfuscation patterns

    URLs, IPs, and domains are NOT used as dork fodder — they rotate
    between repos.  The dork targets the *mechanism* (the hook, task,
    or config that enables execution), not the destination.
    """

    def __init__(
        self,
        min_severity: str = _DEFAULT_MIN_SEVERITY,
    ) -> None:
        self.min_severity = min_severity

    # ── Public API ─────────────────────────────────────────────────

    def from_findings(
        self,
        findings: list[Finding],
        engine: str = "all",
    ) -> list[Dork]:
        """Generate dorks from a list of scan findings.

        Parameters
        ----------
        findings:
            List of ``Finding`` objects (e.g. from a scan run).
        engine:
            Target engine: ``"github"``, ``"gitlab"``, or ``"all"``.

        Returns
        -------
            A list of ``Dork`` objects, deduplicated by query.
        """
        dorks: list[Dork] = []
        seen_queries: set[str] = set()

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        min_order = severity_order.get(self.min_severity, 2)

        for finding in findings:
            f_sev = severity_order.get(finding.severity.value, 99)
            if f_sev > min_order:
                continue

            self._add_code_fragment_dorks(finding, dorks, seen_queries, engine)
            self._add_file_technique_dorks(finding, dorks, seen_queries, engine)
            self._add_boilerplate_dorks(finding, dorks, seen_queries, engine)

        # Deduplicate by query (final pass)
        seen: set[str] = set()
        unique: list[Dork] = []
        for d in dorks:
            if d.query not in seen:
                seen.add(d.query)
                unique.append(d)

        logger.debug("Generated %d unique dorks", len(unique))
        return unique

    def from_report(
        self,
        report: Any,
        engine: str = "all",
    ) -> list[Dork]:
        """Generate dorks from a ``ScanReport`` object."""
        return self.from_findings(report.findings, engine=engine)

    # ── Internal: per-finding generators ──────────────────────────

    def _add_code_fragment_dorks(
        self,
        finding: Finding,
        dorks: list[Dork],
        seen: set[str],
        engine: str,
    ) -> None:
        """Generate code-fragment dorks from a single finding."""
        if not finding.match or len(finding.match.strip()) < 5:
            return

        query, url, category = code_fragment(finding.match)
        if query not in seen and len(query) > 4:
            seen.add(query)
            dorks.append(self._make_dork(query, url, category, engine))

    def _add_file_technique_dorks(
        self,
        finding: Finding,
        dorks: list[Dork],
        seen: set[str],
        engine: str,
    ) -> None:
        """Generate file+technique dorks from a single finding."""
        fname = Path(str(finding.file)).name
        if not fname or fname == ".":
            return

        technique = finding.description.split(".")[0] if finding.description else finding.name
        query, url, category = file_technique(fname, technique)
        if query not in seen:
            seen.add(query)
            dorks.append(self._make_dork(query, url, category, engine))

    def _add_boilerplate_dorks(
        self,
        finding: Finding,
        dorks: list[Dork],
        seen: set[str],
        engine: str,
    ) -> None:
        """Generate boilerplate-pattern dorks from a single finding."""
        for pattern in _BOILERPLATE_PATTERNS:
            match = pattern.search(finding.match)
            if match:
                snippet = match.group()
                query, url, category = boilerplate(snippet)
                if query not in seen:
                    seen.add(query)
                    dorks.append(self._make_dork(query, url, category, engine))

    # ── Internal helpers ──────────────────────────────────────────

    def _make_dork(
        self,
        query: str,
        url: str,
        category: str,
        engine: str,
    ) -> Dork:
        """Create a ``Dork`` model object for the given engine scope."""
        if engine == "all":
            return Dork(engine="github", query=query, url=url, category=category)
        return Dork(engine=engine, query=query, url=url, category=category)
