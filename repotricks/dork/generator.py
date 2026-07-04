"""Dork generation engine — creates search queries from scan findings.

The ``DorkGenerator`` takes findings and file context and produces
``Dork`` objects for GitHub Code Search, GitLab, and generic engines.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from repotricks.dork.templates import (
    boilerplate,
    code_fragment,
    file_technique,
    ioc_search,
    metadata,
)
from repotricks.models.finding import Dork, Finding, IOC

logger = logging.getLogger("repotricks.dork")

# Severity threshold for dork generation: only generate dorks for
# findings at this level or above
_DEFAULT_MIN_SEVERITY = "medium"

# ── IOC extraction patterns ───────────────────────────────────────────

_URL_PATTERN = re.compile(r"https?://[^\s\"'\)]+", re.IGNORECASE)
_IP_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9-]+\.)+(?:com|org|net|io|dev|app|xyz|ru|cn|tk|ml|top|club)\b",
    re.IGNORECASE,
)
_HASH_PATTERN = re.compile(r"\b(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b")

# ── Known safe/benign domains to exclude from IOC extraction ──────────

_SAFE_DOMAINS = {
    "github.com",
    "gitlab.com",
    "bitbucket.org",
    "raw.githubusercontent.com",
    "pypi.org",
    "npmjs.com",
    "rubygems.org",
    "crates.io",
    "docker.com",
    "docker.io",
    "debian.org",
    "ubuntu.com",
    "archlinux.org",
    "python.org",
    "nodejs.org",
    "npmjs.org",
}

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

    Produces dorks across four categories:
      - **code_fragment**: exact snippet matches
      - **file_technique**: filename + technique keyword
      - **ioc**: IPs, domains, URLs extracted from findings
      - **boilerplate**: common obfuscation patterns
    """

    def __init__(
        self,
        min_severity: str = _DEFAULT_MIN_SEVERITY,
        max_dorks_per_category: int = 5,
    ) -> None:
        self.min_severity = min_severity
        self.max_dorks_per_category = max_dorks_per_category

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

            # Per-finding dork categories
            self._add_code_fragment_dorks(finding, dorks, seen_queries, engine)
            self._add_file_technique_dorks(finding, dorks, seen_queries, engine)
            self._add_boilerplate_dorks(finding, dorks, seen_queries, engine)

        # Global IOC extraction from match text across all findings
        all_match_text = " ".join(f.match for f in findings)
        self._add_ioc_dorks(all_match_text, dorks, seen_queries, engine)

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
        """Generate dorks from a ``ScanReport`` object.

        Convenience wrapper around ``from_findings()`` that also
        extracts IOCs from the report's IOC list.
        """
        dorks = self.from_findings(report.findings, engine=engine)
        seen_queries = {d.query for d in dorks}

        # Add report-level IOCs
        all_ioc_values = " ".join(
            ioc.value for ioc in getattr(report, "iocs", [])
        )
        self._add_ioc_dorks(
            all_ioc_values, dorks, seen_queries, engine
        )

        return dorks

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

    def _add_ioc_dorks(
        self,
        text: str,
        dorks: list[Dork],
        seen: set[str],
        engine: str,
    ) -> None:
        """Extract IOCs from *text* and create IOC dorks."""
        if not text:
            return

        # URLs
        for url_match in _URL_PATTERN.finditer(text):
            value = url_match.group()
            # Skip safe domains
            if any(safe in value.lower() for safe in _SAFE_DOMAINS):
                continue
            query, url, category = ioc_search("url", value)
            self._dedup_add(query, url, category, dorks, seen, engine)

        # IPs
        for ip_match in _IP_PATTERN.finditer(text):
            value = ip_match.group()
            query, url, category = ioc_search("ip", value)
            self._dedup_add(query, url, category, dorks, seen, engine)

        # Domains (only those not already covered by URL extraction)
        for dom_match in _DOMAIN_PATTERN.finditer(text):
            value = dom_match.group().lower()
            if value in _SAFE_DOMAINS:
                continue
            # Skip if already covered by URL match
            if any(value in d.query for d in dorks):
                continue
            query, url, category = ioc_search("domain", value)
            self._dedup_add(query, url, category, dorks, seen, engine)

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

    def _dedup_add(
        self,
        query: str,
        url: str,
        category: str,
        dorks: list[Dork],
        seen: set[str],
        engine: str,
    ) -> None:
        """Add a dork if its query hasn't been seen before."""
        if query not in seen:
            seen.add(query)
            dorks.append(self._make_dork(query, url, category, engine))
