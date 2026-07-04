"""Detector registry — loads detectors via entry points and orchestrates runs."""

from __future__ import annotations

import importlib.metadata
import re
from pathlib import Path
from typing import Optional

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding


class DetectorRegistry:
    """Registry that discovers, registers, and runs static detectors.

    Detectors are loaded from ``repotricks.detectors`` entry points (set in
    ``pyproject.toml``).  The manual ``register()`` fallback exists for tests
    and for cases where entry-point discovery fails.
    """

    def __init__(self) -> None:
        self._detectors: dict[str, DetectorBase] = {}
        self._load_entry_points()

    # ------------------------------------------------------------------
    # Entry-point discovery
    # ------------------------------------------------------------------

    def _load_entry_points(self) -> None:
        """Load detectors registered via ``pyproject.toml`` entry points.

        Each entry point under ``repotricks.detectors`` should resolve to a
        *callable* that returns a ``DetectorBase`` instance (normally the
        detector class itself).  Failures are silently skipped.
        """
        eps = importlib.metadata.entry_points(group="repotricks.detectors")
        for ep in eps:
            try:
                detector = ep.load()()
                self._detectors[detector.rule_id] = detector
            except Exception:  # noqa: BLE001
                pass  # module may not exist yet (e.g. future PR)

    # ------------------------------------------------------------------
    # Manual registration
    # ------------------------------------------------------------------

    def register(self, detector: DetectorBase) -> None:
        """Manually register a detector (useful for tests or fallback)."""
        self._detectors[detector.rule_id] = detector

    # ------------------------------------------------------------------
    # Accessors
    # ------------------------------------------------------------------

    @property
    def detectors(self) -> dict[str, DetectorBase]:
        """Return a copy of the registered detectors keyed by ``rule_id``."""
        return dict(self._detectors)

    # ------------------------------------------------------------------
    # Orchestration
    # ------------------------------------------------------------------

    SEVERITY_ORDER: dict[str, int] = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "info": 4,
    }

    def run_all(
        self,
        files: dict[Path, str],
        severity_min: Optional[str] = None,
        ignore_patterns: Optional[list[str]] = None,
    ) -> list[Finding]:
        """Run every applicable detector against every file.

        Parameters
        ----------
        files:
            ``{filepath: content}`` map produced by ``targets.discover()``.
        severity_min:
            Minimum severity threshold (e.g. ``"medium"``).  Findings below
            this level are excluded.  ``None`` means include everything.
        ignore_patterns:
            List of regex patterns matched against ``rule_id``.  Any finding
            whose ``rule_id`` matches is skipped.

        Returns
        -------
        list[Finding]:
            Sorted findings — highest severity first, then by line number.
        """
        findings: list[Finding] = []
        min_level: int | None = (
            self.SEVERITY_ORDER.get(severity_min, 0) if severity_min else None
        )
        ignore_re = [re.compile(p) for p in (ignore_patterns or [])]

        for filepath, content in files.items():
            for detector in self._detectors.values():
                if not self._detector_applies(detector, filepath):
                    continue

                try:
                    result = detector.match(content, filepath)
                except Exception:  # noqa: BLE001
                    continue  # skip this detector for this file

                for finding in result:
                    # Severity filter: exclude findings below the threshold.
                    # None means "no filter" — include everything.
                    if min_level is not None and (
                        self.SEVERITY_ORDER.get(finding.severity.value, 99)
                        > min_level
                    ):
                        continue
                    # Ignore filter
                    if any(r.search(finding.rule_id) for r in ignore_re):
                        continue
                    findings.append(finding)

        # Flush phase: allow stateful detectors to emit aggregated findings
        # after all files have been processed (e.g. SH014, SH015).
        for detector in self._detectors.values():
            flush = getattr(detector, "flush", None)
            if callable(flush):
                try:
                    for finding in flush():
                        if min_level is not None and (
                            self.SEVERITY_ORDER.get(finding.severity.value, 99)
                            > min_level
                        ):
                            continue
                        if any(r.search(finding.rule_id) for r in ignore_re):
                            continue
                        findings.append(finding)
                except Exception:  # noqa: BLE001
                    continue  # skip failing flush

        # Sort: critical first, then by line number
        findings.sort(
            key=lambda f: (
                self.SEVERITY_ORDER.get(f.severity.value, 99),
                f.line,
            )
        )
        return findings

    @staticmethod
    def _detector_applies(detector: DetectorBase, filepath: Path) -> bool:
        """Check whether *detector* applies to *filepath*."""
        for pattern in detector.applicable_files():
            if filepath.match(pattern) or str(filepath).endswith(
                pattern.strip("*")
            ):
                return True
        return False
