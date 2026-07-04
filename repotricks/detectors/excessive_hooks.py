"""SH014 — excessive-hooks: detects repos with 20+ custom hooks."""

from __future__ import annotations

from pathlib import Path

from repotricks.detectors.base import DetectorBase
from repotricks.models.finding import Finding, Severity

# Standard git hook names (from githooks(5))
_HOOK_NAMES: frozenset[str] = frozenset({
    "applypatch-msg",
    "pre-applypatch",
    "post-applypatch",
    "pre-commit",
    "pre-merge-commit",
    "prepare-commit-msg",
    "commit-msg",
    "post-commit",
    "pre-rebase",
    "post-checkout",
    "post-merge",
    "pre-push",
    "pre-receive",
    "update",
    "post-receive",
    "post-update",
    "reference-transaction",
    "push-to-checkout",
    "pre-auto-gc",
    "post-rewrite",
    "sendemail-validate",
    "fsmonitor-watchman",
    "p4-changelist",
    "p4-prepare-changelist",
    "p4-post-changelist",
    "p4-pre-submit",
    "post-index-change",
})

# Directories that are treated as hook locations
_HOOK_DIR_MARKERS: frozenset[str] = frozenset({".git/hooks", ".husky"})


class ExcessiveHooksDetector(DetectorBase):
    """Detects repositories with an excessive number of hooks (>20).

    An excessive number of hooks increases the attack surface and makes
    manual review more difficult.  Uses a stateful ``match()`` / ``flush()``
    pattern — call ``flush()`` after all files have been processed to get
    the aggregated finding.
    """

    def __init__(self) -> None:
        self._seen_hooks: set[Path] = set()

    @property
    def rule_id(self) -> str:
        return "SH014"

    @property
    def severity(self) -> Severity:
        return Severity.LOW

    @property
    def name(self) -> str:
        return "excessive-hooks"

    @property
    def description(self) -> str:
        return "20+ hooks found — increased attack surface"

    def applicable_files(self) -> list[str]:
        return ["*"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        if self._is_hook_path(filepath):
            self._seen_hooks.add(filepath)
        return []

    def flush(self) -> list[Finding]:
        """Return a finding if more than 20 hooks were tracked."""
        if len(self._seen_hooks) > 20:
            return [
                Finding(
                    rule_id=self.rule_id,
                    severity=self.severity,
                    name=self.name,
                    description=self.description,
                    file=Path("."),
                    line=1,
                    match=f"{len(self._seen_hooks)} hooks found",
                    context=f"Found {len(self._seen_hooks)} hook files in the repository. "
                    f"Multiple hooks increase the attack surface for malicious injection.",
                )
            ]
        return []

    @staticmethod
    def _is_hook_path(filepath: Path) -> bool:
        """Check if *filepath* looks like a git hook."""
        # Check if parent path contains a known hook directory marker
        parts = filepath.parts
        marker = "/".join(parts[-3:]) if len(parts) >= 3 else ""
        marker2 = "/".join(parts[-2:]) if len(parts) >= 2 else ""

        # Check directory path
        for i in range(len(parts) - 1):
            sub = "/".join(parts[: i + 2])
            if sub in _HOOK_DIR_MARKERS or sub.endswith("/.git/hooks") or sub.endswith("/.husky"):
                return True

        # Check filename against known hook names
        if filepath.stem in _HOOK_NAMES:
            return True

        return marker in _HOOK_DIR_MARKERS or marker2 in _HOOK_DIR_MARKERS
