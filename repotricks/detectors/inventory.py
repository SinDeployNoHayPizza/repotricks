"""SH015 — inventory: catalogs every non-sample hook found in the repo."""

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

_HOOK_DIR_MARKERS: frozenset[str] = frozenset({".git/hooks", ".husky"})


class InventoryDetector(DetectorBase):
    """Catalogs every non-sample hook found in the scanned repository.

    Produces one INFO finding per hook with its path and file name.
    Uses a stateful ``match()`` / ``flush()`` pattern — call ``flush()``
    after all files have been processed.
    """

    def __init__(self) -> None:
        self._seen_hooks: dict[Path, str] = {}  # filepath -> name

    @property
    def rule_id(self) -> str:
        return "SH015"

    @property
    def severity(self) -> Severity:
        return Severity.INFO

    @property
    def name(self) -> str:
        return "custom-hook-inventory"

    @property
    def description(self) -> str:
        return "Catalog of non-sample hooks found"

    def applicable_files(self) -> list[str]:
        return ["*"]

    def match(self, content: str, filepath: Path) -> list[Finding]:
        if self._is_hook_path(filepath) and not self._is_sample(filepath):
            self._seen_hooks[filepath] = filepath.name
        return []

    def flush(self) -> list[Finding]:
        """Return one INFO finding per non-sample hook."""
        findings: list[Finding] = []
        for hook_path in sorted(self._seen_hooks):
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    severity=self.severity,
                    name=self.name,
                    description=f"Custom hook: {hook_path.name}",
                    file=hook_path,
                    line=1,
                    match=str(hook_path),
                    context=f"Hook file found at {hook_path}",
                )
            )
        return findings

    @staticmethod
    def _is_hook_path(filepath: Path) -> bool:
        """Check if *filepath* looks like a git hook."""
        parts = filepath.parts
        # Check directory path
        for i in range(len(parts) - 1):
            sub = "/".join(parts[: i + 2])
            if sub in _HOOK_DIR_MARKERS or sub.endswith("/.git/hooks") or sub.endswith("/.husky"):
                return True
        # Check filename against known hook names
        if filepath.stem in _HOOK_NAMES:
            return True
        marker = "/".join(parts[-3:]) if len(parts) >= 3 else ""
        marker2 = "/".join(parts[-2:]) if len(parts) >= 2 else ""
        return marker in _HOOK_DIR_MARKERS or marker2 in _HOOK_DIR_MARKERS

    @staticmethod
    def _is_sample(filepath: Path) -> bool:
        """Check if the hook is a git sample hook (ends with .sample)."""
        return filepath.suffix == ".sample"
