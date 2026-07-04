"""Abstract base class for all static detectors."""

from abc import ABC, abstractmethod
from pathlib import Path

from repotricks.models.finding import Finding, Severity  # noqa: F401 — re-exported for convenience


class DetectorBase(ABC):
    """Abstract base class for static detection rules.

    Subclasses must define:
      - rule_id, severity, name, description (as properties or class attributes)
      - match() — the core detection logic
    """

    @property
    @abstractmethod
    def rule_id(self) -> str:
        """Unique rule identifier (e.g. 'SH001')."""

    @property
    @abstractmethod
    def severity(self) -> Severity:
        """Severity level of this rule."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Short human-readable name (e.g. 'shell-injection')."""

    @property
    @abstractmethod
    def description(self) -> str:
        """Longer description of what this rule detects."""

    @abstractmethod
    def match(self, content: str, filepath: Path) -> list[Finding]:
        """Run detection against file content.

        Args:
            content: The text content of the file.
            filepath: Path to the file (for context and relative display).

        Returns:
            List of Finding objects. Empty list means no issues detected.
        """
        ...

    def applicable_files(self) -> list[str]:
        """Glob patterns of files this detector applies to.

        Default matches all files. Override to restrict to specific extensions.
        """
        return ["*"]
