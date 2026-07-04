"""Tests for DetectorBase and DetectorRegistry."""

from pathlib import Path

import pytest

from repotricks.detectors.base import DetectorBase
from repotricks.detectors.registry import DetectorRegistry
from repotricks.models.finding import Finding, Severity


class MockDetector(DetectorBase):
    """Test detector that matches all .sh files with a fixed finding."""

    rule_id = "SH000"
    severity = Severity.HIGH
    name = "mock-detector"
    description = "Test detector for unit tests"

    def match(self, content: str, filepath: Path) -> list[Finding]:
        return [
            Finding(
                rule_id=self.rule_id,
                severity=self.severity,
                name=self.name,
                description=self.description,
                file=filepath,
                line=1,
                match="mock match",
            )
        ]

    def applicable_files(self) -> list[str]:
        return ["*.sh"]


class LowSeverityDetector(DetectorBase):
    """Test detector with LOW severity for filter tests."""

    rule_id = "SH999"
    severity = Severity.LOW
    name = "low-severity"
    description = "Low severity test"

    def match(self, content: str, filepath: Path) -> list[Finding]:
        return [
            Finding(
                rule_id=self.rule_id,
                severity=self.severity,
                name=self.name,
                description=self.description,
                file=filepath,
                line=2,
                match="low match",
            )
        ]

    def applicable_files(self) -> list[str]:
        return ["*"]


class TestDetectorBase:
    """Tests for the abstract base class contract."""

    def test_cannot_instantiate_abstract(self):
        """DetectorBase cannot be instantiated directly — it's abstract."""
        with pytest.raises(TypeError):
            DetectorBase()  # type: ignore[abstract]

    def test_concrete_subclass_is_runnable(self):
        """A concrete subclass with all abstract members works."""
        detector = MockDetector()
        assert detector.rule_id == "SH000"
        assert detector.severity == Severity.HIGH
        assert detector.name == "mock-detector"
        assert detector.description == "Test detector for unit tests"

    def test_match_returns_list_of_findings(self):
        """match() returns a list of Finding objects."""
        detector = MockDetector()
        results = detector.match("echo hello", Path("test.sh"))
        assert isinstance(results, list)
        assert all(isinstance(f, Finding) for f in results)

    def test_default_applicable_files_is_wildcard(self):
        """Default applicable_files() returns ['*'] matching all files."""
        detector = LowSeverityDetector()
        assert detector.applicable_files() == ["*"]

    def test_applicable_files_matches_extension(self):
        """Custom applicable_files filters which files the detector runs on."""
        detector = MockDetector()
        patterns = detector.applicable_files()
        assert Path("hook.sh").match(patterns[0])
        assert not Path("hook.json").match(patterns[0])


class TestDetectorRegistry:
    """Tests for the registry — registration, loading, and run_all."""

    def test_empty_initialization(self):
        """Registry starts with no detectors loaded."""
        registry = DetectorRegistry()
        assert registry.detectors == {}

    def test_register_adds_detector(self):
        """register() adds a detector keyed by rule_id."""
        registry = DetectorRegistry()
        detector = MockDetector()
        registry.register(detector)
        assert registry.detectors["SH000"] is detector

    def test_run_all_empty_files_returns_empty(self):
        """run_all with no files returns an empty list."""
        registry = DetectorRegistry()
        registry.register(MockDetector())
        assert registry.run_all({}) == []

    def test_run_all_returns_findings(self):
        """run_all with matching files returns findings from applicable detectors."""
        registry = DetectorRegistry()
        registry.register(MockDetector())
        results = registry.run_all({Path("hook.sh"): "echo hello"})
        assert len(results) == 1
        assert results[0].rule_id == "SH000"
        assert results[0].line == 1

    def test_run_all_respects_applicable_files_filter(self):
        """Detectors only run on files matching their applicable_files patterns."""
        registry = DetectorRegistry()
        registry.register(MockDetector())  # only *.sh
        results = registry.run_all(
            {
                Path("hook.sh"): "echo hello",
                Path("tasks.json"): '{"version": "2.0.0"}',
            }
        )
        # Only hook.sh should produce a finding
        assert len(results) == 1
        assert results[0].file.name == "hook.sh"

    def test_run_all_empty_when_no_detectors(self):
        """With no registered detectors, run_all returns empty."""
        registry = DetectorRegistry()
        results = registry.run_all({Path("hook.sh"): "echo hello"})
        assert results == []

    def test_severity_filter_excludes_lower(self):
        """severity_min filters out findings below the threshold."""
        registry = DetectorRegistry()
        registry.register(MockDetector())       # HIGH
        registry.register(LowSeverityDetector())  # LOW
        results = registry.run_all(
            {Path("hook.sh"): "echo hello"},
            severity_min="high",
        )
        # Only HIGH should be included
        rule_ids = {f.rule_id for f in results}
        assert "SH000" in rule_ids
        assert "SH999" not in rule_ids

    def test_severity_filter_includes_equal_and_above(self):
        """severity_min includes findings at the same or higher severity."""
        registry = DetectorRegistry()
        registry.register(MockDetector())       # HIGH
        registry.register(LowSeverityDetector())  # LOW
        results = registry.run_all(
            {Path("hook.sh"): "echo hello"},
            severity_min="low",
        )
        # Both should be included
        assert len(results) == 2

    def test_ignore_pattern_filters_rule_ids(self):
        """ignore_patterns skips findings matching the regex on rule_id."""
        registry = DetectorRegistry()
        registry.register(MockDetector())       # SH000
        registry.register(LowSeverityDetector())  # SH999
        results = registry.run_all(
            {Path("hook.sh"): "echo hello"},
            ignore_patterns=["SH000"],
        )
        # Only SH999 should remain
        assert len(results) == 1
        assert results[0].rule_id == "SH999"

    def test_ignore_pattern_regex_support(self):
        """ignore_patterns supports regex patterns, not just exact strings."""
        registry = DetectorRegistry()
        registry.register(MockDetector())       # SH000
        registry.register(LowSeverityDetector())  # SH999
        results = registry.run_all(
            {Path("hook.sh"): "echo hello"},
            ignore_patterns=["SH.*"],
        )
        # Both should be filtered out
        assert results == []

    def test_results_sorted_by_severity_then_line(self):
        """Results sort critical-first, then by line number."""
        registry = DetectorRegistry()

        class CriticalDetector(DetectorBase):
            rule_id = "SH998"
            severity = Severity.CRITICAL
            name = "critical"
            description = "Critical"

            def match(self, content, filepath):
                return [Finding(
                    rule_id=self.rule_id, severity=self.severity,
                    name=self.name, description=self.description,
                    file=filepath, line=5,
                )]

            def applicable_files(self):
                return ["*"]

        registry.register(LowSeverityDetector())  # LOW line 2
        registry.register(CriticalDetector())      # CRITICAL line 5
        registry.register(MockDetector())          # HIGH line 1

        results = registry.run_all({Path("test.sh"): "data"})
        # Order: CRITICAL (5), HIGH (1), LOW (2)
        severity_order = [r.severity for r in results]
        assert severity_order == [Severity.CRITICAL, Severity.HIGH, Severity.LOW]
        # Within same severity, by line
        assert results[0].line == 5  # CRITICAL
        assert results[1].line == 1  # HIGH
        assert results[2].line == 2  # LOW

    def test_malformed_content_does_not_crash(self):
        """Exception in match() is caught and skipped for that detector."""

        class BuggyDetector(DetectorBase):
            rule_id = "SHXXX"
            severity = Severity.HIGH
            name = "buggy"
            description = "Raises on match"

            def match(self, content, filepath):
                raise ValueError("oops")

        registry = DetectorRegistry()
        registry.register(MockDetector())
        registry.register(BuggyDetector())
        # Should not crash — BuggyDetector's exception is caught
        results = registry.run_all({Path("hook.sh"): "echo hello"})
        assert len(results) == 1
        assert results[0].rule_id == "SH000"

    def test_registry_detectors_returns_copy(self):
        """The detectors property returns a copy, not the internal dict."""
        registry = DetectorRegistry()
        registry.register(MockDetector())
        d = registry.detectors
        d.clear()
        # Internal dict should be unaffected
        assert len(registry.detectors) == 1
