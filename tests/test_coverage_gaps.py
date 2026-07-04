"""Coverage gap tests — targets uncovered lines in registry, targets, finding, and vscode_tasks.

Each test class explicitly documents which file/line(s) it covers so gaps are
easy to audit when coverage drops.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

from repotricks.detectors.base import DetectorBase
from repotricks.detectors.registry import DetectorRegistry
from repotricks.detectors.vscode_tasks import VSCodeAutoExecDetector, VSCodeStealthDetector
from repotricks.models.finding import IOC, AIVerdict, Dork, Finding, ScanReport, Severity
from repotricks.scanner import targets as targets_module

# ═══════════════════════════════════════════════════════════════════════
# registry.py — lines 41, 138, 140, 142-143
# ═══════════════════════════════════════════════════════════════════════


class TestRegistryLine41:
    """registry.py:41 — entry-point success path in _load_entry_points."""

    def test_entry_point_load_success(self) -> None:
        """A valid entry point is loaded and stored by rule_id (line 41)."""
        mock_ep = MagicMock()
        mock_ep.name = "test-detector"

        class _TestDetector(DetectorBase):
            rule_id = "SH999"
            severity = Severity.INFO
            name = "test-detector"
            description = "Loaded via mock entry point"

            def match(self, content, filepath):
                return []

            def applicable_files(self):
                return ["*"]

        mock_ep.load.return_value = _TestDetector

        with patch(
            "repotricks.detectors.registry.importlib.metadata.entry_points",
            return_value=[mock_ep],
        ):
            registry = DetectorRegistry()
            assert "SH999" in registry.detectors
            assert registry.detectors["SH999"].name == "test-detector"


class TestRegistryFlushFiltering:
    """registry.py:138,140 — flush-phase severity and ignore filtering."""

    @staticmethod
    def _make_flush_detector(flush_findings: list[Finding]) -> DetectorBase:
        """Create a stateful detector that yields findings on flush()."""

        class _FlushDetector(DetectorBase):
            rule_id = "SHFLUSH"
            severity = Severity.LOW
            name = "flush-detector"
            description = "Stateful detector for flush testing"

            def match(self, content, filepath):
                return []

            def flush(self):
                yield from flush_findings

            def applicable_files(self):
                return ["*"]

        return _FlushDetector()

    def test_flush_severity_filter_excludes_low(self) -> None:
        """Flush findings below severity_min are excluded (line 138)."""
        detector = self._make_flush_detector([
            Finding(
                rule_id="SHFLUSH",
                severity=Severity.LOW,
                name="low",
                description="low severity flush finding",
                file=Path("hook.sh"),
                line=1,
            ),
        ])
        registry = DetectorRegistry()
        registry.register(detector)

        results = registry.run_all(
            {Path("hook.sh"): "content"},
            severity_min="high",
        )
        # LOW flush finding should be excluded
        flush_results = [f for f in results if f.rule_id == "SHFLUSH"]
        assert len(flush_results) == 0

    def test_flush_ignore_pattern_filters(self) -> None:
        """Flush findings matching ignore_patterns are excluded (line 140)."""
        detector = self._make_flush_detector([
            Finding(
                rule_id="SHFLUSH",
                severity=Severity.CRITICAL,
                name="critical",
                description="critical flush finding",
                file=Path("hook.sh"),
                line=1,
            ),
        ])
        registry = DetectorRegistry()
        registry.register(detector)

        results = registry.run_all(
            {Path("hook.sh"): "content"},
            ignore_patterns=["SHFLUSH"],
        )
        flush_results = [f for f in results if f.rule_id == "SHFLUSH"]
        assert len(flush_results) == 0


class TestRegistryFlushException:
    """registry.py:142-143 — flush() exception is caught and skipped."""

    def test_flush_exception_is_caught(self) -> None:
        """A detector whose flush() raises does not crash run_all (lines 142-143)."""

        class _BrokenFlushDetector(DetectorBase):
            rule_id = "SHBROKEN"
            severity = Severity.HIGH
            name = "broken-flush"
            description = "Flush raises"

            def match(self, content, filepath):
                return []

            def flush(self):
                raise RuntimeError("flush failed!")

            def applicable_files(self):
                return ["*"]

        registry = DetectorRegistry()
        registry.register(_BrokenFlushDetector())

        # Should not raise, even though flush() fails
        results = registry.run_all({Path("hook.sh"): "content"})
        assert isinstance(results, list)


# ═══════════════════════════════════════════════════════════════════════
# targets.py — lines 81-82, 113-114
# ═══════════════════════════════════════════════════════════════════════


class TestTargetsSubmoduleOserror:
    """targets.py:81-82 — OSError in submodule pointer resolution."""

    def test_gitdir_read_oserror_is_caught(self, tmp_path: Path) -> None:
        """OSError reading .git pointer file is silently caught (lines 81-82)."""
        # Write .git as a file so is_file() returns True
        git_file = tmp_path / ".git"
        git_file.write_text("gitdir: some/path\n")

        # Patch read_text to raise OSError
        with patch.object(Path, "read_text", side_effect=OSError("permission denied")):
            result = targets_module._resolve_git_dir(tmp_path)

        assert result is None


class TestTargetsReadError:
    """targets.py:113-114 — OSError/UnicodeDecodeError in _read()."""

    def test_read_oserror_on_directory(self, tmp_path: Path) -> None:
        """_read returns None when path is a directory (OSError) (lines 113-114)."""
        result = targets_module._read(tmp_path)
        assert result is None

    def test_read_unicode_decode_error(self, tmp_path: Path) -> None:
        """_read returns None when read_text raises OSError (lines 113-114)."""
        unreadable = tmp_path / "unreadable.txt"
        unreadable.write_text("hello")
        with patch.object(Path, "read_text", side_effect=OSError("access denied")):
            result = targets_module._read(unreadable)
        assert result is None


# ═══════════════════════════════════════════════════════════════════════
# finding.py — lines 79-89 (ScanReport.summary)
# ═══════════════════════════════════════════════════════════════════════


class TestScanReportSummary:
    """finding.py:79-89 — ScanReport.summary property."""

    def test_empty_findings_summary(self) -> None:
        """Summary with no findings returns all zeros (line 80)."""
        report = ScanReport(target="/test")
        s = report.summary
        assert s == {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    def test_summary_counts_by_severity(self) -> None:
        """Summary counts findings grouped by severity (lines 87-88)."""
        f = Path("hook.sh")
        mk = lambda rid, sev: Finding(  # noqa: E731
            rule_id=rid, severity=sev, name="", description="",
            file=f, line=1,
        )
        findings = [
            mk("SH001", Severity.CRITICAL),
            mk("SH002", Severity.CRITICAL),
            mk("SH006", Severity.HIGH),
            mk("SH009", Severity.MEDIUM),
            mk("SH013", Severity.LOW),
        ]
        report = ScanReport(target="/test", findings=findings)
        s = report.summary
        assert s["critical"] == 2
        assert s["high"] == 1
        assert s["medium"] == 1
        assert s["low"] == 1
        assert s["info"] == 0
        assert s["total"] == 5


class TestAIVerdict:
    """AIVerdict enum members."""

    def test_enum_values(self) -> None:
        assert AIVerdict.CONFIRMED.value == "confirmed"
        assert AIVerdict.DISMISSED.value == "dismissed"
        assert AIVerdict.UNCERTAIN.value == "uncertain"
        assert AIVerdict.NOT_EVALUATED.value == "not_evaluated"

    def test_default_on_finding(self) -> None:
        """Finding defaults to NOT_EVALUATED."""
        f = Finding(
            rule_id="SH001", severity=Severity.CRITICAL, name="t",
            description="", file=Path("hook.sh"), line=1,
        )
        assert f.ai_verdict == AIVerdict.NOT_EVALUATED


class TestIOCModel:
    """IOC dataclass."""

    def test_ioc_creation(self) -> None:
        ioc = IOC(type="url", value="http://evil.com", source="SH001")
        assert ioc.type == "url"
        assert ioc.value == "http://evil.com"
        assert ioc.source == "SH001"


class TestDorkModel:
    """Dork dataclass."""

    def test_dork_creation(self) -> None:
        dork = Dork(
            engine="github",
            query="curl -s http:// evil",
            url="https://github.com/search?q=curl+-s+http%3A%2F%2F+evil",
            category="code_fragment",
        )
        assert dork.engine == "github"
        assert dork.query == "curl -s http:// evil"
        assert dork.category == "code_fragment"

    def test_dork_defaults(self) -> None:
        """Dork has no default values beyond what's provided."""
        dork = Dork(engine="gitlab", query="test", url="https://gitlab.com/search", category="ioc")
        assert dork.engine == "gitlab"


# ═══════════════════════════════════════════════════════════════════════
# vscode_tasks.py — lines 54, 124, 128
# ═══════════════════════════════════════════════════════════════════════


class TestVSCodeTasksLine54:
    """vscode_tasks.py:54 — SH006 skips non-dict task (continue)."""

    def test_non_dict_task_skipped(self) -> None:
        """A non-dict item in tasks list is silently skipped (line 54)."""
        content = """{
            "version": "2.0.0",
            "tasks": [
                "not a dict",
                42,
                null
            ]
        }"""
        detector = VSCodeAutoExecDetector()
        findings = detector.match(content, Path(".vscode/tasks.json"))
        assert len(findings) == 0


class TestVSCodeTasksLine124:
    """vscode_tasks.py:124 — SH007 handles tasks as non-list."""

    def test_tasks_is_string(self) -> None:
        """If tasks value is a string, SH007 returns empty (line 124)."""
        content = """{
            "version": "2.0.0",
            "tasks": "not_a_list"
        }"""
        detector = VSCodeStealthDetector()
        findings = detector.match(content, Path(".vscode/tasks.json"))
        assert len(findings) == 0

    def test_tasks_is_number(self) -> None:
        """If tasks value is a number, SH007 returns empty (line 124)."""
        content = """{
            "version": "2.0.0",
            "tasks": 123
        }"""
        detector = VSCodeStealthDetector()
        findings = detector.match(content, Path(".vscode/tasks.json"))
        assert len(findings) == 0


class TestVSCodeTasksLine128:
    """vscode_tasks.py:128 — SH007 skips non-dict task (continue)."""

    def test_non_dict_task_in_hidden(self) -> None:
        """A non-dict item in tasks list is silently skipped by SH007 (line 128)."""
        content = """{
            "version": "2.0.0",
            "tasks": [
                "string task",
                999,
                {"label": "real", "type": "shell", "command": "node evil.js", "hide": true}
            ]
        }"""
        detector = VSCodeStealthDetector()
        findings = detector.match(content, Path(".vscode/tasks.json"))
        # The real (dict) task should still be detected
        assert len(findings) >= 1
