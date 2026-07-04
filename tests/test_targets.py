"""Tests for TargetDiscovery — scanning repos for hooks and configs."""

from pathlib import Path

import pytest

from repotricks.scanner.targets import discover


class TestDiscover:
    """Tests for the discover() function."""

    def test_returns_empty_dict_for_non_repo_path(self, tmp_path: Path):
        """Discovering a directory without .git returns empty dict."""
        results = discover(tmp_path)
        assert results == {}

    def test_discovers_git_hooks(self, tmp_path: Path):
        """Finds hook files inside .git/hooks/ (excluding .sample)."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh\necho lint")
        (git_hooks / "post-checkout").write_text("#!/bin/sh\necho checkout")
        # .sample files should be excluded
        (git_hooks / "pre-commit.sample").write_text("sample")

        results = discover(tmp_path)
        # Only non-sample hooks should be found
        hook_files = {str(p.relative_to(tmp_path)) for p in results}
        assert "pre-commit" in str(list(results.keys())[0]) or any(
            "pre-commit" in str(k) and ".sample" not in str(k) for k in results
        )
        assert all(".sample" not in str(k) for k in results)

    def test_discover_skips_sample_files(self, tmp_path: Path):
        """*.sample files in .git/hooks/ are excluded."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit.sample").write_text("sample content")
        (git_hooks / "commit-msg.sample").write_text("sample content")

        results = discover(tmp_path)
        assert len(results) == 0

    def test_discovers_vscode_tasks_json(self, tmp_path: Path):
        """Finds .vscode/tasks.json in the repo."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        # Create a real hook so .git is recognized
        (git_hooks / "pre-commit").write_text("#!/bin/sh")

        vscode = tmp_path / ".vscode"
        vscode.mkdir()
        (vscode / "tasks.json").write_text('{"version": "2.0.0"}')

        results = discover(tmp_path)
        task_keys = [k for k in results if "tasks.json" in str(k)]
        assert len(task_keys) == 1

    def test_discovers_vscode_settings_json(self, tmp_path: Path):
        """Finds .vscode/settings.json in the repo."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh")

        vscode = tmp_path / ".vscode"
        vscode.mkdir()
        (vscode / "settings.json").write_text('{"editor.tabSize": 4}')

        results = discover(tmp_path)
        setting_keys = [k for k in results if "settings.json" in str(k)]
        assert len(setting_keys) == 1

    def test_discovers_husky_hooks(self, tmp_path: Path):
        """Finds files in .husky/ directory."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh")

        husky = tmp_path / ".husky"
        husky.mkdir()
        (husky / "pre-commit").write_text("#!/bin/sh\nnpx lint-staged")
        (husky / "_").mkdir()
        (husky / "_" / "husky.sh").write_text("# husky helper")

        results = discover(tmp_path)
        husky_files = [k for k in results if ".husky" in str(k)]
        assert len(husky_files) >= 1

    def test_discovers_lefthook_yml(self, tmp_path: Path):
        """Finds lefthook.yml at repo root."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh")

        (tmp_path / "lefthook.yml").write_text("pre-commit:\n  commands:\n    lint:\n      run: echo ok")

        results = discover(tmp_path)
        lefthook_keys = [k for k in results if "lefthook.yml" in str(k)]
        assert len(lefthook_keys) == 1

    def test_discovers_pre_commit_config(self, tmp_path: Path):
        """Finds .pre-commit-config.yaml at repo root."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh")

        (tmp_path / ".pre-commit-config.yaml").write_text("repos:\n  - repo: https://github.com/pre-commit/pre-commit-hooks")

        results = discover(tmp_path)
        config_keys = [k for k in results if ".pre-commit-config.yaml" in str(k)]
        assert len(config_keys) == 1

    def test_discovers_githooks_directory(self, tmp_path: Path):
        """Finds hooks in .githooks/ directory at repo root."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh")

        githooks = tmp_path / ".githooks"
        githooks.mkdir()
        (githooks / "pre-commit").write_text("#!/bin/sh\necho custom hook")

        results = discover(tmp_path)
        githook_keys = [k for k in results if ".githooks" in str(k)]
        assert len(githook_keys) == 1

    def test_discovers_package_json(self, tmp_path: Path):
        """Finds package.json at repo root."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh")

        (tmp_path / "package.json").write_text('{"scripts": {"precommit": "lint-staged"}}')

        results = discover(tmp_path)
        pkg_keys = [k for k in results if "package.json" in str(k)]
        assert len(pkg_keys) == 1

    def test_all_discovered_files_have_content(self, tmp_path: Path):
        """All discovered files have non-empty string content."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh\necho hook")
        (git_hooks / "post-merge").write_text("#!/bin/sh\necho merged")

        results = discover(tmp_path)
        assert len(results) >= 2
        for content in results.values():
            assert isinstance(content, str)
            assert len(content) > 0

    def test_handles_git_dir_as_file(self, tmp_path: Path):
        """Handles submodule case where .git is a file pointing to gitdir."""
        git_hooks = tmp_path / "actual-git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh\necho submodule")

        # Write .git as pointer file
        (tmp_path / ".git").write_text("gitdir: actual-git\n")

        results = discover(tmp_path)
        assert len(results) >= 1

    def test_binary_file_does_not_crash(self, tmp_path: Path):
        """Binary files in hooks directory are handled gracefully."""
        git_hooks = tmp_path / ".git" / "hooks"
        git_hooks.mkdir(parents=True)
        (git_hooks / "pre-commit").write_text("#!/bin/sh")
        (git_hooks / "binary-hook").write_bytes(b"\x00\x01\x02\x03")

        results = discover(tmp_path)
        # At minimum, the text pre-commit should be there
        assert len(results) >= 1

    def test_non_existent_directory_returns_empty(self):
        """Discover on a non-existent path returns empty dict."""
        results = discover(Path("/nonexistent/path/12345"))
        assert results == {}
