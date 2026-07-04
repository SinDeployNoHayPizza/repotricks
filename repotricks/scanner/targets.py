"""Target discovery — finds hooks, configs, and manager files in a repo."""

from __future__ import annotations

import fnmatch
from pathlib import Path


def discover(
    repo_path: Path,
    *,
    require_git: bool = False,
) -> dict[Path, str]:
    """Scan *repo_path* for hook files, IDE configs, and hook-manager configs.

    Returns ``{filepath: text_content}`` for every discovered file.  Binary or
    unreadable files are silently skipped.

    Parameters
    ----------
    repo_path:
        Path to the repository or directory to scan.
    require_git:
        When ``True`` (default for ``scan``), returns an empty dict when
        *repo_path* is not a Git repository.  When ``False`` (useful for
        ``dork``), still scans for relevant config files even without
        ``.git/``.
    """
    files: dict[Path, str] = {}
    repo_path = repo_path.resolve()

    git_dir = _resolve_git_dir(repo_path)
    if git_dir is None and require_git:
        return files

    # 1. Git hooks (.git/hooks/* excluding *.sample)
    if git_dir is not None:
        hooks_dir = git_dir / "hooks"
        _collect_files(hooks_dir, files, exclude_pattern="*.sample")

    # 2. .githooks/ directory (custom hooks path)
    _collect_files(repo_path / ".githooks", files)

    # 3. VS Code configs
    for fname in ["tasks.json", "settings.json"]:
        vscode_file = repo_path / ".vscode" / fname
        if vscode_file.is_file():
            files[vscode_file] = _read(vscode_file)

    # 4. Husky hooks
    _collect_files(repo_path / ".husky", files)

    # 5. Hook manager configs
    for fname in [
        "lefthook.yml",
        "lefthook-local.yml",
        ".pre-commit-config.yaml",
    ]:
        fpath = repo_path / fname
        if fpath.is_file():
            files[fpath] = _read(fpath)

    # 6. package.json (npm scripts hooks)
    pkg_json = repo_path / "package.json"
    if pkg_json.is_file():
        files[pkg_json] = _read(pkg_json)

    return files


# ------------------------------------------------------------------
# Internal helpers
# ------------------------------------------------------------------


def _resolve_git_dir(repo_path: Path) -> Path | None:
    """Resolve the ``.git`` directory (handles submodule pointers).

    Returns ``None`` if *repo_path* is not a Git repository.
    """
    git_dir = repo_path / ".git"

    if git_dir.is_dir():
        return git_dir.resolve()

    # Submodule pointer file: ``gitdir: path/to/actual-git``
    if git_dir.is_file():
        try:
            content = git_dir.read_text(encoding="utf-8", errors="replace").strip()
            if content.startswith("gitdir:"):
                resolved = Path(content.split(":", 1)[1].strip())
                if resolved.is_absolute():
                    return resolved.resolve()
                return (git_dir.parent / resolved).resolve()
        except OSError:
            pass

    return None


def _collect_files(
    directory: Path,
    files: dict[Path, str],
    exclude_pattern: str | None = None,
) -> None:
    """Collect regular files from *directory* into *files*.

    Subdirectories and files matching *exclude_pattern* are skipped.
    """
    if not directory.is_dir():
        return

    for fpath in sorted(directory.iterdir()):
        if not fpath.is_file():
            continue
        if exclude_pattern and fnmatch.fnmatch(fpath.name, exclude_pattern):
            continue
        content = _read(fpath)
        if content is not None:
            files[fpath] = content


def _read(path: Path) -> str | None:
    """Safely read a text file.  Returns ``None`` on failure."""
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except (OSError, UnicodeDecodeError):
        return None
