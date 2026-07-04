"""Configuration management for repotricks.

Reads/writes ``~/.config/repotricks/config.toml`` with sensible defaults.
Priority: CLI flags > environment variables > config file > built-in defaults.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

# ── Default configuration ─────────────────────────────────────────────

DEFAULT_CONFIG: dict[str, Any] = {
    "ai": {
        "provider": "openai",
        "model": "openai/gpt-4o",
        "api_key": "",
    },
    "scan": {
        "severity": "medium",
        "include_devops": False,
        "ai_always": False,
    },
    "dork": {
        "github_token": "",
        "max_results": 10,
        "engine": "all",
    },
    "output": {
        "format": "terminal",
        "color": True,
    },
}

# ── Config path ───────────────────────────────────────────────────────


def get_config_dir() -> Path:
    """Return the config directory (``~/.config/repotricks``)."""
    xdg = os.environ.get("XDG_CONFIG_HOME", "")
    if xdg:
        base = Path(xdg)
    else:
        base = Path.home() / ".config"
    return base / "repotricks"


def get_config_path() -> Path:
    """Return the full path to the config file."""
    return get_config_dir() / "config.toml"


# ── Load ──────────────────────────────────────────────────────────────


def load_config() -> dict[str, Any]:
    """Load config from file, merged with defaults.

    Returns a full config dict with all keys present (missing file
    keys fall back to defaults).
    """
    config = _deep_copy(DEFAULT_CONFIG)
    cfg_path = get_config_path()

    if not cfg_path.exists():
        return config

    import tomllib

    try:
        raw = cfg_path.read_text(encoding="utf-8")
        parsed = tomllib.loads(raw)
        _deep_merge(config, parsed)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        import logging

        logging.getLogger("repotricks.config").warning(
            "Failed to parse %s: %s", cfg_path, exc
        )

    return config


# ── Save ──────────────────────────────────────────────────────────────


def save_config(config: dict[str, Any]) -> None:
    """Write *config* to the config file as TOML.

    Creates the config directory if it does not exist.  Empty values
    (``""``, ``None``, empty lists) are omitted from the output.
    """
    cfg_path = get_config_path()
    get_config_dir().mkdir(parents=True, exist_ok=True)

    lines: list[str] = [
        "# ── repotricks configuration ─────────────────────────────",
        f"# {cfg_path}",
        "# Priority: CLI flags > env vars > config file > defaults",
        "",
    ]

    for section, values in config.items():
        if not isinstance(values, dict):
            continue

        # Skip empty sections
        non_empty = {k: v for k, v in values.items() if v not in ("", None, [], {})}
        if not non_empty:
            continue

        lines.append(f"[{section}]")
        for key, val in non_empty.items():
            lines.append(f"{key} = {_toml_value(val)}")
        lines.append("")

    cfg_path.write_text("\n".join(lines), encoding="utf-8")


# ── Manipulation ──────────────────────────────────────────────────────


def set_value(config: dict[str, Any], key: str, value: str) -> str | None:
    """Set a nested config key (e.g. ``\"ai.provider\"`` → ``\"openai\"``).

    Returns an error message string on failure, or ``None`` on success.
    """
    parts = key.split(".")
    current = config

    for i, part in enumerate(parts[:-1]):
        if part not in current or not isinstance(current[part], dict):
            section_path = ".".join(parts[: i + 1])
            return f"Unknown section: {section_path}"
        current = current[part]

    leaf = parts[-1]
    if leaf not in current:
        return f"Unknown key: {key}"

    # Type-coerce the value to match the existing type
    existing = current[leaf]
    try:
        if isinstance(existing, bool):
            current[leaf] = value.lower() in ("true", "yes", "1", "on")
        elif isinstance(existing, int):
            current[leaf] = int(value)
        elif isinstance(existing, list):
            current[leaf] = [v.strip() for v in value.split(",") if v.strip()]
        else:
            current[leaf] = value
    except (ValueError, TypeError) as exc:
        return f"Invalid value for {key} (expected type {type(existing).__name__}): {exc}"

    return None


def unset_value(config: dict[str, Any], key: str) -> str | None:
    """Remove a config key by setting it to its default empty value.

    Returns an error message string on failure, or ``None`` on success.
    """
    parts = key.split(".")
    current = config

    for i, part in enumerate(parts[:-1]):
        if part not in current or not isinstance(current[part], dict):
            section_path = ".".join(parts[: i + 1])
            return f"Unknown section: {section_path}"
        current = current[part]

    leaf = parts[-1]
    if leaf not in current:
        return f"Unknown key: {key}"

    # Reset to the default empty value
    existing = current[leaf]
    if isinstance(existing, bool):
        current[leaf] = False
    elif isinstance(existing, int):
        current[leaf] = 0
    elif isinstance(existing, list):
        current[leaf] = []
    else:
        current[leaf] = ""

    return None


# ─── Init ─────────────────────────────────────────────────────────────


def init_config() -> dict[str, Any]:
    """Create and return a default config (no interactive prompts).

    Writes the file if it does not exist.  If it already exists,
    returns the existing config unchanged.
    """
    cfg_path = get_config_path()
    if cfg_path.exists():
        return load_config()

    save_config(DEFAULT_CONFIG)
    return _deep_copy(DEFAULT_CONFIG)


# ── Internal helpers ──────────────────────────────────────────────────


def _deep_copy(data: Any) -> Any:
    """Simple deep-copy for dicts/lists (no circular refs)."""
    import copy

    return copy.deepcopy(data)


def _deep_merge(base: dict, overlay: dict) -> None:
    """Recursively merge *overlay* into *base* (in-place).

    *overlay* values win; new keys from *overlay* are added to *base*.
    """
    for key, val in overlay.items():
        if key in base and isinstance(base[key], dict) and isinstance(val, dict):
            _deep_merge(base[key], val)
        else:
            base[key] = val


def _toml_value(val: Any) -> str:
    """Convert a Python value to TOML literal format."""
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, list):
        items = ", ".join(_toml_value(v) for v in val)
        return f"[{items}]"
    # String — quote it
    escaped = str(val).replace('"', '\\"')
    return f'"{escaped}"'
