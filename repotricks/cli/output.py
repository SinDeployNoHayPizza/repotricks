"""Output renderers: Rich terminal, JSON, and SARIF formatters."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from repotricks import __version__


def render_terminal(report: dict[str, Any]) -> str:
    """Render report to Rich-formatted terminal string."""
    # TODO: implement Rich tree/table rendering
    return str(report)


def render_json(report: dict[str, Any]) -> str:
    """Serialize report to JSON."""
    import json

    return json.dumps(report, indent=2, default=str)


def render_sarif(report: dict[str, Any]) -> str:
    """Convert report to SARIF 2.1.0 format."""
    # TODO: implement full SARIF conversion
    import json

    sarif: dict[str, Any] = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/2.1.0/sarif-2-1/schema.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "repotricks",
                        "version": report.get("version", __version__),
                        "informationUri": "https://github.com/SinDeployNoHayPizza/repotricks",
                    }
                },
                "results": [],
            }
        ],
    }
    return json.dumps(sarif, indent=2, default=str)


def write_output(content: str, path: Path) -> None:
    """Write content to a file."""
    path.write_text(content)
