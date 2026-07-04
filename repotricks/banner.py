"""repotricks splash banner — shown on ``--version``.

Uses a 3-line figlet-pagga font for compact block-art rendering
with 24-bit gradient coloring (green → cyan).
"""

from __future__ import annotations

from rich.align import Align
from rich.color import Color
from rich.console import Console, Group, RenderableType
from rich.panel import Panel
from rich.style import Style
from rich.text import Text

# ── Figlet-pagga art for "repotricks" ────────────────────────────────

PAGGA_ART: list[str] = [
    "░█▀▄░█▀▀░█▀█░█▀█░▀█▀░█▀▄░▀█▀░█▀▀░█░█░█▀▀",
    "░█▀▄░█▀▀░█▀▀░█░█░░█░░█▀▄░░█░░█░░░█▀▄░▀▀█",
    "░▀░▀░▀▀▀░▀░░░▀▀▀░░▀░░▀░▀░▀▀▀░▀▀▀░▀░▀░▀▀▀",
]

TAGLINE = "Git Hook & IDE Task Threat Scanner"
META = "v0.2.1  ·  deep scan  ·  ai analysis  ·  osint dorks"


def _gradient_text(text: str, r1: int, g1: int, b1: int, r2: int, g2: int, b2: int, bold: bool = False) -> Text:
    """Return a Text with a per-character 24-bit gradient from (r1,g1,b1) to (r2,g2,b2)."""
    result = Text()
    n = len(text)
    for i, ch in enumerate(text):
        t = i / max(n - 1, 1)
        r = int(r1 + (r2 - r1) * t)
        g = int(g1 + (g2 - g1) * t)
        b = int(b1 + (b2 - b1) * t)
        result.append(ch, style=Style(color=Color.from_rgb(r, g, b), bold=bold))
    return result


def _render_art() -> Text:
    """Render the 3-line block art with a green → cyan gradient per character."""
    full = Text()
    for line in PAGGA_ART:
        full.append(_gradient_text(line, 0, 230, 100, 0, 200, 230))
        full.append("\n")
    return full


def render_banner() -> RenderableType:
    """Return the full splash banner as a Rich renderable."""
    art = _render_art()

    content = Group(
        Align(art, align="center"),
        Text(""),
        Align(
            Text(TAGLINE, style=Style(color=Color.from_rgb(100, 180, 160), italic=True)),
            align="center",
        ),
        Align(
            Text(META, style=Style(color=Color.from_rgb(70, 130, 120))),
            align="center",
        ),
    )

    return Panel(
        content,
        border_style=Style(color=Color.from_rgb(0, 190, 150)),
        padding=(1, 4),
        subtitle=Text(
            "  ──  supply-chain radar  ──  ",
            style=Style(color=Color.from_rgb(60, 150, 130), italic=True),
        ),
        subtitle_align="center",
    )


def show_banner() -> None:
    """Print the banner to stdout (for ``--version`` display)."""
    console = Console()
    console.print()
    console.print(render_banner())
    console.print()
