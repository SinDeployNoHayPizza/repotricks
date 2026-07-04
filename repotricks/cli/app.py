"""Typer CLI application for repotricks."""

from __future__ import annotations

import json
import logging
import sys
import time
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table
from rich.tree import Tree

from repotricks.models.finding import Severity
from repotricks.models.report import ScanReport

logger = logging.getLogger("repotricks")

app = typer.Typer(
    name="repotricks",
    help="Analyze Git repositories for malicious hooks and IDE task auto-execution.",
    no_args_is_help=True,
)
# Send console progress to stderr so structured output (JSON, SARIF) on stdout is clean
console = Console(stderr=True, force_terminal=False, color_system=None)


def _write_stdout(text: str) -> None:
    """Write raw text to stdout (no Rich wrapping)."""
    sys.stdout.write(text)
    sys.stdout.write("\n")
    sys.stdout.flush()

# ── Severity labels for display ──────────────────────────────────────
_SEVERITY_STYLES: dict[str, str] = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "white",
}


def _version_callback(version: bool) -> None:
    """Print banner + version and exit. Used as an eager callback so Typer
    processes it before validating subcommands."""
    if version:
        from repotricks import __version__
        from repotricks.banner import show_banner

        show_banner()
        console.print(f"[bold]repotricks[/bold] v{__version__}")
        raise typer.Exit()


@app.callback()
def callback(
    version: bool = typer.Option(
        False,
        "--version",
        "-V",
        help="Show version and exit.",
        is_eager=True,
        callback=_version_callback,
    ),
) -> None:
    """repotricks — Malicious Git hook & IDE task analyzer."""


# ═══════════════════════════════════════════════════════════════════════
# scan command
# ═══════════════════════════════════════════════════════════════════════


def _resolve_scan_target(target: str) -> Path:
    """Resolve a scan target to a local path.

    Accepts:
      - Local path (relative or absolute)
      - git remote URL (https://, http://, git@, ssh://)

    For remote URLs: clones to a temporary directory with ``--no-checkout``,
    returns the temp path, and registers cleanup.

    For local paths: resolves to an absolute path, validates existence.
    Path resolution is OS-agnostic (uses ``pathlib``).
    """
    # Detect remote URLs
    _REMOTE_PATTERNS = ("https://", "http://", "git@", "ssh://", "git://", "ftps://", "ftp://")
    if target.startswith(_REMOTE_PATTERNS):
        import shutil
        import subprocess
        import tempfile

        tmp_dir = Path(tempfile.mkdtemp(prefix="repotricks-scan-"))
        console.print(f"  [dim]Cloning (no-checkout) from {target}...[/dim]")

        try:
            subprocess.run(
                ["git", "clone", "--no-checkout", target, str(tmp_dir)],
                capture_output=True,
                text=True,
                timeout=120,
                check=True,
            )
        except subprocess.CalledProcessError as exc:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            console.print(
                f"  [red]Failed to clone {target}[/red]\n"
                f"  [dim]{exc.stderr.strip()}[/dim]"
            )
            raise typer.Exit(code=1)
        except FileNotFoundError:
            shutil.rmtree(tmp_dir, ignore_errors=True)
            console.print(
                "  [red]git not found — install Git to scan remote URLs.[/red]"
            )
            raise typer.Exit(code=1)

        # HACK: stash the tmp_dir for cleanup on interpreter exit
        import atexit

        def _cleanup() -> None:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        atexit.register(_cleanup)

        return tmp_dir

    # Local path
    resolved = Path(target).resolve()

    if not resolved.exists():
        console.print(
            f"[red]Error:[/red] Path does not exist: [bold]{target}[/bold]\n"
            f"  [dim]Provide a valid local path or a remote git URL "
            f"(https://, git@, ssh://)[/dim]"
        )
        raise typer.Exit(code=2)

    if not resolved.is_dir():
        console.print(
            f"[red]Error:[/red] Not a directory: [bold]{target}[/bold]\n"
            f"  [dim]Provide a directory (the root of a git repository).[/dim]"
        )
        raise typer.Exit(code=2)

    return resolved


@app.command()
def scan(
    target: str = typer.Argument(
        ...,
        help="Local path or remote git URL (https://, git@, ssh://) to scan.",
    ),
    ai: bool = typer.Option(
        False, "--ai", help="Enable AI-powered analysis via LiteLLM."
    ),
    severity: str = typer.Option(
        "medium",
        "--severity",
        help="Minimum severity level to report: critical, high, medium, low, info.",
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Output results as JSON."
    ),
    sarif_output: bool = typer.Option(
        False, "--sarif", help="Output results as SARIF."
    ),
    output: Optional[Path] = typer.Option(
        None, "-o", "--output", help="Write output to file."
    ),
    include_devops: bool = typer.Option(
        False, "--include-devops", help="Also scan .github/workflows/ files."
    ),
    ignore: Optional[list[str]] = typer.Option(
        None, "--ignore", help="Ignore findings matching rule ID regex (can repeat)."
    ),
    quiet: bool = typer.Option(
        False, "--quiet", help="Suppress progress output."
    ),
) -> None:
    """Analyze a local or remote Git repository for malicious hooks and configurations.

    Accepts a local directory path or a remote git URL (https://, git@, ssh://).
    Remote URLs are cloned with --no-checkout before scanning.
    """
    start_time = time.perf_counter()
    resolved_path = _resolve_scan_target(target)

    # Auto-suppress progress output when emitting structured formats
    quiet = quiet or json_output or sarif_output

    if not quiet:
        console.print(f"[bold]Scanning[/bold] {resolved_path}")

    # 1. Discover target files
    from repotricks.scanner.targets import discover

    files = discover(resolved_path, require_git=True)

    if not files and not quiet:
        dot_git = resolved_path / ".git"
        if not dot_git.exists():
            console.print(
                "  [yellow]No .git directory found — not a Git repository.[/yellow]\n"
                "  [dim]Tip: Use [bold]repotricks clone <url>[/bold] to scan a remote "
                "repository safely.[/dim]"
            )

    if not quiet:
        console.print(f"  Found [bold]{len(files)}[/bold] file(s) to analyze")

    # 2. Create registry and run all detectors
    from repotricks.detectors.registry import DetectorRegistry

    registry = DetectorRegistry()
    detector_count = len(registry.detectors)

    # Manual registration fallback — used when entry-point loading fails or
    # when entry points reference modules instead of classes (pre-alpha).
    _register_core_detectors(registry, quiet)
    detector_count = len(registry.detectors)

    if not quiet:
        console.print(f"  Loaded [bold]{detector_count}[/bold] detector(s)")

    findings = registry.run_all(
        files,
        severity_min=severity,
        ignore_patterns=ignore,
    )

    # 2b. AI analysis (optional)
    ai_provider: str | None = None
    ai_model: str | None = None
    if ai and findings:
        if not quiet:
            console.print("  Running AI analysis via LiteLLM...")

        from repotricks.ai.engine import AIEngine

        try:
            engine = AIEngine(provider=None, model=None)  # reads env vars
            findings = engine.analyze_findings(findings)
            ai_provider = engine.provider
            ai_model = engine.model
            confirmed = sum(
                1 for f in findings if f.ai_verdict.value == "confirmed"
            )
            dismissed = sum(
                1 for f in findings if f.ai_verdict.value == "dismissed"
            )
            uncertain = sum(
                1 for f in findings if f.ai_verdict.value == "uncertain"
            )
            if not quiet:
                console.print(
                    f"  AI verdicts: [green]{confirmed} confirmed[/green], "
                    f"[yellow]{uncertain} uncertain[/yellow], "
                    f"[dim]{dismissed} dismissed[/dim] "
                    f"([dim]{engine.model}[/dim])"
                )
        except Exception as exc:
            logger.warning("AI analysis failed: %s", exc)
            if not quiet:
                console.print(f"  [yellow]AI analysis skipped: {exc}[/yellow]")

    # 3. Build report
    report = ScanReport(
        target=str(resolved_path),
        ai_enabled=ai,
        ai_provider=ai_provider or "",
        ai_model=ai_model or "",
        findings=findings,
    )
    summary = report.summary
    elapsed = time.perf_counter() - start_time

    # 4. Render output
    output_str: str | None = None

    if json_output:
        output_str = _render_json(report)
        if output:
            from repotricks.cli.output import write_output

            write_output(output_str, output)
            if not quiet:
                console.print(f"\n  Results written to [bold]{output}[/bold]")
        else:
            _write_stdout(output_str)
        if not quiet:
            _print_summary(summary, elapsed)
        return
    elif sarif_output:
        from repotricks.cli.output import render_sarif

        output_str = render_sarif(_report_to_dict(report))
        if output:
            from repotricks.cli.output import write_output

            write_output(output_str, output)
            if not quiet:
                console.print(f"\n  Results written to [bold]{output}[/bold]")
        else:
            _write_stdout(output_str)
        if not quiet:
            _print_summary(summary, elapsed)
        return
    else:
        # Terminal rendering
        if not quiet:
            _render_terminal(findings, summary)
        # Write JSON to file if --output is given without --json
        if output:
            json_str = _render_json(report)
            from repotricks.cli.output import write_output

            write_output(json_str, output)
            if not quiet:
                console.print(f"\n  Results written to [bold]{output}[/bold]")

    if not quiet:
        _print_summary(summary, elapsed)


# ═══════════════════════════════════════════════════════════════════════
# clone command
# ═══════════════════════════════════════════════════════════════════════


@app.command()
def clone(
    url: str = typer.Argument(..., help="Remote Git repository URL to clone and scan."),
    ai: bool = typer.Option(
        False, "--ai", help="Enable AI-powered analysis via LiteLLM."
    ),
    severity: str = typer.Option(
        "medium", "--severity", help="Minimum severity level to report."
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Output results as JSON."
    ),
    sarif_output: bool = typer.Option(
        False, "--sarif", help="Output results as SARIF."
    ),
    output: Optional[Path] = typer.Option(
        None, "-o", "--output", help="Write output to file."
    ),
    force: bool = typer.Option(
        False,
        "--force",
        help="Checkout even if threats are found (use with caution).",
    ),
    tmp_dir: Optional[Path] = typer.Option(
        None, "--tmp-dir", help="Temporary directory for clone operation.",
    ),
) -> None:
    """Safely clone a remote repository: --no-checkout -> scan -> conditional checkout."""
    console.print(f"[bold]Safe cloning[/bold] {url}")
    console.print("[dim]Not yet implemented -- this is a scaffold.[/dim]")
    console.print("\n[green]OK[/green] Pre-clone scanning will run here.")


# ═══════════════════════════════════════════════════════════════════════
# dork command
# ═══════════════════════════════════════════════════════════════════════


@app.command()
def dork(
    target: str = typer.Argument(
        ..., help="Local path or remote URL of a positive repository."
    ),
    ai: bool = typer.Option(
        False, "--ai", help="Use AI to confirm findings and refine dork queries."
    ),
    find_similar: bool = typer.Option(
        False,
        "--find-similar",
        help="Generate dorks to find repos using the same techniques.",
    ),
    execute: bool = typer.Option(
        False, "--execute", help="Run dorks against GitHub API (requires token)."
    ),
    engine: str = typer.Option(
        "all", "--engine", help="Target search engine: github, gitlab, all."
    ),
    json_output: bool = typer.Option(
        False, "--json", help="Output results as JSON."
    ),
    sarif_output: bool = typer.Option(
        False, "--sarif", help="Output results as SARIF."
    ),
    output: Optional[Path] = typer.Option(
        None, "-o", "--output", help="Write output to file."
    ),
) -> None:
    """Generate search dorks from a repository that tested positive.

    Scans the target (local path or remote URL) with the full detector
    suite, then converts findings into structural dorks for
    GitHub Code Search, GitLab, and generic code search engines.

    Dorks target the *mechanism* — the hook, task, or config that
    enables execution — not IPs, domains, or URLs (which change per
    repository).

    Use --ai to let the LLM confirm or dismiss findings before dork
    generation; only confirmed/uncertain findings produce dorks.
    Use --execute with a GITHUB_TOKEN to run generated dorks
    automatically against the GitHub Search API.
    """
    start_time = time.perf_counter()
    resolved_path = _resolve_scan_target(target)
    quiet = json_output or sarif_output

    if not quiet:
        console.print(f"[bold]Scanning[/bold] {resolved_path} for dork generation")

    # 1. Discover files (no .git/ required — useful for dumping dorks from
    #    findings on any directory)
    from repotricks.scanner.targets import discover

    files = discover(resolved_path, require_git=False)
    if not files and not quiet:
        console.print("  [yellow]No relevant config/hook files found.[/yellow]")
    if not quiet:
        console.print(f"  Found [bold]{len(files)}[/bold] file(s)")

    # 2. Run detectors
    from repotricks.detectors.registry import DetectorRegistry

    registry = DetectorRegistry()
    _register_core_detectors(registry, quiet)
    findings = registry.run_all(files, severity_min="info")

    if not quiet:
        console.print(f"  Found [bold]{len(findings)}[/bold] finding(s)")

    # 2b. AI analysis (optional) — filters findings before dork generation
    dork_findings: list = findings
    if ai and findings:
        if not quiet:
            console.print("  Running AI analysis to refine dorks...")

        from repotricks.ai.engine import AIEngine

        try:
            engine_ai = AIEngine(provider=None, model=None)
            analyzed = engine_ai.analyze_findings(findings)

            # Only confirmed and uncertain findings produce dorks
            dork_findings = [
                f for f in analyzed
                if f.ai_verdict.value in ("confirmed", "uncertain")
            ]
            dismissed_count = sum(
                1 for f in analyzed if f.ai_verdict.value == "dismissed"
            )

            if not quiet:
                verdict_summary = (
                    f"  AI: {sum(1 for f in analyzed if f.ai_verdict.value == 'confirmed')} confirmed, "
                    f"{sum(1 for f in analyzed if f.ai_verdict.value == 'uncertain')} uncertain, "
                    f"{dismissed_count} dismissed"
                )
                if engine_ai.model:
                    verdict_summary += f" ({engine_ai.model})"
                console.print(verdict_summary)

        except Exception as exc:
            logger.warning("AI analysis failed: %s", exc)
            if not quiet:
                console.print(f"  [yellow]AI analysis skipped: {exc}[/yellow]")

    # 3. Generate dorks (from filtered findings)
    from repotricks.dork.generator import DorkGenerator

    generator = DorkGenerator(min_severity="info")
    dorks = generator.from_findings(dork_findings, engine=engine)

    if not quiet:
        console.print(f"  Generated [bold]{len(dorks)}[/bold] dork(s)")

    # 4. Optional: execute dorks against GitHub API
    if execute:
        dorks = _execute_dorks(dorks, quiet=quiet)

    # 5. Render output
    elapsed = time.perf_counter() - start_time

    if json_output:
        _render_dork_json(dorks, elapsed, output)
    elif sarif_output:
        _render_dork_sarif(dorks, elapsed, output)
    else:
        _render_dork_terminal(dorks, target, elapsed, output)


# ═══════════════════════════════════════════════════════════════════════
# config command
# ═══════════════════════════════════════════════════════════════════════


def _print_config(cfg: dict) -> None:
    """Pretty-print the config as a Rich table."""
    from rich.console import Console
    from rich.table import Table

    from repotricks.config import get_config_path

    console = Console()
    cfg_path = get_config_path()

    if cfg_path.exists():
        console.print(f"[bold]Configuration[/bold] [dim]({cfg_path})[/dim]")
    else:
        console.print("[bold]Configuration[/bold] [dim](defaults — no file set)[/dim]")

    for section, values in cfg.items():
        if not isinstance(values, dict) or not values:
            continue
        table = Table(title=f"[{section}]", box=None, show_header=False, padding=(0, 2))
        table.add_column("key", style="cyan", no_wrap=True)
        table.add_column("value", style="white")
        for key, val in values.items():
            if val == "" or val is None or val == []:
                display = "[dim](unset)[/dim]"
            elif isinstance(val, bool):
                display = "[green]true[/green]" if val else "[dim]false[/dim]"
            elif isinstance(val, list):
                display = ", ".join(str(v) for v in val)
            else:
                display = str(val)
            table.add_row(key, display)
        console.print(table)

    console.print(
        "\n[dim]Use [bold]--set KEY VALUE[/bold] to change, "
        "[bold]--unset KEY[/bold] to reset, "
        "[bold]--init[/bold] to create the file.[/dim]"
    )


@app.command()
def config(
    show: bool = typer.Option(False, "--show", help="Display current configuration."),
    init: bool = typer.Option(
        False, "--init", help="Create default config file if missing."
    ),
    set_key: Optional[list[str]] = typer.Option(
        None, "--set", metavar="KEY VALUE", help="Set a config value (e.g. --set ai.provider anthropic)."
    ),
    unset_key: Optional[str] = typer.Option(
        None, "--unset", metavar="KEY", help="Remove a config value (reset to default)."
    ),
    path: bool = typer.Option(False, "--path", help="Show config file path."),
) -> None:
    """Manage repotricks configuration.

    Config file location: ~/.config/repotricks/config.toml (or
    $XDG_CONFIG_HOME/repotricks/config.toml).

    Priority: CLI flags > env vars > config file > built-in defaults.

    Examples:

      repotricks config --show

      repotricks config --set ai.provider anthropic

      repotricks config --set ai.model anthropic/claude-sonnet-4-20250514

      repotricks config --set scan.severity high

      repotricks config --unset ai.api_key
    """
    from repotricks.config import (
        get_config_path,
        init_config,
        load_config,
        save_config,
        set_value,
        unset_value,
    )

    # ── --path (fast, no config load needed) ──────────────────────
    if path:
        cfg_path = get_config_path()
        exists = cfg_path.exists()
        console.print(str(cfg_path))
        if not exists:
            console.print("  [dim]File does not exist yet. Use --init to create it.[/dim]")
        return

    # ── --init ───────────────────────────────────────────────────
    if init:
        cfg = init_config()
        console.print(f"[green]Created[/green] {get_config_path()}")
        _print_config(cfg)
        return

    # ── --set ────────────────────────────────────────────────────
    if set_key:
        if len(set_key) < 2:
            console.print("[red]Error:[/red] --set requires KEY and VALUE arguments.")
            raise typer.Exit(code=2)

        key = set_key[0]
        value = " ".join(set_key[1:])
        cfg = load_config()
        err = set_value(cfg, key, value)
        if err:
            console.print(f"[red]Error:[/red] {err}")
            raise typer.Exit(code=2)
        save_config(cfg)
        console.print(f"[green]Set[/green] [bold]{key}[/bold] = {value}")
        return

    # ── --unset ─────────────────────────────────────────────────
    if unset_key:
        cfg = load_config()
        err = unset_value(cfg, unset_key)
        if err:
            console.print(f"[red]Error:[/red] {err}")
            raise typer.Exit(code=2)
        save_config(cfg)
        console.print(f"[green]Unset[/green] [bold]{unset_key}[/bold] (reset to default)")
        return

    # ── Default / --show ─────────────────────────────────────────
    cfg = load_config()
    _print_config(cfg)


# ═══════════════════════════════════════════════════════════════════════
# list-detectors command
# ═══════════════════════════════════════════════════════════════════════


@app.command(name="list-detectors")
def list_detectors() -> None:
    """List all available detection rules."""
    table = Table(title="repotricks Detectors")

    table.add_column("Rule ID", style="cyan", no_wrap=True)
    table.add_column("Severity", style="red")
    table.add_column("Name", style="green")
    table.add_column("Description")

    detectors = [
        ("SH001", "CRITICAL", "shell-injection", "curl|bash, wget|sh, eval remote execution in hooks"),
        ("SH002", "CRITICAL", "reverse-shell", "/dev/tcp, netcat, socat, ncat backdoor patterns"),
        ("SH003", "CRITICAL", "data-exfiltration", "POST/GET with secrets/env vars to remote servers"),
        ("SH004", "CRITICAL", "credential-access", "Reading .ssh/, .aws/, .gnupg/, keychain"),
        ("SH005", "HIGH",     "hidden-payload", "Base64 decode + exec/eval, high-entropy, homoglyphs"),
        ("SH006", "HIGH",     "vscode-autoexec", "'runOn': 'folderOpen' in .vscode/tasks.json"),
        ("SH007", "HIGH",     "vscode-stealth", "Task with 'hide': true executing shell commands"),
        ("SH008", "HIGH",     "git-config-abuse", "Malicious hooksPath, fsmonitor, pager overrides"),
        ("SH009", "MEDIUM",   "network-access", "curl, wget, fetch in hook scripts"),
        ("SH010", "MEDIUM",   "filesystem-escape", "Access outside repo boundary, rm -rf /"),
        ("SH011", "MEDIUM",   "env-manipulation", "LD_PRELOAD, PYTHONPATH, PATH modification"),
        ("SH012", "MEDIUM",   "sudo-usage", "sudo, su, doas, runas in hooks"),
        ("SH013", "LOW",      "hook-bypass", "--no-verify, SKIP, hooksPath=/dev/null"),
        ("SH014", "LOW",      "excessive-hooks", "20+ hooks increase attack surface"),
        ("SH015", "INFO",     "custom-hook-inventory", "Catalog of non-sample hooks found"),
    ]

    for rule_id, severity, name, desc in detectors:
        table.add_row(rule_id, severity, name, desc)

    console.print(table)


# ═══════════════════════════════════════════════════════════════════════
# Dork rendering and execution helpers
# ═══════════════════════════════════════════════════════════════════════


def _execute_dorks(dorks: list, quiet: bool = False) -> list:
    """Execute dorks against the GitHub Search API.

    Requires ``GITHUB_TOKEN`` env var.  Enriches each dork with
    result count and sample matches.
    """
    import os

    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        console.print(
            "  [yellow]GITHUB_TOKEN not set — dork execution requires "
            "a GitHub token.[/yellow]"
        )
        return dorks

    import json
    import urllib.request

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "repotricks/0.2.1",
    }

    for i, dork in enumerate(dorks):
        if not quiet:
            console.print(
                f"  [{i + 1}/{len(dorks)}] Executing: [dim]{dork.query}[/dim]"
            )

        try:
            url = (
                f"https://api.github.com/search/code?q="
                f"{urllib.parse.quote(dork.query)}&per_page=3"
            )
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode())

            total = data.get("total_count", 0)
            # Enrich the dork in-place (store result as extra attr)
            dork.result_count = total  # type: ignore[attr-defined]
            dork.sample_urls = [  # type: ignore[attr-defined]
                item.get("html_url", "")
                for item in data.get("items", [])[:3]
            ]

            if not quiet:
                console.print(f"    → {total} result(s)")
        except Exception as exc:
            logger.debug("Dork execution failed: %s", exc)

    return dorks


def _render_dork_terminal(
    dorks: list, target: str, elapsed: float, output: Optional[Path] = None,
) -> None:
    """Render dorks as a Rich-formatted terminal display."""
    from rich.table import Table
    from rich.tree import Tree

    if not dorks:
        console.print("[yellow]No dorks generated — no findings to work from.[/yellow]")
        return

    tree = Tree(f"[bold]Dorks for[/bold] {target}")

    # Group by category
    groups: dict[str, list] = {}
    for d in dorks:
        groups.setdefault(d.category, []).append(d)

    category_labels = {
        "code_fragment": "Code fragment",
        "file_technique": "File + technique",
        "ioc": "IOC-based",
        "boilerplate": "Boilerplate pattern",
    }

    for cat, items in groups.items():
        label = category_labels.get(cat, cat)
        branch = tree.add(f"[cyan]{label}[/cyan] ({len(items)})")
        for d in items:
            result_info = ""
            if hasattr(d, "result_count"):
                result_info = f" [dim]({d.result_count} results)[/dim]"
            branch.add(f"[dim]{d.query}[/dim]{result_info}")

    console.print(tree)

    # Summary
    parts = [f"[bold]Dorks:[/bold] {len(dorks)}"]
    parts.append(f"Time: {elapsed:.2f}s")
    console.print("  |  ".join(parts))

    # Write to file if requested
    if output:
        import json

        data = [
            {
                "query": d.query,
                "url": d.url,
                "engine": d.engine,
                "category": d.category,
            }
            for d in dorks
        ]
        output.write_text(json.dumps(data, indent=2))
        console.print(f"\n  Dorks written to [bold]{output}[/bold]")


def _render_dork_json(dorks: list, elapsed: float, output: Optional[Path] = None) -> None:
    """Render dorks as JSON."""
    import json

    data = {
        "tool": "repotricks",
        "version": "0.2.1",
        "dorks_count": len(dorks),
        "elapsed_seconds": round(elapsed, 2),
        "dorks": [
            {
                "query": d.query,
                "url": d.url,
                "engine": d.engine,
                "category": d.category,
            }
            for d in dorks
        ],
    }

    text = json.dumps(data, indent=2)
    if output:
        from repotricks.cli.output import write_output

        write_output(text, output)
        console.print(f"  Dorks written to [bold]{output}[/bold]")
    else:
        _write_stdout(text)


def _render_dork_sarif(dorks: list, elapsed: float, output: Optional[Path] = None) -> None:
    """Render dorks as a SARIF 2.1.0 artifact."""
    import json

    sarif: dict = {
        "$schema": (
            "https://raw.githubusercontent.com/oasis-tcs/sarif-spec"
            "/2.1.0/sarif-2-1/schema.json"
        ),
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "repotricks",
                        "version": "0.2.1",
                        "informationUri": "https://github.com/SinDeployNoHayPizza/repotricks",
                    }
                },
                "properties": {
                    "dorks_count": len(dorks),
                    "elapsed_seconds": round(elapsed, 2),
                },
                "artifacts": [
                    {
                        "location": {"uri": d.url},
                        "description": {
                            "text": f"[{d.category}] {d.query}"
                        },
                    }
                    for d in dorks
                ],
            }
        ],
    }

    text = json.dumps(sarif, indent=2)
    if output:
        from repotricks.cli.output import write_output

        write_output(text, output)
        console.print(f"  Dorks written to [bold]{output}[/bold]")
    else:
        _write_stdout(text)


# ═══════════════════════════════════════════════════════════════════════
# Manual detector registration fallback
# ═══════════════════════════════════════════════════════════════════════


def _register_core_detectors(registry, quiet: bool = False) -> None:
    """Manually register PR2 detectors when entry-point loading fails.

    Entry points in ``pyproject.toml`` reference modules, not callables,
    so ``ep.load()()`` does not work.  This fallback explicitly registers
    each detector until the entry-point format is corrected.
    """
    if registry.detectors:
        return  # already loaded via entry points

    from repotricks.detectors.shell_injection import ShellInjectionDetector
    from repotricks.detectors.reverse_shell import ReverseShellDetector
    from repotricks.detectors.data_exfil import DataExfilDetector
    from repotricks.detectors.credential_access import CredentialAccessDetector
    from repotricks.detectors.obfuscation import ObfuscationDetector
    from repotricks.detectors.vscode_tasks import VSCodeAutoExecDetector, VSCodeStealthDetector
    from repotricks.detectors.git_config import GitConfigAbuseDetector
    from repotricks.detectors.network_access import NetworkAccessDetector
    from repotricks.detectors.filesystem_escape import FilesystemEscapeDetector
    from repotricks.detectors.env_manipulation import EnvManipulationDetector
    from repotricks.detectors.sudo_usage import SudoUsageDetector
    from repotricks.detectors.hook_bypass import HookBypassDetector
    from repotricks.detectors.excessive_hooks import ExcessiveHooksDetector
    from repotricks.detectors.inventory import InventoryDetector

    detectors = [
        ShellInjectionDetector(),
        ReverseShellDetector(),
        DataExfilDetector(),
        CredentialAccessDetector(),
        ObfuscationDetector(),
        VSCodeAutoExecDetector(),
        VSCodeStealthDetector(),
        GitConfigAbuseDetector(),
        NetworkAccessDetector(),
        FilesystemEscapeDetector(),
        EnvManipulationDetector(),
        SudoUsageDetector(),
        HookBypassDetector(),
        ExcessiveHooksDetector(),
        InventoryDetector(),
    ]

    for d in detectors:
        registry.register(d)

    if not quiet:
        console.print(f"  Registering {len(detectors)} detectors...")


# ═══════════════════════════════════════════════════════════════════════
# Internal rendering helpers
# ═══════════════════════════════════════════════════════════════════════


def _verdict_badge(verdict: str) -> str:
    """Return a coloured Rich label for an AI verdict."""
    badges = {
        "confirmed": "[green]✓ confirmed[/green]",
        "dismissed": "[dim]✗ dismissed[/dim]",
        "uncertain": "[yellow]? uncertain[/yellow]",
        "not_evaluated": "",
    }
    return badges.get(verdict, "")


def _render_terminal(
    findings: list,
    summary: dict[str, int],
) -> None:
    """Render findings as a Rich tree grouped by severity."""
    if not findings:
        console.print("\n[green]OK[/green] No findings detected.")
        return

    # Group by severity (preserving critical-first order)
    groups: dict[str, list] = {}
    for f in findings:
        groups.setdefault(f.severity.value.upper(), []).append(f)

    tree = Tree("[bold]Findings[/bold]")
    severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

    for sev in severity_order:
        if sev not in groups:
            continue
        style = _SEVERITY_STYLES.get(sev.lower(), "")
        branch = tree.add(f"[{style}]{sev}[/{style}] ({len(groups[sev])})")
        for finding in groups[sev]:
            badge = _verdict_badge(finding.ai_verdict.value)
            label = (
                f"[{style}]\\[{finding.rule_id}][/{style}] "
                f"{finding.file.name}:{finding.line} — {finding.description}"
            )
            if badge:
                label = f"{label}  {badge}"
            branch.add(label)

    console.print(tree)


def _print_summary(summary: dict[str, int], elapsed: float = 0.0) -> None:
    """Print a compact summary line with timing and risk score.

    Parameters
    ----------
    summary:
        Severity counts from ScanReport.summary.
    elapsed:
        Total wall-clock time for the scan in seconds.
    """
    parts = [f"[bold]Summary:[/bold] {summary['total']} finding(s)"]
    for sev in ["critical", "high", "medium", "low", "info"]:
        if summary.get(sev, 0) > 0:
            style = _SEVERITY_STYLES.get(sev, "")
            parts.append(f"[{style}]{sev}: {summary[sev]}[/{style}]")

    # Risk score: weighted average by severity (4=critical … 0=info)
    _WEIGHTS = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    total_weight = sum(
        summary.get(sev, 0) * _WEIGHTS[sev]
        for sev in _WEIGHTS
    )
    total_findings = summary.get("total", 0)
    if total_findings > 0:
        risk = total_weight / total_findings
        if risk >= 3.0:
            risk_label = "[bold red]HIGH[/bold red]"
        elif risk >= 2.0:
            risk_label = "[yellow]MEDIUM[/yellow]"
        elif risk >= 1.0:
            risk_label = "[cyan]LOW[/cyan]"
        else:
            risk_label = "[white]INFO[/white]"
        parts.append(f"Risk: {risk_label} ({risk:.1f})")

    if elapsed:
        parts.append(f"Time: {elapsed:.2f}s")
    console.print("  |  ".join(parts))


def _render_json(report: ScanReport) -> str:
    """Serialize ScanReport to JSON string."""
    data: dict = {
        "tool": report.tool,
        "version": report.version,
        "target": report.target,
        "scan_type": report.scan_type,
        "ai_enabled": report.ai_enabled,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "name": f.name,
                "description": f.description,
                "file": str(f.file),
                "line": f.line,
                "column": f.column,
                "match": f.match,
            }
            for f in report.findings
        ],
        "summary": report.summary,
    }
    if report.ai_enabled:
        data["ai_provider"] = report.ai_provider
        data["ai_model"] = report.ai_model
        data["findings"] = [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "name": f.name,
                "description": f.description,
                "file": str(f.file),
                "line": f.line,
                "column": f.column,
                "match": f.match,
                "context": f.context,
                "ai_verdict": f.ai_verdict.value,
                "ai_explanation": f.ai_explanation,
            }
            for f in report.findings
        ]
    return json.dumps(data, indent=2, default=str)


def _report_to_dict(report: ScanReport) -> dict:
    """Convert ScanReport to a plain dict (for SARIF renderer compatibility)."""
    return {
        "version": report.version,
        "target": report.target,
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "name": f.name,
                "description": f.description,
                "file": str(f.file),
                "line": f.line,
            }
            for f in report.findings
        ],
        "summary": report.summary,
    }
