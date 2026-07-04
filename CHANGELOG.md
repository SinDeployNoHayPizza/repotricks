# Changelog

## 0.1.0 (2026-07-03)

First release candidate. All 15 static detectors implemented and tested.

### Added
- **CLI**: `scan`, `clone`, `dork`, `config`, `list-detectors` commands (Typer)
- **Detectors** (15 rules across 4 severity levels):
  - 🔴 CRITICAL: SH001 shell-injection, SH002 reverse-shell, SH003 data-exfiltration, SH004 credential-access
  - 🟠 HIGH: SH005 hidden-payload, SH006 vscode-autoexec, SH007 vscode-stealth, SH008 git-config-abuse
  - 🟡 MEDIUM: SH009 network-access, SH010 filesystem-escape, SH011 env-manipulation, SH012 sudo-usage
  - ⚪ LOW: SH013 hook-bypass, SH014 excessive-hooks
  - ℹ️ INFO: SH015 custom-hook-inventory
- **Target Discovery**: .git/hooks, .githooks/, .vscode/, .husky/, lefthook, pre-commit-config, package.json
- **Output**: Rich terminal (color-coded tree), JSON, SARIF (scaffold)
- **Architecture**: DetectorBase ABC, DetectorRegistry (entry points + manual fallback), flush() support for stateful detectors
- **Testing**: 475 tests, malicious + benign fixtures, integration tests via temp git repos
- **Infrastructure**: uv/pip install, Docker multi-stage build, pyproject.toml with entry points
