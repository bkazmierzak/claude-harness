# Changelog

All notable changes to `claude-harness` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-01

### Added

- **Monorepo & Core Schema (`core/`)**:
  - `core/protected-paths.json` (schema 2) splitting `edit_write_deny` (12 patterns including `~/.claude/plan-state/**` and repo `.claude`/`.git` targets) from `sandbox_deny_write` (7 `~/.claude/*` paths enforced by OS sandbox while intentionally keeping `~/.claude/plan-state` writable by `ledger-cli.py`).
  - `core/merge.py` (Python 3.9+ stdlib-only) implementing `apply`, `check`, `uninstall`, and `status`, module layering (`modules > --base > existing user keys`), drop-refusal protection, `only_if_unchanged` user-edit preservation, semantic JSON drift checks, marker-delimited `CLAUDE.md` management (`<!-- plan-engine:begin ... -->`), and `.claude-harness-manifest.json` ownership tracking.
- **CLI & Dual-Mode Installer (`bin/claude-harness`, `install.sh`)**:
  - Bash 3.2+ portable CLI (`install`, `check`, `update`, `uninstall`, `init-repo`, `status`, `--help`, `--version`) supporting `--only`, `--with-python-hooks`, `--base`, `--dry-run`, `--purge`, `--force`, `--no-fetch`, `--ref`, and `--json`.
  - Dual-mode `install.sh` supporting pinned remote tarball installation (`v0.1.0` default) and local checkout installation, with read-only `--check` / `--dry-run` before mutating `~/.local/{bin,share}`.
  - Safety invariants: `CLAUDE_CONFIG_DIR` relocation guard, `$CLAUDE_DIR/.git` guard, Claude Code version gate (`>= 2.1.295` for `onFailure: "block"`, `>= 2.1.271` for `omitClaudeMd`), Windows Git Bash `WindowsApps` `python3` shim warning, atomic staging, collision-free rotated backups (max 3), `settings.json` TOCTOU SHA-256 verification, and `SIGTERM`/`SIGINT`/`SIGHUP` rollback.
- **Modules (`modules/`)**:
  - `verification`: `guard_bash.py`, `guard_files.py`, `verify_session.py`, `verify_on_stop.py` (macOS `sandbox-exec` / outer-sandbox containment, secret env stripping, `check-fast` recipe hash pinning, `MAX_STOP_RETRIES = 3`), `guard_blind_reviewer.py`, `blind-reviewer.md` (`omitClaudeMd: true`), `/run-verify-gate` and `/verify-bootstrap` skills, `settings.fragment.json` (`sandbox.filesystem.denyWrite` aligned with `core/protected-paths.json`), and `selftest.sh`.
  - `verification-kit`: Tier-1 project installer (`install.sh`), `justfile.template`, `lefthook.yml.template`, `sgconfig.yml.template`, `rules.template/anti-hack.yml` (5 ast-grep rules), `ruff.toml.template`, `pyrightconfig.json.template`, `pytest.ini.template`, `settings.json`, `verify-selftest.sh`, and headless `scripts/blind-diff-review.sh` (`--bare` from empty temp cwd).
  - `plan-engine`: `ledger-cli.py` and `plan_engine` package (`core`, `cli`, `guards`, `gate`, `gitops`, `hooks`, `ledger`, `render`), pure-Bash `fastpath.sh`, 9 settings hooks across 8 lifecycle events plus `verifier-readonly-bash.sh`, `@agent-phase-implementer`, `@agent-phase-verifier`, `/plan-init` and `/plan-triage` skills, `plan-ledger.schema.json`, `CLAUDE.md.block`, unit tests, and `selftest.sh`.
  - `python-hooks` (opt-in via `--with-python-hooks`): `pip_guard.py` (`PreToolUse(Bash)`) blocking base-environment `pip` installs without bypass comments, and `ruff_on_edit.py` (`PostToolUse(Edit|Write|MultiEdit)`) auto-fixing/formatting in Ruff-configured projects.
- **Testing, Documentation, Security & CI**:
  - Hermetic unit/integration test suites (`tests/test_merge.py`, `tests/test_installer.py`, `tests/test_python_hooks.py`, `modules/plan-engine/payload/hooks/plan_engine/tests/test_units.py`) and both module `selftest.sh` suites.
  - Documentation (`README.md`, `docs/{architecture,verification,plan-engine,customization,troubleshooting}.md`), `SECURITY.md`, `benchmarks/METHODOLOGY.md`, and MIT `LICENSE`.
  - GitHub Actions workflows: `.github/workflows/ci.yml` (`macos-latest` & `ubuntu-latest`) and `.github/workflows/pages.yml` (GitHub Pages deployment for `benchmarks/site/`).
