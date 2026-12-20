"""Hermetic temp-$HOME unittest suite for slim v0.3.0 bin/claude-harness and install.sh."""

from __future__ import annotations

import functools
import http.server
import json
import os
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, ClassVar

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"
if str(CORE_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_RUNTIME_DIR))
import _harness_platform  # noqa: E402

INSTALL_SH = REPO_ROOT / "install.sh"
CLI_BIN = REPO_ROOT / "bin" / "claude-harness"
GIT_BASH = _harness_platform.resolve_git_bash() or shutil.which("bash") or "bash"
_WIN_GIT_USR_BIN = str(Path(GIT_BASH).parent) if sys.platform == "win32" else ""

_MINIMAL_POSIX_TOOLS: tuple[str, ...] = (
    "sh",
    "bash",
    "cat",
    "mkdir",
    "rm",
    "cp",
    "mv",
    "chmod",
    "grep",
    "sed",
    "tr",
    "dirname",
    "basename",
    "mktemp",
    "date",
    "printf",
    "uname",
    "env",
    "head",
    "tail",
    "wc",
    "sort",
    "uniq",
    "touch",
    "ln",
    "awk",
    "tar",
    "gzip",
    "curl",
)


def _link_or_shim_tools(dst_dir: Path, names: tuple[str, ...]) -> None:
    """Populate an isolated bin dir with selected real POSIX tools (never python/python3/py)."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in names:
        if name == "bash":
            found = GIT_BASH
        else:
            found = shutil.which(name) or (shutil.which(name, path=_WIN_GIT_USR_BIN) if _WIN_GIT_USR_BIN else None)
        if not found:
            continue
        dst = dst_dir / name
        if dst.exists():
            continue
        if sys.platform == "win32":
            _make_executable(dst, f'#!/bin/sh\nexec "{Path(found).as_posix()}" "$@"\n')
        else:
            try:
                os.symlink(found, dst)
            except OSError:
                _make_executable(dst, f'#!/bin/sh\nexec "{found}" "$@"\n')


def _make_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def _create_tarball(dest_tgz: Path, src_dir: Path, top_name: str = "claude-harness-test") -> None:
    def _filter(ti: tarfile.TarInfo) -> tarfile.TarInfo | None:
        parts = Path(ti.name).parts
        bad = {".git", "__pycache__", ".DS_Store", ".venv", ".ruff_cache", ".pytest_cache", ".verify-tmp"}
        if any(p in bad or p.endswith(".pyc") for p in parts):
            return None
        return ti

    with tarfile.open(dest_tgz, "w:gz") as tf:
        for item in ("core", "bin", "plugins", "LICENSE", "pyproject.toml", "install.sh", "VERSION"):
            p = src_dir / item
            if p.exists():
                tf.add(p, arcname=f"{top_name}/{item}", filter=_filter)


def _create_mock_kit(kit_dir: Path, marker: str = "default") -> None:
    kit_dir.mkdir(parents=True, exist_ok=True)
    (kit_dir / "settings.json").write_text(
        json.dumps(
            {
                "permissions": {"deny": ["Edit(./justfile)"]},
                "sandbox": {"filesystem": {"denyWrite": ["./justfile"]}},
            }
        ),
        encoding="utf-8",
    )
    (kit_dir / "justfile.template").write_text("# mock justfile\n", encoding="utf-8")
    (kit_dir / "rules.template").mkdir(exist_ok=True)
    (kit_dir / "rules.template" / "anti-hack.yml").write_text("id: mock\n", encoding="utf-8")
    _make_executable(
        kit_dir / "install.sh",
        f"""#!/usr/bin/env bash
set -euo pipefail
root=$(git rev-parse --show-toplevel 2>/dev/null) || exit 1
cd "$root"
if [ -f .claude/verification.lock ]; then
  echo "Already bootstrapped (.claude/verification.lock exists)."
  exit 0
fi
mkdir -p .claude rules scripts
echo "{marker}" > .claude/kit-source.txt
echo "# mock" > rules/anti-hack.yml
cat <<'EOF' > scripts/blind-diff-review.sh
#!/usr/bin/env bash
exit 0
EOF
chmod +x scripts/blind-diff-review.sh
echo "mock lock" > .claude/verification.lock
""",
    )


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    recorded_auth: ClassVar[list[str | None]] = []

    def log_message(self, format: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        type(self).recorded_auth.append(self.headers.get("Authorization"))
        super().do_GET()


def _start_http_server(directory: Path) -> tuple[http.server.ThreadingHTTPServer, int, threading.Thread]:
    _QuietHandler.recorded_auth = []
    handler = functools.partial(_QuietHandler, directory=str(directory))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, thread


class BaseInstallerTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.claude_dir = self.home_dir / ".claude"
        self.share_dir = self.home_dir / ".local" / "share" / "claude-harness"
        self.bin_dir = self.home_dir / ".local" / "bin"
        self.stub_bin = self.tmp_root / "stub-bin"
        self.stub_bin.mkdir(parents=True, exist_ok=True)
        _make_executable(
            self.stub_bin / "claude",
            "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then echo \"0.0.0-bench-stub (Claude Code)\"; exit 0; fi\nexit 97\n",
        )
        self.tmp_work = self.tmp_root / "tmp"
        self.tmp_work.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def base_env(self, *, include_bin_dir: bool = False, extra: dict[str, str] | None = None) -> dict[str, str]:
        sys_path = os.environ.get("PATH", "/usr/bin:/bin")
        path_parts = [str(self.stub_bin)]
        if include_bin_dir:
            path_parts.insert(0, str(self.bin_dir))
        py_dir = str(Path(sys.executable).resolve().parent)
        path_parts.append(py_dir)
        if _WIN_GIT_USR_BIN:
            path_parts.append(_WIN_GIT_USR_BIN)
        path_parts.append(sys_path)

        empty_cfg = self.tmp_root / ".empty-gitconfig"
        empty_cfg.touch(exist_ok=True)
        env = {
            "PATH": os.pathsep.join(path_parts),
            "HOME": str(self.home_dir),
            "USERPROFILE": str(self.home_dir),
            "CLAUDE_DIR": str(self.claude_dir),
            "CLAUDE_HARNESS_TMP": str(self.tmp_work),
            "TMPDIR": str(self.tmp_work),
            "TEMP": str(self.tmp_work),
            "TMP": str(self.tmp_work),
            "GIT_CONFIG_GLOBAL": str(empty_cfg),
            "GIT_CONFIG_NOSYSTEM": "1",
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if extra:
            env.update(extra)
        return env

    def run_cmd(
        self,
        cmd: list[str],
        *,
        env: dict[str, str] | None = None,
        stdin_text: str | None = None,
        cwd: Path | None = None,
    ) -> subprocess.CompletedProcess[str]:
        actual_cmd = list(cmd)
        if actual_cmd and actual_cmd[0] == "bash":
            actual_cmd[0] = GIT_BASH
        elif sys.platform == "win32" and actual_cmd and Path(actual_cmd[0]).name == "claude-harness":
            actual_cmd = [GIT_BASH, *actual_cmd]
        return subprocess.run(
            actual_cmd,
            cwd=str(cwd or REPO_ROOT),
            env=env or self.base_env(),
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=90,
        )

    def read_settings(self, claude_dir: Path | None = None) -> dict[str, Any]:
        p = (claude_dir or self.claude_dir) / "settings.json"
        return json.loads(p.read_text(encoding="utf-8"))


class TestPrereqsAndGuards(BaseInstallerTest):
    def test_exact_7_subcommands_reject_legacy_install_and_update(self) -> None:
        help_res = self.run_cmd(["bash", str(CLI_BIN), "--help"])
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        for subcmd in ("harden", "unharden", "migrate", "init-repo", "status", "check", "uninstall"):
            self.assertIn(subcmd, help_res.stdout)

        for legacy_cmd in ("install", "update"):
            bad = self.run_cmd(["bash", str(CLI_BIN), legacy_cmd])
            self.assertEqual(bad.returncode, 2, f"legacy subcommand {legacy_cmd} should exit 2")

    def test_missing_or_old_python3_exits_2(self) -> None:
        fake_bin = self.tmp_root / "old-py-bin"
        _make_executable(
            fake_bin / "python3",
            "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then echo \"Python 3.8.10\"; exit 0; fi\nexit 1\n",
        )
        clean_bin = self.tmp_root / "clean-bin-oldpy"
        _link_or_shim_tools(clean_bin, _MINIMAL_POSIX_TOOLS)
        env = self.base_env()
        env["PATH"] = f"{fake_bin}{os.pathsep}{clean_bin}"
        res = self.run_cmd(["bash", str(CLI_BIN), "harden"], env=env)
        self.assertEqual(res.returncode, 2, res.stdout + res.stderr)
        self.assertIn("3.9", res.stderr)

    def test_windowsapps_python3_warning(self) -> None:
        win_dir = self.tmp_root / "WindowsApps"
        _make_executable(
            win_dir / "python3",
            "#!/bin/sh\necho 'Python was not found; run without arguments to install from the Microsoft Store' >&2\nexit 127\n",
        )
        real_py_dir = self.tmp_root / "real-py"
        _make_executable(
            real_py_dir / "python",
            f"#!/bin/sh\nexec \"{Path(sys.executable).as_posix()}\" \"$@\"\n",
        )
        fake_uname = self.tmp_root / "fake-bin"
        _make_executable(fake_uname / "uname", "#!/bin/sh\necho MINGW64_NT-10.0\n")
        clean_bin = self.tmp_root / "clean-bin-winapps"
        _link_or_shim_tools(clean_bin, _MINIMAL_POSIX_TOOLS)

        # With WindowsApps/python3 failing and valid python later on PATH, status succeeds cleanly.
        env_ok = self.base_env()
        env_ok["PATH"] = f"{fake_uname}{os.pathsep}{win_dir}{os.pathsep}{real_py_dir}{os.pathsep}{self.stub_bin}{os.pathsep}{clean_bin}"
        res = self.run_cmd(["bash", str(CLI_BIN), "status"], env=env_ok)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

        # Without any valid python/py fallback, WindowsApps stub is rejected with exit 2.
        env_fail = self.base_env()
        env_fail["PATH"] = f"{fake_uname}{os.pathsep}{win_dir}{os.pathsep}{self.stub_bin}{os.pathsep}{clean_bin}"
        res_fail = self.run_cmd(["bash", str(CLI_BIN), "status"], env=env_fail)
        self.assertEqual(res_fail.returncode, 2, res_fail.stdout + res_fail.stderr)
        self.assertIn("WindowsApps", res_fail.stderr)

    def test_resolve_python_skips_windowsapps_stub(self) -> None:
        win_dir = self.tmp_root / "WindowsApps"
        _make_executable(
            win_dir / "python3",
            "#!/bin/sh\nexit 49\n",
        )
        real_py_dir = self.tmp_root / "real-py"
        _make_executable(
            real_py_dir / "python",
            f"#!/bin/sh\nexec \"{Path(sys.executable).as_posix()}\" \"$@\"\n",
        )
        clean_bin = self.tmp_root / "clean-bin-skip-winapps"
        _link_or_shim_tools(clean_bin, _MINIMAL_POSIX_TOOLS)
        env = self.base_env()
        env["PATH"] = f"{win_dir}{os.pathsep}{real_py_dir}{os.pathsep}{self.stub_bin}{os.pathsep}{clean_bin}"

        res_inst = self.run_cmd(["bash", str(INSTALL_SH), "--dry-run"], env=env)
        self.assertEqual(res_inst.returncode, 0, res_inst.stdout + res_inst.stderr)

        res_cli = self.run_cmd(["bash", str(CLI_BIN), "status", "--json"], env=env)
        self.assertEqual(res_cli.returncode, 0, res_cli.stdout + res_cli.stderr)
        self.assertEqual(json.loads(res_cli.stdout)["action"], "status")

        # Also verify py -3 fallback when both python3 and python point to WindowsApps stubs.
        _make_executable(win_dir / "python", "#!/bin/sh\nexit 49\n")
        py_launcher_dir = self.tmp_root / "py-launcher"
        _make_executable(
            py_launcher_dir / "py",
            f"#!/bin/sh\nif [ \"${{1:-}}\" = \"-3\" ]; then shift; exec \"{Path(sys.executable).as_posix()}\" \"$@\"; fi\nexit 1\n",
        )
        env_py = self.base_env()
        env_py["PATH"] = f"{win_dir}{os.pathsep}{py_launcher_dir}{os.pathsep}{self.stub_bin}{os.pathsep}{clean_bin}"
        res_py = self.run_cmd(["bash", str(CLI_BIN), "status", "--json"], env=env_py)
        self.assertEqual(res_py.returncode, 0, res_py.stdout + res_py.stderr)
        self.assertEqual(json.loads(res_py.stdout)["action"], "status")

    def test_cli_harden_passes_allow_uncontained_windows_flag(self) -> None:
        help_res = self.run_cmd(["bash", str(CLI_BIN), "--help"])
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("--allow-uncontained-windows", help_res.stdout)

        dry_res = self.run_cmd(
            ["bash", str(CLI_BIN), "harden", "--allow-uncontained-windows", "--dry-run", "--json"]
        )
        self.assertEqual(dry_res.returncode, 0, dry_res.stdout + dry_res.stderr)
        self.assertEqual(json.loads(dry_res.stdout)["status"], "ok")

        # Verify flag forwarding explicitly via a mock share dir recording argv passed to harden.py.
        mock_share = self.tmp_root / "mock-share-flag"
        (mock_share / "core").mkdir(parents=True)
        (mock_share / "core" / "protected-paths.json").write_text("{}", encoding="utf-8")
        (mock_share / "core" / "hardening-profile.json").write_text("{}", encoding="utf-8")
        (mock_share / "core" / "harden.py").write_text(
            "import json, sys\nprint(json.dumps({'argv': sys.argv[1:]}))\n",
            encoding="utf-8",
        )
        env = self.base_env(extra={"CLAUDE_HARNESS_SHARE_DIR": str(mock_share)})
        fwd = self.run_cmd(
            ["bash", str(CLI_BIN), "harden", "--allow-uncontained-windows", "--dry-run", "--json"],
            env=env,
        )
        self.assertEqual(fwd.returncode, 0, fwd.stdout + fwd.stderr)
        self.assertIn("--allow-uncontained-windows", json.loads(fwd.stdout)["argv"])

    def test_cli_harden_passes_allow_sandbox_escape_flag(self) -> None:
        help_res = self.run_cmd(["bash", str(CLI_BIN), "--help"])
        self.assertEqual(help_res.returncode, 0, help_res.stderr)
        self.assertIn("--allow-sandbox-escape", help_res.stdout)

        mock_share = self.tmp_root / "mock-share-escape"
        (mock_share / "core").mkdir(parents=True)
        (mock_share / "core" / "protected-paths.json").write_text("{}", encoding="utf-8")
        (mock_share / "core" / "hardening-profile.json").write_text("{}", encoding="utf-8")
        (mock_share / "core" / "harden.py").write_text(
            "import json, sys\nprint(json.dumps({'argv': sys.argv[1:]}))\n",
            encoding="utf-8",
        )
        env = self.base_env(extra={"CLAUDE_HARNESS_SHARE_DIR": str(mock_share)})
        fwd = self.run_cmd(
            ["bash", str(CLI_BIN), "harden", "--allow-sandbox-escape", "--dry-run", "--json"],
            env=env,
        )
        self.assertEqual(fwd.returncode, 0, fwd.stdout + fwd.stderr)
        self.assertIn("--allow-sandbox-escape", json.loads(fwd.stdout)["argv"])
        plain = self.run_cmd(["bash", str(CLI_BIN), "harden", "--dry-run", "--json"], env=env)
        self.assertEqual(plain.returncode, 0, plain.stdout + plain.stderr)
        self.assertNotIn("--allow-sandbox-escape", json.loads(plain.stdout)["argv"])

    def test_d7_relocated_claude_config_dir_refused_and_home_allowed(self) -> None:
        relocated = self.tmp_root / "relocated-claude"
        env_bad = self.base_env(extra={"CLAUDE_CONFIG_DIR": str(relocated)})
        res_bad = self.run_cmd(["bash", str(CLI_BIN), "harden", "--force"], env=env_bad)
        self.assertEqual(res_bad.returncode, 1)
        self.assertIn("refusing CLAUDE_CONFIG_DIR", res_bad.stderr)
        self.assertFalse(relocated.exists())

        d7_target = self.tmp_root / "d7-target"
        env_ok = self.base_env(
            extra={"CLAUDE_CONFIG_DIR": str(self.claude_dir), "CLAUDE_DIR": str(d7_target)}
        )
        win_opt = ["--allow-uncontained-windows"] if sys.platform == "win32" else []
        res_ok = self.run_cmd(["bash", str(CLI_BIN), "harden", *win_opt], env=env_ok)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertTrue((d7_target / "settings.json").is_file())
        if sys.platform != "win32":
            self.assertTrue((d7_target / "verify-state" / "hmac.key").is_file())

    def test_git_dir_refused_even_with_force(self) -> None:
        (self.claude_dir / ".git").mkdir(parents=True)
        for flags in ([], ["--force"], ["--dry-run", "--force"]):
            res = self.run_cmd(["bash", str(CLI_BIN), "harden", *flags])
            self.assertEqual(res.returncode, 1)
            self.assertIn(".git", res.stderr)

    def test_version_gate_old_refused_force_allowed_and_min_passes(self) -> None:
        res_old = self.run_cmd(
            ["bash", str(CLI_BIN), "harden"],
            env=self.base_env(extra={"CLAUDE_CODE_VERSION": "2.1.200 (Claude Code)"}),
        )
        self.assertEqual(res_old.returncode, 1)
        self.assertIn("2.1.295", res_old.stderr)
        self.assertFalse((self.claude_dir / "settings.json").exists())

        win_opt = ["--allow-uncontained-windows"] if sys.platform == "win32" else []
        res_force = self.run_cmd(
            ["bash", str(CLI_BIN), "harden", *win_opt, "--force"],
            env=self.base_env(extra={"CLAUDE_CODE_VERSION": "2.1.200 (Claude Code)"}),
        )
        self.assertEqual(res_force.returncode, 0, res_force.stderr)
        self.assertIn("warning:", res_force.stderr)

        res_min = self.run_cmd(
            ["bash", str(CLI_BIN), "check"],
            env=self.base_env(extra={"CLAUDE_CODE_VERSION": "2.1.295 (Claude Code)"}),
        )
        self.assertEqual(res_min.returncode, 0, res_min.stderr)


class TestInstallScriptV03(BaseInstallerTest):
    def test_local_checkout_install_is_non_mutating_to_claude_dir_and_path_hint(self) -> None:
        res_hint = self.run_cmd(["bash", str(INSTALL_SH)], env=self.base_env(include_bin_dir=False))
        self.assertEqual(res_hint.returncode, 0, res_hint.stdout + res_hint.stderr)
        if sys.platform == "win32":
            import re

            m_hint = re.search(r'export PATH="([^"]+):\$PATH"', res_hint.stdout)
            self.assertIsNotNone(m_hint, res_hint.stdout)
            assert m_hint is not None
            self.assertEqual(
                _harness_platform.path_key_str(m_hint.group(1)),
                _harness_platform.path_key_str(str(self.bin_dir)),
            )
        else:
            self.assertIn(f'export PATH="{self.bin_dir.as_posix()}:$PATH"', res_hint.stdout)
        self.assertTrue((self.bin_dir / "claude-harness").is_file())
        self.assertTrue(os.access(self.bin_dir / "claude-harness", os.X_OK))
        self.assertTrue((self.share_dir / "core" / "harden.py").is_file())
        self.assertTrue((self.share_dir / "core" / "hardening-profile.json").is_file())
        self.assertTrue((self.share_dir / "core" / "protected-paths.json").is_file())
        self.assertTrue((self.share_dir / "core" / "runtime" / "_harness_state.py").is_file())
        # Non-mutating: ~/.claude must not be created or modified by default install.sh
        self.assertFalse(self.claude_dir.exists())

        res_no_hint = self.run_cmd(["bash", str(INSTALL_SH)], env=self.base_env(include_bin_dir=True))
        self.assertEqual(res_no_hint.returncode, 0, res_no_hint.stdout + res_no_hint.stderr)
        self.assertNotIn("export PATH=", res_no_hint.stdout)

    def test_install_sh_dry_run_and_no_fetch_do_not_touch_share_bin_or_claude_dir(self) -> None:
        res_dry = self.run_cmd(["bash", str(INSTALL_SH), "--dry-run"])
        self.assertEqual(res_dry.returncode, 0, res_dry.stdout + res_dry.stderr)
        self.assertFalse(self.share_dir.exists())
        self.assertFalse(self.bin_dir.exists())
        self.assertFalse(self.claude_dir.exists())

        script_text = INSTALL_SH.read_text(encoding="utf-8")
        res_nf = self.run_cmd(["bash", "-s", "--", "--no-fetch"], stdin_text=script_text)
        self.assertEqual(res_nf.returncode, 1)
        self.assertIn("--no-fetch", res_nf.stderr)

    def test_install_sh_piped_stdin_non_mutating_default_and_opt_in_migrate(self) -> None:
        # Seed a legacy v0.2.0 installation in self.claude_dir
        self.claude_dir.mkdir(parents=True)
        (self.claude_dir / ".claude-harness-manifest.json").write_text(
            json.dumps({"schema": 1, "version": "0.2.0", "owned_files": {}, "claude_md_markers": {}}),
            encoding="utf-8",
        )
        (self.claude_dir / "CLAUDE.md").write_text(
            "# User Header\n\n<!-- plan-engine:begin v1 -->\nlegacy\n<!-- plan-engine:end -->\n",
            encoding="utf-8",
        )
        (self.claude_dir / "settings.json").write_text(
            json.dumps(
                {
                    "theme": "solarized",
                    "env": {"PLAN_ENGINE_CLI": "$HOME/.claude/hooks/ledger-cli.py"},
                    "hooks": {
                        "PreToolUse": [
                            {"matcher": "Bash", "hooks": [{"type": "command", "command": 'python3 -I "$HOME/.claude/hooks/guard_bash.py"'}]}
                        ]
                    },
                }
            ),
            encoding="utf-8",
        )

        # Stage a local file:// tarball so piped stdin test runs cleanly without network
        srv_dir = self.tmp_root / "tarballs"
        srv_dir.mkdir()
        tgz = srv_dir / "v0.3.3.tar.gz"
        _create_tarball(tgz, REPO_ROOT)

        script_text = INSTALL_SH.read_text(encoding="utf-8")
        env_file_url = self.base_env(extra={"CLAUDE_HARNESS_TARBALL_URL": tgz.as_uri()})

        # Default piped install: never blocks, never mutates ~/.claude, prints legacy migration banner
        res_default = self.run_cmd(["bash", "-s"], env=env_file_url, stdin_text=script_text)
        self.assertEqual(res_default.returncode, 0, res_default.stdout + res_default.stderr)
        self.assertTrue((self.bin_dir / "claude-harness").is_file())
        self.assertTrue((self.claude_dir / ".claude-harness-manifest.json").is_file())
        self.assertIn("migrate", res_default.stdout.lower())

        # Opt-in --migrate via piped stdin: cleans legacy artifacts cleanly
        res_mig = self.run_cmd(["bash", "-s", "--", "--migrate"], env=env_file_url, stdin_text=script_text)
        self.assertEqual(res_mig.returncode, 0, res_mig.stdout + res_mig.stderr)
        self.assertFalse((self.claude_dir / ".claude-harness-manifest.json").exists())
        self.assertEqual(self.read_settings()["theme"], "solarized")
        self.assertNotIn("PLAN_ENGINE_CLI", self.read_settings().get("env", {}))
        self.assertNotIn("plan-engine:begin", (self.claude_dir / "CLAUDE.md").read_text(encoding="utf-8"))
        self.assertIn("User Header", (self.claude_dir / "CLAUDE.md").read_text(encoding="utf-8"))

    def test_piped_stdin_remote_tarball_and_gh_token_no_leak(self) -> None:
        srv_dir = self.tmp_root / "srv"
        srv_dir.mkdir()
        tgz = srv_dir / "v0.3.3.tar.gz"
        _create_tarball(tgz, REPO_ROOT)
        try:
            server, port, thread = _start_http_server(srv_dir)
        except OSError as exc:
            self.skipTest(f"loopback HTTP server blocked in sandbox: {exc}")
            return
        try:
            secret = "ghp_super_secret_test_token_12345"
            env = self.base_env(
                extra={
                    "CLAUDE_HARNESS_TARBALL_URL": f"http://127.0.0.1:{port}/v0.3.3.tar.gz",
                    "GH_TOKEN": secret,
                }
            )
            script_text = INSTALL_SH.read_text(encoding="utf-8")
            res = self.run_cmd(["bash", "-s"], env=env, stdin_text=script_text)
            if res.returncode != 0 and "Failed to connect to 127.0.0.1" in res.stderr:
                self.skipTest("curl loopback HTTP blocked by sandbox")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn(f"Bearer {secret}", _QuietHandler.recorded_auth)
            self.assertNotIn(secret, res.stdout)
            self.assertNotIn(secret, res.stderr)
            self.assertTrue((self.share_dir / "core" / "harden.py").is_file())
            self.assertEqual((self.share_dir / ".harness-ref").read_text(encoding="utf-8").strip(), "v0.3.3")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_installer_verifies_harness_platform_in_tarball(self) -> None:
        staged = self.tmp_root / "staged-missing-platform"
        shutil.copytree(REPO_ROOT / "core", staged / "core")
        shutil.copytree(REPO_ROOT / "bin", staged / "bin")
        shutil.copy2(REPO_ROOT / "VERSION", staged / "VERSION")
        (staged / "core" / "runtime" / "_harness_platform.py").unlink()

        srv_dir = self.tmp_root / "bad-tarballs"
        srv_dir.mkdir()
        tgz = srv_dir / "missing-platform.tar.gz"
        _create_tarball(tgz, staged)

        script_text = INSTALL_SH.read_text(encoding="utf-8")
        env = self.base_env(extra={"CLAUDE_HARNESS_TARBALL_URL": tgz.as_uri()})
        res = self.run_cmd(["bash", "-s"], env=env, stdin_text=script_text)
        self.assertEqual(res.returncode, 1)
        self.assertIn("_harness_platform.py", res.stderr)

    def test_install_sh_windows_next_steps_and_crlf_probe(self) -> None:
        fake_uname = self.tmp_root / "fake-uname"
        _make_executable(fake_uname / "uname", "#!/bin/sh\necho MINGW64_NT-10.0\n")

        # Wrap python3 to emit CRLF (\r\n) on stdout, verifying install.sh strips \r from captured outputs.
        crlf_py_dir = self.tmp_root / "crlf-py"
        _make_executable(
            crlf_py_dir / "python3",
            f"""#!/bin/sh
"{Path(sys.executable).as_posix()}" "$@" | awk '{{sub(/\\r$/, ""); printf "%s\\r\\n", $0}}'
""",
        )
        env = self.base_env()
        env["PATH"] = f"{fake_uname}{os.pathsep}{crlf_py_dir}{os.pathsep}{env['PATH']}"
        res = self.run_cmd(["bash", str(INSTALL_SH)], env=env)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("claude-harness harden --allow-uncontained-windows", res.stdout)

    def test_install_migrate_json_propagates_refusal_output(self) -> None:
        self.claude_dir.mkdir(parents=True)
        (self.claude_dir / ".claude-harness-manifest.json").write_text(
            json.dumps({"schema": 1, "version": "0.2.0", "owned_files": {}}),
            encoding="utf-8",
        )
        (self.claude_dir / "settings.json").write_text("{malformed settings json", encoding="utf-8")

        res = self.run_cmd(["bash", str(INSTALL_SH), "--migrate", "--json"])
        self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
        data = json.loads(res.stdout)
        self.assertEqual(data["status"], "refused")
        self.assertIn("settings.json", data["error"])


class TestCliLifecycleAndInitRepo(BaseInstallerTest):
    def _make_uv_git_repo(self, name: str) -> Path:
        repo = self.tmp_root / name
        repo.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
        (repo / "pyproject.toml").write_text('[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8")
        (repo / "uv.lock").write_text(
            'version = 1\n\n[[package]]\nname = "pytest"\nversion = "8.0.0"\n'
            '[[package]]\nname = "ruff"\nversion = "0.4.0"\n'
            '[[package]]\nname = "basedpyright"\nversion = "1.0.0"\n',
            encoding="utf-8",
        )
        (repo / "justfile").write_text("# user justfile\ncheck:\n\techo ok\n", encoding="utf-8")
        (repo / ".claude").mkdir(exist_ok=True)
        (repo / ".claude" / "settings.json").write_text(
            json.dumps({"permissions": {"allow": ["Bash(echo *)"]}}),
            encoding="utf-8",
        )
        return repo

    def test_cli_harden_check_status_unharden_uninstall_round_trip(self) -> None:
        # Install CLI into bin_dir and share_dir first
        self.assertEqual(self.run_cmd(["bash", str(INSTALL_SH)]).returncode, 0)
        cli = str(self.bin_dir / "claude-harness")

        # Seed installed plugin metadata so status & uninstall report it
        (self.claude_dir / "plugins").mkdir(parents=True)
        (self.claude_dir / "plugins" / "installed_plugins.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "plugins": {
                        "verification@claude-harness": [{"version": "0.3.0", "installPath": str(self.tmp_root / "v")}],
                    },
                }
            ),
            encoding="utf-8",
        )

        # Harden
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "nord"}), encoding="utf-8")
        win_opt = ["--allow-uncontained-windows"] if sys.platform == "win32" else []
        h = self.run_cmd([cli, "harden", *win_opt, "--json"])
        self.assertEqual(h.returncode, 0, h.stdout + h.stderr)
        expected_state = "hardened_no_sandbox" if sys.platform == "win32" else "hardened"
        self.assertEqual(json.loads(h.stdout)["hardening_state"], expected_state)
        if sys.platform != "win32":
            self.assertTrue((self.claude_dir / "verify-state" / "hmac.key").is_file())
            self.assertEqual(stat.S_IMODE((self.claude_dir / "verify-state" / "hmac.key").stat().st_mode), 0o600)

        # Check & Status
        self.assertEqual(self.run_cmd([cli, "check"]).returncode, 0)
        st = self.run_cmd([cli, "status", "--json"])
        self.assertEqual(st.returncode, 0)
        self.assertEqual(json.loads(st.stdout)["hardening_state"], expected_state)

        # Uninstall dry-run preserves CLI & hardening
        udry = self.run_cmd([cli, "uninstall", "--dry-run", "--json"])
        self.assertEqual(udry.returncode, 0, udry.stdout + udry.stderr)
        self.assertTrue((self.bin_dir / "claude-harness").is_file())
        self.assertTrue((self.claude_dir / ".claude-harness-hardening.json").is_file())

        # Uninstall removes hardening, bin_dir/claude-harness, share_dir, and prints plugin uninstall instructions
        u = self.run_cmd([cli, "uninstall"])
        self.assertEqual(u.returncode, 0, u.stdout + u.stderr)
        self.assertFalse((self.bin_dir / "claude-harness").exists())
        self.assertFalse(self.share_dir.exists())
        self.assertFalse((self.claude_dir / ".claude-harness-hardening.json").exists())
        self.assertEqual(self.read_settings()["theme"], "nord")
        self.assertIn("claude plugin uninstall verification@claude-harness", u.stdout)

    def test_cli_3_slot_backup_rotation(self) -> None:
        date_bin = self.tmp_root / "date-bin"
        _make_executable(
            date_bin / "date",
            '#!/bin/sh\nif [ "${1:-}" = "+%Y%m%d-%H%M%S" ]; then echo "${TEST_FAKE_TS:-20260105-000002}"; exit 0; fi\nexec /bin/date "$@"\n',
        )
        win_opt = ["--allow-uncontained-windows"] if sys.platform == "win32" else []
        base_file = self.tmp_root / "base-rotation.json"
        base_file.write_text(json.dumps({"model": "m-0"}), encoding="utf-8")
        self.assertEqual(
            self.run_cmd(["bash", str(CLI_BIN), "harden", *win_opt, "--base", str(base_file)]).returncode, 0
        )
        for i in range(1, 6):
            base_file.write_text(json.dumps({"model": f"m-{i}"}), encoding="utf-8")
            env_rot = self.base_env(
                extra={"TEST_FAKE_TS": f"20260106-00000{i}", "CLAUDE_HARNESS_MAX_BACKUPS": "3"}
            )
            env_rot["PATH"] = f"{date_bin}{os.pathsep}{env_rot['PATH']}"
            self.assertEqual(
                self.run_cmd(
                    ["bash", str(CLI_BIN), "harden", *win_opt, "--base", str(base_file)], env=env_rot
                ).returncode,
                0,
            )
        baks = list(self.claude_dir.glob("settings.json.bak.*-harness"))
        self.assertEqual(len(baks), 3)

    def test_uninstall_propagates_unharden_refusal_output(self) -> None:
        self.assertEqual(self.run_cmd(["bash", str(INSTALL_SH)]).returncode, 0)
        cli = self.bin_dir / "claude-harness"
        win_opt = ["--allow-uncontained-windows"] if sys.platform == "win32" else []
        self.assertEqual(self.run_cmd([str(cli), "harden", *win_opt]).returncode, 0)

        # Corrupt .claude-harness-hardening.json so unharden refuses
        (self.claude_dir / ".claude-harness-hardening.json").write_text("{corrupt hardening", encoding="utf-8")

        res_plain = self.run_cmd([str(cli), "uninstall"])
        self.assertEqual(res_plain.returncode, 1, res_plain.stdout + res_plain.stderr)
        self.assertTrue(cli.is_file())
        self.assertTrue(self.share_dir.is_dir())
        self.assertTrue(res_plain.stderr.strip(), "plain uninstall must report refusal on stderr")
        self.assertIn("refused", res_plain.stderr.lower())

        res_json = self.run_cmd([str(cli), "uninstall", "--json"])
        self.assertEqual(res_json.returncode, 1, res_json.stdout + res_json.stderr)
        self.assertTrue(cli.is_file())
        self.assertTrue(self.share_dir.is_dir())
        data = json.loads(res_json.stdout)
        self.assertEqual(data["status"], "refused")
        self.assertIn(".claude-harness-hardening.json", data["error"])

    def test_init_repo_resolution_order_plugin_cache_checkout_share_dir(self) -> None:
        # Stage an isolated mock checkout with mock plugins/verification/kit/ and core/
        mock_checkout = self.tmp_root / "mock-checkout"
        shutil.copytree(REPO_ROOT / "core", mock_checkout / "core")
        shutil.copytree(REPO_ROOT / "bin", mock_checkout / "bin")
        shutil.copy2(REPO_ROOT / "VERSION", mock_checkout / "VERSION")
        _create_mock_kit(mock_checkout / "plugins" / "verification" / "kit", marker="checkout-kit")

        mock_share = self.tmp_root / "mock-share"
        shutil.copytree(mock_checkout / "core", mock_share / "core")
        shutil.copytree(mock_checkout / "bin", mock_share / "bin")
        shutil.copy2(REPO_ROOT / "VERSION", mock_share / "VERSION")
        _create_mock_kit(mock_share / "kit", marker="share-kit")

        plugin_cache_root = self.claude_dir / "plugins" / "cache" / "claude-harness" / "verification" / "0.3.0"
        _create_mock_kit(plugin_cache_root / "kit", marker="plugin-cache-kit")

        # Tier 1: installed_plugins.json takes precedence over checkout and share_dir
        (self.claude_dir / "plugins").mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "plugins" / "installed_plugins.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "plugins": {
                        "verification@claude-harness": [{"version": "0.3.0", "installPath": str(plugin_cache_root)}]
                    },
                }
            ),
            encoding="utf-8",
        )
        repo1 = self._make_uv_git_repo("repo-tier1")
        env1 = self.base_env(extra={"CLAUDE_HARNESS_SHARE_DIR": str(mock_share)})
        r1 = self.run_cmd(["bash", str(mock_checkout / "bin" / "claude-harness"), "init-repo", str(repo1)], env=env1)
        self.assertEqual(r1.returncode, 0, r1.stdout + r1.stderr)
        self.assertEqual((repo1 / ".claude" / "kit-source.txt").read_text(encoding="utf-8").strip(), "plugin-cache-kit")

        # Tier 2: without installed_plugins.json, checkout plugins/verification/kit/ wins over share_dir/kit/
        (self.claude_dir / "plugins" / "installed_plugins.json").unlink()
        repo2 = self._make_uv_git_repo("repo-tier2")
        # Invoke mock_checkout/bin/claude-harness WITHOUT overriding CLAUDE_HARNESS_SHARE_DIR
        r2 = self.run_cmd(["bash", str(mock_checkout / "bin" / "claude-harness"), "init-repo", str(repo2)])
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertEqual((repo2 / ".claude" / "kit-source.txt").read_text(encoding="utf-8").strip(), "checkout-kit")

        # Tier 3: without installed_plugins.json and without checkout plugins/verification/kit/, falls back to $CLAUDE_HARNESS_SHARE_DIR/kit/
        shutil.rmtree(mock_checkout / "plugins")
        repo3 = self._make_uv_git_repo("repo-tier3")
        r3 = self.run_cmd(
            ["bash", str(mock_checkout / "bin" / "claude-harness"), "init-repo", str(repo3)],
            env=self.base_env(extra={"CLAUDE_HARNESS_SHARE_DIR": str(mock_share)}),
        )
        self.assertEqual(r3.returncode, 0, r3.stdout + r3.stderr)
        self.assertEqual((repo3 / ".claude" / "kit-source.txt").read_text(encoding="utf-8").strip(), "share-kit")

        # Dry-run works cleanly too
        repo4 = self._make_uv_git_repo("repo-dry")
        rdry = self.run_cmd(
            ["bash", str(mock_checkout / "bin" / "claude-harness"), "init-repo", str(repo4), "--dry-run"],
            env=self.base_env(extra={"CLAUDE_HARNESS_SHARE_DIR": str(mock_share)}),
        )
        self.assertEqual(rdry.returncode, 0, rdry.stdout + rdry.stderr)
        self.assertIn("would keep (existing): justfile", rdry.stdout)
        self.assertFalse((repo4 / ".claude" / "verification.lock").exists())

    def test_cli_crlf_output_and_installed_plugins_backslash_normalization(self) -> None:
        plugin_cache_root = self.claude_dir / "plugins" / "cache" / "claude-harness" / "verification" / "0.3.0"
        _create_mock_kit(plugin_cache_root / "kit", marker="backslash-plugin-kit")
        (self.claude_dir / "plugins").mkdir(parents=True, exist_ok=True)
        backslash_path = str(plugin_cache_root).replace("/", "\\")
        (self.claude_dir / "plugins" / "installed_plugins.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "plugins": {
                        "verification@claude-harness": [{"version": "0.3.0", "installPath": backslash_path}]
                    },
                }
            ),
            encoding="utf-8",
        )

        # Wrap python3 to emit CRLF (\r\n) on stdout, verifying check_d7_guard, check_claude_version,
        # and resolve_kit_dir strip trailing \r cleanly.
        crlf_py_dir = self.tmp_root / "crlf-py-cli"
        _make_executable(
            crlf_py_dir / "python3",
            f"""#!/bin/sh
"{Path(sys.executable).as_posix()}" "$@" | awk '{{sub(/\\r$/, ""); printf "%s\\r\\n", $0}}'
""",
        )
        repo = self._make_uv_git_repo("repo-backslash")
        env = self.base_env(
            extra={
                "CLAUDE_CONFIG_DIR": str(self.claude_dir),
                "CLAUDE_CODE_VERSION": "2.1.295 (Claude Code)",
            }
        )
        env["PATH"] = f"{crlf_py_dir}{os.pathsep}{env['PATH']}"

        res_st = self.run_cmd(["bash", str(CLI_BIN), "status"], env=env)
        self.assertEqual(res_st.returncode, 0, res_st.stdout + res_st.stderr)

        res_init = self.run_cmd(["bash", str(CLI_BIN), "init-repo", str(repo)], env=env)
        self.assertEqual(res_init.returncode, 0, res_init.stdout + res_init.stderr)
        self.assertEqual((repo / ".claude" / "kit-source.txt").read_text(encoding="utf-8").strip(), "backslash-plugin-kit")


if __name__ == "__main__":
    unittest.main()
