"""Hermetic temp-$HOME unittest suite for bin/claude-harness and install.sh."""

from __future__ import annotations

import functools
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, ClassVar

REPO_ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = REPO_ROOT / "install.sh"
CLI_BIN = REPO_ROOT / "bin" / "claude-harness"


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
        for item in ("core", "modules", "bin", "LICENSE", "pyproject.toml", "install.sh", "VERSION"):
            p = src_dir / item
            if p.exists():
                tf.add(p, arcname=f"{top_name}/{item}", filter=_filter)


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
        # Ensure real python3 dir is reachable
        py_dir = str(Path(sys.executable).resolve().parent)
        path_parts.append(py_dir)
        path_parts.append(sys_path)

        env = {
            "PATH": ":".join(path_parts),
            "HOME": str(self.home_dir),
            "CLAUDE_DIR": str(self.claude_dir),
            "CLAUDE_HARNESS_TMP": str(self.tmp_work),
            "TMPDIR": str(self.tmp_work),
            "GIT_CONFIG_GLOBAL": "/dev/null",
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
        return subprocess.run(
            cmd,
            cwd=str(cwd or REPO_ROOT),
            env=env or self.base_env(),
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=90,
        )

    def read_settings(self, claude_dir: Path | None = None) -> dict[str, Any]:
        p = (claude_dir or self.claude_dir) / "settings.json"
        return json.loads(p.read_text(encoding="utf-8"))


class TestPrereqsAndGuards(BaseInstallerTest):
    def test_missing_or_old_python3_exits_2(self) -> None:
        fake_bin = self.tmp_root / "old-py-bin"
        _make_executable(
            fake_bin / "python3",
            "#!/bin/sh\nif [ \"${1:-}\" = \"--version\" ]; then echo \"Python 3.8.10\"; exit 0; fi\nexit 1\n",
        )
        env = self.base_env()
        env["PATH"] = f"{fake_bin}:/usr/bin:/bin"
        # Use fake_bin first so python3 resolves to fake 3.8
        res = self.run_cmd(["bash", str(CLI_BIN), "install"], env=env)
        self.assertEqual(res.returncode, 2)
        self.assertIn("3.9", res.stderr)

    def test_windowsapps_python3_warning(self) -> None:
        win_dir = self.tmp_root / "WindowsApps"
        _make_executable(
            win_dir / "python3",
            f"#!/bin/sh\nexec {sys.executable} \"$@\"\n",
        )
        fake_uname = self.tmp_root / "fake-bin"
        _make_executable(fake_uname / "uname", "#!/bin/sh\necho MINGW64_NT-10.0\n")
        env = self.base_env()
        env["PATH"] = f"{fake_uname}:{win_dir}:{env['PATH']}"
        res = self.run_cmd(["bash", str(CLI_BIN), "status"], env=env)
        self.assertEqual(res.returncode, 0)
        self.assertIn("WindowsApps", res.stderr)

    def test_d7_relocated_claude_config_dir_refused_and_home_allowed(self) -> None:
        relocated = self.tmp_root / "relocated-claude"
        env_bad = self.base_env(extra={"CLAUDE_CONFIG_DIR": str(relocated)})
        res_bad = self.run_cmd(["bash", str(CLI_BIN), "install", "--force"], env=env_bad)
        self.assertEqual(res_bad.returncode, 1)
        self.assertIn("refusing CLAUDE_CONFIG_DIR", res_bad.stderr)
        self.assertFalse(relocated.exists())

        d7_target = self.tmp_root / "d7-target"
        env_ok = self.base_env(
            extra={"CLAUDE_CONFIG_DIR": str(self.claude_dir), "CLAUDE_DIR": str(d7_target)}
        )
        res_ok = self.run_cmd(["bash", str(CLI_BIN), "install", "--only", "none"], env=env_ok)
        self.assertEqual(res_ok.returncode, 0, res_ok.stderr)
        self.assertTrue((d7_target / "settings.json").is_file())

    def test_git_dir_refused_even_with_force(self) -> None:
        (self.claude_dir / ".git").mkdir(parents=True)
        for flags in ([], ["--force"], ["--dry-run", "--force"]):
            res = self.run_cmd(["bash", str(CLI_BIN), "install", *flags])
            self.assertEqual(res.returncode, 1)
            self.assertIn(".git", res.stderr)

    def test_version_gate_old_refused_force_allowed_and_min_passes(self) -> None:
        res_old = self.run_cmd(
            ["bash", str(CLI_BIN), "install"],
            env=self.base_env(extra={"CLAUDE_CODE_VERSION": "2.1.200 (Claude Code)"}),
        )
        self.assertEqual(res_old.returncode, 1)
        self.assertIn("2.1.295", res_old.stderr)
        self.assertFalse((self.claude_dir / "settings.json").exists())

        res_force = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--force", "--only", "none"],
            env=self.base_env(extra={"CLAUDE_CODE_VERSION": "2.1.200 (Claude Code)"}),
        )
        self.assertEqual(res_force.returncode, 0, res_force.stderr)
        self.assertIn("warning:", res_force.stderr)

        res_min = self.run_cmd(
            ["bash", str(CLI_BIN), "check"],
            env=self.base_env(extra={"CLAUDE_CODE_VERSION": "2.1.295 (Claude Code)"}),
        )
        self.assertEqual(res_min.returncode, 0, res_min.stderr)


class TestInstallScriptDualMode(BaseInstallerTest):
    def test_local_checkout_install_and_path_hint(self) -> None:
        res_hint = self.run_cmd(["bash", str(INSTALL_SH)], env=self.base_env(include_bin_dir=False))
        self.assertEqual(res_hint.returncode, 0, res_hint.stderr)
        self.assertIn(f'export PATH="{self.bin_dir}:$PATH"', res_hint.stdout)
        self.assertTrue((self.bin_dir / "claude-harness").is_file())
        self.assertTrue(os.access(self.bin_dir / "claude-harness", os.X_OK))
        self.assertTrue((self.share_dir / "core" / "merge.py").is_file())

        res_no_hint = self.run_cmd(["bash", str(INSTALL_SH)], env=self.base_env(include_bin_dir=True))
        self.assertEqual(res_no_hint.returncode, 0, res_no_hint.stderr)
        self.assertNotIn("export PATH=", res_no_hint.stdout)

        chk_ns = self.run_cmd(
            ["bash", str(INSTALL_SH), "--check", "--no-selftest"],
            env=self.base_env(include_bin_dir=True),
        )
        self.assertEqual(chk_ns.returncode, 0, chk_ns.stdout + chk_ns.stderr)
        chk_dry = self.run_cmd(
            ["bash", str(INSTALL_SH), "--check", "--dry-run"],
            env=self.base_env(include_bin_dir=True),
        )
        self.assertEqual(chk_dry.returncode, 0, chk_dry.stdout + chk_dry.stderr)

    def test_local_check_and_dry_run_do_not_touch_share_or_bin(self) -> None:
        res_dry = self.run_cmd(["bash", str(INSTALL_SH), "--dry-run"])
        self.assertEqual(res_dry.returncode, 0, res_dry.stderr)
        self.assertFalse(self.share_dir.exists())
        self.assertFalse(self.bin_dir.exists())
        self.assertFalse(self.claude_dir.exists())

        res_chk = self.run_cmd(["bash", str(INSTALL_SH), "--check"])
        self.assertEqual(res_chk.returncode, 1)
        self.assertFalse(self.share_dir.exists())
        self.assertFalse(self.bin_dir.exists())

        res_chk_ns = self.run_cmd(["bash", str(INSTALL_SH), "--check", "--no-selftest"])
        self.assertEqual(res_chk_ns.returncode, 1)
        res_chk_dry = self.run_cmd(["bash", str(INSTALL_SH), "--check", "--dry-run"])
        self.assertEqual(res_chk_dry.returncode, 1)

    def test_piped_stdin_remote_tarball_and_gh_token_no_leak(self) -> None:
        srv_dir = self.tmp_root / "srv"
        srv_dir.mkdir()
        tgz = srv_dir / "v0.2.0.tar.gz"
        _create_tarball(tgz, REPO_ROOT)
        server, port, thread = _start_http_server(srv_dir)
        try:
            secret = "ghp_super_secret_test_token_12345"
            env = self.base_env(
                extra={
                    "CLAUDE_HARNESS_TARBALL_URL": f"http://127.0.0.1:{port}/v0.2.0.tar.gz",
                    "GH_TOKEN": secret,
                }
            )
            script_text = INSTALL_SH.read_text(encoding="utf-8")
            res = self.run_cmd(["bash", "-s", "--", "--only", "verification"], env=env, stdin_text=script_text)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn(f"Bearer {secret}", _QuietHandler.recorded_auth)
            self.assertNotIn(secret, res.stdout)
            self.assertNotIn(secret, res.stderr)
            self.assertTrue((self.claude_dir / "hooks" / "guard_bash.py").is_file())
            self.assertEqual((self.share_dir / ".harness-ref").read_text(encoding="utf-8").strip(), "v0.2.0")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

    def test_remote_no_fetch_fails_when_uninstalled(self) -> None:
        script_text = INSTALL_SH.read_text(encoding="utf-8")
        res = self.run_cmd(["bash", "-s", "--", "--no-fetch"], stdin_text=script_text)
        self.assertEqual(res.returncode, 1)
        self.assertIn("--no-fetch", res.stderr)


class TestModuleMatrixAndBase(BaseInstallerTest):
    def test_module_matrix_c0_to_c4_and_hook_paths(self) -> None:
        cases = [
            ("C0", ["--only", "none"], 0),
            ("C1", ["--only", "none", "--with-python-hooks"], 2),
            ("C2", ["--only", "verification", "--with-python-hooks"], 7),
            ("C3", ["--only", "plan-engine", "--with-python-hooks"], 12),
            ("C4", ["--with-python-hooks"], 17),
        ]
        for label, flags, want in cases:
            with self.subTest(cfg=label):
                h = self.tmp_root / f"matrix-{label}" / "home"
                h.mkdir(parents=True, exist_ok=True)
                cdir = h / ".claude"
                env = self.base_env(
                    extra={
                        "HOME": str(h),
                        "CLAUDE_DIR": str(cdir),
                        "CLAUDE_HARNESS_SHARE_DIR": str(h / ".local" / "share" / "claude-harness"),
                        "CLAUDE_HARNESS_BIN_DIR": str(h / ".local" / "bin"),
                    }
                )
                res = self.run_cmd(["bash", str(INSTALL_SH), *flags], env=env)
                self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
                settings = self.read_settings(cdir)
                pairs = [
                    (ev, hk["command"])
                    for ev, groups in settings.get("hooks", {}).items()
                    for g in groups
                    for hk in g.get("hooks", [])
                ]
                self.assertEqual(len(pairs), want, pairs)
                self.assertEqual(len(set(pairs)), want)
                if label == "C0":
                    self.assertEqual(settings, {})
                for _ev, cmd in pairs:
                    m = re.search(r'"\$HOME/(\.claude/[^"]+)"', cmd)
                    self.assertIsNotNone(m, cmd)
                    assert m is not None
                    self.assertTrue((h / m.group(1)).is_file())
                if label in ("C3", "C4"):
                    cli = settings["env"]["PLAN_ENGINE_CLI"]
                    self.assertEqual(cli, os.path.join(os.path.realpath(cdir), "hooks", "ledger-cli.py"))

    def test_module_toggle_and_base_preservation(self) -> None:
        base_file = self.tmp_root / "settings.base.json"
        base_file.write_text(
            json.dumps({"model": "custom-model", "theme": "dark", "userPlugins": {"demo": True}}),
            encoding="utf-8",
        )
        custom_skill = self.claude_dir / "skills" / "private-skill" / "SKILL.md"
        custom_skill.parent.mkdir(parents=True, exist_ok=True)
        custom_skill.write_text("# user skill\n", encoding="utf-8")

        res = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--with-python-hooks", "--base", str(base_file)]
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.claude_dir / "hooks" / "ledger-cli.py").is_file())

        # Toggle down to verification only
        res2 = self.run_cmd(["bash", str(CLI_BIN), "install", "--only", "verification"])
        self.assertEqual(res2.returncode, 0, res2.stderr)
        self.assertFalse((self.claude_dir / "hooks" / "ledger-cli.py").exists())
        self.assertFalse((self.claude_dir / "hooks" / "pip_guard.py").exists())
        self.assertTrue(custom_skill.is_file())
        s2 = self.read_settings()
        self.assertEqual(s2["model"], "custom-model")
        self.assertEqual(s2["userPlugins"], {"demo": True})
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "check"]).returncode, 0)

    def test_cli_install_check_reapply_uninstall_with_overlapping_base(self) -> None:
        pip_cmd = (
            r'[ ! -f "$HOME/.claude/hooks/pip_guard.py" ] && exit 0; _in=$(cat); '
            r'case "$_in" in *[Pp][Ii][Pp]*|*[Uu][Vv]*|*[Cc][Oo][Nn][Dd][Aa]*|*[Pp][Yy][Tt][Hh][Oo][Nn]*|'
            r'*[Pp][Yy][Pp][Yy]*|*[Pp][Oo][Ee][Tt][Rr][Yy]*|*[Pp][Dd][Mm]*|*[Rr][Yy][Ee]*|'
            r'*[Hh][Aa][Tt][Cc][Hh]*|*[Mm][Aa][Mm][Bb][Aa]*|*easy_install*|*\\*) '
            "printf '%s' "
            r'"$_in" | exec python3 -I "$HOME/.claude/hooks/pip_guard.py" ;; *) exit 0 ;; esac'
        )
        base_file = self.tmp_root / "overlap.base.json"
        base_file.write_text(
            json.dumps(
                {
                    "model": "base-model",
                    "sandbox": {"enabled": False},
                    "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "0"},
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Edit",
                                "hooks": [{"type": "command", "command": pip_cmd, "timeout": 99}],
                            }
                        ]
                    },
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        res = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--with-python-hooks", "--base", str(base_file)]
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        s = self.read_settings()
        self.assertTrue(s["sandbox"]["enabled"])
        self.assertEqual(s["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "1")
        self.assertEqual(s["model"], "base-model")

        chk = self.run_cmd(["bash", str(CLI_BIN), "check", "--base", str(base_file)])
        self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)

        # Idempotent re-install without --force succeeds
        re_res = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--with-python-hooks", "--base", str(base_file)]
        )
        self.assertEqual(re_res.returncode, 0, re_res.stdout + re_res.stderr)

        # Uninstall restores base values
        ures = self.run_cmd(["bash", str(CLI_BIN), "uninstall"])
        self.assertEqual(ures.returncode, 0, ures.stderr)
        after = self.read_settings()
        self.assertFalse(after["sandbox"]["enabled"])
        self.assertEqual(after["env"]["CLAUDE_CODE_ENABLE_TODO_TOOLS"], "0")
        pip_after = [
            (g.get("matcher"), h)
            for g in after["hooks"]["PreToolUse"]
            for h in g.get("hooks", [])
            if h.get("command") == pip_cmd
        ]
        self.assertEqual(pip_after, [("Edit", {"type": "command", "command": pip_cmd, "timeout": 99})])

    def test_cli_live_edited_owned_hooks_refuse_and_preserve_on_base_drop(self) -> None:
        base_v1 = self.tmp_root / "cli_b1.json"
        base_v2 = self.tmp_root / "cli_b2.json"
        base_v1.write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Custom",
                                "hooks": [{"type": "command", "command": "echo base-hook", "timeout": 5}],
                            }
                        ]
                    }
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        base_v2.write_text(json.dumps({}, indent=2), encoding="utf-8")

        r1 = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--only", "none", "--base", str(base_v1)]
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        s = self.read_settings()
        s["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"] = 777
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        # Re-installing base_v1 without --force refuses
        r_refuse = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--only", "none", "--base", str(base_v1)]
        )
        self.assertEqual(r_refuse.returncode, 1)

        # Updating base_v1 -> base_v2 (hook dropped) without --force preserves live edit
        r_drop = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--only", "none", "--base", str(base_v2)]
        )
        self.assertEqual(r_drop.returncode, 0, r_drop.stderr)
        self.assertEqual(
            self.read_settings()["hooks"]["PreToolUse"][0]["hooks"][0]["timeout"],
            777,
        )


class TestCheckStatusUninstall(BaseInstallerTest):
    def test_check_status_and_uninstall_round_trip(self) -> None:
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        (self.claude_dir / "CLAUDE.md").write_text("# User Notes\nStay here.\n", encoding="utf-8")
        (self.claude_dir / "settings.json").write_text(json.dumps({"theme": "solarized"}), encoding="utf-8")

        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "install"]).returncode, 0)
        proj = self.claude_dir / "plan-state" / "projects" / "demo.json"
        proj.write_text("{}", encoding="utf-8")

        st = self.run_cmd(["bash", str(CLI_BIN), "status", "--json"])
        self.assertEqual(st.returncode, 0)
        self.assertEqual(json.loads(st.stdout)["drift"], "clean")

        # Reordered JSON stays clean
        s = self.read_settings()
        reordered = {k: s[k] for k in reversed(list(s.keys()))}
        (self.claude_dir / "settings.json").write_text(json.dumps(reordered, indent=2), encoding="utf-8")
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "check"]).returncode, 0)

        # Value drift detected
        s["sandbox"]["enabled"] = False
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "check"]).returncode, 1)
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "install"]).returncode, 1)
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "install", "--force"]).returncode, 0)

        # Dry-run uninstall leaves everything intact
        dry = self.run_cmd(["bash", str(CLI_BIN), "uninstall", "--dry-run"])
        self.assertEqual(dry.returncode, 0)
        self.assertTrue((self.claude_dir / ".claude-harness-manifest.json").is_file())

        # Uninstall preserves theme, user CLAUDE.md, and plan-state/projects
        u = self.run_cmd(["bash", str(CLI_BIN), "uninstall"])
        self.assertEqual(u.returncode, 0, u.stderr)
        self.assertEqual(self.read_settings()["theme"], "solarized")
        self.assertIn("Stay here.", (self.claude_dir / "CLAUDE.md").read_text(encoding="utf-8"))
        self.assertNotIn("plan-engine:begin", (self.claude_dir / "CLAUDE.md").read_text(encoding="utf-8"))
        self.assertTrue(proj.is_file())

        # --purge removes plan-state/projects
        up = self.run_cmd(["bash", str(CLI_BIN), "uninstall", "--purge"])
        self.assertEqual(up.returncode, 0, up.stderr)
        self.assertFalse((self.claude_dir / "plan-state").exists())


class TestSafetyAtomicity(BaseInstallerTest):
    def test_fresh_install_no_backup_and_cleans_created_tmp_parent(self) -> None:
        fresh_tmp = self.tmp_root / "nonexistent-tmp-parent"
        env = self.base_env(extra={"CLAUDE_HARNESS_TMP": str(fresh_tmp), "TMPDIR": str(fresh_tmp)})
        res = self.run_cmd(["bash", str(CLI_BIN), "install"], env=env)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(list(self.claude_dir.glob("settings.json.bak.*")), [])
        self.assertFalse(fresh_tmp.exists())

    def test_same_second_backup_collision_and_max3_rotation(self) -> None:
        date_bin = self.tmp_root / "date-bin"
        _make_executable(
            date_bin / "date",
            '#!/bin/sh\nif [ "${1:-}" = "+%Y%m%d-%H%M%S" ]; then echo "${TEST_FAKE_TS:-20260105-000002}"; exit 0; fi\nexec /bin/date "$@"\n',
        )
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "install"]).returncode, 0)
        s = self.read_settings()
        s["sameSecMarker"] = "keep-me"
        (self.claude_dir / "settings.json").write_text(json.dumps(s, indent=2), encoding="utf-8")

        env = self.base_env(extra={"TEST_FAKE_TS": "20260105-000002"})
        env["PATH"] = f"{date_bin}:{env['PATH']}"
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "install"], env=env).returncode, 0)
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "install"], env=env).returncode, 0)

        b0 = self.claude_dir / "settings.json.bak.20260105-000002-00-harness"
        b1 = self.claude_dir / "settings.json.bak.20260105-000002-01-harness"
        self.assertTrue(b0.is_file())
        self.assertTrue(b1.is_file())
        self.assertIn("sameSecMarker", b0.read_text(encoding="utf-8"))

        for i in range(1, 6):
            env_rot = self.base_env(
                extra={"TEST_FAKE_TS": f"20260106-00000{i}", "CLAUDE_HARNESS_MAX_BACKUPS": "3"}
            )
            env_rot["PATH"] = f"{date_bin}:{env_rot['PATH']}"
            self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "install"], env=env_rot).returncode, 0)
        baks = list(self.claude_dir.glob("settings.json.bak.*-harness"))
        self.assertEqual(len(baks), 3)

    def test_sigterm_rollback_and_settings_toctou(self) -> None:
        inst_share = self.tmp_root / "inst-share"
        shutil.copytree(REPO_ROOT, inst_share, ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"))
        custom_hook = inst_share / "modules" / "verification" / "hooks" / "guard_bash.py"
        inst_cli = inst_share / "bin" / "claude-harness"
        txt = inst_cli.read_text(encoding="utf-8")
        stale_anchor = 'if [ "$DELETE_CLAUDE_MD" = 1 ] && [ -e "$CLAUDE_DIR/CLAUDE.md" ]; then\n    rm -f "$CLAUDE_DIR/CLAUDE.md"\n  fi\n'
        set_anchor = '  cp "$stage/settings.json" "$CLAUDE_DIR/.settings.json.harness.$$"\n'
        self.assertIn(stale_anchor, txt)
        self.assertIn(set_anchor, txt)
        txt = txt.replace(
            stale_anchor,
            stale_anchor + '  if [ -n "${TEST_KILL_MID_APPLY:-}" ]; then kill -TERM $$; fi\n',
            1,
        )
        txt = txt.replace(
            set_anchor,
            '  if [ -n "${TEST_TOCTOU_CMD:-}" ]; then eval "$TEST_TOCTOU_CMD"; fi\n' + set_anchor,
            1,
        )
        inst_cli.write_text(txt, encoding="utf-8")
        inst_cli.chmod(0o755)

        env = self.base_env(extra={"CLAUDE_HARNESS_SHARE_DIR": str(inst_share)})
        self.assertEqual(self.run_cmd(["bash", str(inst_cli), "install"], env=env).returncode, 0)

        # Modify hook in inst_share, then trigger SIGTERM mid-apply -> original file restored!
        orig_bytes = (self.claude_dir / "hooks" / "guard_bash.py").read_bytes()
        custom_hook.write_text(custom_hook.read_text(encoding="utf-8") + "\n# v2\n", encoding="utf-8")

        env_kill = self.base_env(
            extra={"CLAUDE_HARNESS_SHARE_DIR": str(inst_share), "TEST_KILL_MID_APPLY": "1"}
        )
        res_kill = self.run_cmd(["bash", str(inst_cli), "install"], env=env_kill)
        self.assertNotEqual(res_kill.returncode, 0)
        self.assertEqual((self.claude_dir / "hooks" / "guard_bash.py").read_bytes(), orig_bytes)
        self.assertEqual(
            self.run_cmd(["bash", str(CLI_BIN), "check"], env=self.base_env()).returncode,
            0,
        )

        # Trigger TOCTOU concurrent edit on settings.json -> exit 1, concurrent edit kept, hook rolled back
        toctou_cmd = (
            "python3 -c \"import json,os; p=os.path.join(os.environ['CLAUDE_DIR'],'settings.json');"
            "d=json.load(open(p)); d['concurrentEdit']='kept'; open(p,'w').write(json.dumps(d,indent=2))\""
        )
        env_toctou = self.base_env(
            extra={"CLAUDE_HARNESS_SHARE_DIR": str(inst_share), "TEST_TOCTOU_CMD": toctou_cmd}
        )
        res_toctou = self.run_cmd(["bash", str(inst_cli), "install"], env=env_toctou)
        self.assertEqual(res_toctou.returncode, 1)
        self.assertIn("changed while apply was running", res_toctou.stderr)
        self.assertEqual(self.read_settings()["concurrentEdit"], "kept")
        self.assertEqual((self.claude_dir / "hooks" / "guard_bash.py").read_bytes(), orig_bytes)


class TestUpdateAndInitRepo(BaseInstallerTest):
    def test_update_preserves_modules_and_base_and_no_fetch_refuses(self) -> None:
        base_file = self.tmp_root / "settings.base.json"
        base_file.write_text(json.dumps({"model": "base-keep"}), encoding="utf-8")
        res = self.run_cmd(
            [
                "bash",
                str(INSTALL_SH),
                "--only",
                "verification",
                "--with-python-hooks",
                "--base",
                str(base_file),
            ]
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        # --no-fetch refuses update
        nf = self.run_cmd([str(self.bin_dir / "claude-harness"), "update", "--no-fetch"])
        self.assertEqual(nf.returncode, 1)

        srv_dir = self.tmp_root / "upd-srv"
        srv_dir.mkdir()
        tgz = srv_dir / "v0.2.0.tar.gz"
        _create_tarball(tgz, REPO_ROOT)
        server, port, thread = _start_http_server(srv_dir)
        try:
            env = self.base_env(
                extra={"CLAUDE_HARNESS_TARBALL_URL": f"http://127.0.0.1:{port}/v0.2.0.tar.gz"}
            )
            dry = self.run_cmd([str(self.bin_dir / "claude-harness"), "update", "--ref", "v0.2.0", "--dry-run"], env=env)
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertEqual((self.share_dir / ".harness-ref").read_text(encoding="utf-8").strip(), "local")

            upd = self.run_cmd([str(self.bin_dir / "claude-harness"), "update", "--ref", "v0.2.0", "--json"], env=env)
            self.assertEqual(upd.returncode, 0, upd.stderr)
            upd_json = json.loads(upd.stdout)
            self.assertEqual(upd_json["status"], "ok")
            self.assertEqual(upd_json["action"], "apply")
            self.assertEqual((self.share_dir / ".harness-ref").read_text(encoding="utf-8").strip(), "v0.2.0")
            manifest = json.loads((self.claude_dir / ".claude-harness-manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["modules"], ["verification", "verification-kit", "python-hooks"])
            self.assertEqual(self.read_settings()["model"], "base-keep")

            dry_json_res = self.run_cmd(
                [str(self.bin_dir / "claude-harness"), "update", "--ref", "v0.2.0", "--dry-run", "--json"],
                env=env,
            )
            self.assertEqual(dry_json_res.returncode, 0, dry_json_res.stderr)
            dry_json = json.loads(dry_json_res.stdout)
            self.assertEqual(dry_json["status"], "ok")
            self.assertEqual(dry_json["action"], "update")
            self.assertTrue(dry_json["dry_run"])
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)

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

    def _add_kit_tool_stubs(self, bin_dir: Path) -> None:
        for tool in ("uv", "just", "ast-grep", "lefthook"):
            _make_executable(bin_dir / tool, "#!/bin/sh\nexit 0\n")
        if not shutil.which("jq"):
            jq_body = """
import json, sys
args = sys.argv[1:]
if "--slurpfile" in args:
    idx = args.index("--slurpfile")
    slurp = json.loads(open(args[idx + 2], encoding="utf-8").read())
    target = args[idx + 4]
    cur = json.loads(open(target, encoding="utf-8").read())
    deny = cur.setdefault("permissions", {}).setdefault("deny", [])
    for item in slurp.get("permissions", {}).get("deny", []):
        if item not in deny:
            deny.append(item)
    dw = cur.setdefault("sandbox", {}).setdefault("filesystem", {}).setdefault("denyWrite", [])
    for item in slurp.get("sandbox", {}).get("filesystem", {}).get("denyWrite", []):
        if item not in dw:
            dw.append(item)
    print(json.dumps(cur, indent=2))
"""
            _make_executable(bin_dir / "jq", f"#!{sys.executable}\n{jq_body}")

    def test_init_repo_from_installed_kit_and_idempotency(self) -> None:
        self._add_kit_tool_stubs(self.stub_bin)
        self.assertEqual(self.run_cmd(["bash", str(CLI_BIN), "install"]).returncode, 0)
        repo = self._make_uv_git_repo("repo-installed")

        dry = self.run_cmd(["bash", str(CLI_BIN), "init-repo", str(repo), "--dry-run"])
        self.assertEqual(dry.returncode, 0, dry.stderr)
        self.assertIn("would keep (existing): justfile", dry.stdout)
        self.assertFalse((repo / ".claude" / "verification.lock").exists())

        res = self.run_cmd(["bash", str(CLI_BIN), "init-repo", str(repo)])
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertEqual(
            (repo / "justfile").read_text(encoding="utf-8"),
            "# user justfile\ncheck:\n\techo ok\n",
        )
        self.assertTrue((repo / "rules" / "anti-hack.yml").is_file())
        self.assertTrue((repo / "scripts" / "blind-diff-review.sh").is_file())
        self.assertTrue(os.access(repo / "scripts" / "blind-diff-review.sh", os.X_OK))
        self.assertTrue((repo / ".claude" / "verification.lock").is_file())
        repo_settings = json.loads((repo / ".claude" / "settings.json").read_text(encoding="utf-8"))
        self.assertIn("Bash(echo *)", repo_settings["permissions"]["allow"])
        self.assertIn("Edit(./justfile)", repo_settings["permissions"]["deny"])

        # Idempotent second run
        res2 = self.run_cmd(["bash", str(CLI_BIN), "init-repo", str(repo)])
        self.assertEqual(res2.returncode, 0)
        self.assertIn("Already bootstrapped", res2.stdout)

    def test_init_repo_fallback_from_share_dir_staging(self) -> None:
        self._add_kit_tool_stubs(self.stub_bin)
        # Do NOT install verification-kit into $CLAUDE_DIR; invoke directly from repo share dir
        repo = self._make_uv_git_repo("repo-fallback")
        res = self.run_cmd(
            ["bash", str(CLI_BIN), "init-repo", str(repo)],
            env=self.base_env(extra={"CLAUDE_HARNESS_SHARE_DIR": str(REPO_ROOT)}),
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertTrue((repo / "scripts" / "blind-diff-review.sh").is_file())
        self.assertTrue(os.access(repo / "scripts" / "blind-diff-review.sh", os.X_OK))
        self.assertTrue((repo / ".claude" / "verification.lock").is_file())


class TestPhase5InstallerSafetyAndPersistence(BaseInstallerTest):
    def test_bare_install_and_additive_with_python_hooks_preserve_only_selection(self) -> None:
        r1 = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--only", "verification", "--with-python-hooks"]
        )
        self.assertEqual(r1.returncode, 0, r1.stderr)
        m1 = json.loads((self.claude_dir / ".claude-harness-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m1["modules"], ["verification", "verification-kit", "python-hooks"])

        # Bare install must preserve existing manifest modules
        r2 = self.run_cmd(["bash", str(CLI_BIN), "install"])
        self.assertEqual(r2.returncode, 0, r2.stderr)
        m2 = json.loads((self.claude_dir / ".claude-harness-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m2["modules"], ["verification", "verification-kit", "python-hooks"])
        self.assertFalse((self.claude_dir / "hooks" / "ledger-cli.py").exists())

        # Reset to --only verification (no python-hooks), then additive --with-python-hooks without --only
        r3 = self.run_cmd(["bash", str(CLI_BIN), "install", "--only", "verification"])
        self.assertEqual(r3.returncode, 0, r3.stderr)
        r4 = self.run_cmd(["bash", str(CLI_BIN), "install", "--with-python-hooks"])
        self.assertEqual(r4.returncode, 0, r4.stderr)
        m4 = json.loads((self.claude_dir / ".claude-harness-manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m4["modules"], ["verification", "verification-kit", "python-hooks"])
        self.assertFalse((self.claude_dir / "hooks" / "ledger-cli.py").exists())
        self.assertTrue((self.claude_dir / "hooks" / "pip_guard.py").is_file())

    def test_destination_symlink_refused_without_force_and_replaced_atomically_with_force(self) -> None:
        canary = self.tmp_root / "canary-target.txt"
        canary.write_text("CANARY-UNTOUCHED\n", encoding="utf-8")
        guard_dst = self.claude_dir / "hooks" / "guard_bash.py"
        guard_dst.parent.mkdir(parents=True, exist_ok=True)
        os.symlink(canary, guard_dst)

        # Without --force: must refuse and leave symlink + canary intact
        r_refuse = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--only", "verification"]
        )
        self.assertEqual(r_refuse.returncode, 1)
        self.assertTrue(guard_dst.is_symlink())
        self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY-UNTOUCHED\n")

        # With --force: replaces symlink atomically without writing through to canary
        r_force = self.run_cmd(
            ["bash", str(CLI_BIN), "install", "--only", "verification", "--force"]
        )
        self.assertEqual(r_force.returncode, 0, r_force.stderr)
        self.assertFalse(guard_dst.is_symlink())
        self.assertTrue(guard_dst.is_file())
        self.assertEqual(canary.read_text(encoding="utf-8"), "CANARY-UNTOUCHED\n")

    def test_update_default_ref_is_v020(self) -> None:
        srv_dir = self.tmp_root / "upd-def-srv"
        srv_dir.mkdir()
        tgz = srv_dir / "v0.2.0.tar.gz"
        _create_tarball(tgz, REPO_ROOT)
        server, port, thread = _start_http_server(srv_dir)
        try:
            env = self.base_env(
                extra={"CLAUDE_HARNESS_TARBALL_URL": f"http://127.0.0.1:{port}/v0.2.0.tar.gz"}
            )
            dry = self.run_cmd(
                ["bash", str(CLI_BIN), "update", "--dry-run", "--json"],
                env=env,
            )
            self.assertEqual(dry.returncode, 0, dry.stderr)
            self.assertEqual(json.loads(dry.stdout)["ref"], "v0.2.0")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
