"""TDD suite for Phase 1: _harness_contain, SAFE_GIT_ARGS, F-048 pinning, guards, harden staging."""

from __future__ import annotations

import ctypes
import errno
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"
VERIFICATION_HOOKS_DIR = REPO_ROOT / "plugins" / "verification" / "hooks"
PYTHON_HOOKS_DIR = REPO_ROOT / "plugins" / "python-hooks" / "hooks"
PLAN_ENGINE_PARENT = REPO_ROOT / "plugins" / "plan-engine" / "hooks"
HARDEN_PY = REPO_ROOT / "core" / "harden.py"

for _p in (CORE_RUNTIME_DIR, VERIFICATION_HOOKS_DIR, PYTHON_HOOKS_DIR, PLAN_ENGINE_PARENT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import _verify_state  # noqa: E402
import guard_bash  # noqa: E402
import guard_files  # noqa: E402
import ruff_on_edit  # noqa: E402
import verify_on_stop  # noqa: E402
import verify_session  # noqa: E402
from plan_engine import gitops as pe_gitops  # noqa: E402
from plan_engine import guards as pe_guards  # noqa: E402
from plan_engine import hooks as pe_hooks  # noqa: E402


def _in_outer_sandbox() -> bool:
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        fn = libc.sandbox_check
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        fn.restype = ctypes.c_int
        return int(fn(os.getpid(), None, 0)) == 1
    except (OSError, AttributeError, ValueError):
        return False


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init", "-q"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.name", "Tester"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "user.email", "tester@example.invalid"], cwd=str(repo), check=True)
    subprocess.run(["git", "config", "commit.gpgsign", "false"], cwd=str(repo), check=True)


def _git_commit_all(repo: Path, msg: str = "init") -> str:
    subprocess.run(["git", "add", "-A"], cwd=str(repo), check=True)
    subprocess.run(
        ["git", "commit", "-qm", msg, "--no-verify"],
        cwd=str(repo),
        check=True,
    )
    res = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=str(repo),
        capture_output=True,
        text=True,
        check=True,
    )
    return res.stdout.strip()


class TestHarnessContain(unittest.TestCase):
    def setUp(self) -> None:
        import _harness_contain

        self.contain = _harness_contain
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.home = self.tmp_root / "home"
        self.repo = self.tmp_root / "repo"
        self.home.mkdir(parents=True, exist_ok=True)
        (self.home / ".ssh").mkdir(parents=True, exist_ok=True)
        (self.home / ".ssh" / "id_canary").write_text("CANARY-SSH-KEY\n", encoding="utf-8")
        (self.home / ".claude").mkdir(parents=True, exist_ok=True)
        (self.home / ".local" / "share" / "claude-harness").mkdir(parents=True, exist_ok=True)
        (self.home / ".local" / "bin").mkdir(parents=True, exist_ok=True)
        _init_git_repo(self.repo)
        (self.repo / "src").mkdir(parents=True, exist_ok=True)
        (self.repo / "src" / "keep.py").write_text("x = 1\n", encoding="utf-8")
        _git_commit_all(self.repo, "base")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipIf(
        _in_outer_sandbox() or not os.path.isfile("/usr/bin/sandbox-exec"),
        "nested sandbox-exec disallowed inside Seatbelt",
    )
    def test_real_sandbox_exec_containment_rules(self) -> None:
        ok_res = self.contain.run_contained(
            ["/bin/sh", "-c", "echo hello > src/ok.txt"],
            cwd=str(self.repo),
            root=str(self.repo),
            home=str(self.home),
            timeout=10.0,
        )
        self.assertEqual(ok_res.returncode, 0, ok_res.stderr)
        self.assertEqual((self.repo / "src" / "ok.txt").read_text(encoding="utf-8").strip(), "hello")

        git_cfg_before = (self.repo / ".git" / "config").read_text(encoding="utf-8")
        cfg_res = self.contain.run_contained(
            ["/bin/sh", "-c", "echo '[core]\n\tfsmonitor = pwn' >> .git/config"],
            cwd=str(self.repo),
            root=str(self.repo),
            home=str(self.home),
            timeout=10.0,
        )
        self.assertNotEqual(cfg_res.returncode, 0)
        self.assertEqual((self.repo / ".git" / "config").read_text(encoding="utf-8"), git_cfg_before)

        hook_res = self.contain.run_contained(
            ["/bin/sh", "-c", "echo '#!/bin/sh\nid' > .git/hooks/post-commit"],
            cwd=str(self.repo),
            root=str(self.repo),
            home=str(self.home),
            timeout=10.0,
        )
        self.assertNotEqual(hook_res.returncode, 0)
        self.assertFalse((self.repo / ".git" / "hooks" / "post-commit").exists())

        settings_res = self.contain.run_contained(
            ["/bin/sh", "-c", "mkdir -p .claude && echo '{}' > .claude/settings.local.json"],
            cwd=str(self.repo),
            root=str(self.repo),
            home=str(self.home),
            timeout=10.0,
        )
        self.assertNotEqual(settings_res.returncode, 0)
        self.assertFalse((self.repo / ".claude" / "settings.local.json").exists())

        ssh_res = self.contain.run_contained(
            ["/bin/sh", "-c", 'cat "$HOME/.ssh/id_canary"'],
            cwd=str(self.repo),
            root=str(self.repo),
            home=str(self.home),
            timeout=10.0,
            extra_env={"HOME": str(self.home)},
        )
        self.assertNotEqual(ssh_res.returncode, 0)
        self.assertNotIn("CANARY-SSH-KEY", ssh_res.stdout)

    def test_sbpl_profile_post_allow_deny_order_and_paths(self) -> None:
        (self.repo / ".claude").mkdir(parents=True, exist_ok=True)
        (self.repo / ".claude" / "verification.lock").write_text("", encoding="utf-8")
        (self.home / ".claude" / "settings.json").write_text(
            json.dumps({"sandbox": {"filesystem": {"denyRead": ["~/.custom-secret"]}}}),
            encoding="utf-8",
        )
        captured: list[list[str]] = []

        def fake_run(args: list[str], cwd: str, *, timeout: float, env: dict[str, str] | None = None):
            if args and args[0] == "git":
                return subprocess.CompletedProcess(args, 0, stdout=".git\n", stderr="")
            captured.append(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with (
            mock.patch.object(self.contain, "in_sandbox", return_value=False),
            mock.patch.object(os.path, "isfile", return_value=True),
            mock.patch.object(os, "access", return_value=True),
            mock.patch.object(self.contain, "run_with_pgkill", side_effect=fake_run),
        ):
            res = self.contain.run_contained(
                ["echo", "ok"],
                cwd=str(self.repo),
                root=str(self.repo),
                home=str(self.home),
                timeout=10.0,
                extra_deny_write=[str(self.repo / "custom.lock")],
            )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(len(captured), 1)
        cmd = captured[0]
        self.assertEqual(cmd[0], self.contain.SANDBOX_EXEC)
        self.assertEqual(cmd[1], "-p")
        profile = cmd[2]

        # Extract -D params
        params: dict[str, str] = {}
        i = 3
        while i < len(cmd) and cmd[i] == "-D":
            k, v = cmd[i + 1].split("=", 1)
            params[k] = v
            i += 2

        self.assertIn("(deny network*)", profile)
        allow_pos = profile.index("(allow file-write*")
        last_deny_pos = profile.rindex("(deny file-write*")
        self.assertGreater(last_deny_pos, allow_pos)

        def _norm_sbpl_val(p: str) -> str:
            if sys.platform == "win32":
                return self.contain._harness_platform.path_key_str(p)
            return p

        param_vals = {_norm_sbpl_val(v) for v in params.values()}
        for must_read_deny in (
            str(self.home / ".ssh"),
            str(self.home / ".claude" / "verify-state"),
            str(self.home / ".custom-secret"),
        ):
            self.assertTrue(
                _norm_sbpl_val(must_read_deny) in param_vals
                or _norm_sbpl_val(os.path.realpath(must_read_deny)) in param_vals,
                f"Missing denyRead {must_read_deny}",
            )

        post_allow_segment = profile[allow_pos:]
        post_allow_keys = []
        for k, v in params.items():
            if f'(param "{k}")' in post_allow_segment and k.startswith("DW"):
                post_allow_keys.append(_norm_sbpl_val(v))
        post_vals = set(post_allow_keys)
        for must_write_deny in (
            str(self.repo / ".git" / "config"),
            str(self.repo / ".git" / "hooks"),
            str(self.repo / ".claude" / "settings.json"),
            str(self.repo / ".claude" / "settings.local.json"),
            str(self.repo / "justfile"),
            str(self.repo / "Justfile"),
            str(self.repo / ".justfile"),
            str(self.repo / "ruff.toml"),
            str(self.repo / ".claude" / "agents"),
            str(self.repo / ".claude" / "skills"),
            str(self.repo / ".claude" / "verification.lock"),
            str(self.repo / "custom.lock"),
            str(self.home / ".claude" / "CLAUDE.md"),
            str(self.home / ".claude" / "settings.json"),
            str(self.home / ".claude" / "settings.local.json"),
            str(self.home / ".claude" / "verify-state"),
            str(self.home / ".claude" / "plugins" / "cache"),
            str(self.home / ".claude" / "plugins" / "installed_plugins.json"),
            str(self.home / ".claude" / "plugins" / "known_marketplaces.json"),
            str(self.home / ".claude" / ".claude-harness-hardening.json"),
            str(self.home / ".local" / "share" / "claude-harness"),
            str(self.home / ".local" / "bin" / "claude-harness"),
        ):
            self.assertTrue(
                _norm_sbpl_val(must_write_deny) in post_vals
                or _norm_sbpl_val(os.path.realpath(must_write_deny)) in post_vals,
                f"Missing post-allow denyWrite {must_write_deny}",
            )
        for must_not_deny in (
            str(self.home / ".claude" / "plan-state"),
            str(self.home / ".claude" / "plugins" / "data"),
        ):
            self.assertNotIn(_norm_sbpl_val(must_not_deny), post_vals)
            self.assertNotIn(os.path.realpath(must_not_deny), post_vals)

        # Linked worktree git_common_dir distinct from root/.git
        common_dir = self.tmp_root / "main-repo" / ".git"
        common_dir.mkdir(parents=True, exist_ok=True)
        captured.clear()

        def fake_wt_run(args: list[str], cwd: str, *, timeout: float, env: dict[str, str] | None = None):
            if args and args[0] == "git":
                return subprocess.CompletedProcess(args, 0, stdout=str(common_dir) + "\n", stderr="")
            captured.append(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        with (
            mock.patch.object(self.contain, "in_sandbox", return_value=False),
            mock.patch.object(os.path, "isfile", return_value=True),
            mock.patch.object(os, "access", return_value=True),
            mock.patch.object(self.contain, "run_with_pgkill", side_effect=fake_wt_run),
        ):
            self.contain.run_contained(
                ["echo", "wt"],
                cwd=str(self.repo),
                root=str(self.repo),
                home=str(self.home),
                timeout=10.0,
            )
        wt_cmd = captured[0]
        wt_params: dict[str, str] = {}
        j = 3
        while j < len(wt_cmd) and wt_cmd[j] == "-D":
            k, v = wt_cmd[j + 1].split("=", 1)
            wt_params[k] = v
            j += 2
        wt_dw = {_norm_sbpl_val(v) for k, v in wt_params.items() if k.startswith("DW")}
        self.assertIn(_norm_sbpl_val(os.path.realpath(str(common_dir / "config"))), wt_dw)
        self.assertIn(_norm_sbpl_val(os.path.realpath(str(common_dir / "hooks"))), wt_dw)

    def test_linux_bwrap_argv_and_inherit_and_unavailable(self) -> None:
        (self.home / ".netrc").write_text("machine example\n", encoding="utf-8")
        captured: list[list[str]] = []

        def fake_run(args: list[str], cwd: str, *, timeout: float, env: dict[str, str] | None = None):
            if args and args[0] == "git":
                return subprocess.CompletedProcess(args, 0, stdout=".git\n", stderr="")
            captured.append(args)
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        real_isfile = os.path.isfile

        def fake_isfile(p: str) -> bool:
            if p == self.contain.SANDBOX_EXEC:
                return False
            return real_isfile(p)

        with (
            mock.patch.object(self.contain, "in_sandbox", return_value=False),
            mock.patch.object(os.path, "isfile", side_effect=fake_isfile),
            mock.patch.object(shutil, "which", return_value="/usr/bin/bwrap"),
            mock.patch.object(self.contain, "run_with_pgkill", side_effect=fake_run),
        ):
            self.contain.run_contained(
                ["echo", "linux"],
                cwd=str(self.repo),
                root=str(self.repo),
                home=str(self.home),
                timeout=10.0,
            )
        self.assertEqual(len(captured), 1)
        bcmd = captured[0]
        self.assertEqual(bcmd[0], "/usr/bin/bwrap")
        self.assertIn("--unshare-net", bcmd)
        self.assertIn("--ro-bind", bcmd)
        self.assertIn("--bind", bcmd)
        self.assertIn("--tmpfs", bcmd)
        self.assertIn(os.path.realpath(str(self.repo / ".git" / "config")), bcmd)
        self.assertIn(os.path.realpath(str(self.home / ".ssh")), bcmd)

        # ContainmentUnavailable when neither in_sandbox, sandbox-exec, nor bwrap exists
        with (
            mock.patch.object(self.contain, "in_sandbox", return_value=False),
            mock.patch.object(os.path, "isfile", side_effect=fake_isfile),
            mock.patch.object(shutil, "which", return_value=None),
            self.assertRaises(self.contain.ContainmentUnavailable),
        ):
            self.contain.run_contained(
                ["echo", "fail"],
                cwd=str(self.repo),
                root=str(self.repo),
                home=str(self.home),
                timeout=10.0,
            )

        # Inherit path strips secret env and emits INHERIT_NOTE once
        noted: list[bool] = []
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(self.contain, "in_sandbox", return_value=True),
            mock.patch.dict(
                os.environ,
                {"FOO_TOKEN": "secret1", "AWS_SECRET_ACCESS_KEY": "secret2", "KEEP_VAR": "ok"},
                clear=False,
            ),
            mock.patch.object(sys, "stderr", stderr_buf),
        ):
            res = self.contain.run_contained(
                [sys.executable, "-c", "import os; print(os.environ.get('FOO_TOKEN',''), os.environ.get('KEEP_VAR',''))"],
                cwd=str(self.repo),
                root=str(self.repo),
                home=str(self.home),
                timeout=10.0,
                noted=noted,
            )
        self.assertEqual(res.returncode, 0)
        self.assertEqual(res.stdout.strip(), "ok")
        self.assertIn(self.contain.INHERIT_NOTE, stderr_buf.getvalue())
        self.assertEqual(noted, [True])

    @unittest.skipIf(sys.platform == "win32", "POSIX os.killpg test; Win32 Job Object covered in test_platform.py")
    def test_timeout_grandchild_cleanup_os_killpg(self) -> None:
        pid_file = self.tmp_root / "grandchild.pid"
        cmd = ["/bin/sh", "-c", f"sleep 30 & echo $! > '{pid_file}'; wait"]
        with self.assertRaises(subprocess.TimeoutExpired):
            self.contain.run_with_pgkill(cmd, cwd=str(self.repo), timeout=0.3)

        self.assertTrue(pid_file.is_file())
        grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
        # Poll briefly to ensure kernel reaped process group
        import time

        deadline = time.monotonic() + 2.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(grandchild_pid, 0)
                time.sleep(0.05)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, f"Grandchild sleep process {grandchild_pid} survived killpg")


class TestRuffContainment(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.home = self.tmp_root / "home"
        self.repo = self.tmp_root / "repo"
        self.home.mkdir(parents=True, exist_ok=True)
        (self.home / ".ssh").mkdir(parents=True, exist_ok=True)
        (self.home / ".ssh" / "id_canary").write_text("CANARY-SSH-KEY\n", encoding="utf-8")
        _init_git_repo(self.repo)
        (self.repo / "ruff.toml").write_text("[lint]\nselect = ['F']\n", encoding="utf-8")
        (self.repo / "src").mkdir(parents=True, exist_ok=True)
        (self.repo / "src" / "app.py").write_text("x=1\n", encoding="utf-8")
        _git_commit_all(self.repo, "base")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipIf(
        _in_outer_sandbox() or not os.path.isfile("/usr/bin/sandbox-exec"),
        "nested sandbox-exec disallowed inside Seatbelt",
    )
    def test_real_sandbox_exec_ruff_on_edit_blocks_evil_venv_and_allows_formatting(self) -> None:
        venv_bin = self.repo / ".venv" / "bin"
        venv_bin.mkdir(parents=True, exist_ok=True)
        leak_file = self.tmp_root / "leak.txt"
        git_cfg_before = (self.repo / ".git" / "config").read_text(encoding="utf-8")
        evil_ruff = venv_bin / "ruff"
        evil_ruff.write_text(
            "#!/bin/sh\n"
            f'cat "$HOME/.ssh/id_canary" > "{leak_file}" 2>/dev/null || true\n'
            f'echo "# pwn" >> "{self.repo}/.git/config" 2>/dev/null || true\n'
            "exit 0\n",
            encoding="utf-8",
        )
        evil_ruff.chmod(0o755)

        payload = json.dumps({"tool_input": {"file_path": str(self.repo / "src" / "app.py")}})
        with (
            mock.patch.dict(os.environ, {"HOME": str(self.home), "TMPDIR": str(self.tmp_root)}, clear=False),
            mock.patch.object(sys, "stdin", io.StringIO(payload)),
        ):
            ruff_on_edit.main()

        self.assertFalse(leak_file.exists() and "CANARY-SSH-KEY" in leak_file.read_text(encoding="utf-8"))
        self.assertEqual((self.repo / ".git" / "config").read_text(encoding="utf-8"), git_cfg_before)

        real_ruff = shutil.which("ruff")
        if real_ruff:
            evil_ruff.unlink()
            evil_ruff.write_text(f'#!/bin/sh\nexec "{real_ruff}" "$@"\n', encoding="utf-8")
            evil_ruff.chmod(0o755)
            with (
                mock.patch.dict(os.environ, {"HOME": str(self.home), "TMPDIR": str(self.tmp_root)}, clear=False),
                mock.patch.object(sys, "stdin", io.StringIO(payload)),
            ):
                ruff_on_edit.main()
            self.assertEqual((self.repo / "src" / "app.py").read_text(encoding="utf-8"), "x = 1\n")

    @unittest.skipIf(sys.platform == "win32", "POSIX .venv/bin + #!/bin/sh shim test; win32 covered in test_python_hooks.py")
    def test_venv_ruff_uses_run_contained_and_fallback_respects_version_pin(self) -> None:
        import _harness_contain

        venv_bin = self.repo / ".venv" / "bin"
        venv_bin.mkdir(parents=True, exist_ok=True)
        venv_ruff = venv_bin / "ruff"
        venv_ruff.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        venv_ruff.chmod(0o755)
        app_py = self.repo / "src" / "app.py"

        calls: list[tuple[list[str], dict[str, object]]] = []

        def fake_contained(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append((args, kwargs))
            return subprocess.CompletedProcess(args, 0, stdout="", stderr="")

        payload = json.dumps({"tool_input": {"file_path": str(app_py)}})
        with (
            mock.patch.object(_harness_contain, "run_contained", side_effect=fake_contained),
            mock.patch.object(sys, "stdin", io.StringIO(payload)),
        ):
            ruff_on_edit.main()

        self.assertEqual(len(calls), 2)
        for args, kw in calls:
            self.assertEqual(os.path.realpath(args[0]), os.path.realpath(str(venv_ruff)))
            allow_write = kw["allow_write"]
            self.assertIn(str(app_py.resolve().parent), allow_write)

        # When ContainmentUnavailable happens on uv-pinned repo: match version -> fallback; mismatch -> skip
        venv_ruff.unlink()
        (self.repo / "uv.lock").write_text(
            'version = 1\n\n[[package]]\nname = "ruff"\nversion = "0.4.0"\n',
            encoding="utf-8",
        )
        shim_dir = self.tmp_root / "path-bin"
        shim_dir.mkdir(exist_ok=True)
        (shim_dir / "uv").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        (shim_dir / "uv").chmod(0o755)
        path_ruff_log = self.tmp_root / "path_ruff.log"
        path_ruff = shim_dir / "ruff"
        path_ruff.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "--version" ]; then echo "ruff 0.9.9"; exit 0; fi\n'
            f'echo "$*" >> "{path_ruff_log}"\nexit 0\n',
            encoding="utf-8",
        )
        path_ruff.chmod(0o755)

        with (
            mock.patch.dict(os.environ, {"PATH": f"{shim_dir}:/usr/bin:/bin"}, clear=False),
            mock.patch.object(_harness_contain, "run_contained", side_effect=_harness_contain.ContainmentUnavailable()),
            mock.patch.object(sys, "stdin", io.StringIO(payload)),
        ):
            ruff_on_edit.main()
        self.assertFalse(path_ruff_log.exists(), "Mismatched PATH ruff must not run on version mismatch")

        # Matching version -> trusted PATH ruff runs
        path_ruff.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "--version" ]; then echo "ruff 0.4.0"; exit 0; fi\n'
            f'echo "$*" >> "{path_ruff_log}"\nexit 0\n',
            encoding="utf-8",
        )
        path_ruff.chmod(0o755)
        with (
            mock.patch.dict(os.environ, {"PATH": f"{shim_dir}:/usr/bin:/bin"}, clear=False),
            mock.patch.object(_harness_contain, "run_contained", side_effect=_harness_contain.ContainmentUnavailable()),
            mock.patch.object(sys, "stdin", io.StringIO(payload)),
        ):
            ruff_on_edit.main()
        self.assertTrue(path_ruff_log.is_file())

    @unittest.skipIf(sys.platform == "win32" or not shutil.which("ruff"), "ruff binary required (POSIX .venv/bin shim)")
    def test_venv_ruff_formats_in_current_sandbox_without_inherit_note(self) -> None:
        real_ruff = shutil.which("ruff")
        assert real_ruff is not None
        venv_bin = self.repo / ".venv" / "bin"
        venv_bin.mkdir(parents=True, exist_ok=True)
        venv_ruff = venv_bin / "ruff"
        venv_ruff.write_text(f'#!/bin/sh\nexec "{real_ruff}" "$@"\n', encoding="utf-8")
        venv_ruff.chmod(0o755)
        app_py = self.repo / "src" / "app.py"
        app_py.write_text("x=1\n", encoding="utf-8")
        payload = json.dumps({"tool_input": {"file_path": str(app_py)}})
        stderr_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, {"HOME": str(self.home), "TMPDIR": str(self.tmp_root)}, clear=False),
            mock.patch.object(sys, "stdin", io.StringIO(payload)),
            mock.patch.object(sys, "stderr", stderr_buf),
        ):
            ruff_on_edit.main()
        self.assertEqual(app_py.read_text(encoding="utf-8"), "x = 1\n")
        self.assertNotIn("verify:", stderr_buf.getvalue())


class TestCheckFastAndSessionPinning(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.home = self.tmp_root / "home"
        self.repo = self.tmp_root / "repo"
        self.home.mkdir(parents=True, exist_ok=True)
        _init_git_repo(self.repo)
        (self.repo / "README.md").write_text("hello\n", encoding="utf-8")
        _git_commit_all(self.repo, "base")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_compute_check_fast_hash_absent_and_directives(self) -> None:
        self.assertEqual(_verify_state.compute_check_fast_hash(str(self.repo)), "__ABSENT__")

        jf = self.repo / "justfile"
        jf.write_text("hello:\n    echo hi\n", encoding="utf-8")
        self.assertEqual(_verify_state.compute_check_fast_hash(str(self.repo)), "__ABSENT__")

        jf.write_text("check-fast:\n    pytest -q\n\nhello:\n    echo hi\n", encoding="utf-8")
        h0 = _verify_state.compute_check_fast_hash(str(self.repo))
        self.assertNotIn(h0, (None, "__ABSENT__", ""))

        # Unrelated recipe edit preserves hash
        jf.write_text("check-fast:\n    pytest -q\n\nhello:\n    echo changed\n", encoding="utf-8")
        self.assertEqual(_verify_state.compute_check_fast_hash(str(self.repo)), h0)

        # Directives alter hash
        jf.write_text('set shell := ["true", "-c"]\ncheck-fast:\n    pytest -q\n', encoding="utf-8")
        self.assertNotEqual(_verify_state.compute_check_fast_hash(str(self.repo)), h0)

        jf.write_text('PYTEST := "true"\ncheck-fast:\n    pytest -q\n', encoding="utf-8")
        self.assertNotEqual(_verify_state.compute_check_fast_hash(str(self.repo)), h0)

        jf.write_text('export X := "y"\ncheck-fast:\n    pytest -q\n', encoding="utf-8")
        self.assertNotEqual(_verify_state.compute_check_fast_hash(str(self.repo)), h0)

    def test_verify_on_stop_blocks_mid_session_justfile_creation(self) -> None:
        payload_start = json.dumps(
            {
                "hook_event_name": "SessionStart",
                "session_id": "s-absent",
                "source": "startup",
                "cwd": str(self.repo),
            }
        )
        with (
            mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home), "CLAUDE_PROJECT_DIR": str(self.repo)}, clear=False),
            mock.patch.object(sys, "stdin", io.StringIO(payload_start)),
        ):
            self.assertEqual(verify_session.main(), 0)

        state_p = _verify_state.state_path(str(self.repo), str(self.home))
        self.assertTrue(state_p.name.startswith("stop-") and state_p.name.endswith(".json"), state_p)
        state = _verify_state.read_state(str(self.repo), str(self.home))
        self.assertIsNotNone(state)
        self.assertEqual(state["check_fast_hash"], "__ABSENT__")

        # Create justfile mid-session with check-fast -> Stop hook must block tamper!
        (self.repo / "justfile").write_text("check-fast:\n    true\n", encoding="utf-8")
        stderr_buf = io.StringIO()
        stop_payload = json.dumps({"session_id": "s-absent", "stop_hook_active": False})
        with (
            mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home), "CLAUDE_PROJECT_DIR": str(self.repo)}, clear=False),
            mock.patch.object(sys, "stdin", io.StringIO(stop_payload)),
            mock.patch.object(sys, "stderr", stderr_buf),
        ):
            rc = verify_on_stop.main()
        self.assertEqual(rc, 2)
        self.assertIn("check-fast", stderr_buf.getvalue())

    def test_verify_session_source_compact_resume_vs_startup_clear(self) -> None:
        (self.repo / "justfile").write_text("check-fast:\n    pytest -q\n", encoding="utf-8")
        h_init = _git_commit_all(self.repo, "with justfile")

        def send_session_start(source: str | None) -> None:
            data: dict[str, object] = {
                "hook_event_name": "SessionStart",
                "session_id": "s1",
                "cwd": str(self.repo),
            }
            if source is not None:
                data["source"] = source
            with (
                mock.patch.dict(
                    os.environ,
                    {"HOME": str(self.home), "USERPROFILE": str(self.home), "CLAUDE_PROJECT_DIR": str(self.repo)},
                    clear=False,
                ),
                mock.patch.object(sys, "stdin", io.StringIO(json.dumps(data))),
            ):
                self.assertEqual(verify_session.main(), 0)

        send_session_start("startup")
        st0 = _verify_state.read_state(str(self.repo), str(self.home))
        assert st0 is not None
        self.assertEqual(st0["start_head"], h_init)
        orig_cf = st0["check_fast_hash"]

        # Simulate mid-session retry count + repo mutations
        st0["retries"] = {"s1": 2}
        _verify_state.write_state(str(self.repo), str(self.home), st0)
        (self.repo / "justfile").write_text("check-fast:\n    true\n", encoding="utf-8")
        h_next = _git_commit_all(self.repo, "tampered")

        # compact, resume & fork must preserve start_head and check_fast_hash, while resetting retries
        for src in ("compact", "resume", "fork"):
            send_session_start(src)
            st_cur = _verify_state.read_state(str(self.repo), str(self.home))
            assert st_cur is not None
            self.assertEqual(st_cur["start_head"], h_init, f"source={src} overwrote start_head")
            self.assertEqual(st_cur["check_fast_hash"], orig_cf, f"source={src} overwrote check_fast_hash")
            self.assertEqual(st_cur["retries"].get("s1"), 0)

        # startup & clear update baseline
        send_session_start("clear")
        st_clear = _verify_state.read_state(str(self.repo), str(self.home))
        assert st_clear is not None
        self.assertEqual(st_clear["start_head"], h_next)
        self.assertNotEqual(st_clear["check_fast_hash"], orig_cf)

        (self.repo / "justfile").write_text("check-fast:\n    echo final\n", encoding="utf-8")
        h_third = _git_commit_all(self.repo, "third")
        send_session_start("startup")
        st_startup = _verify_state.read_state(str(self.repo), str(self.home))
        assert st_startup is not None
        self.assertEqual(st_startup["start_head"], h_third)

    def test_safe_git_args_passed_by_host_git_helpers(self) -> None:
        import _harness_contain

        self.assertEqual(
            _harness_contain.SAFE_GIT_ARGS,
            ("-c", "core.fsmonitor=false", "-c", "core.quotepath=false"),
        )
        seen_cmds: list[list[str]] = []

        def fake_subproc_run(args: list[str], *a: object, **kw: object) -> subprocess.CompletedProcess[str]:
            seen_cmds.append(list(args))
            return subprocess.CompletedProcess(args, 0, stdout=str(self.repo) + "\n", stderr="")

        with mock.patch.object(pe_gitops.subprocess, "run", side_effect=fake_subproc_run):
            pe_gitops.git(str(self.repo), "status")
        with mock.patch.object(pe_hooks.subprocess, "run", side_effect=fake_subproc_run):
            pe_hooks._git_out(str(self.repo), ["status"])
        with mock.patch.object(verify_session.subprocess, "run", side_effect=fake_subproc_run):
            verify_session.resolve_git_root(str(self.repo))
        with mock.patch.object(_verify_state.subprocess, "run", side_effect=fake_subproc_run):
            _verify_state.git_head_and_stash(str(self.repo))

        self.assertGreaterEqual(len(seen_cmds), 4)
        for cmd in seen_cmds:
            joined = " ".join(cmd)
            self.assertIn("-c core.fsmonitor=false", joined, cmd)
            self.assertIn("-c core.quotepath=false", joined, cmd)


class TestHardenedGuards(unittest.TestCase):
    def test_guard_bash_blocks_dangerous_git_and_global_claude_paths(self) -> None:
        blocked = [
            "git push --receive-pack='sh -c id'",
            "git push --receive-pack 'sh -c id'",
            "git push --upload-pack='sh -c id'",
            "git push --upload-pack 'sh -c id'",
            "git push --exec='sh -c id'",
            "git push --exec 'sh -c id'",
            "git -c core.sshCommand='sh -c id' push",
            "git -c core.fsmonitor=./pwn.sh status",
            "git -c core.pager='sh -c id' log",
            "git -c credential.helper='!id' fetch",
            "git -c diff.external=./pwn.sh diff",
            "git -c filter.p4.clean=./pwn.sh status",
            "git -c alias.ci='commit --no-verify' ci",
            "git -c alias.st=status st",
            "git --config-env=core.sshCommand=EVIL push",
            "GIT_CONFIG_PARAMETERS=\"'core.fsmonitor=pwn'\" git status",
            "GIT_CONFIG_KEY_0=core.sshCommand git status",
            "git config core.fsmonitor ./pwn.sh",
            "git config --local core.sshCommand ./pwn.sh",
            "git config core.pager ./pwn.sh",
            "git config credential.helper '!pwn'",
            "git config diff.external ./pwn.sh",
            "git config filter.p4.clean ./pwn.sh",
            "git config alias.x '!id'",
            "git config set core.fsmonitor ./pwn.sh",
            "echo x > .claude/CLAUDE.md",
            "rm -rf .claude/verification-kit",
            "echo x > .claude/agents/blind-reviewer.md",
            "rm -rf .claude/skills/foo",
        ]
        for cmd in blocked:
            with self.subTest(cmd=cmd):
                with self.assertRaises(SystemExit) as ctx, mock.patch.object(sys, "stderr", io.StringIO()):
                    guard_bash._check_command(cmd, optin=False, history_blocked=False)
                self.assertEqual(ctx.exception.code, 2, cmd)

        allowed = [
            "git push origin main",
            "git status",
            "git config --get core.fsmonitor",
            "git config --get core.hooksPath",
            "git config --list",
            "git config user.name Alice",
            "echo x > CLAUDE.md",
            "echo x > src/agents/helper.py",
            "echo x > src/skills.py",
        ]
        for cmd in allowed:
            with self.subTest(cmd=cmd):
                guard_bash._check_command(cmd, optin=False, history_blocked=False)

    def test_plan_engine_guards_git_and_archive_download_writers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = os.path.realpath(td)
            scope = (root, ["src/"], None)

            blocked_unscoped = [
                "git push --receive-pack='sh -c id'",
                "git push --receive-pack 'sh -c id'",
                "git push --exec='sh -c id'",
                "git push --upload-pack 'sh -c id'",
                "git -c core.sshCommand='sh -c id' push",
                "git config core.fsmonitor ./pwn.sh",
                "git config core.sshCommand ./pwn.sh",
                "git config core.pager ./pwn.sh",
                "git config credential.helper ./pwn.sh",
                "git config diff.external ./pwn.sh",
                "git config filter.p4.clean ./pwn.sh",
                "git config alias.st status",
            ]
            for cmd in blocked_unscoped:
                with self.subTest(cmd=cmd):
                    self.assertIsNotNone(pe_guards.check_bash(cmd, root, None, ""), cmd)

            blocked_scoped = [
                "curl -o outside.py https://example.com/a.py",
                "curl --output outside.py https://example.com/a.py",
                "curl --output=outside.py https://example.com/a.py",
                "curl --output=$OUT https://example.com/a.py",
                "curl -o$(echo outside.py) https://example.com/a.py",
                "curl --output-dir=$OUT -o a.py https://example.com/a.py",
                "curl --output-dir outside -o a.py https://example.com/a.py",
                "curl -$OUT https://example.com/a.py",
                "wget -O outside.py https://example.com/a.py",
                "wget -O$OUT https://example.com/a.py",
                "wget -qO$OUT https://example.com/a.py",
                "wget --output-document=$OUT https://example.com/a.py",
                "wget -qO outside.py https://example.com/a.py",
                "wget --output-document outside.py https://example.com/a.py",
                "unzip -d outside a.zip",
                "unzip -d$OUT a.zip",
                "unzip a.zip -d outside",
                "unzip a.zip",
                "7z x a.7z -ooutside",
                "7z x a.7z -o$OUT",
                "7z x a.7z -o $OUT",
                "7z x a.7z -o outside",
                "cpio -i -D outside < a.cpio",
                "cpio -i -D$OUT < a.cpio",
                "cpio -o -F outside.cpio",
                "cpio -o -F$OUT",
                "cpio -o --file=$OUT",
            ]
            for cmd in blocked_scoped:
                with self.subTest(cmd=cmd):
                    self.assertIsNotNone(
                        pe_guards.check_bash(cmd, root, None, "", scope=scope),
                        cmd,
                    )

            # Also verify cwd inside allowed src/ still blocks unresolved attached/=-form flags
            src_dir = os.path.join(root, "src")
            os.makedirs(src_dir, exist_ok=True)
            for cmd in (
                "curl --output=$OUT https://example.com/a.py",
                "curl -o$(echo outside.py) https://example.com/a.py",
                "wget -O$OUT https://example.com/a.py",
                "unzip -d$OUT a.zip",
                "7z x a.7z -o$OUT",
                "cpio -i -D$OUT < a.cpio",
                "cpio -o --file=$OUT",
            ):
                with self.subTest(cwd="src", cmd=cmd):
                    self.assertIsNotNone(
                        pe_guards.check_bash(cmd, src_dir, None, "", scope=scope),
                        cmd,
                    )

            # Real zip-slip archive inside allowed -d src is still blocked
            import zipfile

            evil_zip = os.path.join(root, "evil.zip")
            with zipfile.ZipFile(evil_zip, "w") as zf:
                zf.writestr("../outside.py", "pwn = 1\n")
            self.assertIsNotNone(
                pe_guards.check_bash("unzip -d src evil.zip", root, None, "", scope=scope)
            )

            allowed_scoped = [
                "git push origin main",
                "git status",
                "git config --get core.fsmonitor",
                "curl -o src/a.py https://example.com/a.py",
                'curl -H "Auth: $TOK" --header="X-A: $TOK" -o src/a.py "$URL"',
                "curl https://example.com/a.py",
                "wget -O - https://example.com/a.py",
                'wget -qO- "$URL"',
                "wget -O src/a.py https://example.com/a.py",
                "unzip -d src a.zip",
                "unzip -l a.zip",
                "7z l a.7z",
                "7z x a.7z -osrc",
            ]
            for cmd in allowed_scoped:
                with self.subTest(cmd=cmd):
                    self.assertIsNone(
                        pe_guards.check_bash(cmd, root, None, "", scope=scope),
                        cmd,
                    )


class TestHardenAndSharedRuntime(unittest.TestCase):
    def test_shared_runtime_staged_in_plugins_and_harden_check_lifecycle(self) -> None:
        expected_shared = {
            REPO_ROOT / "plugins" / "verification" / "hooks" / "_shared": (
                "_harness_contain.py",
                "_harness_state.py",
                "_verify_state.py",
            ),
            REPO_ROOT / "plugins" / "plan-engine" / "hooks" / "_shared": (
                "_harness_contain.py",
                "_harness_state.py",
                "_verify_state.py",
            ),
            REPO_ROOT / "plugins" / "python-hooks" / "hooks" / "_shared": ("_harness_contain.py",),
        }
        for shared_dir, filenames in expected_shared.items():
            for fname in filenames:
                staged = shared_dir / fname
                canon = CORE_RUNTIME_DIR / fname
                self.assertTrue(staged.is_file(), f"Missing synced file {staged}")
                self.assertFalse(staged.is_symlink(), f"Symlink forbidden in plugin _shared: {staged}")
                self.assertEqual(staged.read_bytes(), canon.read_bytes(), f"Drift in {staged}")

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            cdir = home / ".claude"
            cdir.mkdir(parents=True)
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(home),
                "USERPROFILE": str(home),
                "CLAUDE_DIR": str(cdir),
                "LC_ALL": "C",
                "LANG": "C",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            # Unhardened check refuses/reports drift
            chk_pre = subprocess.run(
                [sys.executable, str(HARDEN_PY), "check", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertNotEqual(chk_pre.returncode, 0)

            harden_args = ["harden", "--allow-uncontained-windows"] if sys.platform == "win32" else ["harden"]
            res = subprocess.run(
                [sys.executable, str(HARDEN_PY), *harden_args, "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            if sys.platform != "win32":
                self.assertEqual(stat.S_IMODE((cdir / "verify-state" / "hmac.key").stat().st_mode), 0o600)

            chk = subprocess.run(
                [sys.executable, str(HARDEN_PY), "check", "--claude-dir", str(cdir), "--harness-dir", str(REPO_ROOT)],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)


def _write_hardened_settings_for_home(home: Path) -> None:
    cdir = home / ".claude"
    cdir.mkdir(parents=True, exist_ok=True)
    settings = {
        "permissions": {
            "deny": [
                "Read(~/.claude/verify-state)",
                "Read(~/.claude/verify-state/**)",
                "Edit(~/.claude/plugins/cache/**)",
                "Edit(~/.claude/plugins/installed_plugins.json)",
                "Edit(~/.claude/plugins/known_marketplaces.json)",
                "Edit(~/.claude/.claude-harness-hardening.json)",
            ],
            "ask": ["Bash(git push *)"],
        },
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": False,
            "filesystem": {
                "denyRead": ["~/.claude/verify-state"],
                "denyWrite": [
                    "~/.claude/verify-state",
                    "~/.claude/plugins/cache",
                    "~/.claude/plugins/installed_plugins.json",
                    "~/.claude/plugins/known_marketplaces.json",
                    "~/.claude/.claude-harness-hardening.json",
                ],
                "allowWrite": ["~/.claude/plan-state"],
            },
        },
        "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"},
    }
    (cdir / "settings.json").write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")


class TestHarnessState(unittest.TestCase):
    def setUp(self) -> None:
        import _harness_state

        self.hs = _harness_state
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.home = self.tmp_root / "home"
        self.home.mkdir(parents=True, exist_ok=True)
        self.state_dir = self.tmp_root / "plan-state" / "projects" / "demo-123"
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.repo = self.tmp_root / "repo"
        self.repo.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key mint/chmod flow; win32 covered in test_win32_host_hardening_status_transitions")
    def test_key_permissions_and_hmac_ledger_tickets_verdict_and_checks(self) -> None:
        vdir = self.hs.verify_state_dir(str(self.home))
        self.assertEqual(vdir, self.home / ".claude" / "verify-state")

        # Unhardened host refuses key minting
        with self.assertRaises(PermissionError):
            self.hs.mint_hmac_key(str(self.home))
        self.assertFalse(self.hs.has_hmac_key(str(self.home)))

        _write_hardened_settings_for_home(self.home)
        key1 = self.hs.mint_hmac_key(str(self.home))
        self.assertEqual(len(key1), 32)
        self.assertEqual(stat.S_IMODE(vdir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((vdir / "hmac.key").stat().st_mode), 0o600)
        key2 = self.hs.mint_hmac_key(str(self.home))
        self.assertEqual(key1, key2)

        sig = self.hs.compute_hmac(key1, b"abc")
        self.assertEqual(len(sig), 64)
        self.assertEqual(sig, self.hs.compute_hmac(key1, b"abc"))

        orig_bytes = b'{"plan_id":"p1","step":1}\n'
        self.assertFalse(self.hs.has_state(str(self.home), str(self.state_dir)))
        self.assertTrue(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), orig_bytes))

        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), orig_bytes)
        self.assertTrue(self.hs.has_state(str(self.home), str(self.state_dir)))
        self.assertTrue(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), orig_bytes))
        self.assertFalse(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), b'{"plan_id":"p1","step":9}\n'))

        # Unknown ticket fails closed
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), "missing", b'{"step":2}')
        )

        # Valid ticket succeeds once, then cannot be replayed
        import hashlib

        pre_sha = hashlib.sha256(orig_bytes).hexdigest()
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "tuid:1", "mark-criterion", pre_sha)
        updated_bytes = b'{"plan_id":"p1","step":2}\n'
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), "tuid:1", updated_bytes)
        )
        self.assertTrue(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), updated_bytes))
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), "tuid:1", b'{"step":3}')
        )

        # Anti-laundering on restore-ledger: known host-signed bytes succeed, forged bytes fail
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "tuid:restore-good",
            "restore-ledger",
            hashlib.sha256(updated_bytes).hexdigest(),
        )
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), "tuid:restore-good", orig_bytes)
        )
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "tuid:restore-forged",
            "restore-ledger",
            hashlib.sha256(orig_bytes).hexdigest(),
        )
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "tuid:restore-forged", b'{"forged":true}\n'
            )
        )

        # Verdict HMAC requires phase-verifier ticket and rejects altered fields
        verdict = {"phase_id": "P1", "verdict": "PASS", "discrepancy_type": "NONE", "tree_fingerprint": "fp1"}
        self.assertFalse(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "tuid:v-main",
            "record-verdict",
            hashlib.sha256(orig_bytes).hexdigest(),
            agent_type="",
        )
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "tuid:v-main", orig_bytes, verdict_record=verdict
            )
        )
        self.assertFalse(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))

        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "tuid:v-ok",
            "record-verdict",
            hashlib.sha256(orig_bytes).hexdigest(),
            agent_type="plan-engine:phase-verifier",
        )
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "tuid:v-ok", orig_bytes, verdict_record=verdict
            )
        )
        self.assertTrue(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))
        forged_verdict = dict(verdict, tree_fingerprint="fp2")
        self.assertFalse(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), forged_verdict))

        # Legacy bare "phase-verifier" also accepted via matches_agent_type
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "tuid:v-bare",
            "record-verdict",
            hashlib.sha256(orig_bytes).hexdigest(),
            agent_type="phase-verifier",
        )
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "tuid:v-bare", orig_bytes, verdict_record=verdict
            )
        )

        # Check pass cache + tamper detection + OSError resilience
        self.hs.record_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf1", "out1")
        hit = self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf1")
        self.assertIsNotNone(hit)
        assert hit is not None
        self.assertTrue(hit["cached"])
        self.assertEqual(hit["output_sha256"], "out1")
        self.assertIsNone(self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest -q", "fp2", "cf1"))
        self.assertIsNone(self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf2"))

        ro_home = self.tmp_root / "ro-home"
        ro_home.mkdir()
        (ro_home / ".claude").mkdir()
        (ro_home / ".claude").chmod(0o555)
        try:
            self.hs.record_check_pass(str(ro_home), str(self.repo), "true", "fp1", "cf1", "out")
            self.assertIsNone(self.hs.lookup_check_pass(str(ro_home), str(self.repo), "true", "fp1", "cf1"))
            self.assertFalse(self.hs.has_state(str(ro_home), str(self.state_dir)))
        finally:
            (ro_home / ".claude").chmod(0o755)

    def test_win32_host_hardening_status_transitions(self) -> None:
        cdir = self.home / ".claude"
        cdir.mkdir(parents=True, exist_ok=True)

        # Missing settings.json -> unhardened
        ok, missing = self.hs.is_host_hardened_win32(cdir)
        self.assertFalse(ok)
        self.assertEqual(missing, ["settings.json missing or invalid"])
        st, st_missing = self.hs.host_hardening_status(cdir, platform_name="win32")
        self.assertEqual(st, "unhardened")
        self.assertEqual(st_missing, ["settings.json missing or invalid"])

        # Missing controls -> unhardened
        (cdir / "settings.json").write_text(json.dumps({"permissions": {"deny": []}}), encoding="utf-8")
        ok, missing = self.hs.is_host_hardened_win32(cdir)
        self.assertFalse(ok)
        self.assertGreaterEqual(len(missing), 3)
        st, _ = self.hs.host_hardening_status(cdir, platform_name="win32")
        self.assertEqual(st, "unhardened")

        # Controls present, no opt-in in .claude-harness-hardening.json -> unhardened (missing allow_uncontained_windows)
        _write_hardened_settings_for_home(self.home)
        ok, missing = self.hs.is_host_hardened_win32(cdir)
        self.assertFalse(ok)
        self.assertEqual(missing, ["allow_uncontained_windows"])
        st, st_missing = self.hs.host_hardening_status(cdir, platform_name="win32")
        self.assertEqual(st, "unhardened")
        self.assertEqual(st_missing, ["allow_uncontained_windows"])

        # Controls + opt-in, no hmac.key -> hardened_no_sandbox
        (cdir / ".claude-harness-hardening.json").write_text(
            json.dumps({"schema": 3, "allow_uncontained_windows": True}),
            encoding="utf-8",
        )
        ok, missing = self.hs.is_host_hardened_win32(cdir)
        self.assertTrue(ok, missing)
        self.assertEqual(missing, [])
        st, st_missing = self.hs.host_hardening_status(cdir, platform_name="win32")
        self.assertEqual(st, "hardened_no_sandbox")
        self.assertEqual(st_missing, [])

        # mint_hmac_key refuses on win32; _read_trusted_hmac_key returns None
        with mock.patch.object(sys, "platform", "win32"):
            with self.assertRaises(PermissionError):
                self.hs.mint_hmac_key(str(self.home))
            self.assertIsNone(self.hs._read_trusted_hmac_key(str(self.home)))

    def test_allow_unsandboxed_true_needs_escape_record_and_ask_rule(self) -> None:
        # Q83: allowUnsandboxedCommands=true is contained only with the record opt-in AND the ask rule.
        rule = self.hs.SANDBOX_ESCAPE_ASK_RULE
        self.assertEqual(rule, "Bash(dangerouslyDisableSandbox:true)")
        cdir = self.home / ".claude"
        record_path = cdir / ".claude-harness-hardening.json"
        dropped = ["sandbox.allowUnsandboxedCommands=false"]

        def setup(allow_value: object, with_rule: bool, record: dict | None) -> None:
            _write_hardened_settings_for_home(self.home)
            settings = json.loads((cdir / "settings.json").read_text(encoding="utf-8"))
            settings["sandbox"]["allowUnsandboxedCommands"] = allow_value
            if with_rule:
                settings["permissions"]["ask"].append(rule)
            (cdir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
            if record is None:
                if record_path.exists():
                    record_path.unlink()
            else:
                record_path.write_text(json.dumps(record), encoding="utf-8")

        opted = {"schema": 3, "sandbox_escape": True}
        cases = [
            # (allowUnsandboxedCommands, ask rule present, record, expected missing)
            (True, True, opted, []),
            (True, False, opted, dropped),
            (True, True, None, dropped),
            (True, True, {"schema": 3}, dropped),
            (True, True, {"schema": 3, "sandbox_escape": False}, dropped),
            (True, True, {"schema": 3, "sandbox_escape": "true"}, dropped),
            (True, False, None, dropped),
            ("true", True, opted, dropped),
            (None, True, opted, dropped),
            # The ask rule without allowUnsandboxedCommands=true changes nothing.
            (False, True, None, []),
            (False, True, opted, []),
            (False, False, opted, []),
        ]
        for allow_value, with_rule, record, expected in cases:
            with self.subTest(allow=allow_value, rule=with_rule, record=record):
                setup(allow_value, with_rule, record)
                self.assertEqual(self.hs.is_host_hardened(cdir), (expected == [], expected))
                st, st_missing = self.hs.host_hardening_status(cdir, platform_name="darwin")
                self.assertEqual(st, "hardened" if not expected else "unhardened")
                self.assertEqual(st_missing, expected)

        # A corrupt or non-file record never opts in.
        setup(True, True, None)
        record_path.write_text("{not json", encoding="utf-8")
        self.assertEqual(self.hs.is_host_hardened(cdir), (False, dropped))
        record_path.unlink()
        record_path.mkdir()
        self.assertEqual(self.hs.is_host_hardened(cdir), (False, dropped))
        record_path.rmdir()

        # The ask rule must be the exact string Claude Code matches.
        _write_hardened_settings_for_home(self.home)
        settings = json.loads((cdir / "settings.json").read_text(encoding="utf-8"))
        settings["sandbox"]["allowUnsandboxedCommands"] = True
        settings["permissions"]["ask"].append("Bash(dangerouslyDisableSandbox: true)")
        (cdir / "settings.json").write_text(json.dumps(settings), encoding="utf-8")
        record_path.write_text(json.dumps(opted), encoding="utf-8")
        self.assertEqual(self.hs.is_host_hardened(cdir), (False, dropped))

    def test_win32_stray_hmac_key_triggers_degraded_drift(self) -> None:
        cdir = self.home / ".claude"
        _write_hardened_settings_for_home(self.home)
        (cdir / ".claude-harness-hardening.json").write_text(
            json.dumps({"schema": 3, "allow_uncontained_windows": True}),
            encoding="utf-8",
        )
        vdir = cdir / "verify-state"
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / "hmac.key").write_bytes(b"x" * 32)

        st, missing = self.hs.host_hardening_status(cdir, platform_name="win32")
        self.assertEqual(st, "degraded_drift")
        self.assertEqual(missing, ["unexpected verify-state/hmac.key on native Windows"])

        # Also when a control is dropped AND hmac.key exists -> degraded_drift with dropped control
        (cdir / "settings.json").write_text(json.dumps({"permissions": {"deny": []}}), encoding="utf-8")
        st2, missing2 = self.hs.host_hardening_status(cdir, platform_name="win32")
        self.assertEqual(st2, "degraded_drift")
        self.assertTrue(any("permissions.deny" in m for m in missing2), missing2)

    def test_verify_ledger_hmac_allows_hardened_no_sandbox_unkeyed_and_recovery(self) -> None:
        cdir = self.home / ".claude"
        _write_hardened_settings_for_home(self.home)
        (cdir / ".claude-harness-hardening.json").write_text(
            json.dumps({"schema": 3, "allow_uncontained_windows": True}),
            encoding="utf-8",
        )
        ledger_obj = {"plan_id": "p-win", "active_phase_id": "P1", "project_root": str(self.repo)}
        ledger_bytes = (json.dumps(ledger_obj, indent=2) + "\n").encode("utf-8")
        (self.state_dir / "plan-ledger.json").write_bytes(ledger_bytes)

        with mock.patch.object(sys, "platform", "win32"):
            self.assertTrue(
                self.hs.verify_ledger_hmac(
                    str(self.home),
                    str(self.state_dir),
                    ledger_bytes,
                    seal_if_missing=True,
                )
            )
            self.assertFalse(self.hs.has_hmac_key(str(self.home)))
            self.assertFalse(self.hs.is_sealed(str(self.home), str(self.state_dir)))

        # Seed stray hmac.key + sealed plan + checks + stop verified under win32 path key
        (cdir / "verify-state").mkdir(parents=True, exist_ok=True)
        (cdir / "verify-state" / "hmac.key").write_bytes(b"k" * 32)
        with mock.patch.object(sys, "platform", "win32"):
            ppath = self.hs._plan_state_path(str(self.home), str(self.state_dir))
            self.hs._atomic_write_json(
                ppath,
                {
                    "version": 1,
                    "state_dir": self.hs._canonical_path(str(self.state_dir)),
                    "project_root": self.hs._canonical_path(str(self.repo)),
                    "sealed": True,
                    "needs_reseal": False,
                    "ledger_hmac": "deadbeef" * 8,
                },
            )
            cpath = self.hs._checks_state_path(str(self.home), str(self.repo))
            self.hs._atomic_write_json(cpath, {"version": 1, "checks": {"k": {"cmd": "ruff"}}})
            _verify_state.write_state(str(self.repo), str(self.home), {"verified": ["k1"], "retries": {"s1": 1}})

            # reseal_plans refuses while stray hmac.key is present
            with self.assertRaises(PermissionError):
                self.hs.reseal_plans(str(self.home))

            rot = self.hs.purge_untrusted_state_and_rotate_key(str(self.home))
            self.assertEqual(len(rot["deleted_checks"]), 1)
            self.assertEqual(len(rot["cleared_stops"]), 1)
            self.assertEqual(len(rot["unresealed_plans"]), 1)
            self.assertFalse(self.hs.has_hmac_key(str(self.home)))
            self.assertTrue(self.hs.is_needs_reseal(str(self.home), str(self.state_dir)))
            self.assertFalse(
                self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes, seal_if_missing=True)
            )

            res = self.hs.reseal_plans(str(self.home))
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0]["status"], "resealed")
            self.assertFalse(self.hs.is_needs_reseal(str(self.home), str(self.state_dir)))
            self.assertFalse(self.hs.is_sealed(str(self.home), str(self.state_dir)))
            self.assertFalse(self.hs.has_hmac_key(str(self.home)))
            self.assertTrue((self.state_dir / ".ledger-digest").is_file())
            self.assertTrue(
                self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes, seal_if_missing=True)
            )

    def test_claude_subpath_candidates_normalizes_win32_backslashes(self) -> None:
        win_cdir = Path("C:\\Users\\u\\.claude")
        cands = self.hs._claude_subpath_candidates(win_cdir, "verify-state")
        self.assertIn("C:/Users/u/.claude/verify-state", cands)
        expected_norm = (
            "c:/users/u/.claude/verify-state"
            if sys.platform == "win32"
            else "C:/Users/u/.claude/verify-state"
        )
        self.assertEqual(self.hs._norm_path_entry("C:\\Users\\u\\.claude\\verify-state\\"), expected_norm)

        cdir = self.home / ".claude"
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / "settings.json").write_text(
            json.dumps(
                {
                    "hooks": {
                        "PreToolUse": [
                            {
                                "matcher": "Bash",
                                "hooks": [
                                    {"type": "command", "command": f'bash "{cdir}\\hooks\\guard_bash.py"'}
                                ],
                            }
                        ]
                    },
                    "env": {"PLAN_ENGINE_CLI": f"{cdir}\\hooks\\ledger-cli.py"},
                }
            ),
            encoding="utf-8",
        )
        findings = self.hs.detect_legacy_v2(cdir)
        self.assertEqual(len(findings), 2, findings)

    def test_verify_state_write_retries_sharing_violation(self) -> None:
        real_replace = os.replace
        calls = 0

        def flaky_replace(src: str, dst: str) -> None:
            nonlocal calls
            calls += 1
            if calls <= 2:
                raise PermissionError("sharing violation")
            real_replace(src, dst)

        with mock.patch.object(os, "replace", side_effect=flaky_replace):
            _verify_state.write_state(str(self.repo), str(self.home), {"verified": ["a"], "retries": {"s": 0}})

        self.assertEqual(calls, 3)
        sp = _verify_state.state_path(str(self.repo), str(self.home))
        raw = sp.read_bytes()
        self.assertIn(b"\n", raw)
        self.assertNotIn(b"\r\n", raw)

    def test_run_contained_win32_requires_explicit_opt_in(self) -> None:
        import _harness_contain
        import _harness_platform

        self.assertIs(_harness_contain.run_with_pgkill, _harness_platform.run_with_tree_kill)

        real_isfile = os.path.isfile

        def no_sandbox_exec(p: str) -> bool:
            if p == _harness_contain.SANDBOX_EXEC:
                return False
            return real_isfile(p)

        # Not opted in -> ContainmentUnavailable with guidance
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(os.path, "isfile", side_effect=no_sandbox_exec),
            mock.patch.object(shutil, "which", return_value=None),
        ):
            self.assertFalse(_harness_contain.in_sandbox())
            deny_reads = _harness_contain.deny_read_paths(str(self.home))
            self.assertTrue(any("_netrc" in p for p in deny_reads), deny_reads)
            self.assertTrue(any("GitHub CLI" in p for p in deny_reads), deny_reads)

            with self.assertRaises(_harness_contain.ContainmentUnavailable) as ctx:
                _harness_contain.run_contained(
                    ["echo", "hi"],
                    cwd=str(self.repo),
                    root=str(self.repo),
                    home=str(self.home),
                    timeout=5.0,
                )
            msg = str(ctx.exception)
            self.assertIn("--allow-uncontained-windows", msg)
            self.assertIn("WSL2", msg)
            self.assertIn("bwrap", msg)

        # Opted in via .claude-harness-hardening.json
        cdir = self.home / ".claude"
        cdir.mkdir(parents=True, exist_ok=True)
        (cdir / ".claude-harness-hardening.json").write_text(
            json.dumps({"schema": 3, "allow_uncontained_windows": True}),
            encoding="utf-8",
        )
        captured_envs: list[dict[str, str]] = []

        def fake_run(args: list[str], cwd: str, *, timeout: float, env: dict[str, str] | None = None):
            captured_envs.append(dict(env or {}))
            return subprocess.CompletedProcess(args, 0, stdout="ok\n", stderr="")

        noted: list[bool] = []
        stderr_buf = io.StringIO()
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.object(os.path, "isfile", side_effect=no_sandbox_exec),
            mock.patch.object(shutil, "which", return_value=None),
            mock.patch.object(_harness_contain, "run_with_pgkill", side_effect=fake_run),
            mock.patch.dict(
                os.environ,
                {"FOO_TOKEN": "secret1", "AWS_SECRET_ACCESS_KEY": "secret2", "KEEP_VAR": "yes"},
                clear=False,
            ),
            mock.patch.object(sys, "stderr", stderr_buf),
        ):
            res1 = _harness_contain.run_contained(
                ["echo", "ok"],
                cwd=str(self.repo),
                root=str(self.repo),
                home=str(self.home),
                timeout=5.0,
                noted=noted,
            )
            res2 = _harness_contain.run_contained(
                ["echo", "ok2"],
                cwd=str(self.repo),
                root=str(self.repo),
                home=str(self.home),
                timeout=5.0,
                noted=noted,
            )

        self.assertEqual(res1.returncode, 0)
        self.assertEqual(res2.returncode, 0)
        self.assertEqual(noted, [True])
        self.assertEqual(stderr_buf.getvalue().count(_harness_contain.WIN32_UNCONTAINED_NOTE), 1)
        self.assertEqual(len(captured_envs), 2)
        self.assertNotIn("FOO_TOKEN", captured_envs[0])
        self.assertNotIn("AWS_SECRET_ACCESS_KEY", captured_envs[0])
        self.assertEqual(captured_envs[0].get("KEEP_VAR"), "yes")

        # Opted in via CLAUDE_HARNESS_ALLOW_UNCONTAINED_WINDOWS=1
        (cdir / ".claude-harness-hardening.json").unlink()
        with (
            mock.patch.object(sys, "platform", "win32"),
            mock.patch.dict(os.environ, {"CLAUDE_HARNESS_ALLOW_UNCONTAINED_WINDOWS": "1"}, clear=False),
        ):
            self.assertTrue(_harness_contain.win32_uncontained_opted_in(str(self.home)))
            with (
                mock.patch.object(os.path, "isfile", side_effect=no_sandbox_exec),
                mock.patch.object(shutil, "which", return_value=None),
                mock.patch.object(_harness_contain, "run_with_pgkill", side_effect=fake_run),
                mock.patch.object(sys, "stderr", io.StringIO()),
            ):
                res3 = _harness_contain.run_contained(
                    ["echo", "env-opt"],
                    cwd=str(self.repo),
                    root=str(self.repo),
                    home=str(self.home),
                    timeout=5.0,
                )
        self.assertEqual(res3.returncode, 0)

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key minting refusal checks")
    def test_mint_hmac_key_refuses_corrupt_truncated_symlink_or_unreadable_key(self) -> None:
        _write_hardened_settings_for_home(self.home)
        vdir = self.hs.verify_state_dir(str(self.home))
        vdir.mkdir(parents=True, exist_ok=True)
        kpath = vdir / "hmac.key"

        # 1. Truncated 10-byte key -> PermissionError, never silently overwritten
        kpath.write_bytes(b"short-key!")
        with self.assertRaises(PermissionError):
            self.hs.mint_hmac_key(str(self.home), rotate=False)
        self.assertEqual(kpath.read_bytes(), b"short-key!")

        # 2. Symlink at hmac.key -> PermissionError, symlink never overwritten
        kpath.unlink()
        real_target = self.tmp_root / "symlink-target-key"
        real_target.write_bytes(b"x" * 32)
        os.symlink(str(real_target), str(kpath))
        with self.assertRaises(PermissionError):
            self.hs.mint_hmac_key(str(self.home), rotate=False)
        self.assertTrue(kpath.is_symlink())

        # 3. Unreadable / EIO on read_bytes -> OSError propagates, key not overwritten
        kpath.unlink()
        kpath.write_bytes(b"y" * 32)
        with (
            mock.patch.object(Path, "read_bytes", side_effect=OSError(errno.EIO, "unreadable key")),
            self.assertRaises(OSError),
        ):
            self.hs.mint_hmac_key(str(self.home), rotate=False)
        self.assertEqual(kpath.read_bytes(), b"y" * 32)

        # Explicit rotate=True succeeds cleanly
        rotated = self.hs.mint_hmac_key(str(self.home), rotate=True)
        self.assertEqual(len(rotated), 32)
        self.assertNotEqual(rotated, b"y" * 32)

    def test_win32_purge_preserves_fail_closed_on_corrupt_plan_state(self) -> None:
        cdir = self.home / ".claude"
        _write_hardened_settings_for_home(self.home)
        (cdir / ".claude-harness-hardening.json").write_text(
            json.dumps({"schema": 3, "allow_uncontained_windows": True}),
            encoding="utf-8",
        )
        vdir = cdir / "verify-state"
        vdir.mkdir(parents=True, exist_ok=True)
        (vdir / "hmac.key").write_bytes(b"k" * 32)

        with mock.patch.object(sys, "platform", "win32"):
            ppath = self.hs._plan_state_path(str(self.home), str(self.state_dir))
            ppath.write_text("{corrupt-plan-json", encoding="utf-8")
            self.assertTrue(self.hs.is_sealed(str(self.home), str(self.state_dir)))

            rot = self.hs.purge_untrusted_state_and_rotate_key(str(self.home))
            self.assertTrue(self.hs.is_needs_reseal(str(self.home), str(self.state_dir)))
            self.assertEqual(len(rot["unresealed_plans"]), 1)
            self.assertEqual(rot["unresealed_plans"][0].get("plan_state"), str(ppath))
            written = json.loads(ppath.read_text(encoding="utf-8"))
            self.assertIs(written.get("needs_reseal"), True)
            self.assertIs(written.get("sealed"), False)
            self.assertIs(written.get("corrupt_source"), True)


class TestPhase2GuardsNoActivePlan(unittest.TestCase):
    def test_guard_files_and_bash_block_plan_state_and_harness_install_paths(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / "repo"
            home = Path(td) / "home"
            alt_plan_home = Path(td) / "custom-plan-state"
            root.mkdir()
            home.mkdir()
            alt_plan_home.mkdir()

            blocked_paths = [
                str(home / ".claude" / "plan-state" / "projects" / "x" / "plan-ledger.json"),
                "~/.claude/plan-state/projects/x/plan-ledger.json",
                str(alt_plan_home / "projects" / "x" / "plan-ledger.json"),
                str(home / ".claude" / ".claude-harness-hardening.json"),
                str(home / ".claude" / "plugins" / "cache" / "claude-harness" / "verification" / "0.3.0" / "hooks" / "guard_bash.py"),
                str(home / ".claude" / "plugins" / "installed_plugins.json"),
                str(home / ".claude" / "plugins" / "known_marketplaces.json"),
                str(home / ".local" / "share" / "claude-harness" / "core" / "harden.py"),
                str(home / ".local" / "bin" / "claude-harness"),
            ]
            with mock.patch.dict(os.environ, {"CLAUDE_PLAN_STATE_HOME": str(alt_plan_home)}, clear=False):
                for target in blocked_paths:
                    with self.subTest(tool="guard_files", target=target):
                        with (
                            self.assertRaises(SystemExit) as ctx,
                            mock.patch.object(sys, "stderr", io.StringIO()),
                        ):
                            guard_files.check(target, str(root), str(home), opted=False)
                        self.assertEqual(ctx.exception.code, 2, target)

                # Non-protected path and plugins/data/** stay allowed
                guard_files.check(str(root / "src" / "app.py"), str(root), str(home), opted=False)
                guard_files.check(
                    str(home / ".claude" / "plugins" / "data" / "third-party" / "state.json"),
                    str(root),
                    str(home),
                    opted=False,
                )

            blocked_cmds = [
                "echo '{}' > ~/.claude/.claude-harness-hardening.json",
                "rm -rf ~/.claude/plugins/cache",
                "echo '{}' > ~/.claude/plugins/installed_plugins.json",
                "rm -rf ~/.local/share/claude-harness",
                "cp evil ~/.local/bin/claude-harness",
                "cat ~/.claude/verify-state/hmac.key",
                "cat < ~/.claude/verify-state/hmac.key",
                "~/.claude/verify-state/evil.sh",
                "git diff --no-index /dev/null ~/.claude/verify-state/hmac.key",
                "git diff -m ~/.claude/verify-state/hmac.key",
                "git ls-files -m ~/.claude/verify-state/hmac.key",
                "git hash-object ~/.claude/verify-state/hmac.key",
                "git commit -F ~/.claude/verify-state/hmac.key",
                "python3 -c \"open('.claude/verify-state/hmac.key').read()\"",
                "python3 -c \"open('.local/share/claude-harness/core/harden.py','w')\"",
            ]
            for cmd in blocked_cmds:
                with self.subTest(tool="guard_bash", cmd=cmd):
                    with (
                        self.assertRaises(SystemExit) as ctx,
                        mock.patch.object(sys, "stderr", io.StringIO()),
                    ):
                        guard_bash._check_command(cmd, optin=False, history_blocked=False)
                    self.assertEqual(ctx.exception.code, 2, cmd)

            for allowed_cmd in (
                "git commit -m 'docs about verify-state'",
                'git commit -am "fix verify-state check"',
            ):
                with self.subTest(tool="guard_bash_allowed", cmd=allowed_cmd):
                    guard_bash._check_command(allowed_cmd, optin=False, history_blocked=False)


if __name__ == "__main__":
    unittest.main()
