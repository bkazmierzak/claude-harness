"""Tests for the v0.3.0 plugins/verification plugin, RM-1/3/4/5/7 contracts, and kit migration."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
PLUGIN_DIR = REPO_ROOT / "plugins" / "verification"
HOOKS_DIR = PLUGIN_DIR / "hooks"
HOOKS_JSON = HOOKS_DIR / "hooks.json"
KIT_DIR = PLUGIN_DIR / "kit"
AGENTS_MD = PLUGIN_DIR / "agents" / "blind-reviewer.md"
SKILL_GATE_MD = PLUGIN_DIR / "skills" / "run-verify-gate" / "SKILL.md"
SKILL_BOOT_MD = PLUGIN_DIR / "skills" / "verify-bootstrap" / "SKILL.md"
SELFTEST_SH = PLUGIN_DIR / "selftest.sh"
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"
if str(CORE_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_RUNTIME_DIR))
import _harness_platform  # noqa: E402

SHELL_BIN = _harness_platform.resolve_git_bash() or shutil.which("bash") or shutil.which("sh") or "/bin/sh"


def _empty_gitconfig(parent: Path) -> str:
    cfg = parent / ".empty-gitconfig"
    cfg.touch(exist_ok=True)
    return str(cfg)


def _hardened_settings_dict(prefix: str = "~/.claude") -> dict[str, Any]:
    return {
        "permissions": {
            "deny": [
                f"Read({prefix}/verify-state)",
                f"Read({prefix}/verify-state/**)",
                f"Edit({prefix}/plugins/cache/**)",
                f"Edit({prefix}/plugins/installed_plugins.json)",
                f"Edit({prefix}/plugins/known_marketplaces.json)",
                f"Edit({prefix}/.claude-harness-hardening.json)",
            ],
            "ask": ["Bash(git push *)"],
        },
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": False,
            "filesystem": {
                "denyRead": [f"{prefix}/verify-state"],
                "denyWrite": [
                    f"{prefix}/verify-state",
                    f"{prefix}/plugins/cache",
                    f"{prefix}/plugins/installed_plugins.json",
                    f"{prefix}/plugins/known_marketplaces.json",
                    f"{prefix}/.claude-harness-hardening.json",
                ],
                "allowWrite": [f"{prefix}/plan-state"],
            },
        },
        "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"},
    }


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_GLOBAL": _empty_gitconfig(repo.parent),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CEILING_DIRECTORIES": str(repo.parent),
        "LC_ALL": "C",
        "LANG": "C",
    }
    return subprocess.run(
        ["git", *args],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )


def _repo_hash(repo: Path) -> str:
    return hashlib.sha256(os.path.realpath(str(repo)).encode("utf-8")).hexdigest()[:16]


class TestVerificationHooksJsonAndRM1(unittest.TestCase):
    def _load_hooks(self) -> dict[str, Any]:
        self.assertTrue(HOOKS_JSON.is_file(), f"Missing {HOOKS_JSON}")
        data = json.loads(HOOKS_JSON.read_text(encoding="utf-8"))
        self.assertIsInstance(data, dict)
        return data

    def test_hooks_json_top_level_wrapper_and_6_hooks(self) -> None:
        data = self._load_hooks()
        self.assertEqual(set(data.keys()), {"hooks"})
        hooks = data["hooks"]
        self.assertEqual(
            set(hooks.keys()),
            {"PreToolUse", "Stop", "SessionStart", "UserPromptSubmit"},
        )
        total = sum(len(g.get("hooks", [])) for groups in hooks.values() for g in groups)
        self.assertEqual(total, 6)

        pre_by_matcher = {g["matcher"]: g["hooks"][0] for g in hooks["PreToolUse"]}
        self.assertEqual(
            set(pre_by_matcher.keys()),
            {"Bash", "Edit|Write|MultiEdit|NotebookEdit", "Read|Grep|Glob"},
        )
        for matcher, hk in pre_by_matcher.items():
            cmd = hk["command"]
            self.assertEqual(hk.get("onFailure"), "block", matcher)
            self.assertNotIn("exec ", cmd, f"Fail-closed wrapper must not use exec: {matcher}")
            self.assertNotIn("[ ! -f ", cmd, f"Fail-closed wrapper must not fail-open: {matcher}")
            self.assertIn("${CLAUDE_PLUGIN_ROOT}/hooks/", cmd)
            self.assertIn("command -v python3", cmd)
            self.assertIn("WindowsApps", cmd)
            self.assertIn("-I -X utf8", cmd)

        self.assertEqual(pre_by_matcher["Bash"]["timeout"], 10)
        self.assertEqual(pre_by_matcher["Edit|Write|MultiEdit|NotebookEdit"]["timeout"], 10)
        self.assertEqual(pre_by_matcher["Read|Grep|Glob"]["timeout"], 15)
        self.assertIn("*blind-reviewer*", pre_by_matcher["Read|Grep|Glob"]["command"])

        fail_open_events = {
            ("Stop", "verify_on_stop.py", 120),
            ("SessionStart", "verify_session.py", 10),
            ("UserPromptSubmit", "verify_session.py", 10),
        }
        for ev, script, timeout in fail_open_events:
            groups = hooks[ev]
            self.assertEqual(len(groups), 1)
            hk = groups[0]["hooks"][0]
            self.assertEqual(hk["timeout"], timeout)
            self.assertIn(f'[ ! -f "${{CLAUDE_PLUGIN_ROOT}}/hooks/{script}" ] && exit 0;', hk["command"])
            self.assertIn("command -v python3", hk["command"])
            self.assertIn("WindowsApps", hk["command"])
            self.assertIn("exec ", hk["command"])
            self.assertIn("-I -X utf8", hk["command"])

    def test_rm1_fail_closed_wrappers_trap_missing_python_and_crashing_script(self) -> None:
        data = self._load_hooks()
        pre_by_matcher = {g["matcher"]: g["hooks"][0]["command"] for g in data["hooks"]["PreToolUse"]}
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            home.mkdir()

            # 1. Missing python3 on PATH -> all 3 fail-closed wrappers exit 2 with BLOCKED:
            # Avoid putting /bin on PATH because on Ubuntu usrmerge /bin -> /usr/bin includes python3.
            empty_bin = tmp / "empty-bin"
            empty_bin.mkdir()
            cat_bin = shutil.which("cat")
            if cat_bin:
                cat_dst = empty_bin / Path(cat_bin).name
                try:
                    os.symlink(cat_bin, cat_dst)
                except OSError:
                    shutil.copy2(cat_bin, cat_dst)
            for matcher, payload in (
                ("Bash", '{"tool_input":{"command":"ls"}}'),
                ("Edit|Write|MultiEdit|NotebookEdit", '{"tool_input":{"file_path":"a.py"}}'),
                (
                    "Read|Grep|Glob",
                    '{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"a.py"}}',
                ),
            ):
                res = subprocess.run(
                    [SHELL_BIN, "-c", pre_by_matcher[matcher]],
                    cwd=str(tmp),
                    env={
                        "PATH": str(empty_bin),
                        "HOME": str(home),
                        "USERPROFILE": str(home),
                        "CLAUDE_PLUGIN_ROOT": str(PLUGIN_DIR),
                    },
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, f"{matcher}: {res.stdout} {res.stderr}")
                self.assertIn("BLOCKED:", res.stderr)

            # 2. Explicit python3 stub returning exit 1 (simulating unhandled crash / missing python3)
            bad_bin = tmp / "bad-bin"
            bad_bin.mkdir()
            bad_py = bad_bin / "python3"
            bad_py.write_text("#!/bin/sh\nexit 127\n", encoding="utf-8")
            bad_py.chmod(0o755)
            for matcher, payload in (
                ("Bash", '{"tool_input":{"command":"ls"}}'),
                ("Edit|Write|MultiEdit|NotebookEdit", '{"tool_input":{"file_path":"a.py"}}'),
                (
                    "Read|Grep|Glob",
                    '{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"a.py"}}',
                ),
            ):
                res = subprocess.run(
                    [SHELL_BIN, "-c", pre_by_matcher[matcher]],
                    cwd=str(tmp),
                    env={
                        "PATH": f"{bad_bin}{os.pathsep}/bin{os.pathsep}/usr/bin",
                        "HOME": str(home),
                        "USERPROFILE": str(home),
                        "CLAUDE_PLUGIN_ROOT": str(PLUGIN_DIR),
                    },
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, f"{matcher}: {res.stderr}")
                self.assertIn("BLOCKED:", res.stderr)

            # 3. Staged broken guard script raising RuntimeError -> Layer 2 catches BaseException -> exit 2
            staged = tmp / "staged-plugin"
            shutil.copytree(PLUGIN_DIR, staged)
            for script_name in ("guard_bash.py", "guard_files.py", "guard_blind_reviewer.py"):
                (staged / "hooks" / script_name).write_text(
                    "import sys\nraise RuntimeError('boom')\n",
                    encoding="utf-8",
                )
            for matcher, payload in (
                ("Bash", '{"tool_input":{"command":"ls"}}'),
                ("Edit|Write|MultiEdit|NotebookEdit", '{"tool_input":{"file_path":"a.py"}}'),
                (
                    "Read|Grep|Glob",
                    '{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"a.py"}}',
                ),
            ):
                res = subprocess.run(
                    [SHELL_BIN, "-c", pre_by_matcher[matcher]],
                    cwd=str(tmp),
                    env={
                        "PATH": f"{Path(sys.executable).parent}{os.pathsep}/bin{os.pathsep}/usr/bin",
                        "HOME": str(home),
                        "USERPROFILE": str(home),
                        "CLAUDE_PLUGIN_ROOT": str(staged),
                    },
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 2, f"{matcher}: {res.stderr}")
                self.assertIn("BLOCKED:", res.stderr)

    @unittest.skipIf(sys.platform == "win32", "POSIX preexec_fn os.close(0) test")
    def test_rm1_guard_blind_reviewer_closed_stdin_fails_closed_without_hanging(self) -> None:
        data = self._load_hooks()
        pre_by_matcher = {g["matcher"]: g["hooks"][0]["command"] for g in data["hooks"]["PreToolUse"]}
        cmd = pre_by_matcher["Read|Grep|Glob"]
        res = subprocess.run(
            ["/bin/sh", "-c", cmd],
            cwd=str(REPO_ROOT),
            env={
                "PATH": f"{Path(sys.executable).parent}:/bin:/usr/bin",
                "HOME": str(REPO_ROOT),
                "CLAUDE_PLUGIN_ROOT": str(PLUGIN_DIR),
            },
            preexec_fn=lambda: os.close(0),
            capture_output=True,
            text=True,
            timeout=5,
        )
        self.assertEqual(res.returncode, 2, f"Closed stdin must fail closed: {res.stdout} {res.stderr}")
        self.assertIn("BLOCKED:", res.stderr)

    def test_fail_open_hooks_exit_0_when_missing(self) -> None:
        data = self._load_hooks()
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            for ev in ("Stop", "SessionStart", "UserPromptSubmit"):
                cmd = data["hooks"][ev][0]["hooks"][0]["command"]
                res = subprocess.run(
                    [SHELL_BIN, "-c", cmd],
                    cwd=str(tmp),
                    env={
                        "PATH": f"{Path(sys.executable).parent}{os.pathsep}/bin{os.pathsep}/usr/bin",
                        "HOME": str(tmp),
                        "USERPROFILE": str(tmp),
                        "CLAUDE_PLUGIN_ROOT": str(tmp / "missing-plugin"),
                    },
                    input="{}",
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res.returncode, 0, f"{ev}: {res.stderr}")

    def test_hooks_json_skips_windowsapps_and_supports_utf8_stdin(self) -> None:
        data = self._load_hooks()
        pre_by_matcher = {g["matcher"]: g["hooks"][0]["command"] for g in data["hooks"]["PreToolUse"]}
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            home.mkdir()
            wa_dir = tmp / "Microsoft" / "WindowsApps"
            wa_dir.mkdir(parents=True)
            wa_py3 = wa_dir / "python3"
            wa_py3.write_text("#!/bin/sh\nexit 9009\n", encoding="utf-8")
            wa_py3.chmod(0o755)

            fallback_dir = tmp / "fallback-bin"
            fallback_dir.mkdir()
            py_exe = fallback_dir / "python"
            py_exe.write_text(f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "$@"\n', encoding="utf-8")
            py_exe.chmod(0o755)

            env = {
                "PATH": f"{wa_dir}{os.pathsep}{fallback_dir}{os.pathsep}/bin{os.pathsep}/usr/bin",
                "HOME": str(home),
                "USERPROFILE": str(home),
                "CLAUDE_PLUGIN_ROOT": str(PLUGIN_DIR),
                "CLAUDE_PROJECT_DIR": str(tmp),
            }
            payload_utf8 = '{"tool_input":{"command":"echo ❌ && git commit --no-verify"}}'.encode()
            res = subprocess.run(
                [SHELL_BIN, "-c", pre_by_matcher["Bash"]],
                cwd=str(tmp),
                env=env,
                input=payload_utf8,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 2, res.stderr.decode("utf-8", "replace"))
            self.assertIn("BLOCKED", res.stderr.decode("utf-8", "replace"))

            ok_utf8 = '{"tool_input":{"command":"echo ❌ ok"}}'.encode()
            res_ok = subprocess.run(
                [SHELL_BIN, "-c", pre_by_matcher["Bash"]],
                cwd=str(tmp),
                env=env,
                input=ok_utf8,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr.decode("utf-8", "replace"))

            # Also verify fallback to `py -3` when both python3 (WindowsApps) and python are absent
            py_only_dir = tmp / "py-only-bin"
            py_only_dir.mkdir()
            py_launcher = py_only_dir / "py"
            py_launcher.write_text(
                f'#!/bin/sh\nif [ "$1" = "-3" ]; then shift; fi\nexec "{Path(sys.executable).as_posix()}" "$@"\n',
                encoding="utf-8",
            )
            py_launcher.chmod(0o755)
            env_py = {
                "PATH": f"{wa_dir}{os.pathsep}{py_only_dir}{os.pathsep}/bin{os.pathsep}/usr/bin",
                "HOME": str(home),
                "USERPROFILE": str(home),
                "CLAUDE_PLUGIN_ROOT": str(PLUGIN_DIR),
                "CLAUDE_PROJECT_DIR": str(tmp),
            }
            res_py = subprocess.run(
                [SHELL_BIN, "-c", pre_by_matcher["Bash"]],
                cwd=str(tmp),
                env=env_py,
                input=payload_utf8,
                capture_output=True,
                timeout=15,
            )
            self.assertEqual(res_py.returncode, 2, res_py.stderr.decode("utf-8", "replace"))
            self.assertIn("BLOCKED", res_py.stderr.decode("utf-8", "replace"))


class TestGuardBlindReviewerRM3RM4(unittest.TestCase):
    def _run_guard(
        self,
        payload: str,
        *,
        home: Path | None = None,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        home_val = str(home or Path(tempfile.gettempdir()))
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": home_val,
            "USERPROFILE": home_val,
            "LC_ALL": "C",
            "LANG": "C",
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-I", "-X", "utf8", str(HOOKS_DIR / "guard_blind_reviewer.py")],
            cwd=str(cwd or REPO_ROOT),
            env=env,
            input=payload,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )

    def test_non_reviewer_short_circuits_and_invalid_json_fails_closed(self) -> None:
        # Main session reading blind-reviewer.md or even CLAUDE.md/plan-ledger.json exits 0 immediately
        for payload in (
            json.dumps({"tool_name": "Read", "tool_input": {"file_path": "agents/blind-reviewer.md"}}),
            json.dumps({"tool_name": "Read", "tool_input": {"file_path": "CLAUDE.md"}}),
            json.dumps({"tool_name": "Read", "tool_input": {"file_path": "~/.claude/plan-state/x/plan-ledger.json"}}),
            json.dumps({"agent_type": "plan-engine:phase-verifier", "tool_name": "Read", "tool_input": {"file_path": "CLAUDE.md"}}),
        ):
            res = self._run_guard(payload)
            self.assertEqual(res.returncode, 0, res.stderr)

        # Invalid JSON fails closed
        res_bad = self._run_guard("not json")
        self.assertEqual(res_bad.returncode, 2)
        self.assertIn("BLOCKED", res_bad.stderr)

    def test_short_circuits_before_filesystem_calls(self) -> None:
        # Verify agent_type check runs BEFORE expanduser/getcwd/realpath/_forbidden_bases
        script = (
            "import io, os, sys; "
            f"sys.path.insert(0, {str(HOOKS_DIR)!r}); "
            "import guard_blind_reviewer as g; "
            "os.path.expanduser = lambda *a, **k: (_ for _ in ()).throw(AssertionError('expanduser called')); "
            "os.getcwd = lambda: (_ for _ in ()).throw(AssertionError('getcwd called')); "
            "os.path.realpath = lambda *a, **k: (_ for _ in ()).throw(AssertionError('realpath called')); "
            "g._forbidden_bases = lambda *a, **k: (_ for _ in ()).throw(AssertionError('_forbidden_bases called')); "
            "sys.stdin = io.StringIO('{\"tool_name\":\"Read\",\"tool_input\":{\"file_path\":\"agents/blind-reviewer.md\"}}'); "
            "raise SystemExit(g.main())"
        )
        res = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_blocks_claude_md_plan_state_and_verify_state_for_blind_reviewer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            repo = tmp / "repo"
            home.mkdir()
            (repo / "subdir").mkdir(parents=True)
            (repo / "CLAUDE.md").write_text("secret\n", encoding="utf-8")
            (repo / "CLAUDE.local.md").write_text("local\n", encoding="utf-8")
            (repo / "subdir" / "CLAUDE.md").write_text("sub\n", encoding="utf-8")

            blocked_calls: list[dict[str, Any]] = [
                {"tool_name": "Read", "tool_input": {"file_path": "CLAUDE.md"}},
                {"tool_name": "Read", "tool_input": {"file_path": "subdir/CLAUDE.md"}},
                {"tool_name": "Read", "tool_input": {"file_path": "subdir/claude.local.md"}},
                {"tool_name": "Grep", "tool_input": {"path": "CLAUDE.md", "pattern": "foo"}},
                {"tool_name": "Grep", "tool_input": {"glob": "CLAUDE*.md", "pattern": "foo"}},
                {"tool_name": "Glob", "tool_input": {"pattern": "**/CLAUDE.md"}},
                {"tool_name": "Glob", "tool_input": {"pattern": "CLAUDE*.md"}},
                {"tool_name": "Read", "tool_input": {"file_path": "~/.claude/plan-state/p/plan-ledger.json"}},
                {"tool_name": "Read", "tool_input": {"file_path": "plan-ledger.json"}},
                {"tool_name": "Read", "tool_input": {"file_path": "~/.claude/verify-state/hmac.key"}},
            ]
            for agent_type in ("verification:blind-reviewer", "blind-reviewer"):
                for call in blocked_calls:
                    payload = json.dumps({"agent_type": agent_type, **call})
                    res = self._run_guard(payload, home=home, cwd=repo)
                    self.assertEqual(res.returncode, 2, f"{agent_type} {call}: {res.stderr}")
                    self.assertIn("BLOCKED", res.stderr)

            allowed_calls: list[dict[str, Any]] = [
                {"tool_name": "Glob", "tool_input": {"pattern": "**/*.md"}},
                {"tool_name": "Glob", "tool_input": {"pattern": "*"}},
                {"tool_name": "Read", "tool_input": {"file_path": "README.md"}},
                {"tool_name": "Read", "tool_input": {"file_path": "docs/claude-notes.md"}},
                {"tool_name": "Grep", "tool_input": {"path": "src", "pattern": "claude"}},
            ]
            for call in allowed_calls:
                payload = json.dumps({"agent_type": "verification:blind-reviewer", **call})
                res = self._run_guard(payload, home=home, cwd=repo)
                self.assertEqual(res.returncode, 0, f"{call}: {res.stderr}")

    def test_blocks_new_v031_plan_state_files_for_blind_reviewer(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            repo = tmp / "repo"
            home.mkdir()
            (repo / "docs").mkdir(parents=True)
            (repo / "docs" / "sealed.txt").write_text("ok\n", encoding="utf-8")

            blocked_calls: list[dict[str, Any]] = []
            for fname in (".ledger.last-sealed.json", ".pending-cli-tickets.json", ".sealed"):
                blocked_calls.extend(
                    [
                        {"tool_name": "Read", "tool_input": {"file_path": fname}},
                        {"tool_name": "Read", "tool_input": {"file_path": f"sub/{fname}"}},
                        {"tool_name": "Read", "tool_input": {"file_path": f"~/.claude/plan-state/p/{fname}"}},
                        {"tool_name": "Grep", "tool_input": {"path": fname, "pattern": "1"}},
                        {"tool_name": "Glob", "tool_input": {"pattern": f"**/{fname}"}},
                    ]
                )

            for agent_type in ("verification:blind-reviewer", "blind-reviewer"):
                for call in blocked_calls:
                    payload = json.dumps({"agent_type": agent_type, **call})
                    res = self._run_guard(payload, home=home, cwd=repo)
                    self.assertEqual(res.returncode, 2, f"{agent_type} {call}: {res.stderr}")
                    self.assertIn("BLOCKED", res.stderr)

            ok_res = self._run_guard(
                json.dumps(
                    {
                        "agent_type": "verification:blind-reviewer",
                        "tool_name": "Read",
                        "tool_input": {"file_path": "docs/sealed.txt"},
                    }
                ),
                home=home,
                cwd=repo,
            )
            self.assertEqual(ok_res.returncode, 0, ok_res.stderr)

    def test_blocks_win32_backslash_msys_and_utf8_stdin(self) -> None:
        from unittest import mock

        hooks_str = str(HOOKS_DIR)
        if hooks_str not in sys.path:
            sys.path.insert(0, hooks_str)
        import _harness_platform
        import guard_blind_reviewer

        with (
            mock.patch.object(_harness_platform, "IS_WINDOWS", True),
            mock.patch.dict(os.environ, {"CLAUDE_PLAN_STATE_HOME": r"C:\Users\Alice\custom-plan"}, clear=False),
        ):
            bases = guard_blind_reviewer._forbidden_bases("C:/Users/Alice")
            for target in (
                r"C:\repo\CLAUDE.md",
                r"subdir\claude.local.md",
                "/c/Users/Alice/.claude/plan-state/p/plan-ledger.json",
                "/c/Users/Alice/.claude/verify-state/hmac.key",
                "/c/Users/Alice/custom-plan/notes.md",
            ):
                with self.assertRaises(SystemExit) as ctx:
                    guard_blind_reviewer.check_target(target, "C:/Users/Alice", "C:/repo", bases)
                self.assertEqual(ctx.exception.code, 2, target)

        # UTF-8 ❌ in stdin does not crash even under LC_ALL=C
        res_utf8 = self._run_guard(
            json.dumps(
                {
                    "agent_type": "verification:blind-reviewer",
                    "tool_name": "Read",
                    "tool_input": {"file_path": "docs/❌-notes.md"},
                },
                ensure_ascii=False,
            )
        )
        self.assertEqual(res_utf8.returncode, 0, res_utf8.stderr)


class TestGuardFilesAndBashSchema3AndPluginRoots(unittest.TestCase):
    def _run_hook(
        self,
        script: str,
        payload: dict[str, Any],
        *,
        home: Path,
        cwd: Path,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "USERPROFILE": str(home),
            "CLAUDE_PROJECT_DIR": str(cwd),
            "LC_ALL": "C",
            "LANG": "C",
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-I", "-X", "utf8", str(HOOKS_DIR / script)],
            cwd=str(cwd),
            env=env,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )

    def test_guards_protect_plugin_paths_and_allow_plugins_data(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            repo = tmp / "repo"
            dev_plugin = tmp / "dev-plugin"
            (home / ".claude" / "plugins" / "data" / "third-party").mkdir(parents=True)
            (home / ".claude" / "plugins" / "cache" / "m" / "p" / "0.3.0").mkdir(parents=True)
            repo.mkdir()
            dev_plugin.mkdir()

            # guard_files.py blocks Schema 3 plugin paths + CLAUDE_PLUGIN_ROOT + plugin root
            blocked_files = [
                str(home / ".claude" / "plugins" / "cache" / "m" / "p" / "0.3.0" / "hooks.json"),
                str(home / ".claude" / "plugins" / "installed_plugins.json"),
                str(home / ".claude" / "plugins" / "known_marketplaces.json"),
                str(home / ".claude" / ".claude-harness-hardening.json"),
                str(PLUGIN_DIR / "hooks" / "guard_bash.py"),
                str(dev_plugin / "hooks" / "evil.py"),
            ]
            for target in blocked_files:
                res = self._run_hook(
                    "guard_files.py",
                    {"tool_input": {"file_path": target}},
                    home=home,
                    cwd=repo,
                    extra_env={"CLAUDE_PLUGIN_ROOT": str(dev_plugin)},
                )
                self.assertEqual(res.returncode, 2, f"guard_files missed {target}: {res.stderr}")
                self.assertNotIn("~/.claude/hooks/guard_files.py", res.stderr)

            # guard_files.py allows plugins/data/**
            allowed_data = str(home / ".claude" / "plugins" / "data" / "third-party" / "state.json")
            res_ok = self._run_hook(
                "guard_files.py",
                {"tool_input": {"file_path": allowed_data}},
                home=home,
                cwd=repo,
                extra_env={"CLAUDE_PLUGIN_ROOT": str(dev_plugin)},
            )
            self.assertEqual(res_ok.returncode, 0, res_ok.stderr)

            # guard_bash.py blocks Schema 3 plugin paths + CLAUDE_PLUGIN_ROOT + plugin root
            blocked_cmds = [
                "rm -rf ~/.claude/plugins/cache/claude-harness",
                "echo '{}' > ~/.claude/plugins/installed_plugins.json",
                "echo '{}' > ~/.claude/plugins/known_marketplaces.json",
                "rm ~/.claude/.claude-harness-hardening.json",
                f'rm "{PLUGIN_DIR.as_posix()}/hooks/guard_bash.py"',
                f'echo x > "{dev_plugin.as_posix()}/hooks/evil.py"',
                'rm "${CLAUDE_PLUGIN_ROOT}/hooks/guard_bash.py"',
            ]
            for cmd in blocked_cmds:
                res = self._run_hook(
                    "guard_bash.py",
                    {"tool_input": {"command": cmd}},
                    home=home,
                    cwd=repo,
                    extra_env={"CLAUDE_PLUGIN_ROOT": str(dev_plugin)},
                )
                self.assertEqual(res.returncode, 2, f"guard_bash missed {cmd!r}: {res.stderr}")
                self.assertNotIn("~/.claude/hooks/guard_bash.py", res.stderr)

            # guard_bash.py allows writing to ~/.claude/plugins/data/**
            res_bash_ok = self._run_hook(
                "guard_bash.py",
                {"tool_input": {"command": f'echo \'{{}}\' > "{Path(allowed_data).as_posix()}"'}},
                home=home,
                cwd=repo,
                extra_env={"CLAUDE_PLUGIN_ROOT": str(dev_plugin)},
            )
            self.assertEqual(res_bash_ok.returncode, 0, res_bash_ok.stderr)

    def test_guard_files_win32_backslash_msys_and_drive_absolute_paths(self) -> None:
        from unittest import mock

        hooks_str = str(HOOKS_DIR)
        if hooks_str not in sys.path:
            sys.path.insert(0, hooks_str)
        import _harness_platform
        import guard_files

        with (
            mock.patch.object(_harness_platform, "IS_WINDOWS", True),
            mock.patch.dict(
                os.environ,
                {
                    "PROTECTED_TEST_GLOBS": "tests/*",
                    "CLAUDE_PLAN_STATE_HOME": r"C:\Users\Alice\custom-plan-state",
                },
                clear=False,
            ),
        ):
            for blocked in (
                r"C:\repo\justfile",
                r"C:\repo\tests\test_app.py",
                r"C:\Users\Alice\custom-plan-state\active.json",
                "/c/Users/Alice/.local/bin/claude-harness",
                "/c/Users/Alice/.claude/settings.json",
                "~/.local/bin/claude-harness",
            ):
                with self.assertRaises(SystemExit) as ctx:
                    guard_files.check(blocked, "C:/repo", "C:/Users/Alice", opted=True)
                self.assertEqual(ctx.exception.code, 2, f"guard_files missed {blocked}")

            # C:/outside/justfile is absolute outside C:/repo, NOT relative to C:/repo
            guard_files.check("C:/outside/justfile", "C:/repo", "C:/Users/Alice", opted=True)

    def test_guard_bash_win32_exes_py_launcher_opaque_shells_and_msys(self) -> None:
        from unittest import mock

        hooks_str = str(HOOKS_DIR)
        if hooks_str not in sys.path:
            sys.path.insert(0, hooks_str)
        import _harness_platform
        import guard_bash

        with tempfile.TemporaryDirectory() as td:
            dev_plugin = Path(td) / "dev-plugin"
            dev_plugin.mkdir()
            with (
                mock.patch.object(_harness_platform, "IS_WINDOWS", True),
                mock.patch.dict(
                    os.environ,
                    {
                        "HOME": "C:/Users/Alice",
                        "CLAUDE_PLUGIN_ROOT": str(dev_plugin),
                    },
                    clear=False,
                ),
            ):
                import base64

                ps_b64 = base64.b64encode("rm .claude/settings.json".encode("utf-16-le")).decode("ascii")
                ps_git_b64 = base64.b64encode("git commit --no-verify".encode("utf-16-le")).decode("ascii")
                blocked_cmds = [
                    "git.exe commit --no-verify",
                    "python.exe -c \"open('.claude/settings.json','w')\"",
                    "py -3 -c \"open('.claude/settings.json','w')\"",
                    "py.exe -3.12 -c \"open('.claude/settings.json','w')\"",
                    'powershell -c "rm .claude/settings.json"',
                    'pwsh.exe -Command "Remove-Item ~/.claude/CLAUDE.md"',
                    f"powershell -EncodedCommand {ps_b64}",
                    f"pwsh -enc {ps_b64}",
                    f"powershell -EncodedCommand:{ps_git_b64}",
                    f"powershell -enc:{ps_b64}",
                    f"pwsh -e:{ps_git_b64}",
                    'powershell -Command:"git commit --no-verify"',
                    'powershell -c:"rm .claude/settings.json"',
                    "powershell -File:.claude/settings.json",
                    f"powershell -ExecutionPolicy Bypass -EncodedCommand:{ps_git_b64}",
                    'powershell -ExecutionPolicy -c -Command "rm .claude/settings.json"',
                    'powershell -WindowStyle Hidden "git commit --no-verify"',
                    r'cmd /c "del .git\hooks\pre-commit"',
                    r'cmd //c "git commit --no-verify"',
                    r'cmd //k "del .git\hooks\pre-commit"',
                    r'cmd.exe /k "echo x > .claude\settings.json"',
                    'wsl bash -c "rm .claude/settings.json"',
                    r'cscript //nologo ".claude\hooks\evil.vbs"',
                    r'wscript ".claude\settings.json"',
                    "rm /c/Users/Alice/.claude/settings.json",
                ]
                for cmd in blocked_cmds:
                    with self.assertRaises(SystemExit) as ctx:
                        guard_bash._check_command(cmd, optin=True, history_blocked=False)
                    self.assertEqual(ctx.exception.code, 2, f"guard_bash missed {cmd!r}")

                for allowed in (
                    'powershell -c "Get-Date"',
                    'cmd /c "echo hello"',
                    r'cmd /c "echo C:\Users\Alice\project\app.py"',
                ):
                    guard_bash._check_command(allowed, optin=True, history_blocked=False)


class TestVerifySessionRM5RM7(unittest.TestCase):
    def _run_session(
        self,
        payload: dict[str, Any],
        *,
        home: Path,
        cwd: Path,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "USERPROFILE": str(home),
            "LC_ALL": "C",
            "LANG": "C",
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-I", str(HOOKS_DIR / "verify_session.py")],
            cwd=str(cwd),
            env=env,
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=15,
        )

    def test_unhardened_warns_before_early_returns_and_never_mints_hmac_key(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            nongit = tmp / "nongit"
            home.mkdir()
            nongit.mkdir()

            # Test all 3 early-return scenarios: missing session_id, missing cwd, non-git cwd
            for payload, cwd in (
                ({"hook_event_name": "SessionStart"}, nongit),
                ({"hook_event_name": "SessionStart", "session_id": "s1", "cwd": str(tmp / "nope")}, nongit),
                ({"hook_event_name": "SessionStart", "session_id": "s1", "cwd": str(nongit)}, nongit),
            ):
                res = self._run_session(
                    payload,
                    home=home,
                    cwd=cwd,
                    extra_env={"CLAUDE_PROJECT_DIR": str(payload.get("cwd", cwd))},
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn("WARNING", res.stderr)
                self.assertIn("claude-harness harden", res.stderr)
                out = json.loads(res.stdout)
                self.assertEqual(out["hookSpecificOutput"]["hookEventName"], "SessionStart")
                self.assertIn("WARNING", out["hookSpecificOutput"]["additionalContext"])
                self.assertIn("claude-harness harden", out["hookSpecificOutput"]["additionalContext"])
                self.assertFalse((home / ".claude" / "verify-state" / "hmac.key").exists())

    def test_degraded_drift_and_legacy_v2_emit_combined_critical_warning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            cdir = home / ".claude"
            vdir = cdir / "verify-state"
            vdir.mkdir(parents=True)
            (vdir / "hmac.key").write_bytes(b"k" * 32)
            # Legacy v2 signal + missing hardening controls -> degraded_drift + legacy_v2
            (cdir / "settings.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "PreToolUse": [
                                {"matcher": "Bash", "hooks": [{"command": "python3 ~/.claude/hooks/guard_bash.py"}]}
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            res = self._run_session(
                {"hook_event_name": "SessionStart", "session_id": "s1"},
                home=home,
                cwd=home,
                extra_env={"CLAUDE_PROJECT_DIR": str(home)},
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("CRITICAL", res.stderr)
            self.assertIn("claude-harness harden --rotate-key", res.stderr)
            self.assertIn("claude-harness migrate && claude-harness harden", res.stderr)
            out = json.loads(res.stdout)
            ctx = out["hookSpecificOutput"]["additionalContext"]
            self.assertIn("claude-harness harden --rotate-key", ctx)
            self.assertIn("claude-harness migrate && claude-harness harden", ctx)

    def test_clean_hardened_host_is_silent_and_user_prompt_submit_never_emits_context(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            cdir = home / ".claude"
            cdir.mkdir(parents=True)
            (cdir / "settings.json").write_text(
                json.dumps(_hardened_settings_dict("~/.claude")),
                encoding="utf-8",
            )
            if sys.platform == "win32":
                (cdir / ".claude-harness-hardening.json").write_text(
                    json.dumps({"schema": 3, "allow_uncontained_windows": True}),
                    encoding="utf-8",
                )
            res = self._run_session(
                {"hook_event_name": "SessionStart", "session_id": "s1"},
                home=home,
                cwd=home,
                extra_env={"CLAUDE_PROJECT_DIR": str(home)},
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            if sys.platform == "win32":
                self.assertIn("NOTICE", res.stderr)
            else:
                self.assertEqual(res.stdout.strip(), "")
                self.assertEqual(res.stderr.strip(), "")

            # Unhardened UserPromptSubmit must NEVER emit additionalContext
            unhardened_home = tmp / "uhome"
            unhardened_home.mkdir()
            res_ups = self._run_session(
                {"hook_event_name": "UserPromptSubmit", "session_id": "s1", "prompt": "hello"},
                home=unhardened_home,
                cwd=unhardened_home,
                extra_env={"CLAUDE_PROJECT_DIR": str(unhardened_home)},
            )
            self.assertEqual(res_ups.returncode, 0, res_ups.stderr)
            self.assertEqual(res_ups.stdout.strip(), "")

    def test_hardened_no_sandbox_emits_notice_to_stderr_and_context(self) -> None:
        import io
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        hooks_str = str(HOOKS_DIR)
        if hooks_str not in sys.path:
            sys.path.insert(0, hooks_str)
        import verify_session

        with tempfile.TemporaryDirectory() as td:
            home = Path(td) / "home"
            (home / ".claude").mkdir(parents=True)
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with (
                mock.patch.dict(os.environ, {"HOME": str(home), "USERPROFILE": str(home), "CLAUDE_PROJECT_DIR": str(home)}, clear=False),
                mock.patch.object(
                    verify_session._harness_state,
                    "host_hardening_status",
                    return_value=("hardened_no_sandbox", []),
                ),
                mock.patch.object(verify_session._harness_state, "detect_legacy_v2", return_value=[]),
                mock.patch.object(
                    sys,
                    "stdin",
                    io.StringIO(json.dumps({"hook_event_name": "SessionStart", "session_id": "s1"})),
                ),
                redirect_stdout(out_buf),
                redirect_stderr(err_buf),
            ):
                rc = verify_session.main()
            self.assertEqual(rc, 0)
            self.assertIn("NOTICE", err_buf.getvalue())
            self.assertIn("WSL2", err_buf.getvalue())
            self.assertIn("bwrap", err_buf.getvalue())
            out = json.loads(out_buf.getvalue())
            ctx = out["hookSpecificOutput"]["additionalContext"]
            self.assertIn("NOTICE", ctx)
            self.assertIn("WSL2", ctx)
            self.assertIn("bwrap", ctx)


class TestVerifyOnStopRM5(unittest.TestCase):
    def test_degraded_drift_ignores_unsigned_stop_verified_cache(self) -> None:
        if sys.platform != "darwin":
            return
        if shutil.which("just") is None:
            return
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            cdir = home / ".claude"
            cdir.mkdir(parents=True)
            (cdir / "settings.json").write_text(json.dumps(_hardened_settings_dict("~/.claude")), encoding="utf-8")

            repo = tmp / "repo"
            repo.mkdir()
            _git(repo, "init", "-q")
            _git(repo, "config", "user.name", "Tester")
            _git(repo, "config", "user.email", "t@t.dev")
            (repo / "justfile").write_text("check-fast:\n\ttest -f ok.flag\n", encoding="utf-8")
            (repo / "ok.flag").write_text("1\n", encoding="utf-8")
            _git(repo, "add", "-A")
            _git(repo, "commit", "-qm", "init", "--no-verify")

            # Seed SessionStart baseline in stop-<hash>.json
            res_ss = subprocess.run(
                [sys.executable, "-I", str(HOOKS_DIR / "verify_session.py")],
                cwd=str(repo),
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "CLAUDE_PROJECT_DIR": str(repo)},
                input=json.dumps({"hook_event_name": "SessionStart", "session_id": "s1", "source": "startup"}),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_ss.returncode, 0, res_ss.stderr)

            # Make a failing committed change, then populate stop-<hash>.json verified cache while hardened
            (repo / "ok.flag").unlink()
            _git(repo, "add", "-A")
            _git(repo, "commit", "-qm", "break", "--no-verify")

            stop_file = cdir / "verify-state" / f"stop-{_repo_hash(repo)}.json"
            self.assertTrue(stop_file.is_file(), f"Expected {stop_file}")
            stop_data = json.loads(stop_file.read_text(encoding="utf-8"))

            # Compute current state_key by running verify_on_stop once (blocks) and reading last_stop.state_key
            res_fail = subprocess.run(
                [sys.executable, "-I", str(HOOKS_DIR / "verify_on_stop.py")],
                cwd=str(repo),
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "CLAUDE_PROJECT_DIR": str(repo), "TMPDIR": str(tmp)},
                input=json.dumps({"session_id": "s1", "stop_hook_active": False}),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res_fail.returncode, 2)
            stop_data = json.loads(stop_file.read_text(encoding="utf-8"))
            state_key = stop_data["last_stop"]["state_key"]
            stop_data["verified"] = [state_key]
            stop_data["retries"] = {"s1": 0}
            stop_file.write_text(json.dumps(stop_data), encoding="utf-8")

            # While hardened, cached state_key passes without running check-fast
            res_cached = subprocess.run(
                [sys.executable, "-I", str(HOOKS_DIR / "verify_on_stop.py")],
                cwd=str(repo),
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "CLAUDE_PROJECT_DIR": str(repo), "TMPDIR": str(tmp)},
                input=json.dumps({"session_id": "s1", "stop_hook_active": False}),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res_cached.returncode, 0, res_cached.stderr)

            # Now introduce degraded_drift (hmac.key exists, settings.json loses verify-state denyRead)
            (cdir / "verify-state" / "hmac.key").write_bytes(b"k" * 32)
            (cdir / "verify-state" / "hmac.key").chmod(0o600)
            drifted = _hardened_settings_dict("~/.claude")
            drifted["sandbox"]["filesystem"]["denyRead"] = []
            (cdir / "settings.json").write_text(json.dumps(drifted), encoding="utf-8")

            res_drift = subprocess.run(
                [sys.executable, "-I", str(HOOKS_DIR / "verify_on_stop.py")],
                cwd=str(repo),
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(home), "CLAUDE_PROJECT_DIR": str(repo), "TMPDIR": str(tmp)},
                input=json.dumps({"session_id": "s1", "stop_hook_active": False}),
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(res_drift.returncode, 2, "degraded_drift must ignore stop-*.json verified cache")

    def test_win32_helpers_norm_cmd_which_trusted_venv_scripts_and_strict_hardened(self) -> None:
        from unittest import mock

        hooks_str = str(HOOKS_DIR)
        if hooks_str not in sys.path:
            sys.path.insert(0, hooks_str)
        import _harness_platform
        import verify_on_stop

        self.assertTrue(
            verify_on_stop.not_runnable(
                [r"C:\tools\uv.EXE", "run", "pytest"],
                subprocess.CompletedProcess(["uv"], 1, stdout="", stderr="error: no uv"),
            )
        )
        self.assertTrue(
            verify_on_stop.not_runnable(
                [r"C:\tools\poetry.cmd", "run", "pytest"],
                subprocess.CompletedProcess(["poetry"], 1, stdout="", stderr="Command not found"),
            )
        )

        with (
            mock.patch.object(_harness_platform, "IS_WINDOWS", True),
            mock.patch.object(os, "pathsep", ";"),
            mock.patch.dict(
                os.environ,
                {"PATH": r"C:\repo\bin;c:\REPO\tools;C:\Tools"},
                clear=False,
            ),
            mock.patch.object(verify_on_stop.shutil, "which", return_value=r"C:\Tools\ruff.exe") as m_which,
        ):
            got = verify_on_stop.which_trusted("ruff", Path("C:/repo"))
            self.assertEqual(got, r"C:\Tools\ruff.exe")
            m_which.assert_called_once_with("ruff", path=r"C:\Tools")

        with tempfile.TemporaryDirectory() as td:
            repo = Path(td)
            scripts = repo / ".venv" / "Scripts"
            scripts.mkdir(parents=True)
            pytest_exe = scripts / "pytest.exe"
            pytest_exe.write_text("", encoding="utf-8")
            with (
                mock.patch.object(_harness_platform, "IS_WINDOWS", True),
                mock.patch.object(_harness_platform, "is_windows", return_value=True),
            ):
                runners = verify_on_stop.PythonRunners(repo, repo)
                self.assertEqual(verify_on_stop.python_tool(runners, "pytest"), [str(pytest_exe)])

        with mock.patch.object(
            verify_on_stop._harness_state,
            "host_hardening_status",
            return_value=("hardened_no_sandbox", []),
        ):
            self.assertFalse(verify_on_stop._is_host_hardened("/tmp/home"))


class TestVerificationAgentSkillsKitAndSelftest(unittest.TestCase):
    def test_blind_reviewer_md_has_no_hooks_and_keeps_omit_claude_md(self) -> None:
        self.assertTrue(AGENTS_MD.is_file(), f"Missing {AGENTS_MD}")
        text = AGENTS_MD.read_text(encoding="utf-8")
        parts = text.split("---", 2)
        self.assertGreaterEqual(len(parts), 3)
        fm = parts[1]
        self.assertNotIn("hooks:", fm)
        self.assertIn("omitClaudeMd: true", fm)
        self.assertIn("model: sonnet", fm)
        self.assertIn("maxTurns: 12", fm)
        self.assertIn("tools: Read, Glob, Grep", fm)
        self.assertIn("disallowedTools: Edit, Write, Bash, WebFetch, WebSearch", fm)

    def test_skills_and_kit_have_no_legacy_paths(self) -> None:
        for path in (SKILL_GATE_MD, SKILL_BOOT_MD):
            self.assertTrue(path.is_file(), f"Missing {path}")
        gate_txt = SKILL_GATE_MD.read_text(encoding="utf-8")
        self.assertIn("verification:blind-reviewer", gate_txt)
        self.assertIn("blind-diff-review.sh", gate_txt)
        self.assertIn("--bare", gate_txt)
        self.assertNotIn("~/.claude/hooks", gate_txt)

        boot_txt = SKILL_BOOT_MD.read_text(encoding="utf-8")
        self.assertNotIn("~/.claude/verification-kit", boot_txt)
        self.assertNotIn("~/.claude/hooks", boot_txt)
        self.assertIn("claude-harness init-repo", boot_txt)
        self.assertIn("${CLAUDE_PLUGIN_ROOT}/kit", boot_txt)

        self.assertTrue(KIT_DIR.is_dir(), f"Missing {KIT_DIR}")
        self.assertFalse((KIT_DIR / "module.json").exists())
        for expected in (
            "install.sh",
            "justfile.template",
            "lefthook.yml.template",
            "pyrightconfig.json.template",
            "pytest.ini.template",
            "ruff.toml.template",
            "sgconfig.yml.template",
            "settings.json",
            "verify-selftest.sh",
            "rules.template/anti-hack.yml",
            "scripts/blind-diff-review.sh",
        ):
            self.assertTrue((KIT_DIR / expected).is_file(), f"Missing kit file: {expected}")
        for f in KIT_DIR.rglob("*"):
            if f.is_file():
                content = f.read_text(encoding="utf-8")
                self.assertNotIn("~/.claude/verification-kit", content, f"Legacy path in {f}")
                self.assertNotIn("~/.claude/hooks", content, f"Legacy path in {f}")

        self.assertTrue(SELFTEST_SH.is_file(), f"Missing {SELFTEST_SH}")
        self.assertTrue(os.access(SELFTEST_SH, os.X_OK))
        st_txt = SELFTEST_SH.read_text(encoding="utf-8")
        self.assertNotIn("settings.fragment.json", st_txt)
        self.assertIn("protected-paths.json", st_txt)
        self.assertIn("stop-", st_txt)

    def test_no_symlinks_under_verification_plugin(self) -> None:
        for p in PLUGIN_DIR.rglob("*"):
            self.assertFalse(p.is_symlink(), f"Symlink forbidden in plugin: {p}")


if __name__ == "__main__":
    unittest.main()
