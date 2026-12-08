"""Smoke and contract tests for plugin hooks.json parity, RM-1 fail-closed/open, clean-room ordering, blind review, and python3 -I."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"
HARDENING_PROFILE = REPO_ROOT / "core" / "hardening-profile.json"
VERIFICATION_PLUGIN = REPO_ROOT / "plugins" / "verification"
PLAN_ENGINE_PLUGIN = REPO_ROOT / "plugins" / "plan-engine"
PYTHON_HOOKS_PLUGIN = REPO_ROOT / "plugins" / "python-hooks"
BLIND_REVIEWER_MD = VERIFICATION_PLUGIN / "agents" / "blind-reviewer.md"
PHASE_VERIFIER_MD = PLAN_ENGINE_PLUGIN / "agents" / "phase-verifier.md"
BLIND_DIFF_REVIEW_SH = VERIFICATION_PLUGIN / "kit" / "scripts" / "blind-diff-review.sh"
if str(CORE_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_RUNTIME_DIR))
import _harness_platform  # noqa: E402

SHELL_BIN = _harness_platform.resolve_git_bash() or shutil.which("bash") or shutil.which("sh") or "/bin/sh"
_WIN_GIT_USR_BIN = str(Path(SHELL_BIN).parent) if sys.platform == "win32" else ""


def _empty_gitconfig(parent: Path) -> str:
    cfg = parent / ".empty-gitconfig"
    cfg.touch(exist_ok=True)
    return str(cfg)


def _portable_env(
    home: Path,
    tmp_root: Path,
    *,
    path: str | None = None,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env = {
        "PATH": path if path is not None else os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "USERPROFILE": str(home),
        "TMPDIR": str(tmp_root),
        "TEMP": str(tmp_root),
        "TMP": str(tmp_root),
        "GIT_CONFIG_GLOBAL": _empty_gitconfig(tmp_root),
        "GIT_CONFIG_NOSYSTEM": "1",
        "LC_ALL": "C",
        "LANG": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    if extra:
        env.update(extra)
    return env


def _has_frontmatter_hooks(md_path: Path) -> bool:
    text = md_path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise AssertionError(f"missing opening frontmatter delimiter in {md_path}")
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        raise AssertionError(f"missing closing frontmatter delimiter in {md_path}")
    return any(re.match(r"^\s*hooks\s*:", ln) for ln in lines[1:end_idx])


def _load_plugin_hooks(plugin_root: Path) -> dict[str, list[dict[str, Any]]]:
    hooks_json = plugin_root / "hooks" / "hooks.json"
    data = json.loads(hooks_json.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data.keys()) != {"hooks"}:
        raise AssertionError(f"{hooks_json} must have top-level {{'hooks': ...}} wrapper")
    hooks = data["hooks"]
    if not isinstance(hooks, dict):
        raise AssertionError(f"{hooks_json} hooks must be an object")
    return hooks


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


def _init_review_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.name", "Tester")
    _git(repo, "config", "user.email", "tester@example.com")
    (repo / "CLAUDE.md").write_text("REPO_CLAUDE_MD_SECRET\n", encoding="utf-8")
    (repo / "AGENTS.md").write_text("REPO_AGENTS_MD_SECRET\n", encoding="utf-8")
    (repo / "app.py").write_text("def f():\n    return 1\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "init", "--no-verify")
    _git(repo, "branch", "-M", "main")
    (repo / "app.py").write_text("def f():\n    return 2\n", encoding="utf-8")


class TestAgentFrontmatterAndPhaseVerifierContract(unittest.TestCase):
    def test_agent_frontmatter_promoted_to_hooks_json_fail_closed_parity(self) -> None:
        self.assertFalse(_has_frontmatter_hooks(BLIND_REVIEWER_MD), "blind-reviewer.md must not define hooks:")
        self.assertIn("omitClaudeMd: true", BLIND_REVIEWER_MD.read_text(encoding="utf-8"))
        self.assertFalse(_has_frontmatter_hooks(PHASE_VERIFIER_MD), "phase-verifier.md must not define hooks:")

        ver_hooks = _load_plugin_hooks(VERIFICATION_PLUGIN)
        br_groups = [g for g in ver_hooks["PreToolUse"] if g.get("matcher") == "Read|Grep|Glob"]
        self.assertEqual(len(br_groups), 1, br_groups)
        br_hk = br_groups[0]["hooks"][0]
        self.assertEqual(br_hk.get("timeout"), 15)
        self.assertEqual(br_hk.get("onFailure"), "block")
        self.assertIn("*blind-reviewer*", br_hk["command"])
        self.assertIn("command -v python3", br_hk["command"])
        self.assertIn("WindowsApps", br_hk["command"])
        self.assertIn("-I -X utf8", br_hk["command"])
        self.assertIn("guard_blind_reviewer.py", br_hk["command"])
        self.assertNotIn("exec ", br_hk["command"])

        pe_hooks = _load_plugin_hooks(PLAN_ENGINE_PLUGIN)
        pv_groups = [g for g in pe_hooks["PreToolUse"] if g.get("matcher") == "Bash"]
        self.assertEqual(len(pv_groups), 1, pv_groups)
        pv_hk = pv_groups[0]["hooks"][0]
        self.assertEqual(pv_hk.get("timeout"), 15)
        self.assertEqual(pv_hk.get("onFailure"), "block")
        self.assertIn("*phase-verifier*", pv_hk["command"])
        self.assertIn("verifier-readonly-bash.sh", pv_hk["command"])
        self.assertNotIn("exec ", pv_hk["command"])

    def test_phase_verifier_two_stage_clean_room_ordering(self) -> None:
        text = PHASE_VERIFIER_MD.read_text(encoding="utf-8")
        m_a = re.search(r"^## Step A:.*?(?=^## Step B:)", text, re.M | re.S)
        m_b = re.search(r"^## Step B:.*?(?=^## Step C:)", text, re.M | re.S)
        self.assertIsNotNone(m_a, "Step A section not found")
        self.assertIsNotNone(m_b, "Step B section not found")
        assert m_a is not None and m_b is not None
        step_a = m_a.group(0)
        step_b = m_b.group(0)

        self.assertIn("git diff", step_a)
        self.assertIn("$TMPDIR/phase-reconstruction.md", step_a)
        self.assertNotIn("acceptance_criteria", step_a)
        self.assertNotIn("decisions-adr.jsonl", step_a)
        self.assertNotIn("global_invariants", step_a)

        self.assertIn("acceptance_criteria", step_b)
        self.assertIn("global_invariants", step_b)
        self.assertIn("decisions-adr.jsonl", step_b)
        self.assertIn("$TMPDIR/phase-reconstruction.md", step_b)

        self.assertLess(text.index("git diff"), text.index("$TMPDIR/phase-reconstruction.md"))
        self.assertLess(text.index("$TMPDIR/phase-reconstruction.md"), text.index("acceptance_criteria"))
        self.assertLess(text.index("$TMPDIR/phase-reconstruction.md"), text.index("decisions-adr.jsonl"))


class TestBlindDiffReviewHardening(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.home_dir = self.tmp_root / "home"
        (self.home_dir / ".claude").mkdir(parents=True, exist_ok=True)
        self.repo = self.tmp_root / "repo"
        _init_review_repo(self.repo)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _base_env(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        return _portable_env(
            self.home_dir,
            self.tmp_root,
            extra={"GIT_CEILING_DIRECTORIES": str(self.tmp_root), **(extra or {})},
        )

    def test_codex_runs_in_isolated_empty_work_cwd_with_readonly_sandbox(self) -> None:
        log_path = self.tmp_root / "codex_call.json"
        stub = self.tmp_root / "codex-stub"
        stub.write_text(
            f"""#!{Path(sys.executable).as_posix()}
import json, os, sys
argv = sys.argv[1:]
out_path = argv[argv.index("-o") + 1]
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write("Inferred scope: change return value\\nNO_FINDINGS\\n")
json.dump({{
    "argv": argv,
    "cwd": os.getcwd(),
    "entries": os.listdir(os.getcwd()),
    "stdin": sys.stdin.read(),
}}, open({str(log_path)!r}, "w", encoding="utf-8"))
print(json.dumps({{"type": "turn.completed"}}))
""",
            encoding="utf-8",
            newline="\n",
        )
        stub.chmod(0o755)

        res = subprocess.run(
            [SHELL_BIN, str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "codex"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CODEX_BIN": stub.as_posix()}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("REVIEW_STATUS: no_findings", res.stdout)
        call = json.loads(log_path.read_text(encoding="utf-8"))
        argv = call["argv"]
        self.assertIn("--sandbox", argv)
        self.assertEqual(argv[argv.index("--sandbox") + 1], "read-only")
        self.assertIn("-C", argv)
        c_arg = argv[argv.index("-C") + 1]
        self.assertEqual(os.path.realpath(call["cwd"]), os.path.realpath(c_arg))
        self.assertFalse(os.path.realpath(call["cwd"]).startswith(os.path.realpath(self.repo)))
        self.assertNotIn("AGENTS.md", call["entries"])
        self.assertNotIn("CLAUDE.md", call["entries"])

    def test_claude_primary_always_passes_bare_without_api_key(self) -> None:
        (self.home_dir / ".claude" / "CLAUDE.md").write_text("USER_CLAUDE_MD_SECRET\n", encoding="utf-8")
        log_path = self.tmp_root / "claude_calls.jsonl"
        stub = self.tmp_root / "claude-stub"
        stub.write_text(
            f"""#!{Path(sys.executable).as_posix()}
import json, os, sys
with open({str(log_path)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{
        "argv": sys.argv[1:],
        "cwd": os.getcwd(),
        "home": os.environ.get("HOME"),
    }}) + "\\n")
print(json.dumps({{"is_error": False, "result": "NO_FINDINGS", "permission_denials": []}}))
""",
            encoding="utf-8",
            newline="\n",
        )
        stub.chmod(0o755)

        res = subprocess.run(
            [SHELL_BIN, str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "claude"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CLAUDE_BIN": stub.as_posix()}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
        self.assertEqual(len(calls), 1)
        self.assertIn("--bare", calls[0]["argv"])
        self.assertFalse(os.path.realpath(calls[0]["cwd"]).startswith(os.path.realpath(self.repo)))

    def test_claude_bare_auth_failure_retries_with_clean_home_without_claude_md(self) -> None:
        (self.home_dir / ".claude" / "CLAUDE.md").write_text("USER_CLAUDE_MD_SECRET\n", encoding="utf-8")
        (self.home_dir / ".claude" / ".credentials.json").write_text('{"oauth":"ok"}\n', encoding="utf-8")
        log_path = self.tmp_root / "claude_retry_calls.jsonl"
        stub = self.tmp_root / "claude-retry-stub"
        stub.write_text(
            f"""#!{Path(sys.executable).as_posix()}
import json, os, pathlib, sys
argv = sys.argv[1:]
home = os.environ.get("HOME", "")
creds_path = pathlib.Path(home) / ".claude" / ".credentials.json"
claude_md_path = pathlib.Path(home) / ".claude" / "CLAUDE.md"
with open({str(log_path)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{
        "argv": argv,
        "cwd": os.getcwd(),
        "home": home,
        "has_creds": creds_path.exists(),
        "creds_text": creds_path.read_text(encoding="utf-8") if creds_path.exists() else "",
        "has_claude_md": claude_md_path.exists(),
    }}) + "\\n")
if "--bare" in argv:
    sys.stderr.write("Error: API key required in --bare mode\\n")
    sys.exit(1)
print(json.dumps({{"is_error": False, "result": "NO_FINDINGS", "permission_denials": []}}))
""",
            encoding="utf-8",
            newline="\n",
        )
        stub.chmod(0o755)

        res = subprocess.run(
            [SHELL_BIN, str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "claude"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CLAUDE_BIN": stub.as_posix()}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("REVIEW_STATUS: no_findings", res.stdout)
        calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
        self.assertEqual(len(calls), 2, calls)
        self.assertIn("--bare", calls[0]["argv"])
        self.assertNotIn("--bare", calls[1]["argv"])
        self.assertIn("--setting-sources", calls[1]["argv"])
        ss_idx = calls[1]["argv"].index("--setting-sources")
        self.assertEqual(calls[1]["argv"][ss_idx + 1], "")
        self.assertNotEqual(os.path.realpath(calls[1]["home"]), os.path.realpath(self.home_dir))
        self.assertFalse(calls[1]["has_claude_md"])
        self.assertTrue(calls[1]["has_creds"])
        self.assertIn("oauth", calls[1]["creds_text"])
        self.assertFalse(Path(calls[1]["home"]).exists(), "clean_home was not cleaned up on exit")

    def test_claude_bare_json_is_error_auth_failure_retries_and_api_key_set_does_not(self) -> None:
        (self.home_dir / ".claude" / "CLAUDE.md").write_text("USER_CLAUDE_MD_SECRET\n", encoding="utf-8")
        log_path = self.tmp_root / "claude_json_err_calls.jsonl"
        stub = self.tmp_root / "claude-json-err-stub"
        stub.write_text(
            f"""#!{Path(sys.executable).as_posix()}
import json, os, sys
argv = sys.argv[1:]
with open({str(log_path)!r}, "a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"argv": argv, "home": os.environ.get("HOME", "")}}) + "\\n")
if "--bare" in argv:
    print(json.dumps({{"is_error": True, "result": "Not logged in - please run /login"}}))
    sys.exit(0)
print(json.dumps({{"is_error": False, "result": "NO_FINDINGS", "permission_denials": []}}))
""",
            encoding="utf-8",
            newline="\n",
        )
        stub.chmod(0o755)

        res = subprocess.run(
            [SHELL_BIN, str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "claude"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CLAUDE_BIN": stub.as_posix()}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
        self.assertEqual(len(calls), 2, calls)
        self.assertNotIn("--bare", calls[1]["argv"])

        # With ANTHROPIC_API_KEY set, must NOT retry even on auth error
        log_path.unlink()
        res_key = subprocess.run(
            [SHELL_BIN, str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "claude"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CLAUDE_BIN": stub.as_posix(), "ANTHROPIC_API_KEY": "sk-ant-test"}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        self.assertEqual(res_key.returncode, 3)
        calls_key = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
        self.assertEqual(len(calls_key), 1)


class TestMissingHookFileAndPythonIsolatedMode(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_root = Path(self._tmp.name)
        self.home_dir = self.tmp_root / "home"
        self.home_dir.mkdir(parents=True, exist_ok=True)
        self.claude_dir = self.home_dir / ".claude"
        self.claude_dir.mkdir(parents=True, exist_ok=True)
        self.poison_dir = self.tmp_root / "poison-pythonpath"
        self.poison_dir.mkdir(parents=True, exist_ok=True)
        for mod in ("_verify_state.py", "_harness_contain.py", "_harness_state.py"):
            (self.poison_dir / mod).write_text(
                "raise RuntimeError('PYTHONPATH hijacked')\n", encoding="utf-8"
            )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_shell_cmd(
        self,
        cmd: str,
        payload: str,
        *,
        plugin_root: Path,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        py_dir = str(Path(sys.executable).resolve().parent)
        env = _portable_env(
            self.home_dir,
            self.tmp_root,
            path=f"{py_dir}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
            extra={
                "CLAUDE_DIR": str(self.claude_dir),
                "CLAUDE_PLUGIN_ROOT": str(plugin_root),
                "PYTHONPATH": str(self.poison_dir),
                **(extra_env or {}),
            },
        )
        return subprocess.run(
            [SHELL_BIN, "-c", cmd],
            cwd=str(cwd or self.tmp_root),
            env=env,
            input=payload,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def _collect_plugin_commands(
        self, plugin_root: Path
    ) -> dict[str, list[tuple[str, str, dict[str, Any]]]]:
        hooks = _load_plugin_hooks(plugin_root)
        by_script: dict[str, list[tuple[str, str, dict[str, Any]]]] = {}
        for event, groups in hooks.items():
            for g in groups:
                matcher = str(g.get("matcher", ""))
                for h in g.get("hooks", []):
                    cmd = h["command"]
                    m = re.search(r'\$\{CLAUDE_PLUGIN_ROOT\}/hooks/([^"\'\s]+)', cmd)
                    self.assertIsNotNone(m, cmd)
                    assert m is not None
                    by_script.setdefault(m.group(1), []).append((event, matcher, h))
        return by_script

    def test_rm1_fail_closed_5_security_hooks_and_fail_open_4_python_hooks(self) -> None:
        profile = json.loads(HARDENING_PROFILE.read_text(encoding="utf-8"))
        self.assertNotIn("hooks", profile)

        ver_cmds = self._collect_plugin_commands(VERIFICATION_PLUGIN)
        pe_cmds = self._collect_plugin_commands(PLAN_ENGINE_PLUGIN)
        py_cmds = self._collect_plugin_commands(PYTHON_HOOKS_PLUGIN)

        fail_closed_specs = [
            ("verification", VERIFICATION_PLUGIN, ver_cmds, "guard_bash.py"),
            ("verification", VERIFICATION_PLUGIN, ver_cmds, "guard_files.py"),
            ("verification", VERIFICATION_PLUGIN, ver_cmds, "guard_blind_reviewer.py"),
            ("plan-engine", PLAN_ENGINE_PLUGIN, pe_cmds, "pre-tool-scope-and-integrity.sh"),
            ("plan-engine", PLAN_ENGINE_PLUGIN, pe_cmds, "verifier-readonly-bash.sh"),
        ]
        for pname, _proot, cmd_map, script in fail_closed_specs:
            self.assertIn(script, cmd_map, f"Missing {script} in {pname}")
            for ev, _matcher, h in cmd_map[script]:
                self.assertEqual(ev, "PreToolUse")
                self.assertEqual(h.get("onFailure"), "block", script)
                self.assertIsInstance(h.get("timeout"), int, script)
                self.assertNotIn("[ ! -f ", h["command"], script)
                self.assertNotIn("exec ", h["command"], script)

        fail_open_specs = [
            ("python-hooks", PYTHON_HOOKS_PLUGIN, py_cmds, "pip_guard.py"),
            ("python-hooks", PYTHON_HOOKS_PLUGIN, py_cmds, "ruff_on_edit.py"),
            ("verification", VERIFICATION_PLUGIN, ver_cmds, "verify_on_stop.py"),
            ("verification", VERIFICATION_PLUGIN, ver_cmds, "verify_session.py"),
        ]
        for pname, _proot, cmd_map, script in fail_open_specs:
            self.assertIn(script, cmd_map, f"Missing {script} in {pname}")
            for _ev, _matcher, h in cmd_map[script]:
                self.assertIn("[ ! -f ", h["command"], script)
                self.assertIn("command -v python3", h["command"], script)
                self.assertIn("WindowsApps", h["command"], script)
                self.assertIn("-I -X utf8", h["command"], script)

        # Present hooks run cleanly under python3 -I even with poisoned PYTHONPATH
        non_git_dir = self.tmp_root / "nongit"
        non_git_dir.mkdir()
        checks: list[tuple[Path, str, str, int]] = [
            (PYTHON_HOOKS_PLUGIN, py_cmds["pip_guard.py"][0][2]["command"], '{"tool_input":{"command":"ls"}}', 0),
            (
                PYTHON_HOOKS_PLUGIN,
                py_cmds["ruff_on_edit.py"][0][2]["command"],
                json.dumps({"tool_input": {"file_path": str(non_git_dir / "x.py")}}),
                0,
            ),
            (VERIFICATION_PLUGIN, ver_cmds["guard_bash.py"][0][2]["command"], '{"tool_input":{"command":"git status"}}', 0),
            (
                VERIFICATION_PLUGIN,
                ver_cmds["guard_bash.py"][0][2]["command"],
                '{"tool_input":{"command":"git commit --no-verify"}}',
                2,
            ),
            (
                VERIFICATION_PLUGIN,
                ver_cmds["guard_files.py"][0][2]["command"],
                '{"tool_input":{"file_path":"src/app.py"}}',
                0,
            ),
            (
                VERIFICATION_PLUGIN,
                ver_cmds["guard_files.py"][0][2]["command"],
                '{"tool_input":{"file_path":".env"}}',
                2,
            ),
            (
                VERIFICATION_PLUGIN,
                ver_cmds["guard_blind_reviewer.py"][0][2]["command"],
                '{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"README.md"}}',
                0,
            ),
            (
                VERIFICATION_PLUGIN,
                ver_cmds["guard_blind_reviewer.py"][0][2]["command"],
                '{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"~/.claude/plan-state/x"}}',
                2,
            ),
            (
                VERIFICATION_PLUGIN,
                ver_cmds["guard_blind_reviewer.py"][0][2]["command"],
                '{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"CLAUDE.md"}}',
                2,
            ),
            (
                PLAN_ENGINE_PLUGIN,
                pe_cmds["pre-tool-scope-and-integrity.sh"][0][2]["command"],
                '{"tool_name":"Bash","tool_input":{"command":"git status"}}',
                0,
            ),
            (
                PLAN_ENGINE_PLUGIN,
                pe_cmds["verifier-readonly-bash.sh"][0][2]["command"],
                '{"agent_type":"plan-engine:phase-verifier","tool_name":"Bash","tool_input":{"command":"git status"}}',
                0,
            ),
            (
                PLAN_ENGINE_PLUGIN,
                pe_cmds["verifier-readonly-bash.sh"][0][2]["command"],
                '{"agent_type":"plan-engine:phase-verifier","tool_name":"Bash","tool_input":{"command":"rm -rf src"}}',
                2,
            ),
            (
                PLAN_ENGINE_PLUGIN,
                pe_cmds["verifier-readonly-bash.sh"][0][2]["command"],
                '{"tool_name":"Bash","tool_input":{"command":"echo phase-verifier"}}',
                0,
            ),
            (VERIFICATION_PLUGIN, ver_cmds["verify_on_stop.py"][0][2]["command"], '{"stop_hook_active":false}', 0),
            (
                VERIFICATION_PLUGIN,
                ver_cmds["verify_session.py"][0][2]["command"],
                '{"hook_event_name":"SessionStart","session_id":"s1","source":"startup"}',
                0,
            ),
        ]
        for proot, cmd, payload, want_rc in checks:
            res = self._run_shell_cmd(
                cmd,
                payload,
                plugin_root=proot,
                cwd=non_git_dir,
                extra_env={
                    "CLAUDE_PROJECT_DIR": str(non_git_dir),
                },
            )
            self.assertEqual(res.returncode, want_rc, f"cmd={cmd!r} payload={payload!r} stderr={res.stderr!r}")

        # Stage isolated copies of all 3 plugins to test RM-1 fail-closed (exit 2) vs fail-open (exit 0)
        staged_root = self.tmp_root / "staged-plugins"
        staged_ver = staged_root / "verification"
        staged_pe = staged_root / "plan-engine"
        staged_py = staged_root / "python-hooks"
        shutil.copytree(VERIFICATION_PLUGIN, staged_ver)
        shutil.copytree(PLAN_ENGINE_PLUGIN, staged_pe)
        shutil.copytree(PYTHON_HOOKS_PLUGIN, staged_py)

        # 1) All 4 fail-open Python hooks MUST exit 0 silently when their .py file is deleted
        for proot, cmd_map, script in (
            (staged_py, py_cmds, "pip_guard.py"),
            (staged_py, py_cmds, "ruff_on_edit.py"),
            (staged_ver, ver_cmds, "verify_on_stop.py"),
            (staged_ver, ver_cmds, "verify_session.py"),
        ):
            (proot / "hooks" / script).unlink()
            for _ev, _matcher, h in cmd_map[script]:
                res = self._run_shell_cmd(h["command"], "{}", plugin_root=proot)
                self.assertEqual(res.returncode, 0, f"missing fail-open {script} failed: {res.stderr}")

        # 2) All 5 fail-closed security PreToolUse hooks MUST exit 2 (NEVER 0 or 1) when broken/crashed/missing
        # 2a) Corrupt/missing Python scripts for verification PreToolUse hooks
        (staged_ver / "hooks" / "guard_bash.py").write_text("import sys; sys.exit(1)\n", encoding="utf-8")
        (staged_ver / "hooks" / "guard_files.py").unlink()
        (staged_ver / "hooks" / "guard_blind_reviewer.py").write_text("raise RuntimeError('boom')\n", encoding="utf-8")
        for script, payload in (
            ("guard_bash.py", '{"tool_input":{"command":"git status"}}'),
            ("guard_files.py", '{"tool_input":{"file_path":"src/app.py"}}'),
            (
                "guard_blind_reviewer.py",
                '{"agent_type":"verification:blind-reviewer","tool_name":"Read","tool_input":{"file_path":"README.md"}}',
            ),
        ):
            res = self._run_shell_cmd(ver_cmds[script][0][2]["command"], payload, plugin_root=staged_ver)
            self.assertEqual(res.returncode, 2, f"{script} must fail closed with exit 2: {res.stderr}")
            if (staged_ver / "hooks" / script).exists():
                self.assertIn("BLOCKED", res.stderr, script)
            else:
                self.assertIn("No such file", res.stderr, script)

        # 2b) Broken/missing ledger-cli.py for plan-engine fail-closed hooks (active plan for pre-tool)
        plan_state_dir = self.tmp_root / "pe-state"
        (plan_state_dir / "active").mkdir(parents=True, exist_ok=True)
        (plan_state_dir / "active" / "proj1.root").write_text(str(non_git_dir) + "\n", encoding="utf-8")
        (staged_pe / "hooks" / "ledger-cli.py").write_text("import sys; sys.exit(1)\n", encoding="utf-8")
        for script, payload in (
            ("pre-tool-scope-and-integrity.sh", '{"tool_name":"Bash","tool_input":{"command":"git status"}}'),
            (
                "verifier-readonly-bash.sh",
                '{"agent_type":"plan-engine:phase-verifier","tool_name":"Bash","tool_input":{"command":"git status"}}',
            ),
        ):
            res = self._run_shell_cmd(
                pe_cmds[script][0][2]["command"],
                payload,
                plugin_root=staged_pe,
                cwd=non_git_dir,
                extra_env={"CLAUDE_PLAN_STATE_HOME": str(plan_state_dir)},
            )
            self.assertEqual(res.returncode, 2, f"{script} exit-1 crash must fail closed with exit 2: {res.stderr}")
            self.assertIn("BLOCKED", res.stderr, script)

        # Also test missing ledger-cli.py -> exit 2 for both plan-engine security hooks
        (staged_pe / "hooks" / "ledger-cli.py").unlink()
        for script, payload in (
            ("pre-tool-scope-and-integrity.sh", '{"tool_name":"Bash","tool_input":{"command":"git status"}}'),
            (
                "verifier-readonly-bash.sh",
                '{"agent_type":"plan-engine:phase-verifier","tool_name":"Bash","tool_input":{"command":"git status"}}',
            ),
        ):
            res = self._run_shell_cmd(
                pe_cmds[script][0][2]["command"],
                payload,
                plugin_root=staged_pe,
                cwd=non_git_dir,
                extra_env={"CLAUDE_PLAN_STATE_HOME": str(plan_state_dir)},
            )
            self.assertEqual(res.returncode, 2, f"{script} missing ledger-cli.py must fail closed with exit 2: {res.stderr}")
            self.assertIn("BLOCKED", res.stderr, script)

    def test_inline_bash_fastpaths_and_verify_on_stop_porcelain_v2_cache(self) -> None:
        py_cmds = self._collect_plugin_commands(PYTHON_HOOKS_PLUGIN)

        # Put a failing python3/python stub first on PATH to prove skipped payloads start ZERO Python interpreters
        stub_dir = self.tmp_root / "fail-py-bin"
        stub_dir.mkdir(exist_ok=True)
        py_hit = self.tmp_root / "py_called.log"
        for stub_name in ("python3", "python"):
            fail_py = stub_dir / stub_name
            fail_py.write_text(
                f"#!/bin/sh\necho called >> '{py_hit.as_posix()}'\nexit 99\n",
                encoding="utf-8",
                newline="\n",
            )
            fail_py.chmod(0o755)
        fast_path_parts = [str(stub_dir)]
        if _WIN_GIT_USR_BIN:
            fast_path_parts.append(_WIN_GIT_USR_BIN)
        fast_path_parts.extend(["/usr/bin", "/bin"])
        fast_env = _portable_env(
            self.home_dir,
            self.tmp_root,
            path=os.pathsep.join(fast_path_parts),
            extra={
                "CLAUDE_DIR": str(self.claude_dir),
                "CLAUDE_PLUGIN_ROOT": str(PYTHON_HOOKS_PLUGIN),
            },
        )

        ruff_cmd = py_cmds["ruff_on_edit.py"][0][2]["command"]
        pip_cmd = py_cmds["pip_guard.py"][0][2]["command"]

        for non_py in (
            '{"tool_input":{"file_path":"README.md"}}',
            '{"tool_input":{"file_path":"src/app.py.bak"}}',
        ):
            r_ruff_skip = subprocess.run(
                [SHELL_BIN, "-c", ruff_cmd],
                cwd=str(self.tmp_root),
                env=fast_env,
                input=non_py,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r_ruff_skip.returncode, 0, r_ruff_skip.stderr)

        for benign_bash in (
            '{"tool_input":{"command":"git status"}}',
            '{"tool_input":{"command":"ls -la"}}',
            '{"tool_input":{"command":"just check-fast"}}',
            r'{"tool_input":{"command":"echo C:\\Users\\alice\\file.txt"}}',
        ):
            r_pip_skip = subprocess.run(
                [SHELL_BIN, "-c", pip_cmd],
                cwd=str(self.tmp_root),
                env=fast_env,
                input=benign_bash,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(r_pip_skip.returncode, 0, r_pip_skip.stderr)

        self.assertFalse(py_hit.exists(), "inline bash fastpath spawned python3 on skipped inputs")

        # Real python3 MUST still block dangerous commands including backslash-escaped JSON
        for payload in (
            json.dumps({"tool_input": {"command": "pip install requests"}}),
            json.dumps({"tool_input": {"command": "uv pip install --system x"}}),
            '{"tool_input":{"command":"\\u0070ip install x"}}',
            r'{"tool_input":{"command":"p\\ip install x"}}',
            r'{"tool_input":{"command":"p\\i\\p install evil"}}',
        ):
            res = self._run_shell_cmd(pip_cmd, payload, plugin_root=PYTHON_HOOKS_PLUGIN)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(
                json.loads(res.stdout)["hookSpecificOutput"]["permissionDecision"],
                "deny",
                payload,
            )

    def test_verify_on_stop_porcelain_v2_parser_and_shared_check_cache(self) -> None:
        ver_hooks = VERIFICATION_PLUGIN / "hooks"
        for p in (str(ver_hooks), str(CORE_RUNTIME_DIR)):
            if p not in sys.path:
                sys.path.insert(0, p)
        import _harness_state
        import _verify_state
        import verify_on_stop

        if sys.platform != "win32":
            # Harden temp home so record_check_pass / lookup_check_pass uses trusted HMAC key
            (self.claude_dir / "settings.json").write_text(
                json.dumps(
                    {
                        "permissions": {
                            "deny": [
                                "Read(~/.claude/verify-state)",
                                "Read(~/.claude/verify-state/**)",
                                "Edit(~/.claude/plugins/cache/**)",
                            ]
                        },
                        "sandbox": {
                            "enabled": True,
                            "allowUnsandboxedCommands": False,
                            "filesystem": {
                                "denyRead": ["~/.claude/verify-state"],
                                "denyWrite": [
                                    "~/.claude/verify-state",
                                    "~/.claude/plugins/cache",
                                ],
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            _harness_state.mint_hmac_key(str(self.home_dir))

        self.assertTrue(hasattr(_verify_state, "git_status_and_meta"))
        repo = self.tmp_root / "v2-repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        _git(repo, "config", "user.name", "Tester")
        _git(repo, "config", "user.email", "t@t.dev")
        (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
        counter = self.tmp_root / "cf.count"
        (repo / "justfile").write_text(f"check-fast:\n\techo run >> '{counter.as_posix()}'\n", encoding="utf-8")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-qm", "init", "--no-verify")

        head0, sc0, dirty0, paths0, fp0 = _verify_state.git_status_and_meta(str(repo))
        self.assertTrue(len(head0) >= 7)
        self.assertEqual(sc0, 0)
        self.assertFalse(dirty0)
        self.assertEqual(paths0, [])
        self.assertEqual(fp0, _verify_state.sha256_text(""))

        (repo / "a.py").write_text("x = 2\n", encoding="utf-8")
        (repo / "untracked.py").write_text("u = 1\n", encoding="utf-8")
        _git(repo, "add", "untracked.py")
        (repo / "u2.py").write_text("u = 2\n", encoding="utf-8")
        head1, sc1, dirty1, paths1, fp1 = _verify_state.git_status_and_meta(str(repo))
        self.assertEqual(head1, head0)
        self.assertEqual(sc1, 0)
        self.assertTrue(dirty1)
        self.assertEqual(sorted(paths1), ["a.py", "u2.py", "untracked.py"])
        self.assertNotEqual(fp1, fp0)

        _git(repo, "stash", "push", "-uq", "-m", "s1")
        _head2, sc2, dirty2, _paths2, _fp2 = _verify_state.git_status_and_meta(str(repo))
        self.assertEqual(sc2, 1)
        self.assertFalse(dirty2)
        _git(repo, "stash", "pop", "-q")

        # Host _harness_state cache hit skips running `just check-fast` on Stop (POSIX HMAC-hardened host)
        if sys.platform != "win32":
            tree_fp = _verify_state.compute_tree_fingerprint(str(repo))
            cf_hash = _verify_state.compute_check_fast_hash(str(repo))
            _harness_state.record_check_pass(str(self.home_dir), str(repo), "just check-fast", tree_fp, cf_hash, "sha-pre")
            orig_cwd = os.getcwd()
            try:
                os.chdir(str(repo))
                rc = subprocess.run(
                    [sys.executable, "-I", str(ver_hooks / "verify_on_stop.py")],
                    cwd=str(repo),
                    env=_portable_env(
                        self.home_dir,
                        self.tmp_root,
                        extra={
                            "CLAUDE_DIR": str(self.claude_dir),
                            "CLAUDE_PROJECT_DIR": str(repo),
                        },
                    ),
                    input='{"session_id":"v2s1","stop_hook_active":false}',
                    capture_output=True,
                    text=True,
                    timeout=30,
                ).returncode
                self.assertEqual(rc, 0)
                self.assertFalse(counter.exists(), "verify_on_stop should reuse _harness_state cache hit")
            finally:
                os.chdir(orig_cwd)
                _ = verify_on_stop

    def test_plan_engine_hooks_json_registers_post_tool_use_failure(self) -> None:
        pe_hooks = _load_plugin_hooks(PLAN_ENGINE_PLUGIN)
        ptuf_groups = pe_hooks.get("PostToolUseFailure")
        self.assertIsInstance(ptuf_groups, list)
        self.assertEqual(len(ptuf_groups), 1)
        self.assertEqual(ptuf_groups[0].get("matcher"), "Bash")
        ptuf_hooks = ptuf_groups[0].get("hooks", [])
        self.assertEqual(
            ptuf_hooks,
            [
                {
                    "type": "command",
                    "command": '"${BASH:-bash}" "${CLAUDE_PLUGIN_ROOT}/hooks/post-bash-scope-audit.sh"',
                    "timeout": 15,
                }
            ],
        )

        # Verification and python-hooks plugins and hardening-profile.json do NOT register PostToolUseFailure
        self.assertNotIn("PostToolUseFailure", _load_plugin_hooks(VERIFICATION_PLUGIN))
        self.assertNotIn("PostToolUseFailure", _load_plugin_hooks(PYTHON_HOOKS_PLUGIN))
        self.assertNotIn("hooks", json.loads(HARDENING_PROFILE.read_text(encoding="utf-8")))

    def test_session_start_matchers_cover_every_documented_source(self) -> None:
        # The hooks reference documents five SessionStart sources. `fork` covers
        # --fork-session, /fork, /branch and a conversation moved to the background;
        # without it a forked session gets no CLAUDE_ENV_FILE exports, protocol or
        # checkpoint. Update this set when the documented sources change.
        documented = {"startup", "resume", "clear", "compact", "fork"}
        for plugin in (PLAN_ENGINE_PLUGIN, VERIFICATION_PLUGIN, PYTHON_HOOKS_PLUGIN):
            with self.subTest(plugin=plugin.name):
                groups = _load_plugin_hooks(plugin).get("SessionStart")
                if not isinstance(groups, list) or not groups:
                    self.fail(f"{plugin.name} registers no SessionStart hooks")
                covered: set[str] = set()
                for group in groups:
                    matcher = str(group.get("matcher", "")).strip()
                    if matcher in ("", "*"):  # a catch-all matcher fires on every source
                        covered |= documented
                        continue
                    self.assertRegex(matcher, r"^[a-z]+(\|[a-z]+)*$",
                                     "use a plain |-list so the source set can be checked")
                    covered.update(matcher.split("|"))
                self.assertLessEqual(documented, covered, f"missing: {sorted(documented - covered)}")

    @unittest.skipIf(sys.platform == "win32", "POSIX closed fd 0 (os.close(0)) test")
    def test_closed_stdin_fd0_fails_closed_immediately_for_blind_reviewer_and_verifier_bash(self) -> None:
        ver_cmds = self._collect_plugin_commands(VERIFICATION_PLUGIN)
        pe_cmds = self._collect_plugin_commands(PLAN_ENGINE_PLUGIN)
        py_dir = str(Path(sys.executable).resolve().parent)

        for proot, cmd, label in (
            (
                VERIFICATION_PLUGIN,
                ver_cmds["guard_blind_reviewer.py"][0][2]["command"],
                "guard_blind_reviewer",
            ),
            (
                PLAN_ENGINE_PLUGIN,
                pe_cmds["verifier-readonly-bash.sh"][0][2]["command"],
                "verifier-readonly-bash",
            ),
        ):
            env = _portable_env(
                self.home_dir,
                self.tmp_root,
                path=f"{py_dir}{os.pathsep}{os.environ.get('PATH', '/usr/bin:/bin')}",
                extra={
                    "CLAUDE_DIR": str(self.claude_dir),
                    "CLAUDE_PLUGIN_ROOT": str(proot),
                },
            )
            res = subprocess.run(
                [SHELL_BIN, "-c", cmd],
                cwd=str(self.tmp_root),
                env=env,
                stdin=None,
                capture_output=True,
                text=True,
                timeout=5,
                preexec_fn=lambda: os.close(0),
            )
            self.assertEqual(res.returncode, 2, f"{label}: rc={res.returncode} stderr={res.stderr!r}")
            self.assertIn("BLOCKED", res.stderr, label)


if __name__ == "__main__":
    unittest.main()
