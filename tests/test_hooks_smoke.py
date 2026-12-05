"""Smoke and contract tests for hook failure parity, clean-room ordering, blind review, and python3 -I."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
MERGE_PY = REPO_ROOT / "core" / "merge.py"
BLIND_REVIEWER_MD = REPO_ROOT / "modules" / "verification" / "agents" / "blind-reviewer.md"
PHASE_VERIFIER_MD = REPO_ROOT / "modules" / "plan-engine" / "payload" / "agents" / "phase-verifier.md"
BLIND_DIFF_REVIEW_SH = REPO_ROOT / "modules" / "verification-kit" / "scripts" / "blind-diff-review.sh"


def _parse_frontmatter_pretool_hooks(md_path: Path) -> list[dict[str, Any]]:
    """Parse hooks.PreToolUse entries from YAML frontmatter without external deps."""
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
    fm_lines = lines[1:end_idx]

    entries: list[dict[str, Any]] = []
    in_hooks = False
    in_pretool = False
    in_group_hooks = False
    cur: dict[str, Any] | None = None

    def _unquote(val: str) -> Any:
        val = val.strip()
        if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
            if val.startswith('"'):
                return json.loads(val)
            return val[1:-1]
        if val.isdigit():
            return int(val)
        return val

    for raw in fm_lines:
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        stripped = raw.strip()
        if indent == 0:
            in_hooks = stripped == "hooks:"
            in_pretool = False
            in_group_hooks = False
            continue
        if not in_hooks:
            continue
        if indent == 2:
            in_pretool = stripped == "PreToolUse:"
            in_group_hooks = False
            continue
        if not in_pretool:
            continue
        if indent == 6 and stripped == "hooks:":
            in_group_hooks = True
            continue
        if indent <= 6 and stripped.startswith("- "):
            in_group_hooks = False
            continue
        if not in_group_hooks:
            continue
        if stripped.startswith("- "):
            cur = {}
            entries.append(cur)
            rest = stripped[2:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                cur[k.strip()] = _unquote(v)
        elif cur is not None and ":" in stripped:
            k, v = stripped.split(":", 1)
            cur[k.strip()] = _unquote(v)
    return entries


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_GLOBAL": "/dev/null",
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
    def test_agent_frontmatter_fail_closed_parity(self) -> None:
        br_hooks = _parse_frontmatter_pretool_hooks(BLIND_REVIEWER_MD)
        self.assertEqual(len(br_hooks), 1, br_hooks)
        self.assertEqual(br_hooks[0].get("timeout"), 15)
        self.assertEqual(br_hooks[0].get("onFailure"), "block")
        self.assertIn("python3 -I", str(br_hooks[0].get("command")))
        self.assertIn("guard_blind_reviewer.py", str(br_hooks[0].get("command")))

        pv_hooks = _parse_frontmatter_pretool_hooks(PHASE_VERIFIER_MD)
        self.assertEqual(len(pv_hooks), 1, pv_hooks)
        self.assertEqual(pv_hooks[0].get("timeout"), 15)
        self.assertEqual(pv_hooks[0].get("onFailure"), "block")
        self.assertIn("verifier-readonly-bash.sh", str(pv_hooks[0].get("command")))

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
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home_dir),
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CEILING_DIRECTORIES": str(self.tmp_root),
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if extra:
            env.update(extra)
        return env

    def test_codex_runs_in_isolated_empty_work_cwd_with_readonly_sandbox(self) -> None:
        log_path = self.tmp_root / "codex_call.json"
        stub = self.tmp_root / "codex-stub"
        stub.write_text(
            f"""#!{sys.executable}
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
        )
        stub.chmod(0o755)

        res = subprocess.run(
            ["bash", str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "codex"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CODEX_BIN": str(stub)}),
            capture_output=True,
            text=True,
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
            f"""#!{sys.executable}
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
        )
        stub.chmod(0o755)

        res = subprocess.run(
            ["bash", str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "claude"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CLAUDE_BIN": str(stub)}),
            capture_output=True,
            text=True,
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
            f"""#!{sys.executable}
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
        )
        stub.chmod(0o755)

        res = subprocess.run(
            ["bash", str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "claude"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CLAUDE_BIN": str(stub)}),
            capture_output=True,
            text=True,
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
            f"""#!{sys.executable}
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
        )
        stub.chmod(0o755)

        res = subprocess.run(
            ["bash", str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "claude"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CLAUDE_BIN": str(stub)}),
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines() if line]
        self.assertEqual(len(calls), 2, calls)
        self.assertNotIn("--bare", calls[1]["argv"])

        # With ANTHROPIC_API_KEY set, must NOT retry even on auth error
        log_path.unlink()
        res_key = subprocess.run(
            ["bash", str(BLIND_DIFF_REVIEW_SH), "--base", "main", "--reviewer", "claude"],
            cwd=str(self.repo),
            env=self._base_env({"REVIEW_CLAUDE_BIN": str(stub), "ANTHROPIC_API_KEY": "sk-ant-test"}),
            capture_output=True,
            text=True,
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
        self.poison_dir = self.tmp_root / "poison-pythonpath"
        self.poison_dir.mkdir(parents=True, exist_ok=True)
        for mod in ("_verify_state.py", "_harness_contain.py"):
            (self.poison_dir / mod).write_text(
                "raise RuntimeError('PYTHONPATH hijacked')\n", encoding="utf-8"
            )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _apply(self, claude_dir: Path) -> dict[str, Any]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(self.home_dir),
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        res = subprocess.run(
            [
                sys.executable,
                str(MERGE_PY),
                "apply",
                "--claude-dir",
                str(claude_dir),
                "--modules",
                "verification,verification-kit,plan-engine,python-hooks",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        return json.loads((claude_dir / "settings.json").read_text(encoding="utf-8"))

    def _run_shell_cmd(
        self,
        cmd: str,
        payload: str,
        *,
        cwd: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        py_dir = str(Path(sys.executable).resolve().parent)
        env = {
            "PATH": f"{py_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}",
            "HOME": str(self.home_dir),
            "TMPDIR": str(self.tmp_root),
            "PYTHONPATH": str(self.poison_dir),
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            ["bash", "-c", cmd],
            cwd=str(cwd or self.tmp_root),
            env=env,
            input=payload,
            capture_output=True,
            text=True,
            timeout=30,
        )

    def test_labels_isolated_execution_relocated_expansion_and_missing_file_fail_open(self) -> None:
        settings = self._apply(self.claude_dir)
        cmds_by_label: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        for event, groups in settings["hooks"].items():
            for g in groups:
                for h in g.get("hooks", []):
                    cmd = h["command"]
                    m = re.search(r"/\.claude/hooks/([^\"'\s]+)", cmd)
                    self.assertIsNotNone(m, cmd)
                    assert m is not None
                    cmds_by_label.setdefault(m.group(1), []).append((event, h))

        for fail_closed in ("guard_bash.py", "guard_files.py"):
            self.assertIn(fail_closed, cmds_by_label)
            for _ev, h in cmds_by_label[fail_closed]:
                self.assertEqual(h.get("onFailure"), "block")
                self.assertIn("python3 -I ", h["command"])

        fail_open_scripts = ("pip_guard.py", "ruff_on_edit.py", "verify_on_stop.py", "verify_session.py")
        for script in fail_open_scripts:
            self.assertIn(script, cmds_by_label)
            for _ev, h in cmds_by_label[script]:
                self.assertIn("[ ! -f ", h["command"])
                self.assertIn("python3 -I ", h["command"])

        # Present hooks run cleanly under python3 -I even with poisoned PYTHONPATH
        non_git_dir = self.tmp_root / "nongit"
        non_git_dir.mkdir()
        checks: list[tuple[str, str, int]] = [
            (cmds_by_label["pip_guard.py"][0][1]["command"], '{"tool_input":{"command":"ls"}}', 0),
            (
                cmds_by_label["ruff_on_edit.py"][0][1]["command"],
                json.dumps({"tool_input": {"file_path": str(non_git_dir / "x.py")}}),
                0,
            ),
            (cmds_by_label["guard_bash.py"][0][1]["command"], '{"tool_input":{"command":"git status"}}', 0),
            (cmds_by_label["guard_bash.py"][0][1]["command"], '{"tool_input":{"command":"git commit --no-verify"}}', 2),
            (cmds_by_label["guard_files.py"][0][1]["command"], '{"tool_input":{"file_path":"src/app.py"}}', 0),
            (cmds_by_label["guard_files.py"][0][1]["command"], '{"tool_input":{"file_path":".env"}}', 2),
            (cmds_by_label["verify_on_stop.py"][0][1]["command"], '{"stop_hook_active":false}', 0),
            (
                cmds_by_label["verify_session.py"][0][1]["command"],
                '{"hook_event_name":"SessionStart","session_id":"s1","source":"startup"}',
                0,
            ),
        ]
        for cmd, payload, want_rc in checks:
            res = self._run_shell_cmd(
                cmd, payload, cwd=non_git_dir, extra_env={"CLAUDE_PROJECT_DIR": str(non_git_dir)}
            )
            self.assertEqual(res.returncode, want_rc, f"cmd={cmd!r} stderr={res.stderr!r}")

        # Also test guard_blind_reviewer.py via blind-reviewer.md frontmatter command
        br_cmd = _parse_frontmatter_pretool_hooks(BLIND_REVIEWER_MD)[0]["command"]
        br_ok = self._run_shell_cmd(
            br_cmd, '{"tool_name":"Read","tool_input":{"file_path":"README.md"}}', cwd=non_git_dir
        )
        self.assertEqual(br_ok.returncode, 0, br_ok.stderr)
        br_blk = self._run_shell_cmd(
            br_cmd,
            '{"tool_name":"Read","tool_input":{"file_path":"~/.claude/plan-state/x"}}',
            cwd=non_git_dir,
        )
        self.assertEqual(br_blk.returncode, 2, br_blk.stderr)

        # Delete fail-open .py files and run exact settings.json commands -> exit 0
        for script in fail_open_scripts:
            (self.claude_dir / "hooks" / script).unlink()
            for _ev, h in cmds_by_label[script]:
                res = self._run_shell_cmd(h["command"], "{}")
                self.assertEqual(res.returncode, 0, f"missing {script} failed: {res.stderr}")

        # Verify custom relocated CLAUDE_DIR expands BOTH $HOME/.claude occurrences
        custom_dir = self.tmp_root / "custom-claude"
        custom_settings = self._apply(custom_dir)
        real_custom = os.path.realpath(custom_dir)
        for _ev, groups in custom_settings["hooks"].items():
            for g in groups:
                for h in g.get("hooks", []):
                    cmd = h["command"]
                    self.assertNotIn("$HOME/.claude", cmd)
                    if any(s in cmd for s in fail_open_scripts):
                        self.assertEqual(cmd.count(real_custom), 2, cmd)
                        script_name = next(s for s in fail_open_scripts if s in cmd)
                        (custom_dir / "hooks" / script_name).unlink(missing_ok=True)
                        res = self._run_shell_cmd(cmd, "{}")
                        self.assertEqual(res.returncode, 0, f"custom missing {script_name}: {res.stderr}")

    def test_inline_bash_fastpaths_and_verify_on_stop_porcelain_v2_cache(self) -> None:
        settings = self._apply(self.claude_dir)
        cmds: dict[str, str] = {}
        for _ev, groups in settings["hooks"].items():
            for g in groups:
                for h in g.get("hooks", []):
                    c = h["command"]
                    m = re.search(r"/\.claude/hooks/([^\"'\s]+)", c)
                    if m:
                        cmds[m.group(1)] = c

        # Put a failing python3 stub first on PATH to prove skipped payloads start ZERO Python interpreters
        stub_dir = self.tmp_root / "fail-py-bin"
        stub_dir.mkdir(exist_ok=True)
        py_hit = self.tmp_root / "py_called.log"
        fail_py = stub_dir / "python3"
        fail_py.write_text(
            f"#!/bin/sh\necho called >> '{py_hit}'\nexit 99\n",
            encoding="utf-8",
        )
        fail_py.chmod(0o755)
        fast_env = {
            "PATH": f"{stub_dir}:/usr/bin:/bin",
            "HOME": str(self.home_dir),
            "TMPDIR": str(self.tmp_root),
            "LC_ALL": "C",
            "LANG": "C",
        }

        for non_py in (
            '{"tool_input":{"file_path":"README.md"}}',
            '{"tool_input":{"file_path":"src/app.py.bak"}}',
        ):
            r_ruff_skip = subprocess.run(
                ["bash", "-c", cmds["ruff_on_edit.py"]],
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
        ):
            r_pip_skip = subprocess.run(
                ["bash", "-c", cmds["pip_guard.py"]],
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
        ):
            res = self._run_shell_cmd(cmds["pip_guard.py"], payload)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(
                json.loads(res.stdout)["hookSpecificOutput"]["permissionDecision"],
                "deny",
                payload,
            )

    def test_verify_on_stop_porcelain_v2_parser_and_shared_check_cache(self) -> None:
        ver_hooks = REPO_ROOT / "modules" / "verification" / "hooks"
        runtime_hooks = REPO_ROOT / "core" / "runtime" / "hooks"
        for p in (str(ver_hooks), str(runtime_hooks)):
            if p not in sys.path:
                sys.path.insert(0, p)
        import _harness_state
        import _verify_state
        import verify_on_stop

        self.assertTrue(hasattr(_verify_state, "git_status_and_meta"))
        repo = self.tmp_root / "v2-repo"
        repo.mkdir()
        _git(repo, "init", "-q")
        _git(repo, "config", "user.name", "Tester")
        _git(repo, "config", "user.email", "t@t.dev")
        (repo / "a.py").write_text("x = 1\n", encoding="utf-8")
        counter = self.tmp_root / "cf.count"
        (repo / "justfile").write_text(f"check-fast:\n\techo run >> '{counter}'\n", encoding="utf-8")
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

        # Host _harness_state cache hit skips running `just check-fast` on Stop
        tree_fp = _verify_state.compute_tree_fingerprint(str(repo))
        cf_hash = _verify_state.compute_check_fast_hash(str(repo))
        _harness_state.record_check_pass(str(self.home_dir), str(repo), "just check-fast", tree_fp, cf_hash, "sha-pre")
        orig_cwd = os.getcwd()
        try:
            os.chdir(str(repo))
            rc = subprocess.run(
                [sys.executable, "-I", str(ver_hooks / "verify_on_stop.py")],
                cwd=str(repo),
                env={
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": str(self.home_dir),
                    "TMPDIR": str(self.tmp_root),
                    "CLAUDE_PROJECT_DIR": str(repo),
                    "LC_ALL": "C",
                    "LANG": "C",
                },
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

    def test_merge_registers_post_tool_use_failure_only_when_plan_engine_enabled(self) -> None:
        settings_with = self._apply(self.claude_dir)
        ptuf_groups = settings_with["hooks"].get("PostToolUseFailure")
        self.assertIsInstance(ptuf_groups, list)
        self.assertEqual(len(ptuf_groups), 1)
        self.assertEqual(ptuf_groups[0].get("matcher"), "Bash")
        ptuf_hooks = ptuf_groups[0].get("hooks", [])
        self.assertEqual(
            ptuf_hooks,
            [
                {
                    "type": "command",
                    "command": 'bash "$HOME/.claude/hooks/post-bash-scope-audit.sh"',
                    "timeout": 15,
                }
            ],
        )

        # When plan-engine is NOT enabled, PostToolUseFailure must be omitted.
        no_pe_dir = self.tmp_root / "no-pe-home" / ".claude"
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(no_pe_dir.parent),
            "LC_ALL": "C",
            "LANG": "C",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        res = subprocess.run(
            [
                sys.executable,
                str(MERGE_PY),
                "apply",
                "--claude-dir",
                str(no_pe_dir),
                "--modules",
                "verification,verification-kit,python-hooks",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        settings_without = json.loads((no_pe_dir / "settings.json").read_text(encoding="utf-8"))
        self.assertNotIn("PostToolUseFailure", settings_without["hooks"])


if __name__ == "__main__":
    unittest.main()
