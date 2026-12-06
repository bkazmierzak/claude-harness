"""Hermetic unit tests for Tier-1 verification kit (plugins/verification/kit/) Windows support."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"
if str(CORE_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(CORE_RUNTIME_DIR))
import _harness_platform  # noqa: E402

KIT_DIR = REPO_ROOT / "plugins" / "verification" / "kit"
JUSTFILE_TMPL = KIT_DIR / "justfile.template"
KIT_INSTALL_SH = KIT_DIR / "install.sh"
BLIND_REVIEW_SH = KIT_DIR / "scripts" / "blind-diff-review.sh"
VERIFY_SELFTEST_SH = KIT_DIR / "verify-selftest.sh"
SHELL_BIN = _harness_platform.resolve_git_bash() or shutil.which("bash") or "bash"
_WIN_GIT_USR_BIN = str(Path(SHELL_BIN).parent) if sys.platform == "win32" else ""


def _make_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8", newline="\n")
    path.chmod(0o755)


def _init_git_repo(repo: Path, global_gitconfig: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_GLOBAL": str(global_gitconfig),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CEILING_DIRECTORIES": str(repo.parent),
        "LC_ALL": "C",
        "LANG": "C",
    }
    for args in (
        ["init", "-q"],
        ["config", "user.name", "Tester"],
        ["config", "user.email", "tester@example.com"],
    ):
        subprocess.run(
            ["git", *args],
            cwd=str(repo),
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )


def _git_commit_all(repo: Path, msg: str, global_gitconfig: Path) -> None:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_GLOBAL": str(global_gitconfig),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CEILING_DIRECTORIES": str(repo.parent),
        "LC_ALL": "C",
        "LANG": "C",
    }
    subprocess.run(["git", "add", "-A"], cwd=str(repo), env=env, check=True, timeout=30)
    subprocess.run(
        ["git", "commit", "-qm", msg, "--no-verify"],
        cwd=str(repo),
        env=env,
        capture_output=True,
        text=True,
        check=True,
        timeout=30,
    )


def _find_tool(name: str) -> str | None:
    if name == "bash":
        return SHELL_BIN
    return shutil.which(name) or (shutil.which(name, path=_WIN_GIT_USR_BIN) if _WIN_GIT_USR_BIN else None)


def _link_or_shim(dst_dir: Path, names: tuple[str, ...]) -> None:
    """Expose selected real tools into an isolated bin dir without leaking unrelated PATH binaries."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for name in names:
        found = _find_tool(name)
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


class TestJustfileTemplateWindowsShell(unittest.TestCase):
    def test_windows_shell_defined_right_after_set_shell(self) -> None:
        text = JUSTFILE_TMPL.read_text(encoding="utf-8")
        lines = text.splitlines()
        shell_line = 'set shell := ["bash", "-euo", "pipefail", "-c"]'
        win_shell_line = 'set windows-shell := ["bash", "-euo", "pipefail", "-c"]'
        self.assertIn(shell_line, lines)
        idx = lines.index(shell_line)
        self.assertLess(idx + 1, len(lines))
        self.assertEqual(lines[idx + 1], win_shell_line)

        if shutil.which("just") is not None:
            res = subprocess.run(
                ["just", "--justfile", str(JUSTFILE_TMPL), "--summary"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            recipes = res.stdout.replace("\r", "").split()
            self.assertIn("check-fast", recipes)
            self.assertIn("selftest", recipes)


class TestKitInstallShWindows(unittest.TestCase):
    def test_kit_install_handles_crlf_uv_lock_gitignore_and_just_summary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            empty_gc = tmp / "gitconfig"
            empty_gc.write_text("", encoding="utf-8")
            repo = tmp / "repo"
            _init_git_repo(repo, empty_gc)

            (repo / "pyproject.toml").write_text(
                '[project]\nname = "demo"\nversion = "0.1.0"\n',
                encoding="utf-8",
                newline="\n",
            )
            (repo / "uv.lock").write_bytes(
                b"version = 1\r\n\r\n"
                b'[[package]]\r\nname = "pytest"\r\n\r\n'
                b'[[package]]\r\nname = "ruff"\r\n\r\n'
                b'[[package]]\r\nname = "basedpyright"\r\n'
            )
            (repo / ".gitignore").write_bytes(b".verify-tmp/\r\n.env\r\n")

            uv_log = tmp / "uv.log"
            stub_bin = tmp / "stub-bin"
            _make_executable(
                stub_bin / "uv",
                f"""#!/usr/bin/env bash
printf '%s\\n' "$*" >> "{uv_log.as_posix()}"
if [ "${{1:-}}" = "add" ]; then
  echo "ERROR: uv add should not be called when deps exist in uv.lock" >&2
  exit 91
fi
exit 0
""",
            )
            _make_executable(
                stub_bin / "just",
                """#!/usr/bin/env bash
if [ "${1:-}" = "--summary" ]; then
  printf 'default setup check-fast\\r\\n'
  exit 0
fi
exit 0
""",
            )
            _make_executable(stub_bin / "ast-grep", "#!/usr/bin/env bash\nexit 0\n")
            _make_executable(stub_bin / "lefthook", "#!/usr/bin/env bash\nexit 0\n")
            if shutil.which("jq") is None:
                _make_executable(stub_bin / "jq", "#!/usr/bin/env bash\nexit 0\n")

            home = tmp / "home"
            home.mkdir()
            path_parts = [str(stub_bin)]
            if _WIN_GIT_USR_BIN:
                path_parts.append(_WIN_GIT_USR_BIN)
            path_parts.append(os.environ.get("PATH", "/usr/bin:/bin"))
            env = {
                "PATH": os.pathsep.join(path_parts),
                "HOME": str(home),
                "USERPROFILE": str(home),
                "TMPDIR": str(tmp),
                "GIT_CONFIG_GLOBAL": str(empty_gc),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CEILING_DIRECTORIES": str(tmp),
                "LC_ALL": "C",
                "LANG": "C",
            }
            res = subprocess.run(
                [SHELL_BIN, str(KIT_INSTALL_SH)],
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            if uv_log.exists():
                self.assertNotIn("add", uv_log.read_text(encoding="utf-8"))

            gi_lines = [
                ln.rstrip("\r") for ln in (repo / ".gitignore").read_text(encoding="utf-8").splitlines()
            ]
            self.assertEqual(gi_lines.count(".verify-tmp/"), 1, f"Duplicate .verify-tmp/ in {gi_lines}")
            self.assertEqual(gi_lines.count(".env"), 1, f"Duplicate .env in {gi_lines}")
            for expected in (".env.*", "!.env.example", ".claude/settings.local.json"):
                self.assertIn(expected, gi_lines)

            self.assertNotIn("justfile has no check-fast recipe", res.stdout + res.stderr)

    def test_kit_install_prints_winget_scoop_hint_on_windows_missing_tool(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            empty_gc = tmp / "gitconfig"
            empty_gc.write_text("", encoding="utf-8")
            repo = tmp / "repo"
            _init_git_repo(repo, empty_gc)
            (repo / "pyproject.toml").write_text('[project]\nname = "demo"\n', encoding="utf-8")
            (repo / "uv.lock").write_text("version = 1\n", encoding="utf-8")

            tool_bin = tmp / "tool-bin"
            _link_or_shim(tool_bin, ("bash", "sh", "git", "dirname", "mkdir", "printf", "cat", "tr", "grep", "sed", "rm", "cp", "chmod"))
            _make_executable(tool_bin / "uname", "#!/bin/sh\necho MINGW64_NT-10.0\n")
            _make_executable(tool_bin / "uv", "#!/bin/sh\nexit 0\n")
            # Intentionally omit 'just' so missing-tool die() triggers

            res = subprocess.run(
                [SHELL_BIN, str(KIT_INSTALL_SH)],
                cwd=str(repo),
                env={
                    "PATH": str(tool_bin),
                    "HOME": str(tmp),
                    "USERPROFILE": str(tmp),
                    "GIT_CONFIG_GLOBAL": str(empty_gc),
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CEILING_DIRECTORIES": str(tmp),
                },
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("winget", res.stderr)
            self.assertIn("scoop", res.stderr)


class TestBlindDiffReviewShWindows(unittest.TestCase):
    def _setup_repo_with_staged_diff(self, tmp: Path) -> tuple[Path, Path]:
        empty_gc = tmp / "gitconfig"
        empty_gc.write_text("", encoding="utf-8")
        repo = tmp / "repo"
        _init_git_repo(repo, empty_gc)
        (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
        _git_commit_all(repo, "init", empty_gc)
        (repo / "app.py").write_text("x = 2\n", encoding="utf-8")
        subprocess.run(
            ["git", "add", "app.py"],
            cwd=str(repo),
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "GIT_CONFIG_GLOBAL": str(empty_gc),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CEILING_DIRECTORIES": str(tmp),
            },
            check=True,
            timeout=30,
        )
        return repo, empty_gc

    def test_skips_system32_timeout_falls_back_to_perl_and_isolates_userprofile(self) -> None:
        if _find_tool("perl") is None or _find_tool("jq") is None:
            self.skipTest("perl and jq required for blind-diff-review.sh test")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, empty_gc = self._setup_repo_with_staged_diff(tmp)

            sys32 = tmp / "Windows" / "System32"
            sys32_marker = tmp / "sys32-timeout-called"
            _make_executable(
                sys32 / "timeout",
                f"""#!/bin/sh
echo "called $*" > "{sys32_marker.as_posix()}"
echo "ERROR: Invalid syntax." >&2
exit 99
""",
            )

            clean_bin = tmp / "clean-bin"
            _link_or_shim(
                clean_bin,
                (
                    "bash",
                    "sh",
                    "git",
                    "jq",
                    "perl",
                    "cat",
                    "mktemp",
                    "tr",
                    "grep",
                    "sed",
                    "mkdir",
                    "rm",
                    "cp",
                    "date",
                    "ln",
                ),
            )

            outer_home = tmp / "outer-home"
            (outer_home / ".claude").mkdir(parents=True)
            (outer_home / ".claude" / ".credentials.json").write_text('{"token":"x"}\n', encoding="utf-8")

            retry_env_log = tmp / "retry-env.json"
            mock_claude = tmp / "mock-claude"
            _make_executable(
                mock_claude,
                f"""#!{Path(sys.executable).as_posix()}
import json, os, sys

args = sys.argv[1:]
if "--bare" in args:
    print(json.dumps({{"is_error": True, "result": "not logged in"}}))
    sys.exit(1)

with open({str(retry_env_log)!r}, "w", encoding="utf-8") as fh:
    json.dump({{"HOME": os.environ.get("HOME"), "USERPROFILE": os.environ.get("USERPROFILE")}}, fh)
print(json.dumps({{"is_error": False, "result": "NO_FINDINGS\\n", "permission_denials": []}}))
sys.exit(0)
""",
            )

            env = {
                "PATH": f"{sys32}{os.pathsep}{clean_bin}",
                "HOME": str(outer_home),
                "USERPROFILE": str(outer_home),
                "TMPDIR": str(tmp),
                "REVIEW_CLAUDE_BIN": mock_claude.as_posix(),
                "GIT_CONFIG_GLOBAL": str(empty_gc),
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CEILING_DIRECTORIES": str(tmp),
                "LC_ALL": "C",
                "LANG": "C",
            }
            res = subprocess.run(
                [SHELL_BIN, str(BLIND_REVIEW_SH), "--staged", "--reviewer", "claude"],
                cwd=str(repo),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertFalse(sys32_marker.exists(), "System32/timeout stub must be skipped")
            self.assertIn("REVIEW_STATUS: no_findings", res.stdout)
            self.assertTrue(retry_env_log.is_file(), "Auth retry was not executed")
            retry_env = json.loads(retry_env_log.read_text(encoding="utf-8"))
            self.assertIsNotNone(retry_env["HOME"])
            self.assertEqual(
                _harness_platform.path_key_str(retry_env["USERPROFILE"]),
                _harness_platform.path_key_str(retry_env["HOME"]),
            )
            self.assertNotEqual(
                _harness_platform.path_key_str(retry_env["USERPROFILE"]),
                _harness_platform.path_key_str(str(outer_home)),
            )

    def test_prefers_gnu_timeout_after_system32_stub(self) -> None:
        if _find_tool("jq") is None:
            self.skipTest("jq required for blind-diff-review.sh test")
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, empty_gc = self._setup_repo_with_staged_diff(tmp)

            sys32 = tmp / "System32"
            sys32_marker = tmp / "sys32-timeout-called"
            _make_executable(
                sys32 / "timeout",
                f'#!/bin/sh\ntouch "{sys32_marker.as_posix()}"\nexit 99\n',
            )

            gnu_bin = tmp / "gnu-bin"
            gnu_marker = tmp / "gnu-timeout-called"
            _make_executable(
                gnu_bin / "timeout",
                f"""#!/bin/sh
if [ "${{1:-}}" = "--version" ]; then
  echo "timeout (GNU coreutils) 9.4"
  exit 0
fi
printf '%s\\n' "$*" > "{gnu_marker.as_posix()}"
shift
exec "$@"
""",
            )

            clean_bin = tmp / "clean-bin"
            _link_or_shim(
                clean_bin,
                ("bash", "sh", "git", "jq", "cat", "mktemp", "tr", "grep", "sed", "mkdir", "rm", "cp", "date", "ln"),
            )

            mock_claude = tmp / "mock-claude"
            _make_executable(
                mock_claude,
                f"""#!{Path(sys.executable).as_posix()}
import json, sys
print(json.dumps({{"is_error": False, "result": "NO_FINDINGS\\n", "permission_denials": []}}))
sys.exit(0)
""",
            )

            res = subprocess.run(
                [SHELL_BIN, str(BLIND_REVIEW_SH), "--staged", "--reviewer", "claude"],
                cwd=str(repo),
                env={
                    "PATH": f"{sys32}{os.pathsep}{gnu_bin}{os.pathsep}{clean_bin}",
                    "HOME": str(tmp),
                    "USERPROFILE": str(tmp),
                    "TMPDIR": str(tmp),
                    "ANTHROPIC_API_KEY": "sk-test-123",
                    "REVIEW_CLAUDE_BIN": mock_claude.as_posix(),
                    "GIT_CONFIG_GLOBAL": str(empty_gc),
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CEILING_DIRECTORIES": str(tmp),
                },
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertFalse(sys32_marker.exists())
            self.assertTrue(gnu_marker.is_file(), "GNU timeout after System32 should be selected")


class TestVerifySelftestShWindows(unittest.TestCase):
    def _setup_selftest_repo(self, tmp: Path) -> tuple[Path, Path]:
        empty_gc = tmp / "gitconfig"
        empty_gc.write_text("", encoding="utf-8")
        repo = tmp / "repo"
        _init_git_repo(repo, empty_gc)
        (repo / "sgconfig.yml").write_text("ruleDirs:\n  - rules\n", encoding="utf-8")
        return repo, empty_gc

    def test_skips_windowsapps_resolves_python_and_normalizes_ver_install(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, empty_gc = self._setup_selftest_repo(tmp)

            claude_dir = tmp / "claude"
            ver_dir = claude_dir / "plugins" / "cache" / "claude-harness" / "verification" / "0.3.0"
            (ver_dir / "hooks").mkdir(parents=True)
            selftest_log = tmp / "selftest-args.log"
            _make_executable(
                ver_dir / "selftest.sh",
                f"""#!/usr/bin/env bash
printf '%s|%s\\n' "$1" "$2" > "{selftest_log.as_posix()}"
echo "selftest: 1/1 passed"
exit 0
""",
            )
            (claude_dir / "plugins" / "installed_plugins.json").parent.mkdir(parents=True, exist_ok=True)
            (claude_dir / "plugins" / "installed_plugins.json").write_text(
                json.dumps({"plugins": {"verification@claude-harness": [{"installPath": str(ver_dir)}]}}),
                encoding="utf-8",
            )

            winapps = tmp / "Microsoft" / "WindowsApps"
            winapps_marker = tmp / "winapps-called"
            _make_executable(
                winapps / "python3",
                f'#!/bin/sh\ntouch "{winapps_marker.as_posix()}"\nexit 9009\n',
            )

            py_bin = tmp / "py-bin"
            _make_executable(py_bin / "python", f'#!/bin/sh\nexec "{Path(sys.executable).as_posix()}" "$@"\n')
            _make_executable(
                py_bin / "ast-grep",
                """#!/usr/bin/env bash
for a in "$@"; do
  case "$a" in
    *bad.py)
      if printf '%s\\n' "$*" | grep -q -- '--json'; then
        printf '[{"ruleId":"no-trivial-true-assert-py"},{"ruleId":"no-eq-always-true-py"},{"ruleId":"no-test-env-sniffing-py"},{"ruleId":"no-bare-except-py"},{"ruleId":"no-skipped-tests-py"}]\\n'
      fi
      exit 1
      ;;
    --json=compact)
      printf '[]\\n'
      exit 0
      ;;
  esac
done
if printf '%s\\n' "$*" | grep -q -- '--json=compact'; then
  printf '[]\\n'
fi
exit 0
""",
            )
            # Simulate jq emitting Windows backslash path with trailing CR
            win_style_ver_dir = str(ver_dir).replace("/", "\\")
            _make_executable(
                py_bin / "jq",
                f"""#!/usr/bin/env bash
case "$*" in
  *installPath*)
    printf '%s\\r\\n' {shlex.quote(win_style_ver_dir)}
    ;;
  *ruleId*)
    printf '1\\r\\n'
    ;;
  *length*)
    printf '0\\r\\n'
    ;;
esac
exit 0
""",
            )

            tool_bin = tmp / "tool-bin"
            _link_or_shim(
                tool_bin,
                ("bash", "sh", "git", "cat", "mkdir", "rm", "grep", "dirname", "tr", "printf", "mktemp", "chmod", "touch"),
            )

            res = subprocess.run(
                [SHELL_BIN, str(VERIFY_SELFTEST_SH)],
                cwd=str(repo),
                env={
                    "PATH": f"{winapps}{os.pathsep}{py_bin}{os.pathsep}{tool_bin}",
                    "HOME": str(tmp),
                    "USERPROFILE": str(tmp),
                    "CLAUDE_DIR": str(claude_dir),
                    "TMPDIR": str(tmp),
                    "GIT_CONFIG_GLOBAL": str(empty_gc),
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CEILING_DIRECTORIES": str(tmp),
                },
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertFalse(winapps_marker.exists(), "WindowsApps/python3 stub must be skipped")
            self.assertTrue(selftest_log.is_file(), "verification plugin selftest.sh was not invoked")
            hooks_arg, py_arg = selftest_log.read_text(encoding="utf-8").strip().split("|", 1)
            self.assertEqual(
                _harness_platform.path_key_str(hooks_arg),
                _harness_platform.path_key_str(str(ver_dir / "hooks")),
            )
            self.assertEqual(
                _harness_platform.path_key_str(py_arg),
                _harness_platform.path_key_str(str(py_bin / "python")),
            )

    def test_falls_back_to_py_launcher_when_python3_and_python_absent(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, empty_gc = self._setup_selftest_repo(tmp)

            claude_dir = tmp / "claude"
            ver_dir = claude_dir / "plugins" / "cache" / "claude-harness" / "verification" / "0.3.0"
            (ver_dir / "hooks").mkdir(parents=True)
            selftest_log = tmp / "selftest-args.log"
            _make_executable(
                ver_dir / "selftest.sh",
                f"""#!/usr/bin/env bash
printf '%s|%s\\n' "$1" "$2" > "{selftest_log.as_posix()}"
echo "selftest: 1/1 passed"
exit 0
""",
            )
            (claude_dir / "plugins" / "installed_plugins.json").parent.mkdir(parents=True, exist_ok=True)
            (claude_dir / "plugins" / "installed_plugins.json").write_text(
                json.dumps({"plugins": {"verification@claude-harness": [{"installPath": str(ver_dir)}]}}),
                encoding="utf-8",
            )

            py_bin = tmp / "py-bin"
            _make_executable(
                py_bin / "py",
                f"""#!/bin/sh
if [ "${{1:-}}" = "-3" ]; then
  shift
  exec "{Path(sys.executable).as_posix()}" "$@"
fi
exit 99
""",
            )
            _make_executable(
                py_bin / "ast-grep",
                """#!/usr/bin/env bash
for a in "$@"; do
  case "$a" in
    *bad.py)
      exit 1
      ;;
  esac
done
if printf '%s\\n' "$*" | grep -q -- '--json=compact'; then
  printf '[]\\n'
fi
exit 0
""",
            )
            _make_executable(
                py_bin / "jq",
                f"""#!/usr/bin/env bash
case "$*" in
  *installPath*) printf '%s\\n' {shlex.quote(ver_dir.as_posix())} ;;
  *ruleId*) printf '1\\n' ;;
  *length*) printf '0\\n' ;;
esac
exit 0
""",
            )

            tool_bin = tmp / "tool-bin"
            _link_or_shim(
                tool_bin,
                ("bash", "sh", "git", "cat", "mkdir", "rm", "grep", "dirname", "tr", "printf", "mktemp", "chmod"),
            )

            # Isolate PATH so no system python3/python leaks in
            res = subprocess.run(
                [SHELL_BIN, str(VERIFY_SELFTEST_SH)],
                cwd=str(repo),
                env={
                    "PATH": f"{py_bin}{os.pathsep}{tool_bin}",
                    "HOME": str(tmp),
                    "USERPROFILE": str(tmp),
                    "CLAUDE_DIR": str(claude_dir),
                    "TMPDIR": str(tmp),
                    "GIT_CONFIG_GLOBAL": str(empty_gc),
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CEILING_DIRECTORIES": str(tmp),
                },
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertTrue(
                selftest_log.is_file(), "verification plugin selftest.sh was not invoked via py -3"
            )
            hooks_arg, py_arg = selftest_log.read_text(encoding="utf-8").strip().split("|", 1)
            self.assertEqual(
                _harness_platform.path_key_str(hooks_arg),
                _harness_platform.path_key_str(str(ver_dir / "hooks")),
            )
            self.assertEqual(
                _harness_platform.path_key_str(py_arg),
                _harness_platform.path_key_str(str(Path(sys.executable))),
            )

    def test_py_launcher_without_sys_executable_uses_single_token_wrapper_and_cleans_up(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo, empty_gc = self._setup_selftest_repo(tmp)

            claude_dir = tmp / "claude"
            ver_dir = claude_dir / "plugins" / "cache" / "claude-harness" / "verification" / "0.3.0"
            (ver_dir / "hooks").mkdir(parents=True)
            selftest_log = tmp / "selftest-args.log"
            # Mimic plugins/verification/selftest.sh L29-30 executing "$2" -c ...
            _make_executable(
                ver_dir / "selftest.sh",
                f"""#!/usr/bin/env bash
out=$("$2" -c 'import sys; print(sys.version_info[0])' 2>&1) || exit 1
printf '%s|%s|%s\\n' "$1" "$2" "$out" > "{selftest_log.as_posix()}"
echo "selftest: 1/1 passed"
exit 0
""",
            )
            (claude_dir / "plugins" / "installed_plugins.json").parent.mkdir(parents=True, exist_ok=True)
            (claude_dir / "plugins" / "installed_plugins.json").write_text(
                json.dumps({"plugins": {"verification@claude-harness": [{"installPath": str(ver_dir)}]}}),
                encoding="utf-8",
            )

            py_bin = tmp / "py-bin"
            # py stub passes -3 -c version check, but returns non-existent sys.executable
            _make_executable(
                py_bin / "py",
                f"""#!/bin/sh
if [ "${{1:-}}" = "-3" ]; then
  shift
  case "${{2:-}}" in
    *sys.executable*)
      echo "/nonexistent/python3.exe"
      exit 0
      ;;
  esac
  exec "{Path(sys.executable).as_posix()}" "$@"
fi
exit 99
""",
            )
            _make_executable(
                py_bin / "ast-grep",
                """#!/usr/bin/env bash
for a in "$@"; do
  case "$a" in
    *bad.py) exit 1 ;;
  esac
done
if printf '%s\\n' "$*" | grep -q -- '--json=compact'; then
  printf '[]\\n'
fi
exit 0
""",
            )
            _make_executable(
                py_bin / "jq",
                f"""#!/usr/bin/env bash
case "$*" in
  *installPath*) printf '%s\\n' {shlex.quote(ver_dir.as_posix())} ;;
  *ruleId*) printf '1\\n' ;;
  *length*) printf '0\\n' ;;
esac
exit 0
""",
            )

            tool_bin = tmp / "tool-bin"
            _link_or_shim(
                tool_bin,
                ("bash", "sh", "git", "cat", "mkdir", "rm", "grep", "dirname", "tr", "printf", "mktemp", "chmod"),
            )

            shim_dir = tmp / "shim-tmp"
            shim_dir.mkdir()
            res = subprocess.run(
                [SHELL_BIN, str(VERIFY_SELFTEST_SH)],
                cwd=str(repo),
                env={
                    "PATH": f"{py_bin}{os.pathsep}{tool_bin}",
                    "HOME": str(tmp),
                    "USERPROFILE": str(tmp),
                    "CLAUDE_DIR": str(claude_dir),
                    "TMPDIR": str(shim_dir),
                    "GIT_CONFIG_GLOBAL": str(empty_gc),
                    "GIT_CONFIG_NOSYSTEM": "1",
                    "GIT_CEILING_DIRECTORIES": str(tmp),
                },
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertTrue(selftest_log.is_file())
            hooks_arg, py_arg, py_out = selftest_log.read_text(encoding="utf-8").strip().split("|", 2)
            self.assertEqual(
                _harness_platform.path_key_str(hooks_arg),
                _harness_platform.path_key_str(str(ver_dir / "hooks")),
            )
            self.assertNotIn(" ", py_arg)
            self.assertEqual(py_out.strip(), "3")
            self.assertEqual(list(shim_dir.glob("verify-selftest-py.*")), [])


if __name__ == "__main__":
    unittest.main()
