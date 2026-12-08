import contextlib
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
PLUGIN_ROOT = REPO_ROOT / "plugins" / "python-hooks"
HOOKS_DIR = PLUGIN_ROOT / "hooks"
for _p in (HOOKS_DIR, CORE_RUNTIME_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import _harness_platform  # noqa: E402
import pip_guard  # noqa: E402
import ruff_on_edit  # noqa: E402

SHELL_BIN = _harness_platform.resolve_git_bash() or shutil.which("bash") or shutil.which("sh") or "/bin/sh"
_WIN_GIT_USR_BIN = str(Path(SHELL_BIN).parent) if sys.platform == "win32" else ""


def _run_pip_guard_main(raw_stdin: str, env_overrides=None):
    env = {"VIRTUAL_ENV": "", "CONDA_DEFAULT_ENV": ""}
    if env_overrides:
        env.update(env_overrides)
    buf = io.StringIO()
    with mock.patch.dict(os.environ, env, clear=False):
        with mock.patch.object(sys, "stdin", io.StringIO(raw_stdin)):
            with contextlib.redirect_stdout(buf):
                pip_guard.main()
    return buf.getvalue().strip()


def _run_ruff_main(raw_stdin: str):
    buf = io.StringIO()
    with mock.patch.object(sys, "stdin", io.StringIO(raw_stdin)):
        with contextlib.redirect_stdout(buf):
            ruff_on_edit.main()
    return buf.getvalue().strip()


class TestPipGuard(unittest.TestCase):
    def setUp(self):
        self._env_patch = mock.patch.dict(
            os.environ,
            {"VIRTUAL_ENV": "", "CONDA_DEFAULT_ENV": "", "UV_SYSTEM_PYTHON": ""},
            clear=False,
        )
        self._env_patch.start()

    def tearDown(self):
        self._env_patch.stop()

    def test_blocked_plain_and_versioned(self):
        blocked = [
            "pip install requests",
            "pip3 install requests",
            "pip3.12 install requests",
            "PIP INSTALL requests",
            "pip.exe install requests",
            "python -m pip install requests",
            "python3 -m pip install requests",
            "python3.11 -m pip install requests",
            "python3.11 -Im pip install requests",
            "python3 -mpip install requests",
            "python -m pip.__main__ install requests",
            "cd src && pip install -e .",
            "pip install -r requirements.txt",
            "pip --no-cache-dir install requests",
            "pip --proxy http://localhost:8080 install requests",
            "pip install pkg#egg=1",
            "pip install \\\n  requests",
            "pip install x -- -t vendor",
        ]
        for cmd in blocked:
            with self.subTest(cmd=cmd):
                self.assertFalse(pip_guard.is_allowed(cmd), f"Expected block for: {cmd!r}")

    def test_x004_allow_base_pip_removed(self):
        self.assertFalse(pip_guard.is_allowed("pip install x # allow-base-pip"))
        self.assertFalse(pip_guard.is_allowed("pip install requests  # allow-base-pip"))
        self.assertNotIn("allow-base-pip", pip_guard.REASON)

        out = _run_pip_guard_main(json.dumps({"tool_name": "Bash", "tool_input": {"command": "pip install x"}}))
        payload = json.loads(out)
        hso = payload["hookSpecificOutput"]
        self.assertEqual(hso["hookEventName"], "PreToolUse")
        self.assertEqual(hso["permissionDecision"], "deny")
        self.assertNotIn("allow-base-pip", hso["permissionDecisionReason"])

    def test_comments_quotes_and_strings(self):
        self.assertFalse(pip_guard.is_allowed("pip install x # .venv"))
        self.assertFalse(pip_guard.is_allowed("# .venv\npip install x"))
        self.assertFalse(pip_guard.is_allowed("echo venv && pip install x"))
        self.assertTrue(pip_guard.is_allowed('echo "pip install x"'))
        self.assertTrue(pip_guard.is_allowed("echo 'pip install x'"))
        self.assertTrue(pip_guard.is_allowed('git commit -m "fix pip install"'))
        self.assertTrue(pip_guard.is_allowed("echo foo \\; pip install x"))

    def test_subshells_and_separators(self):
        self.assertFalse(pip_guard.is_allowed("(pip install x)"))
        self.assertFalse(pip_guard.is_allowed("(conda activate ml) && pip install x"))
        self.assertTrue(pip_guard.is_allowed("conda activate ml && (pip install x)"))
        self.assertTrue(pip_guard.is_allowed("echo $(conda activate ml && pip install x)"))
        self.assertFalse(pip_guard.is_allowed("conda activate ml | pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda activate ml |& pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda activate ml || pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda activate ml & pip install x"))
        self.assertTrue(pip_guard.is_allowed("conda activate ml && pip install x"))
        self.assertTrue(pip_guard.is_allowed("conda activate ml\npip install x"))
        self.assertFalse(pip_guard.is_allowed("conda activate ml && conda deactivate && pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda activate base && pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda activate && pip install x"))
        self.assertFalse(pip_guard.is_allowed("echo $(pip install x)"))
        self.assertFalse(pip_guard.is_allowed("echo `pip install x`"))
        self.assertFalse(pip_guard.is_allowed("pip install x 2>&1"))

    def test_double_quoted_cmdsubs_and_backtick_isolation(self):
        blocked = [
            'echo "$(pip install x)"',
            'X="$(pip install x)"',
            'OUT="hello $(pip3.12 install x)"',
            'echo "`pip install x`"',
            'X="`pip install x`"',
            'echo "$(echo "it\'s ok" && pip install x)"',
            'echo "$(echo "$(pip install x)")"',
            'echo "`echo \\"hi\\" && pip install x`"',
            'echo "${PIP_VAR:-$(pip install x)}"',
            'echo "$(conda activate ml)" && pip install x',
            '`conda activate ml` && pip install x',
            'echo "`conda activate ml`" && pip install x',
            'conda activate ml | echo "$(pip install x)"',
        ]
        for cmd in blocked:
            with self.subTest(cmd=cmd):
                self.assertFalse(pip_guard.is_allowed(cmd), f"Expected block for: {cmd!r}")

        allowed = [
            'echo "\\$(pip install x)"',
            'echo "\\`pip install x\\`"',
            "echo '$(pip install x)'",
            "echo '`pip install x`'",
            'echo "$(conda activate ml && pip install x)"',
            '`conda activate ml && pip install x`',
            'conda activate ml && echo "$(pip install x)"',
            'pip install --target "$(pwd)/vendor" x',
        ]
        for cmd in allowed:
            with self.subTest(cmd=cmd):
                self.assertTrue(pip_guard.is_allowed(cmd), f"Expected allow for: {cmd!r}")

    def test_wrappers_and_shell_c(self):
        blocked = [
            "env pip install x",
            "env -i FOO=1 pip install x",
            'env -S "pip install x"',
            "sudo pip install x",
            "sudo -u root -E pip install x",
            "nohup pip install x",
            "time -p pip install x",
            "nice -n 10 pip install x",
            "exec pip install x",
            "builtin pip install x",
            "{ pip install x; }",
            "command pip install x",
            'bash -c "pip install x"',
            'sh -c "pip3.12 install x"',
            'bash -o pipefail -c "pip install x"',
            'bash -o errexit -c "pip install x"',
            'sh -o nounset -c "pip install x"',
            'zsh -o err_exit -c "pip install x"',
            'bash +e -c "pip install x"',
            'bash +o pipefail -c "pip install x"',
            'bash -eo pipefail -c "pip install x"',
            'bash -O extglob -c "pip install x"',
        ]
        for cmd in blocked:
            with self.subTest(cmd=cmd):
                self.assertFalse(pip_guard.is_allowed(cmd), f"Expected block for: {cmd!r}")

        self.assertTrue(pip_guard.is_allowed("command -v pip install"))
        self.assertTrue(pip_guard.is_allowed('bash -lc "conda activate ml && pip install x"'))
        self.assertTrue(pip_guard.is_allowed('bash -o pipefail -c "conda activate ml && pip install x"'))
        self.assertTrue(pip_guard.is_allowed('bash script.sh -c "pip install x"'))

    def test_conda_run(self):
        self.assertTrue(pip_guard.is_allowed("conda run -n ml pip install x"))
        self.assertTrue(pip_guard.is_allowed("conda run --name ml pip install x"))
        self.assertTrue(pip_guard.is_allowed("conda run --name=ml pip install x"))
        self.assertTrue(pip_guard.is_allowed("mamba run -n ml pip install x"))
        self.assertTrue(pip_guard.is_allowed("conda run -p /opt/conda/envs/ml pip install x"))

        self.assertFalse(pip_guard.is_allowed("conda run -n base pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda run --name base pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda run --name=base pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda run -nbase pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda run -p /opt/conda/envs/base pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda run -p /opt/miniconda3 pip install x"))
        self.assertFalse(pip_guard.is_allowed("conda run -n base python3.11 -m pip install x"))
        self.assertTrue(pip_guard.is_allowed("conda run -n base pip install -t vendor x"))

    def test_uv_rules(self):
        self.assertTrue(pip_guard.is_allowed("uv add requests"))
        self.assertTrue(pip_guard.is_allowed("uv pip install requests"))
        self.assertTrue(pip_guard.is_allowed("uv  pip install requests"))
        self.assertTrue(pip_guard.is_allowed("uv run pip install x"))

        self.assertFalse(pip_guard.is_allowed("uv pip install --system requests"))
        self.assertFalse(pip_guard.is_allowed("uv --project /tmp/p pip install --system requests"))
        self.assertFalse(pip_guard.is_allowed("UV_SYSTEM_PYTHON=1 uv pip install requests"))
        self.assertFalse(pip_guard.is_allowed("UV_SYSTEM_PYTHON=true uv pip install requests"))
        self.assertFalse(pip_guard.is_allowed("env UV_SYSTEM_PYTHON=yes uv pip install requests"))
        with mock.patch.dict(os.environ, {"VIRTUAL_ENV": "/tmp/venv"}, clear=False):
            self.assertFalse(pip_guard.is_allowed("uv pip install --system requests"))

        with mock.patch.dict(os.environ, {"UV_SYSTEM_PYTHON": "1"}, clear=False):
            self.assertFalse(pip_guard.is_allowed("uv pip install x"))
            self.assertTrue(pip_guard.is_allowed("env -u UV_SYSTEM_PYTHON uv pip install x"))
            self.assertTrue(pip_guard.is_allowed("env -uUV_SYSTEM_PYTHON uv pip install x"))
            self.assertTrue(pip_guard.is_allowed("env --unset=UV_SYSTEM_PYTHON uv pip install x"))
            self.assertTrue(pip_guard.is_allowed("env --unset UV_SYSTEM_PYTHON uv pip install x"))
            self.assertTrue(pip_guard.is_allowed("UV_SYSTEM_PYTHON=1 env -u UV_SYSTEM_PYTHON uv pip install x"))
            self.assertFalse(pip_guard.is_allowed("env -u UV_SYSTEM_PYTHON UV_SYSTEM_PYTHON=1 uv pip install x"))

    def test_allowed_targets_venvs_and_non_install(self):
        allowed = [
            "pip list",
            "pip download requests",
            "pipx install black",
            "pipenv install requests",
            "pip install -t vendor x",
            "pip install -tvendor x",
            "pip install --target vendor x",
            "pip install --target=vendor x",
            "pip install --prefix /opt/x x",
            "pip install --prefix=/opt/x x",
            "pip install --dry-run x",
            ".venv/bin/pip install x",
            "venv/bin/pip install x",
            ".venv/Scripts/pip.exe install x",
            "/opt/conda/envs/ml/bin/pip install x",
            "source .venv/bin/activate && pip install x",
        ]
        for cmd in allowed:
            with self.subTest(cmd=cmd):
                self.assertTrue(pip_guard.is_allowed(cmd), f"Expected allow for: {cmd!r}")

    def test_pyvenv_cfg_and_env_vars(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_dir = Path(tmp) / "custom_env"
            bin_dir = env_dir / "bin"
            bin_dir.mkdir(parents=True)
            (env_dir / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
            fake_pip = bin_dir / "pip"
            fake_pip.write_text("", encoding="utf-8")
            self.assertTrue(pip_guard.is_allowed(f"{fake_pip} install requests"))

        with mock.patch.dict(os.environ, {"VIRTUAL_ENV": "/tmp/v"}, clear=False):
            self.assertTrue(pip_guard.is_allowed("pip install x"))
        with mock.patch.dict(os.environ, {"CONDA_DEFAULT_ENV": "ml"}, clear=False):
            self.assertTrue(pip_guard.is_allowed("pip install x"))
        with mock.patch.dict(os.environ, {"CONDA_DEFAULT_ENV": "base"}, clear=False):
            self.assertFalse(pip_guard.is_allowed("pip install x"))

    def test_win32_exes_and_py_launcher(self):
        blocked = [
            "pip.exe install requests",
            "pip.cmd install requests",
            "pip.bat install requests",
            "python.exe -m pip install requests",
            "py -3 -m pip install requests",
            "py.exe -3.12 -m pip install requests",
            "py -m pip install requests",
            "py -3 -Im pip install requests",
            "py -3 -mpip install requests",
        ]
        for cmd in blocked:
            with self.subTest(cmd=cmd):
                self.assertFalse(pip_guard.is_allowed(cmd), f"Expected block for: {cmd!r}")

        with mock.patch.dict(os.environ, {"VIRTUAL_ENV": "/tmp/v"}, clear=False):
            self.assertTrue(pip_guard.is_allowed("py -m pip install requests"))
            self.assertFalse(pip_guard.is_allowed("py -3 -m pip install requests"))

        allowed = [
            "py -3 -m pip list",
            "py -3 -m pip install -t vendor requests",
            'py -3 -c "print(1)"',
            ".venv/Scripts/pip.cmd install requests",
            ".venv/Scripts/python.exe -m pip install requests",
            r"source '.venv\Scripts\activate' && pip install requests",
            "source .venv/Scripts/activate && pip install requests",
        ]
        for cmd in allowed:
            with self.subTest(cmd=cmd):
                self.assertTrue(pip_guard.is_allowed(cmd), f"Expected allow for: {cmd!r}")

    def test_fail_open_json_and_unclosed_quotes(self):
        for raw in ("not json", "{}", json.dumps({"tool_name": "Bash", "tool_input": None})):
            self.assertEqual(_run_pip_guard_main(raw), "")
        self.assertTrue(pip_guard.is_allowed("echo 'unclosed"))
        self.assertTrue(pip_guard.is_allowed('env -S "pip \'unclosed"'))
        self.assertTrue(pip_guard.is_allowed('env -S"pip \'unclosed"'))
        self.assertTrue(pip_guard.is_allowed('echo "$(unclosed'))
        self.assertTrue(pip_guard.is_allowed('echo "`unclosed'))
        self.assertEqual(
            _run_pip_guard_main(json.dumps({"tool_name": "Bash", "tool_input": {"command": 'echo "unclosed'}})),
            "",
        )


class TestRuffOnEdit(unittest.TestCase):
    def test_pyproject_fallback_parser(self):
        positive = [
            "[tool.ruff]\nline-length = 100\n",
            "[tool.ruff.lint]\nselect = ['F']\n",
            '[tool."ruff"]\nline-length = 88\n',
            "[tool]\nruff = { line-length = 88 }\n",
            "tool = { ruff = { line-length = 88 } }\n",
            'tool = { black = { line-length = 88 }, "ruff" = { line-length = 88 } }\n',
            "tool = { ruff.line-length = 88 }\n",
            "tool.ruff.line-length = 88\n",
            "[project]\ndependencies = [\n  'pytest',\n]\n[tool.ruff]\n",
        ]
        for text in positive:
            with self.subTest(text=text):
                self.assertTrue(ruff_on_edit._pyproject_has_ruff_fallback(text))

        negative = [
            "# [tool.ruff]\n",
            "[project]\nname = 'x' # [tool.ruff]\n",
            "[tool.ruff_extra]\nfoo = 1\n",
            "tool = { black = { ruff = 1 } }\n",
            'tool = { formatter = "ruff" }\n',
            "tool = { ruff_extra = {} }\n",
            "[project]\ntool = { ruff = {} }\n",
            'description = """\n[tool.ruff]\n"""\n',
            "notes = '''\n[tool.ruff.lint]\n'''\n",
            '[project]\nname = "x"\n',
        ]
        for text in negative:
            with self.subTest(text=text):
                self.assertFalse(ruff_on_edit._pyproject_has_ruff_fallback(text))

    def test_uv_lock_fallback_parser(self):
        lock_ok = 'version = 1\n\n[[package]]\nname = "ruff"\nversion = "0.4.0"\n'
        self.assertEqual(ruff_on_edit._uv_lock_ruff_version_fallback(lock_ok), "0.4.0")

        lock_rev = '[[package]]\nversion = "0.5.1"\nname = "ruff"\n'
        self.assertEqual(ruff_on_edit._uv_lock_ruff_version_fallback(lock_rev), "0.5.1")

        lock_meta = '[[package]]\nname = "other"\nversion = "1.0"\n[package.metadata]\nname = "ruff"\nversion = "0.4.0"\n'
        self.assertIsNone(ruff_on_edit._uv_lock_ruff_version_fallback(lock_meta))

        lock_commented = '# [[package]]\n# name = "ruff"\n# version = "0.4.0"\n'
        self.assertIsNone(ruff_on_edit._uv_lock_ruff_version_fallback(lock_commented))

    def test_pyproject_and_uv_lock_with_and_without_tomllib(self):
        with tempfile.TemporaryDirectory() as tmp:
            pyproj = Path(tmp) / "pyproject.toml"
            pyproj.write_text("# [tool.ruff]\n[project]\nname = 'a'\n", encoding="utf-8")
            self.assertFalse(ruff_on_edit._pyproject_has_ruff(pyproj))
            with mock.patch.object(ruff_on_edit, "tomllib", None):
                self.assertFalse(ruff_on_edit._pyproject_has_ruff(pyproj))

            pyproj.write_text("[tool.ruff.lint]\nselect = ['F']\n", encoding="utf-8")
            self.assertTrue(ruff_on_edit._pyproject_has_ruff(pyproj))
            with mock.patch.object(ruff_on_edit, "tomllib", None):
                self.assertTrue(ruff_on_edit._pyproject_has_ruff(pyproj))

            uv_lock = Path(tmp) / "uv.lock"
            uv_lock.write_text('[[package]]\nname = "ruff"\nversion = "0.4.0"\n', encoding="utf-8")
            self.assertEqual(ruff_on_edit._uv_lock_ruff_version(uv_lock), "0.4.0")
            with mock.patch.object(ruff_on_edit, "tomllib", None):
                self.assertEqual(ruff_on_edit._uv_lock_ruff_version(uv_lock), "0.4.0")

    def test_find_ruff_config_stops_at_git(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / "ruff.toml").write_text("[lint]\nselect = ['F']\n", encoding="utf-8")
            inner = root / "inner"
            (inner / ".git").mkdir(parents=True)
            src = inner / "src"
            src.mkdir()
            self.assertIsNone(ruff_on_edit.find_ruff_config(src))

            (inner / "ruff.toml").write_text("[lint]\nselect = ['F']\n", encoding="utf-8")
            self.assertEqual(ruff_on_edit.find_ruff_config(src), inner)

    def test_resolve_ruff_precedence_and_no_path_ruff_on_uv_lock(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            (repo / ".git").mkdir()
            src = repo / "src"
            src.mkdir()
            uv_lock = repo / "uv.lock"
            uv_lock.write_text('version = 1\n\n[[package]]\nname = "ruff"\nversion = "0.4.0"\n', encoding="utf-8")

            def which_side_effect(name):
                if name == "ruff":
                    raise AssertionError("PATH ruff must NEVER be queried when uv.lock pins ruff")
                if name == "uv":
                    return "/usr/local/bin/uv"
                return None

            with mock.patch.object(ruff_on_edit.shutil, "which", side_effect=which_side_effect):
                self.assertEqual(
                    ruff_on_edit.resolve_ruff(src),
                    ["/usr/local/bin/uv", "run", "--frozen", "--offline", "ruff"],
                )

            with mock.patch.object(ruff_on_edit.shutil, "which", return_value=None):
                self.assertIsNone(ruff_on_edit.resolve_ruff(src))

            # .venv/bin/ruff (or .venv/Scripts/ruff.exe on win32) beats uv.lock
            if sys.platform == "win32":
                venv_ruff = repo / ".venv" / "Scripts" / "ruff.exe"
                venv_ruff.parent.mkdir(parents=True)
                venv_ruff.write_text("", encoding="utf-8")
            else:
                venv_ruff = repo / ".venv" / "bin" / "ruff"
                venv_ruff.parent.mkdir(parents=True)
                venv_ruff.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                venv_ruff.chmod(venv_ruff.stat().st_mode | stat.S_IXUSR)
            with mock.patch.object(ruff_on_edit.shutil, "which", side_effect=AssertionError("should not call which")):
                self.assertEqual(ruff_on_edit.resolve_ruff(src), [str(venv_ruff)])

    def test_resolve_ruff_falls_back_to_path_when_uv_lock_has_no_ruff(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            (repo / ".git").mkdir()
            (repo / "uv.lock").write_text('[[package]]\nname = "pytest"\nversion = "8.0.0"\n', encoding="utf-8")
            with mock.patch.object(ruff_on_edit.shutil, "which", return_value="/usr/local/bin/ruff"):
                self.assertEqual(ruff_on_edit.resolve_ruff(repo), ["/usr/local/bin/ruff"])

    def test_main_force_exclude_cwd_and_early_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            (repo / ".git").mkdir()
            (repo / "ruff.toml").write_text("[lint]\nselect = ['F']\n", encoding="utf-8")
            target = repo / "src" / "a.py"
            target.parent.mkdir()
            target.write_text("print(unknown)\n", encoding="utf-8")

            calls = []

            def fake_run(cmd, **kwargs):
                calls.append((cmd, kwargs))
                if "--output-format" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="src/a.py:1:7: F821 Undefined name `unknown`\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(ruff_on_edit.shutil, "which", return_value="/usr/bin/ruff"):
                with mock.patch.object(ruff_on_edit.subprocess, "run", side_effect=fake_run):
                    out = _run_ruff_main(json.dumps({"tool_input": {"file_path": str(target)}}))

            self.assertEqual(len(calls), 2)
            for cmd, kw in calls:
                self.assertIn("--force-exclude", cmd)
                self.assertEqual(kw["cwd"], str(repo))
                self.assertEqual(kw["timeout"], 9)
            parsed = json.loads(out)
            self.assertIn("F821", parsed["hookSpecificOutput"]["additionalContext"])

            # Early exit on returncode == 2 with empty stdout
            calls.clear()

            def fake_fail_run(cmd, **kwargs):
                calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="uv error")

            with mock.patch.object(ruff_on_edit.shutil, "which", return_value="/usr/bin/ruff"):
                with mock.patch.object(ruff_on_edit.subprocess, "run", side_effect=fake_fail_run):
                    out = _run_ruff_main(json.dumps({"tool_input": {"file_path": str(target)}}))
            self.assertEqual(out, "")
            self.assertEqual(len(calls), 1)

    def test_main_noop_cases(self):
        with tempfile.TemporaryDirectory() as tmp:
            readme = Path(tmp) / "README.md"
            readme.write_text("x=1\n", encoding="utf-8")
            with mock.patch.object(ruff_on_edit.subprocess, "run", side_effect=AssertionError("should not run")):
                self.assertEqual(_run_ruff_main("not json"), "")
                self.assertEqual(_run_ruff_main("{}"), "")
                self.assertEqual(_run_ruff_main(json.dumps({"tool_input": {"file_path": str(readme)}})), "")
                self.assertEqual(
                    _run_ruff_main(json.dumps({"tool_input": {"file_path": str(Path(tmp) / "missing.py")}})),
                    "",
                )

    @unittest.skipUnless(shutil.which("ruff"), "ruff binary required for integration test")
    def test_real_ruff_excluded_and_uv_lock_skew(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            (repo / ".git").mkdir()
            (repo / "ruff.toml").write_text('extend-exclude = ["gen"]\n[lint]\nselect = ["F"]\n', encoding="utf-8")
            gen_file = repo / "gen" / "fmt.py"
            gen_file.parent.mkdir()
            gen_file.write_text("x=1\n", encoding="utf-8")
            src_file = repo / "src" / "fmt.py"
            src_file.parent.mkdir()
            src_file.write_text("x=1\n", encoding="utf-8")

            _run_ruff_main(json.dumps({"tool_input": {"file_path": str(gen_file)}}))
            self.assertEqual(gen_file.read_text(encoding="utf-8"), "x=1\n")

            _run_ruff_main(json.dumps({"tool_input": {"file_path": str(src_file)}}))
            self.assertEqual(src_file.read_text(encoding="utf-8"), "x = 1\n")

            # Verify uv.lock ruff pin never invokes PATH ruff shim
            shim_dir = repo / "shim"
            shim_dir.mkdir()
            log_file = repo / "ruff-shim.log"
            shim = shim_dir / "ruff"
            shim.write_text(f'#!/bin/sh\necho "$0 $*" >> "{log_file}"\nexit 0\n', encoding="utf-8")
            shim.chmod(shim.stat().st_mode | stat.S_IXUSR)

            (repo / "uv.lock").write_text('version = 1\n\n[[package]]\nname = "ruff"\nversion = "0.4.0"\n', encoding="utf-8")
            with mock.patch.dict(os.environ, {"PATH": f"{shim_dir}{os.pathsep}/usr/bin{os.pathsep}/bin"}, clear=False):
                _run_ruff_main(json.dumps({"tool_input": {"file_path": str(src_file)}}))
            self.assertFalse(log_file.exists())

    def test_ruff_on_edit_two_pass_and_uv_lock_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            (root / ".git").mkdir()
            (root / "ruff.toml").write_text("[lint]\nselect = ['F']\n", encoding="utf-8")
            target = root / "src" / "m.py"
            target.parent.mkdir()
            target.write_text("print(unknown)\n", encoding="utf-8")
            uv_lock = root / "uv.lock"
            uv_lock.write_text('version = 1\n\n[[package]]\nname = "ruff"\nversion = "0.4.0"\n', encoding="utf-8")
            tmp_cache_dir = root / "tmpdir"
            tmp_cache_dir.mkdir()

            calls = []

            def fake_run(cmd, **kwargs):
                calls.append(cmd)
                if len(calls) == 1:
                    return subprocess.CompletedProcess(
                        cmd, 1, stdout="src/m.py:1:7: F821 Undefined name `unknown`\n", stderr=""
                    )
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.dict(os.environ, {"TMPDIR": str(tmp_cache_dir)}, clear=False):
                # Warm cache + check 2-pass call shape
                with mock.patch.object(ruff_on_edit.shutil, "which", return_value="/usr/bin/uv"):
                    with mock.patch.object(ruff_on_edit.subprocess, "run", side_effect=fake_run):
                        with mock.patch.object(ruff_on_edit, "_needs_containment", return_value=False):
                            out = _run_ruff_main(json.dumps({"tool_input": {"file_path": str(target)}}))

                self.assertEqual(len(calls), 2, calls)
                self.assertEqual(calls[0][:4], ["/usr/bin/uv", "run", "--frozen", "--offline"])
                self.assertIn("--fix", calls[0])
                self.assertIn("--output-format", calls[0])
                self.assertIn("concise", calls[0])
                self.assertIn("format", calls[1])
                self.assertIn("F821", json.loads(out)["hookSpecificOutput"]["additionalContext"])

                # 2nd call to _uv_lock_ruff_version with same (mtime_ns, size) must hit $TMPDIR cache without tomllib.loads
                cache_files = list(tmp_cache_dir.glob("*"))
                self.assertTrue(cache_files, "expected uv.lock cache file in TMPDIR")
                with mock.patch.object(
                    ruff_on_edit,
                    "tomllib",
                    mock.Mock(loads=mock.Mock(side_effect=AssertionError("expected $TMPDIR cache hit"))),
                ):
                    self.assertEqual(ruff_on_edit._uv_lock_ruff_version(uv_lock), "0.4.0")

                # Changing uv.lock invalidates cache and reads new version
                uv_lock.write_text(
                    'version = 1\n\n[[package]]\nname = "ruff"\nversion = "0.5.0"\n\n# extra\n',
                    encoding="utf-8",
                )
                self.assertEqual(ruff_on_edit._uv_lock_ruff_version(uv_lock), "0.5.0")

    def test_win32_is_under_trusted_ruff_venv_scripts_and_appdata_defaults(self):
        shared_str = str(HOOKS_DIR / "_shared")
        if shared_str not in sys.path:
            sys.path.insert(0, shared_str)
        import _harness_platform

        with (
            mock.patch.object(_harness_platform, "IS_WINDOWS", True),
            mock.patch.object(os, "pathsep", ";"),
        ):
            self.assertTrue(ruff_on_edit._is_under(r"C:\repo\tools\ruff.exe", "C:/repo"))
            self.assertFalse(ruff_on_edit._is_under(r"C:\repo2\ruff.exe", "C:/repo"))
            self.assertTrue(ruff_on_edit._needs_containment([r"C:\repo\tools\ruff.exe"], Path("C:/repo")))
            with (
                mock.patch.dict(
                    os.environ,
                    {"PATH": r"C:\repo\bin;c:\REPO\tools;C:\Tools"},
                    clear=False,
                ),
                mock.patch.object(ruff_on_edit.shutil, "which", return_value=r"C:\Tools\ruff.exe") as m_which,
            ):
                self.assertEqual(ruff_on_edit._which_trusted("ruff", Path("C:/repo")), r"C:\Tools\ruff.exe")
                m_which.assert_called_once_with("ruff", path=r"C:\Tools")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp).resolve()
            (repo / ".git").mkdir()
            scripts = repo / ".venv" / "Scripts"
            scripts.mkdir(parents=True)
            ruff_exe = scripts / "ruff.exe"
            ruff_exe.write_text("", encoding="utf-8")
            dist_info = repo / ".venv" / "Lib" / "site-packages" / "ruff-0.6.1.dist-info"
            dist_info.mkdir(parents=True)
            (dist_info / "METADATA").write_text("Name: ruff\nVersion: 0.6.1\n", encoding="utf-8")

            with (
                mock.patch.object(_harness_platform, "IS_WINDOWS", True),
                mock.patch.object(_harness_platform, "is_windows", return_value=True),
            ):
                self.assertEqual(ruff_on_edit.resolve_ruff(repo), [str(ruff_exe)])
                self.assertEqual(ruff_on_edit._expected_ruff_version(repo, [str(ruff_exe)]), "0.6.1")

                captured = {}

                def fake_contained(*args, **kwargs):
                    captured.update(kwargs)
                    return subprocess.CompletedProcess(args[0], 0, stdout="", stderr="")

                with (
                    mock.patch.dict(
                        os.environ,
                        {"HOME": "C:/Users/Alice", "LOCALAPPDATA": "C:/Users/Alice/AppData/Local", "UV_CACHE_DIR": "", "RUFF_CACHE_DIR": ""},
                        clear=False,
                    ),
                    mock.patch.object(ruff_on_edit._harness_contain, "run_contained", side_effect=fake_contained),
                ):
                    ruff_on_edit._run_step(
                        [str(ruff_exe)],
                        "check",
                        cwd=str(repo),
                        root=repo,
                        resolved=repo / "a.py",
                        contained_flag=True,
                    )
                self.assertIn(os.path.join("C:/Users/Alice/AppData/Local", "uv", "cache"), captured["allow_write"])
                self.assertIn(os.path.join("C:/Users/Alice/AppData/Local", "ruff"), captured["allow_write"])

        with mock.patch.object(ruff_on_edit.subprocess, "run", return_value=subprocess.CompletedProcess(["ruff"], 0, "", "")) as m_run:
            ruff_on_edit.run(["ruff"], "--version")
            self.assertEqual(m_run.call_args.kwargs.get("encoding"), "utf-8")
            self.assertEqual(m_run.call_args.kwargs.get("errors"), "replace")


class TestPythonHooksPlugin(unittest.TestCase):
    def test_hooks_json_registers_3_hooks_with_plugin_root_and_fail_open_guards(self):
        hooks_json_path = HOOKS_DIR / "hooks.json"
        self.assertTrue(hooks_json_path.is_file(), f"Missing {hooks_json_path}")
        raw = json.loads(hooks_json_path.read_text(encoding="utf-8"))
        self.assertIsInstance(raw, dict)
        self.assertEqual(set(raw.keys()), {"hooks"})
        hooks = raw["hooks"]
        self.assertEqual(set(hooks.keys()), {"PreToolUse", "PostToolUse", "SessionStart"})

        pre = hooks["PreToolUse"]
        self.assertEqual(len(pre), 1)
        self.assertEqual(pre[0].get("matcher"), "Bash")
        self.assertEqual(len(pre[0].get("hooks", [])), 1)
        pip_hook = pre[0]["hooks"][0]
        self.assertEqual(pip_hook.get("type"), "command")
        self.assertEqual(pip_hook.get("timeout"), 10)
        pip_cmd = pip_hook["command"]
        self.assertIn('${CLAUDE_PLUGIN_ROOT}/hooks/pip_guard.py', pip_cmd)
        self.assertIn('[ ! -f "${CLAUDE_PLUGIN_ROOT}/hooks/pip_guard.py" ] && exit 0;', pip_cmd)
        self.assertIn("command -v python3", pip_cmd)
        self.assertIn("WindowsApps", pip_cmd)
        self.assertIn("BASH_VERSION", pip_cmd)
        self.assertIn('-I -X utf8 "${CLAUDE_PLUGIN_ROOT}/hooks/pip_guard.py"', pip_cmd)
        self.assertNotIn("$HOME/.claude", pip_cmd)
        self.assertNotIn("~/.claude", pip_cmd)

        post = hooks["PostToolUse"]
        self.assertEqual(len(post), 1)
        self.assertEqual(post[0].get("matcher"), "Edit|Write|MultiEdit")
        self.assertEqual(len(post[0].get("hooks", [])), 1)
        ruff_hook = post[0]["hooks"][0]
        self.assertEqual(ruff_hook.get("type"), "command")
        self.assertEqual(ruff_hook.get("timeout"), 30)
        ruff_cmd = ruff_hook["command"]
        self.assertIn('${CLAUDE_PLUGIN_ROOT}/hooks/ruff_on_edit.py', ruff_cmd)
        self.assertIn('[ ! -f "${CLAUDE_PLUGIN_ROOT}/hooks/ruff_on_edit.py" ] && exit 0;', ruff_cmd)
        self.assertIn("command -v python3", ruff_cmd)
        self.assertIn("WindowsApps", ruff_cmd)
        self.assertIn("BASH_VERSION", ruff_cmd)
        self.assertIn('-I -X utf8 "${CLAUDE_PLUGIN_ROOT}/hooks/ruff_on_edit.py"', ruff_cmd)
        self.assertIn('*.py\\"*|*.pyi\\"*', ruff_cmd)
        self.assertNotIn("$HOME/.claude", ruff_cmd)
        self.assertNotIn("~/.claude", ruff_cmd)

        sess = hooks["SessionStart"]
        self.assertEqual(len(sess), 1)
        self.assertEqual(sess[0].get("matcher"), "startup|resume|clear|compact|fork")
        self.assertEqual(len(sess[0].get("hooks", [])), 1)
        env_hook = sess[0]["hooks"][0]
        self.assertEqual(env_hook.get("type"), "command")
        self.assertEqual(env_hook.get("timeout"), 5)
        self.assertEqual(env_hook["command"], 'bash "${CLAUDE_PLUGIN_ROOT}/hooks/session-env.sh"')

        # Verify _shared/_harness_contain.py resolution under python3 -I with poisoned PYTHONPATH
        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            poison_dir = tmp_root / "poison"
            poison_dir.mkdir()
            (poison_dir / "_harness_contain.py").write_text(
                "raise RuntimeError('PYTHONPATH hijacked')\n", encoding="utf-8"
            )
            tmp_plugin = tmp_root / "python-hooks"
            shutil.copytree(PLUGIN_ROOT, tmp_plugin)

            shell_bin = SHELL_BIN
            py_dir = str(Path(sys.executable).resolve().parent)
            path_parts = [py_dir]
            if _WIN_GIT_USR_BIN:
                path_parts.append(_WIN_GIT_USR_BIN)
            path_parts.append(os.environ.get("PATH", "/usr/bin:/bin"))
            env = {
                "PATH": os.pathsep.join(path_parts),
                "HOME": str(tmp_root),
                "USERPROFILE": str(tmp_root),
                "TMPDIR": str(tmp_root),
                "TEMP": str(tmp_root),
                "TMP": str(tmp_root),
                "PYTHONPATH": str(poison_dir),
                "CLAUDE_PLUGIN_ROOT": str(tmp_plugin),
                "VIRTUAL_ENV": "",
                "CONDA_DEFAULT_ENV": "",
                "LC_ALL": "C",
                "LANG": "C",
            }

            # Present hooks execute cleanly under python3 -I
            res_pip_deny = subprocess.run(
                [shell_bin, "-c", pip_cmd],
                cwd=str(tmp_root),
                env=env,
                input=json.dumps({"tool_input": {"command": "pip install requests"}}),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_pip_deny.returncode, 0, res_pip_deny.stderr)
            self.assertEqual(
                json.loads(res_pip_deny.stdout)["hookSpecificOutput"]["permissionDecision"],
                "deny",
            )

            non_git_py = tmp_root / "sample.py"
            non_git_py.write_text("x = 1\n", encoding="utf-8")
            res_ruff_ok = subprocess.run(
                [shell_bin, "-c", ruff_cmd],
                cwd=str(tmp_root),
                env=env,
                input=json.dumps({"tool_input": {"file_path": str(non_git_py)}}),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res_ruff_ok.returncode, 0, res_ruff_ok.stderr)

            # Fail-open missing-file guards exit 0 when scripts are removed
            (tmp_plugin / "hooks" / "pip_guard.py").unlink()
            (tmp_plugin / "hooks" / "ruff_on_edit.py").unlink()
            for cmd, payload in (
                (pip_cmd, json.dumps({"tool_input": {"command": "pip install requests"}})),
                (ruff_cmd, json.dumps({"tool_input": {"file_path": str(non_git_py)}})),
            ):
                res_missing = subprocess.run(
                    [shell_bin, "-c", cmd],
                    cwd=str(tmp_root),
                    env=env,
                    input=payload,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertEqual(res_missing.returncode, 0, res_missing.stderr)
                self.assertEqual(res_missing.stdout, "")

    def test_pip_guard_fastpath_skips_plain_windows_paths_and_triggers_backslash_escapes(self):
        hooks_json_path = HOOKS_DIR / "hooks.json"
        pip_cmd = json.loads(hooks_json_path.read_text(encoding="utf-8"))["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        shell_bin = SHELL_BIN
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            hit_file = tmp / "py.hit"
            fake_bin = tmp / "bin"
            fake_bin.mkdir()
            for stub_name in ("python3", "python"):
                stub = fake_bin / stub_name
                stub.write_text(
                    f'#!/bin/sh\ntouch "{hit_file.as_posix()}"\nexit 0\n',
                    encoding="utf-8",
                    newline="\n",
                )
                stub.chmod(0o755)
            fast_path_parts = [str(fake_bin)]
            if _WIN_GIT_USR_BIN:
                fast_path_parts.append(_WIN_GIT_USR_BIN)
            fast_path_parts.extend(["/bin", "/usr/bin"])
            fast_env = {
                "PATH": os.pathsep.join(fast_path_parts),
                "HOME": str(tmp),
                "USERPROFILE": str(tmp),
                "CLAUDE_PLUGIN_ROOT": str(PLUGIN_ROOT),
            }
            for win_path_payload in (
                r'{"tool_input":{"command":"echo C:\\Users\\alice\\file.txt"}}',
                r'{"tool_input":{"command":"echo C:\\app\\images\\foo.txt"}}',
            ):
                res_win_path = subprocess.run(
                    [shell_bin, "-c", pip_cmd],
                    cwd=str(tmp),
                    env=fast_env,
                    input=win_path_payload,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                self.assertEqual(res_win_path.returncode, 0, res_win_path.stderr)
                self.assertFalse(hit_file.exists(), f"plain Windows path must not spawn Python: {win_path_payload}")

            real_path_parts = [str(Path(sys.executable).resolve().parent)]
            if _WIN_GIT_USR_BIN:
                real_path_parts.append(_WIN_GIT_USR_BIN)
            real_path_parts.extend(["/bin", "/usr/bin"])
            real_env = {
                "PATH": os.pathsep.join(real_path_parts),
                "HOME": str(tmp),
                "USERPROFILE": str(tmp),
                "CLAUDE_PLUGIN_ROOT": str(PLUGIN_ROOT),
                "VIRTUAL_ENV": "",
                "CONDA_DEFAULT_ENV": "",
            }
            for escaped_payload in (
                r'{"tool_input":{"command":"\u0070ip install requests"}}',
                r'{"tool_input":{"command":"p\\ip install requests"}}',
                r'{"tool_input":{"command":"p\\i\\p install evil"}}',
                r'{"tool_input":{"command":"\\p\\i\\p install evil"}}',
                r'{"tool_input":{"command":"p\\ython -m pip install requests"}}',
                r'{"tool_input":{"command":"u\\v pip install --system requests"}}',
            ):
                res = subprocess.run(
                    [shell_bin, "-c", pip_cmd],
                    cwd=str(tmp),
                    env=real_env,
                    input=escaped_payload,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=15,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(
                    json.loads(res.stdout)["hookSpecificOutput"]["permissionDecision"],
                    "deny",
                    escaped_payload,
                )

    def test_ruff_on_edit_resolves_shared_relative_to_file(self):
        # Verify ruff_on_edit.py resolves _shared/ relative to __file__, not modules/ or core/runtime/
        ruff_src = (HOOKS_DIR / "ruff_on_edit.py").read_text(encoding="utf-8")
        self.assertIn("_shared", ruff_src)
        self.assertNotIn("core/runtime", ruff_src)
        self.assertNotIn("modules/", ruff_src)

        with tempfile.TemporaryDirectory() as td:
            tmp_root = Path(td)
            isolated_plugin = tmp_root / "isolated-plugin"
            shutil.copytree(PLUGIN_ROOT, isolated_plugin)
            res = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    (
                        "import sys; sys.path.insert(0, sys.argv[1]); "
                        "import ruff_on_edit; "
                        "assert ruff_on_edit._harness_contain.__file__.startswith(sys.argv[1])"
                    ),
                    str(isolated_plugin / "hooks"),
                ],
                cwd=str(tmp_root),
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(res.returncode, 0, res.stderr)

    def test_session_env_exports_pip_require_virtualenv_to_claude_env_file(self):
        script = HOOKS_DIR / "session-env.sh"
        self.assertTrue(script.is_file(), f"Missing {script}")
        self.assertTrue(os.access(script, os.X_OK), f"{script} must be executable (0755)")

        with tempfile.TemporaryDirectory() as td:
            env_file = Path(td) / "claude.env"
            env_file.write_text("export EXISTING_VAR=keep\n", encoding="utf-8")
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": td,
                "USERPROFILE": td,
                "CLAUDE_ENV_FILE": str(env_file),
                "LC_ALL": "C",
                "LANG": "C",
            }
            res = subprocess.run(
                [SHELL_BIN, str(script)],
                cwd=td,
                env=env,
                input='{"hook_event_name":"SessionStart","source":"startup"}',
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout, "")
            self.assertEqual(res.stderr, "")
            content = env_file.read_text(encoding="utf-8")
            self.assertIn("export EXISTING_VAR=keep\n", content)
            self.assertIn("export PIP_REQUIRE_VIRTUALENV=1\n", content)

            check_env = subprocess.run(
                [SHELL_BIN, "-c", f'. "{env_file.as_posix()}" && printf "%s" "$PIP_REQUIRE_VIRTUALENV"'],
                cwd=td,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=10,
            )
            self.assertEqual(check_env.returncode, 0, check_env.stderr)
            self.assertEqual(check_env.stdout, "1")

    def test_session_env_noops_cleanly_when_claude_env_file_unset(self):
        script = HOOKS_DIR / "session-env.sh"
        self.assertTrue(script.is_file(), f"Missing {script}")

        with tempfile.TemporaryDirectory() as td:
            for extra in ({}, {"CLAUDE_ENV_FILE": ""}):
                env = {
                    "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                    "HOME": td,
                    "USERPROFILE": td,
                    "LC_ALL": "C",
                    "LANG": "C",
                }
                env.update(extra)
                res = subprocess.run(
                    [SHELL_BIN, str(script)],
                    cwd=td,
                    env=env,
                    input='{"hook_event_name":"SessionStart","source":"startup"}',
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=10,
                )
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertEqual(res.stdout, "")
                self.assertEqual(res.stderr, "")


if __name__ == "__main__":
    unittest.main()
