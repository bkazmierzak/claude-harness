"""Unit tests for core/runtime/_harness_platform.py and root .gitattributes."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNTIME_DIR = REPO_ROOT / "core" / "runtime"
if str(RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(RUNTIME_DIR))

import _harness_platform  # noqa: E402

_KILL_PROBE_ERRORS = (OSError, ProcessLookupError)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        proc = subprocess.run(
            ["tasklist", "/FI", f"PID eq {pid}", "/NH"],
            capture_output=True,
            text=True,
            check=False,
        )
        return str(pid) in proc.stdout
    try:
        os.kill(pid, 0)
        return True
    except _KILL_PROBE_ERRORS:
        return False


class TestGitattributes(unittest.TestCase):
    def test_root_gitattributes_pins_lf_for_scripts_and_configs(self) -> None:
        ga = REPO_ROOT / ".gitattributes"
        self.assertTrue(ga.is_file())
        content = ga.read_text(encoding="utf-8")
        self.assertIn("* text=auto", content)
        for pattern in (
            "*.sh",
            "bin/claude-harness",
            "*.py",
            "*.json",
            "*.yml",
            "*.yaml",
            "justfile*",
            "*.md",
            "VERSION",
        ):
            self.assertRegex(content, rf"(?m)^{re.escape(pattern)}\s+.*eol=lf\b")


class TestPlatformBasics(unittest.TestCase):
    def test_is_windows_and_constants(self) -> None:
        self.assertEqual(_harness_platform.IS_WINDOWS, sys.platform == "win32")
        self.assertTrue(_harness_platform.is_windows("win32"))
        self.assertFalse(_harness_platform.is_windows("darwin"))
        self.assertFalse(_harness_platform.is_windows("linux"))
        self.assertEqual(_harness_platform.is_windows(), sys.platform == "win32")
        self.assertIsInstance(_harness_platform.O_BINARY, int)
        self.assertEqual(
            _harness_platform.UTF8_SUBPROCESS_KWARGS,
            {"encoding": "utf-8", "errors": "replace"},
        )

    def test_configure_stdio_utf8_under_isolated_mode(self) -> None:
        script = (
            "import sys; "
            f"sys.path.insert(0, {str(RUNTIME_DIR)!r}); "
            "import _harness_platform; "
            "_harness_platform.configure_stdio(); "
            "data = sys.stdin.read(); "
            "sys.stdout.write('⚠→OK:' + data + '\\n')"
        )
        raw_in = b"\xe2\x9d\x8c-hello"
        proc = subprocess.run(
            [sys.executable, "-I", "-X", "utf8", "-c", script],
            input=raw_in,
            capture_output=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"\r\n", proc.stdout)
        self.assertEqual(proc.stdout.decode("utf-8"), "⚠→OK:❌-hello\n")

    def test_python_isolated_no_site_startup_and_lazy_imports(self) -> None:
        script = (
            "import sys; "
            f"sys.path.insert(0, {str(RUNTIME_DIR)!r}); "
            "import _harness_platform; "
            "has_ctypes = 'ctypes' in sys.modules; "
            "has_msvcrt = 'msvcrt' in sys.modules; "
            "has_fcntl = 'fcntl' in sys.modules; "
            "print(f'{has_ctypes},{has_msvcrt},{has_fcntl}')"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        has_ctypes, has_msvcrt, has_fcntl = proc.stdout.strip().split(",")
        self.assertEqual(has_ctypes, "False")
        if sys.platform == "win32":
            # Python's stdlib subprocess imports msvcrt at module import time on win32.
            self.assertEqual(has_fcntl, "False")
        else:
            self.assertEqual(has_msvcrt, "False")

    def test_resolve_home(self) -> None:
        with mock.patch.object(_harness_platform, "IS_WINDOWS", False):
            self.assertEqual(_harness_platform.resolve_home("/tmp/custom"), "/tmp/custom")
            self.assertEqual(_harness_platform.resolve_home(), os.path.expanduser("~"))

        with (
            mock.patch.object(_harness_platform, "IS_WINDOWS", True),
            mock.patch.dict(
                os.environ,
                {"HOME": "/c/Users/Alice", "USERPROFILE": "C:\\Users\\Ignored"},
                clear=False,
            ),
        ):
            self.assertEqual(_harness_platform.resolve_home(), "C:/Users/Alice")
            self.assertEqual(
                _harness_platform.resolve_home("/d/Custom/Home"),
                "D:/Custom/Home",
            )

        with (
            mock.patch.object(_harness_platform, "IS_WINDOWS", True),
            mock.patch.dict(
                os.environ,
                {"HOME": "", "USERPROFILE": "C:\\Users\\Bob"},
                clear=False,
            ),
        ):
            self.assertEqual(_harness_platform.resolve_home(), "C:/Users/Bob")


class TestPathAndCommandHelpers(unittest.TestCase):
    def test_msys_to_win_path_and_canonical_path(self) -> None:
        if sys.platform != "win32":
            self.assertEqual(
                _harness_platform.msys_to_win_path("/c/Users/Alice/repo"),
                "/c/Users/Alice/repo",
            )

        self.assertEqual(
            _harness_platform.msys_to_win_path("/c/Users/Alice/repo", force_win32=True),
            "C:/Users/Alice/repo",
        )
        self.assertEqual(
            _harness_platform.msys_to_win_path("/c", force_win32=True),
            "C:/",
        )
        self.assertEqual(
            _harness_platform.msys_to_win_path("/c/", force_win32=True),
            "C:/",
        )
        self.assertEqual(
            _harness_platform.msys_to_win_path(r"\\?\C:\Users\Alice\repo", force_win32=True),
            "C:/Users/Alice/repo",
        )
        self.assertEqual(
            _harness_platform.msys_to_win_path(r"\\?\UNC\fileserver\share\dir\f.txt", force_win32=True),
            "//fileserver/share/dir/f.txt",
        )

        with mock.patch.dict(
            os.environ,
            {"TMPDIR": "/tmp", "TEMP": r"C:\Users\Alice\AppData\Local\Temp", "TMP": ""},
            clear=False,
        ):
            self.assertEqual(
                _harness_platform.msys_to_win_path("/tmp", force_win32=True),
                "C:/Users/Alice/AppData/Local/Temp",
            )
            self.assertEqual(
                _harness_platform.msys_to_win_path("/tmp/sub/a.txt", force_win32=True),
                "C:/Users/Alice/AppData/Local/Temp/sub/a.txt",
            )

        with mock.patch.dict(
            os.environ,
            {"TMPDIR": r"D:\CustomTmp", "TEMP": r"C:\Windows\Temp"},
            clear=False,
        ):
            self.assertEqual(
                _harness_platform.msys_to_win_path("/tmp/work", force_win32=True),
                "D:/CustomTmp/work",
            )

        with (
            mock.patch.object(_harness_platform, "IS_WINDOWS", True),
            mock.patch("os.path.realpath", return_value=r"\\?\UNC\srv\share\a"),
        ):
            self.assertEqual(
                _harness_platform.canonical_path(r"\\?\UNC\srv\share\a"),
                "//srv/share/a",
            )

        with (
            mock.patch.object(_harness_platform, "IS_WINDOWS", True),
            mock.patch("os.path.realpath", return_value=r"\\?\C:\Repo\Foo"),
        ):
            self.assertEqual(
                _harness_platform.canonical_path(r"C:\Repo\Foo"),
                "C:/Repo/Foo",
            )

        k1 = _harness_platform.path_key_str(r"c:\Repo\Foo", force_win32=True)
        k2 = _harness_platform.path_key_str("C:/repo/foo", force_win32=True)
        k3 = _harness_platform.path_key_str("/c/Repo/Foo", force_win32=True)
        k4 = _harness_platform.path_key_str(r"\\?\C:\Repo\Foo", force_win32=True)
        self.assertEqual(k1, k2)
        self.assertEqual(k1, k3)
        self.assertEqual(k1, k4)

    def test_is_under_and_norm_cmd_name(self) -> None:
        self.assertTrue(_harness_platform.is_under(r"C:\repo\sub\a.py", "c:/repo", force_win32=True))
        self.assertTrue(_harness_platform.is_under("/c/Repo/sub/a.py", r"C:\repo", force_win32=True))
        self.assertFalse(_harness_platform.is_under(r"C:\repo2\a.py", r"C:\repo", force_win32=True))
        self.assertTrue(_harness_platform.is_under("C:/foo", "C:/", force_win32=True))
        self.assertFalse(_harness_platform.is_under("D:/foo", "C:/", force_win32=True))
        self.assertTrue(_harness_platform.is_under("/a/b", "/", force_win32=False))
        self.assertFalse(_harness_platform.is_under("/a/b", "", force_win32=False))

        self.assertEqual(_harness_platform.norm_cmd_name(r"C:\Tools\Python3.EXE"), "python3")
        self.assertEqual(_harness_platform.norm_cmd_name("npm.CMD"), "npm")
        self.assertEqual(_harness_platform.norm_cmd_name("helper.bat"), "helper")
        self.assertEqual(_harness_platform.norm_cmd_name("/usr/bin/git"), "git")
        self.assertEqual(_harness_platform.norm_cmd_name(""), "")

    def test_temp_dirs(self) -> None:
        posix_dirs = _harness_platform.temp_dirs(force_win32=False)
        self.assertIn(os.path.realpath("/tmp"), posix_dirs)
        self.assertEqual(len(posix_dirs), len(set(posix_dirs)))

        with mock.patch.dict(
            os.environ,
            {
                "TMPDIR": "/tmp",
                "TEMP": r"C:\Users\Alice\AppData\Local\Temp",
                "TMP": r"c:/users/alice/appdata/local/temp/",
            },
            clear=False,
        ):
            win_dirs = _harness_platform.temp_dirs(force_win32=True)
            self.assertNotIn("/tmp", win_dirs)
            self.assertTrue(any(d.lower() == "c:/users/alice/appdata/local/temp" for d in win_dirs))
            keys = [_harness_platform.path_key_str(d, force_win32=True) for d in win_dirs]
            self.assertEqual(len(keys), len(set(keys)))

    def test_resolve_git_bash_excludes_system32(self) -> None:
        with mock.patch.object(_harness_platform, "IS_WINDOWS", True):
            existing = {
                r"C:\Windows\System32\bash.exe",
                r"C:\Windows\Sysnative\bash.exe",
                r"C:\Program Files\Git\usr\bin\bash.exe",
            }
            res = _harness_platform.resolve_git_bash(
                env={
                    "CLAUDE_CODE_GIT_BASH_PATH": r"C:\Windows\System32\bash.exe",
                    "ProgramFiles": r"C:\Program Files",
                },
                which_fn=lambda _cmd: r"C:\Windows\Sysnative\bash.exe",
                isfile_fn=lambda p: p in existing,
            )
            self.assertEqual(res, r"C:\Program Files\Git\usr\bin\bash.exe")

            res_env = _harness_platform.resolve_git_bash(
                env={"CLAUDE_CODE_GIT_BASH_PATH": r"C:\Program Files\Git\usr\bin\bash.exe"},
                which_fn=lambda _cmd: None,
                isfile_fn=lambda p: p in existing,
            )
            self.assertEqual(res_env, r"C:\Program Files\Git\usr\bin\bash.exe")

    def test_is_windows_apps_stub(self) -> None:
        self.assertTrue(
            _harness_platform.is_windows_apps_stub(
                r"C:\Users\u\AppData\Local\Microsoft\WindowsApps\python3.exe"
            )
        )
        self.assertTrue(
            _harness_platform.is_windows_apps_stub(
                "/c/Users/u/AppData/Local/Microsoft/WindowsApps/python3.exe"
            )
        )
        self.assertTrue(_harness_platform.is_windows_apps_stub("WindowsApps/python.exe"))
        self.assertFalse(_harness_platform.is_windows_apps_stub("/usr/bin/python3"))
        self.assertFalse(_harness_platform.is_windows_apps_stub(r"C:\Python312\python.exe"))


class TestLocksAndAtomicIO(unittest.TestCase):
    def test_exclusive_lock_mutual_exclusion_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            lock_path = tdir / "nested" / ".state.lock"
            ready_file = tdir / "ready"
            release_file = tdir / "release"

            child_code = (
                "import pathlib, sys, time\n"
                f"sys.path.insert(0, {str(RUNTIME_DIR)!r})\n"
                "import _harness_platform\n"
                "lock_p, ready_p, rel_p = [pathlib.Path(x) for x in sys.argv[1:4]]\n"
                "with _harness_platform.exclusive_lock(lock_p, timeout=5.0):\n"
                "    ready_p.write_text('1', encoding='utf-8')\n"
                "    deadline = time.monotonic() + 10.0\n"
                "    while not rel_p.exists() and time.monotonic() < deadline:\n"
                "        time.sleep(0.02)\n"
            )
            with subprocess.Popen(
                [sys.executable, "-c", child_code, str(lock_path), str(ready_file), str(release_file)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            ) as proc:
                try:
                    deadline = time.monotonic() + 5.0
                    while not ready_file.exists() and time.monotonic() < deadline:
                        if proc.poll() is not None:
                            break
                        time.sleep(0.02)
                    self.assertTrue(ready_file.exists(), "child never acquired lock")

                    with (
                        self.assertRaises(TimeoutError),
                        _harness_platform.exclusive_lock(lock_path, timeout=0.1),
                    ):
                        pass

                    release_file.write_text("1", encoding="utf-8")
                    with _harness_platform.exclusive_lock(lock_path, timeout=5.0):
                        pass
                    out, err = proc.communicate(timeout=5.0)
                    self.assertEqual(proc.returncode, 0, f"child failed: {out} {err}")
                finally:
                    if proc.poll() is None:
                        proc.kill()
                        proc.communicate(timeout=5.0)

    def test_exclusive_lock_win32_branch_no_pre_lock_write(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lock_path = Path(tmp) / "sub" / ".win.lock"
            calls: list[tuple[int, int]] = []

            class FakeMsvcrt:
                LK_NBLCK = 2
                LK_UNLCK = 0

                @staticmethod
                def locking(_fd: int, mode: int, nbytes: int) -> None:
                    calls.append((mode, nbytes))

            with (
                mock.patch.object(_harness_platform, "IS_WINDOWS", True),
                mock.patch.dict(sys.modules, {"msvcrt": FakeMsvcrt}),
                mock.patch("os.write", side_effect=AssertionError("must not write before lock")),
                _harness_platform.exclusive_lock(lock_path, timeout=1.0),
            ):
                self.assertEqual(calls, [(FakeMsvcrt.LK_NBLCK, 1)])
            self.assertEqual(calls, [(FakeMsvcrt.LK_NBLCK, 1), (FakeMsvcrt.LK_UNLCK, 1)])

    def test_atomic_replace_retries_on_permission_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            src = tdir / "src.tmp"
            dst = tdir / "dst.json"
            src.write_bytes(b"payload")

            calls = {"n": 0}
            real_replace = os.replace

            def flaky_replace(s: str, d: str) -> None:
                calls["n"] += 1
                if calls["n"] <= 3:
                    raise PermissionError("sharing violation")
                real_replace(s, d)

            with mock.patch("os.replace", side_effect=flaky_replace):
                _harness_platform.atomic_replace(src, dst, retries=5, base_delay=0.001)

            self.assertEqual(calls["n"], 4)
            self.assertFalse(src.exists())
            self.assertEqual(dst.read_bytes(), b"payload")

    def test_atomic_replace_exhaustion_preserves_src(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            src = tdir / "src.tmp"
            dst = tdir / "dst.json"
            src.write_bytes(b"keep-me")

            with (
                mock.patch("os.replace", side_effect=PermissionError("locked")),
                self.assertRaises(PermissionError),
            ):
                _harness_platform.atomic_replace(src, dst, retries=2, base_delay=0.001)

            self.assertTrue(src.exists())
            self.assertEqual(src.read_bytes(), b"keep-me")

    def test_atomic_write_bytes_text_and_append_bytes_preserve_lf(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            bpath = tdir / "sub" / "data.bin"
            _harness_platform.atomic_write_bytes(bpath, b"\x00\n\x01\n", mode=0o600)
            self.assertEqual(bpath.read_bytes(), b"\x00\n\x01\n")

            tpath = tdir / "sub" / "notes.txt"
            _harness_platform.atomic_write_text(tpath, "line1\n⚠→line2\n")
            raw = tpath.read_bytes()
            self.assertEqual(raw, "line1\n⚠→line2\n".encode())
            self.assertNotIn(b"\r\n", raw)

            apath = tdir / "sub" / "log.jsonl"
            _harness_platform.append_bytes(apath, b'{"a":1}\n')
            _harness_platform.append_bytes(apath, b'{"b":2}\n')
            self.assertEqual(apath.read_bytes(), b'{"a":1}\n{"b":2}\n')

            fail_path = tdir / "sub" / "fail.bin"
            with (
                mock.patch("os.replace", side_effect=PermissionError("denied")),
                self.assertRaises(PermissionError),
            ):
                _harness_platform.atomic_write_bytes(fail_path, b"abc")
            leftovers = [p.name for p in (tdir / "sub").iterdir() if p.name.startswith(".fail.")]
            self.assertEqual(leftovers, [])


class TestSubprocessAndGit(unittest.TestCase):
    def test_run_with_tree_kill_kills_grandchild_on_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pid_file = Path(tmp) / "grandchild.pid"
            child_script = (
                "import pathlib, subprocess, sys, time; "
                "gc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); "
                f"pathlib.Path({str(pid_file)!r}).write_text(str(gc.pid), encoding='utf-8'); "
                "time.sleep(60)"
            )
            with self.assertRaises(subprocess.TimeoutExpired):
                _harness_platform.run_with_tree_kill(
                    [sys.executable, "-c", child_script],
                    tmp,
                    timeout=0.5,
                )

            self.assertTrue(pid_file.exists(), "grandchild pid was not recorded before timeout")
            gc_pid = int(pid_file.read_text(encoding="utf-8").strip())
            deadline = time.monotonic() + 2.0
            while _pid_alive(gc_pid) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertFalse(_pid_alive(gc_pid), f"grandchild {gc_pid} survived tree kill")

    def test_run_with_tree_kill_success(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = _harness_platform.run_with_tree_kill(
                [sys.executable, "-X", "utf8", "-c", "print('hello-⚠')"],
                tmp,
                timeout=5.0,
            )
            self.assertEqual(proc.returncode, 0)
            self.assertEqual(proc.stdout.strip(), "hello-⚠")

    def test_git_hash_object_stdin(self) -> None:
        self.assertEqual(_harness_platform.git_hash_object_stdin(".", (), []), [])
        if shutil.which("git") is None:
            self.skipTest("git not installed")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
            (root / "a.txt").write_bytes(b"alpha\n")
            (root / "sub").mkdir()
            (root / "sub" / "b.txt").write_bytes(b"beta\n")

            shas = _harness_platform.git_hash_object_stdin(
                tmp,
                ("-c", "core.fsmonitor=false", "-c", "core.quotepath=false"),
                ["a.txt", "sub/b.txt"],
            )
            self.assertIsNotNone(shas)
            assert shas is not None
            self.assertEqual(len(shas), 2)
            for rel, sha in zip(["a.txt", "sub/b.txt"], shas):
                expected = subprocess.check_output(
                    ["git", "hash-object", "--no-filters", rel],
                    cwd=tmp,
                    text=True,
                ).strip()
                self.assertEqual(sha, expected)

            self.assertIsNone(
                _harness_platform.git_hash_object_stdin(tmp, (), ["does-not-exist.txt"])
            )


if __name__ == "__main__":
    unittest.main()
