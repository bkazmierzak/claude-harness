"""Cross-platform OS abstraction layer (POSIX + native Windows / Git Bash).

Python 3.9+ stdlib only. Uses named exception tuples rather than `except (A, B):` so
`ruff format` with `target-version = "py314"` stays valid on Python 3.9.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path

IS_WINDOWS: bool = sys.platform == "win32"
O_BINARY: int = getattr(os, "O_BINARY", 0)
UTF8_SUBPROCESS_KWARGS: dict[str, str] = {"encoding": "utf-8", "errors": "replace"}

_STDIO_ERRORS = (OSError, ValueError, AttributeError)
_SUBPROCESS_ERRORS = (OSError, subprocess.SubprocessError)
_LOCK_POLL_INTERVAL_S = 0.02

_MSYS_DRIVE_RE = re.compile(r"^/([A-Za-z])(?:/(.*))?$")
_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:/(.*))?$")
_WIN_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:/$")


def is_windows(platform_name: str | None = None) -> bool:
    return (platform_name or sys.platform) == "win32"


def configure_stdio() -> None:
    for stream, kwargs in (
        (sys.stdin, {"encoding": "utf-8", "errors": "replace"}),
        (sys.stdout, {"encoding": "utf-8", "errors": "replace", "newline": "\n"}),
        (sys.stderr, {"encoding": "utf-8", "errors": "replace", "newline": "\n"}),
    ):
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            with contextlib.suppress(_STDIO_ERRORS):
                reconfig(**kwargs)


def _strip_win32_extended(path: str) -> str:
    if len(path) >= 8 and path[:4] in ("\\\\?\\", "//?/") and path[4:8].upper() in ("UNC\\", "UNC/"):
        return "//" + path[8:].replace("\\", "/")
    if path.startswith(("\\\\?\\", "//?/")):
        return path[4:]
    return path


def _strip_trailing_sep(path: str) -> str:
    if not path or path in ("/", "//") or _WIN_DRIVE_ROOT_RE.match(path):
        return path
    return path.rstrip("/")


def _native_win_temp_base() -> str:
    native = ""
    for var in ("TMPDIR", "TEMP", "TMP"):
        val = os.environ.get(var, "").strip()
        if val and not val.startswith("/"):
            native = val
            break
    if not native:
        native = tempfile.gettempdir()
    cleaned = _strip_win32_extended(native).replace("\\", "/")
    return _strip_trailing_sep(cleaned)


def msys_to_win_path(path: str, *, force_win32: bool | None = None) -> str:
    win = IS_WINDOWS if force_win32 is None else force_win32
    if not win or not path:
        return path

    cleaned = _strip_win32_extended(path).replace("\\", "/")

    match = _MSYS_DRIVE_RE.match(cleaned)
    if match:
        drive = match.group(1).upper()
        rest = match.group(2) or ""
        return f"{drive}:/{rest}" if rest else f"{drive}:/"

    if cleaned == "/tmp" or cleaned.startswith("/tmp/"):
        base_tmp = _native_win_temp_base()
        if cleaned == "/tmp":
            return base_tmp
        rest = cleaned[5:].lstrip("/")
        return f"{base_tmp}/{rest}" if rest else base_tmp

    return cleaned


def resolve_home(override: str = "") -> str:
    if override:
        if IS_WINDOWS:
            return _strip_trailing_sep(msys_to_win_path(override, force_win32=True))
        return override
    if IS_WINDOWS:
        raw = os.environ.get("HOME") or os.environ.get("USERPROFILE") or os.path.expanduser("~")
        return _strip_trailing_sep(msys_to_win_path(raw, force_win32=True))
    return os.path.expanduser("~")


def canonical_path(path: str, *, force_win32: bool | None = None) -> str:
    win = IS_WINDOWS if force_win32 is None else force_win32
    if not win:
        return os.path.realpath(path)

    expanded = msys_to_win_path(path, force_win32=True)
    if IS_WINDOWS:
        resolved = os.path.realpath(expanded)
        return _strip_win32_extended(resolved).replace("\\", "/")

    # POSIX host running with force_win32=True: avoid posixpath.realpath mangling C:/... or //server/...
    if _WIN_DRIVE_RE.match(expanded) or expanded.startswith("//"):
        import ntpath

        normed = ntpath.normpath(expanded).replace("\\", "/")
        if expanded.startswith("//") and not normed.startswith("//"):
            normed = "//" + normed.lstrip("/")
        return normed

    resolved = os.path.realpath(expanded)
    return _strip_win32_extended(resolved).replace("\\", "/")


def path_key_str(path: str, *, force_win32: bool | None = None) -> str:
    win = IS_WINDOWS if force_win32 is None else force_win32
    if win:
        import ntpath

        canon = canonical_path(path, force_win32=True).replace("\\", "/")
        return ntpath.normcase(canon).replace("\\", "/")
    return os.path.realpath(path)


def is_under(path: str, base: str, *, force_win32: bool | None = None) -> bool:
    if not path or not base:
        return False
    win = IS_WINDOWS if force_win32 is None else force_win32
    if win:
        p = _strip_trailing_sep(msys_to_win_path(path, force_win32=True).replace("\\", "/")).casefold()
        b = _strip_trailing_sep(msys_to_win_path(base, force_win32=True).replace("\\", "/")).casefold()
    else:
        p = _strip_trailing_sep(path.replace("\\", "/"))
        b = _strip_trailing_sep(base.replace("\\", "/"))

    if not p or not b:
        return False
    if p == b:
        return True
    if b.endswith("/"):
        return p.startswith(b)
    return p.startswith(b + "/")


def norm_cmd_name(token: str) -> str:
    if not token:
        return ""
    name = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def temp_dirs(*, force_win32: bool | None = None) -> list[str]:
    win = IS_WINDOWS if force_win32 is None else force_win32
    raw_candidates: list[str] = []
    for var in ("TMPDIR", "TEMP", "TMP"):
        val = os.environ.get(var, "").strip()
        if not val:
            continue
        if win and val.startswith("/"):
            continue
        raw_candidates.append(val)

    sys_tmp = tempfile.gettempdir()
    if sys_tmp and not (win and sys_tmp.startswith("/")):
        raw_candidates.append(sys_tmp)

    if win:
        raw_candidates.append(msys_to_win_path("/tmp", force_win32=True))
    else:
        raw_candidates.extend(["/tmp", "/private/tmp"])

    out: list[str] = []
    seen: set[str] = set()
    for raw in raw_candidates:
        resolved = canonical_path(raw, force_win32=win)
        key = path_key_str(resolved, force_win32=win)
        if key not in seen:
            seen.add(key)
            out.append(resolved)
    return out


@contextlib.contextmanager
def exclusive_lock(lock_path: Path | str, timeout: float = 15.0) -> Iterator[None]:
    p = Path(lock_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if not IS_WINDOWS:
        with contextlib.suppress(OSError):
            os.chmod(str(p.parent), 0o700)

    deadline = time.monotonic() + max(0.0, float(timeout))
    locked = False

    if IS_WINDOWS:
        import msvcrt

        fd = os.open(str(p), os.O_CREAT | os.O_RDWR | O_BINARY, 0o600)
        try:
            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for lock {p}") from None
                    time.sleep(_LOCK_POLL_INTERVAL_S)
            yield
        finally:
            if locked:
                with contextlib.suppress(OSError):
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            with contextlib.suppress(OSError):
                os.close(fd)
    else:
        import errno
        import fcntl

        fd = os.open(str(p), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            with contextlib.suppress(OSError):
                os.fchmod(fd, 0o600)
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out waiting for lock {p}") from None
                    time.sleep(_LOCK_POLL_INTERVAL_S)
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EACCES):
                        if time.monotonic() >= deadline:
                            raise TimeoutError(f"Timed out waiting for lock {p}") from None
                        time.sleep(_LOCK_POLL_INTERVAL_S)
                    else:
                        raise
            yield
        finally:
            if locked:
                with contextlib.suppress(OSError):
                    fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)


def atomic_replace(
    src: Path | str,
    dst: Path | str,
    *,
    retries: int = 20,
    base_delay: float = 0.005,
) -> None:
    max_retries = max(0, int(retries))
    src_str = str(src)
    dst_str = str(dst)
    for attempt in range(max_retries + 1):
        try:
            os.replace(src_str, dst_str)
            return
        except PermissionError:
            if attempt >= max_retries:
                raise
            time.sleep(min(0.025, base_delay * (attempt + 1)))


def atomic_write_bytes(
    path: Path | str,
    data: bytes,
    mode: int = 0o600,
    *,
    ensure_dir_mode: int | None = 0o700,
) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if ensure_dir_mode is not None and not IS_WINDOWS:
        with contextlib.suppress(OSError):
            os.chmod(str(p.parent), ensure_dir_mode)

    fd, tmp = tempfile.mkstemp(prefix=f".{p.stem}.", dir=str(p.parent))
    try:
        if not IS_WINDOWS:
            with contextlib.suppress(OSError):
                os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.close(fd)
        fd = -1
        if not IS_WINDOWS:
            os.chmod(tmp, mode)
        atomic_replace(tmp, p)
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def atomic_write_text(
    path: Path | str,
    text: str,
    mode: int = 0o644,
    *,
    ensure_dir_mode: int | None = None,
) -> None:
    atomic_write_bytes(
        path,
        text.encode("utf-8", "surrogateescape"),
        mode=mode,
        ensure_dir_mode=ensure_dir_mode,
    )


def append_bytes(path: Path | str, data: bytes, mode: int = 0o644) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_BINARY, mode)
    try:
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)


def _run_win32_job(
    args: list[str],
    cwd: str,
    *,
    timeout: float,
    env: dict[str, str] | None,
) -> subprocess.CompletedProcess[str]:
    import ctypes
    from ctypes import wintypes

    class _JobBasicLimitInfo(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IoCounters(ctypes.Structure):
        _fields_ = [
            ("ReadOperationCount", ctypes.c_uint64),
            ("WriteOperationCount", ctypes.c_uint64),
            ("OtherOperationCount", ctypes.c_uint64),
            ("ReadTransferCount", ctypes.c_uint64),
            ("WriteTransferCount", ctypes.c_uint64),
            ("OtherTransferCount", ctypes.c_uint64),
        ]

    class _JobExtendedLimitInfo(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JobBasicLimitInfo),
            ("IoInfo", _IoCounters),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    job_ext_limit_info = 9
    job_limit_kill_on_close = 0x2000
    create_suspended = 0x00000004
    create_no_window = 0x08000000

    run_args = list(args)
    if run_args:
        exe = run_args[0]
        resolved = exe
        if not exe.lower().endswith((".cmd", ".bat")):
            search_path = env.get("PATH") if env is not None else None
            found = shutil.which(exe, path=search_path)
            if found:
                resolved = found
        if resolved.lower().endswith((".cmd", ".bat")):
            comspec = (env.get("COMSPEC") if env else None) or os.environ.get("COMSPEC") or "cmd.exe"
            run_args = [comspec, "/d", "/c", resolved, *run_args[1:]]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE
    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        wintypes.LPVOID,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL
    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
    kernel32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateJobObject.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
    ntdll.NtResumeProcess.restype = ctypes.c_long

    job = kernel32.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())

    try:
        info = _JobExtendedLimitInfo()
        info.BasicLimitInformation.LimitFlags = job_limit_kill_on_close
        if not kernel32.SetInformationJobObject(
            job,
            job_ext_limit_info,
            ctypes.byref(info),
            ctypes.sizeof(info),
        ):
            raise ctypes.WinError(ctypes.get_last_error())

        proc = subprocess.Popen(
            run_args,
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            **UTF8_SUBPROCESS_KWARGS,
            env=env,
            creationflags=create_suspended | create_no_window,
        )
        try:
            proc_handle = int(proc._handle)
            if not kernel32.AssignProcessToJobObject(job, proc_handle):
                err = ctypes.get_last_error()
                with contextlib.suppress(OSError):
                    proc.kill()
                with contextlib.suppress(subprocess.TimeoutExpired):
                    proc.communicate(timeout=5)
                raise ctypes.WinError(err)

            nt_status = ntdll.NtResumeProcess(proc_handle)
            if nt_status != 0:
                raise OSError(f"NtResumeProcess failed with status {nt_status:#x}")

            stdout, stderr = proc.communicate(timeout=timeout)
        except BaseException:
            kernel32.TerminateJobObject(job, 1)
            with contextlib.suppress(OSError):
                proc.kill()
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.communicate(timeout=5)
            raise
        return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)
    finally:
        kernel32.CloseHandle(job)


def run_with_tree_kill(
    args: list[str],
    cwd: str,
    *,
    timeout: float,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    if IS_WINDOWS:
        return _run_win32_job(args, cwd, timeout=timeout, env=env)

    import signal

    proc = subprocess.Popen(
        args,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        **UTF8_SUBPROCESS_KWARGS,
        env=env,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except BaseException:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.communicate(timeout=5)
        raise
    return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)


def git_hash_object_stdin(
    root: str,
    safe_git_args: Sequence[str],
    rel_paths: Sequence[str],
    *,
    timeout: float = 10.0,
) -> list[str] | None:
    if not rel_paths:
        return []
    payload = b"\n".join(p.encode("utf-8", "surrogateescape") for p in rel_paths) + b"\n"
    try:
        proc = subprocess.run(
            ["git", *safe_git_args, "hash-object", "--no-filters", "--stdin-paths"],
            cwd=root,
            input=payload,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except _SUBPROCESS_ERRORS:
        return None
    if proc.returncode != 0:
        return None
    shas = proc.stdout.decode("utf-8", "replace").split()
    if len(shas) != len(rel_paths):
        return None
    return shas


def _is_wsl_bash(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    return (
        "/system32/bash.exe" in norm
        or "/sysnative/bash.exe" in norm
        or norm.endswith("/system32/bash")
        or norm.endswith("/sysnative/bash")
    )


def resolve_git_bash(
    *,
    env: Mapping[str, str] | None = None,
    which_fn=shutil.which,
    isfile_fn=os.path.isfile,
) -> str | None:
    if not IS_WINDOWS:
        if isfile_fn("/bin/bash"):
            return "/bin/bash"
        return which_fn("bash")

    import ntpath

    env_map = os.environ if env is None else env
    candidates: list[str] = []

    env_bash = env_map.get("CLAUDE_CODE_GIT_BASH_PATH", "").strip()
    if env_bash:
        candidates.append(env_bash)

    which_bash = which_fn("bash")
    if which_bash:
        candidates.append(which_bash)

    for var in ("ProgramFiles", "PROGRAMFILES", "ProgramFiles(x86)", "PROGRAMFILES(X86)"):
        base = env_map.get(var, "").strip()
        if base:
            candidates.append(ntpath.join(base, "Git", "usr", "bin", "bash.exe"))
            candidates.append(ntpath.join(base, "Git", "bin", "bash.exe"))

    for var in ("LocalAppData", "LOCALAPPDATA"):
        base = env_map.get(var, "").strip()
        if base:
            candidates.append(ntpath.join(base, "Programs", "Git", "usr", "bin", "bash.exe"))
            candidates.append(ntpath.join(base, "Programs", "Git", "bin", "bash.exe"))

    for cand in candidates:
        if cand and not _is_wsl_bash(cand) and isfile_fn(cand):
            return cand
    return None


def is_windows_apps_stub(exe_path: str) -> bool:
    if not exe_path:
        return False
    norm = exe_path.replace("\\", "/").lower()
    if "/microsoft/windowsapps/" in norm or "/windowsapps/" in norm:
        return True
    return norm.startswith("windowsapps/")
