"""Shared host containment engine (macOS sandbox-exec, Linux bwrap, outer-sandbox inherit).

Python 3.9+ stdlib only. Uses named exception tuples rather than `except (A, B):` so
`ruff format` with `target-version = "py314"` stays valid on Python 3.9.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

SAFE_GIT_ARGS: tuple[str, ...] = ("-c", "core.fsmonitor=false", "-c", "core.quotepath=false")
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
INHERIT_NOTE = (
    "verify: checks ran inside the existing sandbox (nested sandbox-exec is not possible)"
)

DENY_READ: tuple[str, ...] = (
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.config/gh",
    "~/.kube",
    "~/.npmrc",
    "~/.netrc",
    "~/.claude/verify-state",
)
ALLOW_WRITE_DEFAULT: tuple[str, ...] = ("~/.cache/uv", "~/.npm", "~/.cache/huggingface")

ROOT_PROTECTED_REL: tuple[str, ...] = (
    ".git/config",
    ".git/hooks",
    ".claude/settings.json",
    ".claude/settings.local.json",
)
LOCK_PROTECTED_REL: tuple[str, ...] = (
    "justfile",
    "Justfile",
    ".justfile",
    "lefthook.yml",
    "sgconfig.yml",
    "ruff.toml",
    "pyrightconfig.json",
    "pytest.ini",
    "rules",
    "scripts/hooks",
    "scripts/blind-diff-review.sh",
    "scripts/verify-selftest.sh",
    ".claude/agents",
    ".claude/skills",
    ".basedpyright",
    ".claude/verification.lock",
)
HOME_PROTECTED_REL: tuple[str, ...] = (
    ".claude",
    ".local/share/claude-harness",
    ".local/bin/claude-harness",
)

SANDBOX_CHECK_ERRORS = (OSError, AttributeError, ValueError)
SETTINGS_ERRORS = (OSError, ValueError)
SUBPROCESS_ERRORS = (OSError, subprocess.SubprocessError)

SECRET_ENV_TOKENS = frozenset(
    {
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "CREDENTIAL",
        "CREDENTIALS",
        "APIKEY",
        "AUTH",
        "COOKIE",
    }
)
KEY_PREFIX_TOKENS = frozenset({"API", "ACCESS", "PRIVATE", "SECRET", "SESSION", "SIGNING"})
SECRET_ENV_PREFIXES = ("AWS_", "AZURE_", "GCP_", "ANTHROPIC_", "OPENAI_")


class ContainmentUnavailable(Exception):
    """Raised when neither an outer sandbox nor sandbox-exec/bwrap is available."""


def is_secret_env(name: str) -> bool:
    upper = name.upper()
    if upper == "NETRC" or upper.startswith(SECRET_ENV_PREFIXES):
        return True
    tokens = [tok for tok in upper.split("_") if tok]
    for index, tok in enumerate(tokens):
        if tok in SECRET_ENV_TOKENS:
            return True
        if tok == "KEY" and index > 0 and tokens[index - 1] in KEY_PREFIX_TOKENS:
            return True
    return False


def sanitized_env(extra_env: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not is_secret_env(k)}
    if extra_env:
        env.update(extra_env)
    return env


def in_sandbox() -> bool:
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        fn = libc.sandbox_check
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        fn.restype = ctypes.c_int
        return int(fn(os.getpid(), None, 0)) == 1
    except SANDBOX_CHECK_ERRORS:
        return False


def expand_home(raw: str, home: str) -> str:
    if raw == "~":
        return home
    if raw.startswith("~/"):
        return os.path.join(home, raw[2:])
    return raw


def add_path_variants(out: list[str], seen: set[str], raw: str) -> None:
    for candidate in (os.path.abspath(raw), os.path.realpath(raw)):
        if candidate not in seen:
            seen.add(candidate)
            out.append(candidate)


def deny_read_paths(home: str) -> list[str]:
    entries: list[str] = list(DENY_READ)
    settings_path = Path(home) / ".claude" / "settings.json"
    try:
        data = json.loads(settings_path.read_text(encoding="utf-8"))
    except SETTINGS_ERRORS:
        data = None
    if isinstance(data, dict):
        sandbox = data.get("sandbox")
        fs = sandbox.get("filesystem") if isinstance(sandbox, dict) else None
        extra = fs.get("denyRead") if isinstance(fs, dict) else None
        if isinstance(extra, list):
            entries.extend(item for item in extra if isinstance(item, str) and item)
    out: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        add_path_variants(out, seen, expand_home(entry, home))
    return out


def _git_common_dir(root: str, timeout: float = 3.0) -> str | None:
    try:
        common = run_with_pgkill(
            ["git", *SAFE_GIT_ARGS, "rev-parse", "--git-common-dir"],
            root,
            timeout=timeout,
        )
    except SUBPROCESS_ERRORS:
        return None
    if common.returncode != 0:
        return None
    raw_common = common.stdout.strip()
    if not raw_common:
        return None
    return raw_common if os.path.isabs(raw_common) else os.path.join(root, raw_common)


def allow_write_paths(
    root: str,
    home: str,
    allow_write: Sequence[str] = (),
    *,
    git_common_dir: str | None = None,
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    if allow_write:
        for entry in allow_write:
            if entry:
                add_path_variants(out, seen, expand_home(entry, home))
        return out
    add_path_variants(out, seen, root)
    if git_common_dir:
        add_path_variants(out, seen, git_common_dir)
    tmp = os.environ.get("TMPDIR") or tempfile.gettempdir()
    add_path_variants(out, seen, tmp)
    for entry in ALLOW_WRITE_DEFAULT:
        add_path_variants(out, seen, expand_home(entry, home))
    return out


def deny_write_paths(
    root: str,
    home: str,
    *,
    git_common_dir: str | None = None,
    extra_deny_write: Sequence[str] = (),
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()

    root_bases: list[str] = []
    seen_roots: set[str] = set()
    add_path_variants(root_bases, seen_roots, root)
    for base in root_bases:
        for rel in ROOT_PROTECTED_REL:
            add_path_variants(out, seen, os.path.join(base, rel))

    if (Path(root) / ".claude" / "verification.lock").is_file():
        for base in root_bases:
            for rel in LOCK_PROTECTED_REL:
                add_path_variants(out, seen, os.path.join(base, rel))

    if git_common_dir:
        common_bases: list[str] = []
        seen_commons: set[str] = set()
        add_path_variants(common_bases, seen_commons, git_common_dir)
        for base in common_bases:
            add_path_variants(out, seen, os.path.join(base, "config"))
            add_path_variants(out, seen, os.path.join(base, "hooks"))

    home_bases: list[str] = []
    seen_homes: set[str] = set()
    add_path_variants(home_bases, seen_homes, home)
    for base in home_bases:
        for rel in HOME_PROTECTED_REL:
            add_path_variants(out, seen, os.path.join(base, rel))

    for entry in extra_deny_write:
        if entry:
            add_path_variants(out, seen, expand_home(entry, home))

    return out


def sandbox_profile_args(
    root: str,
    home: str,
    *,
    allow_write: Sequence[str] = (),
    extra_deny_write: Sequence[str] = (),
    git_common_dir: str | None = None,
) -> list[str]:
    params: list[str] = []

    deny_read_clauses: list[str] = []
    for index, path in enumerate(deny_read_paths(home)):
        key = f"DR{index}"
        params.extend(["-D", f"{key}={path}"])
        deny_read_clauses.append(f'(subpath (param "{key}"))')

    allow_clauses: list[str] = []
    for index, path in enumerate(
        allow_write_paths(root, home, allow_write=allow_write, git_common_dir=git_common_dir)
    ):
        key = f"AW{index}"
        params.extend(["-D", f"{key}={path}"])
        allow_clauses.append(f'(subpath (param "{key}"))')
    allow_clauses.extend(
        [
            '(literal "/dev/null")',
            '(literal "/dev/zero")',
            '(literal "/dev/tty")',
            '(literal "/dev/dtracehelper")',
            '(regex #"^/dev/fd/")',
        ]
    )

    deny_write_clauses: list[str] = []
    for index, path in enumerate(
        deny_write_paths(
            root,
            home,
            git_common_dir=git_common_dir,
            extra_deny_write=extra_deny_write,
        )
    ):
        key = f"DW{index}"
        params.extend(["-D", f"{key}={path}"])
        deny_write_clauses.append(f'(subpath (param "{key}"))')

    # Last matching rule wins in Apple SBPL (version 1): post-allow denyWrite MUST follow allow.
    profile = (
        "(version 1)(allow default)(deny network*)"
        f"(deny file-read* {' '.join(deny_read_clauses)})"
        "(deny file-write*)"
        f"(allow file-write* {' '.join(allow_clauses)})"
        f"(deny file-write* {' '.join(deny_write_clauses)})"
    )
    return ["-p", profile, *params]


def _is_under_any(path: str, bases: Sequence[str]) -> bool:
    for base in bases:
        b = base.rstrip("/") or "/"
        if path == b or path.startswith(b + "/"):
            return True
    return False


def bwrap_args(
    bwrap_bin: str,
    root: str,
    home: str,
    *,
    allow_write: Sequence[str] = (),
    extra_deny_write: Sequence[str] = (),
    git_common_dir: str | None = None,
) -> list[str]:
    cmd = [bwrap_bin, "--unshare-net", "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"]
    allowed_real: list[str] = []
    seen_binds: set[str] = set()
    for aw in allow_write_paths(root, home, allow_write=allow_write, git_common_dir=git_common_dir):
        if os.path.exists(aw):
            real_aw = os.path.realpath(aw)
            if real_aw not in seen_binds:
                seen_binds.add(real_aw)
                allowed_real.append(real_aw)
                cmd.extend(["--bind", real_aw, real_aw])

    seen_ro: set[str] = set()
    for dw in deny_write_paths(
        root,
        home,
        git_common_dir=git_common_dir,
        extra_deny_write=extra_deny_write,
    ):
        if os.path.exists(dw):
            real_dw = os.path.realpath(dw)
            if real_dw not in seen_ro and _is_under_any(real_dw, allowed_real):
                seen_ro.add(real_dw)
                cmd.extend(["--ro-bind", real_dw, real_dw])

    seen_dr: set[str] = set()
    for dr in deny_read_paths(home):
        if not os.path.exists(dr):
            continue
        real_dr = os.path.realpath(dr)
        if real_dr in seen_dr:
            continue
        seen_dr.add(real_dr)
        if os.path.isdir(real_dr):
            cmd.extend(["--tmpfs", real_dr])
        elif os.path.isfile(real_dr):
            cmd.extend(["--ro-bind", "/dev/null", real_dr])

    return cmd


def run_with_pgkill(
    args: list[str],
    cwd: str,
    *,
    timeout: float,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.Popen(
        args,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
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


def run_contained(
    args: list[str],
    *,
    cwd: str,
    root: str,
    home: str,
    timeout: float,
    allow_write: Sequence[str] = (),
    extra_deny_write: Sequence[str] = (),
    extra_env: dict[str, str] | None = None,
    noted: list[bool] | None = None,
    sandbox_exec: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = sanitized_env(extra_env)
    if in_sandbox():
        if noted is None or not noted:
            print(INHERIT_NOTE, file=sys.stderr)
            if noted is not None:
                noted.append(True)
        return run_with_pgkill(args, cwd, timeout=timeout, env=env)

    sb_bin = SANDBOX_EXEC if sandbox_exec is None else sandbox_exec
    if os.path.isfile(sb_bin) and os.access(sb_bin, os.X_OK):
        common_dir = _git_common_dir(root, timeout=min(timeout, 3.0))
        sb_args = sandbox_profile_args(
            root,
            home,
            allow_write=allow_write,
            extra_deny_write=extra_deny_write,
            git_common_dir=common_dir,
        )
        return run_with_pgkill([sb_bin, *sb_args, *args], cwd, timeout=timeout, env=env)

    if sandbox_exec in (None, SANDBOX_EXEC):
        bwrap_bin = shutil.which("bwrap")
        if bwrap_bin:
            common_dir = _git_common_dir(root, timeout=min(timeout, 3.0))
            bw_args = bwrap_args(
                bwrap_bin,
                root,
                home,
                allow_write=allow_write,
                extra_deny_write=extra_deny_write,
                git_common_dir=common_dir,
            )
            return run_with_pgkill([*bw_args, "--", *args], cwd, timeout=timeout, env=env)

    raise ContainmentUnavailable
