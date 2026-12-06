"""Shared host containment engine (macOS sandbox-exec, Linux bwrap, outer-sandbox inherit).

Python 3.9+ stdlib only. Uses named exception tuples rather than `except (A, B):` so
`ruff format` with `target-version = "py314"` stays valid on Python 3.9.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import _harness_platform  # noqa: E402

SAFE_GIT_ARGS: tuple[str, ...] = ("-c", "core.fsmonitor=false", "-c", "core.quotepath=false")
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
INHERIT_NOTE = (
    "verify: checks ran inside the existing sandbox (nested sandbox-exec is not possible)"
)
WIN32_UNCONTAINED_NOTE = (
    "verify: checks ran WITHOUT OS sandbox containment on native Windows "
    "(opted in via --allow-uncontained-windows; use WSL2 + bwrap for adversarial containment)"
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
WIN32_DENY_READ: tuple[str, ...] = ("~/_netrc", "~/AppData/Roaming/GitHub CLI")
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
    ".claude/plan-state/active.json",
    ".claude/plan-state/active",
)
PLUGIN_PROTECTED_REL: tuple[str, ...] = (
    ".claude/plugins/cache",
    ".claude/plugins/installed_plugins.json",
    ".claude/plugins/known_marketplaces.json",
    ".claude/.claude-harness-hardening.json",
)
HOME_PROTECTED_REL: tuple[str, ...] = (
    ".claude/CLAUDE.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/verify-state",
    *PLUGIN_PROTECTED_REL,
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
    if _harness_platform.is_windows():
        return False
    try:
        import ctypes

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
    if raw.startswith(("~/", "~\\")):
        return os.path.join(home, raw[2:])
    return raw


def add_path_variants(out: list[str], seen: set[str], raw: str) -> None:
    win = _harness_platform.is_windows()
    if win:
        expanded = _harness_platform.msys_to_win_path(raw, force_win32=True)
        canon = _harness_platform.canonical_path(expanded, force_win32=True)
        candidates = (expanded, canon)
    else:
        candidates = (os.path.abspath(raw), os.path.realpath(raw))
    for candidate in candidates:
        if candidate not in seen:
            seen.add(candidate)
            out.append(candidate)


def _resolve_claude_dir(home: str = "", claude_dir: Path | str | None = None) -> Path:
    if claude_dir is not None and str(claude_dir):
        return Path(claude_dir)
    win = _harness_platform.is_windows()
    user_home = _harness_platform.resolve_home()
    if home and _harness_platform.path_key_str(home, force_win32=win) != _harness_platform.path_key_str(
        user_home, force_win32=win
    ):
        return Path(home) / ".claude"
    env_dir = os.environ.get("CLAUDE_DIR") or os.environ.get("CLAUDE_CONFIG_DIR")
    if env_dir:
        return Path(_harness_platform.msys_to_win_path(os.path.expanduser(env_dir), force_win32=win))
    return Path(home or user_home) / ".claude"


def _find_plugin_root_from_file(hook_file: str) -> str | None:
    if not hook_file:
        return None
    for base in (os.path.abspath(hook_file), os.path.realpath(hook_file)):
        cur = Path(base).parent
        while cur != cur.parent:
            if (cur / ".claude-plugin" / "plugin.json").is_file():
                return str(cur)
            cur = cur.parent
    for base in (os.path.abspath(hook_file), os.path.realpath(hook_file)):
        cur = Path(base).parent
        while cur != cur.parent:
            if cur.name == "hooks" and cur.parent.name != "runtime":
                return str(cur.parent)
            cur = cur.parent
    return None


def _extract_install_paths(node: object, out: list[str]) -> None:
    if isinstance(node, dict):
        ip = node.get("installPath")
        if isinstance(ip, str) and ip:
            out.append(ip)
        for val in node.values():
            if isinstance(val, (dict, list)):
                _extract_install_paths(val, out)
    elif isinstance(node, list):
        for item in node:
            if isinstance(item, (dict, list)):
                _extract_install_paths(item, out)


def plugin_root_paths(
    hook_file: str,
    *,
    home: str = "",
    claude_dir: Path | str | None = None,
) -> list[str]:
    """Resolve dynamic plugin root paths to tamper-protect (explicitly excluding plugins/data/**)."""
    cdir = _resolve_claude_dir(home, claude_dir)
    data_dir = str(cdir / "plugins" / "data")
    data_variants: list[str] = []
    seen_data: set[str] = set()
    add_path_variants(data_variants, seen_data, data_dir)

    candidates: list[str] = []
    seen: set[str] = set()

    from_file = _find_plugin_root_from_file(hook_file)
    if from_file:
        add_path_variants(candidates, seen, from_file)

    env_root = os.environ.get("CLAUDE_PLUGIN_ROOT")
    if env_root:
        add_path_variants(candidates, seen, env_root)

    add_path_variants(candidates, seen, str(cdir / "plugins" / "cache"))

    installed_json = cdir / "plugins" / "installed_plugins.json"
    try:
        raw_installed = json.loads(installed_json.read_text(encoding="utf-8"))
    except SETTINGS_ERRORS:
        raw_installed = None
    if raw_installed is not None:
        install_paths: list[str] = []
        _extract_install_paths(raw_installed, install_paths)
        for ip in install_paths:
            add_path_variants(candidates, seen, os.path.expanduser(ip))

    return [p for p in candidates if not _is_under_any(p, data_variants)]


def deny_read_paths(home: str) -> list[str]:
    entries: list[str] = list(DENY_READ)
    if _harness_platform.is_windows():
        entries.extend(WIN32_DENY_READ)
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
    for tmp in _harness_platform.temp_dirs(force_win32=_harness_platform.is_windows()):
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
    win = _harness_platform.is_windows()
    return any(_harness_platform.is_under(path, base, force_win32=win) for base in bases)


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


run_with_pgkill = _harness_platform.run_with_tree_kill


def win32_uncontained_opted_in(
    home: str = "",
    *,
    claude_dir: Path | str | None = None,
) -> bool:
    if os.environ.get("CLAUDE_HARNESS_ALLOW_UNCONTAINED_WINDOWS") == "1":
        return True
    cdir = _resolve_claude_dir(home, claude_dir)
    hardening_path = cdir / ".claude-harness-hardening.json"
    try:
        raw = json.loads(hardening_path.read_text(encoding="utf-8"))
    except SETTINGS_ERRORS:
        return False
    return isinstance(raw, dict) and raw.get("allow_uncontained_windows") is True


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
    claude_dir: Path | str | None = None,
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

    if _harness_platform.is_windows():
        if win32_uncontained_opted_in(home, claude_dir=claude_dir):
            if noted is None or not noted:
                print(WIN32_UNCONTAINED_NOTE, file=sys.stderr)
                if noted is not None:
                    noted.append(True)
            return run_with_pgkill(args, cwd, timeout=timeout, env=env)
        raise ContainmentUnavailable(
            "No OS sandbox containment available on native Windows. "
            "Re-run 'claude-harness harden --allow-uncontained-windows' "
            "(or set CLAUDE_HARNESS_ALLOW_UNCONTAINED_WINDOWS=1) to run uncontained, "
            "or run inside WSL2 + bwrap for OS-level containment."
        )

    raise ContainmentUnavailable
