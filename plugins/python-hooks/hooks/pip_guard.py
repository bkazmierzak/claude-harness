"""PreToolUse hook (Bash): stop `pip install` from landing in the base miniconda env.

Denies with a reason Claude can see, unless the command targets a non-base
environment (project venv, named conda env, uv venv, or `--target`/`--prefix`/
`--dry-run`). Never blocks on its own errors: any exception or unparseable
command results in a silent allow.
"""

import json
import os
import re
import shlex
import sys
from typing import Dict, List, Optional, Tuple

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
_SHARED_DIR = os.path.join(_HOOK_DIR, "_shared")
if os.path.isdir(_SHARED_DIR) and _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)

import _harness_platform  # noqa: E402

_harness_platform.configure_stdio()

PIP_EXE_RE = re.compile(r"^pip(?:\d+(?:\.\d+)*)?$", re.IGNORECASE)
PYTHON_EXE_RE = re.compile(r"^(?:python|pypy)(?:\d+(?:\.\d+)*)?$", re.IGNORECASE)
_PY_VERSION_FLAG_RE = re.compile(r"^-[23](?:\.\d+)*(?:-(?:32|64))?$")
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:/")
VENV_DIR_RE = re.compile(r"^\.?venv(?:[-_.].*)?$", re.IGNORECASE)
ENV_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")

REASON = (
    "pip install would target the base miniconda env. Use `uv add` / `uv pip install` "
    "in a project .venv, or `conda activate <env>` first. If installing into the base "
    "env is truly intended, ask the user to run it in their own terminal."
)

_PIP_GLOBAL_VALUE_OPTS = frozenset({
    "--proxy",
    "--retries",
    "--timeout",
    "--exists-action",
    "--trusted-host",
    "--cert",
    "--client-cert",
    "--cache-dir",
    "--log",
    "--python",
    "--keyring-provider",
    "--uploaded-prior-to",
    "--use-feature",
})

_UV_GLOBAL_VALUE_OPTS = frozenset({
    "--project",
    "--directory",
    "-C",
    "--cache-dir",
    "--config-file",
    "--python",
    "--python-preference",
    "--index-url",
    "--default-index",
    "--find-links",
    "-f",
    "--color",
    "--allow-insecure-host",
    "--keyring-provider",
})

_UV_PIP_VALUE_OPTS = frozenset({
    "--python",
    "-p",
    "--cache-dir",
    "--index-url",
    "-i",
    "--extra-index-url",
    "--find-links",
    "-f",
    "--config-file",
    "--color",
})

_SUDO_VALUE_OPTS = frozenset({
    "-u",
    "-g",
    "-C",
    "-D",
    "-h",
    "-p",
    "-r",
    "-t",
    "-T",
    "-U",
    "--user",
    "--group",
    "--chdir",
    "--host",
    "--prompt",
    "--role",
    "--type",
    "--other-user",
})

_CONDA_ROOT_NAMES = frozenset({
    "base",
    "miniconda",
    "miniconda3",
    "anaconda",
    "anaconda3",
    "miniforge",
    "miniforge3",
    "mambaforge",
})


def _scan_backtick(command: str, start: int, in_dq: bool) -> Tuple[int, str]:
    """Scan a `...` command substitution starting at `start`, returning (end_idx, body)."""
    n = len(command)
    j = start + 1
    out: List[str] = []
    while j < n:
        c = command[j]
        if c == "\\":
            if j + 1 >= n:
                raise ValueError("unclosed backtick")
            nxt = command[j + 1]
            if nxt == "\n":
                j += 2
                continue
            if nxt in ("\\", "`", "$") or (in_dq and nxt == '"'):
                out.append(nxt)
                j += 2
                continue
            out.append("\\")
            out.append(nxt)
            j += 2
            continue
        if c == "`":
            return j + 1, "".join(out)
        out.append(c)
        j += 1
    raise ValueError("unclosed backtick")


def _scan_cmdsub_paren(command: str, start: int) -> Tuple[int, str]:
    """Scan a $(...) command substitution starting at `start`, returning (end_idx, body)."""
    n = len(command)
    body_start = start + 2
    j = body_start
    depth = 1
    sub_sq = False
    sub_dq = False
    while j < n:
        c = command[j]
        if sub_sq:
            if c == "'":
                sub_sq = False
            j += 1
        elif sub_dq:
            if c == "\\":
                if j + 1 >= n:
                    raise ValueError("unclosed command substitution")
                j += 2
            elif c == '"':
                sub_dq = False
                j += 1
            elif command[j : j + 2] == "$(":
                j, _ = _scan_cmdsub_paren(command, j)
            elif c == "`":
                j, _ = _scan_backtick(command, j, in_dq=True)
            else:
                j += 1
        else:
            if c == "\\":
                if j + 1 >= n:
                    raise ValueError("unclosed command substitution")
                j += 2
            elif c == "'":
                sub_sq = True
                j += 1
            elif c == '"':
                sub_dq = True
                j += 1
            elif c == "#":
                prev = command[j - 1] if j > 0 else ""
                if j == body_start or prev.isspace() or prev in (";", "&", "|", "(", ")", "`"):
                    while j < n and command[j] != "\n":
                        j += 1
                else:
                    j += 1
            elif command[j : j + 2] == "$(":
                j, _ = _scan_cmdsub_paren(command, j)
            elif c == "`":
                j, _ = _scan_backtick(command, j, in_dq=False)
            elif c == "(":
                depth += 1
                j += 1
            elif c == ")":
                depth -= 1
                j += 1
                if depth == 0:
                    return j, command[body_start : j - 1]
            else:
                j += 1
    raise ValueError("unclosed command substitution")


def _split_segments(command: str) -> List[Tuple[str, List[str]]]:
    """Split shell command into (preceding_separator, argv) pairs, plus '(' / ')' / '__CMDSUB__'."""
    events: List[Tuple[str, List[str]]] = []
    buf: List[str] = []
    pending_cmdsubs: List[str] = []
    sep = ""
    in_sq = False
    in_dq = False
    i = 0
    n = len(command)

    def flush(next_sep: str) -> None:
        nonlocal sep
        raw = "".join(buf).strip()
        buf.clear()
        subs = list(pending_cmdsubs)
        pending_cmdsubs.clear()
        if raw:
            tokens = shlex.split(raw, comments=False, posix=True)
            if tokens:
                events.append((sep, tokens))
        if subs:
            events.append(("__CMDSUB__", subs))
        sep = next_sep

    while i < n:
        ch = command[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            buf.append(ch)
            i += 1
            continue

        if in_dq:
            if ch == "\\":
                if i + 1 >= n:
                    raise ValueError("unclosed double quote")
                nxt = command[i + 1]
                if nxt == "\n":
                    i += 2
                    continue
                buf.append(ch)
                buf.append(nxt)
                i += 2
                continue
            if command[i : i + 2] == "$(":
                i, body = _scan_cmdsub_paren(command, i)
                buf.append("__CMDSUB__")
                if body.strip():
                    pending_cmdsubs.append(body)
                continue
            if ch == "`":
                i, body = _scan_backtick(command, i, in_dq=True)
                buf.append("__CMDSUB__")
                if body.strip():
                    pending_cmdsubs.append(body)
                continue
            if ch == '"':
                in_dq = False
            buf.append(ch)
            i += 1
            continue

        if ch == "\\":
            if i + 1 < n and command[i + 1] == "\n":
                i += 2
                continue
            if i + 1 < n:
                buf.append(ch)
                buf.append(command[i + 1])
                i += 2
                continue
            buf.append(ch)
            i += 1
            continue

        if ch == "'":
            in_sq = True
            buf.append(ch)
            i += 1
            continue

        if ch == '"':
            in_dq = True
            buf.append(ch)
            i += 1
            continue

        if ch == "#":
            prev = command[i - 1] if i > 0 else ""
            if i == 0 or prev.isspace() or prev in (";", "&", "|", "(", ")"):
                while i < n and command[i] != "\n":
                    i += 1
                continue
            buf.append(ch)
            i += 1
            continue

        if ch == "\n":
            flush("\n")
            i += 1
            continue

        two = command[i : i + 2]
        if two in ("&&", "||", "|&", ";;"):
            flush(two)
            i += 2
            continue

        if ch == ";":
            flush(";")
            i += 1
            continue

        if ch == "|":
            flush("|")
            i += 1
            continue

        if ch == "&":
            prev = command[i - 1] if i > 0 else ""
            nxt = command[i + 1] if i + 1 < n else ""
            if prev in (">", "<") or nxt == ">":
                buf.append(ch)
                i += 1
                continue
            flush("&")
            i += 1
            continue

        if ch == "`":
            i, body = _scan_backtick(command, i, in_dq=False)
            buf.append("__CMDSUB__")
            if body.strip():
                pending_cmdsubs.append(body)
            continue

        if ch in ("(", ")"):
            flush("")
            events.append((ch, []))
            i += 1
            continue

        buf.append(ch)
        i += 1

    if in_sq or in_dq:
        raise ValueError("unclosed quote")

    flush("")
    return events


def _exe_basename(exe: str) -> str:
    return _harness_platform.norm_cmd_name(exe)


def _is_nonbase_exe_path(exe: str) -> bool:
    norm = _harness_platform.msys_to_win_path(exe).replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    lowered = [p.lower() for p in parts]

    for idx in range(len(lowered) - 1):
        if lowered[idx + 1] in ("bin", "scripts") and VENV_DIR_RE.match(parts[idx]):
            return True

    for idx, part in enumerate(lowered):
        if part == "envs" and idx + 1 < len(parts):
            env_name = lowered[idx + 1]
            if env_name and env_name != "base":
                return True

    if "/" in norm:
        home = _harness_platform.resolve_home()
        if norm == "~":
            expanded = home
        elif norm.startswith("~/"):
            expanded = os.path.join(home, norm[2:])
        elif os.path.isabs(norm) or _WIN_ABS_RE.match(norm):
            expanded = norm
        else:
            expanded = os.path.abspath(norm)
        env_root = os.path.dirname(os.path.dirname(expanded))
        if os.path.isfile(os.path.join(env_root, "pyvenv.cfg")):
            return True

    return False


def _is_nonbase_prefix(prefix: str) -> bool:
    norm = prefix.replace("\\", "/").rstrip("/")
    if not norm:
        return False
    parts = [p for p in norm.split("/") if p]
    lowered = [p.lower() for p in parts]
    for idx, part in enumerate(lowered):
        if part == "envs" and idx + 1 < len(parts):
            return lowered[idx + 1] != "base"
    base = lowered[-1]
    if base in _CONDA_ROOT_NAMES:
        return False
    return True


def _strip_wrappers(argv: List[str]) -> Tuple[List[str], Dict[str, str]]:
    inline_env: Dict[str, str] = {}
    args = list(argv)

    while args:
        m = ENV_ASSIGN_RE.match(args[0])
        if m:
            inline_env[m.group(1)] = m.group(2)
            args = args[1:]
            continue

        if args[0] == "{":
            args = args[1:]
            continue

        cmd = _exe_basename(args[0])
        if cmd == "env":
            i = 1
            while i < len(args):
                tok = args[i]
                if tok == "--":
                    i += 1
                    break
                if tok in ("-u", "--unset"):
                    if i + 1 < len(args):
                        inline_env[args[i + 1]] = ""
                    i += 2
                    continue
                if tok in ("-C", "--chdir"):
                    i += 2
                    continue
                if tok in ("-S", "--split-string"):
                    if i + 1 < len(args):
                        try:
                            split_tokens = shlex.split(args[i + 1], comments=False, posix=True)
                        except ValueError:
                            return [], inline_env
                        args = split_tokens + args[i + 2 :]
                        i = 0
                        break
                    i += 1
                    continue
                if tok.startswith("--unset="):
                    inline_env[tok.split("=", 1)[1]] = ""
                    i += 1
                    continue
                if tok.startswith("-u") and len(tok) > 2:
                    inline_env[tok[2:]] = ""
                    i += 1
                    continue
                if tok.startswith(("--chdir=", "-C")):
                    i += 1
                    continue
                if tok.startswith("-S") and len(tok) > 2:
                    try:
                        split_tokens = shlex.split(tok[2:], comments=False, posix=True)
                    except ValueError:
                        return [], inline_env
                    args = split_tokens + args[i + 1 :]
                    i = 0
                    break
                m_env = ENV_ASSIGN_RE.match(tok)
                if m_env:
                    inline_env[m_env.group(1)] = m_env.group(2)
                    i += 1
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                break
            else:
                return [], inline_env
            if i != 0 or not args:
                args = args[i:]
            continue

        if cmd == "command":
            i = 1
            while i < len(args):
                tok = args[i]
                if tok == "--":
                    i += 1
                    break
                if tok in ("-v", "-V"):
                    return [], inline_env
                if tok.startswith("-") and not tok.startswith("--") and ("v" in tok[1:] or "V" in tok[1:]):
                    return [], inline_env
                if tok.startswith("-"):
                    i += 1
                    continue
                break
            args = args[i:]
            continue

        if cmd == "exec":
            i = 1
            while i < len(args):
                tok = args[i]
                if tok == "--":
                    i += 1
                    break
                if tok == "-a":
                    i += 2
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                break
            args = args[i:]
            continue

        if cmd in ("nohup", "time", "builtin"):
            i = 1
            while i < len(args):
                tok = args[i]
                if tok == "--":
                    i += 1
                    break
                if tok.startswith("-"):
                    i += 1
                    continue
                break
            args = args[i:]
            continue

        if cmd == "nice":
            i = 1
            while i < len(args):
                tok = args[i]
                if tok == "--":
                    i += 1
                    break
                if tok in ("-n", "--adjustment"):
                    i += 2
                    continue
                if tok.startswith(("-n", "--adjustment=")) or (tok.startswith("-") and tok[1:].isdigit()):
                    i += 1
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                break
            args = args[i:]
            continue

        if cmd == "sudo":
            i = 1
            while i < len(args):
                tok = args[i]
                if tok == "--":
                    i += 1
                    break
                if tok in _SUDO_VALUE_OPTS:
                    i += 2
                    continue
                if any(tok.startswith(opt + "=") for opt in _SUDO_VALUE_OPTS if opt.startswith("--")):
                    i += 1
                    continue
                m_env = ENV_ASSIGN_RE.match(tok)
                if m_env:
                    inline_env[m_env.group(1)] = m_env.group(2)
                    i += 1
                    continue
                if tok.startswith("-"):
                    i += 1
                    continue
                break
            args = args[i:]
            continue

        break

    return args, inline_env


def _pip_install_is_safe(install_args: List[str]) -> bool:
    for idx, tok in enumerate(install_args):
        if tok == "--":
            break
        if tok == "--dry-run":
            return True
        if tok in ("-t", "--target", "--prefix") and idx + 1 < len(install_args):
            return True
        if tok.startswith(("--target=", "--prefix=")):
            return True
        if tok.startswith("-t") and len(tok) > 2:
            return True
    return False


def _check_pip_argv(args: List[str], env_nonbase: bool, exe_nonbase: bool) -> bool:
    i = 0
    subcmd: Optional[str] = None
    while i < len(args):
        tok = args[i]
        if tok == "--":
            i += 1
            break
        if tok in _PIP_GLOBAL_VALUE_OPTS:
            i += 2
            continue
        if any(tok.startswith(opt + "=") for opt in _PIP_GLOBAL_VALUE_OPTS):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcmd = tok.lower()
        i += 1
        break

    if subcmd != "install":
        return True
    if env_nonbase or exe_nonbase:
        return True
    return _pip_install_is_safe(args[i:])


def _check_python_argv(args: List[str], env_nonbase: bool, exe_nonbase: bool) -> bool:
    i = 0
    while i < len(args):
        tok = args[i]
        if tok in ("-", "--") or not tok.startswith("-"):
            return True
        if tok == "-c" or tok.startswith("-c"):
            return True
        if tok == "-m":
            if i + 1 < len(args) and args[i + 1].lower() in ("pip", "pip.__main__"):
                return _check_pip_argv(args[i + 2 :], env_nonbase, exe_nonbase)
            return True
        if tok.startswith("-m") and len(tok) > 2:
            if tok[2:].lower() in ("pip", "pip.__main__"):
                return _check_pip_argv(args[i + 1 :], env_nonbase, exe_nonbase)
            return True
        if tok in ("-W", "-X", "--check-hash-based-pycs"):
            i += 2
            continue
        if tok.startswith(("-W", "-X", "--check-hash-based-pycs=")):
            i += 1
            continue
        if not tok.startswith("--") and "m" in tok[1:]:
            flags = tok[1:]
            m_pos = flags.index("m")
            if m_pos == len(flags) - 1:
                if i + 1 < len(args) and args[i + 1].lower() in ("pip", "pip.__main__"):
                    return _check_pip_argv(args[i + 2 :], env_nonbase, exe_nonbase)
            else:
                if flags[m_pos + 1 :].lower() in ("pip", "pip.__main__"):
                    return _check_pip_argv(args[i + 1 :], env_nonbase, exe_nonbase)
            return True
        i += 1
    return True


def _check_py_launcher_argv(args: List[str], env_nonbase: bool, exe_nonbase: bool) -> bool:
    i = 0
    explicit_version = False
    while i < len(args):
        tok = args[i]
        if _PY_VERSION_FLAG_RE.match(tok):
            explicit_version = True
            i += 1
            continue
        if tok == "-V" and i + 1 < len(args):
            explicit_version = True
            i += 2
            continue
        if tok.startswith("-V:") and len(tok) > 3:
            explicit_version = True
            i += 1
            continue
        if tok in ("--list", "--list-paths", "-0", "-0p"):
            return True
        break
    # On Windows, `py -3` with an explicit version selector ignores VIRTUAL_ENV and targets base Python.
    py_env_nonbase = False if explicit_version else env_nonbase
    return _check_python_argv(args[i:], py_env_nonbase, exe_nonbase)


def _check_uv_argv(args: List[str], inline_env: Dict[str, str]) -> bool:
    i = 0
    subcmd: Optional[str] = None
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return True
        if tok in _UV_GLOBAL_VALUE_OPTS:
            i += 2
            continue
        if any(tok.startswith(opt + "=") for opt in _UV_GLOBAL_VALUE_OPTS if opt.startswith("--")):
            i += 1
            continue
        if tok.startswith("-C") and len(tok) > 2:
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subcmd = tok.lower()
        i += 1
        break

    if subcmd != "pip":
        return True

    subsub: Optional[str] = None
    while i < len(args):
        tok = args[i]
        if tok == "--":
            return True
        if tok in _UV_PIP_VALUE_OPTS:
            i += 2
            continue
        if any(tok.startswith(opt + "=") for opt in _UV_PIP_VALUE_OPTS if opt.startswith("--")):
            i += 1
            continue
        if tok.startswith("-"):
            i += 1
            continue
        subsub = tok.lower()
        i += 1
        break

    if subsub != "install":
        return True

    sys_py = inline_env.get("UV_SYSTEM_PYTHON", os.environ.get("UV_SYSTEM_PYTHON", "")).strip().lower()
    uses_system = sys_py in ("1", "true", "yes")
    rest = args[i:]
    for tok in rest:
        if tok == "--":
            break
        if tok == "--system":
            uses_system = True
            break

    if not uses_system:
        return True
    return _pip_install_is_safe(rest)


def _eval_single(
    argv: List[str],
    env_nonbase: bool,
    depth: int,
    inline_env: Optional[Dict[str, str]] = None,
) -> bool:
    stripped, extra_env = _strip_wrappers(argv)
    if not stripped:
        return True
    merged_env = dict(inline_env or {})
    merged_env.update(extra_env)

    exe = stripped[0]
    base = _exe_basename(exe)
    exe_nonbase = _is_nonbase_exe_path(exe)

    if base in ("sh", "bash", "zsh") and depth < 3:
        i = 1
        while i < len(stripped):
            tok = stripped[i]
            if tok in ("--", "-"):
                break
            if tok == "-c" or (tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]):
                if i + 1 < len(stripped):
                    return _is_allowed(stripped[i + 1], env_nonbase=env_nonbase, depth=depth + 1)
                break
            if tok in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
                i += 2
                continue
            if (
                len(tok) > 2
                and tok[0] in ("-", "+")
                and not tok.startswith("--")
                and tok[-1] in ("o", "O")
            ):
                i += 2
                continue
            if not tok.startswith(("-", "+")):
                break
            i += 1
        return True

    if base in ("conda", "mamba", "micromamba"):
        i = 1
        while i < len(stripped) and stripped[i].startswith("-"):
            i += 1
        if i >= len(stripped) or stripped[i].lower() != "run":
            return True
        i += 1
        run_env: Optional[str] = None
        run_prefix: Optional[str] = None
        while i < len(stripped):
            tok = stripped[i]
            if tok == "--":
                i += 1
                break
            if tok in ("-n", "--name") and i + 1 < len(stripped):
                run_env = stripped[i + 1]
                i += 2
                continue
            if tok.startswith("--name="):
                run_env = tok.split("=", 1)[1]
                i += 1
                continue
            if tok.startswith("-n") and len(tok) > 2:
                run_env = tok[2:]
                i += 1
                continue
            if tok in ("-p", "--prefix") and i + 1 < len(stripped):
                run_prefix = stripped[i + 1]
                i += 2
                continue
            if tok.startswith("--prefix="):
                run_prefix = tok.split("=", 1)[1]
                i += 1
                continue
            if tok.startswith("-p") and len(tok) > 2:
                run_prefix = tok[2:]
                i += 1
                continue
            if tok == "--cwd" and i + 1 < len(stripped):
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue
            break

        inner_nonbase = env_nonbase
        if run_env is not None:
            if run_env.lower() != "base":
                return True
            inner_nonbase = False
        elif run_prefix is not None:
            if _is_nonbase_prefix(run_prefix):
                return True
            inner_nonbase = False

        if i >= len(stripped):
            return True
        return _eval_single(stripped[i:], inner_nonbase, depth, merged_env)

    if base == "uv":
        return _check_uv_argv(stripped[1:], merged_env)

    if PIP_EXE_RE.match(base):
        return _check_pip_argv(stripped[1:], env_nonbase, exe_nonbase)

    if PYTHON_EXE_RE.match(base):
        return _check_python_argv(stripped[1:], env_nonbase, exe_nonbase)

    if base == "py":
        return _check_py_launcher_argv(stripped[1:], env_nonbase, exe_nonbase)

    return True


def _current_nonbase(env_override: Optional[str], base_nonbase: bool) -> bool:
    if env_override is not None:
        return env_override.lower() != "base"
    return base_nonbase


def _is_allowed(command: str, env_nonbase: Optional[bool] = None, depth: int = 0) -> bool:
    if not command or not command.strip():
        return True
    try:
        events = _split_segments(command)
    except ValueError:
        return True

    if env_nonbase is None:
        session_venv = bool(os.environ.get("VIRTUAL_ENV"))
        session_conda = os.environ.get("CONDA_DEFAULT_ENV", "")
        base_nonbase = session_venv or (bool(session_conda) and session_conda.lower() != "base")
    else:
        base_nonbase = env_nonbase

    env_stack: List[Optional[str]] = [None]

    for sep, argv in events:
        if sep == "__CMDSUB__":
            if depth < 8:
                cur_nonbase = _current_nonbase(env_stack[-1], base_nonbase)
                for sub_cmd in argv:
                    if not _is_allowed(sub_cmd, env_nonbase=cur_nonbase, depth=depth + 1):
                        return False
            continue
        if sep == "(":
            env_stack.append(env_stack[-1])
            continue
        if sep == ")":
            if len(env_stack) > 1:
                env_stack.pop()
            else:
                env_stack[0] = None
            continue

        if sep in ("|", "|&", "||", "&"):
            env_stack[-1] = None

        if not argv:
            continue

        try:
            stripped, _ = _strip_wrappers(argv)
        except ValueError:
            return True
        if not stripped:
            continue

        base = _exe_basename(stripped[0])
        if base in ("conda", "mamba", "micromamba"):
            idx = 1
            while idx < len(stripped) and stripped[idx].startswith("-"):
                idx += 1
            if idx < len(stripped):
                sub = stripped[idx].lower()
                if sub == "activate":
                    pos = [tok for tok in stripped[idx + 1 :] if not tok.startswith("-")]
                    target = pos[0] if pos else "base"
                    env_stack[-1] = "base" if target.lower() == "base" else target
                    continue
                if sub == "deactivate":
                    env_stack[-1] = "base"
                    continue

        if stripped[0] in ("source", ".") and len(stripped) >= 2:
            act_norm = stripped[1].replace("\\", "/")
            act_low = act_norm.lower()
            if act_low.endswith("/bin/activate") or act_low.endswith("/scripts/activate"):
                pos_args = [tok for tok in stripped[2:] if not tok.startswith("-")]
                if pos_args:
                    env_stack[-1] = "base" if pos_args[0].lower() == "base" else pos_args[0]
                    continue
                if _is_nonbase_exe_path(stripped[1]):
                    env_stack[-1] = "venv"
                    continue

        cur_nonbase = _current_nonbase(env_stack[-1], base_nonbase)
        if not _eval_single(argv, cur_nonbase, depth):
            return False

    return True


def is_allowed(command: str) -> bool:
    return _is_allowed(command)


def _note_denial(site: str) -> None:
    """Mark the refusal below; site is its literal denial-site ID (DL §4.1). The decision JSON stays
    byte-identical."""


def main() -> None:
    try:
        data = json.load(sys.stdin)
        command = (data.get("tool_input") or {}).get("command") or ""
        if is_allowed(command):
            return
        _note_denial("ph.pip.base_env")
        print(json.dumps({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": REASON,
            }
        }))
    except Exception:
        return


if __name__ == "__main__":
    main()
    sys.exit(0)
