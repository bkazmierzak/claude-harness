"""PostToolUse hook (Edit|Write|MultiEdit): ruff-fix and format edited Python files.

Opt-in per project: only runs when a ruff config (ruff.toml, .ruff.toml, or a
pyproject.toml with a [tool.ruff] table) is found between the file and the repo
root, so repos that don't use ruff are never reformatted. Prefers the project's
locked ruff (.venv or uv.lock) over PATH ruff. Unfixable lint findings are
returned to Claude as additional context. Never fails the tool call.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import List, Optional

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
_SHARED_DIR = os.path.join(_HOOK_DIR, "_shared")
if os.path.isdir(_SHARED_DIR) and _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)

import _harness_contain  # noqa: E402
import _harness_platform  # noqa: E402

_harness_platform.configure_stdio()

_SUBPROCESS_ERRORS = (OSError, subprocess.SubprocessError)
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:/")

try:
    import tomllib  # Python 3.11+
except ImportError:
    tomllib = None  # type: ignore[assignment]

MAX_REPORT_LINES = 20


def _strip_toml_comments_and_multiline(text: str) -> str:
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if text[i : i + 3] == '"""':
            i += 3
            while i < n:
                if text[i] == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        out.append("\n")
                    i += 2
                    continue
                if text[i : i + 3] == '"""':
                    i += 3
                    while i < n and text[i] == '"':
                        i += 1
                    out.append('""')
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue

        if text[i : i + 3] == "'''":
            i += 3
            while i < n:
                if text[i : i + 3] == "'''":
                    i += 3
                    while i < n and text[i] == "'":
                        i += 1
                    out.append("''")
                    break
                if text[i] == "\n":
                    out.append("\n")
                i += 1
            continue

        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(text[i])
                    i += 1
                    continue
                i += 1
                if c == '"' or c == "\n":
                    break
            continue

        if ch == "'":
            out.append(ch)
            i += 1
            while i < n:
                c = text[i]
                out.append(c)
                i += 1
                if c == "'" or c == "\n":
                    break
            continue

        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _split_dotted_key(expr: str) -> List[str]:
    parts: List[str] = []
    buf: List[str] = []
    in_dq = False
    in_sq = False
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if in_dq:
            if ch == "\\" and i + 1 < n:
                buf.append(expr[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue
        if in_sq:
            if ch == "'":
                in_sq = False
                i += 1
                continue
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == ".":
            parts.append("".join(buf).strip())
            buf.clear()
            i += 1
            continue
        buf.append(ch)
        i += 1
    parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _find_unquoted_char(s: str, target: str) -> int:
    in_dq = False
    in_sq = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch == target:
                return i
        i += 1
    return -1


def _update_bracket_depth(s: str, depth: int) -> int:
    in_dq = False
    in_sq = False
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
        elif in_sq:
            if ch == "'":
                in_sq = False
        else:
            if ch == '"':
                in_dq = True
            elif ch == "'":
                in_sq = True
            elif ch in ("[", "{"):
                depth += 1
            elif ch in ("]", "}"):
                depth = max(0, depth - 1)
        i += 1
    return depth


def _unquote_toml_string(val: str) -> Optional[str]:
    s = val.strip()
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out: List[str] = []
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                out.append(inner[i + 1])
                i += 2
            else:
                out.append(inner[i])
                i += 1
        return "".join(out)
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1]
    return None


def _inline_table_has_key(rhs: str, target_key: str) -> bool:
    s = rhs.lstrip()
    if not s.startswith("{"):
        return False
    brace_depth = 0
    in_dq = False
    in_sq = False
    reading_key = False
    key_buf: List[str] = []
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_dq:
            if reading_key and brace_depth == 1:
                key_buf.append(ch)
            if ch == "\\" and i + 1 < n:
                if reading_key and brace_depth == 1:
                    key_buf.append(s[i + 1])
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if in_sq:
            if reading_key and brace_depth == 1:
                key_buf.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == '"':
            in_dq = True
            if reading_key and brace_depth == 1:
                key_buf.append(ch)
            i += 1
            continue
        if ch == "'":
            in_sq = True
            if reading_key and brace_depth == 1:
                key_buf.append(ch)
            i += 1
            continue
        if brace_depth == 0:
            if ch == "{":
                brace_depth = 1
                reading_key = True
                key_buf.clear()
            i += 1
            continue
        if brace_depth == 1:
            if reading_key:
                if ch == "=":
                    parts = _split_dotted_key("".join(key_buf))
                    if parts and parts[0] == target_key:
                        return True
                    reading_key = False
                    key_buf.clear()
                elif ch == "}":
                    return False
                else:
                    key_buf.append(ch)
            else:
                if ch in ("{", "["):
                    brace_depth += 1
                elif ch == "}":
                    return False
                elif ch == ",":
                    reading_key = True
                    key_buf.clear()
            i += 1
            continue
        if ch in ("{", "["):
            brace_depth += 1
        elif ch in ("}", "]"):
            brace_depth -= 1
        i += 1
    return False


def _pyproject_has_ruff_fallback(text: str) -> bool:
    cleaned = _strip_toml_comments_and_multiline(text)
    current_table: List[str] = []
    depth = 0
    for line in cleaned.splitlines():
        s = line.strip()
        if not s:
            continue
        if depth == 0:
            if s.startswith("[[") and s.endswith("]]") and len(s) >= 4:
                hdr = _split_dotted_key(s[2:-2])
                if hdr[:2] == ["tool", "ruff"]:
                    return True
                current_table = hdr
                continue
            if s.startswith("[") and s.endswith("]") and len(s) >= 2:
                hdr = _split_dotted_key(s[1:-1])
                if hdr[:2] == ["tool", "ruff"]:
                    return True
                current_table = hdr
                continue
            eq = _find_unquoted_char(s, "=")
            if eq != -1:
                lhs, rhs = s[:eq], s[eq + 1 :]
                full_key = current_table + _split_dotted_key(lhs)
                if full_key[:2] == ["tool", "ruff"]:
                    return True
                if full_key == ["tool"] and _inline_table_has_key(rhs, "ruff"):
                    return True
                depth = _update_bracket_depth(rhs, depth)
                continue
        depth = _update_bracket_depth(s, depth)
    return False


def _pyproject_has_ruff(pyproject: Path) -> bool:
    if not pyproject.is_file():
        return False
    try:
        text = pyproject.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return False
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
            tool = data.get("tool")
            return isinstance(tool, dict) and "ruff" in tool
        except Exception:
            return False
    return _pyproject_has_ruff_fallback(text)


def _uv_lock_ruff_version_fallback(text: str) -> Optional[str]:
    cleaned = _strip_toml_comments_and_multiline(text)
    in_package = False
    pkg_name: Optional[str] = None
    pkg_version: Optional[str] = None
    depth = 0
    for line in cleaned.splitlines():
        s = line.strip()
        if not s:
            continue
        if depth == 0:
            if s.startswith("["):
                if in_package and pkg_name == "ruff" and pkg_version:
                    return pkg_version
                pkg_name = None
                pkg_version = None
                if s.startswith("[[") and s.endswith("]]") and len(s) >= 4:
                    in_package = _split_dotted_key(s[2:-2]) == ["package"]
                else:
                    in_package = False
                continue
            eq = _find_unquoted_char(s, "=")
            if eq != -1:
                lhs, rhs = s[:eq], s[eq + 1 :]
                if in_package:
                    kp = _split_dotted_key(lhs)
                    if kp == ["name"]:
                        pkg_name = _unquote_toml_string(rhs)
                    elif kp == ["version"]:
                        pkg_version = _unquote_toml_string(rhs)
                    if pkg_name == "ruff" and pkg_version:
                        return pkg_version
                depth = _update_bracket_depth(rhs, depth)
                continue
        depth = _update_bracket_depth(s, depth)
    if in_package and pkg_name == "ruff" and pkg_version:
        return pkg_version
    return None


_UVLOCK_CACHE_ERRORS = (OSError, ValueError, TypeError)
_UVLOCK_CACHE_MAX = 64


def _uvlock_cache_path() -> Optional[Path]:
    tmp = _harness_platform.msys_to_win_path(
        os.environ.get("TMPDIR") or os.environ.get("TEMP") or os.environ.get("TMP") or tempfile.gettempdir()
    )
    if not tmp:
        return None
    uid = str(os.getuid()) if hasattr(os, "getuid") else "user"
    return Path(tmp) / f"claude-harness-uvlock-{uid}.json"


def _read_uvlock_cache(cache_path: Path) -> dict:
    try:
        st = cache_path.lstat()
        if os.path.islink(str(cache_path)):
            return {}
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            return {}
        raw = json.loads(cache_path.read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except _UVLOCK_CACHE_ERRORS:
        return {}


def _write_uvlock_cache(cache_path: Path, data: dict) -> None:
    try:
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        trimmed = dict(list(data.items())[-_UVLOCK_CACHE_MAX:])
        fd, tmp = tempfile.mkstemp(prefix=".uvlock-cache-", dir=str(cache_path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(trimmed, fh, sort_keys=True)
            if not _harness_platform.IS_WINDOWS:
                os.chmod(tmp, 0o600)
            _harness_platform.atomic_replace(tmp, str(cache_path))
        except BaseException:
            with suppress(OSError):
                os.remove(tmp)
            raise
    except _UVLOCK_CACHE_ERRORS:
        return


def _uv_lock_ruff_version(uv_lock: Path) -> Optional[str]:
    try:
        st = uv_lock.stat()
        if not uv_lock.is_file():
            return None
        key = _harness_platform.path_key_str(str(uv_lock))
        mtime_ns = int(st.st_mtime_ns)
        size = int(st.st_size)
    except OSError:
        return None

    cache_path = _uvlock_cache_path()
    cache_data: dict = {}
    if cache_path is not None:
        cache_data = _read_uvlock_cache(cache_path)
        entry = cache_data.get(key)
        if (
            isinstance(entry, dict)
            and entry.get("mtime_ns") == mtime_ns
            and entry.get("size") == size
            and "version" in entry
        ):
            cached_ver = entry.get("version")
            return cached_ver if isinstance(cached_ver, str) or cached_ver is None else None

    try:
        text = uv_lock.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    ver: Optional[str] = None
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
            for pkg in data.get("package", []):
                if isinstance(pkg, dict) and pkg.get("name") == "ruff":
                    raw_ver = pkg.get("version")
                    if isinstance(raw_ver, str) and raw_ver:
                        ver = raw_ver
                        break
        except Exception:
            ver = None
    else:
        ver = _uv_lock_ruff_version_fallback(text)

    if cache_path is not None:
        cache_data[key] = {"mtime_ns": mtime_ns, "size": size, "version": ver}
        _write_uvlock_cache(cache_path, cache_data)
    return ver


def find_ruff_config(start: Path) -> Optional[Path]:
    for folder in (start, *start.parents):
        if (folder / "ruff.toml").is_file() or (folder / ".ruff.toml").is_file():
            return folder
        if _pyproject_has_ruff(folder / "pyproject.toml"):
            return folder
        if (folder / ".git").exists():
            return None
    return None


def resolve_ruff(start: Path) -> Optional[List[str]]:
    win = _harness_platform.is_windows() or _harness_platform.IS_WINDOWS
    for folder in (start, *start.parents):
        candidates = (
            (folder / ".venv" / "Scripts" / "ruff.exe", folder / ".venv" / "bin" / "ruff")
            if win
            else (folder / ".venv" / "bin" / "ruff", folder / ".venv" / "Scripts" / "ruff.exe")
        )
        for cand in candidates:
            if cand.is_file() and (win or os.access(str(cand), os.X_OK)):
                return [str(cand)]
        uv_lock = folder / "uv.lock"
        if _uv_lock_ruff_version(uv_lock) is not None:
            uv = shutil.which("uv")
            return [uv, "run", "--frozen", "--offline", "ruff"] if uv else None
        if (folder / ".git").exists():
            break
    path_ruff = shutil.which("ruff")
    return [path_ruff] if path_ruff else None


def _find_git_root(start: Path) -> Optional[Path]:
    for folder in (start, *start.parents):
        if (folder / ".git").exists():
            return folder
    return None


def _is_abs_path(path: str) -> bool:
    norm = _harness_platform.msys_to_win_path(path).replace("\\", "/")
    return os.path.isabs(path) or bool(_WIN_ABS_RE.match(norm))


def _is_under(path: str, base: str) -> bool:
    return _harness_platform.is_under(path, base)


def _which_trusted(name: str, root: Path) -> Optional[str]:
    if not name or "/" in name or "\\" in name:
        return None
    try:
        root_real = _harness_platform.canonical_path(str(root))
    except OSError:
        return None
    trusted: List[str] = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not _is_abs_path(entry):
            continue
        try:
            entry_real = _harness_platform.canonical_path(entry)
        except OSError:
            continue
        if _is_under(entry_real, root_real):
            continue
        trusted.append(entry)
    if not trusted:
        return None
    return shutil.which(name, path=os.pathsep.join(trusted))


def _expected_ruff_version(start: Path, ruff_cmd: List[str]) -> Optional[str]:
    for folder in (start, *start.parents):
        ver = _uv_lock_ruff_version(folder / "uv.lock")
        if ver is not None:
            return ver
        if (folder / ".git").exists():
            break
    exe = Path(ruff_cmd[0].replace("\\", "/"))
    if exe.name.lower().startswith("ruff") and exe.parent.name in ("bin", "Scripts"):
        venv_root = exe.parent.parent
        for pattern in (
            "lib/python*/site-packages/ruff-*.dist-info/METADATA",
            "Lib/site-packages/ruff-*.dist-info/METADATA",
            "lib/site-packages/ruff-*.dist-info/METADATA",
        ):
            for meta in venv_root.glob(pattern):
                try:
                    for line in meta.read_text(encoding="utf-8", errors="ignore").splitlines():
                        if line.startswith("Version:"):
                            val = line.split(":", 1)[1].strip()
                            if val:
                                return val
                except OSError:
                    continue
    return None


def _trusted_matching_path_ruff(start: Path, root: Path, ruff_cmd: List[str]) -> Optional[str]:
    expected = _expected_ruff_version(start, ruff_cmd)
    if not expected:
        return None
    candidate = _which_trusted("ruff", root)
    if not candidate:
        return None
    try:
        out = subprocess.run(
            [candidate, "--version"],
            capture_output=True,
            text=True,
            **_harness_platform.UTF8_SUBPROCESS_KWARGS,
            timeout=3,
            check=False,
        )
    except _SUBPROCESS_ERRORS:
        return None
    if out.returncode != 0:
        return None
    m = re.search(r"\b(\d+\.\d+\.\d+)\b", out.stdout or "")
    if m and m.group(1) == expected:
        return candidate
    return None


def _needs_containment(ruff_cmd: List[str], root: Path) -> bool:
    exe_name = _harness_platform.norm_cmd_name(ruff_cmd[0])
    if exe_name == "uv" or len(ruff_cmd) > 1:
        return True
    try:
        exe_real = _harness_platform.canonical_path(ruff_cmd[0])
        root_real = _harness_platform.canonical_path(str(root))
    except OSError:
        return True
    if _is_under(exe_real, root_real):
        return True
    return ".venv" in Path(ruff_cmd[0].replace("\\", "/")).parts


def run(ruff_cmd: List[str], *args: str, cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*ruff_cmd, *args],
        capture_output=True,
        text=True,
        **_harness_platform.UTF8_SUBPROCESS_KWARGS,
        timeout=9,
        cwd=cwd,
    )


def _run_step(
    ruff_cmd: List[str],
    *args: str,
    cwd: str,
    root: Path,
    resolved: Path,
    contained_flag: bool,
) -> subprocess.CompletedProcess:
    if not contained_flag:
        return run(ruff_cmd, *args, cwd=cwd)
    home = _harness_platform.resolve_home()
    tmp = _harness_platform.msys_to_win_path(
        os.environ.get("TMPDIR") or os.environ.get("TEMP") or os.environ.get("TMP") or tempfile.gettempdir()
    )
    if _harness_platform.is_windows() or _harness_platform.IS_WINDOWS:
        local_app = _harness_platform.msys_to_win_path(os.environ.get("LOCALAPPDATA") or "") or os.path.join(
            home, "AppData", "Local"
        )
        uv_cache = os.environ.get("UV_CACHE_DIR") or os.path.join(local_app, "uv", "cache")
        ruff_cache = os.environ.get("RUFF_CACHE_DIR") or os.path.join(local_app, "ruff")
    else:
        uv_cache = os.environ.get("UV_CACHE_DIR") or os.path.join(home, ".cache", "uv")
        ruff_cache = os.environ.get("RUFF_CACHE_DIR") or os.path.join(home, ".cache", "ruff")
    extra_deny = [
        str(Path(cwd) / name)
        for name in ("ruff.toml", ".ruff.toml", "pyproject.toml", "uv.lock", ".venv")
    ]
    return _harness_contain.run_contained(
        [*ruff_cmd, *args],
        cwd=cwd,
        root=str(root),
        home=home,
        timeout=9.0,
        allow_write=[str(resolved.parent), tmp, uv_cache, ruff_cache],
        extra_deny_write=extra_deny,
        extra_env={"RUFF_CACHE_DIR": ruff_cache, "UV_CACHE_DIR": uv_cache},
        noted=[True],
    )


def main() -> None:
    try:
        data = json.load(sys.stdin)
        file_path = _harness_platform.msys_to_win_path((data.get("tool_input") or {}).get("file_path") or "")
        path = Path(file_path)
        if path.suffix not in (".py", ".pyi") or not path.is_file():
            return
        resolved = path.resolve()
        config_root = find_ruff_config(resolved.parent)
        if not config_root:
            return
        ruff_cmd = resolve_ruff(resolved.parent)
        if not ruff_cmd:
            return

        cwd = str(config_root)
        repo_root = _find_git_root(config_root) or config_root
        use_contain = _needs_containment(ruff_cmd, repo_root)

        try:
            first = _run_step(
                ruff_cmd,
                "check",
                "--fix",
                "--force-exclude",
                "--quiet",
                "--output-format",
                "concise",
                str(resolved),
                cwd=cwd,
                root=repo_root,
                resolved=resolved,
                contained_flag=use_contain,
            )
        except _harness_contain.ContainmentUnavailable:
            trusted = _trusted_matching_path_ruff(resolved.parent, repo_root, ruff_cmd)
            if not trusted:
                return
            ruff_cmd = [trusted]
            use_contain = False
            first = _run_step(
                ruff_cmd,
                "check",
                "--fix",
                "--force-exclude",
                "--quiet",
                "--output-format",
                "concise",
                str(resolved),
                cwd=cwd,
                root=repo_root,
                resolved=resolved,
                contained_flag=False,
            )

        if first.returncode == 2 and not first.stdout.strip():
            return
        _run_step(
            ruff_cmd,
            "format",
            "--force-exclude",
            "--quiet",
            str(resolved),
            cwd=cwd,
            root=repo_root,
            resolved=resolved,
            contained_flag=use_contain,
        )
        report = first.stdout.strip()
        if first.returncode != 0 and report:
            lines = report.splitlines()
            if len(lines) > MAX_REPORT_LINES:
                lines = lines[:MAX_REPORT_LINES] + [f"... ({len(lines) - MAX_REPORT_LINES} more)"]
            print(json.dumps({
                "hookSpecificOutput": {
                    "hookEventName": "PostToolUse",
                    "additionalContext": "ruff auto-fixed and formatted this file; remaining issues:\n" + "\n".join(lines),
                }
            }))
    except Exception:
        return


if __name__ == "__main__":
    main()
    sys.exit(0)
