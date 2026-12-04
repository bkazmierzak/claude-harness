"""PostToolUse hook (Edit|Write|MultiEdit): ruff-fix and format edited Python files.

Opt-in per project: only runs when a ruff config (ruff.toml, .ruff.toml, or a
pyproject.toml with a [tool.ruff] table) is found between the file and the repo
root, so repos that don't use ruff are never reformatted. Prefers the project's
locked ruff (.venv or uv.lock) over PATH ruff. Unfixable lint findings are
returned to Claude as additional context. Never fails the tool call.
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import List, Optional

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


def _uv_lock_ruff_version(uv_lock: Path) -> Optional[str]:
    if not uv_lock.is_file():
        return None
    try:
        text = uv_lock.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return None
    if tomllib is not None:
        try:
            data = tomllib.loads(text)
            for pkg in data.get("package", []):
                if isinstance(pkg, dict) and pkg.get("name") == "ruff":
                    ver = pkg.get("version")
                    if isinstance(ver, str) and ver:
                        return ver
            return None
        except Exception:
            return None
    return _uv_lock_ruff_version_fallback(text)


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
    for folder in (start, *start.parents):
        for cand in (
            folder / ".venv" / "bin" / "ruff",
            folder / ".venv" / "Scripts" / "ruff.exe",
        ):
            if cand.is_file() and (sys.platform == "win32" or os.access(str(cand), os.X_OK)):
                return [str(cand)]
        uv_lock = folder / "uv.lock"
        if _uv_lock_ruff_version(uv_lock) is not None:
            uv = shutil.which("uv")
            return [uv, "run", "--frozen", "--offline", "ruff"] if uv else None
        if (folder / ".git").exists():
            break
    path_ruff = shutil.which("ruff")
    return [path_ruff] if path_ruff else None


def run(ruff_cmd: List[str], *args: str, cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [*ruff_cmd, *args],
        capture_output=True,
        text=True,
        timeout=9,
        cwd=cwd,
    )


def main() -> None:
    try:
        data = json.load(sys.stdin)
        file_path = (data.get("tool_input") or {}).get("file_path") or ""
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
        first = run(ruff_cmd, "check", "--fix", "--force-exclude", "--quiet", str(resolved), cwd=cwd)
        if first.returncode == 2 and not first.stdout.strip():
            return
        run(ruff_cmd, "format", "--force-exclude", "--quiet", str(resolved), cwd=cwd)
        remaining = run(
            ruff_cmd,
            "check",
            "--force-exclude",
            "--quiet",
            "--output-format",
            "concise",
            str(resolved),
            cwd=cwd,
        )
        report = remaining.stdout.strip()
        if remaining.returncode != 0 and report:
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
