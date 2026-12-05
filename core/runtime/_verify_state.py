"""Shared session state, justfile check-fast hashing, and retry helpers for verification & plan-engine hooks.

Python 3.9+ stdlib only. Uses named exception tuples rather than `except (A, B):` so
`ruff format` with `target-version = "py314"` stays valid on Python 3.9.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import _harness_contain  # noqa: E402

ABSENT_CHECK_FAST = "__ABSENT__"
STATE_ERRORS = (OSError, ValueError)
SUBPROCESS_ERRORS = (OSError, subprocess.SubprocessError)
JUSTFILE_NAMES = ("justfile", "Justfile", ".justfile")
MAX_VERIFIED_KEYS = 32
MAX_STOP_RETRIES = 3

SYNTHETIC_BLOCK_RES = (
    re.compile(r"<task-notification>.*?\n</task-notification>[ \t]*(?=\n|\Z)", re.S),
    re.compile(r"<agent-message from=[^>\n]*>.*?\n</agent-message>[ \t]*(?=\n|\Z)", re.S),
)
_LEADING_WS = re.compile(r"\s*")
_RECIPE_HEADER_RE = re.compile(
    r"^(?:@[A-Za-z_][A-Za-z0-9_-]*\s+)*([A-Za-z_][A-Za-z0-9_-]*)(?:\s+[^:=#]*)?:(?!=)\s*(.*)$"
)
_DIRECTIVE_RE = re.compile(r"^(?:(?:set|alias|export)\b|[A-Za-z_][A-Za-z0-9_-]*\s*:=)")
_IDENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_IMPORT_OR_MOD_RE = re.compile(r"^\s*(?:import|mod)\b", re.M)


def is_synthetic_prompt(text: str) -> bool:
    """True when `text` consists only of leading synthetic wrapper blocks and whitespace."""
    pos = 0
    matched_block = False
    while True:
        pos = _LEADING_WS.match(text, pos).end()
        hit = False
        for rx in SYNTHETIC_BLOCK_RES:
            m = rx.match(text, pos)
            if m:
                matched_block = True
                pos = m.end()
                hit = True
                break
        if not hit:
            break
    if not matched_block:
        return False
    return _LEADING_WS.match(text, pos).end() == len(text)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def resolve_claude_dir(home: Path | str | None = None) -> Path:
    home_str = str(home) if home is not None else ""
    if home_str and os.path.realpath(home_str) != os.path.realpath(os.path.expanduser("~")):
        return Path(home_str) / ".claude"
    env_dir = os.environ.get("CLAUDE_DIR") or os.environ.get("CLAUDE_CONFIG_DIR")
    if env_dir:
        return Path(os.path.expanduser(env_dir))
    return Path(home_str or os.path.expanduser("~")) / ".claude"


def state_dir(home: Path | str | None = None) -> Path:
    return resolve_claude_dir(home) / "verify-state"


def state_path(root: Path | str, home: Path | str | None = None) -> Path:
    key = sha256_text(os.path.realpath(str(root)))[:16]
    return state_dir(home) / f"stop-{key}.json"


def read_state(root: Path | str, home: Path | str | None = None) -> dict[str, object] | None:
    path = state_path(root, home)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except STATE_ERRORS:
        return None
    return raw if isinstance(raw, dict) else None


def write_state(root: Path | str, home: Path | str | None, data: dict[str, object]) -> None:
    path = state_path(root, home)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(str(path.parent), 0o700)
        fd, tmp = tempfile.mkstemp(prefix=f".{path.stem}.", dir=str(path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2, sort_keys=True)
                fh.write("\n")
            os.chmod(tmp, 0o600)
            os.replace(tmp, str(path))
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(tmp)
            raise
    except STATE_ERRORS:
        return


def find_justfile(root: str) -> Path | None:
    top = Path(root)
    for name in JUSTFILE_NAMES:
        candidate = top / name
        if candidate.is_file():
            return candidate
    return None


def _bracket_delta(line: str) -> int:
    in_sq = False
    in_dq = False
    delta = 0
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_sq:
            if ch == "'":
                in_sq = False
        elif in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
        else:
            if ch == "'":
                in_sq = True
            elif ch == '"':
                in_dq = True
            elif ch == "#":
                break
            elif ch in "([{":
                delta += 1
            elif ch in ")]}":
                delta -= 1
        i += 1
    return delta


def _parse_justfile(text: str) -> tuple[dict[str, tuple[str, str]], list[str]]:
    """Return ({recipe_name: (deps_header, normalized_block)}, top_level_directives)."""
    recipes: dict[str, tuple[str, list[str]]] = {}
    directives: list[str] = []
    current_name: str | None = None
    current_deps = ""
    current_lines: list[str] = []
    in_directive = False
    directive_depth = 0
    directive_cont = False

    def flush() -> None:
        nonlocal current_name
        if current_name is not None:
            while current_lines and not current_lines[-1].strip():
                current_lines.pop()
            recipes[current_name] = (current_deps, list(current_lines))
            current_name = None

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        if current_name is not None and (not line or line[0] in (" ", "\t")):
            current_lines.append(line)
            continue
        if in_directive and (
            directive_depth > 0 or directive_cont or (line and line[0] in (" ", "\t"))
        ):
            directives.append(line)
            directive_depth = max(0, directive_depth + _bracket_delta(line))
            directive_cont = line.endswith("\\")
            continue
        in_directive = False
        directive_depth = 0
        directive_cont = False

        stripped = line.lstrip()
        if not line:
            flush()
            continue
        if stripped.startswith("#"):
            if current_name is None:
                continue
            flush()
            continue
        flush()
        if line[0] in (" ", "\t"):
            continue
        if re.match(r"^(?:import|mod)\b", line):
            continue
        if _DIRECTIVE_RE.match(line):
            directives.append(line)
            directive_depth = max(0, _bracket_delta(line))
            directive_cont = line.endswith("\\")
            in_directive = True
            continue
        m = _RECIPE_HEADER_RE.match(line)
        if m:
            current_name = m.group(1)
            deps_raw = m.group(2).split("#", 1)[0].strip()
            current_deps = deps_raw
            current_lines = [line]
    flush()
    return {name: (deps, "\n".join(lines)) for name, (deps, lines) in recipes.items()}, directives


def compute_check_fast_hash(root: str) -> str:
    """SHA-256 of normalized `check-fast` recipe, transitive deps, and directives, or '__ABSENT__'."""
    jf = find_justfile(root)
    if jf is None:
        return ABSENT_CHECK_FAST
    try:
        text = jf.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ABSENT_CHECK_FAST
    if _IMPORT_OR_MOD_RE.search(text):
        if "check-fast" not in text:
            return ABSENT_CHECK_FAST
        normalized = "\n".join(ln.rstrip() for ln in text.splitlines()).strip()
        return sha256_text(normalized)
    recipes, directives = _parse_justfile(text)
    alias_m = re.search(r"^alias\s+check-fast\s*:=\s*([A-Za-z_][A-Za-z0-9_-]*)", text, re.M)
    entry = "check-fast"
    if entry not in recipes and alias_m and alias_m.group(1) in recipes:
        entry = alias_m.group(1)
    if entry not in recipes:
        return ABSENT_CHECK_FAST
    visited: set[str] = set()
    queue = [entry]
    while queue:
        name = queue.pop(0)
        if name in visited or name not in recipes:
            continue
        visited.add(name)
        deps_hdr, _ = recipes[name]
        for tok in _IDENT_RE.findall(deps_hdr):
            if tok in recipes and tok not in visited:
                queue.append(tok)
    parts = [f"## {name}\n{recipes[name][1]}" for name in sorted(visited)]
    if directives:
        parts.append("## directives\n" + "\n".join(directives))
    if alias_m:
        parts.append(f"## alias\n{alias_m.group(0)}")
    return sha256_text("\n\n".join(parts))


def _default_run(args: list[str], cwd: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=3.0,
        check=False,
    )


def git_head_and_stash(
    root: str,
    run_fn: Callable[[list[str], str], subprocess.CompletedProcess[str]] | None = None,
) -> tuple[str, str]:
    runner = run_fn or _default_run
    git_prefix = ["git", *_harness_contain.SAFE_GIT_ARGS]
    head_res = runner([*git_prefix, "rev-parse", "--verify", "-q", "HEAD"], root)
    head = head_res.stdout.strip() if head_res.returncode == 0 else ""
    has_stash = runner([*git_prefix, "rev-parse", "--verify", "-q", "refs/stash"], root)
    if has_stash.returncode != 0:
        return head, ""
    stash_res = runner([*git_prefix, "stash", "list", "--format=%H"], root)
    stash = stash_res.stdout.strip() if stash_res.returncode == 0 else ""
    return head, stash


def _parse_porcelain_v2_z(
    stdout: str,
) -> tuple[str, int, bool, list[str], str, list[str], list[str]]:
    """Parse `git status --porcelain=v2 --branch --show-stash -z` output."""
    tokens = stdout.split("\0")
    head = ""
    stash_count = 0
    status_tokens: list[str] = []
    raw_paths: list[str] = []
    all_changed: list[str] = []
    all_deleted: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        i += 1
        if not tok:
            continue
        if tok.startswith("# "):
            if tok.startswith("# branch.oid "):
                oid = tok[len("# branch.oid ") :].strip()
                head = "" if oid == "(initial)" else oid
            elif tok.startswith("# stash "):
                raw_n = tok[len("# stash ") :].strip()
                if raw_n.isdigit():
                    stash_count = int(raw_n)
            continue
        status_tokens.append(tok)
        kind = tok[0]
        if kind == "1":
            parts = tok.split(" ", 8)
            if len(parts) == 9:
                p = parts[8]
                raw_paths.append(p)
                all_changed.append(p)
        elif kind == "u":
            parts = tok.split(" ", 10)
            if len(parts) == 11:
                p = parts[10]
                raw_paths.append(p)
                all_changed.append(p)
        elif kind == "2":
            parts = tok.split(" ", 9)
            if len(parts) == 10:
                p = parts[9]
                raw_paths.append(p)
                all_changed.append(p)
            if i < n:
                orig = tokens[i]
                status_tokens.append(orig)
                if orig:
                    raw_paths.append(orig)
                    all_deleted.append(orig)
                i += 1
        elif kind == "?":
            p = tok[2:]
            raw_paths.append(p)
            all_changed.append(p)

    changed_paths = [
        p
        for p in dict.fromkeys(raw_paths)
        if p and not any(part in ("node_modules", ".venv") for part in p.rstrip("/").split("/"))
    ]
    dirty = bool(status_tokens)
    status_fingerprint = sha256_text("\0".join(status_tokens))
    return head, stash_count, dirty, changed_paths, status_fingerprint, all_changed, all_deleted


def git_status_and_meta(
    root: str,
    run_fn: Callable[[list[str], str], subprocess.CompletedProcess[str]] | None = None,
) -> tuple[str, int, bool, list[str], str]:
    """Run one `git status --porcelain=v2 --branch --show-stash -z` call and extract metadata.

    Returns `(head, stash_count, dirty, changed_paths, status_fingerprint)`.
    On git error (`returncode != 0`), returns `("", 0, False, [], "")`.
    """
    runner = run_fn or _default_run
    res = runner(
        [
            "git",
            *_harness_contain.SAFE_GIT_ARGS,
            "status",
            "--porcelain=v2",
            "--branch",
            "--show-stash",
            "-z",
            "--untracked-files=normal",
        ],
        root,
    )
    if res.returncode != 0:
        return "", 0, False, [], ""
    head, stash_count, dirty, changed_paths, status_fp, _chg, _del = _parse_porcelain_v2_z(
        res.stdout
    )
    return head, stash_count, dirty, changed_paths, status_fp


def git_stash_list(
    root: str,
    stash_count: int = 1,
    run_fn: Callable[[list[str], str], subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Return newline-joined stash commit hashes; runs git only when `stash_count > 0`."""
    if stash_count <= 0:
        return ""
    runner = run_fn or _default_run
    res = runner(["git", *_harness_contain.SAFE_GIT_ARGS, "stash", "list", "--format=%H"], root)
    return res.stdout.strip() if res.returncode == 0 else ""


def _excluded_rel(rel: str) -> bool:
    for prefix in (".claude/plan-state/", ".claude/settings.local.json"):
        p = prefix.rstrip("/")
        if rel == p or rel.startswith(p + "/"):
            return True
    return False


def compute_tree_fingerprint(
    root: str,
    run_fn: Callable[[list[str], str], subprocess.CompletedProcess[str]] | None = None,
) -> str:
    """Compute git tree content fingerprint matching `plan_engine.gitops.fingerprint(root, True)`."""
    runner = run_fn or _default_run
    git_prefix = ["git", *_harness_contain.SAFE_GIT_ARGS]
    blobs: dict[str, str] = {}
    ls = runner([*git_prefix, "ls-files", "-s", "-z"], root)
    if ls.returncode != 0:
        return "unavailable"
    for entry in ls.stdout.split("\0"):
        if not entry or "\t" not in entry:
            continue
        meta, path = entry.split("\t", 1)
        parts = meta.split(" ")
        if len(parts) < 3:
            continue
        sha, stage = parts[1], parts[2]
        if stage == "0" or path not in blobs:
            blobs[path] = sha

    st = runner([*git_prefix, "status", "--porcelain=v2", "-z", "-uall"], root)
    if st.returncode != 0:
        return "unavailable"
    _h, _sc, _d, _cp, _sfp, changed, deleted = _parse_porcelain_v2_z(st.stdout)
    for path in deleted:
        blobs.pop(path, None)
    to_hash: list[str] = []
    for path in changed:
        full = os.path.join(root, path)
        if os.path.isfile(full):
            to_hash.append(path)
        elif not os.path.lexists(full):
            blobs.pop(path, None)
    if to_hash:
        try:
            proc = subprocess.run(
                [*git_prefix, "hash-object", "--no-filters", "--stdin-paths"],
                cwd=root,
                input="\n".join(to_hash) + "\n",
                capture_output=True,
                text=True,
                errors="replace",
                timeout=10.0,
                check=False,
            )
        except SUBPROCESS_ERRORS:
            return "unavailable"
        shas = proc.stdout.split()
        if proc.returncode != 0 or len(shas) != len(to_hash):
            return "unavailable"
        blobs.update(zip(to_hash, shas))

    h = hashlib.sha256()
    for path in sorted(blobs):
        if _excluded_rel(path):
            continue
        h.update(f"{path}\0{blobs[path]}\n".encode("utf-8", "surrogateescape"))
    return "git:" + h.hexdigest()


def record_baseline(
    root: str,
    home: str,
    session_id: str,
    run_fn: Callable[[list[str], str], subprocess.CompletedProcess[str]] | None = None,
    force: bool = False,
    *,
    head: str | None = None,
    stash: str | None = None,
) -> dict[str, object]:
    existing = read_state(root, home)
    if not force and existing is not None:
        return existing
    if head is None or stash is None:
        g_head, g_stash = git_head_and_stash(root, run_fn)
        if head is None:
            head = g_head
        if stash is None:
            stash = g_stash
    cf_hash = compute_check_fast_hash(root)
    verified: list[object] = []
    retries: dict[str, object] = {}
    last_stop: dict[str, object] = {}
    if isinstance(existing, dict):
        if isinstance(existing.get("verified"), list):
            verified = list(existing["verified"])[-MAX_VERIFIED_KEYS:]
        if isinstance(existing.get("retries"), dict):
            retries = dict(existing["retries"])
        if isinstance(existing.get("last_stop"), dict):
            last_stop = dict(existing["last_stop"])
    if session_id and force:
        retries[session_id] = 0
    state: dict[str, object] = {
        "version": 1,
        "root": os.path.realpath(root),
        "start_head": head,
        "start_stash": stash,
        "check_fast_hash": cf_hash,
        "verified": verified,
        "retries": retries,
        "last_stop": last_stop,
    }
    write_state(root, home, state)
    return state


def ensure_baseline_fast(start_dir: str, home: str, session_id: str) -> None:
    """Fast O(1) lazy baseline initialization for allowed PreToolUse calls."""
    if not session_id:
        return
    try:
        if state_path(start_dir, home).is_file():
            return
        top = subprocess.run(
            ["git", *_harness_contain.SAFE_GIT_ARGS, "rev-parse", "--show-toplevel"],
            cwd=start_dir,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=2.0,
            check=False,
        )
        if top.returncode != 0:
            return
        root = top.stdout.strip()
        if not root or state_path(root, home).is_file():
            return
        record_baseline(root, home, session_id, force=False)
    except SUBPROCESS_ERRORS:
        return


def reset_retries(root: str, home: str, session_id: str) -> None:
    if not session_id:
        return
    state = read_state(root, home)
    if state is None:
        return
    retries = state.get("retries")
    new_retries: dict[str, object] = dict(retries) if isinstance(retries, dict) else {}
    if new_retries.get(session_id) == 0:
        return
    new_retries[session_id] = 0
    state["retries"] = new_retries
    write_state(root, home, state)
