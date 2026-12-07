"""Git helpers: status, read-only content fingerprint, test-tamper scan, scope audit."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Tuple

from .guards import path_allowed

_HOOKS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SHARED_DIR = os.path.join(_HOOKS_DIR, "_shared")
if os.path.isdir(_SHARED_DIR) and _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)
if _HOOKS_DIR not in sys.path:
    sys.path.insert(0, _HOOKS_DIR)

try:
    import _harness_platform  # noqa: E402
except ImportError:
    _harness_platform = None  # type: ignore[assignment]

try:
    from _harness_contain import SAFE_GIT_ARGS  # noqa: E402
except ImportError:
    SAFE_GIT_ARGS = ("-c", "core.fsmonitor=false", "-c", "core.quotepath=false")

_GIT_ERRORS = (OSError, subprocess.TimeoutExpired)
_UTF8_KWARGS = (
    _harness_platform.UTF8_SUBPROCESS_KWARGS
    if _harness_platform is not None
    else {"encoding": "utf-8", "errors": "replace"}
)

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", "target",
             ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache", ".next", ".gradle"}
IGNORED_SKIP_DIRS = SKIP_DIRS | {".verify-tmp"}
IGNORED_CAP = 2000
IGNORED_MAX_BYTES = 5 * 1024 * 1024
ALWAYS_EXCLUDED = (".claude/plan-state/", ".claude/settings.local.json")

TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|specs?)/|(_test|\.test|\.spec|_spec)\.[A-Za-z0-9]+$|(^|/)test_[^/]+\.py$"
)
SKIP_MARKER_RE = re.compile(
    r"\.skip\(|\.only\(|\bxit\(|\bxdescribe\(|\bxtest\(|@pytest\.mark\.skip|pytest\.skip\("
    r"|\bxfail\b|@unittest\.skip|@Disabled\b|@Ignore\b|\bt\.Skip\(|#\[ignore\]"
)
ASSERT_RE = re.compile(
    r"\bassert|\bexpect\(|\.should\b|\bAssert\.|XCTAssert|\brequire\.|\bt\.(Error|Fatal)"
)


def git(root: str, *args: str, input_text: Optional[str] = None,
        timeout: float = 60) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", root, *SAFE_GIT_ARGS, *args],
        input=input_text, capture_output=True, text=True, timeout=timeout, check=False,
        **_UTF8_KWARGS,
    )


def excluded(rel: str, extra: Tuple[str, ...] = ()) -> bool:
    for prefix in ALWAYS_EXCLUDED + tuple(extra):
        p = prefix.rstrip("/")
        if rel == p or rel.startswith(p + "/"):
            return True
    return False


def engine_excludes(root: str) -> List[str]:
    """`:(exclude)` pathspecs keeping engine files out of `git add -A`.

    A gitignored path gets no pathspec: git won't stage it anyway, and `git add` exits 1
    when any pathspec, even an exclude, names an ignored file. `check-ignore` exits 0 when
    ignored, 1 when not, and 128 on error. On an error the exclude is kept, so a real git
    problem still surfaces through `git add`.
    """
    specs = []
    for prefix in ALWAYS_EXCLUDED:
        rel = prefix.rstrip("/")
        if git(root, "check-ignore", "-q", "--", rel).returncode != 0:
            specs.append(":(exclude)" + rel)
    return specs


def status(root: str, is_git: bool) -> Dict[str, object]:
    """One git call: branch, head, dirty paths (excluding engine files)."""
    if not is_git:
        return {"git": False, "branch": None, "head": None, "dirty": []}
    try:
        out = git(root, "status", "--porcelain=v2", "--branch", "-z", "-uall")
    except _GIT_ERRORS:
        return {"git": True, "branch": "?", "head": None, "dirty": [], "error": "git status failed"}
    branch, head, dirty = "?", None, []
    tokens = out.stdout.split("\0")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if not tok:
            continue
        if tok.startswith("# branch.oid "):
            oid = tok.split(" ", 2)[2]
            head = None if oid == "(initial)" else oid
        elif tok.startswith("# branch.head "):
            branch = tok.split(" ", 2)[2]
        elif tok[0] in "1u":
            parts = tok.split(" ", 8 if tok[0] == "1" else 10)
            dirty.append(parts[-1])
        elif tok[0] == "2":
            dirty.append(tok.split(" ", 9)[-1])
            if i < len(tokens) and tokens[i]:
                dirty.append(tokens[i])  # origPath: never drop rename/copy source
            i += 1
        elif tok[0] == "?":
            dirty.append(tok[2:])
    dirty = sorted({p for p in dirty if not excluded(p)})
    return {"git": True, "branch": branch, "head": head, "dirty": dirty}


def head(root: str) -> Optional[str]:
    out = git(root, "rev-parse", "--verify", "-q", "HEAD")
    return out.stdout.strip() or None if out.returncode == 0 else None


def _changed_paths(root: str) -> Tuple[List[str], List[str]]:
    """(paths whose worktree content may differ from the index, deleted paths)."""
    out = git(root, "status", "--porcelain=v2", "-z", "-uall")
    changed, deleted = [], []
    tokens = out.stdout.split("\0")
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        i += 1
        if not tok or tok.startswith("#"):
            continue
        if tok[0] == "1":
            changed.append(tok.split(" ", 8)[-1])
        elif tok[0] == "u":
            changed.append(tok.split(" ", 10)[-1])
        elif tok[0] == "2":
            changed.append(tok.split(" ", 9)[-1])
            if i < len(tokens):
                deleted.append(tokens[i])
            i += 1
        elif tok[0] == "?":
            changed.append(tok[2:])
    return changed, deleted


def _is_ignored_candidate(path: str) -> bool:
    if excluded(path):
        return False
    parts = path.split("/")[:-1]
    return not any(p in IGNORED_SKIP_DIRS for p in parts)


def fingerprint(root: str, is_git: bool, extra_excluded: Tuple[str, ...] = (),
                ignored_scope: Optional[Sequence[str]] = None) -> str:
    """Content identity of the working tree. Read-only (no objects written); stable across commits."""
    if not is_git:
        return "fs:" + _fs_fingerprint(root, extra_excluded, content_scope=ignored_scope)
    blobs = tree_blobs(root, ignored_scope=ignored_scope)
    h = hashlib.sha256()
    for path in sorted(blobs):
        if excluded(path, extra_excluded):
            continue
        h.update(f"{path}\0{blobs[path]}\n".encode("utf-8", "surrogateescape"))
    return "git:" + h.hexdigest()


def tree_blobs(root: str, ignored_scope: Optional[Sequence[str]] = None) -> Dict[str, str]:
    """{path: blob sha} of the working tree content (what `fingerprint` hashes). Read-only."""
    blobs: Dict[str, str] = {}
    ls = git(root, "ls-files", "-s", "-z")
    for entry in ls.stdout.split("\0"):
        if not entry or "\t" not in entry:
            continue
        meta, path = entry.split("\t", 1)
        mode, sha, stage = meta.split(" ")
        if stage == "0" or path not in blobs:
            blobs[path] = sha
    changed, deleted = _changed_paths(root)
    for path in deleted:
        blobs.pop(path, None)
    to_hash: List[str] = []
    for path in changed:
        full = os.path.join(root, path)
        if os.path.isfile(full):
            to_hash.append(path)
        elif not os.path.lexists(full):
            blobs.pop(path, None)
    if ignored_scope:
        seen = set(to_hash)
        ign = git(root, "ls-files", "-o", "-i", "--exclude-standard", "-z")
        count = 0
        for path in ign.stdout.split("\0"):
            if not path or path in blobs or path in seen:
                continue
            if not _is_ignored_candidate(path) or not path_allowed(path, ignored_scope):
                continue
            full = os.path.join(root, path)
            if os.path.isfile(full) and not os.path.islink(full):
                try:
                    if os.stat(full).st_size > IGNORED_MAX_BYTES:
                        continue
                except OSError:
                    continue
                to_hash.append(path)
                seen.add(path)
                count += 1
                if count >= IGNORED_CAP:
                    break
    if to_hash:
        if _harness_platform is not None:
            shas = _harness_platform.git_hash_object_stdin(root, SAFE_GIT_ARGS, to_hash)
            if shas is None:
                raise RuntimeError("git hash-object failed")
        else:
            out = git(root, "hash-object", "--no-filters", "--stdin-paths",
                      input_text="\n".join(to_hash) + "\n")
            shas = out.stdout.split()
            if out.returncode != 0 or len(shas) != len(to_hash):
                raise RuntimeError("git hash-object failed: " + out.stderr.strip()[:300])
        blobs.update(zip(to_hash, shas))
    return blobs


def changed_between(before: Dict[str, str], after: Dict[str, str],
                    extra_excluded: Tuple[str, ...] = ()) -> List[str]:
    """Paths whose content differs between two `tree_blobs` maps (engine files excluded)."""
    return sorted(p for p in set(before) | set(after)
                  if before.get(p) != after.get(p) and not excluded(p, extra_excluded))


def _fs_fingerprint(root: str, extra_excluded: Tuple[str, ...], cap: int = 50000,
                    content_scope: Optional[Sequence[str]] = None) -> str:
    """Walk a non-git root via scandir+stat; hash file contents only when inside `content_scope`."""
    h = hashlib.sha256()
    root_norm = os.path.normpath(root)
    prefix = root_norm if root_norm.endswith(os.sep) else root_norm + os.sep
    plen = len(prefix)
    count = 0

    def walk_dir(directory: str) -> None:
        nonlocal count
        try:
            with os.scandir(directory) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            return
        dirs: List[str] = []
        for entry in entries:
            name = entry.name
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if name not in SKIP_DIRS:
                    dirs.append(entry.path)
                continue
            full = entry.path
            rel = full[plen:] if full.startswith(prefix) else os.path.relpath(full, root_norm)
            if os.sep != "/":
                rel = rel.replace(os.sep, "/")
            if excluded(rel, extra_excluded):
                continue
            try:
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            digest = f"{st.st_size}:{st.st_mtime_ns}"
            if content_scope and path_allowed(rel, content_scope):
                count += 1
                try:
                    is_reg = entry.is_file(follow_symlinks=False)
                except OSError:
                    is_reg = False
                if is_reg and count <= cap and st.st_size <= 5 * 1024 * 1024:
                    fh = hashlib.sha256()
                    try:
                        with open(full, "rb") as f:
                            for chunk in iter(lambda: f.read(1 << 16), b""):
                                fh.update(chunk)
                        digest = fh.hexdigest()
                    except OSError:
                        digest = "unreadable"
            h.update(f"{rel}\0{digest}\n".encode("utf-8", "surrogateescape"))
        for d in dirs:
            walk_dir(d)

    walk_dir(root_norm)
    return h.hexdigest()


def changed_since(root: str, base: str) -> List[str]:
    """Tracked files differing between base and the working tree, plus untracked files."""
    out = git(root, "diff", "--name-only", "--no-renames", "-z", base, "--")
    paths = {p for p in out.stdout.split("\0") if p}
    ut = git(root, "ls-files", "--others", "--exclude-standard", "-z")
    paths.update(p for p in ut.stdout.split("\0") if p)
    return sorted(p for p in paths if not excluded(p))


def tamper_scan(root: str, base: str, allowlist: List[str]) -> List[str]:
    """Flag newly added skip/only/xfail markers and net assertion removal in test files."""
    findings: List[str] = []
    diff = git(root, "diff", "--no-color", "--no-ext-diff", "--unified=0", "--no-prefix", base, "--")
    files: Dict[str, Dict[str, list]] = {}
    current: Optional[str] = None
    minus_path: Optional[str] = None
    for line in diff.stdout.splitlines():
        if line.startswith("--- "):
            minus_path = line[4:]
            continue
        if line.startswith("+++ "):
            path = line[4:]
            current = minus_path if path == "/dev/null" else path
            files.setdefault(current, {"added": [], "removed": []})
            continue
        if current is None or line.startswith(("diff ", "index ", "@@")):
            continue
        if line.startswith("+"):
            files[current]["added"].append(line[1:])
        elif line.startswith("-"):
            files[current]["removed"].append(line[1:])
    ut = git(root, "ls-files", "--others", "--exclude-standard", "-z")
    for path in (p for p in ut.stdout.split("\0") if p):
        try:
            with open(os.path.join(root, path), encoding="utf-8", errors="replace") as fh:
                files[path] = {"added": fh.read().splitlines(), "removed": []}
        except OSError:
            continue
    for path, change in sorted(files.items()):
        if not TEST_PATH_RE.search(path) or excluded(path):
            continue
        if path_allowed(path, allowlist):  # same file-or-prefix matcher as the scope lock
            continue
        for text in change["added"]:
            m = SKIP_MARKER_RE.search(text)
            if m:
                findings.append(f"{path}: added '{m.group(0)}' ({text.strip()[:80]})")
        removed = sum(1 for t in change["removed"] if ASSERT_RE.search(t))
        added = sum(1 for t in change["added"] if ASSERT_RE.search(t))
        if removed - added >= 3:
            findings.append(f"{path}: net removal of {removed - added} assertion lines")
    return findings
