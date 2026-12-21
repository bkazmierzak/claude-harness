"""Paths, project resolution, registry, locking, atomic IO, append-only logs, ledger digest."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import importlib
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from . import ENGINE_VERSION

_GIT_ERRORS = (OSError, subprocess.TimeoutExpired)
_JSON_READ_ERRORS = (OSError, ValueError, RecursionError)
_JSONL_PARSE_ERRORS = (ValueError, RecursionError)

HOOKS_DIR = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
PLUGIN_ROOT = os.path.dirname(HOOKS_DIR)
SCHEMA_PATH = os.path.join(PLUGIN_ROOT, "schema", "plan-ledger.schema.json")
_SHARED_DIR = os.path.join(HOOKS_DIR, "_shared")
CLI_PATH = os.path.join(HOOKS_DIR, "ledger-cli.py")
ACK_PATH = os.path.join(HOOKS_DIR, "ack-reanchor.sh")

LEDGER = "plan-ledger.json"
ADR_LOG = "decisions-adr.jsonl"
PROGRESS_LOG = "progress-log.jsonl"
PROMPTS_LOG = "prompts.jsonl"
CHECKPOINT = "reconcile-checkpoint.md"
META = "project-meta.json"
NEEDS_REANCHOR = ".needs-reanchor"
GATE_RETRIES = ".gate-retries.json"
ALLOW_DIRTY = ".allow-dirty-compact"
LAST_REMINDER_STATE = ".last-reminder-state.json"
DIGEST = ".ledger-digest"
LAST_GOOD = ".ledger.last-good.json"
LAST_SEALED = ".ledger.last-sealed.json"
SEALED_MARKER = ".sealed"
PENDING_CLI_TICKETS = ".pending-cli-tickets.json"
PENDING_TICKET_TTL = 60.0
LOCK = ".lock"

_CHAINABLE_MUTATING_SUBS = frozenset({"mark-criterion", "link-task", "log-adr", "transition-phase"})


class EngineError(Exception):
    """A user-facing error: printed without a traceback, exit code 1.

    site is the literal denial-site ID (DL §4.1). Only message reaches Exception, so str(exc) and the
    printed error line stay byte-identical."""

    def __init__(self, message: str = "", *, site: Optional[str] = None) -> None:
        super().__init__(message)
        self.site = site


class Reason(str):
    """A refusal reason: equal to its text (a plain str to every caller), plus .site, the literal
    denial-site ID of the refusal that produced it (DL §4.1)."""

    site: str

    def __new__(cls, site: str, text: str) -> "Reason":
        obj = super().__new__(cls, text)
        obj.site = site
        return obj

    def __getnewargs__(self) -> Tuple[str, str]:  # type: ignore[override]
        return (self.site, str(self))


def _in_plugin_mode() -> bool:
    if os.environ.get("CLAUDE_PLUGIN_ROOT"):
        return True
    return os.path.isfile(os.path.join(PLUGIN_ROOT, ".claude-plugin", "plugin.json"))


def cli_cmd() -> str:
    """How to invoke the CLI from Claude's Bash. Prefer $PLAN_ENGINE_CLI so the literal
    plugin/hooks path never appears in commands (other guards treat it as protected)."""
    py = '"$PLAN_ENGINE_PY"' if sys.platform == "win32" else "python3"
    if _in_plugin_mode():
        return f'{py} "$PLAN_ENGINE_CLI"'
    env = os.environ.get("PLAN_ENGINE_CLI")
    if env and _canon(env) == _canon(CLI_PATH):
        return f'{py} "$PLAN_ENGINE_CLI"'
    py_lit = (os.environ.get("PLAN_ENGINE_PY") or "python") if sys.platform == "win32" else "python3"
    return f'{py_lit} "{CLI_PATH}"'


def ack_cmd() -> str:
    """How to invoke ack-reanchor.sh from Claude's Bash."""
    if _in_plugin_mode():
        return 'bash "$PLAN_ENGINE_ACK"'
    env = os.environ.get("PLAN_ENGINE_ACK")
    if env and _canon(env) == _canon(ACK_PATH):
        return 'bash "$PLAN_ENGINE_ACK"'
    return f'bash "{ACK_PATH}"'


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canon(path: str) -> str:
    hp = harness_platform()
    if hp is not None:
        return hp.canonical_path(path)
    return os.path.realpath(path)


def home() -> str:
    hp = harness_platform()
    if hp is not None:
        return _canon(hp.resolve_home())
    return os.path.realpath(os.path.expanduser("~"))


def claude_dir() -> str:
    hs = harness_state()
    if hs is not None and hasattr(hs, "resolve_claude_dir"):
        return _canon(str(hs.resolve_claude_dir(home())))
    hc = harness_contain()
    if hc is not None and hasattr(hc, "_resolve_claude_dir"):
        return _canon(str(hc._resolve_claude_dir(home())))
    env_dir = os.environ.get("CLAUDE_DIR") or os.environ.get("CLAUDE_CONFIG_DIR")
    if env_dir:
        hp = harness_platform()
        exp = os.path.expanduser(env_dir)
        if hp is not None:
            exp = hp.msys_to_win_path(exp)
        return _canon(exp)
    return _canon(os.path.join(home(), ".claude"))


def plan_home() -> str:
    override = os.environ.get("CLAUDE_PLAN_STATE_HOME")
    if override:
        hp = harness_platform()
        exp = hp.msys_to_win_path(override) if hp is not None else override
        return _canon(exp)
    return _canon(os.path.join(claude_dir(), "plan-state"))


def registry_dir() -> str:
    return os.path.join(plan_home(), "active")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def find_root(cwd: Optional[str]) -> Tuple[str, bool]:
    """Walk up from canonical(cwd) to the first `.git` entry; no subprocess (hot path)."""
    start = _canon(cwd or os.getcwd())
    cur = start
    while True:
        if os.path.lexists(os.path.join(cur, ".git")):
            return cur, True
        parent = os.path.dirname(cur)
        if parent == cur:
            return start, False
        cur = parent


def git_toplevel(cwd: str) -> Optional[str]:
    hp = harness_platform()
    utf8_kwargs = hp.UTF8_SUBPROCESS_KWARGS if hp is not None else {"encoding": "utf-8", "errors": "replace"}
    try:
        out = subprocess.run(
            ["git", "-C", cwd, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=15, check=False, **utf8_kwargs,
        )
    except _GIT_ERRORS:
        return None
    if out.returncode != 0 or not out.stdout.strip():
        return None
    return _canon(out.stdout.strip())


def project_key(root: str) -> str:
    hp = harness_platform()
    key_str = hp.path_key_str(root) if hp is not None else root
    base_src = root.replace("\\", "/").rstrip("/")
    base = re.sub(r"[^A-Za-z0-9._-]", "-", os.path.basename(base_src) or "root")[:40]
    return f"{base}-{sha256_text(key_str)[:10]}"


class Project:
    """Resolved project root + state directory for a working directory."""

    def __init__(self, cwd: Optional[str] = None):
        self.cwd = _canon(cwd or os.getcwd())
        self.root, self.is_git = find_root(self.cwd)
        self.key = project_key(self.root)
        # Plan state is read only from <plan_home>. A ledger shipped inside the repo is repo
        # content (anyone can commit one, with any verify_cmd), so it is detected, never loaded.
        self.state_dir = os.path.join(plan_home(), "projects", self.key)
        shipped = os.path.join(self.root, ".claude", "plan-state")
        self.shipped_state: Optional[str] = (
            _canon(shipped) if os.path.isfile(os.path.join(shipped, LEDGER)) else None)

    def path(self, name: str) -> str:
        return os.path.join(self.state_dir, name)

    @property
    def registry_file(self) -> str:
        return os.path.join(registry_dir(), f"{self.key}.root")


# ---------------------------------------------------------------- registry

def register(proj: Project) -> None:
    os.makedirs(registry_dir(), exist_ok=True)
    atomic_write_text(proj.registry_file, f"{proj.root}\n{proj.state_dir}\n")


def unregister(proj: Project) -> None:
    try:
        os.remove(proj.registry_file)
    except FileNotFoundError:
        pass


# ---------------------------------------------------------------- io

def atomic_write_bytes(path: str, data: bytes, mode: int = 0o644) -> None:
    hp = harness_platform()
    if hp is not None:
        hp.atomic_write_bytes(path, data, mode=mode, ensure_dir_mode=None)
        return
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if sys.platform != "win32":
            os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def atomic_write_text(path: str, text: str) -> None:
    atomic_write_bytes(path, text.encode("utf-8", "surrogateescape"), mode=0o644)


def atomic_write_json(path: str, obj: Any, *, mode: int = 0o644) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    atomic_write_bytes(path, text.encode("utf-8", "surrogateescape"), mode=mode)


def read_json(path: str, default: Any = None) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except _JSON_READ_ERRORS:  # RecursionError: pathologically nested JSON
        return default


def append_jsonl(path: str, record: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    need_nl = False
    try:
        with open(path, "rb") as rf:
            rf.seek(0, os.SEEK_END)
            if rf.tell() > 0:
                rf.seek(-1, os.SEEK_END)
                need_nl = rf.read(1) != b"\n"
    except OSError:
        need_nl = False
    line = (b"\n" if need_nl else b"") + (json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
        "utf-8", "surrogateescape")
    hp = harness_platform()
    if hp is not None:
        hp.append_bytes(path, line, mode=0o644)
        return
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o644)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)


def count_corrupt_jsonl(path: str) -> int:
    """Count non-empty lines that are unparseable JSON or not JSON objects."""
    bad = 0
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except _JSONL_PARSE_ERRORS:
                    bad += 1
                    continue
                if not isinstance(rec, dict):
                    bad += 1
    except OSError:
        return 0
    return bad


def read_jsonl(path: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except _JSONL_PARSE_ERRORS:
                    continue
                if isinstance(rec, dict):
                    out.append(rec)
    except OSError:
        pass
    return out


# ---------------------------------------------------------------- prompt log

# Synthetic UserPromptSubmit payloads: the harness delivers background-task notifications and
# subagent hand-backs through the same hook as real user prompts. Each entry is (source, regex for
# one complete block). A block counts only when its closing tag starts a line, which is how the
# harness frames them (it indents every line of an agent-message report). Extend the table to
# classify further wrappers.
SYNTHETIC_PROMPT_BLOCKS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("task_notification",
     re.compile(r"<task-notification>.*?\n</task-notification>[ \t]*(?=\n|\Z)", re.S)),
    ("agent_message",
     re.compile(r"<agent-message from=[^>\n]*>.*?\n</agent-message>[ \t]*(?=\n|\Z)", re.S)),
)
USER_SOURCES = ("user_prompt", "ask_user_question")
_LEADING_WS = re.compile(r"\s*")
_SEQ_RE = re.compile(rb'"seq"\s*:\s*(\d{1,18})(?!\d)')
_ADR_ID_RE = re.compile(rb'"id"\s*:\s*"ADR-(\d{1,12})"')


def classify_prompt(text: str) -> Tuple[str, Optional[str]]:
    """Return (source, user_text) for a UserPromptSubmit prompt.

    Complete leading synthetic blocks are stripped. If nothing but whitespace remains, the source is
    the first block's kind (task_notification / agent_message) and user_text is None. Otherwise the
    source is user_prompt and user_text is the leftover text (the whole prompt when nothing was
    stripped). Looks at text only: payload fields are not reliable across harnesses.
    """
    pos, first = 0, None
    while True:
        start = _LEADING_WS.match(text, pos).end()
        for kind, rx in SYNTHETIC_PROMPT_BLOCKS:
            m = rx.match(text, start)
            if m:
                break
        else:
            break
        first = first or kind
        pos = m.end()
    if first is None:
        return "user_prompt", text
    rest = text[pos:].strip()
    if not rest:
        return first, None
    return "user_prompt", rest


def is_user_authored(rec: Dict[str, Any]) -> bool:
    """True for records whose text came from the user. Legacy user_prompt records (captured before
    classification existed) are re-classified from their text on read."""
    source = rec.get("source")
    if source not in USER_SOURCES:
        return False
    if source == "user_prompt":
        return classify_prompt(rec.get("text") or "")[0] == "user_prompt"
    if source == "ask_user_question":
        return bool(prompt_user_text(rec).strip())
    return True


def prompt_user_text(rec: Dict[str, Any]) -> str:
    """The user-authored part of a record: user_text (never falling back to question text when empty),
    else (legacy) the re-classified leftover of a user_prompt or '=> ' answer lines."""
    ut = rec.get("user_text")
    if isinstance(ut, str):
        return ut
    text = rec.get("text") or ""
    if rec.get("source") == "user_prompt":
        return classify_prompt(text)[1] or ""
    if rec.get("source") == "ask_user_question":
        return "\n".join(line[3:] for line in text.splitlines() if line.startswith("=> "))
    return text


def next_prompt_seq(content: bytes) -> int:
    """1 + the largest `"seq": N` anywhere in the file, so seqs in truncated lines still count."""
    best = 0
    for raw in content.splitlines():
        s = raw.strip()
        if not s:
            continue
        try:
            rec = json.loads(s.decode("utf-8", "replace"))
        except _JSONL_PARSE_ERRORS:
            rec = None
        if isinstance(rec, dict):
            val = rec.get("seq")
            if isinstance(val, int) and not isinstance(val, bool) and 0 <= val < 10**18:
                if val > best:
                    best = val
            continue
        for m in _SEQ_RE.findall(s):
            n = int(m)
            if n > best:
                best = n
    return best + 1


def next_adr_id(proj: Project) -> str:
    """1 + the largest ADR-N id in decisions-adr.jsonl (including truncated/corrupt lines)."""
    try:
        with open(proj.path(ADR_LOG), "rb") as fh:
            content = fh.read()
    except OSError:
        return "ADR-001"
    best = 0
    for raw in content.splitlines():
        s = raw.strip()
        if not s:
            continue
        try:
            rec = json.loads(s.decode("utf-8", "replace"))
        except _JSONL_PARSE_ERRORS:
            rec = None
        if isinstance(rec, dict):
            aid = rec.get("id")
            if isinstance(aid, str):
                m = re.fullmatch(r"ADR-(\d{1,12})", aid)
                if m:
                    best = max(best, int(m.group(1)))
            continue
        for m in _ADR_ID_RE.findall(s):
            best = max(best, int(m))
    return f"ADR-{best + 1:03d}"


def append_prompt(path: str, record: Dict[str, Any]) -> Dict[str, Any]:
    """Number `record` and append it to prompts.jsonl as exactly one line. Callers should hold
    Lock(state_dir) so concurrent captures get distinct seqs. If the file does not end with a
    newline (a truncated last line), a newline is written first so the record is not glued to it."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        with open(path, "rb") as fh:
            content = fh.read()
    except FileNotFoundError:
        content = b""
    rec: Dict[str, Any] = {"seq": next_prompt_seq(content)}
    rec.update(record)
    lead = b"\n" if content and not content.endswith(b"\n") else b""
    line = lead + (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode(
        "utf-8", "surrogateescape")
    hp = harness_platform()
    if hp is not None:
        hp.append_bytes(path, line, mode=0o644)
        return rec
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o644)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    return rec


_LOCK_STATE = threading.local()


def _lock_depths() -> Dict[str, int]:
    depths = getattr(_LOCK_STATE, "depths", None)
    if depths is None:
        depths = {}
        _LOCK_STATE.depths = depths
    return depths


class Lock:
    """Exclusive lock on <state_dir>/.lock (bounded wait, re-entrant per thread)."""

    def __init__(self, state_dir: str, timeout: float = 15.0):
        self.path = os.path.join(state_dir, LOCK)
        self.timeout = timeout
        self._cm: Any = None
        self._key: Optional[str] = None

    def __enter__(self) -> "Lock":
        hp = harness_platform()
        if hp is None:
            raise EngineError("_harness_platform unavailable for Lock", site="pe.cli.lock_platform_missing")
        key = hp.path_key_str(self.path)
        depths = _lock_depths()
        if depths.get(key, 0) > 0:
            depths[key] += 1
            self._key = key
            return self
        self._cm = hp.exclusive_lock(self.path, timeout=self.timeout)
        try:
            self._cm.__enter__()
        except TimeoutError:
            self._cm = None
            raise EngineError(f"could not lock {self.path} within {self.timeout}s", site="pe.cli.lock_timeout")
        depths[key] = 1
        self._key = key
        return self

    def __exit__(self, *exc: Any) -> None:
        key = self._key
        if key is not None:
            depths = _lock_depths()
            depth = depths.get(key, 0)
            if depth > 1:
                depths[key] = depth - 1
                self._key = None
                return
            depths.pop(key, None)
            self._key = None
        if self._cm is not None:
            self._cm.__exit__(*exc)
            self._cm = None


# ---------------------------------------------------------------- ledger persistence

def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def ledger_digest(ledger: Dict[str, Any]) -> str:
    return sha256_text(canonical(ledger))


def read_ledger_bytes(proj: Project) -> Optional[bytes]:
    try:
        with open(proj.path(LEDGER), "rb") as fh:
            return fh.read()
    except OSError:
        return None


def _load_runtime_module(name: str) -> Any:
    if os.path.isdir(_SHARED_DIR) and _SHARED_DIR not in sys.path:
        sys.path.insert(0, _SHARED_DIR)
    if HOOKS_DIR not in sys.path:
        sys.path.append(HOOKS_DIR)
    return importlib.import_module(name)


def harness_platform() -> Any:
    try:
        return _load_runtime_module("_harness_platform")
    except ImportError:
        return None


def harness_contain() -> Any:
    try:
        return _load_runtime_module("_harness_contain")
    except ImportError:
        return None


def harness_state() -> Any:
    try:
        return _load_runtime_module("_harness_state")
    except ImportError:
        return None


def verify_state() -> Any:
    try:
        return _load_runtime_module("_verify_state")
    except ImportError:
        return None


def host_security_state(proj: Optional[Project] = None) -> Dict[str, Any]:
    hs = harness_state()
    if hs is None:
        return {
            "status": "unhardened",
            "hardened": False,
            "missing": ["_harness_state unavailable"],
            "has_hmac_key": False,
            "sealed": False,
            "needs_reseal": False,
            "legacy_v2": [],
        }
    h = home()
    cdir = hs.resolve_claude_dir(h)
    status, missing = hs.host_hardening_status(cdir)
    has_key = hs.has_hmac_key(h, claude_dir=cdir)
    sealed = bool(proj is not None and hs.is_sealed(h, proj.state_dir, claude_dir=cdir))
    needs_reseal = bool(proj is not None and hs.is_needs_reseal(h, proj.state_dir, claude_dir=cdir))
    legacy = hs.detect_legacy_v2(cdir)
    return {
        "status": status,
        "hardened": status == "hardened",
        "missing": missing,
        "has_hmac_key": has_key,
        "sealed": sealed,
        "needs_reseal": needs_reseal,
        "legacy_v2": legacy,
    }


def lockout_reason(proj: Optional[Project], *, require_sealed_for_drift: bool = False) -> Optional[str]:
    if proj is None:
        return None
    sec = host_security_state(proj)
    if sec["needs_reseal"]:
        return (
            f"plan ledger in {proj.state_dir} requires explicit re-sealing after key rotation "
            "(needs_reseal=true). Inspect plan-ledger.json and run "
            "`claude-harness harden --reseal-plans` in your terminal."
        )
    if sec["status"] == "degraded_drift" and (sec["sealed"] or not require_sealed_for_drift):
        missing = ", ".join(sec["missing"]) or "required controls missing"
        return (
            f"host hardening drifted ({missing}) while hmac.key exists on disk (degraded_drift). "
            "Run `claude-harness harden --rotate-key` (then `--reseal-plans` if prompted) in your terminal."
        )
    return None


def load_ledger(proj: Project) -> Tuple[Optional[Dict[str, Any]], bool]:
    """Return (ledger, tampered). Falls back to the last-good copy if the file is unreadable."""
    path = proj.path(LEDGER)
    if not os.path.exists(path):
        return None, False
    ledger = read_json(path)
    stored = None
    try:
        with open(proj.path(DIGEST), encoding="utf-8") as fh:
            stored = fh.read().strip()
    except OSError:
        pass
    if not isinstance(ledger, dict):
        good = read_json(proj.path(LAST_GOOD))
        return (good if isinstance(good, dict) else None), True
    tampered = bool(stored) and stored != ledger_digest(ledger)
    if not stored:
        tampered = True  # a ledger without a digest was not written by ledger-cli
    return ledger, tampered


def _write_ledger_bytes_and_digest(ledger_path: str, digest_path: str,
                                   ledger_bytes: bytes, digest_text: str) -> None:
    """Stage both files, then swap back-to-back to minimize SIGKILL mismatch window (X-005)."""
    hp = harness_platform()
    directory = os.path.dirname(ledger_path)
    os.makedirs(directory, exist_ok=True)
    fd1, tmp1 = tempfile.mkstemp(prefix=".tmp-led-", dir=directory)
    fd2: Optional[int] = None
    tmp2: Optional[str] = None
    try:
        with os.fdopen(fd1, "wb") as fh1:
            fd1 = -1
            fh1.write(ledger_bytes)
        fd2, tmp2 = tempfile.mkstemp(prefix=".tmp-dig-", dir=directory)
        b2 = digest_text.encode("utf-8", "surrogateescape")
        with os.fdopen(fd2, "wb") as fh2:
            fd2 = None
            fh2.write(b2)
        if hp is not None:
            hp.atomic_replace(tmp1, ledger_path)
            hp.atomic_replace(tmp2, digest_path)
        else:
            os.replace(tmp1, ledger_path)
            os.replace(tmp2, digest_path)
    except BaseException:
        if fd1 >= 0:
            with contextlib.suppress(OSError):
                os.close(fd1)
        if fd2 is not None:
            with contextlib.suppress(OSError):
                os.close(fd2)
        for t in (tmp1, tmp2):
            if t:
                with contextlib.suppress(OSError):
                    os.remove(t)
        raise


def _write_ledger_and_digest(ledger_path: str, digest_path: str,
                             ledger_text: str, digest_text: str) -> None:
    """Stage both files, then swap back-to-back to minimize SIGKILL mismatch window (X-005)."""
    _write_ledger_bytes_and_digest(
        ledger_path, digest_path, ledger_text.encode("utf-8", "surrogateescape"), digest_text
    )


def save_ledger(proj: Project, ledger: Dict[str, Any]) -> None:
    """Caller must hold Lock(proj.state_dir). Writes last-good first, then ledger+digest together."""
    ledger["engine_version"] = ENGINE_VERSION
    text = json.dumps(ledger, indent=2, ensure_ascii=False) + "\n"
    dig = ledger_digest(ledger) + "\n"
    atomic_write_text(proj.path(LAST_GOOD), text)
    _write_ledger_and_digest(proj.path(LEDGER), proj.path(DIGEST), text, dig)


def restore_from_bytes(proj: Project, raw_bytes: bytes) -> Dict[str, Any]:
    """Validate raw UTF-8 JSON dict bytes and restore LEDGER, DIGEST, and LAST_GOOD byte-for-byte."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise EngineError("invalid ledger snapshot bytes; cannot restore", site="pe.cli.restore_invalid_bytes")
    raw = bytes(raw_bytes)
    try:
        good = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError):
        raise EngineError("corrupt ledger snapshot; cannot restore", site="pe.cli.restore_corrupt_snapshot")
    if not isinstance(good, dict):
        raise EngineError("corrupt ledger snapshot: expected JSON object", site="pe.cli.restore_snapshot_not_object")
    dig = ledger_digest(good) + "\n"
    atomic_write_bytes(proj.path(LAST_GOOD), raw)
    _write_ledger_bytes_and_digest(proj.path(LEDGER), proj.path(DIGEST), raw, dig)
    return good


def restore_last_good(proj: Project) -> Dict[str, Any]:
    try:
        with open(proj.path(LAST_GOOD), "rb") as fh:
            raw = fh.read()
    except OSError:
        raise EngineError("no last-good ledger copy to restore from", site="pe.cli.restore_no_last_good")
    return restore_from_bytes(proj, raw)


def restore_last_sealed(proj: Project) -> Dict[str, Any]:
    sealed_path = proj.path(LAST_SEALED)
    if not os.path.lexists(sealed_path):
        return restore_last_good(proj)
    try:
        with open(sealed_path, "rb") as fh:
            raw = fh.read()
    except OSError:
        raise EngineError("last-sealed ledger copy is unreadable", site="pe.cli.restore_last_sealed_unreadable")
    return restore_from_bytes(proj, raw)


def _prune_pending_tickets(raw: Any, now: Optional[float] = None) -> Dict[str, Dict[str, Any]]:
    if not isinstance(raw, dict):
        return {}
    cur = time.time() if now is None else now
    kept: Dict[str, Dict[str, Any]] = {}
    for tid, info in raw.items():
        if not isinstance(tid, str) or not tid or not isinstance(info, dict):
            continue
        sub = info.get("subcmd")
        exp = info.get("expires_at")
        if (
            isinstance(sub, str)
            and sub
            and isinstance(exp, (int, float))
            and not isinstance(exp, bool)
            and math.isfinite(float(exp))
            and float(exp) > cur
        ):
            kept[tid] = {"subcmd": sub, "expires_at": float(exp)}
    return kept


def record_pending_cli_ticket(
    proj: Project,
    ticket_id: str,
    subcmd: str,
    ttl: float = PENDING_TICKET_TTL,
) -> None:
    """Record a short-lived Layer B pending ticket mirror under Lock(proj.state_dir)."""
    path = proj.path(PENDING_CLI_TICKETS)
    with Lock(proj.state_dir):
        now = time.time()
        tickets = _prune_pending_tickets(read_json(path, {}), now)
        tickets[ticket_id] = {"subcmd": subcmd, "expires_at": now + float(ttl)}
        atomic_write_json(path, tickets, mode=0o600)


def clear_pending_cli_ticket(proj: Project, ticket_id: str) -> None:
    """Remove ticket_id and prune expired entries from the Layer B mirror under Lock(proj.state_dir)."""
    if not os.path.isdir(proj.state_dir):
        return
    path = proj.path(PENDING_CLI_TICKETS)
    with Lock(proj.state_dir):
        if not os.path.lexists(path):
            return
        tickets = _prune_pending_tickets(read_json(path, {}))
        tickets.pop(ticket_id, None)
        if not tickets:
            remove(path)
        else:
            atomic_write_json(path, tickets, mode=0o600)


def has_live_pending_cli_ticket(proj: Project, subcmd: str) -> bool:
    """Return True if an unexpired Layer B ticket authorizes subcmd (or 'chained' for chainable subs)."""
    if not os.path.isdir(proj.state_dir):
        return False
    path = proj.path(PENDING_CLI_TICKETS)
    hs = harness_state()
    chainable = (
        getattr(hs, "CHAINABLE_MUTATING_SUBS", _CHAINABLE_MUTATING_SUBS)
        if hs is not None
        else _CHAINABLE_MUTATING_SUBS
    )
    with Lock(proj.state_dir):
        if not os.path.lexists(path):
            return False
        tickets = _prune_pending_tickets(read_json(path, {}))
        for info in tickets.values():
            tsub = info.get("subcmd")
            if tsub == subcmd or (tsub == "chained" and subcmd in chainable):
                return True
        return False


def can_restore_trusted(proj: Project) -> bool:
    """True when a trusted recovery snapshot exists for restoring the ledger."""
    hs = harness_state()
    if hs is None:
        return os.path.isfile(proj.path(LAST_GOOD))
    h = home()
    cdir = hs.resolve_claude_dir(h)
    status, _ = hs.host_hardening_status(cdir)
    sealed = hs.is_sealed(h, proj.state_dir, claude_dir=cdir)
    needs_reseal = hs.is_needs_reseal(h, proj.state_dir, claude_dir=cdir)
    has_marker = os.path.lexists(proj.path(SEALED_MARKER))
    if sealed or needs_reseal or has_marker or status == "degraded_drift":
        return bool(hs.can_restore_trusted(h, proj.state_dir, claude_dir=cdir))
    return os.path.isfile(proj.path(LAST_GOOD))


def tamper_recovery_hint(proj: Project) -> Tuple[bool, str]:
    """Return (can_restore, action_sentence) describing the recovery command for a tampered ledger."""
    if can_restore_trusted(proj):
        return (True, f"Run `{cli_cmd()} restore-ledger` to restore the last signed ledger.")
    return (
        False,
        f'No trusted restore snapshot exists. Inspect `plan-ledger.json` and run `claude-harness reseal-plan "{proj.root}"` '
        f'in your terminal (or abandon with `{cli_cmd()} deactivate --abandon --reason "..." --prompt latest`).',
    )


# ---------------------------------------------------------------- logs + sentinels

def log(proj: Project, rtype: str, **fields: Any) -> Dict[str, Any]:
    record = {"ts": now_iso(), "type": rtype}
    record.update({k: v for k, v in fields.items() if v is not None})
    append_jsonl(proj.path(PROGRESS_LOG), record)
    return record


def progress(proj: Project) -> List[Dict[str, Any]]:
    return read_jsonl(proj.path(PROGRESS_LOG))


def adrs(proj: Project) -> List[Dict[str, Any]]:
    return read_jsonl(proj.path(ADR_LOG))


def reanchor_state(proj: Project) -> Optional[Dict[str, Any]]:
    path = proj.path(NEEDS_REANCHOR)
    if not os.path.exists(path):
        return None
    data = read_json(path)
    return data if isinstance(data, dict) else {"nonce": None}


def reanchor_corrupt(proj: Project) -> bool:
    """True when .needs-reanchor exists but lacks a valid nonce (e.g. corrupt JSON)."""
    path = proj.path(NEEDS_REANCHOR)
    if not os.path.exists(path):
        return False
    data = read_json(path)
    return not (isinstance(data, dict) and isinstance(data.get("nonce"), str) and bool(data["nonce"]))


_CHECKPOINT_GENERATED_RE = re.compile(r"\s*\(generated [^)]*\)$")


def canonical_checkpoint_for_token(text: str) -> str:
    """Strip rendered token lines and the header's generation timestamp, so the token depends
    solely on checkpoint content. Re-rendering unchanged state (another session's SessionStart,
    e.g. a fork running beside its parent) must not invalidate a token a session already holds."""
    lines: List[str] = []
    for line in text.splitlines():
        if line.startswith("REANCHOR-TOKEN:") or line.startswith("Ack after reading:"):
            continue
        if line.startswith("# PLAN CHECKPOINT"):
            line = _CHECKPOINT_GENERATED_RE.sub("", line)
        lines.append(line)
    return "\n".join(lines)


def derive_reanchor_token(nonce: Optional[str], checkpoint_text: str) -> Optional[str]:
    """Derive the 8-hex REANCHOR-TOKEN from .needs-reanchor nonce and rendered checkpoint text."""
    if not nonce or not isinstance(nonce, str) or not checkpoint_text:
        return None
    return sha256_text(f"{nonce}:{canonical_checkpoint_for_token(checkpoint_text)}")[:8]


def checkpoint_reanchor_token(proj: Project, state: Optional[Dict[str, Any]] = None) -> Optional[str]:
    st = reanchor_state(proj) if state is None else state
    if not isinstance(st, dict):
        return None
    try:
        with open(proj.path(CHECKPOINT), encoding="utf-8") as fh:
            cp_text = fh.read()
    except OSError:
        return None
    return derive_reanchor_token(st.get("nonce"), cp_text)


def set_reanchor(proj: Project, phase: Optional[str], reason: str, **extra: Any) -> str:
    nonce = os.urandom(16).hex()
    data = {"phase": phase, "ts": now_iso(), "nonce": nonce, "reason": reason}
    data.update(extra)
    atomic_write_json(proj.path(NEEDS_REANCHOR), data)
    return nonce


def retries(proj: Project) -> Dict[str, int]:
    data = read_json(proj.path(GATE_RETRIES), {})
    return data if isinstance(data, dict) else {}


def set_retries(proj: Project, data: Dict[str, int]) -> None:
    atomic_write_json(proj.path(GATE_RETRIES), data)


def remove(path: str) -> None:
    try:
        os.remove(path)
    except FileNotFoundError:
        pass


def copy_if_exists(src: str, dst_dir: str) -> None:
    if os.path.exists(src):
        os.makedirs(dst_dir, exist_ok=True)
        shutil.copy2(src, dst_dir)
