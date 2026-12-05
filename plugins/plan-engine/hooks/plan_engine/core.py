"""Paths, project resolution, registry, locking, atomic IO, append-only logs, ledger digest."""

from __future__ import annotations

import datetime
import fcntl
import hashlib
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

from . import ENGINE_VERSION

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
LOCK = ".lock"


class EngineError(Exception):
    """A user-facing error: printed without a traceback, exit code 1."""


def _in_plugin_mode() -> bool:
    if os.environ.get("CLAUDE_PLUGIN_ROOT"):
        return True
    return os.path.isfile(os.path.join(PLUGIN_ROOT, ".claude-plugin", "plugin.json"))


def cli_cmd() -> str:
    """How to invoke the CLI from Claude's Bash. Prefer $PLAN_ENGINE_CLI so the literal
    plugin/hooks path never appears in commands (other guards treat it as protected)."""
    if _in_plugin_mode():
        return 'python3 "$PLAN_ENGINE_CLI"'
    env = os.environ.get("PLAN_ENGINE_CLI")
    if env and os.path.realpath(env) == os.path.realpath(CLI_PATH):
        return 'python3 "$PLAN_ENGINE_CLI"'
    return f'python3 "{CLI_PATH}"'


def ack_cmd() -> str:
    """How to invoke ack-reanchor.sh from Claude's Bash."""
    if _in_plugin_mode():
        return 'bash "$PLAN_ENGINE_ACK"'
    env = os.environ.get("PLAN_ENGINE_ACK")
    if env and os.path.realpath(env) == os.path.realpath(ACK_PATH):
        return 'bash "$PLAN_ENGINE_ACK"'
    return f'bash "{ACK_PATH}"'


def now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def home() -> str:
    return os.path.realpath(os.path.expanduser("~"))


def claude_dir() -> str:
    hs = harness_state()
    if hs is not None and hasattr(hs, "resolve_claude_dir"):
        return os.path.realpath(str(hs.resolve_claude_dir(home())))
    hc = harness_contain()
    if hc is not None and hasattr(hc, "_resolve_claude_dir"):
        return os.path.realpath(str(hc._resolve_claude_dir(home())))
    env_dir = os.environ.get("CLAUDE_DIR") or os.environ.get("CLAUDE_CONFIG_DIR")
    if env_dir:
        return os.path.realpath(os.path.expanduser(env_dir))
    return os.path.realpath(os.path.join(home(), ".claude"))


def plan_home() -> str:
    override = os.environ.get("CLAUDE_PLAN_STATE_HOME")
    return os.path.realpath(override or os.path.join(claude_dir(), "plan-state"))


def registry_dir() -> str:
    return os.path.join(plan_home(), "active")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def find_root(cwd: Optional[str]) -> Tuple[str, bool]:
    """Walk up from realpath(cwd) to the first `.git` entry; no subprocess (hot path)."""
    start = os.path.realpath(cwd or os.getcwd())
    cur = start
    while True:
        if os.path.lexists(os.path.join(cur, ".git")):
            return cur, True
        parent = os.path.dirname(cur)
        if parent == cur:
            return start, False
        cur = parent


def git_toplevel(cwd: str) -> Optional[str]:
    try:
        out = subprocess.run(
            ["git", "-C", cwd, "rev-parse", "--show-toplevel"],
            capture_output=True, text=True, timeout=15, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    if out.returncode != 0 or not out.stdout.strip():
        return None
    return os.path.realpath(out.stdout.strip())


def project_key(root: str) -> str:
    base = re.sub(r"[^A-Za-z0-9._-]", "-", os.path.basename(root) or "root")[:40]
    return f"{base}-{sha256_text(root)[:10]}"


class Project:
    """Resolved project root + state directory for a working directory."""

    def __init__(self, cwd: Optional[str] = None):
        self.cwd = os.path.realpath(cwd or os.getcwd())
        self.root, self.is_git = find_root(self.cwd)
        self.key = project_key(self.root)
        # Plan state is read only from <plan_home>. A ledger shipped inside the repo is repo
        # content (anyone can commit one, with any verify_cmd), so it is detected, never loaded.
        self.state_dir = os.path.join(plan_home(), "projects", self.key)
        shipped = os.path.join(self.root, ".claude", "plan-state")
        self.shipped_state: Optional[str] = (
            os.path.realpath(shipped) if os.path.isfile(os.path.join(shipped, LEDGER)) else None)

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

def atomic_write_text(path: str, text: str) -> None:
    directory = os.path.dirname(path)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def atomic_write_json(path: str, obj: Any) -> None:
    atomic_write_text(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n")


def read_json(path: str, default: Any = None) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError, RecursionError):  # RecursionError: pathologically nested JSON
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
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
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
                except (ValueError, RecursionError):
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
                except (ValueError, RecursionError):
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
        except (ValueError, RecursionError):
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
        except (ValueError, RecursionError):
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
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, line)
    finally:
        os.close(fd)
    return rec


class Lock:
    """Exclusive flock on <state_dir>/.lock (bounded wait)."""

    def __init__(self, state_dir: str, timeout: float = 15.0):
        self.path = os.path.join(state_dir, LOCK)
        self.timeout = timeout
        self.fh = None

    def __enter__(self) -> "Lock":
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        self.fh = open(self.path, "a+")
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except OSError:
                if time.monotonic() > deadline:
                    self.fh.close()
                    raise EngineError(f"could not lock {self.path} within {self.timeout}s")
                time.sleep(0.05)

    def __exit__(self, *exc: Any) -> None:
        if self.fh:
            fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
            self.fh.close()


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


def _write_ledger_and_digest(ledger_path: str, digest_path: str,
                             ledger_text: str, digest_text: str) -> None:
    """Stage both files, then swap back-to-back to minimize SIGKILL mismatch window (X-005)."""
    directory = os.path.dirname(ledger_path)
    os.makedirs(directory, exist_ok=True)
    fd1, tmp1 = tempfile.mkstemp(prefix=".tmp-led-", dir=directory)
    fd2 = None
    tmp2 = None
    try:
        with os.fdopen(fd1, "w", encoding="utf-8") as fh1:
            fh1.write(ledger_text)
        fd2, tmp2 = tempfile.mkstemp(prefix=".tmp-dig-", dir=directory)
        with os.fdopen(fd2, "w", encoding="utf-8") as fh2:
            fd2 = None
            fh2.write(digest_text)
        os.replace(tmp1, ledger_path)
        os.replace(tmp2, digest_path)
    except BaseException:
        if fd2 is not None:
            try:
                os.close(fd2)
            except OSError:
                pass
        for t in (tmp1, tmp2):
            if t:
                try:
                    os.remove(t)
                except OSError:
                    pass
        raise


def save_ledger(proj: Project, ledger: Dict[str, Any]) -> None:
    """Caller must hold Lock(proj.state_dir). Writes last-good first, then ledger+digest together."""
    ledger["engine_version"] = ENGINE_VERSION
    text = json.dumps(ledger, indent=2, ensure_ascii=False) + "\n"
    dig = ledger_digest(ledger) + "\n"
    atomic_write_text(proj.path(LAST_GOOD), text)
    _write_ledger_and_digest(proj.path(LEDGER), proj.path(DIGEST), text, dig)


def restore_last_good(proj: Project) -> Dict[str, Any]:
    good = read_json(proj.path(LAST_GOOD))
    if not isinstance(good, dict):
        raise EngineError("no last-good ledger copy to restore from")
    text = json.dumps(good, indent=2, ensure_ascii=False) + "\n"
    dig = ledger_digest(good) + "\n"
    _write_ledger_and_digest(proj.path(LEDGER), proj.path(DIGEST), text, dig)
    return good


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


def canonical_checkpoint_for_token(text: str) -> str:
    """Strip rendered token lines so token derivation depends solely on checkpoint content."""
    return "\n".join(
        line for line in text.splitlines()
        if not line.startswith("REANCHOR-TOKEN:") and not line.startswith("Ack after reading:")
    )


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
