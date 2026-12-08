"""Host-only HMAC key, plan ledger seal/tickets, verifier verdict attestation, and check cache.

Stored under ~/.claude/verify-state (host-only: denyRead + denyWrite in Claude Code's sandbox).
Python 3.9+ stdlib only. Uses named exception tuples rather than `except (A, B):` so
`ruff format` with `target-version = "py314"` stays valid on Python 3.9.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

_THIS_DIR = os.path.dirname(os.path.abspath(__file__))
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

import _harness_platform  # noqa: E402

STATE_ERRORS = (OSError, ValueError, TypeError, RecursionError)
_JSON_DECODE_ERRORS = (UnicodeDecodeError, ValueError, TypeError, RecursionError)
_LEDGER_READ_ERRORS = (OSError, UnicodeDecodeError, ValueError, RecursionError)
TICKET_TTL_S = 1800.0
MAX_VALID_HMACS = 64
MAX_VERDICT_HMACS = 64
MAX_CHECK_RECORDS = 128
MAX_GATE_PASSES = 32

HARDENING_FILENAME = ".claude-harness-hardening.json"
SANDBOX_ESCAPE_FIELD = "sandbox_escape"
SANDBOX_ESCAPE_OFF = "off"
SANDBOX_ESCAPE_PROMPT = "prompt"
ESCAPE_ASK_RULE = "Bash(dangerouslyDisableSandbox:true)"

LEGACY_V2_HOOK_SCRIPTS: tuple[str, ...] = (
    # verification (5)
    "guard_bash.py",
    "guard_files.py",
    "guard_blind_reviewer.py",
    "verify_on_stop.py",
    "verify_session.py",
    # plan-engine (12)
    "ack-reanchor.sh",
    "capture-user-answers.sh",
    "ledger-cli.py",
    "post-bash-scope-audit.sh",
    "post-compact-audit.sh",
    "pre-compact-snapshot.sh",
    "pre-tool-scope-and-integrity.sh",
    "session-reinject.sh",
    "stop-completion-gate.sh",
    "task-completed-gate.sh",
    "user-prompt-steering-guard.sh",
    "verifier-readonly-bash.sh",
    # python-hooks (2)
    "pip_guard.py",
    "ruff_on_edit.py",
)

_FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)
_HOOKS_KEY_RE = re.compile(r"^[ \t]*hooks[ \t]*:", re.M)


def _canonical_path(path: str) -> str:
    return _harness_platform.canonical_path(path, force_win32=_harness_platform.is_windows())


def _path_key(path: str) -> str:
    key_str = _harness_platform.path_key_str(path, force_win32=_harness_platform.is_windows())
    return hashlib.sha256(key_str.encode("utf-8", "surrogateescape")).hexdigest()[:16]


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8",
        "surrogateescape",
    )


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def resolve_claude_dir(home: str = "", claude_dir: Path | str | None = None) -> Path:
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


def verify_state_dir(home: str = "", *, claude_dir: Path | str | None = None) -> Path:
    return resolve_claude_dir(home, claude_dir) / "verify-state"


def _hmac_key_path(home: str = "", *, claude_dir: Path | str | None = None) -> Path:
    return verify_state_dir(home, claude_dir=claude_dir) / "hmac.key"


PLAN_SEALED_MIRROR = ".ledger.last-sealed.json"
PLAN_SEALED_MARKER = ".sealed"
PLAN_PENDING_TICKETS = ".pending-cli-tickets.json"
CHAINABLE_MUTATING_SUBS = frozenset(
    {
        "mark-criterion",
        "link-task",
        "log-adr",
        "transition-phase",
    }
)
READONLY_TICKET_SUBS = frozenset(
    {
        "status",
        "resolve-dir",
        "detect-baseline",
    }
)


def _plan_state_path(
    home: str,
    state_dir: str,
    *,
    claude_dir: Path | str | None = None,
) -> Path:
    return verify_state_dir(home, claude_dir=claude_dir) / f"plan-{_path_key(state_dir)}.json"


def _plan_sealed_snapshot_path(
    home: str,
    state_dir: str,
    *,
    claude_dir: Path | str | None = None,
) -> Path:
    return verify_state_dir(home, claude_dir=claude_dir) / f"sealed-{_path_key(state_dir)}.json"


def _write_sealed_snapshots(
    home: str,
    state_dir: str,
    ledger_bytes: bytes,
    *,
    claude_dir: Path | str | None = None,
) -> None:
    snap = _plan_sealed_snapshot_path(home, state_dir, claude_dir=claude_dir)
    _atomic_write_bytes(snap, ledger_bytes, mode=0o600, ensure_0700=True)
    sdir = Path(state_dir)
    if sdir.is_dir():
        with contextlib.suppress(OSError):
            _atomic_write_bytes(sdir / PLAN_SEALED_MIRROR, ledger_bytes, mode=0o600, ensure_0700=False)
        with contextlib.suppress(OSError):
            _atomic_write_bytes(sdir / PLAN_SEALED_MARKER, b"1\n", mode=0o600, ensure_0700=False)


def _read_regular_file_bytes(path: Path) -> bytes | None:
    try:
        st = os.lstat(str(path))
        if not stat.S_ISREG(st.st_mode):
            return None
        return path.read_bytes()
    except OSError:
        return None


def _read_verified_snapshot_bytes(path: Path, key: bytes, valid_hmacs: set[str]) -> bytes | None:
    raw = _read_regular_file_bytes(path)
    if raw is None:
        return None
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except _LEDGER_READ_ERRORS:
        return None
    if not isinstance(parsed, dict):
        return None
    sig = compute_hmac(key, raw)
    if any(hmac.compare_digest(sig, candidate) for candidate in valid_hmacs):
        return raw
    return None


def _checks_state_path(
    home: str,
    root: str,
    *,
    claude_dir: Path | str | None = None,
) -> Path:
    return verify_state_dir(home, claude_dir=claude_dir) / f"checks-{_path_key(root)}.json"


def _lock_path_for(target: Path) -> Path:
    return target.with_name(f".{target.name}.lock")


def _atomic_write_bytes(
    path: Path,
    data: bytes,
    mode: int = 0o600,
    *,
    ensure_0700: bool = True,
) -> None:
    _harness_platform.atomic_write_bytes(
        path,
        data,
        mode=mode,
        ensure_dir_mode=0o700 if ensure_0700 else None,
    )


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _atomic_write_bytes(path, text.encode("utf-8", "surrogateescape"), mode=0o600)


@contextlib.contextmanager
def _locked(target: Path) -> Iterator[None]:
    with _harness_platform.exclusive_lock(_lock_path_for(target)):
        yield


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else None


def matches_agent_type(agent_type: Any, expected: str) -> bool:
    if not isinstance(agent_type, str) or not agent_type or not expected:
        return False
    if agent_type == expected:
        return True
    prefix, sep, suffix = agent_type.rpartition(":")
    return sep == ":" and bool(prefix) and suffix == expected


def _claude_subpath_candidates(cdir: Path, rel: str) -> set[str]:
    clean_rel = rel.replace("\\", "/").lstrip("/")
    raw_cdir = str(cdir).replace("\\", "/").rstrip("/")
    abs_cdir = os.path.abspath(str(cdir)).replace("\\", "/").rstrip("/")
    real_cdir = _canonical_path(str(cdir)).replace("\\", "/").rstrip("/")
    cands = {
        f"~/.claude/{clean_rel}",
        f"$HOME/.claude/{clean_rel}",
        f"${{HOME}}/.claude/{clean_rel}",
        f"{abs_cdir}/{clean_rel}",
        f"{real_cdir}/{clean_rel}",
    }
    if raw_cdir:
        cands.add(f"{raw_cdir}/{clean_rel}")
    if _harness_platform.is_windows():
        cands.update({c.lower() for c in list(cands)})
    return cands


def _norm_path_entry(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    val = raw.strip().replace("\\", "/")
    if len(val) > 1 and val.endswith("/"):
        val = val.rstrip("/")
    if _harness_platform.is_windows():
        return val.lower()
    return val


def _extract_deny_rule_targets(deny_list: list[Any], prefix: str) -> set[str]:
    out: set[str] = set()
    head = f"{prefix}("
    for item in deny_list:
        if not isinstance(item, str):
            continue
        s = item.strip()
        if s.startswith(head) and s.endswith(")"):
            inner = _norm_path_entry(s[len(head) : -1])
            if inner:
                out.add(inner)
    return out


def recorded_sandbox_escape(claude_dir: Path | str) -> str:
    """Return the sandbox escape mode recorded by `claude-harness harden` ("prompt" or "off").

    Only the committed record counts: it is protected by denyWrite and Edit deny rules, while the
    pending file of an interrupted harden is not, so a pending record never vouches for
    allowUnsandboxedCommands=true (re-running harden promotes it). Missing, unreadable, or older
    records without the field read as "off".
    """
    hardening_path = Path(claude_dir) / HARDENING_FILENAME
    try:
        record = _read_json_dict(hardening_path) if hardening_path.is_file() else None
    except STATE_ERRORS:
        record = None
    if isinstance(record, dict) and record.get(SANDBOX_ESCAPE_FIELD) == SANDBOX_ESCAPE_PROMPT:
        return SANDBOX_ESCAPE_PROMPT
    return SANDBOX_ESCAPE_OFF


def has_escape_ask_rule(settings: dict[str, Any]) -> bool:
    perms = settings.get("permissions")
    raw_ask = perms.get("ask") if isinstance(perms, dict) else None
    if not isinstance(raw_ask, list):
        return False
    return any(isinstance(rule, str) and rule.strip() == ESCAPE_ASK_RULE for rule in raw_ask)


def is_host_hardened(claude_dir: Path | str) -> tuple[bool, list[str]]:
    cdir = Path(claude_dir)
    settings_path = cdir / "settings.json"
    try:
        data = _read_json_dict(settings_path)
    except STATE_ERRORS:
        data = None
    if not isinstance(data, dict):
        return False, ["settings.json missing or invalid"]

    missing: list[str] = []
    sandbox = data.get("sandbox")
    if not isinstance(sandbox, dict):
        missing.append("sandbox.enabled")
        missing.append("sandbox.allowUnsandboxedCommands=false")
        deny_read_set: set[str] = set()
        deny_write_set: set[str] = set()
    else:
        if sandbox.get("enabled") is not True:
            missing.append("sandbox.enabled")
        allow_unsandboxed = sandbox.get("allowUnsandboxedCommands")
        if allow_unsandboxed is True and recorded_sandbox_escape(cdir) == SANDBOX_ESCAPE_PROMPT:
            # Opt-in prompt mode (`harden --escape=prompt`): escapes are allowed only behind the
            # user-settings ask rule, which overrides auto mode's classifier so every escape
            # reaches the user as a prompt.
            if not has_escape_ask_rule(data):
                missing.append(f"permissions.ask({ESCAPE_ASK_RULE})")
        elif allow_unsandboxed is not False:
            missing.append("sandbox.allowUnsandboxedCommands=false")
        fs = sandbox.get("filesystem")
        raw_dr = fs.get("denyRead") if isinstance(fs, dict) else None
        raw_dw = fs.get("denyWrite") if isinstance(fs, dict) else None
        deny_read_set = {_norm_path_entry(x) for x in raw_dr} if isinstance(raw_dr, list) else set()
        deny_write_set = {_norm_path_entry(x) for x in raw_dw} if isinstance(raw_dw, list) else set()

    vstate_cands = _claude_subpath_candidates(cdir, "verify-state")
    vstate_glob_cands = _claude_subpath_candidates(cdir, "verify-state/**")
    pcache_cands = _claude_subpath_candidates(cdir, "plugins/cache")
    pcache_glob_cands = _claude_subpath_candidates(cdir, "plugins/cache/**")

    if not (deny_read_set & vstate_cands):
        missing.append("sandbox.filesystem.denyRead(verify-state)")
    if not (deny_write_set & vstate_cands):
        missing.append("sandbox.filesystem.denyWrite(verify-state)")

    perms = data.get("permissions")
    raw_deny = perms.get("deny") if isinstance(perms, dict) else None
    deny_list = raw_deny if isinstance(raw_deny, list) else []
    read_targets = _extract_deny_rule_targets(deny_list, "Read")
    edit_targets = _extract_deny_rule_targets(deny_list, "Edit")

    if not ((read_targets & vstate_cands) and (read_targets & vstate_glob_cands)):
        missing.append("permissions.deny(Read(verify-state) & Read(verify-state/**))")
    if not ((deny_write_set & pcache_cands) and (edit_targets & pcache_glob_cands)):
        missing.append("plugins/cache denyWrite & Edit(plugins/cache/**)")

    return len(missing) == 0, missing


def is_host_hardened_win32(claude_dir: Path | str) -> tuple[bool, list[str]]:
    cdir = Path(claude_dir)
    settings_path = cdir / "settings.json"
    try:
        data = _read_json_dict(settings_path)
    except STATE_ERRORS:
        data = None
    if not isinstance(data, dict):
        return False, ["settings.json missing or invalid"]

    missing: list[str] = []
    perms = data.get("permissions")
    raw_deny = perms.get("deny") if isinstance(perms, dict) else None
    deny_list = raw_deny if isinstance(raw_deny, list) else []
    read_targets = _extract_deny_rule_targets(deny_list, "Read")
    edit_targets = _extract_deny_rule_targets(deny_list, "Edit")

    vstate_cands = _claude_subpath_candidates(cdir, "verify-state")
    vstate_glob_cands = _claude_subpath_candidates(cdir, "verify-state/**")
    pcache_glob_cands = _claude_subpath_candidates(cdir, "plugins/cache/**")

    if not ((read_targets & vstate_cands) and (read_targets & vstate_glob_cands)):
        missing.append("permissions.deny(Read(verify-state) & Read(verify-state/**))")
    if not (edit_targets & pcache_glob_cands):
        missing.append("permissions.deny(Edit(plugins/cache/**))")

    env_map = data.get("env")
    if not isinstance(env_map, dict) or env_map.get("CLAUDE_CODE_ENABLE_TODO_TOOLS") != "1":
        missing.append("env.CLAUDE_CODE_ENABLE_TODO_TOOLS=1")

    hardening_path = cdir / ".claude-harness-hardening.json"
    try:
        hardening_data = _read_json_dict(hardening_path) if hardening_path.is_file() else None
    except STATE_ERRORS:
        hardening_data = None
    if not isinstance(hardening_data, dict) or hardening_data.get("allow_uncontained_windows") is not True:
        missing.append("allow_uncontained_windows")

    return len(missing) == 0, missing


def has_hmac_key(home: str = "", *, claude_dir: Path | str | None = None) -> bool:
    kpath = _hmac_key_path(home, claude_dir=claude_dir)
    return os.path.lexists(str(kpath))


def host_hardening_status(
    claude_dir: Path | str,
    *,
    platform_name: str | None = None,
) -> tuple[str, list[str]]:
    cdir = Path(claude_dir)
    if _harness_platform.is_windows(platform_name):
        if os.path.lexists(str(cdir / "verify-state" / "hmac.key")):
            _, missing = is_host_hardened_win32(cdir)
            if not missing:
                missing.append("unexpected verify-state/hmac.key on native Windows")
            return "degraded_drift", missing
        ok, missing = is_host_hardened_win32(cdir)
        return ("hardened_no_sandbox", []) if ok else ("unhardened", missing)

    hardened, missing = is_host_hardened(cdir)
    if hardened:
        return "hardened", []
    if os.path.lexists(str(cdir / "verify-state" / "hmac.key")):
        return "degraded_drift", missing
    return "unhardened", missing


def _read_hmac_key_if_present(
    home: str = "",
    *,
    claude_dir: Path | str | None = None,
) -> bytes | None:
    kpath = _hmac_key_path(home, claude_dir=claude_dir)
    vdir = kpath.parent
    win = _harness_platform.is_windows()
    try:
        dir_st = os.lstat(str(vdir))
        if not stat.S_ISDIR(dir_st.st_mode):
            return None
        if not win and (stat.S_IMODE(dir_st.st_mode) & 0o077) != 0:
            return None
        key_st = os.lstat(str(kpath))
        if not stat.S_ISREG(key_st.st_mode):
            return None
        if not win and (stat.S_IMODE(key_st.st_mode) & 0o077) != 0:
            return None
        data = kpath.read_bytes()
    except OSError:
        return None
    return data if len(data) == 32 else None


def _read_trusted_hmac_key(
    home: str = "",
    *,
    claude_dir: Path | str | None = None,
) -> bytes | None:
    cdir = resolve_claude_dir(home, claude_dir)
    status, _ = host_hardening_status(cdir)
    if status != "hardened":
        return None
    return _read_hmac_key_if_present(home, claude_dir=cdir)


def mint_hmac_key(
    home: str = "",
    *,
    rotate: bool = False,
    claude_dir: Path | str | None = None,
) -> bytes:
    if _harness_platform.is_windows():
        raise PermissionError("hmac.key is disabled on native Windows (no OS sandbox containment)")
    cdir = resolve_claude_dir(home, claude_dir)
    hardened, missing = is_host_hardened(cdir)
    if not hardened:
        raise PermissionError(
            f"Host is not hardened ({', '.join(missing)}); refusing to mint hmac.key"
        )
    kpath = _hmac_key_path(home, claude_dir=cdir)
    with _locked(kpath):
        if not rotate:
            key_st: os.stat_result | None
            try:
                key_st = os.lstat(str(kpath))
            except FileNotFoundError:
                key_st = None
            if key_st is not None:
                if stat.S_ISLNK(key_st.st_mode) or not stat.S_ISREG(key_st.st_mode):
                    raise PermissionError(
                        f"Refusing to overwrite non-regular or symlink hmac.key at {kpath}"
                    )
                existing = kpath.read_bytes()
                if len(existing) != 32:
                    raise PermissionError(
                        f"Existing hmac.key at {kpath} has invalid length ({len(existing)} bytes); "
                        "run 'claude-harness harden --rotate-key' to rotate"
                    )
                if not _harness_platform.IS_WINDOWS:
                    os.chmod(str(kpath), 0o600)
                return existing
        key = secrets.token_bytes(32)
        _atomic_write_bytes(kpath, key, mode=0o600)
        return key


def compute_hmac(key: bytes, payload: bytes) -> str:
    return hmac.new(key, payload, hashlib.sha256).hexdigest()


def _prune_tickets(tickets: dict[str, Any], now: float | None = None) -> dict[str, dict[str, Any]]:
    cur = time.time() if now is None else now
    kept: dict[str, dict[str, Any]] = {}
    for tid, info in tickets.items():
        if not isinstance(tid, str) or not isinstance(info, dict):
            continue
        issued = info.get("issued_at")
        if isinstance(issued, (int, float)) and (cur - float(issued)) <= TICKET_TTL_S:
            kept[tid] = dict(info)
    return kept


def _record_valid_hmac(state: dict[str, Any], sig: str) -> None:
    raw = state.get("valid_ledger_hmacs")
    hist = [x for x in raw if isinstance(x, str) and x] if isinstance(raw, list) else []
    hist = [x for x in hist if x != sig]
    hist.append(sig)
    if len(hist) > MAX_VALID_HMACS:
        hist = hist[-MAX_VALID_HMACS:]
    state["valid_ledger_hmacs"] = hist


def has_state(home: str, state_dir: str, *, claude_dir: Path | str | None = None) -> bool:
    path = _plan_state_path(home, state_dir, claude_dir=claude_dir)
    try:
        if not path.is_file():
            return False
        data = _read_json_dict(path)
    except STATE_ERRORS:
        return False
    if not isinstance(data, dict):
        return False
    return bool(data.get("sealed") or data.get("ledger_hmac") or data.get("needs_reseal"))


def is_needs_reseal(home: str, state_dir: str, *, claude_dir: Path | str | None = None) -> bool:
    path = _plan_state_path(home, state_dir, claude_dir=claude_dir)
    try:
        if not path.is_file():
            return False
        data = _read_json_dict(path)
    except STATE_ERRORS:
        return False
    if not isinstance(data, dict):
        return False
    return bool(data.get("needs_reseal"))


def is_sealed(home: str, state_dir: str, *, claude_dir: Path | str | None = None) -> bool:
    path = _plan_state_path(home, state_dir, claude_dir=claude_dir)
    try:
        if not path.is_file():
            return False
        data = _read_json_dict(path)
    except STATE_ERRORS:
        # Fail closed when an unreadable/corrupt plan state file exists on disk.
        return os.path.exists(str(path))
    if not isinstance(data, dict):
        return True
    if data.get("needs_reseal"):
        return True
    return bool(data.get("sealed") and isinstance(data.get("ledger_hmac"), str) and data.get("ledger_hmac"))


def _infer_project_root(state_dir: str) -> str:
    meta_path = Path(state_dir) / "project-meta.json"
    try:
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if isinstance(meta, dict) and isinstance(meta.get("canonical_root"), str) and meta["canonical_root"]:
            return _canonical_path(meta["canonical_root"])
    except STATE_ERRORS:
        pass
    ledger_path = Path(state_dir) / "plan-ledger.json"
    try:
        led = json.loads(ledger_path.read_text(encoding="utf-8"))
        if isinstance(led, dict) and isinstance(led.get("project_root"), str) and led["project_root"]:
            return _canonical_path(led["project_root"])
    except STATE_ERRORS:
        pass
    return ""


def sign_ledger_host(
    home: str,
    state_dir: str,
    ledger_bytes: bytes,
    *,
    claude_dir: Path | str | None = None,
) -> str | None:
    cdir = resolve_claude_dir(home, claude_dir)
    key = _read_trusted_hmac_key(home, claude_dir=cdir)
    if key is None:
        return None
    path = _plan_state_path(home, state_dir, claude_dir=cdir)
    sig = compute_hmac(key, ledger_bytes)
    with _locked(path):
        try:
            state = _read_json_dict(path) if path.is_file() else {}
        except STATE_ERRORS:
            state = {}
        if not isinstance(state, dict):
            state = {}
        if state.get("needs_reseal"):
            return None
        state["version"] = 1
        state["state_dir"] = _canonical_path(state_dir)
        proj_root = state.get("project_root") or _infer_project_root(state_dir)
        if proj_root:
            state["project_root"] = proj_root
        state["sealed"] = True
        state["needs_reseal"] = False
        state["ledger_hmac"] = sig
        _record_valid_hmac(state, sig)
        _atomic_write_json(path, state)
        _write_sealed_snapshots(home, state_dir, ledger_bytes, claude_dir=cdir)
    return sig


def verify_ledger_hmac(
    home: str,
    state_dir: str,
    ledger_bytes: bytes,
    *,
    seal_if_missing: bool = False,
    claude_dir: Path | str | None = None,
) -> bool:
    cdir = resolve_claude_dir(home, claude_dir)
    path = _plan_state_path(home, state_dir, claude_dir=cdir)
    try:
        exists = path.is_file()
    except OSError:
        return False

    state: dict[str, Any] | None = None
    if exists:
        try:
            state = _read_json_dict(path)
        except STATE_ERRORS:
            return False
        if not isinstance(state, dict):
            return False
        if state.get("needs_reseal"):
            return False
        expected = state.get("ledger_hmac")
        if state.get("sealed"):
            if not isinstance(expected, str) or not expected:
                return False
            key = _read_trusted_hmac_key(home, claude_dir=cdir)
            if key is None:
                return False
            actual = compute_hmac(key, ledger_bytes)
            return hmac.compare_digest(expected, actual)

    # Unsealed (no plan-*.json or sealed=False, and not needs_reseal)
    status, _ = host_hardening_status(cdir)
    if status == "hardened":
        if seal_if_missing:
            return sign_ledger_host(home, state_dir, ledger_bytes, claude_dir=cdir) is not None
        return True
    if status in ("unhardened", "hardened_no_sandbox") and not has_hmac_key(home, claude_dir=cdir):
        # Genuine unhardened or hardened_no_sandbox host: operate in unkeyed .ledger-digest mode without minting/sealing.
        return True
    # degraded_drift: refuse seal_if_missing so unsealed work cannot proceed under an exposed key.
    return not seal_if_missing


def issue_cli_ticket(
    home: str,
    state_dir: str,
    ticket_id: str,
    subcmd: str,
    pre_sha256: str,
    *,
    agent_type: str = "",
    pre_verdict_count: int = 0,
    pre_completed: list[str] | None = None,
    claude_dir: Path | str | None = None,
) -> None:
    cdir = resolve_claude_dir(home, claude_dir)
    if _read_trusted_hmac_key(home, claude_dir=cdir) is None:
        return
    path = _plan_state_path(home, state_dir, claude_dir=cdir)
    with _locked(path):
        try:
            state = _read_json_dict(path) if path.is_file() else {}
        except STATE_ERRORS:
            state = {}
        if not isinstance(state, dict):
            state = {}
        raw_tickets = state.get("tickets")
        tickets = _prune_tickets(raw_tickets if isinstance(raw_tickets, dict) else {})
        tickets[ticket_id] = {
            "subcmd": subcmd,
            "pre_sha256": pre_sha256,
            "agent_type": agent_type,
            "pre_verdict_count": int(pre_verdict_count),
            "pre_completed": list(pre_completed) if pre_completed is not None else [],
            "issued_at": time.time(),
        }
        state["version"] = 1
        state["state_dir"] = _canonical_path(state_dir)
        proj_root = state.get("project_root") or _infer_project_root(state_dir)
        if proj_root:
            state["project_root"] = proj_root
        state["tickets"] = tickets
        _atomic_write_json(path, state)


def get_ticket(
    home: str,
    state_dir: str,
    ticket_id: str,
    *,
    claude_dir: Path | str | None = None,
) -> dict[str, Any] | None:
    path = _plan_state_path(home, state_dir, claude_dir=claude_dir)
    try:
        if not path.is_file():
            return None
        state = _read_json_dict(path)
    except STATE_ERRORS:
        return None
    if not isinstance(state, dict):
        return None
    raw_tickets = state.get("tickets")
    if not isinstance(raw_tickets, dict):
        return None
    tickets = _prune_tickets(raw_tickets)
    info = tickets.get(ticket_id)
    return dict(info) if isinstance(info, dict) else None


def consume_cli_ticket_and_sign(
    home: str,
    state_dir: str,
    ticket_id: str,
    ledger_bytes: bytes | None,
    *,
    verdict_record: dict[str, Any] | None = None,
    deactivate: bool = False,
    claude_dir: Path | str | None = None,
) -> bool:
    cdir = resolve_claude_dir(home, claude_dir)
    path = _plan_state_path(home, state_dir, claude_dir=cdir)
    key = _read_trusted_hmac_key(home, claude_dir=cdir)
    if key is None:
        return False
    with _locked(path):
        try:
            if not path.is_file():
                return False
            state = _read_json_dict(path)
        except STATE_ERRORS:
            return False
        if not isinstance(state, dict):
            return False
        if state.get("needs_reseal") and not deactivate:
            return False
        raw_tickets = state.get("tickets")
        tickets = _prune_tickets(raw_tickets if isinstance(raw_tickets, dict) else {})
        ticket = tickets.pop(ticket_id, None)
        state["tickets"] = tickets
        if not isinstance(ticket, dict):
            _atomic_write_json(path, state)
            return False

        subcmd = str(ticket.get("subcmd") or "")
        if deactivate:
            if subcmd != "deactivate" or ledger_bytes is not None:
                _atomic_write_json(path, state)
                return False
            snap = _plan_sealed_snapshot_path(home, state_dir, claude_dir=cdir)
            with contextlib.suppress(OSError):
                snap.unlink()
            sdir_p = Path(state_dir)
            for fname in (PLAN_SEALED_MARKER, PLAN_PENDING_TICKETS):
                with contextlib.suppress(OSError):
                    (sdir_p / fname).unlink()
            if not tickets:
                with contextlib.suppress(OSError):
                    path.unlink()
                return True
            state["sealed"] = False
            state["needs_reseal"] = False
            state.pop("ledger_hmac", None)
            state["valid_ledger_hmacs"] = []
            state["verdicts"] = {}
            state["gate_passes"] = {}
            _atomic_write_json(path, state)
            return True

        if ledger_bytes is None:
            _atomic_write_json(path, state)
            return False

        if subcmd in READONLY_TICKET_SUBS:
            pre_sha = str(ticket.get("pre_sha256") or "")
            if not pre_sha or _sha256_bytes(ledger_bytes) != pre_sha:
                _atomic_write_json(path, state)
                return False
            _atomic_write_json(path, state)
            return True

        post_hmac = compute_hmac(key, ledger_bytes)
        if subcmd == "restore-ledger":
            hist = state.get("valid_ledger_hmacs")
            if isinstance(hist, list) and hist and post_hmac not in hist:
                _atomic_write_json(path, state)
                return False

        if subcmd in (
            "run-checks",
            "log-event",
            "ack-reanchor",
            "record-verdict",
        ):
            pre_sha = str(ticket.get("pre_sha256") or "")
            if pre_sha and _sha256_bytes(ledger_bytes) != pre_sha:
                _atomic_write_json(path, state)
                return False
            existing_hmac = state.get("ledger_hmac")
            if (
                state.get("sealed")
                and isinstance(existing_hmac, str)
                and not hmac.compare_digest(existing_hmac, post_hmac)
            ):
                _atomic_write_json(path, state)
                return False

        if verdict_record is not None:
            if subcmd != "record-verdict" or not matches_agent_type(
                ticket.get("agent_type"), "phase-verifier"
            ):
                _atomic_write_json(path, state)
                return False
            payload = _canonical_json_bytes(verdict_record)
            vdig = _sha256_bytes(payload)
            vsig = compute_hmac(key, payload)
            verdicts = state.get("verdicts")
            verdict_map = dict(verdicts) if isinstance(verdicts, dict) else {}
            verdict_map[vdig] = vsig
            if len(verdict_map) > MAX_VERDICT_HMACS:
                oldest = list(verdict_map.keys())[: len(verdict_map) - MAX_VERDICT_HMACS]
                for old_k in oldest:
                    verdict_map.pop(old_k, None)
            state["verdicts"] = verdict_map

        prev_hmac = state.get("ledger_hmac")
        was_sealed = bool(state.get("sealed"))
        state["version"] = 1
        state["state_dir"] = _canonical_path(state_dir)
        proj_root = state.get("project_root") or _infer_project_root(state_dir)
        if proj_root:
            state["project_root"] = proj_root
        state["sealed"] = True
        state["needs_reseal"] = False
        state["ledger_hmac"] = post_hmac
        _record_valid_hmac(state, post_hmac)
        _atomic_write_json(path, state)
        snap_missing = not _plan_sealed_snapshot_path(home, state_dir, claude_dir=cdir).is_file()
        if (
            (not was_sealed)
            or not isinstance(prev_hmac, str)
            or not hmac.compare_digest(prev_hmac, post_hmac)
            or subcmd == "restore-ledger"
            or snap_missing
        ):
            _write_sealed_snapshots(home, state_dir, ledger_bytes, claude_dir=cdir)
        if subcmd == "restore-ledger":
            with contextlib.suppress(OSError):
                (Path(state_dir) / ".last-reminder-state.json").unlink()
        return True


def revoke_cli_ticket(
    home: str,
    state_dir: str,
    ticket_id: str,
    *,
    claude_dir: Path | str | None = None,
) -> bool:
    cdir = resolve_claude_dir(home, claude_dir)
    path = _plan_state_path(home, state_dir, claude_dir=cdir)
    if not path.is_file():
        return False
    with _locked(path):
        try:
            if not path.is_file():
                return False
            state = _read_json_dict(path)
        except STATE_ERRORS:
            return False
        if not isinstance(state, dict):
            return False
        raw_tickets = state.get("tickets")
        tickets = _prune_tickets(raw_tickets if isinstance(raw_tickets, dict) else {})
        existed = tickets.pop(ticket_id, None) is not None
        if existed or (isinstance(raw_tickets, dict) and len(tickets) != len(raw_tickets)):
            state["tickets"] = tickets
            _atomic_write_json(path, state)
        return existed


def _unticketed_refusal_reason(subcmd: str) -> str:
    return (
        f"ledger-cli: refused mutating '{subcmd}' on sealed plan without a Claude session hook ticket. "
        "Mutating ledger-cli.py commands must be run by Claude inside the session (never via '!' or Terminal) "
        "so PreToolUse/PostToolUse hooks can sign the ledger. "
        "If you need to re-sign an already-modified ledger from Terminal, run 'claude-harness reseal-plan'."
    )


def check_cli_mutation_ticket(
    home: str,
    state_dir: str,
    subcmd: str,
    *,
    claude_dir: Path | str | None = None,
) -> tuple[str, str]:
    cdir = resolve_claude_dir(home, claude_dir)
    path = _plan_state_path(home, state_dir, claude_dir=cdir)
    try:
        data = _read_json_dict(path)
    except PermissionError:
        return "unreadable", ""
    except FileNotFoundError:
        if (
            not _harness_platform.is_windows()
            and not has_hmac_key(home, claude_dir=cdir)
            and host_hardening_status(cdir)[0] == "hardened"
        ):
            return "unreadable", ""
        return "allow", ""
    except STATE_ERRORS:
        return "refuse", _unticketed_refusal_reason(subcmd)

    if not isinstance(data, dict):
        return "refuse", _unticketed_refusal_reason(subcmd)
    if not data.get("sealed") and not data.get("needs_reseal"):
        return "allow", ""

    raw_tickets = data.get("tickets")
    tickets = _prune_tickets(raw_tickets if isinstance(raw_tickets, dict) else {})
    for info in tickets.values():
        tsub = str(info.get("subcmd") or "")
        if tsub == subcmd or (tsub == "chained" and subcmd in CHAINABLE_MUTATING_SUBS):
            return "allow", ""
    return "refuse", _unticketed_refusal_reason(subcmd)


def _load_trusted_restore_context(
    home: str,
    state_dir: str,
    *,
    claude_dir: Path | str | None = None,
) -> tuple[Path, bytes, set[str]] | None:
    cdir = resolve_claude_dir(home, claude_dir)
    key = _read_trusted_hmac_key(home, claude_dir=cdir)
    if key is None:
        return None
    pstate_path = _plan_state_path(home, state_dir, claude_dir=cdir)
    try:
        if not pstate_path.is_file():
            return None
        state = _read_json_dict(pstate_path)
    except STATE_ERRORS:
        return None
    if not isinstance(state, dict) or state.get("needs_reseal"):
        return None
    raw_hist = state.get("valid_ledger_hmacs")
    valid_hmacs = {x for x in raw_hist if isinstance(x, str) and x} if isinstance(raw_hist, list) else set()
    if not valid_hmacs:
        return None
    return cdir, key, valid_hmacs


def can_restore_trusted(
    home: str,
    state_dir: str,
    *,
    claude_dir: Path | str | None = None,
) -> bool:
    ctx = _load_trusted_restore_context(home, state_dir, claude_dir=claude_dir)
    if ctx is None:
        return False
    cdir, key, valid_hmacs = ctx
    sdir = Path(state_dir)
    candidates = (
        _plan_sealed_snapshot_path(home, state_dir, claude_dir=cdir),
        sdir / PLAN_SEALED_MIRROR,
        sdir / ".ledger.last-good.json",
    )
    return any(_read_verified_snapshot_bytes(cand, key, valid_hmacs) is not None for cand in candidates)


def repair_sealed_mirror_from_host(
    home: str,
    state_dir: str,
    *,
    claude_dir: Path | str | None = None,
) -> tuple[bool, bool]:
    ctx = _load_trusted_restore_context(home, state_dir, claude_dir=claude_dir)
    if ctx is None:
        return False, False
    cdir, key, valid_hmacs = ctx
    snap = _plan_sealed_snapshot_path(home, state_dir, claude_dir=cdir)
    raw = _read_verified_snapshot_bytes(snap, key, valid_hmacs)
    if raw is None:
        return False, False
    mirror = Path(state_dir) / PLAN_SEALED_MIRROR
    existing = _read_regular_file_bytes(mirror)
    if existing == raw:
        return True, False
    try:
        _atomic_write_bytes(mirror, raw, mode=0o600, ensure_0700=False)
    except OSError:
        return True, False
    return True, True


def read_sealed_snapshot_bytes(
    home: str,
    state_dir: str,
    *,
    claude_dir: Path | str | None = None,
) -> bytes | None:
    snap = _plan_sealed_snapshot_path(home, state_dir, claude_dir=claude_dir)
    return _read_regular_file_bytes(snap)


def purge_untrusted_state_and_revoke_key(
    home: str = "",
    *,
    claude_dir: Path | str | None = None,
) -> dict[str, Any]:
    cdir = resolve_claude_dir(home, claude_dir)
    win32 = _harness_platform.is_windows()
    vdir = verify_state_dir(home, claude_dir=cdir)
    deleted_checks: list[str] = []
    cleared_stops: list[str] = []
    unresealed_plans: list[dict[str, str]] = []

    if vdir.is_dir():
        for cpath in sorted(vdir.glob("checks-*.json")):
            if os.path.lexists(str(cpath)):
                cpath.unlink()
                deleted_checks.append(str(cpath))

        for spath in sorted(vdir.glob("stop-*.json")):
            with _locked(spath):
                try:
                    sdata = _read_json_dict(spath)
                except _JSON_DECODE_ERRORS:
                    sdata = None
                if isinstance(sdata, dict):
                    sdata["verified"] = []
                else:
                    sdata = {"verified": []}
                _atomic_write_json(spath, sdata)
                cleared_stops.append(str(spath))

        for ppath in sorted(vdir.glob("plan-*.json")):
            with _locked(ppath):
                corrupt_source = False
                try:
                    pdata = _read_json_dict(ppath)
                except _JSON_DECODE_ERRORS:
                    pdata = None
                    corrupt_source = True
                if not isinstance(pdata, dict):
                    pdata = {}
                    corrupt_source = True
                sdir = str(pdata.get("state_dir") or "")
                proj_root = str(pdata.get("project_root") or "")
                if not proj_root and sdir:
                    proj_root = _infer_project_root(sdir)
                was_sealed = bool(pdata.get("sealed"))
                was_needs_reseal = bool(pdata.get("needs_reseal"))
                pdata["gate_passes"] = {}
                pdata["verdicts"] = {}
                pdata["tickets"] = {}
                pdata["valid_ledger_hmacs"] = []
                pdata.pop("ledger_hmac", None)
                pdata["sealed"] = False
                mark_reseal = (not win32) or was_sealed or was_needs_reseal or corrupt_source
                pdata["needs_reseal"] = mark_reseal
                if corrupt_source:
                    pdata["corrupt_source"] = True
                _atomic_write_json(ppath, pdata)
                if mark_reseal:
                    ledger_path = str(Path(sdir) / "plan-ledger.json") if sdir else ""
                    unresealed_plans.append(
                        {
                            "plan_state": str(ppath),
                            "project_root": proj_root,
                            "state_dir": sdir,
                            "ledger_path": ledger_path,
                        }
                    )

    kpath = _hmac_key_path(home, claude_dir=cdir)
    if vdir.is_dir() or os.path.lexists(str(kpath)):
        with _locked(kpath):
            if os.path.lexists(str(kpath)):
                kpath.unlink()

    return {
        "deleted_checks": deleted_checks,
        "cleared_stops": cleared_stops,
        "unresealed_plans": unresealed_plans,
    }


def purge_untrusted_state_and_rotate_key(
    home: str = "",
    *,
    claude_dir: Path | str | None = None,
) -> dict[str, Any]:
    cdir = resolve_claude_dir(home, claude_dir)
    win32 = _harness_platform.is_windows()
    hardened, missing = is_host_hardened_win32(cdir) if win32 else is_host_hardened(cdir)
    if not hardened:
        raise PermissionError(
            f"Host is not hardened ({', '.join(missing)}); refusing rotate-key purge"
        )
    res = purge_untrusted_state_and_revoke_key(home, claude_dir=cdir)
    if not win32:
        mint_hmac_key(home, rotate=True, claude_dir=cdir)
    return res


def _validate_reseal_host(
    home: str,
    cdir: Path,
    action: str,
) -> tuple[bool, bytes | None]:
    win32 = _harness_platform.is_windows()
    hardened, missing = is_host_hardened_win32(cdir) if win32 else is_host_hardened(cdir)
    if not hardened:
        raise PermissionError(
            f"Host is not hardened ({', '.join(missing)}); refusing {action}"
        )
    if win32:
        if has_hmac_key(home, claude_dir=cdir):
            raise PermissionError(
                "Unexpected hmac.key present on native Windows; run 'claude-harness harden --rotate-key' first"
            )
        return True, None
    key = _read_trusted_hmac_key(home, claude_dir=cdir)
    if key is None:
        raise PermissionError(
            "Trusted hmac.key is missing or invalid; run 'claude-harness harden --rotate-key' first"
        )
    return False, key


def _write_unkeyed_ledger_artifacts(
    state_dir: str,
    ledger_obj: dict[str, Any],
    ledger_bytes: bytes,
) -> None:
    sdir = Path(state_dir)
    digest_hex = _sha256_bytes(_canonical_json_bytes(ledger_obj)) + "\n"
    _atomic_write_bytes(
        sdir / ".ledger-digest",
        digest_hex.encode("utf-8"),
        mode=0o644,
        ensure_0700=False,
    )
    _atomic_write_bytes(
        sdir / ".ledger.last-good.json",
        ledger_bytes,
        mode=0o644,
        ensure_0700=False,
    )
    with contextlib.suppress(OSError):
        (sdir / ".last-reminder-state.json").unlink()


def _count_adr_records(state_dir: str) -> int:
    adr_path = Path(state_dir) / "decisions-adr.jsonl"
    try:
        if not adr_path.is_file():
            return 0
        count = 0
        with adr_path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if not s:
                    continue
                try:
                    rec = json.loads(s)
                except _JSON_DECODE_ERRORS:
                    continue
                if isinstance(rec, dict):
                    count += 1
        return count
    except OSError:
        return 0


def _summarize_ledger(state_dir: str, ledger_obj: dict[str, Any]) -> dict[str, Any]:
    raw_active = ledger_obj.get("active_phase_id")
    active_phase_id = raw_active if isinstance(raw_active, str) else None
    phases_out: list[dict[str, Any]] = []
    for ph in ledger_obj.get("phases") or []:
        if not isinstance(ph, dict):
            continue
        raw_acs = ph.get("acceptance_criteria")
        acs = raw_acs if isinstance(raw_acs, list) else []
        live_acs = [ac for ac in acs if isinstance(ac, dict) and not ac.get("retired_by")]
        passed = sum(1 for ac in live_acs if ac.get("passes"))
        phases_out.append(
            {
                "id": str(ph.get("id") or ""),
                "status": str(ph.get("status") or ""),
                "passed": passed,
                "total": len(live_acs),
            }
        )
    return {
        "plan_id": str(ledger_obj.get("plan_id") or ""),
        "active_phase_id": active_phase_id,
        "phases": phases_out,
        "adr_count": _count_adr_records(state_dir),
    }


def _ledger_digest_matches(state_dir: str | Path, ledger_obj: dict[str, Any]) -> bool:
    expected = _sha256_bytes(_canonical_json_bytes(ledger_obj))
    digest_path = Path(state_dir) / ".ledger-digest"
    try:
        stored = digest_path.read_text(encoding="utf-8").strip() if digest_path.is_file() else ""
    except _LEDGER_READ_ERRORS:
        stored = ""
    return bool(stored) and hmac.compare_digest(stored, expected)


def _audit_entry(
    issue: str,
    plan_state: Path,
    project_root: str = "",
    state_dir: str = "",
    ledger_path: str = "",
) -> dict[str, str]:
    return {
        "issue": issue,
        "plan_state": str(plan_state),
        "project_root": project_root,
        "state_dir": state_dir,
        "ledger_path": ledger_path,
    }


def audit_sealed_plans(
    home: str = "",
    *,
    claude_dir: Path | str | None = None,
) -> list[dict[str, Any]]:
    cdir = resolve_claude_dir(home, claude_dir)
    vdir = verify_state_dir(home, claude_dir=cdir)
    out: list[dict[str, Any]] = []
    if not vdir.is_dir():
        return out

    win32 = _harness_platform.is_windows()
    key = None if win32 else _read_hmac_key_if_present(home, claude_dir=cdir)

    for ppath in sorted(vdir.glob("plan-*.json")):
        if ppath.is_dir() and not ppath.is_symlink():
            continue
        try:
            state = _read_json_dict(ppath)
        except STATE_ERRORS:
            state = None
        if not isinstance(state, dict):
            out.append(_audit_entry("corrupt_state", ppath))
            continue

        sdir = str(state.get("state_dir") or "")
        proj_root = str(state.get("project_root") or "")
        if not proj_root and sdir:
            proj_root = _infer_project_root(sdir)
        if not sdir:
            out.append(_audit_entry("corrupt_state", ppath, project_root=proj_root))
            continue

        if not state.get("sealed") and not state.get("needs_reseal"):
            continue

        ledger_path = Path(sdir) / "plan-ledger.json"
        if not ledger_path.is_file():
            out.append(_audit_entry("missing_ledger", ppath, proj_root, sdir, str(ledger_path)))
            continue

        try:
            ledger_bytes = ledger_path.read_bytes()
            ledger_obj = json.loads(ledger_bytes.decode("utf-8"))
        except _LEDGER_READ_ERRORS:
            ledger_obj = None
            ledger_bytes = b""
        if not isinstance(ledger_obj, dict):
            out.append(_audit_entry("corrupt_ledger", ppath, proj_root, sdir, str(ledger_path)))
            continue

        if state.get("needs_reseal"):
            out.append(_audit_entry("needs_reseal", ppath, proj_root, sdir, str(ledger_path)))
            continue

        if win32:
            out.append(_audit_entry("hmac_mismatch", ppath, proj_root, sdir, str(ledger_path)))
            continue

        expected = state.get("ledger_hmac")
        if (
            key is None
            or not isinstance(expected, str)
            or not expected
            or not hmac.compare_digest(expected, compute_hmac(key, ledger_bytes))
        ):
            out.append(_audit_entry("hmac_mismatch", ppath, proj_root, sdir, str(ledger_path)))
            continue
        if not _ledger_digest_matches(sdir, ledger_obj):
            out.append(_audit_entry("digest_mismatch", ppath, proj_root, sdir, str(ledger_path)))

    return out


def reseal_single_plan(
    home: str,
    state_dir: str,
    *,
    claude_dir: Path | str | None = None,
    dry_run: bool = False,
) -> dict[str, Any]:
    cdir = resolve_claude_dir(home, claude_dir)
    win32, key = _validate_reseal_host(home, cdir, "reseal-plan")

    sdir_canon = _canonical_path(state_dir)
    ledger_path = Path(sdir_canon) / "plan-ledger.json"
    if not ledger_path.is_file():
        raise ValueError(f"plan-ledger.json not found at {ledger_path}")
    try:
        ledger_bytes = ledger_path.read_bytes()
        current_text = ledger_bytes.decode("utf-8")
        ledger_obj = json.loads(current_text)
    except _LEDGER_READ_ERRORS as exc:
        raise ValueError(f"Invalid plan-ledger.json at {ledger_path}: {exc}") from exc
    if (
        not isinstance(ledger_obj, dict)
        or not isinstance(ledger_obj.get("plan_id"), str)
        or not isinstance(ledger_obj.get("phases"), list)
    ):
        raise ValueError(
            f"Invalid plan-ledger.json at {ledger_path}: expected object with string 'plan_id' and list 'phases'"
        )

    prev_bytes = read_sealed_snapshot_bytes(home, sdir_canon, claude_dir=cdir)
    previous_text: str | None = None
    has_previous_snapshot = False
    if prev_bytes is not None:
        try:
            previous_text = prev_bytes.decode("utf-8")
            has_previous_snapshot = True
        except UnicodeDecodeError:
            previous_text = None
            has_previous_snapshot = False

    summary = _summarize_ledger(sdir_canon, ledger_obj)
    digest_matches = _ledger_digest_matches(sdir_canon, ledger_obj)

    ppath = _plan_state_path(home, sdir_canon, claude_dir=cdir)
    with _locked(ppath):
        pstate_exists = ppath.is_file()
        try:
            state = _read_json_dict(ppath) if pstate_exists else {}
        except STATE_ERRORS:
            state = {}
        if not isinstance(state, dict):
            state = {}

        proj_root = str(state.get("project_root") or "")
        if not proj_root:
            proj_root = _infer_project_root(sdir_canon)

        verdicts = state.get("verdicts")
        preserved_verdicts = len(verdicts) if isinstance(verdicts, dict) else 0
        gate_passes = state.get("gate_passes")
        preserved_gate_passes = len(gate_passes) if isinstance(gate_passes, dict) else 0

        sig = ""
        if win32:
            already_sealed = (
                not state.get("needs_reseal")
                and not state.get("sealed")
                and digest_matches
                and (Path(sdir_canon) / ".ledger.last-good.json").is_file()
            )
        else:
            assert key is not None
            sig = compute_hmac(key, ledger_bytes)
            existing_hmac = state.get("ledger_hmac")
            already_sealed = (
                not state.get("needs_reseal")
                and bool(state.get("sealed"))
                and isinstance(existing_hmac, str)
                and bool(existing_hmac)
                and hmac.compare_digest(existing_hmac, sig)
                and digest_matches
            )

        if already_sealed:
            status = "already_sealed"
        elif dry_run:
            status = "would_reseal"
        else:
            _write_unkeyed_ledger_artifacts(sdir_canon, ledger_obj, ledger_bytes)
            state["version"] = 1
            state["state_dir"] = sdir_canon
            if proj_root:
                state["project_root"] = proj_root
            if win32:
                state["sealed"] = False
                state["needs_reseal"] = False
                state.pop("ledger_hmac", None)
                state["valid_ledger_hmacs"] = []
                if pstate_exists:
                    _atomic_write_json(ppath, state)
            else:
                state["sealed"] = True
                state["needs_reseal"] = False
                state["ledger_hmac"] = sig
                _record_valid_hmac(state, sig)
                _atomic_write_json(ppath, state)
                _write_sealed_snapshots(home, sdir_canon, ledger_bytes, claude_dir=cdir)
            status = "resealed"

    return {
        "status": status,
        "plan_state": str(ppath),
        "state_dir": sdir_canon,
        "project_root": proj_root,
        "ledger_path": str(ledger_path),
        "has_previous_snapshot": has_previous_snapshot,
        "previous_text": previous_text,
        "current_text": current_text,
        "summary": summary,
        "preserved_verdicts": preserved_verdicts,
        "preserved_gate_passes": preserved_gate_passes,
    }


def reseal_plans(
    home: str = "",
    *,
    claude_dir: Path | str | None = None,
) -> list[dict[str, str]]:
    cdir = resolve_claude_dir(home, claude_dir)
    win32, key = _validate_reseal_host(home, cdir, "reseal-plans")
    vdir = verify_state_dir(home, claude_dir=cdir)
    results: list[dict[str, str]] = []
    if not vdir.is_dir():
        return results

    for ppath in sorted(vdir.glob("plan-*.json")):
        with _locked(ppath):
            try:
                state = _read_json_dict(ppath)
            except STATE_ERRORS:
                state = None
            if not isinstance(state, dict):
                print(f"WARNING: skipping corrupt plan state file {ppath}", file=sys.stderr)
                results.append(
                    {
                        "plan_state": str(ppath),
                        "project_root": "",
                        "state_dir": "",
                        "ledger_path": "",
                        "status": "skipped_corrupt_state",
                    }
                )
                continue
            sdir = str(state.get("state_dir") or "")
            proj_root = str(state.get("project_root") or "")
            if not proj_root and sdir:
                proj_root = _infer_project_root(sdir)
            if not sdir:
                print(f"WARNING: skipping plan state without state_dir: {ppath}", file=sys.stderr)
                results.append(
                    {
                        "plan_state": str(ppath),
                        "project_root": proj_root,
                        "state_dir": "",
                        "ledger_path": "",
                        "status": "skipped_missing_state_dir",
                    }
                )
                continue
            ledger_path = Path(sdir) / "plan-ledger.json"
            if not ledger_path.is_file():
                print(
                    f"WARNING: skipping plan with missing plan-ledger.json: {ledger_path}",
                    file=sys.stderr,
                )
                results.append(
                    {
                        "plan_state": str(ppath),
                        "project_root": proj_root,
                        "state_dir": sdir,
                        "ledger_path": str(ledger_path),
                        "status": "skipped_missing_ledger",
                    }
                )
                continue
            try:
                ledger_bytes = ledger_path.read_bytes()
                ledger_obj = json.loads(ledger_bytes.decode("utf-8"))
            except _LEDGER_READ_ERRORS:
                ledger_obj = None
                ledger_bytes = b""
            if not isinstance(ledger_obj, dict):
                print(
                    f"WARNING: skipping plan with corrupt/invalid plan-ledger.json: {ledger_path}",
                    file=sys.stderr,
                )
                results.append(
                    {
                        "plan_state": str(ppath),
                        "project_root": proj_root,
                        "state_dir": sdir,
                        "ledger_path": str(ledger_path),
                        "status": "skipped_corrupt_ledger",
                    }
                )
                continue

            needs = bool(state.get("needs_reseal"))
            if win32:
                if not needs and not state.get("sealed"):
                    results.append(
                        {
                            "plan_state": str(ppath),
                            "project_root": proj_root,
                            "state_dir": sdir,
                            "ledger_path": str(ledger_path),
                            "status": "already_sealed",
                        }
                    )
                    continue
            else:
                unsealed_active = (not state.get("sealed")) and (ledger_obj.get("active_phase_id") is not None)
                if not needs and not unsealed_active:
                    results.append(
                        {
                            "plan_state": str(ppath),
                            "project_root": proj_root,
                            "state_dir": sdir,
                            "ledger_path": str(ledger_path),
                            "status": "already_sealed",
                        }
                    )
                    continue

            _write_unkeyed_ledger_artifacts(sdir, ledger_obj, ledger_bytes)
            state["version"] = 1
            state["state_dir"] = _canonical_path(sdir)
            if proj_root:
                state["project_root"] = proj_root
            if win32:
                state["sealed"] = False
                state["needs_reseal"] = False
                state.pop("ledger_hmac", None)
                state["valid_ledger_hmacs"] = []
                _atomic_write_json(ppath, state)
            else:
                assert key is not None
                sig = compute_hmac(key, ledger_bytes)
                state["sealed"] = True
                state["needs_reseal"] = False
                state["ledger_hmac"] = sig
                state["valid_ledger_hmacs"] = [sig]
                _atomic_write_json(ppath, state)
                _write_sealed_snapshots(home, sdir, ledger_bytes, claude_dir=cdir)
            results.append(
                {
                    "plan_state": str(ppath),
                    "project_root": proj_root,
                    "state_dir": sdir,
                    "ledger_path": str(ledger_path),
                    "status": "resealed",
                }
            )
    return results


def sealed_roots(home: str = "", *, claude_dir: Path | str | None = None) -> list[str]:
    vdir = verify_state_dir(home, claude_dir=claude_dir)
    roots: list[str] = []
    try:
        entries = sorted(vdir.glob("plan-*.json"))
    except OSError:
        return roots
    for path in entries:
        try:
            data = _read_json_dict(path)
        except STATE_ERRORS:
            continue
        if isinstance(data, dict) and (data.get("sealed") or data.get("needs_reseal")):
            root = data.get("project_root")
            if isinstance(root, str) and root:
                roots.append(root)
    return roots


def verify_verdict_hmac(
    home: str,
    state_dir: str,
    verdict_record: dict[str, Any],
    *,
    claude_dir: Path | str | None = None,
) -> bool:
    if not isinstance(verdict_record, dict):
        return False
    cdir = resolve_claude_dir(home, claude_dir)
    path = _plan_state_path(home, state_dir, claude_dir=cdir)
    key = _read_trusted_hmac_key(home, claude_dir=cdir)
    if key is None:
        return False
    try:
        if not path.is_file():
            return False
        state = _read_json_dict(path)
    except STATE_ERRORS:
        return False
    if not isinstance(state, dict) or state.get("needs_reseal"):
        return False
    verdicts = state.get("verdicts")
    if not isinstance(verdicts, dict):
        return False
    payload = _canonical_json_bytes(verdict_record)
    vdig = _sha256_bytes(payload)
    stored = verdicts.get(vdig)
    if not isinstance(stored, str) or not stored:
        return False
    expected = compute_hmac(key, payload)
    return hmac.compare_digest(stored, expected)


def _check_entry_key(cmd: str, tree_fp: str, cf_hash: str) -> str:
    return _sha256_bytes(_canonical_json_bytes([cmd, tree_fp, cf_hash]))


def record_check_pass(
    home: str,
    root: str,
    cmd: str,
    tree_fp: str,
    cf_hash: str,
    output_sha256: str,
    *,
    claude_dir: Path | str | None = None,
) -> None:
    if not tree_fp or tree_fp == "unavailable":
        return
    try:
        cdir = resolve_claude_dir(home, claude_dir)
        key = _read_trusted_hmac_key(home, claude_dir=cdir)
        if key is None:
            return
        path = _checks_state_path(home, root, claude_dir=cdir)
        body = {
            "cmd": cmd,
            "tree_fp": tree_fp,
            "cf_hash": cf_hash,
            "output_sha256": output_sha256,
        }
        sig = compute_hmac(key, _canonical_json_bytes(body))
        entry = {**body, "ts": time.time(), "hmac": sig}
        ekey = _check_entry_key(cmd, tree_fp, cf_hash)
        with _locked(path):
            try:
                data = _read_json_dict(path) if path.is_file() else {}
            except STATE_ERRORS:
                data = {}
            if not isinstance(data, dict):
                data = {}
            raw_entries = data.get("checks")
            entries = dict(raw_entries) if isinstance(raw_entries, dict) else {}
            entries.pop(ekey, None)
            entries[ekey] = entry
            if len(entries) > MAX_CHECK_RECORDS:
                oldest = list(entries.keys())[: len(entries) - MAX_CHECK_RECORDS]
                for old_k in oldest:
                    entries.pop(old_k, None)
            data["version"] = 1
            data["root"] = _canonical_path(root)
            data["checks"] = entries
            _atomic_write_json(path, data)
    except STATE_ERRORS:
        return


def lookup_check_pass(
    home: str,
    root: str,
    cmd: str,
    tree_fp: str,
    cf_hash: str,
    *,
    claude_dir: Path | str | None = None,
) -> dict[str, Any] | None:
    if not tree_fp or tree_fp == "unavailable":
        return None
    cdir = resolve_claude_dir(home, claude_dir)
    key = _read_trusted_hmac_key(home, claude_dir=cdir)
    if key is None:
        return None
    path = _checks_state_path(home, root, claude_dir=cdir)
    try:
        if not path.is_file():
            return None
        data = _read_json_dict(path)
    except STATE_ERRORS:
        return None
    if not isinstance(data, dict):
        return None
    entries = data.get("checks")
    if not isinstance(entries, dict):
        return None
    ekey = _check_entry_key(cmd, tree_fp, cf_hash)
    entry = entries.get(ekey)
    if not isinstance(entry, dict):
        return None
    if entry.get("cmd") != cmd or entry.get("tree_fp") != tree_fp or entry.get("cf_hash") != cf_hash:
        return None
    out_sha = entry.get("output_sha256")
    sig = entry.get("hmac")
    if not isinstance(out_sha, str) or not isinstance(sig, str) or not sig:
        return None
    body = {
        "cmd": cmd,
        "tree_fp": tree_fp,
        "cf_hash": cf_hash,
        "output_sha256": out_sha,
    }
    expected = compute_hmac(key, _canonical_json_bytes(body))
    if not hmac.compare_digest(sig, expected):
        return None
    return {
        "cmd": cmd,
        "exit": 0,
        "seconds": 0.0,
        "output_sha256": out_sha,
        "tail": "",
        "cached": True,
    }


def record_gate_pass(
    home: str,
    state_dir: str,
    phase_id: str,
    fp: str,
    ledger_digest: str,
    *,
    claude_dir: Path | str | None = None,
) -> None:
    if not fp or fp == "unavailable":
        return
    try:
        cdir = resolve_claude_dir(home, claude_dir)
        key = _read_trusted_hmac_key(home, claude_dir=cdir)
        if key is None:
            return
        path = _plan_state_path(home, state_dir, claude_dir=cdir)
        body = {"phase_id": phase_id, "fp": fp, "ledger_digest": ledger_digest}
        sig = compute_hmac(key, _canonical_json_bytes(body))
        gkey = _sha256_bytes(_canonical_json_bytes([phase_id, fp, ledger_digest]))
        with _locked(path):
            try:
                state = _read_json_dict(path) if path.is_file() else {}
            except STATE_ERRORS:
                state = {}
            if not isinstance(state, dict):
                state = {}
            raw_gp = state.get("gate_passes")
            gp = dict(raw_gp) if isinstance(raw_gp, dict) else {}
            gp.pop(gkey, None)
            gp[gkey] = {**body, "ts": time.time(), "hmac": sig}
            if len(gp) > MAX_GATE_PASSES:
                oldest = list(gp.keys())[: len(gp) - MAX_GATE_PASSES]
                for old_k in oldest:
                    gp.pop(old_k, None)
            state["version"] = 1
            state["state_dir"] = _canonical_path(state_dir)
            state["gate_passes"] = gp
            _atomic_write_json(path, state)
    except STATE_ERRORS:
        return


def lookup_gate_pass(
    home: str,
    state_dir: str,
    phase_id: str,
    fp: str,
    ledger_digest: str,
    *,
    claude_dir: Path | str | None = None,
) -> bool:
    if not fp or fp == "unavailable":
        return False
    cdir = resolve_claude_dir(home, claude_dir)
    key = _read_trusted_hmac_key(home, claude_dir=cdir)
    if key is None:
        return False
    path = _plan_state_path(home, state_dir, claude_dir=cdir)
    try:
        if not path.is_file():
            return False
        state = _read_json_dict(path)
    except STATE_ERRORS:
        return False
    if not isinstance(state, dict) or state.get("needs_reseal"):
        return False
    gp = state.get("gate_passes")
    if not isinstance(gp, dict):
        return False
    gkey = _sha256_bytes(_canonical_json_bytes([phase_id, fp, ledger_digest]))
    entry = gp.get(gkey)
    if not isinstance(entry, dict):
        return False
    if (
        entry.get("phase_id") != phase_id
        or entry.get("fp") != fp
        or entry.get("ledger_digest") != ledger_digest
    ):
        return False
    sig = entry.get("hmac")
    if not isinstance(sig, str) or not sig:
        return False
    body = {"phase_id": phase_id, "fp": fp, "ledger_digest": ledger_digest}
    expected = compute_hmac(key, _canonical_json_bytes(body))
    return hmac.compare_digest(sig, expected)


def detect_legacy_v2(claude_dir: Path | str) -> list[str]:
    """Read-only detector for v0.1.0/v0.2.0 claude-harness artifacts."""
    cdir = Path(claude_dir)
    findings: list[str] = []

    manifest = cdir / ".claude-harness-manifest.json"
    if os.path.lexists(str(manifest)):
        findings.append(f"Legacy manifest present: {manifest}")

    norm_cdir = str(cdir).replace("\\", "/").rstrip("/")
    abs_cdir = os.path.abspath(str(cdir)).replace("\\", "/").rstrip("/")
    real_cdir = _canonical_path(str(cdir)).replace("\\", "/").rstrip("/")
    hook_prefixes = (
        "~/.claude/hooks/",
        "$HOME/.claude/hooks/",
        "${HOME}/.claude/hooks/",
        f"{norm_cdir}/hooks/",
        f"{abs_cdir}/hooks/",
        f"{real_cdir}/hooks/",
    )

    settings_path = cdir / "settings.json"
    try:
        settings = _read_json_dict(settings_path) if settings_path.is_file() else None
    except STATE_ERRORS:
        settings = None

    if isinstance(settings, dict):
        hooks = settings.get("hooks")
        if isinstance(hooks, dict):
            matched_scripts: list[str] = []
            for event_entries in hooks.values():
                if not isinstance(event_entries, list):
                    continue
                for entry in event_entries:
                    if not isinstance(entry, dict):
                        continue
                    inner_hooks = entry.get("hooks")
                    if not isinstance(inner_hooks, list):
                        continue
                    for hk in inner_hooks:
                        if not isinstance(hk, dict):
                            continue
                        cmd = hk.get("command")
                        if not isinstance(cmd, str) or not cmd:
                            continue
                        cmd_norm = cmd.replace("\\", "/")
                        for script in LEGACY_V2_HOOK_SCRIPTS:
                            if script in matched_scripts:
                                continue
                            if any(f"{prefix}{script}" in cmd_norm for prefix in hook_prefixes):
                                matched_scripts.append(script)
            if matched_scripts:
                findings.append(
                    f"Residual legacy settings.json hooks referencing: {', '.join(matched_scripts)}"
                )

        env = settings.get("env")
        if isinstance(env, dict):
            cli_val = env.get("PLAN_ENGINE_CLI")
            if isinstance(cli_val, str) and cli_val.strip():
                cli_norm = cli_val.replace("\\", "/")
                cli_targets = tuple(f"{prefix}ledger-cli.py" for prefix in hook_prefixes)
                if any(target in cli_norm for target in cli_targets):
                    findings.append(f"Residual legacy settings.json env.PLAN_ENGINE_CLI={cli_val!r}")

    for agent_name in ("blind-reviewer.md", "phase-verifier.md"):
        agent_path = cdir / "agents" / agent_name
        try:
            if not agent_path.is_file():
                continue
            text = agent_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        m = _FRONTMATTER_RE.match(text)
        if m:
            fm = m.group(1)
            if _HOOKS_KEY_RE.search(fm) and ".claude/hooks/" in fm.replace("\\", "/"):
                findings.append(f"Legacy agent frontmatter hooks in {agent_path}")

    return findings
