"""Host-only HMAC key, plan ledger seal/tickets, verifier verdict attestation, and check cache.

Stored under ~/.claude/verify-state (host-only: denyRead + denyWrite in Claude Code's sandbox).
Python 3.9+ stdlib only. Uses named exception tuples rather than `except (A, B):` so
`ruff format` with `target-version = "py314"` stays valid on Python 3.9.
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

STATE_ERRORS = (OSError, ValueError, TypeError, RecursionError)
TICKET_TTL_S = 1800.0
MAX_VALID_HMACS = 64
MAX_VERDICT_HMACS = 64
MAX_CHECK_RECORDS = 128
MAX_GATE_PASSES = 32


def _canonical_path(path: str) -> str:
    return os.path.realpath(path)


def _path_key(path: str) -> str:
    return hashlib.sha256(_canonical_path(path).encode("utf-8", "surrogateescape")).hexdigest()[:16]


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8",
        "surrogateescape",
    )


def _sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def verify_state_dir(home: str) -> Path:
    base = home or os.path.expanduser("~")
    return Path(base) / ".claude" / "verify-state"


def _hmac_key_path(home: str) -> Path:
    return verify_state_dir(home) / "hmac.key"


def _plan_state_path(home: str, state_dir: str) -> Path:
    return verify_state_dir(home) / f"plan-{_path_key(state_dir)}.json"


def _checks_state_path(home: str, root: str) -> Path:
    return verify_state_dir(home) / f"checks-{_path_key(root)}.json"


def _lock_path_for(target: Path) -> Path:
    return target.with_name(f".{target.name}.lock")


def _ensure_dir_0700(vdir: Path) -> None:
    vdir.mkdir(parents=True, exist_ok=True)
    os.chmod(str(vdir), 0o700)


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    _ensure_dir_0700(path.parent)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.stem}.", dir=str(path.parent))
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, mode)
        view = memoryview(data)
        written = 0
        while written < len(view):
            written += os.write(fd, view[written:])
        os.close(fd)
        fd = -1
        os.chmod(tmp, mode)
        os.replace(tmp, str(path))
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    _atomic_write_bytes(path, text.encode("utf-8", "surrogateescape"), mode=0o600)


@contextlib.contextmanager
def _locked(target: Path) -> Iterator[None]:
    _ensure_dir_0700(target.parent)
    lock_p = _lock_path_for(target)
    fd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        with contextlib.suppress(OSError):
            os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _read_json_dict(path: Path) -> dict[str, Any] | None:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return raw if isinstance(raw, dict) else None


def _read_hmac_key_if_present(home: str) -> bytes | None:
    kpath = _hmac_key_path(home)
    try:
        data = kpath.read_bytes()
    except OSError:
        return None
    return data if len(data) == 32 else None


def ensure_hmac_key(home: str) -> bytes:
    kpath = _hmac_key_path(home)
    with _locked(kpath):
        try:
            existing = kpath.read_bytes()
        except OSError:
            existing = b""
        if len(existing) == 32:
            with contextlib.suppress(OSError):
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


def has_state(home: str, state_dir: str) -> bool:
    path = _plan_state_path(home, state_dir)
    try:
        if not path.is_file():
            return False
        data = _read_json_dict(path)
    except STATE_ERRORS:
        return False
    if not isinstance(data, dict):
        return False
    return bool(data.get("sealed") or data.get("ledger_hmac"))


def is_sealed(home: str, state_dir: str) -> bool:
    path = _plan_state_path(home, state_dir)
    try:
        if not path.is_file():
            return False
        data = _read_json_dict(path)
    except STATE_ERRORS:
        # Fail closed when an unreadable/corrupt plan state file exists on disk.
        return os.path.exists(str(path))
    if not isinstance(data, dict):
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


def sign_ledger_host(home: str, state_dir: str, ledger_bytes: bytes) -> str:
    key = ensure_hmac_key(home)
    path = _plan_state_path(home, state_dir)
    sig = compute_hmac(key, ledger_bytes)
    with _locked(path):
        try:
            state = _read_json_dict(path) if path.is_file() else {}
        except STATE_ERRORS:
            state = {}
        if not isinstance(state, dict):
            state = {}
        state["version"] = 1
        state["state_dir"] = _canonical_path(state_dir)
        proj_root = state.get("project_root") or _infer_project_root(state_dir)
        if proj_root:
            state["project_root"] = proj_root
        state["sealed"] = True
        state["ledger_hmac"] = sig
        _record_valid_hmac(state, sig)
        _atomic_write_json(path, state)
    return sig


def verify_ledger_hmac(
    home: str,
    state_dir: str,
    ledger_bytes: bytes,
    *,
    seal_if_missing: bool = False,
) -> bool:
    path = _plan_state_path(home, state_dir)
    try:
        exists = path.is_file()
    except OSError:
        return False
    if not exists:
        if seal_if_missing:
            sign_ledger_host(home, state_dir, ledger_bytes)
        return True
    try:
        state = _read_json_dict(path)
    except STATE_ERRORS:
        return False
    if not isinstance(state, dict):
        return False
    expected = state.get("ledger_hmac")
    if not state.get("sealed") or not isinstance(expected, str) or not expected:
        if seal_if_missing:
            sign_ledger_host(home, state_dir, ledger_bytes)
        return True
    key = _read_hmac_key_if_present(home)
    if key is None:
        return False
    actual = compute_hmac(key, ledger_bytes)
    return hmac.compare_digest(expected, actual)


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
) -> None:
    ensure_hmac_key(home)
    path = _plan_state_path(home, state_dir)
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


def get_ticket(home: str, state_dir: str, ticket_id: str) -> dict[str, Any] | None:
    path = _plan_state_path(home, state_dir)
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
) -> bool:
    path = _plan_state_path(home, state_dir)
    key = _read_hmac_key_if_present(home)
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
            if not tickets:
                with contextlib.suppress(OSError):
                    path.unlink()
                return True
            state["sealed"] = False
            state.pop("ledger_hmac", None)
            state["valid_ledger_hmacs"] = []
            state["verdicts"] = {}
            state["gate_passes"] = {}
            _atomic_write_json(path, state)
            return True

        if ledger_bytes is None:
            _atomic_write_json(path, state)
            return False

        post_hmac = compute_hmac(key, ledger_bytes)
        if subcmd == "restore-ledger":
            hist = state.get("valid_ledger_hmacs")
            if isinstance(hist, list) and hist and post_hmac not in hist:
                _atomic_write_json(path, state)
                return False

        if subcmd in (
            "status",
            "resolve-dir",
            "detect-baseline",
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
            if state.get("sealed") and isinstance(existing_hmac, str) and not hmac.compare_digest(existing_hmac, post_hmac):
                _atomic_write_json(path, state)
                return False

        if verdict_record is not None:
            if subcmd != "record-verdict" or ticket.get("agent_type") != "phase-verifier":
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

        state["version"] = 1
        state["state_dir"] = _canonical_path(state_dir)
        proj_root = state.get("project_root") or _infer_project_root(state_dir)
        if proj_root:
            state["project_root"] = proj_root
        state["sealed"] = True
        state["ledger_hmac"] = post_hmac
        _record_valid_hmac(state, post_hmac)
        _atomic_write_json(path, state)
        return True


def sealed_roots(home: str) -> list[str]:
    vdir = verify_state_dir(home)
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
        if isinstance(data, dict) and data.get("sealed"):
            root = data.get("project_root")
            if isinstance(root, str) and root:
                roots.append(root)
    return roots


def verify_verdict_hmac(home: str, state_dir: str, verdict_record: dict[str, Any]) -> bool:
    if not isinstance(verdict_record, dict):
        return False
    path = _plan_state_path(home, state_dir)
    key = _read_hmac_key_if_present(home)
    if key is None:
        return False
    try:
        if not path.is_file():
            return False
        state = _read_json_dict(path)
    except STATE_ERRORS:
        return False
    if not isinstance(state, dict):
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
) -> None:
    if not tree_fp or tree_fp == "unavailable":
        return
    try:
        key = ensure_hmac_key(home)
        path = _checks_state_path(home, root)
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
) -> dict[str, Any] | None:
    if not tree_fp or tree_fp == "unavailable":
        return None
    key = _read_hmac_key_if_present(home)
    if key is None:
        return None
    path = _checks_state_path(home, root)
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
) -> None:
    if not fp or fp == "unavailable":
        return
    try:
        key = ensure_hmac_key(home)
        path = _plan_state_path(home, state_dir)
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
) -> bool:
    if not fp or fp == "unavailable":
        return False
    key = _read_hmac_key_if_present(home)
    if key is None:
        return False
    path = _plan_state_path(home, state_dir)
    try:
        if not path.is_file():
            return False
        state = _read_json_dict(path)
    except STATE_ERRORS:
        return False
    if not isinstance(state, dict):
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
