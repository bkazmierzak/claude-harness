"""Hook event handlers. Exit 2 + stderr blocks; exit 0 (+ optional plain stdout) allows/adds context.

Only reached after the pure-bash fast path in lib/fastpath.sh found an active plan registered for
a root containing the hook's cwd (verifier-bash is always reached).
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib
import json
import math
import os
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple

from . import core
from .core import Project
from .ledger import TASK_TAG_RE, declared_commands

_LAZY_SUBMODS = frozenset({"gate", "gitops", "guards", "render"})


def __getattr__(name: str) -> Any:
    """Lazy-load heavy sibling modules so Stop/Prompt hooks skip parsing guards/gate/render."""
    if name in _LAZY_SUBMODS:
        mod = importlib.import_module(f".{name}", __package__)
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


EDIT_TOOLS = {"Edit", "Write", "MultiEdit", "NotebookEdit"}
STRIKE_LIMIT = 3  # TaskCompleted failures before the block message escalates to the user
STOP_STRIKE_LIMIT = 3  # Stop claims blocked per session (resets on real user prompt, D11)
_PROTOCOL_PATH = os.path.join(os.path.dirname(__file__), "protocol.md")

_LOCK_ERRORS = (OSError, core.EngineError)
_JSON_ERRORS = (OSError, ValueError)
_SUBPROCESS_ERRORS = (OSError, subprocess.SubprocessError)
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")


def _canon(path: str) -> str:
    hp = core.harness_platform()
    if hp is not None:
        return hp.canonical_path(path)
    return os.path.realpath(path)


def _is_abs_path(path: str) -> bool:
    if os.path.isabs(path):
        return True
    hp = core.harness_platform()
    return bool(hp is not None and hp.is_windows() and _WIN_ABS_RE.match(path))


def _matches_agent(agent: Any, expected: str) -> bool:
    if not isinstance(agent, str) or not agent or not expected:
        return False
    prefix, sep, suffix = agent.rpartition(":")
    return agent == expected or (sep == ":" and bool(prefix) and suffix == expected)

_SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")
ONGOING_WORK_RE = re.compile(
    r"\bstill\s+(?:fail(?:s|ing)?|broken|working|pending|open)\b"
    r"|\bremaining\s*:"
    r"|\b(?:criteria|tasks?|items?|parts?|work)\s+remain(?:s|ing)?\b"
    r"|\bremains\s*\."
    r"|\bcontinuing\s+with\b"
    r"|\bin\s+progress\b"
    r"|\bunderway\b"
    r"|\breopened\s+it\b"
    r"|\bam\s+(?:now\s+)?(?:fixing|working|looking\s+at|starting)\b"
    r"|\b(?:work|phase|task|feature)\s+is\s+blocked\b"
    r"|\bnot\s+(?:yet\s+)?(?:complete|completed|done|finished)\b"
    r"|\bnothing\s+(?:here\s+)?is\s+(?:done|finished|complete)\b",
    re.IGNORECASE,
)
_FOLLOWUP_CLAIM_Q_RE = re.compile(
    r"(?:^|[^?]*\b)(?:I(?:'ve|\s+have)\s+(?:completed|finished)"
    r"|(?:phase|plan|work|feature|task)\s+is\s+(?:done|complete|finished))"
    r"\b[^?]*?,\s*(?:but|and|so)\s+(?:should|shall|would|could|can|do)\b",
    re.IGNORECASE,
)
_FOLLOWUP_Q_SPLIT_RE = re.compile(
    r",\s*(?:but|and|so)\s+(?:should|shall|would|could|can|do)\b", re.IGNORECASE
)
CLAIM_RE = re.compile(
    r"\b(?:phase|plan|P\d+|implementation|feature|milestone|work|task|change|changes|PR"
    r"|pull\s+request|bug|fix|refactor|migration|everything(?:\s+requested)?"
    r"|all\s+(?:the\s+)?(?:tasks|phases|criteria|acceptance\s+criteria|checks|tests|work))\b"
    r"[^.!?;:\n]{0,60}?"
    r"\b(?:complete|completed|done|finished|implemented|shipped|fixed|resolved|verified"
    r"|satisfied|met|green|ready\s+for\s+review|pass(?:ing|ed)?)\b"
    r"|\ball\s+done\b"
    r"|^\s*done\s*(?:[.!]|$)"
    r"|^\s*shipped(?:\s+it)?\b"
    r"|\bthat\s+wraps\s+(?:it|things|everything)\s+up\b"
    r"|\bmission\s+accomplished\b"
    r"|\bI(?:'ve|\s+have)?\s+(?:finished|completed)\b"
    r"|\bsuccessfully\s+(?:completed|implemented|finished)\b"
    r"|\ball\s+(?:the\s+)?(?:acceptance\s+)?(?:criteria|checks|tests)\s+"
    r"(?:are\s+|have\s+been\s+)?(?:met|pass(?:ing|ed)?|satisfied|green)\b",
    re.IGNORECASE,
)
NEGATION_RE = re.compile(
    r"\b(?:not|never|no|none|nothing|neither|without|yet\s+to|incomplete|unfinished|unmet"
    r"|will|would|shall|should|can\s+be|could\s+be|once|when|after|until|before|if|unless|whether"
    r"|about\s+to|going\s+to|plan\s+to|need\s+to|half\s+of|part\s+of|partially|mostly|almost|nearly"
    r"|previous|prior|earlier|yesterday|by\s+mistake|mistakenly)\b"
    r"|n't\b"
    r"|\b\d+\s+of\s+\d+\b",
    re.IGNORECASE,
)
_CLAIM_SUFFIX_DISQUALIFY_RE = re.compile(
    r"\b(?:so\s+far|by\s+mistake|earlier|yesterday|yet)\b", re.IGNORECASE
)


def _safe_active_phase(ledger: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(ledger, dict):
        return None
    pid = ledger.get("active_phase_id")
    if not isinstance(pid, str) or not pid:
        return None
    phases = ledger.get("phases")
    if not isinstance(phases, list):
        return None
    for p in phases:
        if isinstance(p, dict) and p.get("id") == pid:
            return p
    return None


def _safe_unpassed(phase: Any) -> List[Dict[str, Any]]:
    if not isinstance(phase, dict):
        return []
    raw_acs = phase.get("acceptance_criteria")
    if not isinstance(raw_acs, list):
        return []
    return [
        ac for ac in raw_acs
        if isinstance(ac, dict) and not ac.get("retired_by") and not ac.get("passes")
    ]


def _trusted_plan_root(ctx: "Ctx") -> str:
    """Resolve canonical plan root, ignoring untrusted ledger fields when corrupt or tampered."""
    if not (ctx.corrupt or ctx.tampered) and isinstance(ctx.ledger, dict):
        raw_root = ctx.ledger.get("project_root")
        if isinstance(raw_root, str) and raw_root:
            return _canon(raw_root)
    return _canon(ctx.proj.root)


class Ctx:
    def __init__(self, proj: Project, ledger: Dict[str, Any], tampered: bool, corrupt: bool = False):
        self.proj = proj
        self.ledger = ledger
        self.tampered = tampered
        self.corrupt = corrupt
        self.phase = None if corrupt else _safe_active_phase(ledger)
        self.reanchor = core.reanchor_state(proj)


def _apply_host_hmac(ctx: Ctx, *, seal_if_missing: bool) -> Ctx:
    if ctx.corrupt or ctx.tampered:
        return ctx
    raw_bytes = core.read_ledger_bytes(ctx.proj)
    if raw_bytes is None:
        return ctx
    hs = core.harness_state()
    if hs is None:
        return ctx
    home = core.home()
    try:
        ok = hs.verify_ledger_hmac(home, ctx.proj.state_dir, raw_bytes, seal_if_missing=seal_if_missing)
    except OSError:
        if hs.has_state(home, ctx.proj.state_dir):
            ctx.tampered = True
        return ctx
    if not ok:
        ctx.tampered = True
    return ctx


def _eval_project_ctx(proj: Project, *, check_hmac: bool, seal_if_missing: bool,
                      keep_sealed_completed: bool = False) -> Optional[Ctx]:
    ledger, tampered = core.load_ledger(proj)
    hs = core.harness_state() if check_hmac else None
    home = core.home() if check_hmac else ""
    sealed = bool(hs is not None and hs.is_sealed(home, proj.state_dir))
    if ledger is None:
        if tampered or sealed:
            return Ctx(proj, {}, True, corrupt=True)
        if os.path.exists(proj.registry_file):
            core.unregister(proj)  # stale fast-path entry
        return None
    if ledger.get("active_phase_id") is None:
        if sealed and hs is not None:
            raw_bytes = core.read_ledger_bytes(proj)
            try:
                hmac_ok = raw_bytes is not None and hs.verify_ledger_hmac(
                    home, proj.state_dir, raw_bytes, seal_if_missing=False
                )
            except OSError:
                hmac_ok = False
            if not hmac_ok:
                return Ctx(proj, ledger, True)
            if keep_sealed_completed:
                return Ctx(proj, ledger, tampered)
        if tampered:
            return Ctx(proj, ledger, True)
        if os.path.exists(proj.registry_file):
            core.unregister(proj)  # stale fast-path entry
        return None
    ctx = Ctx(proj, ledger, tampered)
    if check_hmac:
        return _apply_host_hmac(ctx, seal_if_missing=seal_if_missing)
    return ctx


def context(data: Dict[str, Any], *, check_hmac: bool = False, seal_if_missing: bool = False,
            keep_sealed_completed: bool = False) -> Optional[Ctx]:
    proj = Project(data.get("cwd") or os.getcwd())
    return _eval_project_ctx(
        proj, check_hmac=check_hmac, seal_if_missing=seal_if_missing,
        keep_sealed_completed=keep_sealed_completed,
    )


def _active_ctx_for(path: Optional[str], *, check_hmac: bool = False,
                    seal_if_missing: bool = False,
                    keep_sealed_completed: bool = False) -> Optional[Ctx]:
    if not path:
        return None
    proj = Project(path)
    return _eval_project_ctx(
        proj, check_hmac=check_hmac, seal_if_missing=seal_if_missing,
        keep_sealed_completed=keep_sealed_completed,
    )


def _registered_roots() -> List[str]:
    roots: List[str] = []
    rdir = core.registry_dir()
    if not os.path.isdir(rdir):
        return roots
    for name in sorted(os.listdir(rdir)):
        if not name.endswith(".root"):
            continue
        try:
            with open(os.path.join(rdir, name), encoding="utf-8") as fh:
                root = fh.readline().strip()
            if root:
                roots.append(root)
        except OSError:
            continue
    return roots


def _resolve_tool_context(data: Dict[str, Any], *, check_hmac: bool = False,
                          seal_if_missing: bool = False,
                          keep_sealed_completed: bool = False) -> Optional[Ctx]:
    """Resolve active plan context from cwd, else (for outside-repo cwd like /tmp) from target
    file path, non-git CLAUDE_PROJECT_DIR, or a registered/sealed plan root named in the Bash command."""
    ctx = context(data, check_hmac=check_hmac, seal_if_missing=seal_if_missing,
                  keep_sealed_completed=keep_sealed_completed)
    if ctx is not None:
        return ctx
    ti = data.get("tool_input") or {}
    path = ti.get("file_path") or ti.get("notebook_path") or ""
    cwd_raw = data.get("cwd") or os.getcwd()
    cwd = _canon(cwd_raw)
    hp = core.harness_platform()
    if isinstance(path, str) and path:
        p_exp = hp.msys_to_win_path(path) if hp is not None else path
        target = _canon(p_exp) if _is_abs_path(p_exp) else _canon(os.path.join(cwd, p_exp))
        cand = os.path.dirname(target) or target
        ctx = _active_ctx_for(cand, check_hmac=check_hmac, seal_if_missing=seal_if_missing,
                              keep_sealed_completed=keep_sealed_completed)
        if ctx is not None:
            return ctx
    cwd_proj = Project(cwd_raw)
    if not cwd_proj.is_git:
        ctx = _active_ctx_for(
            os.environ.get("CLAUDE_PROJECT_DIR"),
            check_hmac=check_hmac,
            seal_if_missing=seal_if_missing,
            keep_sealed_completed=keep_sealed_completed,
        )
        if ctx is not None:
            return ctx
    cmd = ti.get("command") or ""
    roots = _registered_roots()
    if keep_sealed_completed:
        hs = core.harness_state()
        if hs is not None:
            seen_keys = {hp.path_key_str(r) for r in roots} if hp is not None else set(roots)
            for sroot in hs.sealed_roots(core.home()):
                skey = hp.path_key_str(sroot) if hp is not None else sroot
                if skey not in seen_keys:
                    seen_keys.add(skey)
                    roots.append(sroot)
    if isinstance(cmd, str) and cmd:
        cmd_norm = cmd.replace("\\", "/")
        cmd_low = cmd_norm.lower()
        win = hp is not None and hp.is_windows()
        for root in roots:
            root_norm = _canon(root).replace("\\", "/")
            matched = root in cmd or root_norm in cmd_norm
            if not matched and win:
                if root_norm.lower() in cmd_low:
                    matched = True
                elif len(root_norm) >= 2 and root_norm[1] == ":" and root_norm[0].isalpha():
                    msys_root = f"/{root_norm[0].lower()}{root_norm[2:]}"
                    if msys_root in cmd_low:
                        matched = True
            if matched:
                ctx = _active_ctx_for(root, check_hmac=check_hmac, seal_if_missing=seal_if_missing,
                                      keep_sealed_completed=keep_sealed_completed)
                if ctx is not None:
                    return ctx
    return None


def _bash_ticket_id(data: Dict[str, Any], cmd: str) -> str:
    tuid = data.get("tool_use_id")
    if isinstance(tuid, str) and tuid:
        return f"tuid:{tuid}"
    sid = str(data.get("session_id") or "")
    return f"cmd:{sid}:{core.sha256_text(cmd)}"


def _tool_response_failed(data: Dict[str, Any]) -> bool:
    if data.get("hook_event_name") == "PostToolUseFailure" or data.get("is_interrupt") is True:
        return True
    err = data.get("error")
    if isinstance(err, str) and err.strip():
        return True
    resp = data.get("tool_response")
    if not isinstance(resp, dict):
        return False
    if resp.get("is_error") is True or resp.get("interrupted") is True:
        return True
    for k in ("exitCode", "exit_code", "returncode"):
        rc = resp.get(k)
        if isinstance(rc, int) and rc != 0:
            return True
    return False


def _note_denial(site: str) -> None:
    """Mark a refusal that prints and returns 2 without block(); site is its literal denial-site ID
    (DL §4.1). Messages stay byte-identical."""


def block(ctx: Optional[Ctx], event: str, message: str, *, site: str, **fields: Any) -> int:
    """Print message and return 2. site is the literal denial-site ID (DL §4.1)."""
    if ctx is not None:
        try:
            core.log(ctx.proj, "hook_block", event=event, site=site, reason=message[:400], **fields)
        except OSError:
            pass
    print(message, file=sys.stderr)
    return 2


# ---------------------------------------------------------------- compaction

def on_pre_compact(data: Dict[str, Any]) -> int:
    ctx = context(data, check_hmac=True, seal_if_missing=False)
    if ctx is None or ctx.corrupt:
        return 0
    from . import gitops, render

    trigger = data.get("trigger") or "auto"
    render.write_checkpoint(ctx.proj, ctx.ledger, ctx.tampered)
    st = gitops.status(ctx.proj.root, ctx.proj.is_git)
    custom = data.get("custom_instructions") or ""
    core.log(ctx.proj, "pre_compact", trigger=trigger, dirty=len(st["dirty"]),
             custom_instructions_sha256=core.sha256_text(custom) if custom else None)
    valve = ctx.proj.path(core.ALLOW_DIRTY)
    if (trigger != "manual" and ctx.phase and ctx.phase.get("status") == "in_progress"
            and st["dirty"] and not os.path.exists(valve)):
        core.atomic_write_text(valve, core.now_iso() + "\n")
        pid = ctx.phase.get("id") if isinstance(ctx.phase.get("id"), str) else "active phase"
        return block(ctx, "pre-compact", (
            f"plan-engine deferred this {trigger} compaction once: phase {pid} is mid-edit "
            f"with {len(st['dirty'])} uncommitted file(s). Finish the current micro-step and record "
            f"progress (`{core.cli_cmd()} mark-criterion …` / `log-event`) first. The next compaction "
            "attempt will be allowed."), site="pe.hooks.precompact_defer")
    print(render.preserve_block(ctx.proj, ctx.ledger))
    return 0


def on_post_compact(data: Dict[str, Any]) -> int:
    ctx = context(data, check_hmac=True, seal_if_missing=False)
    if ctx is None or ctx.corrupt:
        return 0
    from . import render

    core.remove(ctx.proj.path(core.ALLOW_DIRTY))
    summary = data.get("compact_summary") or ""
    raw_anchors: List[Any] = []
    if isinstance(ctx.ledger, dict):
        raw_anchors.extend([ctx.ledger.get("plan_id"), ctx.ledger.get("active_phase_id")])
    raw_anchors += [r.get("id") for r in core.adrs(ctx.proj)[-2:]]
    if ctx.phase is not None:
        raw_allowed = ctx.phase.get("allowed_paths")
        if isinstance(raw_allowed, list):
            raw_anchors += [p for p in raw_allowed[:4] if isinstance(p, str) and p]
        raw_anchors += [a.get("id") for a in _safe_unpassed(ctx.phase)[:4] if isinstance(a.get("id"), str) and a.get("id")]
    anchors = [a for a in raw_anchors if isinstance(a, str) and a]
    missing = [a for a in dict.fromkeys(anchors) if a not in summary]
    trigger = data.get("trigger") or "auto"
    reason = f"compaction:{trigger}"
    raw_apid = ctx.ledger.get("active_phase_id") if isinstance(ctx.ledger, dict) else None
    apid = raw_apid if isinstance(raw_apid, str) else None
    try:
        # serialised with ack-reanchor's re-read-and-delete so an ack can never drop this marker
        with core.Lock(ctx.proj.state_dir):
            core.set_reanchor(ctx.proj, apid, reason,
                              missing_anchors=missing)
    except core.EngineError:
        # lock timeout: a lost re-anchor is worse than an unserialised write
        core.set_reanchor(ctx.proj, apid, reason,
                          missing_anchors=missing, lock_timeout=True)
    core.log(ctx.proj, "post_compact_audit", trigger=trigger, missing_anchors=missing,
             summary_chars=len(summary))
    with contextlib.suppress(OSError):
        core.remove(ctx.proj.path(core.LAST_REMINDER_STATE))
    render.write_checkpoint(ctx.proj, ctx.ledger, ctx.tampered)
    print(f"plan-engine: post-compact audit — missing anchors: {missing or 'none'}. "
          "Re-anchoring is required before the next code edit.")
    return 0


def _read_protocol_md() -> str:
    try:
        with open(_PROTOCOL_PATH, encoding="utf-8") as fh:
            return fh.read().strip()
    except OSError:
        return ""


def _session_security_warnings() -> List[str]:
    sec = core.host_security_state()
    warnings: List[str] = []
    status = sec["status"]
    missing = ", ".join(sec["missing"]) if sec["missing"] else "required controls missing"
    if status == "unhardened":
        warnings.append(
            f"WARNING [plan-engine]: Host hardening is not active ({missing}). "
            "HMAC sealing is disabled (unkeyed .ledger-digest mode; hmac.key NOT minted). "
            "Run 'claude-harness harden' in your terminal."
        )
    elif status == "hardened_no_sandbox":
        warnings.append(
            "NOTICE [plan-engine]: Native Windows host running without OS sandbox containment "
            "(hmac.key disabled, unkeyed .ledger-digest mode). "
            "Use WSL2 + bwrap for adversarial OS containment."
        )
    elif status == "degraded_drift":
        warnings.append(
            f"CRITICAL [plan-engine]: Host hardening drifted ({missing}) while hmac.key exists on disk "
            "(degraded_drift). Sealed plans fail closed and caches are distrusted. "
            "Run 'claude-harness harden --rotate-key' in your terminal."
        )
    legacy = sec["legacy_v2"]
    if legacy:
        warnings.append(
            "CRITICAL [claude-harness]: Legacy v0.2.0 installation detected alongside v0.3.0 plugins "
            f"— hooks are double-firing ({'; '.join(legacy)}). "
            "Run 'claude-harness migrate && claude-harness harden' in your terminal."
        )
    return warnings


def on_session_start(data: Dict[str, Any]) -> int:
    warnings = _session_security_warnings()
    for wmsg in warnings:
        print(wmsg, file=sys.stderr)

    parts: List[str] = []
    if warnings:
        parts.append("\n".join(warnings))
    proto = _read_protocol_md()
    if proto:
        parts.append(proto)

    ctx = context(data, check_hmac=True, seal_if_missing=True)
    if ctx is not None:
        if ctx.corrupt:
            parts.append(
                f"plan-engine: plan-ledger.json and .ledger.last-good.json are both unreadable in "
                f"{ctx.proj.state_dir}. {core.tamper_recovery_hint(ctx.proj)[1]}"
            )
        else:
            from . import render

            lock_msg = core.lockout_reason(ctx.proj, require_sealed_for_drift=True)
            if lock_msg and not any("degraded_drift" in w for w in warnings if "degraded_drift" in lock_msg):
                lock_warn = f"CRITICAL [plan-engine]: {lock_msg}"
                print(lock_warn, file=sys.stderr)
                parts.append(lock_warn)
            if data.get("session_id"):
                _clear_strikes(ctx.proj, f"stop:{data.get('session_id')}")
            # A fork's transcript already holds its parent's reminders, and this state file is
            # shared by every session on the project: clearing it on fork would force the
            # parent's next reminder back to the full text.
            if data.get("source") != "fork":
                with contextlib.suppress(OSError):
                    core.remove(ctx.proj.path(core.LAST_REMINDER_STATE))
            text = render.write_checkpoint(ctx.proj, ctx.ledger, ctx.tampered)
            core.log(ctx.proj, "session_start", source=data.get("source"),
                     session_id=data.get("session_id"))
            parts.append(text)
            reanchor = core.reanchor_state(ctx.proj)
            if reanchor:
                tok = core.derive_reanchor_token(reanchor.get("nonce"), text) or "None"
                parts.append(
                    f"Re-anchor: REQUIRED. After reading the checkpoint above run: "
                    f"{core.ack_cmd()} {tok}"
                )
            else:
                parts.append("Re-anchor: not required.")
            raw_plan_id = ctx.ledger.get("plan_id") if isinstance(ctx.ledger, dict) else None
            plan_id = raw_plan_id if isinstance(raw_plan_id, str) and raw_plan_id else None
            if data.get("source") == "clear" and plan_id and os.environ.get("CLAUDE_CODE_TASK_LIST_ID") != plan_id:
                parts.append(
                    f"Note: CLAUDE_CODE_TASK_LIST_ID != {plan_id}; if /clear reset native Tasks, "
                    f"re-mirror remaining phases (TaskCreate '[{plan_id}:<Pn>] <title>', "
                    f"`{core.cli_cmd()} link-task`, addBlockedBy)."
                )

    payload = {
        "hookSpecificOutput": {
            "hookEventName": "SessionStart",
            "additionalContext": "\n\n".join(p for p in parts if p),
        }
    }
    print(json.dumps(payload, ensure_ascii=False))
    return 0


# ---------------------------------------------------------------- prompts

def _capture(ctx: Ctx, source: str, text: str, data: Dict[str, Any],
             user_text: Optional[str] = None) -> None:
    """Append one prompts.jsonl record under the state-dir lock (seq = 1 + max seq in the file).
    If the lock cannot be taken (timeout, read-only .lock), fall back to a best-effort unlocked
    append. Never raises: a capture failure must not suppress the hook's own output."""
    record: Dict[str, Any] = {
        "ts": core.now_iso(), "source": source,
        "session_id": data.get("session_id"), "prompt_id": data.get("prompt_id"),
        "sha256": core.sha256_text(text), "text": text,
    }
    if user_text is not None:
        record["user_text"] = user_text
    lock = core.Lock(ctx.proj.state_dir, timeout=5)
    try:
        lock.__enter__()
        locked = True
    except _LOCK_ERRORS:
        locked = False
    try:
        core.append_prompt(ctx.proj.path(core.PROMPTS_LOG), record)
    except _JSON_ERRORS:
        pass
    finally:
        if locked:
            try:
                lock.__exit__(None, None, None)
            except OSError:
                pass


def _prompt_reminder_state(ctx: Ctx) -> Dict[str, Any]:
    reanchor = core.reanchor_state(ctx.proj)
    raw_pid = ctx.ledger.get("plan_id") if isinstance(ctx.ledger, dict) else None
    plan_id = raw_pid if isinstance(raw_pid, str) else None
    raw_phase_id = ctx.phase.get("id") if isinstance(ctx.phase, dict) else None
    active_phase_id = raw_phase_id if isinstance(raw_phase_id, str) else None
    raw_status = ctx.phase.get("status") if isinstance(ctx.phase, dict) else None
    status = raw_status if isinstance(raw_status, str) else None
    return {
        "plan_id": plan_id,
        "active_phase_id": active_phase_id,
        "status": status,
        "unpassed_ids": [
            a.get("id") for a in _safe_unpassed(ctx.phase) if isinstance(a.get("id"), str)
        ],
        "reanchor": bool(reanchor),
        "tampered": bool(ctx.tampered),
        "can_restore": core.can_restore_trusted(ctx.proj) if ctx.tampered else True,
    }


def _read_reminder_state(proj: Project) -> Optional[Dict[str, Any]]:
    try:
        with open(proj.path(core.LAST_REMINDER_STATE), encoding="utf-8") as fh:
            raw = json.load(fh)
        return raw if isinstance(raw, dict) else None
    except _JSON_ERRORS:
        return None


def on_prompt_submit(data: Dict[str, Any]) -> int:
    ctx = context(data, check_hmac=True, seal_if_missing=True)
    if ctx is None:
        return 0
    from . import render

    prompt = data.get("prompt")
    source = None
    if isinstance(prompt, str) and prompt.strip():
        source, user_text = core.classify_prompt(prompt)
        _capture(ctx, source, prompt, data, user_text)
    if ctx.corrupt:
        print(
            f"plan-engine: plan-ledger.json and .ledger.last-good.json are both unreadable in "
            f"{ctx.proj.state_dir}. {core.tamper_recovery_hint(ctx.proj)[1]}"
        )
        return 0
    if source == "user_prompt" and data.get("session_id"):
        _clear_strikes(ctx.proj, f"stop:{data.get('session_id')}")
    cur_state = _prompt_reminder_state(ctx)
    prev_state = _read_reminder_state(ctx.proj)
    if prev_state == cur_state:
        print(render.delta_reminder(ctx.proj, ctx.ledger, ctx.tampered, core.reanchor_state(ctx.proj)))
    else:
        print(render.reminder(ctx.proj, ctx.ledger, ctx.tampered))
        with contextlib.suppress(OSError):
            core.atomic_write_json(ctx.proj.path(core.LAST_REMINDER_STATE), cur_state)
    return 0


def on_capture_answers(data: Dict[str, Any]) -> int:
    ctx = context(data, check_hmac=True, seal_if_missing=False)
    if ctx is None:
        return 0
    resp = data.get("tool_response")
    text = user_text = None
    if isinstance(resp, dict) and isinstance(resp.get("answers"), dict):
        text = "\n".join(f"{q}\n=> {a}" for q, a in resp["answers"].items())
        user_text = "\n".join(str(a) for a in resp["answers"].values())  # answers only
    if not text:
        text = resp if isinstance(resp, str) else json.dumps(resp, ensure_ascii=False)
        user_text = text
    _capture(ctx, "ask_user_question", text, data, user_text)
    return 0


# ---------------------------------------------------------------- tool guard

_TAMPER_ALLOWED_SUBS = frozenset({"restore-ledger", "status", "resolve-dir", "deactivate"})
_TAMPER_READONLY_SUBS = frozenset({"status", "resolve-dir"})
_PENDING_NON_REPO_SUBS = frozenset({
    "init", "link-task", "log-adr", "mark-criterion", "log-event",
    "status", "resolve-dir", "detect-baseline", "ack-reanchor",
})
_REANCHOR_ALLOWED_SUBS = frozenset({"ack-reanchor", "status", "resolve-dir"})
_LOCKOUT_ALLOWED_SUBS = frozenset({"status", "resolve-dir", "deactivate"})
_LOCKOUT_READONLY_SUBS = _TAMPER_READONLY_SUBS
_UNTICKETED_CLI_MSG = (
    "Blocked: mutating ledger-cli.py command could not be authorized with a host HMAC ticket. "
    "Invoke `{cli} <subcommand>` directly (no shell variable aliases like `C=\"$PLAN_ENGINE_CLI\"`, "
    "no command substitutions or unsafe variables, do not combine `init`/`deactivate`/"
    "`restore-ledger`/`record-verdict`/`transition-phase --status completed` with other mutating "
    "calls, and do not mix mutating CLI calls with non-CLI commands)."
)


def _all_cli_subcmds(cmd: str, depth: int = 0) -> Optional[List[str]]:
    """Collect canonical subcommands for every sanctioned() ledger-cli / ack-reanchor call.

    Evaluates both '#' comment readings (matching guards.ledger_cli_ticket_info) and any
    command/process substitutions. Returns None if parsing fails, comment readings disagree,
    a wrapper/assignment or unknown CLI subcommand appears, or substitution safety fails.
    """
    if not isinstance(cmd, str) or not cmd.strip() or "\0" in cmd or depth > 6:
        return None
    from . import guards

    def _scan_one(src: str) -> Optional[List[str]]:
        subcmds_by_mode: List[List[str]] = []
        for comments in (True, False):
            lexed = guards.lex(src, comments=comments)
            if lexed is None or lexed.ansi_ambiguous:
                return None
            if any(not quoted and ("$" in body or "`" in body) for _d, quoted, body in lexed.heredocs):
                return None
            if lexed.heredocs and any(bad in lexed.exec_text for bad in ("$(", "`", "<(", ">(")):
                return None
            mode_subs: List[str] = []
            for seg in guards.segments(lexed.toks):
                guards._strip_keywords(seg)
                kind = guards.sanctioned(seg.argv)
                if kind is None:
                    continue
                if seg.assignments or seg.wrappers:
                    return None
                if kind[0] == "cli":
                    sub = guards._canonical_cli_subcmd(kind[1])
                    if sub is None:
                        return None
                    mode_subs.append(sub)
                else:
                    mode_subs.append("ack-reanchor")
            subcmds_by_mode.append(mode_subs)
        if subcmds_by_mode[0] != subcmds_by_mode[1]:
            return None
        return subcmds_by_mode[0]

    lx0 = guards.lex(cmd, comments=True)
    if lx0 is None or lx0.ansi_ambiguous:
        return None
    if lx0.heredocs:
        return _scan_one(cmd)

    found: List[str] = []
    if any(m in cmd for m in ("$(", "`", "<(", ">(")):
        try:
            clean, inners = guards.substitutions(cmd, depth, lenient=False)
        except ValueError:
            return None
        for body in inners:
            inner_subs = _all_cli_subcmds(body, depth + 1)
            if inner_subs is None:
                return None
            found.extend(inner_subs)
        src = clean
    else:
        src = cmd

    outer_subs = _scan_one(src)
    if outer_subs is None:
        return None
    return found + outer_subs


def _cli_only_in(cmd: str, subcmd: Optional[str], allowed: FrozenSet[str]) -> bool:
    """True only when ticket subcmd and every sanctioned() call in cmd belong to allowed."""
    if subcmd not in allowed:
        return False
    subcmds = _all_cli_subcmds(cmd)
    return subcmds is not None and bool(subcmds) and all(s in allowed for s in subcmds)


def _is_readonly_bash(cmd: str, cwd: str) -> bool:
    """True only for strictly read-only inspection commands (no $TMPDIR writes, no CLI calls)."""
    from . import guards

    if guards.verifier_check(cmd, [], cwd, None) is not None:
        return False
    subcmds = _all_cli_subcmds(cmd)
    return subcmds is not None and not subcmds


def _is_readonly_or_temp_bash(
    cmd: str, cwd: str, plan_root: Optional[str], scratchpad_dir: Optional[str],
) -> bool:
    """True for read-only inspection or writes strictly inside $TMPDIR / /tmp / scratchpad_dir."""
    from . import guards

    if guards.verifier_check(cmd, [], cwd, plan_root, scratchpad_dir=scratchpad_dir) is not None:
        return False
    subcmds = _all_cli_subcmds(cmd)
    return subcmds is not None and not subcmds


def _verify_host_abandon_auth(ctx: Ctx, cmd: str, cwd: str) -> Optional[str]:
    """Verify host-side `deactivate --abandon --reason ... --prompt|--adr` AskUserQuestion auth."""
    import types
    from . import cli, guards

    dargs = guards.extract_deactivate_args(cmd, cwd, ctx.proj.state_dir)
    if dargs is None:
        return (
            "Blocked: `deactivate` under tampered, corrupt, or locked plan state requires a sole "
            "sanctioned command with explicit flags (`--abandon --reason '...' "
            "--prompt latest|<seq>|--adr <ADR-ID>`)."
        )
    reason = dargs.get("reason")
    if not dargs.get("abandon") or not isinstance(reason, str) or not reason.strip():
        return (
            "Blocked: cannot deactivate a tampered, corrupt, or locked plan without "
            "`--abandon --reason '...'` backed by AskUserQuestion (`--prompt latest|<seq>` "
            "or `--adr <ADR-ID>`)."
        )
    try:
        cli._abandon_auth(
            ctx.proj,
            types.SimpleNamespace(prompt=dargs.get("prompt"), adr=dargs.get("adr")),
        )
    except core.EngineError as exc:
        return f"Blocked: {exc}"
    return None


def _repair_or_block_restore(ctx: Ctx, prefix: str) -> Optional[int]:
    """Ensure a trusted restore snapshot exists (repairing local mirror from host if needed)."""
    proj = ctx.proj
    can_restore, hint = core.tamper_recovery_hint(proj)
    if not can_restore:
        return block(ctx, "pre-tool", f"{prefix} {hint}", site="pe.hooks.restore_unavailable")
    hs = core.harness_state()
    home = core.home()
    if hs is not None and hs.is_sealed(home, proj.state_dir):
        _host_valid, repaired = hs.repair_sealed_mirror_from_host(home, proj.state_dir)
        if repaired:
            with contextlib.suppress(OSError):
                core.log(proj, "tamper_mirror_repaired")
            print(
                "plan-engine: warning: local .ledger.last-sealed.json was missing or modified; "
                "repaired from host sealed snapshot before restore-ledger.",
                file=sys.stderr,
            )
    return None


def _pre_bash_restricted_check(
    ctx: Ctx,
    data: Dict[str, Any],
    cmd: str,
    cwd: str,
    subcmd: Optional[str],
    plan_root: str,
    lock_msg: Optional[str],
) -> Tuple[bool, Optional[int]]:
    """Enforce PreToolUse(Bash) rules under lockout, corrupt, or tampered state.

    Returns (handled, exit_code). When handled is False, caller proceeds to ticket issuance.
    """
    proj = ctx.proj
    scratchpad_dir = data.get("scratchpad_dir")
    if lock_msg:
        if _cli_only_in(cmd, subcmd, _TAMPER_READONLY_SUBS) or (
            subcmd is None and _is_readonly_or_temp_bash(cmd, cwd, plan_root, scratchpad_dir)
        ):
            return (True, 0)
        if _cli_only_in(cmd, subcmd, frozenset({"deactivate"})):
            err = _verify_host_abandon_auth(ctx, cmd, cwd)
            if err:
                return (True, block(ctx, "pre-tool", err, site="pe.hooks.lockout_deactivate_unauthorized"))
            return (False, None)
        return (True, block(ctx, "pre-tool", f"Blocked: {lock_msg}", site="pe.hooks.lockout_bash"))

    if _cli_only_in(cmd, subcmd, _TAMPER_READONLY_SUBS):
        if ctx.corrupt and core.read_ledger_bytes(proj) is None:
            return (True, 0)
        return (False, None)
    if subcmd is None and _is_readonly_or_temp_bash(cmd, cwd, plan_root, scratchpad_dir):
        return (True, 0)

    hs = core.harness_state()
    sealed = bool(hs is not None and hs.is_sealed(core.home(), proj.state_dir))
    if ctx.corrupt:
        prefix = (
            "Blocked: sealed plan ledger disappeared or is corrupt."
            if sealed
            else "Blocked: plan-ledger.json and .ledger.last-good.json are both unreadable (corrupt)."
        )
    else:
        prefix = "Blocked: plan-ledger.json failed integrity/HMAC verification (modified outside ledger-cli.py)."

    if _cli_only_in(cmd, subcmd, frozenset({"restore-ledger"})):
        blk = _repair_or_block_restore(ctx, prefix)
        if blk is not None:
            return (True, blk)
        return (False, None)
    if _cli_only_in(cmd, subcmd, frozenset({"deactivate"})):
        err = _verify_host_abandon_auth(ctx, cmd, cwd)
        if err:
            return (True, block(ctx, "pre-tool", err, site="pe.hooks.tamper_deactivate_unauthorized"))
        return (False, None)

    _can_restore, hint = core.tamper_recovery_hint(proj)
    return (True, block(ctx, "pre-tool", f"{prefix} {hint}", site="pe.hooks.tamper_bash"))


def _issue_cli_ticket_if_eligible(
    ctx: Ctx,
    data: Dict[str, Any],
    cmd: str,
    cwd: str,
    agent: str,
    subcmd: str,
    target_status: Optional[str],
    target_phase: Optional[str],
) -> Optional[int]:
    proj = ctx.proj
    hs = core.harness_state()
    if hs is None:
        return None
    home = core.home()
    lock_msg = core.lockout_reason(proj)
    if lock_msg and subcmd != "deactivate":
        return block(ctx, "pre-tool", f"Blocked: {lock_msg}", site="pe.hooks.ticket_lockout")
    if subcmd == "transition-phase" and target_status == "completed":
        pid = target_phase or (ctx.phase.get("id") if isinstance(ctx.phase, dict) else None)
        if pid and hs.has_state(home, proj.state_dir):
            from . import gate

            verdict = gate.latest_verdict(proj, pid)
            if (
                verdict is None
                or verdict.get("verdict") != "PASS"
                or not hs.verify_verdict_hmac(home, proj.state_dir, verdict)
            ):
                return block(
                    ctx,
                    "pre-tool",
                    f"Blocked: transitioning {pid} to completed requires a host-attested PASS verdict "
                    "from plan-engine:phase-verifier (forged or unattested verifier_verdict rejected).", site="pe.hooks.ticket_transition_unattested",
                )
    raw_bytes = core.read_ledger_bytes(proj)
    pre_sha = hashlib.sha256(raw_bytes).hexdigest() if raw_bytes is not None else ""
    pre_verdicts = sum(1 for r in core.progress(proj) if r.get("type") == "verifier_verdict")
    raw_phases = ctx.ledger.get("phases") if isinstance(ctx.ledger, dict) else None
    pre_completed = [
        p["id"]
        for p in (raw_phases if isinstance(raw_phases, list) else [])
        if isinstance(p, dict) and isinstance(p.get("id"), str) and p.get("status") == "completed"
    ]
    ticket_id = _bash_ticket_id(data, cmd)
    try:
        hs.issue_cli_ticket(
            home,
            proj.state_dir,
            ticket_id,
            subcmd,
            pre_sha,
            agent_type=agent,
            pre_verdict_count=pre_verdicts,
            pre_completed=pre_completed,
        )
    except OSError:
        if hs.has_state(home, proj.state_dir):
            return block(ctx, "pre-tool", "Blocked: could not record CLI ticket in verify-state.", site="pe.hooks.ticket_record_failed")
    else:
        if subcmd not in _TAMPER_READONLY_SUBS and (
            hs.has_hmac_key(home) or os.path.lexists(proj.path(core.SEALED_MARKER))
        ):
            with contextlib.suppress(*_LOCK_ERRORS):
                core.record_pending_cli_ticket(proj, ticket_id, subcmd)
    return None


def on_pre_tool(data: Dict[str, Any]) -> int:
    ctx = _resolve_tool_context(data, check_hmac=True, seal_if_missing=True, keep_sealed_completed=True)
    if ctx is None:
        return 0
    from . import guards

    tool = data.get("tool_name") or ""
    ti = data.get("tool_input") or {}
    agent = data.get("agent_type") or ""
    cwd = _canon(data.get("cwd") or os.getcwd())
    proj = ctx.proj
    lock_msg = core.lockout_reason(proj)
    trust_ledger = not (ctx.corrupt or ctx.tampered)
    plan_root = _trusted_plan_root(ctx)
    strict = (
        trust_ledger
        and isinstance(ctx.ledger, dict)
        and bool(ctx.ledger.get("strict_scope_lock", True))
        and ctx.phase is not None
    )
    if tool == "Bash":
        cmd = ti.get("command") or ""
        if _matches_agent(agent, "phase-verifier"):
            declared = [] if (ctx.corrupt or ctx.tampered) else declared_commands(ctx.ledger)
            reason = guards.verifier_check(cmd, declared, cwd, plan_root)
            if reason:
                return block(ctx, "pre-tool", f"Blocked (phase-verifier is read-only): {reason}", site="pe.hooks.verifier_pre_tool")
        scope = (plan_root, ctx.phase.get("allowed_paths", []), data.get("scratchpad_dir")) if strict else None
        reason = guards.check_bash(cmd, cwd, proj.state_dir, agent, scope=scope)
        if reason:
            return block(ctx, "pre-tool", f"Blocked by plan-engine: {reason} Plan state changes go "
                                          f"through `{core.cli_cmd()} <subcommand>`.", site="pe.hooks.bash_guard")
        subcmd, target_status, target_phase = guards.ledger_cli_ticket_info(
            cmd, cwd, proj.state_dir, agent
        )
        if lock_msg or ctx.corrupt or ctx.tampered:
            handled, rc = _pre_bash_restricted_check(ctx, data, cmd, cwd, subcmd, plan_root, lock_msg)
            if handled:
                return int(rc or 0)
        elif ctx.reanchor:
            if not _cli_only_in(cmd, subcmd, _REANCHOR_ALLOWED_SUBS) and not (
                subcmd is None and _is_readonly_bash(cmd, cwd)
            ):
                return block(
                    ctx,
                    "pre-tool",
                    "Blocked: Context compaction or a major requirement shift occurred. Read "
                    f"`{proj.path(core.CHECKPOINT)}` and run `{core.cli_cmd()} ack-reanchor --token <TOKEN>` "
                    f"(or `{core.ack_cmd()} <TOKEN>`) before modifying code or running commands. "
                    "The REANCHOR-TOKEN is in that file.", site="pe.hooks.reanchor_required",
                )
        hs = core.harness_state()
        if (
            subcmd is None
            and hs is not None
            and hs.is_sealed(core.home(), proj.state_dir)
            and guards.mentions_mutating_ledger_cli(cmd, cwd, proj.state_dir)
        ):
            return block(ctx, "pre-tool", _UNTICKETED_CLI_MSG.format(cli=core.cli_cmd()), site="pe.hooks.unticketed_cli")
        if subcmd is not None:
            blocked = _issue_cli_ticket_if_eligible(
                ctx, data, cmd, cwd, agent, subcmd, target_status, target_phase
            )
            if blocked is not None:
                return blocked
        return 0
    if tool not in EDIT_TOOLS:
        return 0
    path = ti.get("file_path") or ti.get("notebook_path") or ""
    if not path:
        return 0
    target = guards.resolve(path, cwd)
    what = guards.protected_reason(target, proj.state_dir)
    if what:
        raw_pid = ctx.ledger.get("plan_id") if isinstance(ctx.ledger, dict) else None
        plan_ref = (
            f"plan {raw_pid}"
            if (not ctx.corrupt and isinstance(raw_pid, str) and raw_pid)
            else f"plan state in {proj.state_dir}"
        )
        return block(ctx, "pre-tool", (
            f"Blocked: {target} is {what} and may not be edited directly while {plan_ref} "
            f"is active. Ledger changes go through `{core.cli_cmd()}` "
            "(use /plan-triage for scope/constraint changes)."), site="pe.hooks.edit_protected")
    if _matches_agent(agent, "phase-verifier"):
        return block(ctx, "pre-tool", "Blocked: plan-engine:phase-verifier is read-only (verify, do not repair).", site="pe.hooks.verifier_edit")
    if lock_msg or ctx.corrupt or ctx.tampered:
        if not guards.under(target, plan_root) and guards.outside_root_allowed(target, data.get("scratchpad_dir")):
            return 0
        if lock_msg:
            return block(ctx, "pre-tool", f"Blocked: {lock_msg}", site="pe.hooks.tamper_lockout")
        _can_restore, hint = core.tamper_recovery_hint(proj)
        if ctx.corrupt:
            return block(ctx, "pre-tool", (
                f"Blocked: plan-ledger.json and .ledger.last-good.json are both unreadable "
                f"(corrupt plan state in {proj.state_dir}). {hint}"), site="pe.hooks.edit_corrupt")
        return block(ctx, "pre-tool", f"Blocked: plan-ledger.json was modified outside ledger-cli.py. {hint}", site="pe.hooks.edit_tampered")
    if ctx.reanchor:
        return block(ctx, "pre-tool", (
            "Blocked: Context compaction or a major requirement shift occurred. Read "
            f"`{proj.path(core.CHECKPOINT)}` and run `{core.cli_cmd()} ack-reanchor --token <TOKEN>` "
            f"(or `{core.ack_cmd()} <TOKEN>`) before modifying code. The REANCHOR-TOKEN is in that file."), site="pe.hooks.reanchor_required_edit")
    if not strict:
        return 0
    allowed = ctx.phase.get("allowed_paths", [])
    if guards.under(target, plan_root):
        hp = core.harness_platform()
        norm_t = target.replace("\\", "/")
        norm_r = plan_root.replace("\\", "/").rstrip("/")
        if hp is not None and hp.is_windows():
            if norm_t.casefold() == norm_r.casefold():
                rel = "."
            elif norm_t.casefold().startswith(norm_r.casefold() + "/"):
                rel = norm_t[len(norm_r) + 1:]
            else:
                rel = os.path.relpath(norm_t, norm_r).replace("\\", "/")
        else:
            rel = os.path.relpath(target, plan_root).replace(os.sep, "/")
        if not guards.path_allowed(rel, allowed):
            return block(ctx, "pre-tool", (
                f"Blocked by plan-engine scope lock: {rel} is outside {ctx.phase['id']} allowed_paths "
                f"{allowed}. Stay in scope, or run /plan-triage to log an ADR that expands scope "
                "(ABSORB_INTO_CURRENT_PHASE) or defers the work to a new phase (DEFER_NEW_PHASE)."),
                path=rel, site="pe.hooks.scope_outside_allowed")
        return 0
    if not guards.outside_root_allowed(target, data.get("scratchpad_dir")):
        return block(ctx, "pre-tool", (
            f"Blocked by plan-engine scope lock: {target} is outside the project root {plan_root} "
            f"while phase {ctx.phase['id']} is active (allowed: {allowed}, plus temp/scratchpad dirs). "
            "Use /plan-triage if this work is genuinely required."), path=target, site="pe.hooks.scope_outside_root")
    return 0


def _post_bash_verify_hmac(ctx: Ctx, data: Dict[str, Any]) -> Tuple[Optional[int], bool]:
    """Validate/consume CLI ticket and enforce host ledger HMAC.

    Returns (early_exit_code, should_continue_scope_audit).
    """
    hs = core.harness_state()
    if hs is None:
        return (None, True)
    ti = data.get("tool_input") or {}
    raw_cmd = ti.get("command") or ""
    cmd = raw_cmd if isinstance(raw_cmd, str) else ""
    agent = data.get("agent_type") or ""
    home = core.home()
    sdir = ctx.proj.state_dir
    raw_bytes = core.read_ledger_bytes(ctx.proj)
    ticket_id = _bash_ticket_id(data, cmd)
    ticket = hs.get_ticket(home, sdir, ticket_id)
    sealed = hs.is_sealed(home, sdir)

    if ticket is not None or os.path.lexists(ctx.proj.path(core.PENDING_CLI_TICKETS)):
        with contextlib.suppress(*_LOCK_ERRORS):
            core.clear_pending_cli_ticket(ctx.proj, ticket_id)

    if ticket is not None:
        subcmd = str(ticket.get("subcmd") or "")
        consumed = False
        try:
            if raw_bytes is None:
                if subcmd == "deactivate" and not _tool_response_failed(data):
                    if hs.consume_cli_ticket_and_sign(home, sdir, ticket_id, None, deactivate=True):
                        consumed = True
                        return (0, False)
                    return (block(ctx, "post-bash", "Blocked (HMAC): could not consume deactivate ticket cleanly.", site="pe.hooks.hmac_deactivate_ticket"), False)
                if sealed:
                    return (
                        block(
                            ctx,
                            "post-bash",
                            "Blocked (HMAC tamper): plan-ledger.json was removed without a valid deactivate ticket.", site="pe.hooks.hmac_ledger_removed_deactivate",
                        ),
                        False,
                    )
                return (None, False)

            if subcmd in _TAMPER_READONLY_SUBS and (ctx.tampered or ctx.corrupt):
                if not hs.consume_cli_ticket_and_sign(home, sdir, ticket_id, raw_bytes):
                    return (
                        block(
                            ctx,
                            "post-bash",
                            "Blocked (HMAC tamper): plan-ledger.json modified during read-only CLI command.", site="pe.hooks.hmac_readonly_modified",
                        ),
                        False,
                    )
                consumed = True
                if ctx.tampered and not ctx.corrupt:
                    from . import render

                    with contextlib.suppress(OSError, ValueError, TypeError, KeyError, AttributeError):
                        render.write_checkpoint(ctx.proj, ctx.ledger, True)
                return (None, False)

            led_after, dig_tampered = core.load_ledger(ctx.proj)
            if (led_after is None or dig_tampered) and subcmd != "restore-ledger":
                return (
                    block(
                        ctx,
                        "post-bash",
                        "Blocked (HMAC tamper): plan-ledger.json or .ledger-digest failed validation after Bash command.", site="pe.hooks.hmac_validation_failed",
                    ),
                    False,
                )

            if subcmd == "record-verdict":
                pre_count = int(ticket.get("pre_verdict_count") or 0)
                verdicts = [r for r in core.progress(ctx.proj) if r.get("type") == "verifier_verdict"]
                new_v = verdicts[-1] if len(verdicts) > pre_count else None
                if new_v is not None and _matches_agent(agent, "phase-verifier") and not _tool_response_failed(data):
                    ok = hs.consume_cli_ticket_and_sign(home, sdir, ticket_id, raw_bytes, verdict_record=new_v)
                else:
                    ok = hs.consume_cli_ticket_and_sign(home, sdir, ticket_id, raw_bytes)
                if not ok:
                    return (
                        block(ctx, "post-bash", "Blocked (HMAC tamper): verifier verdict or ledger attestation failed.", site="pe.hooks.hmac_verdict_attestation"),
                        False,
                    )
                consumed = True
            else:
                from . import gate, guards

                t_status: Optional[str] = None
                t_phase: Optional[str] = None
                if subcmd == "transition-phase":
                    _s, t_status, t_phase = guards.ledger_cli_ticket_info(
                        cmd, _canon(data.get("cwd") or os.getcwd()), sdir, agent
                    )
                fail_reject_sub = subcmd in ("init", "deactivate", "restore-ledger") or (
                    subcmd == "transition-phase" and t_status == "completed"
                )
                if (
                    fail_reject_sub
                    and _tool_response_failed(data)
                    and hashlib.sha256(raw_bytes).hexdigest() != ticket.get("pre_sha256")
                ):
                    return (
                        block(
                            ctx,
                            "post-bash",
                            f"Blocked (HMAC tamper): plan-ledger.json changed during failed {subcmd} command.", site="pe.hooks.hmac_failed_command_changed",
                        ),
                        False,
                    )
                if subcmd == "deactivate" and ctx.tampered:
                    return (
                        block(
                            ctx,
                            "post-bash",
                            "Blocked (HMAC tamper): plan-ledger.json remains tampered after failed deactivate. "
                            f"{core.tamper_recovery_hint(ctx.proj)[1]}", site="pe.hooks.hmac_deactivate_still_tampered",
                        ),
                        False,
                    )
                if led_after is not None:
                    pre_completed = set(ticket.get("pre_completed") or [])
                    raw_after_phases = led_after.get("phases") if isinstance(led_after, dict) else None
                    completed_after = [
                        p["id"]
                        for p in (raw_after_phases if isinstance(raw_after_phases, list) else [])
                        if isinstance(p, dict) and isinstance(p.get("id"), str) and p.get("status") == "completed"
                    ]
                    check_pids = [pid for pid in completed_after if pid not in pre_completed]
                    if (
                        subcmd == "transition-phase"
                        and t_status == "completed"
                        and hashlib.sha256(raw_bytes).hexdigest() != ticket.get("pre_sha256")
                    ):
                        pid = t_phase or (ctx.phase.get("id") if isinstance(ctx.phase, dict) else None)
                        if isinstance(pid, str) and pid and pid not in check_pids:
                            check_pids.append(pid)
                    for pid in check_pids:
                        verdict = gate.latest_verdict(ctx.proj, pid)
                        if verdict is None or verdict.get("verdict") != "PASS" or not hs.verify_verdict_hmac(
                            home, sdir, verdict
                        ):
                            return (
                                block(
                                    ctx,
                                    "post-bash",
                                    "Blocked (HMAC tamper): completed phase transition lacks host-attested verdict.", site="pe.hooks.hmac_transition_unattested",
                                ),
                                False,
                            )
                ok = hs.consume_cli_ticket_and_sign(home, sdir, ticket_id, raw_bytes)
                if not ok:
                    msg = (
                        "Blocked (HMAC tamper): restore-ledger refused unauthenticated .ledger.last-good.json. "
                        f"{core.tamper_recovery_hint(ctx.proj)[1]}"
                        if subcmd == "restore-ledger"
                        else "Blocked (HMAC tamper): plan-ledger.json modified without valid ticket authorization."
                    )
                    return (block(ctx, "post-bash", msg, site="pe.hooks.hmac_ticket_invalid"), False)
                consumed = True
                if led_after is None or dig_tampered:
                    return (
                        block(
                            ctx,
                            "post-bash",
                            "Blocked (HMAC tamper): plan-ledger.json or .ledger-digest remains invalid after restore-ledger.", site="pe.hooks.hmac_restore_invalid",
                        ),
                        False,
                    )
        finally:
            if not consumed:
                with contextlib.suppress(OSError):
                    hs.revoke_cli_ticket(home, sdir, ticket_id)

        if led_after is not None and not dig_tampered:
            ctx.ledger = led_after
            ctx.tampered = False
            ctx.corrupt = False
            ctx.phase = _safe_active_phase(led_after)
        if led_after is None or led_after.get("active_phase_id") is None:
            return (0, False)
        return (None, True)

    # No matching CLI ticket: allow read-only/temp Bash and read-only CLI silently under tamper/corrupt/lockout.
    lock_msg = core.lockout_reason(ctx.proj)
    if ctx.tampered or ctx.corrupt or lock_msg:
        from . import guards

        cwd = _canon(data.get("cwd") or os.getcwd())
        plan_root = _trusted_plan_root(ctx)
        subcmd, _ts, _tp = guards.ledger_cli_ticket_info(cmd, cwd, sdir, agent)
        if (
            _cli_only_in(cmd, subcmd, _TAMPER_READONLY_SUBS)
            or (
                subcmd is None
                and _is_readonly_or_temp_bash(cmd, cwd, plan_root, data.get("scratchpad_dir"))
            )
        ) and (raw_bytes is not None or ctx.corrupt):
            return (None, False)

    # Enforce seal / digest integrity.
    if raw_bytes is None:
        if sealed:
            return (
                block(
                    ctx,
                    "post-bash",
                    "Blocked (HMAC tamper): plan-ledger.json was removed without a valid ledger-cli ticket. "
                    f"{core.tamper_recovery_hint(ctx.proj)[1]}", site="pe.hooks.hmac_ledger_removed",
                ),
                False,
            )
        return (None, False)
    if sealed:
        led_after, dig_tampered = core.load_ledger(ctx.proj)
        if lock_msg and not dig_tampered and led_after is not None:
            return (block(ctx, "post-bash", f"Blocked: {lock_msg}", site="pe.hooks.post_bash_lockout"), False)
        if led_after is None or dig_tampered or not hs.verify_ledger_hmac(
            home, sdir, raw_bytes, seal_if_missing=False
        ):
            if lock_msg:
                return (block(ctx, "post-bash", f"Blocked: {lock_msg}", site="pe.hooks.post_bash_lockout_invalid"), False)
            return (
                block(
                    ctx,
                    "post-bash",
                    "Blocked (HMAC tamper): plan-ledger.json modified outside a ticketed ledger-cli.py call "
                    f"(host HMAC mismatch). {core.tamper_recovery_hint(ctx.proj)[1]}", site="pe.hooks.hmac_mismatch",
                ),
                False,
            )
    elif lock_msg:
        return (block(ctx, "post-bash", f"Blocked: {lock_msg}", site="pe.hooks.post_bash_lockout_unsealed"), False)
    elif ctx.tampered or ctx.corrupt:
        return (
            block(
                ctx,
                "post-bash",
                "Blocked: plan-ledger.json failed integrity verification after Bash command. "
                f"{core.tamper_recovery_hint(ctx.proj)[1]}", site="pe.hooks.post_bash_integrity",
            ),
            False,
        )
    return (None, True)


def on_post_bash(data: Dict[str, Any]) -> int:
    ctx = _resolve_tool_context(data, check_hmac=True, seal_if_missing=False, keep_sealed_completed=True)
    if ctx is None:
        return 0
    rc_hmac, cont = _post_bash_verify_hmac(ctx, data)
    if rc_hmac is not None:
        return rc_hmac
    if not cont or _matches_agent(data.get("agent_type"), "phase-verifier"):
        return 0
    if (
        ctx.tampered
        or ctx.corrupt
        or not isinstance(ctx.ledger, dict)
        or not ctx.ledger.get("strict_scope_lock", True)
        or not isinstance(ctx.phase, dict)
        or not ctx.proj.is_git
    ):
        return 0
    if ctx.phase.get("status") == "pending":
        from . import guards

        ti = data.get("tool_input") or {}
        raw_cmd = ti.get("command") or ""
        cmd = raw_cmd if isinstance(raw_cmd, str) else ""
        cwd = _canon(data.get("cwd") or os.getcwd())
        agent = data.get("agent_type") or ""
        if guards.ledger_cli_ticket_subcmd(cmd, cwd, ctx.proj.state_dir, agent) is not None:
            subcmds = _all_cli_subcmds(cmd)
            if subcmds and all(s in _PENDING_NON_REPO_SUBS for s in subcmds):
                return 0
    plan_root = _trusted_plan_root(ctx)
    allowed = ctx.phase.get("allowed_paths", [])
    from . import gitops, guards

    st = gitops.status(plan_root, True)
    if st.get("error"):
        return 0
    changed = set(st.get("dirty") or [])
    base = ctx.phase.get("base_commit")
    if base and st.get("head") != base:
        changed.update(gitops.changed_since(plan_root, base))
    outside = sorted(p for p in changed if not guards.path_allowed(p, allowed))
    if not outside:
        return 0
    return block(
        ctx,
        "post-bash",
        (
            f"plan-engine PostToolUse scope audit: Bash left changes outside {ctx.phase['id']} "
            f"allowed_paths {allowed}: {outside[:10]}. Revert out-of-scope edits, or run "
            "/plan-triage (`log-adr`) if this scope expansion is needed."
        ),
        paths=outside[:20], site="pe.hooks.post_bash_dirty",
    )


def on_verifier_bash(data: Dict[str, Any]) -> int:
    if not _matches_agent(data.get("agent_type"), "phase-verifier"):
        return 0
    from . import guards

    proj = Project(data.get("cwd") or os.getcwd())
    ledger, _ = core.load_ledger(proj)
    cmd = (data.get("tool_input") or {}).get("command") or ""
    cwd = _canon(data.get("cwd") or os.getcwd())
    reason = guards.verifier_check(cmd, declared_commands(ledger), cwd, proj.root)
    if reason:
        _note_denial("pe.hooks.verifier_readonly")
        print(f"Blocked (phase-verifier is read-only): {reason} Allowed: read-only inspection "
              "(git diff/status/show/log, ls, cat, rg, head, tail, wc, …), commands declared in "
              f"plan-ledger.json, and `{core.cli_cmd()} status|record-verdict|resolve-dir|run-checks`.",
              file=sys.stderr)
        return 2
    return 0


# ---------------------------------------------------------------- completion

def on_task_completed(data: Dict[str, Any]) -> int:
    ctx = context(data, check_hmac=True, seal_if_missing=False)
    if ctx is None:
        return 0
    if ctx.corrupt:
        return block(ctx, "task-completed", (
            f"Blocked: plan-ledger.json and .ledger.last-good.json are both unreadable in {ctx.proj.state_dir}; "
            f"{core.tamper_recovery_hint(ctx.proj)[1]}"), site="pe.hooks.task_completed_corrupt")
    lock_msg = core.lockout_reason(ctx.proj)
    if lock_msg:
        return block(ctx, "task-completed", f"Blocked: {lock_msg}", site="pe.hooks.task_completed_lockout")
    if ctx.tampered:
        return block(ctx, "task-completed", (
            f"Blocked: plan-ledger.json failed integrity/HMAC verification in {ctx.proj.state_dir}. "
            f"{core.tamper_recovery_hint(ctx.proj)[1]}"), site="pe.hooks.task_completed_integrity")
    ledger = ctx.ledger
    raw_plan_id = ledger.get("plan_id") if isinstance(ledger, dict) else None
    plan_id = raw_plan_id if isinstance(raw_plan_id, str) else ""
    raw_phases = ledger.get("phases") if isinstance(ledger, dict) else None
    phases = [p for p in raw_phases if isinstance(p, dict)] if isinstance(raw_phases, list) else []
    subject = str(data.get("task_subject") or "")
    task_id = str(data.get("task_id") or "")
    m = TASK_TAG_RE.match(subject)
    phase = None
    if m:
        if plan_id and m.group("plan") == plan_id:
            phase = next((p for p in phases if p.get("id") == m.group("phase")), None)
    elif task_id and plan_id and os.environ.get("CLAUDE_CODE_TASK_LIST_ID") == plan_id:
        phase = next((p for p in phases if str(p.get("task_id")) == task_id), None)
    if phase is None:
        return 0
    if phase.get("status") == "completed":
        return 0
    raw_pid = phase.get("id")
    phase_id = raw_pid if isinstance(raw_pid, str) and raw_pid else "unknown"
    key = f"task:{task_id or phase_id}"
    # The gate runs on every attempt; a failing gate always blocks (exit 2). The strike count only
    # changes the wording: from attempt STRIKE_LIMIT + 1 on, the message escalates to the user.
    # From here on no internal error may turn into a let-through: main() maps an exception from
    # this handler to exit 0, so every step after a failed (or crashed) gate is contained.
    try:
        from . import gate

        ok, failures, fp, results = gate.run_gate(
            ctx.proj, ledger, phase, ctx.tampered,
            require_verdict_hmac=gate.should_require_verdict_hmac(ctx.proj),
        )
    except Exception as exc:  # noqa: BLE001 - a crashed gate is a failed gate, never a pass
        ok, fp, results = False, "unavailable", []
        failures = [f"the completion gate raised an internal error ({type(exc).__name__}: {exc}); "
                    "fix the plan state and retry"]
    with contextlib.suppress(Exception):
        core.log(ctx.proj, "gate_result", phase_id=phase_id, ok=ok, fingerprint=fp,
                 failures=[f[:500] for f in failures],
                 results=[{k: r.get(k) for k in ("label", "cmd", "exit", "seconds", "output_sha256")}
                          for r in results])
    if not ok:
        try:
            _report_failed_gate(ctx.proj, phase_id, task_id, key, failures)
        except Exception as exc:  # noqa: BLE001 - a failed gate blocks even if reporting breaks
            with contextlib.suppress(Exception):
                print(f"Blocked: {phase_id} completion gate failed (strike counter unavailable: "
                      f"{type(exc).__name__}):\n- " + "\n- ".join(failures), file=sys.stderr)
        return 2
    _clear_strikes(ctx.proj, key)
    core.log(ctx.proj, "gate_pass", phase_id=phase_id, fingerprint=fp,
             ledger_digest=core.ledger_digest(ledger), via="TaskCompleted")
    return 0


def _report_failed_gate(proj: Project, phase_id: str, task_id: str, key: str,
                        failures: List[str]) -> None:
    attempt = _bump_strikes(proj, key)
    if attempt <= STRIKE_LIMIT:
        head = f"Blocked: {phase_id} completion gate failed (attempt {attempt}/{STRIKE_LIMIT}):"
    else:
        head = (f"Blocked: {phase_id} completion gate failed (attempt {attempt}; the "
                f"{STRIKE_LIMIT}-strike limit is reached). ESCALATION: stop retrying; end your turn "
                "and ask the user how to proceed. The task stays open and the ledger will not "
                "advance until the gate passes. Failures:")
        with contextlib.suppress(Exception):
            core.log(proj, "gate_strike_limit", phase_id=phase_id, task_id=task_id, attempts=attempt)
    print(head + "\n- " + "\n- ".join(failures), file=sys.stderr)


def _count(value: Any) -> int:
    """A strike count from .gate-retries.json. Anything that is not a finite non-negative number
    (corrupt JSON values such as 1e999/Infinity/NaN, strings, lists, booleans) counts as 0."""
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float) and math.isfinite(value):
        return max(0, int(value))
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return 0


def _bump_strikes(proj: Project, key: str) -> int:
    """Locked read-modify-write of the TaskCompleted strike counter, done after the gate result
    (the gate can run for minutes). Returns the new attempt number. Persistence failures and
    corrupt counter files are ignored: the caller blocks regardless."""
    try:
        with core.Lock(proj.state_dir, timeout=5):
            counters = core.retries(proj)
            attempt = _count(counters.get(key)) + 1
            counters[key] = attempt
            core.set_retries(proj, counters)
            return attempt
    except Exception:  # noqa: BLE001 - lock timeout, OSError, unparseable state, …
        try:
            return _count(core.retries(proj).get(key)) + 1
        except Exception:  # noqa: BLE001
            return 1


def _clear_strikes(proj: Project, key: str) -> None:
    with contextlib.suppress(Exception):
        with core.Lock(proj.state_dir, timeout=5):
            counters = core.retries(proj)
            if counters.pop(key, None) is not None:
                core.set_retries(proj, counters)


def _sentences(msg: str) -> List[str]:
    text = msg.strip()
    if not text:
        return []
    return [s.strip() for s in _SENTENCE_SPLIT_RE.split(text) if s.strip()]


def claims_completion(msg: str) -> bool:
    if not msg or not msg.strip():
        return False
    if ONGOING_WORK_RE.search(msg):
        return False
    for sent in _sentences(msg):
        if sent.endswith("?"):
            if not _FOLLOWUP_CLAIM_Q_RE.search(sent):
                continue
            sent = _FOLLOWUP_Q_SPLIT_RE.split(sent, maxsplit=1)[0]
        for m in CLAIM_RE.finditer(sent):
            prefix = sent[max(0, m.start() - 50): m.end()]
            suffix = sent[m.end(): m.end() + 25]
            if not NEGATION_RE.search(prefix) and not _CLAIM_SUFFIX_DISQUALIFY_RE.search(suffix):
                return True
    return False


def is_question(msg: str) -> bool:
    sents = _sentences(msg)
    if not sents:
        return False
    last = sents[-1]
    return last.endswith("?") and _FOLLOWUP_CLAIM_Q_RE.search(last) is None


def _read_cv_state(path: str) -> Optional[Dict[str, Any]]:
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
        return raw if isinstance(raw, dict) else None
    except _JSON_ERRORS:
        return None


def _safe_git_args() -> Tuple[str, ...]:
    hc = core.harness_contain()
    if hc is not None and hasattr(hc, "SAFE_GIT_ARGS"):
        return hc.SAFE_GIT_ARGS
    return ("-c", "core.fsmonitor=false", "-c", "core.quotepath=false")


def _git_out(root: str, args: List[str]) -> Tuple[int, str]:
    hp = core.harness_platform()
    utf8_kwargs = hp.UTF8_SUBPROCESS_KWARGS if hp is not None else {"encoding": "utf-8", "errors": "replace"}
    try:
        proc = subprocess.run(
            ["git", *_safe_git_args(), *args], cwd=root, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, timeout=3.0, check=False, **utf8_kwargs,
        )
        return proc.returncode, proc.stdout
    except _SUBPROCESS_ERRORS:
        return 1, ""


def _cv_last_stop_matches(state: Optional[Dict[str, Any]], cur_key: str, session_id: str) -> Optional[bool]:
    if not isinstance(state, dict):
        return None
    ls = state.get("last_stop")
    if not isinstance(ls, dict):
        return None
    ls_sid = str(ls.get("session_id") or "")
    if session_id and ls_sid and ls_sid != session_id:
        return None
    if ls.get("state_key") in (cur_key, "containment", "timeout"):
        return ls.get("blocked") is True
    return None


def _parse_v2_status_meta(stdout: str) -> Tuple[str, int, bool, str]:
    """Extract (head, stash_count, dirty, status_fingerprint) from porcelain=v2 --branch --show-stash -z."""
    head = ""
    stash_count = 0
    status_tokens: List[str] = []
    tokens = stdout.split("\0")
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
        if tok[0] == "2" and i < n:
            status_tokens.append(tokens[i])
            i += 1
    return head, stash_count, bool(status_tokens), core.sha256_text("\0".join(status_tokens))


def _verification_plugin_installed(cdir: str) -> bool:
    reg_path = os.path.join(cdir, "plugins", "installed_plugins.json")
    try:
        with open(reg_path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except _JSON_ERRORS:
        return False
    if not isinstance(raw, dict):
        return False
    plugins = raw.get("plugins")
    if not isinstance(plugins, dict):
        return False
    return any(k == "verification" or k.startswith("verification@") for k in plugins)


def _cv_stop_blocked(proj: Project, session_id: str) -> bool:
    """Coordinate with verification plugin's verify_on_stop.py (contract commit 96eeaf88eaac).
    Returns True when verify_on_stop.py blocked this Stop state, so NPD defers silently (F-094)."""
    if not proj.is_git:
        return False
    cdir = core.claude_dir()
    vs = core.verify_state()
    if vs is not None and hasattr(vs, "state_path"):
        state_file = str(vs.state_path(proj.root, core.home()))
    else:
        hp = core.harness_platform()
        key_str = hp.path_key_str(proj.root) if hp is not None else os.path.realpath(proj.root)
        state_file = os.path.join(
            cdir, "verify-state",
            f"stop-{core.sha256_text(key_str)[:16]}.json",
        )
    cv_active_host = (
        os.path.isfile(state_file)
        or _verification_plugin_installed(cdir)
        or os.path.exists(os.path.join(cdir, "hooks", "verify_on_stop.py"))
    )
    if not cv_active_host:
        return False
    state = _read_cv_state(state_file)
    rc_st, v2_out = _git_out(
        proj.root,
        ["status", "--porcelain=v2", "--branch", "--show-stash", "-z", "--untracked-files=normal"],
    )
    if rc_st != 0:
        return False
    head, stash_count, dirty, status_fp = _parse_v2_status_meta(v2_out)
    if state is None and not dirty:
        return False
    stash = ""
    if stash_count > 0:
        rc_sl, stash_out = _git_out(proj.root, ["stash", "list", "--format=%H"])
        stash = stash_out.strip() if rc_sl == 0 else ""
    cur_key = f"{head}:{status_fp}:{stash}"

    matched = _cv_last_stop_matches(state, cur_key, session_id)
    if matched is not None:
        return matched
    start_head = str(state.get("start_head") or "") if isinstance(state, dict) else head
    start_stash = str(state.get("start_stash") or "") if isinstance(state, dict) else stash
    cv_active = dirty or (head != start_head) or (stash != start_stash)
    if not cv_active:
        return False
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        time.sleep(0.025)
        matched = _cv_last_stop_matches(_read_cv_state(state_file), cur_key, session_id)
        if matched is not None:
            return matched
    return False


def on_stop(data: Dict[str, Any]) -> int:
    if data.get("background_tasks"):
        return 0
    msg = data.get("last_assistant_message") or ""
    if not isinstance(msg, str) or not claims_completion(msg) or is_question(msg):
        return 0
    ctx = context(data, check_hmac=True, seal_if_missing=False)
    if ctx is None:
        return 0
    if ctx.corrupt:
        return block(ctx, "stop", (
            f"Blocked: plan-ledger.json and .ledger.last-good.json are both unreadable in {ctx.proj.state_dir}; "
            f"{core.tamper_recovery_hint(ctx.proj)[1]}"), site="pe.hooks.stop_corrupt")
    phase = ctx.phase
    lock_msg = core.lockout_reason(ctx.proj)
    if phase is None or phase.get("status") not in ("in_progress", "awaiting_verification"):
        if not ctx.tampered and not lock_msg:
            return 0
    open_ids = [
        ac["id"] if isinstance(ac.get("id"), str) and ac.get("id") else "?"
        for ac in _safe_unpassed(phase)
    ] if phase is not None else []
    if not open_ids and not ctx.reanchor and not ctx.tampered and not lock_msg:
        return 0
    raw_pid = phase.get("id") if isinstance(phase, dict) else None
    raw_apid = ctx.ledger.get("active_phase_id") if isinstance(ctx.ledger, dict) else None
    pid = (
        raw_pid if isinstance(raw_pid, str) and raw_pid
        else (raw_apid if isinstance(raw_apid, str) and raw_apid else "plan")
    )
    key = f"stop:{data.get('session_id')}"
    if _count(core.retries(ctx.proj).get(key)) >= STOP_STRIKE_LIMIT:
        print(
            f"plan-engine: Stop gate letting turn end after {STOP_STRIKE_LIMIT} failed retries; "
            f"{pid} still has unpassed criteria {open_ids or 'none'}.",
            file=sys.stderr,
        )
        return 0
    sid = str(data.get("session_id") or "")
    if _cv_stop_blocked(ctx.proj, sid):
        try:
            core.log(ctx.proj, "stop_deferred_to_cv", phase_id=pid, session_id=data.get("session_id"))
        except OSError:
            pass
        return 0
    attempt = _bump_strikes(ctx.proj, key)
    if attempt > STOP_STRIKE_LIMIT:
        try:
            core.log(ctx.proj, "stop_strike_limit", phase_id=pid,
                     session_id=data.get("session_id"), attempts=attempt)
        except OSError:
            pass
        print(
            f"plan-engine: Stop gate letting turn end after {STOP_STRIKE_LIMIT} failed retries; "
            f"{pid} still has unpassed criteria {open_ids or 'none'}.",
            file=sys.stderr,
        )
        return 0
    problems = []
    if open_ids:
        problems.append(f"{pid} still has unpassed criteria {open_ids}")
    if ctx.reanchor:
        problems.append("a re-anchor is pending")
    if lock_msg:
        problems.append(lock_msg)
    elif ctx.tampered:
        problems.append("plan-ledger.json failed integrity/HMAC verification")
    from . import render

    if attempt == STOP_STRIKE_LIMIT:
        retry_note = f" (Stop gate attempt {attempt}/{STOP_STRIKE_LIMIT}: end your turn and ask the user how to proceed.)"
        tail = ""
    else:
        retry_note = f" (Stop gate attempt {attempt}/{STOP_STRIKE_LIMIT})"
        tail = " If you are genuinely blocked, ask the user a direct question instead."
    return block(ctx, "stop", (
        "Blocked: your last message claims completion, but " + " and ".join(problems) + "."
        + retry_note + " Do not claim completion until the ledger says so. Next: "
        + render.next_step(ctx.proj, ctx.ledger, ctx.tampered, ctx.reanchor) + tail), site="pe.hooks.stop_incomplete_claim")


# ---------------------------------------------------------------- dispatch

HANDLERS: Dict[str, Callable[[Dict[str, Any]], int]] = {
    "pre-compact": on_pre_compact,
    "post-compact": on_post_compact,
    "session-start": on_session_start,
    "prompt-submit": on_prompt_submit,
    "capture-answers": on_capture_answers,
    "pre-tool": on_pre_tool,
    "post-bash": on_post_bash,
    "verifier-bash": on_verifier_bash,
    "task-completed": on_task_completed,
    "stop": on_stop,
}
FAIL_CLOSED = {"pre-tool", "verifier-bash"}


def main(event: str) -> int:
    raw = sys.stdin.read()
    try:
        data = json.loads(raw) if raw.strip() else {}
        if not isinstance(data, dict):
            raise ValueError("hook input is not a JSON object")
    except ValueError as exc:
        if event in FAIL_CLOSED:
            print(f"plan-engine: unparseable hook input ({exc}); refusing an unchecked tool call.",
                  file=sys.stderr)
            return 2
        return 0
    handler = HANDLERS.get(event)
    if handler is None:
        print(f"plan-engine: unknown hook event {event!r}", file=sys.stderr)
        return 0
    try:
        return handler(data)
    except Exception as exc:  # noqa: BLE001 - hooks must never crash with a traceback
        msg = f"plan-engine internal error in {event}: {type(exc).__name__}: {exc}"
        if event in FAIL_CLOSED:
            # Recovery commands (ledger-cli / ack-reanchor) still pass, but only when the lexed
            # command is nothing but strictly sanctioned calls; never by a substring of the text
            # (`rm -rf x #ledger-cli.py`). If that check fails too, nothing is exempted.
            try:
                from . import guards

                ti = data.get("tool_input")
                cmd = ti.get("command") if isinstance(ti, dict) else None
                agent = data.get("agent_type")
                exempt = isinstance(cmd, str) and guards.sanctioned_command(
                    cmd, agent if isinstance(agent, str) else "")
            except Exception:  # noqa: BLE001 - a failing exemption check exempts nothing
                exempt = False
            if exempt:
                return 0
            print(msg + " — blocking (fail-closed for an active plan). The user can relaunch with "
                  "CLAUDE_PLAN_HOOKS=off to bypass.", file=sys.stderr)
            return 2
        print(msg, file=sys.stderr)
        return 0
