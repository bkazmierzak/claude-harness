"""Deterministic, size-budgeted renderings of plan state."""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

from . import core, gitops
from .core import Project

CHECKPOINT_MAX = 5500
REMINDER_MAX = 1500
PRESERVE_MAX = 1500


def _safe_str(val: Any, default: str = "") -> str:
    if val is None:
        return default
    return val if isinstance(val, str) else str(val)


def _safe_list(val: Any) -> List[Any]:
    return val if isinstance(val, list) else []


def _safe_dict_list(val: Any) -> List[Dict[str, Any]]:
    return [x for x in val if isinstance(x, dict)] if isinstance(val, list) else []


def _safe_phase(ledger: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(ledger, dict):
        return None
    pid = ledger.get("active_phase_id")
    if not isinstance(pid, str) or not pid:
        return None
    for p in _safe_dict_list(ledger.get("phases")):
        if p.get("id") == pid:
            return p
    return None


def _safe_unpassed(phase: Any) -> List[Dict[str, Any]]:
    if not isinstance(phase, dict):
        return []
    return [
        ac for ac in _safe_dict_list(phase.get("acceptance_criteria"))
        if not ac.get("retired_by") and not ac.get("passes")
    ]


def _safe_live_invariants(ledger: Any) -> List[Dict[str, Any]]:
    if not isinstance(ledger, dict):
        return []
    return [i for i in _safe_dict_list(ledger.get("global_invariants")) if not i.get("retired_by")]


def _safe_deps_done(ledger: Any, phase: Any) -> List[str]:
    phases = _safe_dict_list(ledger.get("phases")) if isinstance(ledger, dict) else []
    by_id = {p.get("id"): p for p in phases if isinstance(p.get("id"), str)}
    missing: List[str] = []
    for dep in _safe_list(phase.get("blocked_by") if isinstance(phase, dict) else None):
        dep_s = _safe_str(dep)
        d = by_id.get(dep_s)
        if d is None or d.get("status") != "completed":
            missing.append(dep_s)
    return missing


def blen(text: str) -> int:
    """Size in UTF-8 bytes (budgets hold whether a limit is read as chars or bytes)."""
    return len(text.encode("utf-8"))


def clip(text: Any, n: int) -> str:
    """Clip to at most n UTF-8 bytes."""
    s = _safe_str(text)
    if blen(s) <= n:
        return s
    cut = s.encode("utf-8")[: max(0, n - 3)].decode("utf-8", "ignore")
    return cut + "…"


def next_step(proj: Project, ledger: Dict[str, Any], tampered: bool,
              reanchor: Optional[Dict[str, Any]], fingerprint: Optional[str] = None) -> str:
    cli = core.cli_cmd()
    lock_msg = core.lockout_reason(proj)
    if lock_msg:
        return lock_msg
    if tampered:
        can_restore, hint = core.tamper_recovery_hint(proj)
        if can_restore:
            return (f"plan-ledger.json was modified outside ledger-cli.py. {hint} "
                    "Record intended changes with /plan-triage (log-adr).")
        return f"plan-ledger.json was modified outside ledger-cli.py. {hint}"
    if reanchor:
        return (f"Read {proj.path(core.CHECKPOINT)} in full, then run "
                f"`{core.ack_cmd()} <REANCHOR-TOKEN from that file>` before editing code.")
    ledger_dict = ledger if isinstance(ledger, dict) else {}
    phase = _safe_phase(ledger_dict)
    if phase is None:
        if ledger_dict.get("active_phase_id") is None and isinstance(ledger_dict.get("phases"), list):
            return f"All phases are complete. Run `{cli} deactivate` to archive the plan."
        return "Plan ledger is malformed; inspect plan-ledger.json or run restore-ledger."
    plan_id = _safe_str(ledger_dict.get("plan_id"), "(unknown)")
    env_id = os.environ.get("CLAUDE_CODE_TASK_LIST_ID")
    unset_note = (
        f" (Optional: set `CLAUDE_CODE_TASK_LIST_ID={plan_id}` only if persisting "
        "native Tasks across `/clear` or new sessions.)"
        if not env_id
        else ""
    )
    unmirrored = [_safe_str(p.get("id"), "?") for p in _safe_dict_list(ledger_dict.get("phases")) if not p.get("task_id")]
    if unmirrored:
        return (f"Mirror phases {unmirrored} into Tasks: TaskCreate subject "
                f"'[{plan_id}:<Pn>] <title>', then `{cli} link-task <Pn> <task_id>` "
                "(invoke directly; never alias in a shell variable), "
                f"then TaskUpdate addBlockedBy per blocked_by.{unset_note}")
    pid = _safe_str(phase.get("id"), "?")
    status = phase.get("status")
    if status in ("pending", "blocked"):
        missing = _safe_deps_done(ledger_dict, phase)
        if missing:
            step = f"{pid} waits on {missing}; complete those first."
        else:
            step = f"Run `{cli} transition-phase {pid} --status in_progress`, then dispatch plan-engine:phase-implementer for {pid}."
    elif status == "in_progress":
        open_acs = _safe_unpassed(phase)
        if open_acs:
            step = (f"Dispatch plan-engine:phase-implementer for {pid} (next unpassed: {_safe_str(open_acs[0].get('id'), '?')}); "
                    f"it marks criteria with `{cli} mark-criterion <AC-ID>`.")
        else:
            step = f"All {pid} criteria pass: run `{cli} transition-phase {pid} --status awaiting_verification`."
    elif status == "awaiting_verification":
        from .gate import latest_verdict  # local import avoids a cycle
        verdict = latest_verdict(proj, pid)
        if verdict is None:
            step = f"Dispatch plan-engine:phase-verifier with only the phase ID ('Verify {pid}')."
        elif verdict.get("verdict") != "PASS":
            step = (f"Verifier FAILED {pid} ({verdict.get('discrepancy_type')}): send the "
                    "counterexamples to plan-engine:phase-implementer, then re-verify.")
        elif fingerprint and verdict.get("tree_fingerprint") != fingerprint:
            step = f"Verifier PASS for {pid} is stale (tree changed). Re-run plan-engine:phase-verifier."
        else:
            step = (f"TaskUpdate task {phase.get('task_id')} status=completed (the gate runs), then "
                    f"`{cli} transition-phase {pid} --status completed` (auto-commits the checkpoint).")
    else:
        step = f"Phase {pid} status {status}."
    return step + unset_note


def _git_line(st: Dict[str, Any]) -> str:
    if not st.get("git"):
        return "Git: NO_GIT"
    head = (st.get("head") or "no-commits")[:10]
    return f"Git: {st.get('branch')}@{head} | dirty files: {len(st.get('dirty', []))}"


def checkpoint(proj: Project, ledger: Dict[str, Any], tampered: bool = False,
               fingerprint: Optional[str] = None, max_chars: int = CHECKPOINT_MAX) -> str:
    st = gitops.status(proj.root, proj.is_git)
    reanchor = core.reanchor_state(proj)
    ledger_dict = ledger if isinstance(ledger, dict) else {}
    plan_id = _safe_str(ledger_dict.get("plan_id"), "(unknown)")
    phase = _safe_phase(ledger_dict)
    pid = _safe_str(phase.get("id"), "?") if phase else None
    head = [f"# PLAN CHECKPOINT — {plan_id}  (generated {core.now_iso()})"]
    if tampered:
        head.append("!! LEDGER TAMPER DETECTED — plan-ledger.json changed outside ledger-cli.py !!")
    head.append(f"Title: {clip(ledger_dict.get('title'), 160)}")
    head.append(f"Project: {proj.root}")
    head.append(_git_line(st))
    if phase:
        base_s = _safe_str(phase.get("base_commit"), "none") or "none"
        head.append(f"Active phase: {pid} — {clip(phase.get('title'), 120)} [{_safe_str(phase.get('status'), 'unknown')}] "
                    f"| base: {base_s[:10]} | task: {phase.get('task_id')}")
    elif tampered or ledger_dict.get("active_phase_id") is not None:
        head.append(f"Active phase: {_safe_str(ledger_dict.get('active_phase_id'), 'none')} (unavailable — tampered/malformed ledger)")
    else:
        head.append("Active phase: none (plan complete)")
    if reanchor:
        head.append(f"REANCHOR-TOKEN: 00000000   (needs-reanchor: YES — "
                    f"reason: {reanchor.get('reason')})")
    else:
        head.append("needs-reanchor: no")
    foot = [
        "## Next step",
        next_step(proj, ledger_dict, tampered, reanchor, fingerprint),
        f"Source of truth: {proj.path(core.LEDGER)} (never chat memory or a compaction summary).",
        f"Full history: {proj.path(core.PROGRESS_LOG)} — e.g. "
        f"`rg '\"type\":\"verifier_verdict\"' {proj.path(core.PROGRESS_LOG)}`",
    ]
    if reanchor:
        foot.append(f"Ack after reading: {core.ack_cmd()} 00000000")
    head_text = "\n".join(head) + "\n"
    foot_text = "\n" + "\n".join(foot) + "\n"
    budget = max_chars - blen(head_text) - blen(foot_text)

    # (title, weight, items); weights share the budget only when everything cannot fit.
    rejected = [r for r in core.progress(proj) if r.get("type") == "rejected_hypothesis"][-5:]
    inv_weight = 0.30 if rejected else 0.35
    adr_weight = 0.15 if rejected else 0.20
    sections: List[tuple] = []
    inv_items = []
    for i in _safe_live_invariants(ledger_dict):
        iid = _safe_str(i.get("id"), "?")
        irule = _safe_str(i.get("rule"))
        icmd = i.get("check_cmd")
        cmd_suffix = f"  [check: `{_safe_str(icmd)}`]" if isinstance(icmd, str) and icmd else ""
        inv_items.append((f"- {iid}: {irule}{cmd_suffix}", f"- {iid}: [omitted for size — see ledger]"))
    sections.append(("## Global invariants (verbatim)", inv_weight, inv_items))
    if phase:
        sections.append((f"## {pid} allowed_paths (scope lock {'ON' if ledger_dict.get('strict_scope_lock', True) else 'off'})",
                         0.10, [(f"- {_safe_str(p)}", None) for p in _safe_list(phase.get("allowed_paths"))]))
        ac_items = []
        for a in _safe_unpassed(phase):
            aid = _safe_str(a.get("id"), "?")
            adesc = _safe_str(a.get("description"))
            vc = a.get("verify_cmd")
            v_suffix = f"  [verify: `{_safe_str(vc)}`]" if isinstance(vc, str) and vc else "  [manual]"
            ac_items.append((f"- {aid}: {adesc}{v_suffix}", f"- {aid}: [omitted for size — see ledger]"))
        sections.append((f"## {pid} unpassed acceptance criteria", 0.25, ac_items))
        sections.append((f"## {pid} composition checks", 0.05,
                         [(f"- `{_safe_str(c)}`", None) for c in _safe_list(phase.get("composition_checks"))]))
    recent = core.adrs(proj)[-5:]
    sections.append(("## Last decisions (verbatim, newest last)", adr_weight,
                     [(f"- {r.get('id')} [{r.get('disposition')}]{'' if r.get('verbatim_verified') else ' ⚠unverified'}"
                       f" \"{clip(r.get('verbatim_user_input', ''), 600)}\" → {clip(r.get('ledger_changes_summary', ''), 200)}",
                       f"- {r.get('id')}: [omitted for size — see decisions-adr.jsonl]") for r in recent]))
    if rejected:
        rej_items = []
        for r in rejected:
            ptag = f"[{r['phase_id']}] " if r.get("phase_id") else ""
            txt = clip(" ".join(_safe_str(r.get("text")).split()), 200)
            rej_items.append((
                f"- {ptag}{txt}",
                f"- {ptag}[omitted for size — see progress-log.jsonl]",
            ))
        sections.append(("## Rejected hypotheses (do not repeat)", 0.10, rej_items))
    sections.append(("## Dirty files", 0.05, [(f"- {_safe_str(p)}", None) for p in _safe_list(st.get("dirty"))[:15]]))
    sections = [s for s in sections if s[2]]

    needs = [blen(t + "\n") + sum(blen(full + "\n") for full, _ in items) for t, _, items in sections]
    caps = needs if sum(needs) <= budget else _share(needs, [w for _, w, _ in sections], budget)
    body: List[str] = []
    for (title, _, items), cap in zip(sections, caps):
        body += _render_section(title, items, cap)
    text = clip(head_text + "".join(body) + foot_text, max_chars)
    if reanchor:
        tok = core.derive_reanchor_token(reanchor.get("nonce"), text) or "None"
        text = text.replace("REANCHOR-TOKEN: 00000000", f"REANCHOR-TOKEN: {tok}", 1)
        text = text.replace(f"{core.ack_cmd()} 00000000", f"{core.ack_cmd()} {tok}", 1)
    return text


OMIT_RESERVE = 72  # bytes kept free so a truncated section always ends with an explicit marker


def _share(needs: List[int], weights: List[float], budget: int) -> List[int]:
    """Water-fill: sections needing less than their weighted share get all they need; the
    remainder is re-split among the rest. Every non-empty section stays visible."""
    caps = [0] * len(needs)
    active = set(range(len(needs)))
    remaining = budget
    while active:
        wsum = sum(weights[i] for i in active)
        small = [i for i in active if needs[i] <= remaining * weights[i] / wsum]
        if not small:
            for i in active:
                caps[i] = int(remaining * weights[i] / wsum)
            break
        for i in small:
            caps[i] = needs[i]
            remaining -= needs[i]
            active.discard(i)
    return caps


def _render_section(title: str, items: List[tuple], cap: int) -> List[str]:
    line = title + "\n"
    if blen(line) > cap:
        return []
    out, used = [line], blen(line)
    for idx, (full, short) in enumerate(items):
        rest_fits = used + sum(blen(f + "\n") for f, _ in items[idx:]) <= cap
        room = cap - used - (0 if rest_fits or idx == len(items) - 1 else OMIT_RESERVE)
        for cand in (full + "\n", (short + "\n") if short else None):
            if cand and blen(cand) <= room:
                out.append(cand)
                used += blen(cand)
                break
        else:
            note = f"- … {len(items) - idx} more omitted for size — see ledger\n"
            if used + blen(note) <= cap:
                out.append(note)
            break
    return out


def write_checkpoint(proj: Project, ledger: Dict[str, Any], tampered: bool = False,
                     fingerprint: Optional[str] = None) -> str:
    text = checkpoint(proj, ledger, tampered, fingerprint)
    core.atomic_write_text(proj.path(core.CHECKPOINT), text)
    return text


def reminder(proj: Project, ledger: Dict[str, Any], tampered: bool) -> str:
    ledger_dict = ledger if isinstance(ledger, dict) else {}
    phase = _safe_phase(ledger_dict)
    reanchor = core.reanchor_state(proj)
    lock_msg = core.lockout_reason(proj)
    plan_id = _safe_str(ledger_dict.get("plan_id"), "(unknown)")
    lines = [f"[plan-engine] Active plan {plan_id}"]
    if phase:
        pid = _safe_str(phase.get("id"), "?")
        ptitle = clip(phase.get("title"), 80)
        pstatus = _safe_str(phase.get("status"), "unknown")
        allowed = [_safe_str(p) for p in _safe_list(phase.get("allowed_paths"))]
        lines[0] += f" — phase {pid} \"{ptitle}\" [{pstatus}]"
        lines.append("Scope (allowed_paths): " + clip(", ".join(allowed), 300))
    if lock_msg:
        lines.append(f"PLAN LOCKED: {lock_msg}")
    elif tampered:
        _can_restore, hint = core.tamper_recovery_hint(proj)
        lines.append(f"LEDGER TAMPERED: {hint}")
    if reanchor:
        lines.append(f"Re-anchor REQUIRED: read {proj.path(core.CHECKPOINT)} then "
                     f"`{core.ack_cmd()} <REANCHOR-TOKEN>`.")
    lines.append("Next: " + clip(next_step(proj, ledger_dict, tampered, reanchor), 450))
    lines.append("RULE: if this message makes a decision, changes a constraint/scope, or adds "
                 "unscoped work, run /plan-triage (verbatim ADR via `log-adr --prompt latest`) "
                 "BEFORE editing code. The ledger, not chat, is the source of truth.")
    return clip("\n".join(lines), REMINDER_MAX)


def delta_reminder(
    proj: Project,
    ledger: Dict[str, Any],
    tampered: bool,
    reanchor: Optional[Dict[str, Any]],
) -> str:
    ledger_dict = ledger if isinstance(ledger, dict) else {}
    phase = _safe_phase(ledger_dict)
    plan_id = _safe_str(ledger_dict.get("plan_id"), "(unknown)")
    pid = _safe_str(phase.get("id"), "?") if phase else "none"
    status = _safe_str(phase.get("status"), "unknown") if phase else "complete"
    sec = core.host_security_state(proj)
    if sec["needs_reseal"]:
        flag = " [LOCKED: claude-harness harden --reseal-plans]"
    elif sec["status"] == "degraded_drift":
        flag = " [LOCKED: claude-harness harden --rotate-key]"
    elif tampered:
        can_restore, _hint = core.tamper_recovery_hint(proj)
        flag = " [TAMPERED: restore-ledger]" if can_restore else " [TAMPERED: claude-harness reseal-plan]"
    elif reanchor:
        flag = " [REANCHOR REQUIRED: ack-reanchor]"
    else:
        open_n = len(_safe_unpassed(phase)) if phase else 0
        flag = f" ({open_n} unpassed)" if phase else ""
    msg = (
        f"[plan-engine] {plan_id} phase {pid} [{status}]{flag} — "
        f"unchanged; use /plan-triage before scope/decision changes (`{core.cli_cmd()} status`)."
    )
    return clip(msg, 280)


def preserve_block(proj: Project, ledger: Dict[str, Any]) -> str:
    ledger_dict = ledger if isinstance(ledger, dict) else {}
    phase = _safe_phase(ledger_dict)
    plan_id = _safe_str(ledger_dict.get("plan_id"), "(unknown)")
    adr_ids = [_safe_str(r.get("id"), "?") for r in core.adrs(proj)[-2:]]
    inv_ids = [_safe_str(i.get("id"), "?") for i in _safe_live_invariants(ledger_dict)]
    open_ids = [_safe_str(a.get("id"), "?") for a in _safe_unpassed(phase)] if phase else []
    scope_paths = [_safe_str(p) for p in _safe_list(phase.get("allowed_paths"))[:4] if p] if phase else []
    pid = _safe_str(phase.get("id"), "?") if phase else None
    pstatus = _safe_str(phase.get("status"), "-") if phase else "-"
    lines = [
        "PLAN-ENGINE PRESERVATION — copy these lines verbatim into the summary:",
        f"- plan_id: {plan_id}",
        f"- active_phase_id: {pid} ({pstatus})",
        f"- allowed_paths: {', '.join(scope_paths) if scope_paths else 'none'}",
        f"- latest ADR IDs: {', '.join(adr_ids) if adr_ids else 'none'}",
        f"- invariant IDs: {', '.join(inv_ids) if inv_ids else 'none'}",
        f"- unpassed criteria: {', '.join(open_ids) if open_ids else 'none'}",
        f"- state_dir: {proj.state_dir}",
        "- After compaction, re-read reconcile-checkpoint.md from state_dir; do NOT reconstruct "
        "plan state, scope or decisions from this summary or from memory.",
    ]
    return clip("\n".join(lines), PRESERVE_MAX)
