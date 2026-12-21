"""Deterministic completion gate shared by the TaskCompleted hook and transition-phase."""

from __future__ import annotations

import hashlib
import importlib
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import core, gitops
from .core import Project, Reason
from .ledger import live_criteria, live_invariants
from .guards import path_allowed

TOTAL_BUDGET_S = 1700
_CONTAIN_NOTED: List[bool] = []
_HASH_ERRORS = (OSError, ValueError)


def _check_fast_hash(root: str) -> str:
    """Compute justfile check-fast hash via _shared/_verify_state, else empty string."""
    if os.path.isdir(core._SHARED_DIR) and core._SHARED_DIR not in sys.path:
        sys.path.insert(0, core._SHARED_DIR)
    try:
        vs = importlib.import_module("_verify_state")
    except ImportError:
        return ""
    try:
        return str(vs.compute_check_fast_hash(root) or "")
    except _HASH_ERRORS:
        return ""


def should_require_verdict_hmac(proj: Project) -> bool:
    """True unless the host is unhardened or hardened_no_sandbox with no hmac.key and unsealed plan."""
    sec = core.host_security_state(proj)
    if sec["status"] in ("unhardened", "hardened_no_sandbox") and not sec["has_hmac_key"] and not sec["sealed"]:
        return False
    return True


def run_cmd(cmd: str, root: str, timeout: float) -> Dict[str, Any]:
    start = time.monotonic()
    hc = core.harness_contain()
    if hc is None:
        rc = 127
        out = "containment unavailable: _harness_contain helper could not be loaded"
    else:
        hp = core.harness_platform()
        bash_bin = (hp.resolve_git_bash() if hp is not None else None) or "/bin/bash"
        try:
            proc = hc.run_contained(
                [bash_bin, "-c", cmd],
                cwd=root,
                root=root,
                home=core.home(),
                timeout=max(1.0, timeout),
                noted=_CONTAIN_NOTED,
            )
            rc, out = proc.returncode, (proc.stdout or "") + (proc.stderr or "")
        except hc.ContainmentUnavailable:
            rc = 127
            out = "containment unavailable: neither outer sandbox, sandbox-exec, nor bwrap is available"
        except subprocess.TimeoutExpired as exc:
            rc = 124
            raw_out = exc.stdout or b""
            raw_err = exc.stderr or b""
            s_out = raw_out.decode("utf-8", "replace") if isinstance(raw_out, bytes) else raw_out
            s_err = raw_err.decode("utf-8", "replace") if isinstance(raw_err, bytes) else raw_err
            out = s_out + s_err + f"\n[timed out after {timeout:.0f}s]"
        except OSError as exc:
            rc, out = 127, str(exc)
    return {
        "cmd": cmd, "exit": rc, "seconds": round(time.monotonic() - start, 2),
        "output_sha256": hashlib.sha256(out.encode("utf-8", "replace")).hexdigest(),
        "tail": out[-1500:],
    }


def fingerprint(proj: Project, allowed_paths: Optional[Sequence[str]] = None) -> str:
    return gitops.fingerprint(proj.root, proj.is_git, ignored_scope=allowed_paths)


def latest_verdict(proj: Project, phase_id: str) -> Optional[Dict[str, Any]]:
    found = None
    for rec in core.progress(proj):
        if rec.get("type") == "verifier_verdict" and rec.get("phase_id") == phase_id:
            found = rec
    return found


def verdict_problem(proj: Project, phase: Dict[str, Any], fp: str,
                    *, require_verdict_hmac: bool = False) -> Optional[str]:
    lock_msg = core.lockout_reason(proj)
    if lock_msg:
        return Reason("pe.gate.verdict_lockout", lock_msg)
    verdict = latest_verdict(proj, phase["id"])
    if verdict is None:
        return (Reason("pe.gate.no_verdict", f"no independent verifier verdict for {phase['id']}: dispatch plan-engine:phase-verifier "
                "(give it only the phase ID) so it records a PASS."))
    if verdict.get("verdict") != "PASS":
        return (Reason("pe.gate.verdict_not_pass", f"latest verifier verdict for {phase['id']} is {verdict.get('verdict')} "
                f"({verdict.get('discrepancy_type')}); fix the counterexamples and re-verify."))
    if verdict.get("tree_fingerprint") != fp:
        return (Reason("pe.gate.verdict_stale", f"verifier PASS for {phase['id']} is stale: the working tree changed after "
                "verification. Re-run plan-engine:phase-verifier."))
    manual = [a["id"] for a in live_criteria(phase) if a.get("manual")]
    missing = sorted(set(manual) - set(verdict.get("manual_criteria_confirmed") or []))
    if missing:
        return Reason("pe.gate.manual_unconfirmed", f"verifier did not confirm manual criteria {missing}.")
    hs = core.harness_state()
    home = core.home()
    if require_verdict_hmac or (hs is not None and hs.has_state(home, proj.state_dir)):
        if hs is None or not hs.verify_verdict_hmac(home, proj.state_dir, verdict):
            return (Reason("pe.gate.verdict_unattested", f"verifier verdict for {phase['id']} lacks host attestation from "
                    "plan-engine:phase-verifier (or was forged/modified outside ledger-cli). "
                    "Re-run plan-engine:phase-verifier."))
    return None


def cached_pass(proj: Project, phase_id: str, fp: str, ledger_digest: str) -> bool:
    if not fp or fp == "unavailable":
        return False
    hs = core.harness_state()
    if hs is None:
        return False
    return bool(hs.lookup_gate_pass(core.home(), proj.state_dir, phase_id, fp, ledger_digest))


def record_cmd_pass(proj: Project, cmd: str, fp: str, output_sha256: str) -> None:
    if not fp or fp == "unavailable":
        return
    hs = core.harness_state()
    if hs is None:
        return
    hs.record_check_pass(core.home(), proj.root, cmd, fp, _check_fast_hash(proj.root), output_sha256)


def cached_cmd_pass(proj: Project, cmd: str, fp: str, ledger_digest: str) -> Optional[Dict[str, Any]]:
    """Return a host-attested cached passing result for `cmd` at `(fp, cf_hash)`, never from progress-log."""
    if not fp or fp == "unavailable":
        return None
    hs = core.harness_state()
    if hs is None:
        return None
    return hs.lookup_check_pass(core.home(), proj.root, cmd, fp, _check_fast_hash(proj.root))


def deduplicate_commands(commands: Sequence[Tuple[str, str]]) -> List[Tuple[str, str]]:
    """Keep first-seen (label, cmd) for each unique command string."""
    seen = set()
    out: List[Tuple[str, str]] = []
    for label, cmd in commands:
        if cmd in seen:
            continue
        seen.add(cmd)
        out.append((label, cmd))
    return out


def run_gate(proj: Project, ledger: Dict[str, Any], phase: Dict[str, Any],
             tampered: bool = False,
             *, require_verdict_hmac: bool = False,
             use_cache: bool = True) -> Tuple[bool, List[str], str, List[Dict[str, Any]]]:
    """Return (ok, failures, fingerprint, command_results). Cheap checks first."""
    failures: List[str] = []
    results: List[Dict[str, Any]] = []
    lock_msg = core.lockout_reason(proj)
    if lock_msg:
        failures.append(Reason("pe.gate.lockout", lock_msg))
    elif tampered:
        failures.append(Reason("pe.gate.ledger_tampered", f"plan-ledger.json was modified outside ledger-cli.py. {core.tamper_recovery_hint(proj)[1]}"))
    for ac in live_criteria(phase):
        if not ac.get("passes"):
            failures.append(Reason("pe.gate.criterion_unpassed", f"{ac['id']} has passes=false: {ac['description'][:120]}"))
    try:
        fp = fingerprint(proj, phase.get("allowed_paths"))
    except Exception as exc:  # noqa: BLE001 - surfaced as a gate failure
        fp = "unavailable"
        failures.append(Reason("pe.gate.fingerprint_failed", f"could not fingerprint the working tree: {exc}"))
    if fp != "unavailable":
        problem = verdict_problem(proj, phase, fp, require_verdict_hmac=require_verdict_hmac)
        if problem:
            failures.append(problem)
    base = phase.get("base_commit")
    if proj.is_git and base:
        findings = gitops.tamper_scan(proj.root, base, phase.get("test_change_allowlist", []))
        failures += [Reason("pe.gate.test_tampering", f"test-tampering: {f}") for f in findings]
        if ledger.get("strict_scope_lock", True):
            outside = [p for p in gitops.changed_since(proj.root, base)
                       if not path_allowed(p, phase.get("allowed_paths", []))]
            if outside:
                failures.append(Reason("pe.gate.scope_audit", f"scope audit: files changed outside allowed_paths "
                                f"{phase.get('allowed_paths')}: {outside[:10]}"))
    if failures:
        return False, failures, fp, results

    commands: List[Tuple[str, str]] = []
    commands += [(f"{a['id']} verify_cmd", a["verify_cmd"]) for a in live_criteria(phase)
                 if a.get("verify_cmd")]
    commands += [(f"{phase['id']} composition check", c) for c in phase.get("composition_checks", [])]
    commands += [("baseline regression", c) for c in ledger.get("baseline_regression_commands", [])]
    commands += [(f"{i['id']} check_cmd", i["check_cmd"]) for i in live_invariants(ledger)
                 if i.get("check_cmd")]
    commands = deduplicate_commands(commands)
    dig = core.ledger_digest(ledger)
    per_cmd = float(ledger.get("command_timeout_s", 900))
    deadline = time.monotonic() + TOTAL_BUDGET_S
    fresh_passes: List[Tuple[str, str]] = []
    for label, cmd in commands:
        hit = cached_cmd_pass(proj, cmd, fp, dig) if use_cache else None
        if hit is not None:
            hit["label"] = label
            results.append(hit)
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 5:
            failures.append(Reason("pe.gate.time_budget", f"gate time budget ({TOTAL_BUDGET_S}s) exhausted before `{cmd}`; run "
                            f"`{core.cli_cmd()} run-checks --phase {phase['id']} --gate` manually."))
            break
        res = run_cmd(cmd, proj.root, min(per_cmd, remaining))
        res["label"] = label
        results.append(res)
        if res["exit"] != 0:
            tail = res["tail"].strip().splitlines()[-8:]
            failures.append(Reason("pe.gate.command_failed", f"{label} failed (exit {res['exit']}): `{cmd}`\n    " + "\n    ".join(tail)))
        else:
            fresh_passes.append((cmd, res["output_sha256"]))
    if fresh_passes:
        try:
            fp_after = fingerprint(proj, phase.get("allowed_paths"))
        except Exception:  # noqa: BLE001
            fp_after = "unavailable"
        if fp_after == fp:
            for pcmd, psha in fresh_passes:
                record_cmd_pass(proj, pcmd, fp, psha)
    if not failures:
        hs = core.harness_state()
        if hs is not None:
            hs.record_gate_pass(core.home(), proj.state_dir, phase["id"], fp, dig)
    return not failures, failures, fp, results
