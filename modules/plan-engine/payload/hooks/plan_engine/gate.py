"""Deterministic completion gate shared by the TaskCompleted hook and transition-phase."""

from __future__ import annotations

import hashlib
import subprocess
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import core, gitops
from .core import Project
from .ledger import live_criteria, live_invariants
from .guards import path_allowed

TOTAL_BUDGET_S = 1700


def run_cmd(cmd: str, root: str, timeout: float) -> Dict[str, Any]:
    start = time.monotonic()
    try:
        proc = subprocess.run(["/bin/bash", "-c", cmd], cwd=root, capture_output=True, text=True,
                              timeout=max(1.0, timeout), check=False)
        rc, out = proc.returncode, (proc.stdout or "") + (proc.stderr or "")
    except subprocess.TimeoutExpired as exc:
        rc = 124
        raw = exc.stdout or b""
        out = (raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw) + \
            f"\n[timed out after {timeout:.0f}s]"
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


def verdict_problem(proj: Project, phase: Dict[str, Any], fp: str) -> Optional[str]:
    verdict = latest_verdict(proj, phase["id"])
    if verdict is None:
        return (f"no independent verifier verdict for {phase['id']}: dispatch @agent-phase-verifier "
                "(give it only the phase ID) so it records a PASS.")
    if verdict.get("verdict") != "PASS":
        return (f"latest verifier verdict for {phase['id']} is {verdict.get('verdict')} "
                f"({verdict.get('discrepancy_type')}); fix the counterexamples and re-verify.")
    if verdict.get("tree_fingerprint") != fp:
        return (f"verifier PASS for {phase['id']} is stale: the working tree changed after "
                "verification. Re-run @agent-phase-verifier.")
    manual = [a["id"] for a in live_criteria(phase) if a.get("manual")]
    missing = sorted(set(manual) - set(verdict.get("manual_criteria_confirmed") or []))
    if missing:
        return f"verifier did not confirm manual criteria {missing}."
    return None


def cached_pass(proj: Project, phase_id: str, fp: str, ledger_digest: str) -> bool:
    for rec in reversed(core.progress(proj)):
        if rec.get("type") == "gate_pass" and rec.get("phase_id") == phase_id:
            return rec.get("fingerprint") == fp and rec.get("ledger_digest") == ledger_digest
        if rec.get("type") in ("gate_result",) and rec.get("phase_id") == phase_id:
            return False
    return False


def cached_cmd_pass(proj: Project, cmd: str, fp: str, ledger_digest: str) -> Optional[Dict[str, Any]]:
    """Return a cached passing result for `cmd` at the current `(fp, ledger_digest)` if recorded."""
    if not fp or fp == "unavailable":
        return None
    for rec in reversed(core.progress(proj)):
        rtype = rec.get("type")
        if rtype not in ("checks_run", "gate_result"):
            continue
        rec_fp = rec.get("tree_fingerprint") or rec.get("fingerprint")
        if rec_fp != fp:
            continue
        if rtype == "checks_run" and rec.get("ledger_digest") != ledger_digest:
            continue
        for res in reversed(rec.get("results") or []):
            if res.get("cmd") == cmd:
                if res.get("exit") == 0:
                    return {
                        "cmd": cmd, "exit": 0, "seconds": 0.0,
                        "output_sha256": res.get("output_sha256", ""), "tail": "", "cached": True,
                    }
                return None
    return None


def run_gate(proj: Project, ledger: Dict[str, Any], phase: Dict[str, Any],
             tampered: bool = False) -> Tuple[bool, List[str], str, List[Dict[str, Any]]]:
    """Return (ok, failures, fingerprint, command_results). Cheap checks first."""
    failures: List[str] = []
    results: List[Dict[str, Any]] = []
    if tampered:
        failures.append("plan-ledger.json was modified outside ledger-cli.py; run "
                        f"`{core.cli_cmd()} restore-ledger` (or log an ADR) first.")
    for ac in live_criteria(phase):
        if not ac.get("passes"):
            failures.append(f"{ac['id']} has passes=false: {ac['description'][:120]}")
    try:
        fp = fingerprint(proj, phase.get("allowed_paths"))
    except Exception as exc:  # noqa: BLE001 - surfaced as a gate failure
        fp = "unavailable"
        failures.append(f"could not fingerprint the working tree: {exc}")
    if fp != "unavailable":
        problem = verdict_problem(proj, phase, fp)
        if problem:
            failures.append(problem)
    base = phase.get("base_commit")
    if proj.is_git and base:
        findings = gitops.tamper_scan(proj.root, base, phase.get("test_change_allowlist", []))
        failures += [f"test-tampering: {f}" for f in findings]
        if ledger.get("strict_scope_lock", True):
            outside = [p for p in gitops.changed_since(proj.root, base)
                       if not path_allowed(p, phase.get("allowed_paths", []))]
            if outside:
                failures.append(f"scope audit: files changed outside allowed_paths "
                                f"{phase.get('allowed_paths')}: {outside[:10]}")
    if failures:
        return False, failures, fp, results

    commands: List[Tuple[str, str]] = []
    commands += [(f"{a['id']} verify_cmd", a["verify_cmd"]) for a in live_criteria(phase)
                 if a.get("verify_cmd")]
    commands += [(f"{phase['id']} composition check", c) for c in phase.get("composition_checks", [])]
    commands += [("baseline regression", c) for c in ledger.get("baseline_regression_commands", [])]
    commands += [(f"{i['id']} check_cmd", i["check_cmd"]) for i in live_invariants(ledger)
                 if i.get("check_cmd")]
    dig = core.ledger_digest(ledger)
    per_cmd = float(ledger.get("command_timeout_s", 900))
    deadline = time.monotonic() + TOTAL_BUDGET_S
    for label, cmd in commands:
        hit = cached_cmd_pass(proj, cmd, fp, dig)
        if hit is not None:
            hit["label"] = label
            results.append(hit)
            continue
        remaining = deadline - time.monotonic()
        if remaining <= 5:
            failures.append(f"gate time budget ({TOTAL_BUDGET_S}s) exhausted before `{cmd}`; run "
                            f"`{core.cli_cmd()} run-checks --phase {phase['id']} --gate` manually.")
            break
        res = run_cmd(cmd, proj.root, min(per_cmd, remaining))
        res["label"] = label
        results.append(res)
        if res["exit"] != 0:
            tail = res["tail"].strip().splitlines()[-8:]
            failures.append(f"{label} failed (exit {res['exit']}): `{cmd}`\n    " + "\n    ".join(tail))
    return not failures, failures, fp, results
