"""Spec/ledger validation, phase DAG helpers and ADR patch operations."""

from __future__ import annotations

import copy
import re
from typing import Any, Dict, List, Optional, Tuple

from .core import EngineError, now_iso

PLAN_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,80}$")
PHASE_RE = re.compile(r"^P\d+$")
AC_RE = re.compile(r"^(P\d+)-AC\d+$")
INV_RE = re.compile(r"^INV-\d+$")
STATUSES = ("pending", "in_progress", "awaiting_verification", "completed", "blocked")
TRIGGERS = ("human_decision", "emergent_requirement", "scope_change", "invariant_amendment")
DISPOSITIONS = ("ABSORB_INTO_CURRENT_PHASE", "DEFER_NEW_PHASE", "REJECT_OUT_OF_SCOPE")
DISCREPANCIES = ("NONE", "IMPLEMENTATION", "REASONING", "SCOPE", "REGRESSION")
TASK_TAG_RE = re.compile(r"^\s*\[(?P<plan>[A-Za-z0-9_-]+):(?P<phase>P\d+)\]")


# ---------------------------------------------------------------- validation

def _is_str(v: Any) -> bool:
    return isinstance(v, str) and v.strip() != ""


def validate_rel_path(p: Any) -> Optional[str]:
    if not _is_str(p):
        return "must be a non-empty string"
    if p.startswith("/") or p.startswith("~") or p.startswith("\\") or re.match(r"^[A-Za-z]:", p):
        return "must be relative to the project root"
    if ".." in p.replace("\\", "/").split("/"):
        return "must not contain '..'"
    return None


def validate_criterion(ac: Any, phase_id: str, where: str, errors: List[str]) -> None:
    if not isinstance(ac, dict):
        errors.append(f"{where}: must be an object")
        return
    m = AC_RE.match(str(ac.get("id", "")))
    if not m or m.group(1) != phase_id:
        errors.append(f"{where}.id: must look like {phase_id}-AC<n>")
    if not _is_str(ac.get("description")):
        errors.append(f"{where}.description: required non-empty string")
    vc = ac.get("verify_cmd")
    if vc is not None and not _is_str(vc):
        errors.append(f"{where}.verify_cmd: must be a non-empty string or null")


def validate_phase(ph: Any, i: int, errors: List[str]) -> None:
    where = f"phases[{i}]"
    if not isinstance(ph, dict):
        errors.append(f"{where}: must be an object")
        return
    pid = ph.get("id")
    if not isinstance(pid, str) or not PHASE_RE.match(pid):
        errors.append(f"{where}.id: must look like P<n>")
        pid = "P?"
    if not _is_str(ph.get("title")):
        errors.append(f"{where}.title: required")
    if not isinstance(ph.get("blocked_by", []), list):
        errors.append(f"{where}.blocked_by: must be a list")
    paths = ph.get("allowed_paths")
    if not isinstance(paths, list) or not paths:
        errors.append(f"{where}.allowed_paths: required non-empty list")
    else:
        for j, p in enumerate(paths):
            err = validate_rel_path(p)
            if err:
                errors.append(f"{where}.allowed_paths[{j}]: {err}")
    acs = ph.get("acceptance_criteria")
    if not isinstance(acs, list) or not acs:
        errors.append(f"{where}.acceptance_criteria: required non-empty list")
    else:
        for j, ac in enumerate(acs):
            validate_criterion(ac, pid, f"{where}.acceptance_criteria[{j}]", errors)
    cc = ph.get("composition_checks", [])
    if not isinstance(cc, list) or not all(_is_str(c) for c in cc):
        errors.append(f"{where}.composition_checks: must be a list of command strings")


def check_dag(phases: List[Dict[str, Any]]) -> List[str]:
    errors: List[str] = []
    ids = [p.get("id") for p in phases]
    seen = set()
    for pid in ids:
        if pid in seen:
            errors.append(f"duplicate phase id {pid}")
        seen.add(pid)
    for p in phases:
        for dep in p.get("blocked_by", []) or []:
            if dep not in seen:
                errors.append(f"{p.get('id')}.blocked_by references unknown phase {dep}")
            if dep == p.get("id"):
                errors.append(f"{p.get('id')} cannot block itself")
    if errors:
        return errors
    try:
        topo_order(phases)
    except EngineError as exc:
        errors.append(str(exc))
    return errors


def validate_spec(spec: Any) -> List[str]:
    errors: List[str] = []
    if not isinstance(spec, dict):
        return ["spec must be a JSON object"]
    if not isinstance(spec.get("plan_id"), str) or not PLAN_ID_RE.match(spec["plan_id"]):
        errors.append("plan_id: must match ^[A-Za-z0-9_-]{3,80}$ (CLAUDE_CODE_TASK_LIST_ID-safe)")
    if not _is_str(spec.get("title")):
        errors.append("title: required")
    if "strict_scope_lock" in spec and not isinstance(spec["strict_scope_lock"], bool):
        errors.append("strict_scope_lock: must be boolean")
    invs = spec.get("global_invariants", [])
    if not isinstance(invs, list):
        errors.append("global_invariants: must be a list")
    else:
        inv_ids = set()
        for i, inv in enumerate(invs):
            if not isinstance(inv, dict) or not INV_RE.match(str(inv.get("id", ""))):
                errors.append(f"global_invariants[{i}].id: must look like INV-<n>")
            elif inv["id"] in inv_ids:
                errors.append(f"duplicate invariant id {inv['id']}")
            else:
                inv_ids.add(inv["id"])
            if not isinstance(inv, dict) or not _is_str(inv.get("rule")):
                errors.append(f"global_invariants[{i}].rule: required verbatim text")
            elif inv.get("check_cmd") is not None and not _is_str(inv.get("check_cmd")):
                errors.append(f"global_invariants[{i}].check_cmd: string or null")
    base = spec.get("baseline_regression_commands", [])
    if not isinstance(base, list) or not all(_is_str(c) for c in base):
        errors.append("baseline_regression_commands: must be a list of command strings")
    phases = spec.get("phases")
    if not isinstance(phases, list) or not phases:
        errors.append("phases: required non-empty list")
        return errors
    for i, ph in enumerate(phases):
        validate_phase(ph, i, errors)
    ac_ids: Dict[str, int] = {}
    for ph in phases:
        if isinstance(ph, dict):
            for ac in ph.get("acceptance_criteria", []) or []:
                if isinstance(ac, dict) and ac.get("id"):
                    ac_ids[ac["id"]] = ac_ids.get(ac["id"], 0) + 1
    errors.extend(f"duplicate criterion id {k}" for k, n in ac_ids.items() if n > 1)
    if not errors:
        errors.extend(check_dag(phases))
    timeout = spec.get("command_timeout_s")
    if timeout is not None and (not isinstance(timeout, int) or timeout <= 0):
        errors.append("command_timeout_s: positive integer")
    return errors


# ---------------------------------------------------------------- construction

def new_criterion(ac: Dict[str, Any]) -> Dict[str, Any]:
    vc = ac.get("verify_cmd")
    return {
        "id": ac["id"],
        "description": ac["description"],
        "verify_cmd": vc,
        "passes": False,
        "manual": vc is None,
        "retired_by": None,
    }


def new_phase(ph: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": ph["id"],
        "task_id": None,
        "title": ph["title"],
        "status": "pending",
        "blocked_by": list(ph.get("blocked_by", []) or []),
        "allowed_paths": list(ph["allowed_paths"]),
        "acceptance_criteria": [new_criterion(ac) for ac in ph["acceptance_criteria"]],
        "composition_checks": list(ph.get("composition_checks", []) or []),
        "checkpoint_commit": None,
        "base_commit": None,
        "started_at": None,
        "completed_at": None,
        "test_change_allowlist": [],
    }


def build_ledger(
    spec: Dict[str, Any], project_root: str, *, init_prompt_seq: int = 0
) -> Dict[str, Any]:
    phases = [new_phase(p) for p in spec["phases"]]
    first = next((p["id"] for p in topo_order(phases) if not p["blocked_by"]), phases[0]["id"])
    return {
        "plan_id": spec["plan_id"],
        "project_root": project_root,
        "title": spec["title"],
        "created_at": now_iso(),
        "init_prompt_seq": int(init_prompt_seq),
        "active_phase_id": first,
        "strict_scope_lock": spec.get("strict_scope_lock", True),
        "checkpoint_policy": "auto_commit",
        "command_timeout_s": spec.get("command_timeout_s", 900),
        "global_invariants": [
            {"id": i["id"], "rule": i["rule"], "check_cmd": i.get("check_cmd"), "retired_by": None}
            for i in spec.get("global_invariants", [])
        ],
        "baseline_regression_commands": list(spec.get("baseline_regression_commands", [])),
        "local_settings_applied": {},
        "phases": phases,
    }


# ---------------------------------------------------------------- queries

def topo_order(phases: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_id = {p["id"]: p for p in phases}
    order: List[Dict[str, Any]] = []
    state: Dict[str, int] = {}

    def visit(pid: str, stack: Tuple[str, ...]) -> None:
        if state.get(pid) == 2:
            return
        if state.get(pid) == 1:
            raise EngineError("phase dependency cycle: " + " -> ".join(stack + (pid,)), site="pe.cli.visit_phase_dependency")
        state[pid] = 1
        for dep in by_id[pid].get("blocked_by", []) or []:
            if dep in by_id:
                visit(dep, stack + (pid,))
        state[pid] = 2
        order.append(by_id[pid])

    for p in phases:
        visit(p["id"], ())
    return order


def find_phase(ledger: Dict[str, Any], pid: Optional[str]) -> Optional[Dict[str, Any]]:
    for p in ledger.get("phases", []):
        if p.get("id") == pid:
            return p
    return None


def require_phase(ledger: Dict[str, Any], pid: str) -> Dict[str, Any]:
    ph = find_phase(ledger, pid)
    if ph is None:
        raise EngineError(f"unknown phase {pid}", site="pe.cli.require_phase_unknown")
    return ph


def active_phase(ledger: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    return find_phase(ledger, ledger.get("active_phase_id"))


def live_criteria(phase: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [a for a in phase.get("acceptance_criteria", []) if not a.get("retired_by")]


def unpassed(phase: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [a for a in live_criteria(phase) if not a.get("passes")]


def find_criterion(ledger: Dict[str, Any], ac_id: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    for ph in ledger.get("phases", []):
        for ac in ph.get("acceptance_criteria", []):
            if ac.get("id") == ac_id:
                return ph, ac
    raise EngineError(f"unknown criterion {ac_id}", site="pe.cli.find_criterion_unknown")


def live_invariants(ledger: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [i for i in ledger.get("global_invariants", []) if not i.get("retired_by")]


def deps_done(ledger: Dict[str, Any], phase: Dict[str, Any]) -> List[str]:
    """Return the IDs of unfinished prerequisites."""
    missing = []
    for dep in phase.get("blocked_by", []) or []:
        d = find_phase(ledger, dep)
        if d is None or d.get("status") != "completed":
            missing.append(dep)
    return missing


def next_ready_phase(ledger: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    remaining = [p for p in topo_order(ledger["phases"]) if p.get("status") != "completed"]
    for p in remaining:
        if not deps_done(ledger, p):
            return p
    return remaining[0] if remaining else None


def declared_commands(ledger: Optional[Dict[str, Any]]) -> List[str]:
    if not ledger:
        return []
    cmds: List[str] = list(ledger.get("baseline_regression_commands", []))
    cmds += [i["check_cmd"] for i in live_invariants(ledger) if i.get("check_cmd")]
    for ph in ledger.get("phases", []):
        cmds += [a["verify_cmd"] for a in live_criteria(ph) if a.get("verify_cmd")]
        cmds += list(ph.get("composition_checks", []))
    return [c for c in cmds if isinstance(c, str) and c.strip()]


# ---------------------------------------------------------------- ADR patch ops

CURRENT_PHASE_OPS = {
    "add_criterion", "amend_criterion", "expand_allowed_paths",
    "add_composition_check", "allow_test_changes",
}
ALLOWED_OPS = {
    "ABSORB_INTO_CURRENT_PHASE": CURRENT_PHASE_OPS | {"add_baseline_command"},
    "DEFER_NEW_PHASE": {"add_phase"},
    "REJECT_OUT_OF_SCOPE": set(),
}
INVARIANT_OPS = {"add_invariant", "amend_invariant", "retire_invariant"}
SCOPE_OPS = {"retire_criterion"}
WEAKENING_OPS = frozenset({
    "retire_criterion", "amend_criterion", "expand_allowed_paths",
    "retire_invariant", "amend_invariant", "allow_test_changes",
})
TIER1_USER_PROMPT_OPS = frozenset({
    "expand_allowed_paths", "amend_criterion", "allow_test_changes",
})


def _next_ac_id(phase: Dict[str, Any]) -> str:
    nums = [int(a["id"].rsplit("AC", 1)[1]) for a in phase["acceptance_criteria"]]
    return f"{phase['id']}-AC{max(nums, default=0) + 1}"


def apply_patch(
    ledger: Dict[str, Any], ops: List[Dict[str, Any]], trigger: str, disposition: str, adr_id: str
) -> Tuple[Dict[str, Any], List[str]]:
    """Validate and apply ADR patch ops to a copy of the ledger. Returns (new_ledger, changes)."""
    if trigger not in TRIGGERS:
        raise EngineError(f"trigger must be one of {TRIGGERS}", site="pe.cli.apply_patch_trigger")
    if disposition not in DISPOSITIONS:
        raise EngineError(f"disposition must be one of {DISPOSITIONS}", site="pe.cli.apply_patch_disposition")
    if not isinstance(ops, list):
        raise EngineError("patch must be a JSON list of operations", site="pe.cli.apply_patch_json_list")
    if disposition == "REJECT_OUT_OF_SCOPE" and ops:
        raise EngineError("REJECT_OUT_OF_SCOPE takes no patch operations", site="pe.cli.apply_patch_reject_takes")
    if disposition == "DEFER_NEW_PHASE" and not any(o.get("op") == "add_phase" for o in ops):
        raise EngineError("DEFER_NEW_PHASE requires an add_phase operation", site="pe.cli.apply_patch_defer_new")
    new = copy.deepcopy(ledger)
    active_id = new.get("active_phase_id")
    changes: List[str] = []
    for op in ops:
        name = op.get("op") if isinstance(op, dict) else None
        if name in INVARIANT_OPS:
            if trigger != "invariant_amendment":
                raise EngineError(f"{name} requires --trigger invariant_amendment", site="pe.cli.apply_patch_requires_trigger_invariant")
        elif name in SCOPE_OPS:
            if trigger != "scope_change":
                raise EngineError(f"{name} requires --trigger scope_change", site="pe.cli.apply_patch_requires_trigger_change")
        elif name not in ALLOWED_OPS[disposition]:
            raise EngineError(f"op {name!r} is not allowed for {disposition}", site="pe.cli.apply_patch_op")
        if name in CURRENT_PHASE_OPS | SCOPE_OPS and op.get("phase") != active_id:
            raise EngineError(f"{name} may only target the active phase ({active_id})", site="pe.cli.apply_patch_target_active")
        changes.append(_apply_op(new, op, adr_id))
    return new, changes


def _apply_op(ledger: Dict[str, Any], op: Dict[str, Any], adr_id: str) -> str:
    name = op["op"]
    if name == "add_criterion":
        ph = require_phase(ledger, op["phase"])
        desc = op.get("description")
        if not _is_str(desc):
            raise EngineError("add_criterion.description required", site="pe.cli.apply_op_add_criterion")
        ac = new_criterion({"id": _next_ac_id(ph), "description": desc,
                            "verify_cmd": op.get("verify_cmd")})
        ac["added_by"] = adr_id
        ph["acceptance_criteria"].append(ac)
        if ph.get("status") == "awaiting_verification":
            ph["status"] = "in_progress"
        return f"{ph['id']}: +{ac['id']}"
    if name == "amend_criterion":
        ph, ac = find_criterion(ledger, op.get("id", ""))
        if ph["id"] != op.get("phase"):
            raise EngineError(f"{op.get('id')} is not in {op.get('phase')}", site="pe.cli.apply_op_criterion_not_in_phase")
        if "description" in op:
            if not _is_str(op["description"]):
                raise EngineError("amend_criterion.description must be non-empty", site="pe.cli.apply_op_amend_criterion")
            ac["description"] = op["description"]
        if "verify_cmd" in op:
            ac["verify_cmd"] = op["verify_cmd"]
            ac["manual"] = op["verify_cmd"] is None
        ac["passes"] = False
        ac["amended_by"] = adr_id
        return f"{ac['id']}: amended (passes reset)"
    if name == "retire_criterion":
        ph, ac = find_criterion(ledger, op.get("id", ""))
        ac["retired_by"] = adr_id
        return f"{ac['id']}: retired"
    if name == "expand_allowed_paths":
        ph = require_phase(ledger, op["phase"])
        added = []
        for p in op.get("paths", []):
            err = validate_rel_path(p)
            if err:
                raise EngineError(f"expand_allowed_paths {p!r}: {err}", site="pe.cli.apply_op_expand")
            if p not in ph["allowed_paths"]:
                ph["allowed_paths"].append(p)
                added.append(p)
        return f"{ph['id']}: allowed_paths +{added}"
    if name == "add_composition_check":
        ph = require_phase(ledger, op["phase"])
        if not _is_str(op.get("cmd")):
            raise EngineError("add_composition_check.cmd required", site="pe.cli.apply_op_add_composition")
        ph["composition_checks"].append(op["cmd"])
        return f"{ph['id']}: +composition check"
    if name == "allow_test_changes":
        ph = require_phase(ledger, op["phase"])
        for p in op.get("paths", []):
            err = validate_rel_path(p)
            if err:
                raise EngineError(f"allow_test_changes {p!r}: {err}", site="pe.cli.apply_op_allow_test")
            ph["test_change_allowlist"].append(p)
        return f"{ph['id']}: test changes allowed for {op.get('paths')}"
    if name == "add_baseline_command":
        if not _is_str(op.get("cmd")):
            raise EngineError("add_baseline_command.cmd required", site="pe.cli.apply_op_add_baseline")
        ledger["baseline_regression_commands"].append(op["cmd"])
        return "+baseline command"
    if name == "add_phase":
        spec = dict(op.get("phase") or {})
        existing = [int(p["id"][1:]) for p in ledger["phases"]]
        spec.setdefault("id", f"P{max(existing, default=0) + 1}")
        errors: List[str] = []
        validate_phase(spec, len(ledger["phases"]), errors)
        if find_phase(ledger, spec.get("id")):
            errors.append(f"phase {spec.get('id')} already exists")
        if errors:
            raise EngineError("add_phase: " + "; ".join(errors), site="pe.cli.apply_op_add_phase")
        ph = new_phase(spec)
        ph["added_by"] = adr_id
        ledger["phases"].append(ph)
        dag = check_dag(ledger["phases"])
        if dag:
            raise EngineError("add_phase: " + "; ".join(dag), site="pe.cli.apply_op_add_phase_2")
        return f"+{ph['id']} '{ph['title']}' blocked_by {ph['blocked_by']}"
    if name == "add_invariant":
        nums = [int(i["id"].split("-")[1]) for i in ledger["global_invariants"]]
        if not _is_str(op.get("rule")):
            raise EngineError("add_invariant.rule required (verbatim)", site="pe.cli.apply_op_add_invariant")
        inv = {"id": f"INV-{max(nums, default=0) + 1:02d}", "rule": op["rule"],
               "check_cmd": op.get("check_cmd"), "retired_by": None, "added_by": adr_id}
        ledger["global_invariants"].append(inv)
        return f"+{inv['id']}"
    if name in ("amend_invariant", "retire_invariant"):
        inv = next((i for i in ledger["global_invariants"] if i["id"] == op.get("id")), None)
        if inv is None:
            raise EngineError(f"unknown invariant {op.get('id')}", site="pe.cli.apply_op_unknown_invariant")
        if name == "retire_invariant":
            inv["retired_by"] = adr_id
            return f"{inv['id']}: retired"
        if "rule" in op:
            if not _is_str(op["rule"]):
                raise EngineError("amend_invariant.rule must be non-empty", site="pe.cli.apply_op_amend_invariant")
            inv["rule"] = op["rule"]
        if "check_cmd" in op:
            inv["check_cmd"] = op["check_cmd"]
        inv["amended_by"] = adr_id
        return f"{inv['id']}: amended"
    raise EngineError(f"unknown op {name!r}", site="pe.cli.apply_op_unknown")
