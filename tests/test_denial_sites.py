"""Denial-site inventory (DL-1, DL §4.1).

An AST scan of the eleven refusal files finds every refusal and asserts that each one
(a) passes a literal site ID, (b) whose ID is registered in core/recorder/denial-sites.json,
(c) is unique per call site, and (d) whose registry `template` matches the call's literal text
with interpolations replaced by `{name}`. A second check asserts that no registry ID is
unreferenced unless it is `retired`, and that the registry is closed and alias-consistent.

Refusal shapes scanned:

* `deny(site, message)` in the three verification guards;
* `_handle_block(..., message, site=...)` in verify_on_stop.py;
* `block(ctx, event, message, site=...)` in plan_engine/hooks.py;
* `EngineError(message, site=...)` in plan_engine/{cli,ledger,core}.py (and anywhere else);
* `Reason(site, text)` anywhere; every refusal a pinned reason function of plan_engine/guards.py
  or gate.py returns must be one, and so must every gate failure. The scan follows the returned
  value through conditional expressions, `or`/`and`, and local variables (`reason = "..."` then
  `return reason`): a string literal, a module string constant, an augmented `+=`, a call of an
  unpinned function or any other value that is not provably a Reason is a refusal without an ID;
* direct exits that print and return without a helper (`on_verifier_bash`, `verify_on_stop.main`,
  `pip_guard.main`): each `print(...)` there follows a `_note_denial(site)` statement.

When this test fails because a refusal was added, the message prints the registry entry to add.
"""

from __future__ import annotations

import ast
import json
import re
import unittest
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = REPO_ROOT / "core" / "recorder" / "denial-sites.json"

SITE_RE = re.compile(r"^(vf|pe|ph)\.[a-z][a-z0-9_]{0,23}\.[a-z][a-z0-9_]{0,47}$")

_PE = "plugins/plan-engine/hooks/plan_engine/"
_VF = "plugins/verification/hooks/"

# The unit table of DL §4.1: file -> "<plugin>.<unit>".
UNIT_FILES: dict[str, str] = {
    _VF + "guard_bash.py": "vf.gb",
    _VF + "guard_files.py": "vf.gf",
    _VF + "guard_blind_reviewer.py": "vf.br",
    _VF + "verify_on_stop.py": "vf.stop",
    "plugins/python-hooks/hooks/pip_guard.py": "ph.pip",
    _PE + "guards.py": "pe.guards",
    _PE + "hooks.py": "pe.hooks",
    _PE + "cli.py": "pe.cli",
    _PE + "ledger.py": "pe.cli",
    _PE + "core.py": "pe.cli",
    _PE + "gate.py": "pe.gate",
}

DENY_FILES = frozenset({_VF + "guard_bash.py", _VF + "guard_files.py", _VF + "guard_blind_reviewer.py"})

# Reason functions in guards.py and gate.py: every value they return is a refusal and must be
# `Reason(site, text)`, None, or the result of another pinned reason function (directly, through a
# local variable, or through a module dispatch table of pinned functions). Pinned: every function
# whose name ends in _reason/_check/_problem must be listed, and so must every function that
# returns a string literal at all, directly or through a local variable (unless it is in
# NON_REASON_FUNCS).
PINNED_REASON_FUNCS: dict[str, frozenset[str]] = {
    _PE + "guards.py": frozenset(
        {
            "protected_reason",
            "destroys_protected_reason",
            "brace_problem",
            "_check_bash_text",
            "_git_unknown_arg_problem",
            "_scope_violation",
            "_check_target_words",
            "_check_scope_paths",
            "_diff_scope_problem",
            "_tar_scope_problem",
            "_sed_scope_problem",
            "_perl_scope_problem",
            "_awk_scope_problem",
            "_patch_scope_problem",
            "_archive_download_scope_problem",
            "_unzip_scope_problem",
            "_sevenzip_scope_problem",
            "_cpio_scope_problem",
            "_curl_scope_problem",
            "_wget_scope_problem",
            "_bash_scope_problem",
            "_check_cli_authority",
            "_check_bash_toks",
            "_destructive_problem",
            "_unknown_command_problem",
            "_win_shell_payload_problem",
            "_opaque_win_shell_problem",
            "_nested_shell_problem",
            "_alias_problem",
            "_check_git_scope",
            "_check_git",
            "_check_git_split",
            "_fallback_bash",
            "_sort_policy",
            "_uniq_policy",
            "_tree_policy",
            "_rg_policy",
            "_file_policy",
            "_date_policy",
            "_find_policy",
            "_printf_policy",
            "_test_policy",
            "_env_policy",
            "_git_branch_policy",
            "_git_repo_problem",
            "git_config_program_problem",
            "_git_policy",
            "_sed_unexpected",
            "sed_allowlist_problem",
            "_sed_option_problem",
            "_sed_policy",
            "awk_program_problem",
            "_awk_policy",
            "temp_write_problem",
            "var_name_problem",
            "read_problem",
            "_for_problem",
            "literal_subscript_problem",
            "expansion_problem",
            "verifier_check",
            "_verifier_check",
            "_literal_words_problem",
            "_mkdir_policy",
        }
    ),
    _PE + "gate.py": frozenset({"verdict_problem"}),
}

# Functions that return a (reason, value) tuple: name -> index of the reason element.
PINNED_TUPLE_REASON_FUNCS: dict[str, dict[str, int]] = {
    _PE + "guards.py": {
        "_check_substitutions": 0,
        "_checked_readings": 0,
        "_sed_part": 1,
        "_sed_address": 1,
        "mkdir_operands": 0,
    },
    _PE + "gate.py": {},
}

# Functions in those files that return string or tuple literals that are not refusals.
NON_REASON_FUNCS: dict[str, frozenset[str]] = {
    _PE + "guards.py": frozenset(
        {"_realpath_glob_prefix", "sanctioned", "git_program_entry", "_parse_transition_args"}
    ),
    _PE + "gate.py": frozenset({"_check_fast_hash", "run_gate"}),
}

# Functions whose `failures.append(...)` / `failures += [...]` literals are gate refusals.
PINNED_FAILURE_FUNCS: dict[str, frozenset[str]] = {_PE + "gate.py": frozenset({"run_gate"})}

# Direct exits: each `print(...)` statement in these functions is a refusal and must directly
# follow a `_note_denial("<site>")` statement.
PINNED_DIRECT_EXIT_FUNCS: dict[str, frozenset[str]] = {
    _PE + "hooks.py": frozenset({"on_verifier_bash"}),
    _VF + "verify_on_stop.py": frozenset({"main"}),
    "plugins/python-hooks/hooks/pip_guard.py": frozenset({"main"}),
}

SITE_FIELDS = frozenset(
    {
        "template",
        "params",
        "parse_path",
        "protected",
        "integrity",
        "recovery",
        "roundtrip",
        "introduced",
        "retired",
    }
)
PARSE_PATHS = frozenset({"shlex", "regex_fallback", "opaque_shell", "pe_lexer", "none"})
ROUNDTRIP = frozenset({"exact", "exemplar", "fixture", "not_reproducible"})
RECOVERY = frozenset(
    {
        "restore_ledger",
        "ack_reanchor",
        "reseal_plan",
        "status",
        "deactivate_abandon",
        "harden_rotate_key",
        "plan_triage",
        "transition_phase",
    }
)
_PID = r"[a-z][a-z0-9_]*"
PARAM_CLASS_RE = re.compile(
    r"^<(REL_IN_SCOPE|REL_OUT_OF_SCOPE|REL_PATH|REL_PROTECTED:" + _PID + r"|ABS_IN_REPO|ABS_OUTSIDE_REPO"
    r"|HOME_PATH|HOME_PROTECTED:" + _PID + r"|TMP_PATH|PLAN_STATE|VERIFY_STATE|PLUGIN_ROOT|GLOB|VAR"
    r"|SUBST|URL|NUM|STR|OPAQUE)>$"
)
VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")
PLACEHOLDER_RE = re.compile(r"(?<!\{)\{([a-z][a-z0-9_]*)\}(?!\})")


# ---------------------------------------------------------------- template derivation


def _escape(text: str) -> str:
    return text.replace("{", "{{").replace("}", "}}")


def _param_name(expr: ast.AST) -> str:
    raw = "value"
    if isinstance(expr, ast.Name):
        raw = expr.id
    elif isinstance(expr, ast.Attribute):
        raw = expr.attr
    elif isinstance(expr, ast.Subscript):
        sl = expr.slice
        if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
            raw = sl.value
        else:
            return _param_name(expr.value)
    elif isinstance(expr, ast.Call):
        func = expr.func
        if (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and expr.args
            and isinstance(expr.args[0], ast.Constant)
            and isinstance(expr.args[0].value, str)
        ):
            raw = expr.args[0].value
        else:
            return _param_name(func)
    name = re.sub(r"[^a-z0-9_]", "_", raw.lower()).strip("_") or "value"
    if not name[0].isalpha():
        name = "v_" + name
    return name


def template_of(expr: ast.AST | None, consts: dict[str, str]) -> str:
    """The message with each interpolation replaced by `{name}` (literal braces doubled)."""
    if expr is None:
        return ""
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return _escape(expr.value)
    if isinstance(expr, ast.JoinedStr):
        out = []
        for part in expr.values:
            if isinstance(part, ast.Constant) and isinstance(part.value, str):
                out.append(_escape(part.value))
            elif (
                isinstance(part, ast.FormattedValue)
                and isinstance(part.value, ast.Name)
                and part.value.id in consts
                and part.conversion == -1
                and part.format_spec is None
            ):
                out.append(_escape(consts[part.value.id]))
            elif isinstance(part, ast.FormattedValue):
                out.append("{" + _param_name(part.value) + "}")
        return "".join(out)
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return template_of(expr.left, consts) + template_of(expr.right, consts)
    if isinstance(expr, ast.Name) and expr.id in consts:
        return _escape(consts[expr.id])
    if (
        isinstance(expr, ast.Call)
        and isinstance(expr.func, ast.Attribute)
        and expr.func.attr == "format"
        and isinstance(expr.func.value, ast.Name)
        and expr.func.value.id in consts
    ):
        return consts[expr.func.value.id]  # a str.format template is already in template form
    if isinstance(expr, ast.Call) and _call_name(expr) == "Reason" and len(expr.args) == 2:
        return template_of(expr.args[1], consts)
    if (
        isinstance(expr, ast.Call)
        and _call_name(expr) == "dumps"
        and expr.args
        and isinstance(expr.args[0], ast.Dict)
    ):
        found = _dict_find(expr.args[0], "permissionDecisionReason")
        if found is not None:
            return template_of(found, consts)
    return "{" + _param_name(expr) + "}"


def _dict_find(node: ast.Dict, key: str) -> ast.AST | None:
    for k, v in zip(node.keys, node.values):
        if isinstance(k, ast.Constant) and k.value == key:
            return v
        if isinstance(v, ast.Dict):
            found = _dict_find(v, key)
            if found is not None:
                return found
    return None


def placeholders(template: str) -> list[str]:
    seen: list[str] = []
    for name in PLACEHOLDER_RE.findall(template.replace("{{", "\0").replace("}}", "\0")):
        if name not in seen:
            seen.append(name)
    return seen


def module_constants(tree: ast.Module) -> dict[str, str]:
    """Module-level NAME = <string literal or concatenation of known literals>."""
    consts: dict[str, str] = {}

    def lit(expr: ast.AST) -> str | None:
        if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
            return expr.value
        if isinstance(expr, ast.Name):
            return consts.get(expr.id)
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            left, right = lit(expr.left), lit(expr.right)
            return None if left is None or right is None else left + right
        return None

    for stmt in tree.body:
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            value = lit(stmt.value)
            if value is not None:
                consts[stmt.targets[0].id] = value
    return consts


# ---------------------------------------------------------------- scanner


@dataclass
class Site:
    path: str
    unit: str
    kind: str
    func: str
    node: ast.AST  # the refusal node (call, wrapped expression or print statement)
    site: str | None  # the literal site ID, or None when missing
    site_issue: str  # why the site is missing or not literal ("" when fine)
    message: ast.AST | None
    template: str = ""
    marker: ast.AST | None = None
    extra: dict = field(default_factory=dict)

    @property
    def where(self) -> str:
        return f"{self.path}:{getattr(self.node, 'lineno', '?')} ({self.func})"


def _call_name(call: ast.Call) -> str:
    func = call.func
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return ""


def _literal_site(expr: ast.AST | None) -> tuple[str | None, str]:
    if expr is None:
        return None, "no site ID"
    if isinstance(expr, ast.Constant) and isinstance(expr.value, str):
        return expr.value, ""
    return None, "site ID is not a string literal"


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    for kw in call.keywords:
        if kw.arg == name:
            return kw.value
    return None


def _arg(call: ast.Call, index: int, name: str) -> ast.AST | None:
    if len(call.args) > index and not isinstance(call.args[index], ast.Starred):
        return call.args[index]
    return _kw(call, name)


def _is_strlit(expr: ast.AST | None) -> bool:
    if isinstance(expr, ast.Constant):
        return isinstance(expr.value, str) and expr.value != ""
    if isinstance(expr, ast.JoinedStr):
        return True
    if isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
        return _is_strlit(expr.left) or _is_strlit(expr.right)
    return False


def _is_reason_call(expr: ast.AST | None) -> bool:
    return isinstance(expr, ast.Call) and _call_name(expr) == "Reason"


def _own_nodes(fn: ast.AST):
    """Nodes of fn's body, not descending into nested functions, lambdas or classes."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            continue
        yield node
        stack.extend(ast.iter_child_nodes(node))


def _functions(tree: ast.AST):
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


def _enclosing(tree: ast.Module) -> dict[int, str]:
    owner: dict[int, str] = {}
    for fn in _functions(tree):
        for node in _own_nodes(fn):
            owner[id(node)] = fn.name
    return owner


def _is_stderr_print(stmt: ast.AST) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Call)
        and isinstance(stmt.value.func, ast.Name)
        and stmt.value.func.id == "print"
    )


def _marker_site(stmt: ast.AST) -> ast.Call | None:
    if (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Call)
        and _call_name(stmt.value) == "_note_denial"
    ):
        return stmt.value
    return None


class _Unpacked:
    """Element `index` of a tuple unpacked from `value` (`a, b = f(...)`)."""

    def __init__(self, value: ast.AST, index: int) -> None:
        self.value = value
        self.index = index


def _bindings(fn: ast.AST) -> dict[str, list]:
    """Simple-name bindings in fn's own body: name -> bound values.

    A value is an expression, an `ast.AugAssign`, an `_Unpacked`, or None when it is opaque
    (a parameter, loop target, `with ... as`, `except ... as`).
    """
    out: dict[str, list] = {}

    def bind(target: ast.AST, value) -> None:
        if isinstance(target, ast.Name):
            out.setdefault(target.id, []).append(value)
        elif isinstance(target, (ast.Tuple, ast.List)):
            vals = None
            if isinstance(value, (ast.Tuple, ast.List)) and len(value.elts) == len(target.elts):
                vals = value.elts
            for i, elt in enumerate(target.elts):
                if vals is not None:
                    bind(elt, vals[i])
                else:
                    bind(elt, _Unpacked(value, i) if isinstance(value, ast.AST) else None)
        elif isinstance(target, ast.Starred):
            bind(target.value, None)

    args = fn.args
    for a in [*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg]:
        if a is not None:
            out.setdefault(a.arg, []).append(None)
    for node in _own_nodes(fn):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                bind(target, node.value)
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            bind(node.target, node.value)
        elif isinstance(node, ast.AugAssign):
            bind(node.target, node)
        elif isinstance(node, ast.NamedExpr):
            bind(node.target, node.value)
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            bind(node.target, None)
        elif isinstance(node, ast.withitem) and node.optional_vars is not None:
            bind(node.optional_vars, None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            out.setdefault(node.name, []).append(None)
    return out


@dataclass
class _ReasonScope:
    consts: dict[str, str]
    pinned: frozenset[str]
    tuples: dict[str, int]
    defined: frozenset[str]
    dispatch: frozenset[str]  # module dicts whose values are all pinned functions or None


def _dispatch_tables(tree: ast.Module, reason_funcs: set[str]) -> frozenset[str]:
    names = set()
    for stmt in tree.body:
        target, value = None, None
        if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target, value = stmt.targets[0], stmt.value
        elif isinstance(stmt, ast.AnnAssign):
            target, value = stmt.target, stmt.value
        if not (isinstance(target, ast.Name) and isinstance(value, ast.Dict) and value.values):
            continue
        if all(
            (isinstance(v, ast.Name) and v.id in reason_funcs)
            or (isinstance(v, ast.Constant) and v.value is None)
            for v in value.values
        ):
            names.add(target.id)
    return frozenset(names)


def _unsited(expr, binds: dict[str, list], scope: _ReasonScope, seen: frozenset[str]) -> list[tuple]:
    """Refusal values reachable from a returned expression that carry no site ID.

    Each item is (kind, node, message, issue); kind is "literal" (a string literal, module string
    constant or augmented `+=`) or "unwrapped" (any other value not provably a Reason).
    """
    if expr is None:
        return []
    if isinstance(expr, _Unpacked):
        # `reason, x = f(...)`: fine when f is a pinned tuple function and this is its reason
        # element; an element of any other call of a function in this file must be one.
        call = expr.value
        if (
            isinstance(call, ast.Call)
            and isinstance(call.func, ast.Name)
            and call.func.id in scope.defined
            and scope.tuples.get(call.func.id) != expr.index
        ):
            issue = (
                f"returns element {expr.index} of {call.func.id}(...), which is not pinned in "
                "PINNED_TUPLE_REASON_FUNCS with that index"
            )
            return [("unwrapped", call, call, issue)]
        return []  # other unpacked values are opaque, like parameters
    if isinstance(expr, ast.AugAssign):
        if isinstance(expr.op, ast.Add) and (
            _is_strlit(expr.value) or (isinstance(expr.value, ast.Name) and expr.value.id in scope.consts)
        ):
            issue = "`+=` of text on a returned refusal drops its site; return Reason(site, text)"
            return [("literal", expr, expr.value, issue)]
        return []
    if isinstance(expr, ast.Constant):
        if isinstance(expr.value, str) and expr.value != "":
            return [("literal", expr, expr, "string literal is not Reason(site, text)")]
        return []
    if _is_reason_call(expr):
        return []
    if _is_strlit(expr):
        return [("literal", expr, expr, "string literal is not Reason(site, text)")]
    if isinstance(expr, ast.IfExp):
        return _unsited(expr.body, binds, scope, seen) + _unsited(expr.orelse, binds, scope, seen)
    if isinstance(expr, ast.BoolOp):
        return [item for v in expr.values for item in _unsited(v, binds, scope, seen)]
    if isinstance(expr, ast.Name):
        if expr.id in binds:
            if expr.id in seen:
                return []
            inner = seen | {expr.id}
            return [item for v in binds[expr.id] for item in _unsited(v, binds, scope, inner)]
        if expr.id in scope.consts:
            return [("literal", expr, expr, f"module string constant {expr.id} is not Reason(site, text)")]
        return []
    if (
        isinstance(expr, ast.Subscript)
        and isinstance(expr.value, ast.Call)
        and isinstance(expr.value.func, ast.Name)
        and isinstance(expr.slice, ast.Constant)
        and scope.tuples.get(expr.value.func.id) == expr.slice.value
    ):
        return []  # f(...)[i] of a pinned tuple function's reason element
    if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Name):
        name = expr.func.id
        if name in scope.pinned or name in scope.tuples:
            return []
        bound = binds.get(name)
        if bound and all(
            isinstance(v, ast.Subscript) and isinstance(v.value, ast.Name) and v.value.id in scope.dispatch
            for v in bound
        ):
            return []
        if name in scope.defined:
            issue = (
                f"returns {name}(...), which is not a pinned reason function: pin it "
                "or wrap the value in Reason(site, text)"
            )
            return [("unwrapped", expr, expr, issue)]
    text = ast.unparse(expr)
    return [("unwrapped", expr, expr, f"returns `{text[:60]}` without a site: wrap it in Reason(site, text)")]


def scan_file(rel: str) -> tuple[list[Site], list[str]]:
    """All refusal sites in one unit file, and structural problems (unclassified functions)."""
    path = REPO_ROOT / rel
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=rel)
    unit = UNIT_FILES[rel]
    consts = module_constants(tree)
    owner = _enclosing(tree)
    sites: list[Site] = []
    problems: list[str] = []

    def add(
        kind: str,
        node: ast.AST,
        site_expr: ast.AST | None,
        message: ast.AST | None,
        marker: ast.AST | None = None,
        issue: str = "",
        **extra,
    ) -> None:
        site, missing = _literal_site(site_expr)
        issue = (issue or missing) if site is None else missing
        sites.append(
            Site(
                rel,
                unit,
                kind,
                owner.get(id(node), "<module>"),
                node,
                site,
                issue,
                message,
                template_of(message, consts),
                marker,
                extra,
            )
        )

    # Calls: deny, _handle_block, block, EngineError, Reason.
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node)
        if rel in DENY_FILES and isinstance(node.func, ast.Name) and name == "deny":
            if len(node.args) == 2:
                add("deny", node, node.args[0], node.args[1])
            else:
                add("deny", node, None, node.args[-1] if node.args else None)
        elif (
            rel.endswith("verify_on_stop.py") and isinstance(node.func, ast.Name) and name == "_handle_block"
        ):
            add("handle_block", node, _kw(node, "site"), _arg(node, 6, "message"))
        elif rel.endswith("plan_engine/hooks.py") and isinstance(node.func, ast.Name) and name == "block":
            add("block", node, _kw(node, "site"), _arg(node, 2, "message"))
        elif name == "EngineError":
            add("engine_error", node, _kw(node, "site"), _arg(node, 0, "message"))
        elif name == "Reason":
            if len(node.args) == 2 and not node.keywords:
                add("reason", node, node.args[0], node.args[1])
            else:
                add("reason", node, None, node.args[-1] if node.args else None)

    # Reason functions: returned values that are not provably a Reason are refusals without an ID.
    pinned = PINNED_REASON_FUNCS.get(rel)
    tuples = PINNED_TUPLE_REASON_FUNCS.get(rel, {})
    all_funcs = list(_functions(tree))
    defined = {fn.name for fn in all_funcs}
    scope = _ReasonScope(
        consts,
        frozenset(pinned or ()),
        dict(tuples),
        frozenset(defined),
        _dispatch_tables(tree, set(pinned or ()) | set(tuples)),
    )
    reported: set[int] = set()

    def add_unsited(items: list[tuple], stmt: ast.AST) -> None:
        for _kind, node, message, issue in items:
            if id(node) not in reported:
                reported.add(id(node))
                add("reason", node, None, message, issue=issue, return_stmt=stmt)

    if pinned is not None:
        non_reason = NON_REASON_FUNCS.get(rel, frozenset())
        for fn in all_funcs:
            classified = fn.name in pinned or fn.name in tuples or fn.name in non_reason
            if fn.name.endswith(("_reason", "_check", "_problem")) and fn.name not in pinned:
                problems.append(
                    f"{rel}: {fn.name} ends in _reason/_check/_problem but is not in PINNED_REASON_FUNCS"
                )
            binds = _bindings(fn)
            for node in _own_nodes(fn):
                if not isinstance(node, ast.Return) or node.value is None:
                    continue
                value = node.value
                if isinstance(value, ast.Tuple):
                    if fn.name in tuples:
                        idx = tuples[fn.name]
                        elt = value.elts[idx] if idx < len(value.elts) else None
                        if elt is not None:
                            add_unsited(_unsited(elt, binds, scope, frozenset()), node)
                    elif not classified and any(
                        _is_reason_call(e)
                        or any(kind == "literal" for kind, *_ in _unsited(e, binds, scope, frozenset()))
                        for e in value.elts
                    ):
                        problems.append(
                            f"{rel}:{node.lineno}: {fn.name} returns a tuple with a string "
                            "literal but is neither pinned nor in NON_REASON_FUNCS"
                        )
                    continue
                items = _unsited(value, binds, scope, frozenset())
                if fn.name in pinned:
                    add_unsited(items, node)
                elif not classified and (
                    _is_reason_call(value) or any(kind == "literal" for kind, *_ in items)
                ):
                    problems.append(
                        f"{rel}:{node.lineno}: {fn.name} returns a string literal (directly or "
                        "through a local variable) but is neither pinned as a reason function "
                        "nor in NON_REASON_FUNCS"
                    )
        for name in sorted((set(pinned) | set(tuples) | set(non_reason)) - defined):
            problems.append(f"{rel}: pinned function {name} no longer exists; update the pinned lists")

    # Gate failures.
    for fname in PINNED_FAILURE_FUNCS.get(rel, frozenset()):
        fns = [fn for fn in _functions(tree) if fn.name == fname]
        if not fns:
            problems.append(f"{rel}: pinned failure function {fname} no longer exists")
        for fn in fns:
            for node in _own_nodes(fn):
                elts: list[ast.AST] = []
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "append"
                    and isinstance(node.func.value, ast.Name)
                    and node.func.value.id == "failures"
                    and node.args
                ):
                    elts = [node.args[0]]
                elif (
                    isinstance(node, ast.AugAssign)
                    and isinstance(node.target, ast.Name)
                    and node.target.id == "failures"
                ):
                    val = node.value
                    if isinstance(val, ast.ListComp):
                        elts = [val.elt]
                    elif isinstance(val, ast.List):
                        elts = list(val.elts)
                binds = _bindings(fn)
                for elt in elts:
                    add_unsited(_unsited(elt, binds, scope, frozenset()), node)

    # Direct exits.
    for fname in PINNED_DIRECT_EXIT_FUNCS.get(rel, frozenset()):
        fns = [fn for fn in _functions(tree) if fn.name == fname]
        if not fns:
            problems.append(f"{rel}: pinned direct-exit function {fname} no longer exists")
        for fn in fns:
            for node in [fn, *_own_nodes(fn)]:
                for attr in ("body", "orelse", "finalbody"):
                    block_ = getattr(node, attr, None)
                    if not isinstance(block_, list):
                        continue
                    for i, stmt in enumerate(block_):
                        if not _is_stderr_print(stmt):
                            continue
                        marker = _marker_site(block_[i - 1]) if i > 0 else None
                        msg = stmt.value.args[0] if stmt.value.args else None
                        site_expr = marker.args[0] if marker is not None and marker.args else None
                        add("direct_exit", stmt, site_expr, msg, marker=marker)

    # `_note_denial` calls must each guard a print in a pinned function.
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and _call_name(node) == "_note_denial"
            and not any(s.marker is node for s in sites)
        ):
            problems.append(
                f"{rel}:{node.lineno}: _note_denial() must directly precede the print of "
                "a refusal in a pinned direct-exit function"
            )
    return sites, problems


def scan_all() -> tuple[list[Site], list[str]]:
    sites: list[Site] = []
    problems: list[str] = []
    for rel in UNIT_FILES:
        s, p = scan_file(rel)
        sites += s
        problems += p
    return sites, problems


def load_registry() -> dict:
    return json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))


def suggested_entry(s: Site) -> str:
    return json.dumps(
        {
            s.site or "<site-id>": {
                "template": s.template,
                "params": [{"name": n, "class": "<STR>"} for n in placeholders(s.template)],
            }
        },
        ensure_ascii=False,
    )


# ---------------------------------------------------------------- tests


class TestDenialSiteInventory(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sites, cls.problems = scan_all()
        cls.registry = load_registry()

    def test_inventory_is_complete_and_classified(self) -> None:
        self.assertEqual(self.problems, [], "\n".join(self.problems))
        self.assertGreater(len(self.sites), 0)
        for rel in UNIT_FILES:
            self.assertTrue(any(s.path == rel for s in self.sites), f"no refusal found in {rel}")

    def test_every_refusal_passes_a_literal_site_id(self) -> None:
        missing = [f"{s.where}: {s.kind}: {s.site_issue}" for s in self.sites if s.site is None]
        self.assertEqual(missing, [], "refusals without a literal site ID:\n" + "\n".join(missing))

    def test_site_ids_match_scheme_and_unit(self) -> None:
        bad = []
        for s in self.sites:
            if s.site is None:
                continue
            if not SITE_RE.match(s.site):
                bad.append(f"{s.where}: {s.site!r} does not match {SITE_RE.pattern}")
            elif not s.site.startswith(s.unit + "."):
                bad.append(f"{s.where}: {s.site!r} must start with {s.unit}.")
        self.assertEqual(bad, [], "\n".join(bad))

    def test_site_ids_are_unique_per_call_site(self) -> None:
        counts = Counter(s.site for s in self.sites if s.site is not None)
        dupes = [
            f"{sid}: " + ", ".join(s.where for s in self.sites if s.site == sid)
            for sid, n in sorted(counts.items())
            if n > 1
        ]
        self.assertEqual(dupes, [], "site IDs used at more than one call site:\n" + "\n".join(dupes))

    def test_every_site_is_registered_with_matching_template(self) -> None:
        reg = self.registry.get("sites", {})
        unregistered, mismatched = [], []
        for s in self.sites:
            if s.site is None:
                continue
            entry = reg.get(s.site)
            if entry is None:
                unregistered.append(f"{s.where}: add {suggested_entry(s)}")
            elif entry.get("template") != s.template:
                mismatched.append(
                    f"{s.where}: {s.site}: registry template {entry.get('template')!r} "
                    f"!= call text {s.template!r}"
                )
        self.assertEqual(unregistered, [], "unregistered site IDs:\n" + "\n".join(unregistered))
        self.assertEqual(mismatched, [], "template mismatches:\n" + "\n".join(mismatched))

    def test_no_unreferenced_unretired_registry_id(self) -> None:
        used = {s.site for s in self.sites}
        stale = sorted(
            sid
            for sid, e in self.registry.get("sites", {}).items()
            if sid not in used and not e.get("retired")
        )
        self.assertEqual(stale, [], "registry IDs no call site uses (mark them retired): " + ", ".join(stale))

    def test_retired_ids_are_not_used(self) -> None:
        reg = self.registry.get("sites", {})
        used = sorted(
            {s.site for s in self.sites if s.site is not None and reg.get(s.site, {}).get("retired")}
        )
        self.assertEqual(used, [], "retired IDs must never be reused: " + ", ".join(used))


class TestDenialSiteRegistry(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.registry = load_registry()

    def test_registry_is_closed(self) -> None:
        reg = self.registry
        self.assertEqual(set(reg), {"schema", "sites", "aliases"})
        self.assertEqual(reg["schema"], 1)
        self.assertIsInstance(reg["sites"], dict)
        self.assertTrue(reg["sites"], "empty registry")
        problems = []
        for sid, e in reg["sites"].items():
            where = f"sites[{sid!r}]"
            if not SITE_RE.match(sid):
                problems.append(f"{where}: ID does not match the scheme")
            if not isinstance(e, dict) or set(e) != SITE_FIELDS:
                problems.append(f"{where}: fields must be exactly {sorted(SITE_FIELDS)}")
                continue
            if not isinstance(e["template"], str):
                problems.append(f"{where}: template must be a string")
                continue
            params = e["params"]
            if not isinstance(params, list) or not all(
                isinstance(p, dict)
                and set(p) == {"name", "class"}
                and isinstance(p["name"], str)
                and isinstance(p["class"], str)
                and PARAM_CLASS_RE.match(p["class"])
                for p in params
            ):
                problems.append(
                    f"{where}: params must be a list of {{name, class}} with a class from DL §4.3"
                )
            elif [p["name"] for p in params] != placeholders(e["template"]):
                problems.append(
                    f"{where}: params {[p['name'] for p in params]} != template placeholders "
                    f"{placeholders(e['template'])}"
                )
            pp = e["parse_path"]
            if not isinstance(pp, list) or not pp or not set(pp) <= PARSE_PATHS or len(set(pp)) != len(pp):
                problems.append(f"{where}: parse_path must be a non-empty list from {sorted(PARSE_PATHS)}")
            for flag in ("protected", "integrity"):
                if not isinstance(e[flag], bool):
                    problems.append(f"{where}: {flag} must be a boolean")
            if e["recovery"] is not None and e["recovery"] not in RECOVERY:
                problems.append(f"{where}: recovery must be null or one of {sorted(RECOVERY)}")
            if e["roundtrip"] not in ROUNDTRIP:
                problems.append(f"{where}: roundtrip must be one of {sorted(ROUNDTRIP)}")
            if not isinstance(e["introduced"], str) or not VERSION_RE.match(e["introduced"]):
                problems.append(f"{where}: introduced must be a version string")
            if e["retired"] is not None and not (
                isinstance(e["retired"], str) and VERSION_RE.match(e["retired"])
            ):
                problems.append(f"{where}: retired must be null or a version string")
        self.assertEqual(problems, [], "\n".join(problems))

    def test_aliases_are_consistent(self) -> None:
        sites = self.registry["sites"]
        aliases = self.registry["aliases"]
        self.assertIsInstance(aliases, dict)
        problems = []
        for old, new in aliases.items():
            if old not in sites or not sites[old].get("retired"):
                problems.append(f"alias {old!r} must be a registered, retired site")
            if not isinstance(new, str) or new not in sites:
                problems.append(f"alias {old!r} -> {new!r}: target must be a registered site")
                continue
            seen, cur = {old}, new
            while cur in aliases:
                if cur in seen:
                    problems.append(f"alias cycle through {old!r}")
                    break
                seen.add(cur)
                cur = aliases[cur]
            else:
                if sites.get(cur, {}).get("retired"):
                    problems.append(f"alias {old!r} resolves to retired site {cur!r}")
        self.assertEqual(problems, [], "\n".join(problems))

    def test_registry_is_synced_into_every_plugin(self) -> None:
        src = REGISTRY_PATH.read_bytes()
        for plugin in ("verification", "plan-engine", "python-hooks"):
            dst = REPO_ROOT / "plugins" / plugin / "hooks" / "_shared" / "denial-sites.json"
            self.assertTrue(dst.is_file(), f"missing {dst} (run python3 scripts/sync-shared.py)")
            self.assertEqual(dst.read_bytes(), src, f"drift in {dst} (run python3 scripts/sync-shared.py)")


class TestSiteCarriers(unittest.TestCase):
    """The carriers keep every message byte-identical."""

    def test_reason_is_a_str_with_a_site(self) -> None:
        import copy
        import importlib
        import sys

        sys.path.insert(0, str(REPO_ROOT / "plugins" / "plan-engine" / "hooks"))
        try:
            core = importlib.import_module("plan_engine.core")
            guards = importlib.import_module("plan_engine.guards")
        finally:
            sys.path.pop(0)
        r = guards.Reason("pe.guards.example", "some refusal text.")
        self.assertIsInstance(r, str)
        self.assertEqual(r, "some refusal text.")
        self.assertEqual(str(r), "some refusal text.")
        self.assertEqual(f"x {r}", "x some refusal text.")
        self.assertEqual(r.site, "pe.guards.example")
        self.assertIs(guards.Reason, core.Reason)
        for clone in (copy.copy(r), copy.deepcopy(r)):
            self.assertEqual(clone, r)
            self.assertEqual(clone.site, r.site)
        err = core.EngineError("refused.", site="pe.cli.example")
        self.assertEqual(str(err), "refused.")
        self.assertEqual(err.args, ("refused.",))
        self.assertEqual(err.site, "pe.cli.example")
        self.assertIsNone(core.EngineError("plain").site)


if __name__ == "__main__":
    unittest.main()
