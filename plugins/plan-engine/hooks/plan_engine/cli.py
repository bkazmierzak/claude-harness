"""ledger-cli.py subcommands. All accept --cwd (default: current directory)."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from typing import Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

from . import ENGINE_VERSION, core, gate, gitops, render
from .core import EngineError, Lock, Project
from .ledger import (
    DISCREPANCIES, DISPOSITIONS, TIER1_USER_PROMPT_OPS, TRIGGERS, WEAKENING_OPS, apply_patch,
    build_ledger, deps_done, find_criterion, find_phase, live_criteria, live_invariants,
    next_ready_phase, require_phase, unpassed, validate_spec,
)

_LOCK_ERRORS = (OSError, EngineError)
_SUBPROCESS_ERRORS = (OSError, subprocess.SubprocessError)


def out(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False) if not isinstance(obj, str) else obj)


def _unticketed_error_msg(subcmd: str, reason: str = "") -> str:
    if reason:
        return reason[len("ledger-cli: "):] if reason.startswith("ledger-cli: ") else reason
    return (
        f"refused mutating '{subcmd}' on sealed plan without a Claude session hook ticket. "
        "Mutating ledger-cli.py commands must be run by Claude inside the session (never via '!' or Terminal) "
        "so PreToolUse/PostToolUse hooks can sign the ledger. "
        "If you need to re-sign an already-modified ledger from Terminal, run 'claude-harness reseal-plan'."
    )


def _require_cli_ticket(proj: Project, subcmd: str) -> str:
    """Enforce Layer A (host verify-state) + Layer B (sandbox .sealed mirror) ticket check.

    Returns Layer A status ('allow' or 'unreadable') so callers like cmd_restore know
    whether host verify-state/hmac.key is readable in this process.
    """
    hs = core.harness_state()
    status = "allow"
    if hs is not None:
        status, reason = hs.check_cli_mutation_ticket(core.home(), proj.state_dir, subcmd)
        if status == "allow":
            return status
        if status == "refuse":
            raise EngineError(_unticketed_error_msg(subcmd, reason), site="pe.cli.unticketed_refused")
    if os.path.lexists(proj.path(core.SEALED_MARKER)):
        if not core.has_live_pending_cli_ticket(proj, subcmd):
            raise EngineError(_unticketed_error_msg(subcmd), site="pe.cli.unticketed_sealed")
    return status


def _save_ledger_checked(proj: Project, ledger: Dict[str, Any], subcmd: str) -> None:
    """Low-level ticket backstop before calling core.save_ledger from CLI commands."""
    _require_cli_ticket(proj, subcmd)
    core.save_ledger(proj, ledger)


def _host_hmac_tampered(proj: Project, sec: Dict[str, Any]) -> bool:
    """True when host verify-state is readable and sealed, and the ledger HMAC fails verification."""
    if not (sec["sealed"] and sec["has_hmac_key"]):
        return False
    hs = core.harness_state()
    raw_bytes = core.read_ledger_bytes(proj)
    if hs is None or raw_bytes is None:
        return True
    try:
        return not bool(hs.verify_ledger_hmac(core.home(), proj.state_dir, raw_bytes, seal_if_missing=False))
    except OSError:
        return True


def load(args: argparse.Namespace, allow_tampered: bool = False) -> Tuple[Project, Dict[str, Any], bool]:
    proj = Project(args.cwd)
    ledger, tampered = core.load_ledger(proj)
    if ledger is None:
        if tampered:
            raise EngineError(f"plan-ledger.json and .ledger.last-good.json are both unreadable (corrupt) "
                              f"in {proj.state_dir}; restore from a backup or remove corrupt state and "
                              "re-run /plan-init", site="pe.cli.load_ledger_json_last")
        raise EngineError(f"no plan ledger for {proj.root} (state dir {proj.state_dir}); run /plan-init", site="pe.cli.load_no_ledger")
    if tampered and not allow_tampered:
        raise EngineError("plan-ledger.json was modified outside ledger-cli.py. "
                          f"{core.tamper_recovery_hint(proj)[1]}", site="pe.cli.load_ledger_json_modified")
    return proj, ledger, tampered


def fresh(proj: Project) -> Dict[str, Any]:
    """Reload the ledger under lock and refuse if it was tampered meanwhile."""
    ledger, tampered = core.load_ledger(proj)
    if ledger is None or tampered:
        raise EngineError("ledger missing or modified outside ledger-cli.py. "
                          f"{core.tamper_recovery_hint(proj)[1]}", site="pe.cli.fresh_ledger_missing")
    return ledger


def launch_hint(plan_id: str) -> Dict[str, Any]:
    return {
        "launch_command": f"CLAUDE_CODE_TASK_LIST_ID={plan_id} claude --settings '{{\"idleCompaction\":false}}'",
        "optional_settings_local_json": {"env": {"CLAUDE_CODE_TASK_LIST_ID": plan_id},
                                         "idleCompaction": False},
        "optional_note": ("Claude may not write .claude/settings.local.json (human-owned). If you "
                          "prefer it over the launch command, add the snippet yourself and run "
                          "`echo .claude/settings.local.json >> .git/info/exclude`."),
    }


# ---------------------------------------------------------------- read-only commands

def warn_shipped_state(proj: Project) -> None:
    """One stderr line when the repo carries its own .claude/plan-state (never loaded)."""
    if proj.shipped_state:
        print(f"plan-engine: ignored {proj.shipped_state}: plan state is read only from "
              f"{core.plan_home()}; a ledger inside a repo is repo content and is never loaded "
              "or executed.", file=sys.stderr)


def cmd_resolve_dir(args: argparse.Namespace) -> int:
    proj = Project(args.cwd)
    warn_shipped_state(proj)
    ledger, tampered = core.load_ledger(proj)
    out({
        "project_key": proj.key, "state_dir": proj.state_dir, "project_root": proj.root,
        "is_git": proj.is_git, "git_toplevel": core.git_toplevel(proj.cwd) if proj.is_git else None,
        "ignored_repo_state": proj.shipped_state, "plan_home": core.plan_home(),
        "plan_present": ledger is not None,
        "active_phase_id": ledger.get("active_phase_id") if ledger else None,
        "tampered": tampered,
    })
    return 0


def cmd_status(args: argparse.Namespace) -> int:
    warn_shipped_state(Project(args.cwd))
    proj, ledger, tampered = load(args, allow_tampered=True)
    sec = core.host_security_state(proj)
    if not tampered and _host_hmac_tampered(proj, sec):
        tampered = True
    for name in (core.PROGRESS_LOG, core.ADR_LOG, core.PROMPTS_LOG):
        bad = core.count_corrupt_jsonl(proj.path(name))
        if bad > 0:
            print(f"plan-engine: warning: {bad} corrupt/unparseable JSONL line(s) skipped in {name}",
                  file=sys.stderr)
    if core.reanchor_corrupt(proj):
        try:
            with Lock(proj.state_dir):
                if core.reanchor_corrupt(proj):
                    core.set_reanchor(proj, ledger.get("active_phase_id"), "repaired corrupt .needs-reanchor")
                    print("plan-engine: warning: corrupt .needs-reanchor repaired with a fresh nonce; "
                          "read checkpoint and run ack-reanchor", file=sys.stderr)
        except _LOCK_ERRORS as exc:
            print(f"plan-engine: warning: could not repair corrupt .needs-reanchor ({exc})", file=sys.stderr)
    phase = find_phase(ledger, ledger.get("active_phase_id"))
    fp = None
    if phase and phase.get("status") == "awaiting_verification":
        try:
            fp = gate.fingerprint(proj, phase.get("allowed_paths"))
        except Exception:  # noqa: BLE001
            fp = None
    if ledger.get("active_phase_id") and not tampered and not os.path.exists(proj.registry_file):
        try:
            core.register(proj)  # e.g. the registry entry was removed
        except OSError as exc:
            print(f"plan-engine: warning: could not refresh registry ({exc})", file=sys.stderr)
    sandbox_unverifiable = (not tampered) and bool(sec["hardened"]) and (not sec["has_hmac_key"])
    preserved_cp: Optional[str] = None
    if sandbox_unverifiable:
        try:
            with open(proj.path(core.CHECKPOINT), encoding="utf-8", errors="replace") as fh:
                existing_cp = fh.read()
            if "!! LEDGER TAMPER DETECTED" in existing_cp:
                preserved_cp = existing_cp
        except OSError:
            preserved_cp = None
    if preserved_cp is not None:
        text = preserved_cp
    else:
        try:
            text = render.write_checkpoint(proj, ledger, tampered, fp)
        except OSError as exc:
            print(f"plan-engine: warning: could not write checkpoint ({exc})", file=sys.stderr)
            text = render.checkpoint(proj, ledger, tampered, fp)
    if args.json:
        payload: Dict[str, Any] = {
            "plan_id": ledger["plan_id"], "active_phase_id": ledger.get("active_phase_id"),
            "tampered": tampered, "needs_reanchor": core.reanchor_state(proj) is not None,
            "hardened": sec["hardened"],
            "hardening_state": sec["status"],
            "needs_reseal": sec["needs_reseal"],
            "state_dir": proj.state_dir, "ignored_repo_state": proj.shipped_state,
            "phases": [{"id": p["id"], "status": p["status"], "task_id": p.get("task_id"),
                        "unpassed": [a["id"] for a in unpassed(p)],
                        "checkpoint_commit": p.get("checkpoint_commit")} for p in ledger["phases"]],
        }
        if sandbox_unverifiable:
            payload["hmac_status"] = "sandbox_unverifiable"
        out(payload)
    else:
        print(text)
    return 0


def cmd_detect_baseline(args: argparse.Namespace) -> int:
    root = Project(args.cwd).root
    has = lambda *names: any(os.path.exists(os.path.join(root, n)) for n in names)  # noqa: E731
    found: List[str] = []
    pkg = core.read_json(os.path.join(root, "package.json"), {}) or {}
    test_script = (pkg.get("scripts") or {}).get("test", "") if isinstance(pkg, dict) else ""
    if test_script and "no test specified" not in test_script:
        runner = ("pnpm" if has("pnpm-lock.yaml") else "yarn" if has("yarn.lock")
                  else "bun" if has("bun.lockb", "bun.lock") else "npm")
        found.append(f"{runner} test")
    pyproject_has_pytest = False
    if has("pyproject.toml"):
        with open(os.path.join(root, "pyproject.toml"), encoding="utf-8", errors="replace") as fh:
            pyproject_has_pytest = "pytest" in fh.read()
    has_pytest_layout = (
        (has("pytest.ini", "conftest.py", "tox.ini") or pyproject_has_pytest or has("tests"))
        and has("pyproject.toml", "setup.py", "setup.cfg", "pytest.ini", "requirements.txt")
    )
    hp = core.harness_platform()
    if sys.platform == "win32":
        py_bins: List[str] = []
        cmd_py = "python"
        for cand in ("python3", "python"):
            resolved = shutil.which(cand)
            if resolved and not (hp is not None and hp.is_windows_apps_stub(resolved)):
                if not py_bins:
                    cmd_py = cand
                py_bins.append(cand)
        if sys.executable and sys.executable not in py_bins:
            py_bins.append(sys.executable)
    else:
        py_bins = ["python3"] if sys.executable == "python3" else ["python3", sys.executable]
        cmd_py = "python3"
    if has_pytest_layout:
        has_pytest = False
        for py_bin in py_bins:
            try:
                probe = subprocess.run(
                    [py_bin, "-m", "pytest", "--version"],
                    cwd=root,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=3,
                    check=False,
                )
                has_pytest = probe.returncode == 0
                break
            except FileNotFoundError:
                continue
            except _SUBPROCESS_ERRORS:
                has_pytest = False
                break
        if has_pytest:
            found.append(f"{cmd_py} -m pytest -q")
        elif has("tests"):
            found.append(f"{cmd_py} -m unittest discover -s tests -q")
    elif has("tests"):
        found.append(f"{cmd_py} -m unittest discover -s tests -q")
    if has("Cargo.toml"):
        found.append("cargo test")
    if has("go.mod"):
        found.append("go test ./...")
    for mk in ("Makefile", "makefile", "GNUmakefile"):
        p = os.path.join(root, mk)
        if os.path.exists(p):
            with open(p, encoding="utf-8", errors="replace") as fh:
                if re.search(r"^test\s*:", fh.read(), re.M):
                    found.append("make test")
    for jf in ("justfile", "Justfile", ".justfile"):
        p = os.path.join(root, jf)
        if os.path.exists(p):
            with open(p, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            for recipe in ("check-fast", "check", "test"):
                if re.search(rf"^{re.escape(recipe)}\b[^\n]*:", text, re.M):
                    found.append(f"just {recipe}")
                    break
    if has("pom.xml"):
        found.append("mvn -q test")
    if has("gradlew"):
        found.append("./gradlew test")
    if any(n.endswith((".sln", ".csproj")) for n in os.listdir(root)):
        found.append("dotnet test")
    if has("Package.swift"):
        found.append("swift test")
    if has("Gemfile") and has("spec"):
        found.append("bundle exec rspec")
    if has("mix.exs"):
        found.append("mix test")
    out({"project_root": root, "candidates": found,
         "note": "Run each candidate once; keep only commands that are green and deterministic."})
    return 0


# ---------------------------------------------------------------- init / deactivate

def _max_prompt_seq(proj: Project) -> int:
    try:
        with open(proj.path(core.PROMPTS_LOG), "rb") as fh:
            content = fh.read()
    except OSError:
        return 0
    return max(0, core.next_prompt_seq(content) - 1)


def cmd_init(args: argparse.Namespace) -> int:
    if args.spec == "-":
        raw = sys.stdin.read()
    else:
        with open(args.spec, encoding="utf-8") as fh:
            raw = fh.read()
    try:
        spec = json.loads(raw)
    except ValueError as exc:
        raise EngineError(f"spec is not valid JSON: {exc}", site="pe.cli.init_spec_valid")
    errors = validate_spec(spec)
    if errors:
        print("Spec validation failed:\n- " + "\n- ".join(errors), file=sys.stderr)
        return 1
    proj = Project(args.cwd)
    if proj.is_git:
        top = core.git_toplevel(proj.cwd)
        hp = core.harness_platform()
        mismatch = (
            hp.path_key_str(top) != hp.path_key_str(proj.root)
            if (top and hp is not None)
            else bool(top and top != proj.root)
        )
        if top and mismatch:
            raise EngineError(f"walk-up root {proj.root} != git toplevel {top}; run from the repo root", site="pe.cli.init_walk_root")
    existing, _ = core.load_ledger(proj)
    if existing is not None:
        raise EngineError(f"a plan ({existing.get('plan_id')}) already exists for {proj.root}; "
                          "run `deactivate` first", site="pe.cli.init_already_exists")
    _require_cli_ticket(proj, "init")
    red = []
    for cmd in spec.get("baseline_regression_commands", []):
        res = gate.run_cmd(cmd, proj.root, float(spec.get("command_timeout_s", 900)))
        if res["exit"] != 0:
            red.append({"cmd": cmd, "exit": res["exit"], "tail": res["tail"][-600:]})
    if red:
        print("Baseline regression commands must be green before a plan starts:", file=sys.stderr)
        for r in red:
            print(f"- `{r['cmd']}` exit {r['exit']}\n{r['tail']}", file=sys.stderr)
        return 1
    ledger = build_ledger(spec, proj.root, init_prompt_seq=_max_prompt_seq(proj))
    summary = {
        "plan_id": ledger["plan_id"], "project_root": proj.root, "state_dir": proj.state_dir,
        "phases": [f"{p['id']} {p['title']} (blocked_by {p['blocked_by']})" for p in ledger["phases"]],
        "first_active_phase": ledger["active_phase_id"],
    }
    summary.update(launch_hint(ledger["plan_id"]))
    if args.dry_run:
        summary["dry_run"] = "OK — spec valid, baseline green. Re-run without --dry-run to activate."
        out(summary)
        return 0
    with Lock(proj.state_dir):
        _save_ledger_checked(proj, ledger, "init")
        core.atomic_write_json(proj.path(core.META), {
            "canonical_root": proj.root, "project_key": proj.key, "created_at": core.now_iso(),
            "is_git": proj.is_git, "engine_version": ENGINE_VERSION,
        })
        for name in (core.ADR_LOG, core.PROGRESS_LOG, core.PROMPTS_LOG):
            with open(proj.path(name), "a", encoding="utf-8"):
                pass
        core.log(proj, "init", plan_id=ledger["plan_id"], phases=[p["id"] for p in ledger["phases"]])
        core.register(proj)
    render.write_checkpoint(proj, ledger)
    summary["next"] = render.next_step(proj, ledger, False, None)
    out(summary)
    return 0


def _abandon_auth(proj: Project, args: argparse.Namespace) -> str:
    if getattr(args, "prompt", None):
        entry = _prompt_entry(proj, args.prompt)
        if entry.get("source") != "ask_user_question" or not core.prompt_user_text(entry).strip():
            raise EngineError(
                f"prompt seq {entry.get('seq')} is {entry.get('source')!r}, not a non-empty "
                "ask_user_question answer; ask the user with AskUserQuestion before --abandon", site="pe.cli.abandon_auth_prompt_seq"
            )
        return f"prompts.jsonl#seq={entry.get('seq')} (ask_user_question)"
    if getattr(args, "adr", None):
        rec = next((a for a in core.adrs(proj) if a.get("id") == args.adr), None)
        if rec is None:
            raise EngineError(f"unknown ADR {args.adr!r} in decisions-adr.jsonl", site="pe.cli.abandon_auth_unknown_adr")
        if rec.get("verbatim_verified") is not True or "(ask_user_question" not in str(rec.get("source_ref") or ""):
            raise EngineError(
                f"{args.adr} is not backed by a verified AskUserQuestion answer "
                f"(source_ref={rec.get('source_ref')!r})", site="pe.cli.abandon_auth_backed_verified"
            )
        return str(rec["id"])
    raise EngineError(
        "--abandon requires human authorization via AskUserQuestion: pass "
        "--prompt latest|<seq> (citing an ask_user_question answer) or --adr <ADR-ID>", site="pe.cli.abandon_auth_requires_human"
    )


def cmd_deactivate(args: argparse.Namespace) -> int:
    proj = Project(args.cwd)
    _require_cli_ticket(proj, "deactivate")
    sec = core.host_security_state(proj)
    sealed = sec["sealed"] or os.path.lexists(proj.path(core.SEALED_MARKER))
    ledger, tampered = core.load_ledger(proj)
    corrupt = False
    incomplete: List[str] = []
    if ledger is None:
        if tampered or sealed or os.path.exists(proj.registry_file):
            corrupt = True
            plan_id = "corrupt"
        else:
            raise EngineError(f"no plan ledger for {proj.root} (state dir {proj.state_dir}); run /plan-init", site="pe.cli.deactivate_no_ledger")
    else:
        if _host_hmac_tampered(proj, sec):
            tampered = True
        raw_plan_id = ledger.get("plan_id")
        raw_phases = ledger.get("phases")
        if (
            not isinstance(raw_plan_id, str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", raw_plan_id)
            or not isinstance(raw_phases, list)
        ):
            corrupt = True
            plan_id = "corrupt"
        else:
            plan_id = raw_plan_id
            for p in raw_phases:
                if not isinstance(p, dict) or not isinstance(p.get("id"), str):
                    corrupt = True
                    incomplete = []
                    break
                if p.get("status") != "completed":
                    incomplete.append(p["id"])
    lock_msg = core.lockout_reason(proj)
    if (incomplete or tampered or corrupt or lock_msg) and not args.abandon:
        why = (
            lock_msg
            or ("plan ledger is corrupt or missing" if corrupt else None)
            or ("plan-ledger.json failed integrity/HMAC verification" if tampered else None)
            or f"phases {incomplete} are not completed"
        )
        raise EngineError(
            f"{why}; pass --abandon --reason '…' with --prompt latest|<seq> or --adr <ADR-ID> "
            "backed by AskUserQuestion to archive anyway", site="pe.cli.deactivate_pass_abandon"
        )
    auth_ref = None
    if args.abandon:
        if not args.reason or not args.reason.strip():
            raise EngineError("--abandon requires --reason", site="pe.cli.deactivate_abandon_requires")
        auth_ref = _abandon_auth(proj, args)
    stamp = core.now_iso().replace(":", "").replace("-", "")
    archive = os.path.join(proj.state_dir, "archive", f"{plan_id}-{stamp}")
    with Lock(proj.state_dir):
        core.log(proj, "deactivated", abandoned=bool(args.abandon), reason=args.reason,
                 authorization_ref=auth_ref, incomplete=incomplete, tampered=tampered,
                 corrupt=True if corrupt else None)
        os.makedirs(archive, exist_ok=True)
        for name in (core.LEDGER, core.ADR_LOG, core.PROGRESS_LOG, core.PROMPTS_LOG, core.CHECKPOINT,
                     core.LAST_GOOD, core.LAST_SEALED, core.DIGEST, core.META):
            src = proj.path(name)
            if os.path.lexists(src):
                shutil.move(src, os.path.join(archive, name))
        for name in (core.NEEDS_REANCHOR, core.GATE_RETRIES, core.ALLOW_DIRTY,
                     core.LAST_REMINDER_STATE, core.PENDING_CLI_TICKETS, core.SEALED_MARKER):
            core.remove(proj.path(name))
        core.unregister(proj)
    out({"archived_to": archive, "hooks": "standing down for this project",
         "relaunch": "Start future sessions with plain `claude` (no CLAUDE_CODE_TASK_LIST_ID).",
         "if_you_added_settings_local_json": "remove env.CLAUDE_CODE_TASK_LIST_ID and idleCompaction "
                                             "from .claude/settings.local.json yourself"})
    return 0


# ---------------------------------------------------------------- mutations

def _prompt_entry(proj: Project, ref: str) -> Dict[str, Any]:
    """`latest` = the latest user-authored record; a <seq> must name a user-authored record.
    Task notifications and subagent hand-backs are captured too, but are never user input."""
    entries = core.read_jsonl(proj.path(core.PROMPTS_LOG))
    if not entries:
        raise EngineError("no captured prompts yet (prompts.jsonl is empty)", site="pe.cli.prompt_entry_no_captured_prompts")
    if ref == "latest":
        latest = next((e for e in reversed(entries) if core.is_user_authored(e)), None)
        if latest is None:
            raise EngineError("no user-authored prompt captured yet (prompts.jsonl holds only task "
                              "notifications / subagent hand-backs)", site="pe.cli.prompt_entry_no_user")
        return latest
    matches = [e for e in entries if str(e.get("seq")) == ref]
    if not matches:
        raise EngineError(f"no captured prompt with seq {ref}", site="pe.cli.prompt_entry_no_captured_seq")
    user = [e for e in matches if core.is_user_authored(e)]
    if not user:
        kind = core.classify_prompt(matches[0].get("text") or "")[0] \
            if matches[0].get("source") == "user_prompt" else matches[0].get("source")
        raise EngineError(f"prompt seq {ref} is a {kind} record, not user-authored input; "
                          "quote the user's own prompt or answer instead", site="pe.cli.prompt_entry_seq_record")
    return user[-1]


_TRIVIAL_NOOP_CMDS = frozenset({"true", ":", "/bin/true", "/usr/bin/true", "echo", "printf"})
_FALSE_NOOP_CMDS = frozenset({"false", "/bin/false", "/usr/bin/false"})
_SHELL_CONT_OPS = frozenset({";", "&", "&&", "||", "|", "|&", "("})


def _is_bare_root_wildcard(raw: Any) -> bool:
    if not isinstance(raw, str):
        return True
    p = raw.strip()
    while p.startswith("./"):
        p = p[2:]
    p_noslash = p.rstrip("/")
    return p in ("", ".", "*", "**", "**/*", "/") or p_noslash in ("", ".", "*", "**", "**/*")


def _strip_trailing_semis(toks: Sequence[Any]) -> List[Any]:
    out = list(toks)
    while out and out[-1].punct and out[-1].value == ";":
        out.pop()
    return out


def _next_cmd_start(tok: Any, at_cmd_start: bool) -> bool:
    if tok.punct and tok.value in _SHELL_CONT_OPS:
        return True
    return (not tok.punct) and tok.value == "!" and at_cmd_start and set(tok.kinds) <= {"u"}


def _update_group_state(tok: Any, stack: List[str], at_cmd_start: bool) -> Optional[Tuple[bool, bool]]:
    """Advance paren/brace stack on tok; returns (consumed_group_delim, next_at_cmd_start) or None."""
    unquoted = (not tok.punct) and (set(tok.kinds) <= {"u"})
    if tok.punct and tok.value == "(":
        stack.append(")")
        return True, True
    if tok.punct and tok.value == ")":
        if not stack or stack[-1] != ")":
            return None
        stack.pop()
        return True, False
    if unquoted and tok.value == "{" and at_cmd_start:
        stack.append("}")
        return True, True
    if unquoted and tok.value == "}" and at_cmd_start and stack and stack[-1] == "}":
        stack.pop()
        return True, False
    return False, _next_cmd_start(tok, at_cmd_start)


def _normalize_shell_toks(toks: Sequence[Any]) -> List[Any]:
    """Drop redundant ';' tokens (emitted by guards.lex for newlines) directly after continuing tokens."""
    out: List[Any] = []
    after_cont = True
    for tok in toks:
        if tok.punct and tok.value == ";" and after_cont:
            continue
        out.append(tok)
        if tok.punct and tok.value in _SHELL_CONT_OPS:
            after_cont = True
        elif not tok.punct and tok.value == "{" and set(tok.kinds) <= {"u"} and after_cont:
            after_cont = True
        else:
            after_cont = False
    return _strip_trailing_semis(out)


def _split_top_level(
    toks: Sequence[Any], ops: FrozenSet[str]
) -> Optional[Tuple[List[List[Any]], List[str]]]:
    parts: List[List[Any]] = []
    found_ops: List[str] = []
    cur: List[Any] = []
    stack: List[str] = []
    at_cmd_start = True
    for tok in toks:
        state = _update_group_state(tok, stack, at_cmd_start)
        if state is None:
            return None
        handled, next_start = state
        if not handled and not stack and tok.punct and tok.value in ops:
            parts.append(cur)
            found_ops.append(tok.value)
            cur = []
            at_cmd_start = True
        else:
            cur.append(tok)
            at_cmd_start = next_start
    if stack:
        return None
    parts.append(cur)
    return parts, found_ops


def _find_group_end(toks: Sequence[Any]) -> Optional[int]:
    stack: List[str] = []
    at_cmd_start = True
    for idx, tok in enumerate(toks):
        state = _update_group_state(tok, stack, at_cmd_start)
        if state is None:
            return None
        _handled, at_cmd_start = state
        if not stack:
            return idx
    return None


def _is_trivial_verify_cmd(vc: Any, depth: int = 0) -> bool:
    if vc is None or not isinstance(vc, str) or not vc.strip():
        return True
    if depth >= 3:
        return True
    from . import guards

    lexed = guards.lex(vc, comments=True)
    if lexed is None:
        return True
    toks = _normalize_shell_toks(lexed.toks)
    if not toks:
        return True

    def _seg_is_trivial(seg: Any) -> bool:
        if not seg.argv:
            return True
        cmd0 = seg.argv[0]
        hp = core.harness_platform()
        b0 = hp.norm_cmd_name(cmd0) if hp is not None else os.path.basename(cmd0)
        if cmd0 in _TRIVIAL_NOOP_CMDS or b0 in ("true", ":", "echo", "printf"):
            return True
        if b0 == "exit" and (len(seg.argv) == 1 or seg.argv[1] == "0"):
            return True
        if b0 in ("sh", "bash", "zsh"):
            has_c = False
            j = 1
            while j < len(seg.argv):
                arg = seg.argv[j]
                if arg == "--":
                    j += 1
                    break
                if arg in ("-o", "+o", "--rcfile", "--init-file"):
                    j += 2
                    continue
                if not arg.startswith(("-", "+")) or arg in ("-", "+"):
                    break
                if arg == "-c" or (not arg.startswith("--") and "c" in arg[1:]):
                    has_c = True
                j += 1
            if has_c and j < len(seg.argv):
                return _is_trivial_verify_cmd(seg.argv[j], depth + 1)
        return False

    def _seg_always_nonzero(seg: Any) -> bool:
        if not seg.argv:
            return False
        cmd0 = seg.argv[0]
        hp = core.harness_platform()
        b0 = hp.norm_cmd_name(cmd0) if hp is not None else os.path.basename(cmd0)
        if cmd0 in _FALSE_NOOP_CMDS or b0 == "false":
            return True
        return b0 == "exit" and len(seg.argv) >= 2 and seg.argv[1] != "0"

    def _eval_stage(ts: Sequence[Any]) -> bool:
        if not ts:
            return True
        t0 = ts[0]
        if (t0.punct and t0.value == "(") or (not t0.punct and t0.value == "{" and set(t0.kinds) <= {"u"}):
            end = _find_group_end(ts)
            if end is None:
                return True
            tail_segs = guards.segments(ts[end + 1:])
            if any(s.argv or s.assignments for s in tail_segs):
                return True
            return _eval_list(_normalize_shell_toks(ts[1:end]))
        segs = guards.segments(ts)
        if not segs:
            return True
        return all(_seg_is_trivial(seg) for seg in segs)

    def _eval_pipeline(ts: Sequence[Any]) -> bool:
        negated = bool(ts and not ts[0].punct and ts[0].value == "!" and set(ts[0].kinds) <= {"u"})
        if negated:
            ts = ts[1:]
        if not ts:
            return True
        split = _split_top_level(ts, frozenset({"|", "|&"}))
        if split is None:
            return True
        stages, _ops = split
        if any(not st for st in stages):
            return True
        if negated:
            last = stages[-1]
            # Parenthesized/braced negation falls back conservatively; check simple false/exit N stages.
            segs = guards.segments(last)
            return bool(segs) and all(_seg_always_nonzero(seg) for seg in segs)
        return _eval_stage(stages[-1])

    def _eval_and_or(ts: Sequence[Any]) -> bool:
        split = _split_top_level(ts, frozenset({"&&", "||"}))
        if split is None:
            return True
        parts, ops = split
        if any(not p for p in parts):
            return True
        res = _eval_pipeline(parts[0])
        for op, part in zip(ops, parts[1:]):
            rhs = _eval_pipeline(part)
            res = (res and rhs) if op == "&&" else (res or rhs)
        return res

    def _eval_list(ts: Sequence[Any]) -> bool:
        clean = _strip_trailing_semis(ts)
        if not clean:
            return True
        if clean[-1].punct and clean[-1].value == "&":
            return True
        split = _split_top_level(clean, frozenset({";", "&"}))
        if split is None:
            return True
        parts, _ops = split
        non_empty = [p for p in parts if p]
        if not non_empty:
            return True
        return _eval_and_or(non_empty[-1])

    return _eval_list(toks)


def _tier1_rejection_reason(ops: List[Dict[str, Any]], weak: List[str]) -> Optional[str]:
    if not set(weak).issubset(TIER1_USER_PROMPT_OPS):
        disallowed = sorted(set(weak) - TIER1_USER_PROMPT_OPS)
        return f"tier-2 weakening ops {disallowed} always require AskUserQuestion"
    for op in ops:
        if not isinstance(op, dict):
            continue
        name = op.get("op")
        if name == "expand_allowed_paths":
            paths = op.get("paths")
            if not isinstance(paths, list) or any(_is_bare_root_wildcard(p) for p in paths):
                return "expand_allowed_paths with bare root wildcards requires AskUserQuestion"
        elif name == "amend_criterion" and "verify_cmd" in op:
            if _is_trivial_verify_cmd(op.get("verify_cmd")):
                return "amend_criterion with empty/trivial verify_cmd requires AskUserQuestion"
    return None


def cmd_log_adr(args: argparse.Namespace) -> int:
    _require_cli_ticket(Project(args.cwd), "log-adr")
    proj, ledger, _ = load(args)
    prompt_source: Optional[str] = None
    matched_entry: Optional[Dict[str, Any]] = None
    if args.prompt:
        entry = _prompt_entry(proj, args.prompt)
        matched_entry = entry
        prompt_source = entry.get("source")
        # user_prompt: only the user's own text (leading synthetic blocks stripped);
        # ask_user_question: question + answers, as captured.
        verbatim = (core.prompt_user_text(entry) if prompt_source == "user_prompt"
                    else entry["text"])
        verified = True
        source_ref = f"prompts.jsonl#seq={entry.get('seq')} ({prompt_source})"
    elif args.excerpt_stdin:
        verbatim = sys.stdin.read().strip()
        if not verbatim:
            raise EngineError("empty excerpt on stdin", site="pe.cli.log_adr_empty_excerpt")
        recent = [e for e in core.read_jsonl(proj.path(core.PROMPTS_LOG)) if core.is_user_authored(e)][-20:]
        match = next((e for e in reversed(recent) if verbatim in core.prompt_user_text(e)), None)
        if match:
            matched_entry = match
            prompt_source = match.get("source")
            verified, source_ref = True, f"prompts.jsonl#seq={match.get('seq')} ({prompt_source} excerpt)"
        elif args.unverified_verbatim and args.source:
            verified, source_ref = False, args.source
        else:
            raise EngineError("excerpt is not a verbatim substring of the user-authored text of the last 20 "
                              "user prompts/answers (task notifications and subagent hand-backs do not count; "
                              "for AskUserQuestion only the answers count); quote the user exactly, or pass "
                              "--unverified-verbatim --source '<where>'", site="pe.cli.log_adr_excerpt_verbatim")
    else:
        raise EngineError("pass --prompt latest|<seq> or --excerpt-stdin", site="pe.cli.log_adr_pass_prompt")
    ops: List[Dict[str, Any]] = []
    if args.patch:
        if args.patch == "-":
            ops = json.load(sys.stdin)
        else:
            with open(args.patch, encoding="utf-8") as fh:
                ops = json.load(fh)
    weak = sorted({o.get("op") for o in ops if isinstance(o, dict) and o.get("op") in WEAKENING_OPS})
    has_auq = False
    prompt_seq = 0
    if weak:
        has_auq = (
            verified
            and prompt_source == "ask_user_question"
            and matched_entry is not None
            and bool(core.prompt_user_text(matched_entry).strip())
        )
        if not has_auq:
            reason: Optional[str] = None
            if (
                verified
                and prompt_source == "user_prompt"
                and matched_entry is not None
                and bool(core.prompt_user_text(matched_entry).strip())
            ):
                seq_val = matched_entry.get("seq")
                prompt_seq = int(seq_val) if isinstance(seq_val, int) and not isinstance(seq_val, bool) else 0
                init_seq = int(ledger.get("init_prompt_seq") or 0)
                if prompt_seq <= init_seq:
                    reason = f"prompt seq {prompt_seq} <= init_prompt_seq {init_seq} (must be post-init)"
                else:
                    reason = _tier1_rejection_reason(ops, weak)
            else:
                reason = "requires a verified AskUserQuestion answer or post-init user_prompt for Tier 1 ops"
            if reason is not None:
                raise EngineError(
                    f"weakening ADR patch ops {weak} rejected ({reason}): requires a verified non-empty "
                    "AskUserQuestion answer from prompts.jsonl (pass --prompt <seq|latest> or "
                    "--excerpt-stdin matching an ask_user_question record)", site="pe.cli.log_adr_weakening_patch_ops_rejected"
                )
    affected = [a for a in (args.affected or "").split(",") if a]
    with Lock(proj.state_dir):
        current = fresh(proj)
        if weak and not has_auq and prompt_seq <= int(current.get("init_prompt_seq") or 0):
            raise EngineError(
                f"weakening ADR patch ops {weak} require a post-init prompt or verified non-empty "
                "AskUserQuestion answer from prompts.jsonl", site="pe.cli.log_adr_weakening_patch_ops_require"
            )
        adr_id = core.next_adr_id(proj)
        new, changes = apply_patch(current, ops, args.trigger, args.disposition, adr_id)
        st = gitops.status(proj.root, proj.is_git)
        record = {
            "id": adr_id, "ts": core.now_iso(),
            "git_head": (st.get("head") or "NO_COMMITS") if proj.is_git else "NO_GIT",
            "trigger": args.trigger, "verbatim_user_input": verbatim,
            "verbatim_verified": verified, "source_ref": source_ref,
            "disposition": args.disposition, "affected_phases": affected,
            "ledger_changes_summary": args.summary + (f" | applied: {'; '.join(changes)}" if changes else ""),
            "requires_context_reset": bool(args.requires_context_reset), "patch_ops": ops,
        }
        if changes:
            _save_ledger_checked(proj, new, "log-adr")
        core.append_jsonl(proj.path(core.ADR_LOG), record)
        core.log(proj, "adr_applied", adr_id=adr_id, changes=changes, disposition=args.disposition)
        if args.requires_context_reset:
            core.set_reanchor(proj, new.get("active_phase_id"), f"{adr_id} requires a context reset")
    render.write_checkpoint(proj, new)
    result: Dict[str, Any] = {"adr": adr_id, "verbatim_verified": verified, "changes": changes}
    for op in ops:
        if op.get("op") == "add_phase":
            pid = next(c.split()[0][1:] for c in changes if c.startswith("+P"))
            ph = find_phase(new, pid)
            blockers = [find_phase(new, b).get("task_id") or b for b in ph["blocked_by"]]
            result["task_instruction"] = (
                f"TaskCreate subject '[{new['plan_id']}:{pid}] {ph['title']}', then "
                f"`{core.cli_cmd()} link-task {pid} <task_id>`, then TaskUpdate addBlockedBy {blockers}.")
    if args.requires_context_reset:
        result["context_reset"] = ("re-anchor required: hand off via /clear (SessionStart re-injects the "
                                   "checkpoint) or a fresh plan-engine:phase-implementer dispatch")
    out(result)
    return 0


def cmd_mark_criterion(args: argparse.Namespace) -> int:
    _require_cli_ticket(Project(args.cwd), "mark-criterion")
    proj, ledger, _ = load(args)
    phase, ac = find_criterion(ledger, args.criterion)
    if ac.get("retired_by"):
        raise EngineError(f"{ac['id']} was retired by {ac['retired_by']}", site="pe.cli.mark_criterion_retired")
    if phase.get("status") == "completed":
        raise EngineError(f"{phase['id']} is already completed", site="pe.cli.mark_criterion_already_completed")
    ran_cmd = ac.get("verify_cmd")
    ran_desc = ac.get("description")
    if ran_cmd:
        res = gate.run_cmd(ran_cmd, proj.root, float(ledger.get("command_timeout_s", 900)))
        passes = res["exit"] == 0
        evidence = None
    else:
        if not args.evidence:
            raise EngineError(f"{ac['id']} has no verify_cmd (manual); pass --evidence '<what proves it>'", site="pe.cli.mark_criterion_no_verify")
        res, passes, evidence = None, True, args.evidence
    with Lock(proj.state_dir):
        current = fresh(proj)
        cur_phase, target = find_criterion(current, args.criterion)
        if target.get("retired_by"):
            raise EngineError(f"{target['id']} was retired by {target['retired_by']} while running", site="pe.cli.mark_criterion_retired_running")
        if cur_phase.get("status") == "completed":
            raise EngineError(f"{cur_phase['id']} was completed while running mark-criterion", site="pe.cli.mark_criterion_completed_running")
        if target.get("verify_cmd") != ran_cmd:
            raise EngineError(f"{target['id']} verify_cmd changed while running ({ran_cmd!r} -> "
                              f"{target.get('verify_cmd')!r}); re-run mark-criterion", site="pe.cli.mark_criterion_verify_cmd")
        if ran_cmd is None and target.get("description") != ran_desc:
            raise EngineError(f"{target['id']} description changed while running; re-run mark-criterion", site="pe.cli.mark_criterion_description_changed")
        target["passes"] = passes
        if evidence:
            target["evidence"] = evidence
        _save_ledger_checked(proj, current, "mark-criterion")
        core.log(proj, "criterion_check", criterion=ac["id"], phase_id=phase["id"], passes=passes,
                 cmd=ac.get("verify_cmd"), exit=res["exit"] if res else None,
                 output_sha256=res["output_sha256"] if res else None, evidence=evidence)
    render.write_checkpoint(proj, current)
    print(f"{ac['id']}: {'PASS' if passes else 'FAIL'}"
          + (f" (exit {res['exit']})\n{res['tail'][-1200:]}" if res and not passes else ""))
    return 0 if passes else 1


def cmd_record_verdict(args: argparse.Namespace) -> int:
    proj, ledger, _ = load(args)
    try:
        data = json.load(sys.stdin)
    except ValueError as exc:
        raise EngineError(f"verdict must be JSON on stdin: {exc}", site="pe.cli.record_verdict_json_stdin")
    pid = data.get("phase_id")
    phase = require_phase(ledger, pid)
    verdict = data.get("verdict")
    disc = data.get("discrepancy_type")
    cex = data.get("counterexamples") or []
    if verdict not in ("PASS", "FAIL"):
        raise EngineError("verdict must be PASS or FAIL", site="pe.cli.record_verdict_pass_fail")
    if disc not in DISCREPANCIES:
        raise EngineError(f"discrepancy_type must be one of {DISCREPANCIES}", site="pe.cli.record_verdict_discrepancy_type")
    if verdict == "PASS" and (disc != "NONE" or cex):
        raise EngineError("PASS requires discrepancy_type NONE and no counterexamples", site="pe.cli.record_verdict_pass_requires")
    if verdict == "FAIL" and (disc == "NONE" or not cex):
        raise EngineError("FAIL requires a discrepancy_type and at least one reproducible counterexample", site="pe.cli.record_verdict_fail_requires")
    fp = gate.fingerprint(proj, phase.get("allowed_paths"))
    head = gitops.head(proj.root) if proj.is_git else "NO_GIT"
    rec = core.log(proj, "verifier_verdict", phase_id=pid, verdict=verdict, discrepancy_type=disc,
                   counterexamples=cex, manual_criteria_confirmed=data.get("manual_criteria_confirmed") or [],
                   reconstruction=(data.get("reconstruction") or "")[:6000], git_head=head,
                   tree_fingerprint=fp, phase_status=phase.get("status"))
    render.write_checkpoint(proj, ledger, False, fp)
    out({k: rec[k] for k in ("phase_id", "verdict", "discrepancy_type", "git_head", "tree_fingerprint")})
    return 0


def _commit_checkpoint(proj: Project, ledger: Dict[str, Any], phase: Dict[str, Any], fp: str) -> str:
    """Commit the verified tree once. If a git hook changes files during that commit, undo
    ledger-cli's own commit (soft reset, index and worktree kept) and refuse: the rewritten
    tree was never verified. The commit is attempted exactly once, so no extra hook runs."""
    allowed = phase.get("allowed_paths")
    head0 = gitops.head(proj.root)
    verified = gitops.tree_blobs(proj.root, ignored_scope=allowed)
    st = gitops.status(proj.root, True)
    if st["dirty"]:
        if ledger.get("checkpoint_policy", "auto_commit") != "auto_commit":
            raise EngineError(f"working tree is dirty {st['dirty'][:10]}; commit the checkpoint first", site="pe.cli.commit_checkpoint_working_tree")
        add = gitops.git(proj.root, "add", "-A", "--", ".", *gitops.engine_excludes(proj.root))
        if add.returncode != 0:
            raise EngineError("git add failed: " + add.stderr.strip()[:800], site="pe.cli.commit_checkpoint_git_add")
        msg = (f"plan({ledger['plan_id']}): {phase['id']} {phase['title']}\n\n"
               f"Plan-Phase: {ledger['plan_id']}/{phase['id']}\nVerified-Tree: {fp}")
        commit = gitops.git(proj.root, "commit", "-q", "-m", msg, timeout=600)
        if commit.returncode != 0:
            raise EngineError("checkpoint commit failed (fix the hook failure; never use --no-verify):\n"
                              + (commit.stdout + commit.stderr).strip()[-1500:], site="pe.cli.commit_checkpoint_failed_fix")
    after = gitops.status(proj.root, True)
    if after["dirty"] or gate.fingerprint(proj, allowed) != fp:
        _undo_rewritten_checkpoint(proj, ledger, phase, head0, verified, after)
    return after["head"] or "NO_COMMITS"


def _undo_rewritten_checkpoint(proj: Project, ledger: Dict[str, Any], phase: Dict[str, Any],
                               head0: Optional[str], verified: Dict[str, str],
                               after: Dict[str, Any]) -> None:
    """Always raises. Resets HEAD to head0 only if HEAD is ledger-cli's checkpoint commit on it."""
    pid = phase["id"]
    changed = gitops.changed_between(verified, gitops.tree_blobs(proj.root, ignored_scope=phase.get("allowed_paths")))
    if not changed:
        changed = list(after["dirty"])
    files = ", ".join(changed[:20]) + (f" (+{len(changed) - 20} more)" if len(changed) > 20 else "")
    head1 = gitops.head(proj.root)
    parent = gitops.git(proj.root, "rev-parse", "--verify", "-q", "HEAD^").stdout.strip() if head1 else ""
    body = gitops.git(proj.root, "log", "-1", "--format=%B", "HEAD").stdout if head1 else ""
    trailer = f"Plan-Phase: {ledger['plan_id']}/{pid}"
    ours = bool(head0 and head1 and head1 != head0 and parent == head0
                and trailer in (line.strip() for line in body.splitlines()))
    again = f"`{core.cli_cmd()} transition-phase {pid} --status completed`"
    if ours:
        reset = gitops.git(proj.root, "reset", "-q", "--soft", head0)
        if reset.returncode == 0:
            core.log(proj, "checkpoint_rolled_back", phase_id=pid, head=head0, undone_commit=head1,
                     changed_files=changed[:50])
            raise EngineError(
                f"a git hook changed files during the checkpoint commit: {files}. The verifier never "
                f"saw that content, so ledger-cli undid its own checkpoint commit (git reset --soft "
                f"{head0[:12]}): HEAD is unchanged, the rewrite is kept in the working tree, and {pid} "
                f"is still awaiting_verification.\nRecovery: review the rewrite, re-run "
                f"plan-engine:phase-verifier (phase ID only) on the rewritten tree, then run {again} "
                "again. A hook that rewrites files on every run must be made idempotent, or the "
                "checkpoint can never complete. Never bypass the hooks.", site="pe.cli.undo_rewritten_checkpoint_git_hook")
        why = f"`git reset --soft {head0[:12]}` failed: {reset.stderr.strip()[:300]}"
    elif head1 == head0:
        why = "no checkpoint commit was created"
    else:
        why = (f"HEAD {str(head1)[:12]} is not ledger-cli's checkpoint commit (no '{trailer}' "
               f"trailer, or its parent is not {str(head0)[:12]})")
    raise EngineError(
        f"the working tree changed during the checkpoint commit: {files}. {why}, so nothing was "
        f"reset; {pid} is still awaiting_verification.\nManual steps: inspect `git log -3` and "
        f"`git status`; if a commit carrying '{trailer}' sits on top of {str(head0)[:12]}, undo "
        f"it with `git reset --soft {str(head0)[:12]}` (keeps your files). Then re-run "
        f"plan-engine:phase-verifier on the current tree and run {again} again. Make any rewriting "
        "hook idempotent; never bypass the hooks.", site="pe.cli.undo_rewritten_checkpoint_working_tree")


def cmd_transition(args: argparse.Namespace) -> int:
    _require_cli_ticket(Project(args.cwd), "transition-phase")
    if getattr(args, "allow_in_scope_dirty", False) and args.status != "in_progress":
        raise EngineError("--allow-in-scope-dirty may only be used with --status in_progress", site="pe.cli.transition_allow_dirty")
    proj, ledger, tampered = load(args)
    phase = require_phase(ledger, args.phase)
    target = args.status
    pid = phase["id"]
    gate_note = None
    pre_digest = None
    fp = None
    if target == "completed":
        if phase.get("status") != "awaiting_verification":
            raise EngineError(f"{pid} must be awaiting_verification (is {phase.get('status')})", site="pe.cli.transition_awaiting_verification")
        lock_msg = core.lockout_reason(proj)
        if lock_msg:
            raise EngineError(lock_msg, site="pe.cli.transition_lockout")
        pre_digest = core.ledger_digest(ledger)
        fp = gate.fingerprint(proj, phase.get("allowed_paths"))
        if not gate.cached_pass(proj, pid, fp, pre_digest):
            ok, failures, fp, results = gate.run_gate(proj, ledger, phase, tampered)
            core.log(proj, "gate_result", phase_id=pid, ok=ok, fingerprint=fp, via="transition-phase",
                     failures=[f[:500] for f in failures],
                     results=[{k: r.get(k) for k in ("label", "cmd", "exit", "seconds", "output_sha256")}
                              for r in results])
            if not ok:
                print(f"{pid} cannot complete; gate failures:\n- " + "\n- ".join(failures), file=sys.stderr)
                return 1
            core.log(proj, "gate_pass", phase_id=pid, fingerprint=fp,
                     ledger_digest=pre_digest, via="transition-phase")
            gate_note = "gate run"
        else:
            gate_note = "cached gate_pass for current tree"
    with Lock(proj.state_dir):
        ledger = fresh(proj)
        phase = require_phase(ledger, pid)
        status = phase.get("status")
        adopted_dirty: Optional[List[str]] = None
        if target == "in_progress":
            if status == "completed":
                raise EngineError(f"{pid} is already completed", site="pe.cli.transition_already_completed")
            missing = deps_done(ledger, phase)
            if missing:
                raise EngineError(f"{pid} is blocked_by unfinished {missing}", site="pe.cli.transition_unfinished")
            act = find_phase(ledger, ledger.get("active_phase_id"))
            if act and act["id"] != pid and act.get("status") in ("in_progress", "awaiting_verification"):
                raise EngineError(f"{act['id']} is {act['status']}; complete or block it first", site="pe.cli.transition_complete_block")
            if not phase.get("base_commit") and not phase.get("started_at"):
                if proj.is_git:
                    st = gitops.status(proj.root, True)
                    if st.get("error"):
                        raise EngineError(f"cannot inspect git working tree: {st['error']}", site="pe.cli.transition_inspect_git")
                    if st["dirty"]:
                        from . import guards

                        allowed = phase.get("allowed_paths", [])
                        in_scope = [p for p in st["dirty"] if guards.path_allowed(p, allowed)]
                        out_of_scope = [p for p in st["dirty"] if not guards.path_allowed(p, allowed)]
                        if out_of_scope:
                            raise EngineError(
                                f"working tree has dirty paths outside {pid} allowed_paths {allowed} "
                                f"({out_of_scope[:10]}); ask the user to commit or stash unrelated work "
                                "(never running ledger-cli.py themselves)", site="pe.cli.transition_dirty_out_of_scope"
                            )
                        if not args.allow_in_scope_dirty:
                            raise EngineError(
                                f"working tree is dirty ({in_scope[:10]}), but all dirty paths are within "
                                f"{pid} allowed_paths {allowed}; confirm with the user that this uncommitted "
                                f"work belongs to {pid}, then re-run `{core.cli_cmd()} transition-phase {pid} "
                                "--status in_progress --allow-in-scope-dirty` (otherwise ask the user to "
                                "commit or stash it)", site="pe.cli.transition_dirty_in_scope"
                            )
                        adopted_dirty = sorted(in_scope)
                    if not st["head"]:
                        raise EngineError("repository has no commits; make an initial commit first", site="pe.cli.transition_repository_no")
                    phase["base_commit"] = st["head"]
                    if adopted_dirty is not None:
                        phase["adopted_dirty"] = adopted_dirty
                phase["started_at"] = core.now_iso()
            phase["status"] = "in_progress"
            ledger["active_phase_id"] = pid
        elif target == "awaiting_verification":
            if status != "in_progress":
                raise EngineError(f"{pid} must be in_progress (is {status})", site="pe.cli.transition_progress")
            open_ids = [a["id"] for a in unpassed(phase)]
            if open_ids:
                raise EngineError(f"{pid} still has unpassed criteria {open_ids}", site="pe.cli.transition_still_unpassed")
            phase["status"] = "awaiting_verification"
        elif target == "completed":
            if status != "awaiting_verification":
                raise EngineError(f"{pid} must be awaiting_verification (is {status})", site="pe.cli.transition_awaiting_verification_2")
            open_ids = [a["id"] for a in unpassed(phase)]
            if open_ids:
                raise EngineError(f"{pid} cannot complete: unpassed criteria {open_ids}", site="pe.cli.transition_complete_unpassed")
            if core.ledger_digest(ledger) != pre_digest:
                raise EngineError(f"ledger changed while completing {pid}; re-verify and retry", site="pe.cli.transition_ledger_changed")
            if gate.fingerprint(proj, phase.get("allowed_paths")) != fp:
                raise EngineError(f"working tree changed while completing {pid}; re-verify and retry", site="pe.cli.transition_working_tree")
            checkpoint = _commit_checkpoint(proj, ledger, phase, fp) if proj.is_git else "NO_GIT"
            phase["status"] = "completed"
            phase["checkpoint_commit"] = checkpoint
            phase["completed_at"] = core.now_iso()
            nxt = next_ready_phase(ledger)
            ledger["active_phase_id"] = nxt["id"] if nxt else None
        elif target == "blocked":
            if status == "completed":
                raise EngineError(f"{pid} is already completed (completed phases are terminal)", site="pe.cli.transition_already_completed_phases")
            if not args.reason:
                raise EngineError("--status blocked requires --reason", site="pe.cli.transition_status_requires")
            phase["status"] = "blocked"
            phase["blocked_reason"] = args.reason
        _save_ledger_checked(proj, ledger, "transition-phase")
        if adopted_dirty is not None:
            core.log(proj, "phase_started", phase_id=pid, base_commit=phase.get("base_commit"),
                     adopted_dirty=adopted_dirty)
        core.log(proj, "phase_transition", phase_id=pid, from_status=status, to_status=target,
                 reason=args.reason, gate=gate_note, checkpoint_commit=phase.get("checkpoint_commit"))
        if ledger.get("active_phase_id") is None:
            core.unregister(proj)
        else:
            core.register(proj)
    render.write_checkpoint(proj, ledger)
    out({"phase": pid, "status": phase["status"], "active_phase_id": ledger.get("active_phase_id"),
         "checkpoint_commit": phase.get("checkpoint_commit"), "gate": gate_note,
         "next": render.next_step(proj, ledger, False, core.reanchor_state(proj))})
    return 0


def cmd_ack(args: argparse.Namespace) -> int:
    proj, ledger, tampered = load(args, allow_tampered=True)
    state = core.reanchor_state(proj)
    if state is None:
        print("No re-anchor pending.")
        return 0
    if not os.path.exists(proj.path(core.CHECKPOINT)):
        raise EngineError(f"{proj.path(core.CHECKPOINT)} is missing; run `status` to regenerate it", site="pe.cli.ack_missing_run")
    mismatch = f"token mismatch: read {proj.path(core.CHECKPOINT)} and pass its REANCHOR-TOKEN"
    expected = core.checkpoint_reanchor_token(proj, state)
    if not expected or not args.token or args.token != expected:
        raise EngineError(mismatch, site="pe.cli.ack_token_mismatch")
    # Every write/delete of the marker happens under the state lock (PostCompact, log-adr), so
    # re-read it under the lock: a newer marker written since the read above must survive.
    with Lock(proj.state_dir):
        state = core.reanchor_state(proj)
        if state is None:
            print("No re-anchor pending.")
            return 0
        expected = core.checkpoint_reanchor_token(proj, state)
        if not expected or args.token != expected:
            raise EngineError(mismatch, site="pe.cli.ack_token_mismatch_locked")
        core.remove(proj.path(core.NEEDS_REANCHOR))
        core.log(proj, "reanchored", phase_id=state.get("phase"), reason=state.get("reason"))
    render.write_checkpoint(proj, ledger, tampered)
    print(f"Re-anchored on {ledger['plan_id']} / {ledger.get('active_phase_id')}. Edits are unblocked.")
    return 0


def cmd_link_task(args: argparse.Namespace) -> int:
    _require_cli_ticket(Project(args.cwd), "link-task")
    proj, _, _ = load(args)
    with Lock(proj.state_dir):
        ledger = fresh(proj)
        phase = require_phase(ledger, args.phase)
        phase["task_id"] = str(args.task_id)
        _save_ledger_checked(proj, ledger, "link-task")
        core.log(proj, "task_linked", phase_id=phase["id"], task_id=str(args.task_id))
    render.write_checkpoint(proj, ledger)
    print(f"{phase['id']} -> task {args.task_id}")
    return 0


def cmd_log_event(args: argparse.Namespace) -> int:
    proj, ledger, _ = load(args, allow_tampered=True)
    text = args.text if args.text is not None else sys.stdin.read()
    if not text.strip():
        raise EngineError("empty event text", site="pe.cli.log_event_empty_text")
    core.log(proj, args.type, phase_id=args.phase or ledger.get("active_phase_id"), text=text.strip()[:8000])
    print(f"logged {args.type}")
    return 0


def cmd_run_checks(args: argparse.Namespace) -> int:
    proj, ledger, tampered = load(args, allow_tampered=args.gate)
    phase = require_phase(ledger, args.phase or ledger.get("active_phase_id"))
    no_cache = bool(getattr(args, "no_cache", False))
    if args.gate:
        ok, failures, fp, results = gate.run_gate(
            proj, ledger, phase, tampered, use_cache=not no_cache
        )
        core.log(proj, "gate_result", phase_id=phase["id"], ok=ok, fingerprint=fp, via="run-checks",
                 failures=[f[:500] for f in failures],
                 results=[{k: r.get(k) for k in ("label", "cmd", "exit", "seconds", "output_sha256")}
                          for r in results])
        if ok:
            core.log(proj, "gate_pass", phase_id=phase["id"], fingerprint=fp,
                     ledger_digest=core.ledger_digest(ledger), via="run-checks")
        print(("GATE PASS" if ok else "GATE FAIL:\n- " + "\n- ".join(failures)))
        return 0 if ok else 1
    checks: List[Tuple[str, str]] = []
    checks += [(a["id"], a["verify_cmd"]) for a in live_criteria(phase) if a.get("verify_cmd")]
    checks += [("composition", c) for c in phase.get("composition_checks", [])]
    checks += [("baseline", c) for c in ledger.get("baseline_regression_commands", [])]
    checks += [(i["id"], i["check_cmd"]) for i in live_invariants(ledger) if i.get("check_cmd")]
    checks = gate.deduplicate_commands(checks)
    timeout = float(ledger.get("command_timeout_s", 900))
    fp_before = gate.fingerprint(proj, phase.get("allowed_paths"))
    dig = core.ledger_digest(ledger)
    failed = 0
    summary = []
    passed_cmds: List[Tuple[str, str]] = []
    for label, cmd in checks:
        res = gate.run_cmd(cmd, proj.root, timeout)
        ok = res["exit"] == 0
        failed += not ok
        summary.append({"label": label, "cmd": cmd, "exit": res["exit"], "output_sha256": res["output_sha256"]})
        if ok:
            passed_cmds.append((cmd, res["output_sha256"]))
        print(f"[{'PASS' if ok else 'FAIL'}] {label}: `{cmd}` (exit {res['exit']}, {res['seconds']}s)")
        if not ok:
            print("    " + "\n    ".join(res["tail"].strip().splitlines()[-15:]))
    extra: Dict[str, Any] = {}
    if gate.fingerprint(proj, phase.get("allowed_paths")) == fp_before:
        extra["tree_fingerprint"] = fp_before
        extra["ledger_digest"] = dig
        for pcmd, psha in passed_cmds:
            gate.record_cmd_pass(proj, pcmd, fp_before, psha)
    core.log(proj, "checks_run", phase_id=phase["id"], results=summary, **extra)
    return 1 if failed else 0


def cmd_restore(args: argparse.Namespace) -> int:
    proj = Project(args.cwd)
    layer_a_status = _require_cli_ticket(proj, "restore-ledger")
    if layer_a_status != "unreadable" and not core.can_restore_trusted(proj):
        raise EngineError(core.tamper_recovery_hint(proj)[1], site="pe.cli.restore_unavailable")
    with Lock(proj.state_dir):
        ledger = core.restore_last_sealed(proj)
        core.log(proj, "ledger_restored")
    render.write_checkpoint(proj, ledger)
    print("Restored plan-ledger.json from the last ledger-cli write.")
    return 0


def cmd_hook(args: argparse.Namespace) -> int:
    from .hooks import main as hook_main
    return hook_main(args.event)


# ---------------------------------------------------------------- parser

def build_parser() -> argparse.ArgumentParser:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--cwd", default=argparse.SUPPRESS, help="project directory (default: cwd)")
    p = argparse.ArgumentParser(prog="ledger-cli.py", description="Plan-engine state CLI")
    p.add_argument("--cwd", default=None)
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("resolve-dir", parents=[common]).set_defaults(fn=cmd_resolve_dir)
    s = sub.add_parser("status", parents=[common])
    s.add_argument("--json", action="store_true")
    s.set_defaults(fn=cmd_status)
    sub.add_parser("detect-baseline", parents=[common]).set_defaults(fn=cmd_detect_baseline)
    s = sub.add_parser("init", parents=[common])
    s.add_argument("--spec", required=True, help="spec JSON file, or - for stdin")
    s.add_argument("--dry-run", action="store_true")
    s.set_defaults(fn=cmd_init)
    s = sub.add_parser("log-adr", parents=[common])
    s.add_argument("--trigger", required=True, choices=TRIGGERS)
    s.add_argument("--disposition", required=True, choices=DISPOSITIONS)
    s.add_argument("--summary", required=True)
    s.add_argument("--affected", default="")
    s.add_argument("--prompt", help="latest | <seq> of a user-authored prompts.jsonl record "
                                     "(task notifications / subagent hand-backs are refused)")
    s.add_argument("--excerpt-stdin", action="store_true",
                   help="verbatim excerpt of the user-authored text of the last 20 user prompts/answers")
    s.add_argument("--unverified-verbatim", action="store_true")
    s.add_argument("--source")
    s.add_argument("--patch", help="JSON list of patch ops (file, or - for stdin)")
    s.add_argument("--requires-context-reset", action="store_true")
    s.set_defaults(fn=cmd_log_adr)
    s = sub.add_parser("mark-criterion", parents=[common])
    s.add_argument("criterion")
    s.add_argument("--evidence")
    s.set_defaults(fn=cmd_mark_criterion)
    sub.add_parser("record-verdict", parents=[common]).set_defaults(fn=cmd_record_verdict)
    s = sub.add_parser("transition-phase", parents=[common], allow_abbrev=False)
    s.add_argument("phase")
    s.add_argument("--status", required=True,
                   choices=("in_progress", "awaiting_verification", "completed", "blocked"))
    s.add_argument("--reason")
    s.add_argument("--allow-in-scope-dirty", action="store_true")
    s.set_defaults(fn=cmd_transition)
    s = sub.add_parser("deactivate", parents=[common])
    s.add_argument("--abandon", action="store_true")
    s.add_argument("--reason")
    s.add_argument("--prompt", help="latest | <seq> of an ask_user_question record authorizing --abandon")
    s.add_argument("--adr", help="ADR ID backed by AskUserQuestion authorizing --abandon")
    s.set_defaults(fn=cmd_deactivate)
    s = sub.add_parser("ack-reanchor", parents=[common])
    s.add_argument("--token")
    s.set_defaults(fn=cmd_ack)
    s = sub.add_parser("link-task", parents=[common])
    s.add_argument("phase")
    s.add_argument("task_id")
    s.set_defaults(fn=cmd_link_task)
    s = sub.add_parser("log-event", parents=[common])
    s.add_argument("--type", default="note", choices=("note", "rejected_hypothesis", "outcome"))
    s.add_argument("--phase")
    s.add_argument("--text")
    s.set_defaults(fn=cmd_log_event)
    s = sub.add_parser("run-checks", parents=[common])
    s.add_argument("--phase")
    s.add_argument("--gate", action="store_true")
    s.add_argument("--no-cache", action="store_true")
    s.set_defaults(fn=cmd_run_checks)
    sub.add_parser("restore-ledger", parents=[common]).set_defaults(fn=cmd_restore)
    s = sub.add_parser("hook", parents=[common])
    s.add_argument("event")
    s.set_defaults(fn=cmd_hook)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if not hasattr(args, "cwd"):
        args.cwd = None
    try:
        return int(args.fn(args) or 0)
    except EngineError as exc:
        print(f"ledger-cli: {exc}", file=sys.stderr)
        return 1
