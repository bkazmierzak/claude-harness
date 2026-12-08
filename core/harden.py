#!/usr/bin/env python3
"""Slim host-hardening, drift-check, key-rotation/reseal, and v0.2.0->v0.3.0 migration engine."""

from __future__ import annotations

import argparse
import contextlib
import copy
import datetime
import difflib
import glob
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

_CORE_DIR = Path(__file__).resolve().parent
_RUNTIME_DIR = _CORE_DIR / "runtime"
if str(_RUNTIME_DIR) not in sys.path:
    sys.path.insert(0, str(_RUNTIME_DIR))

import _harness_platform  # noqa: E402
import _harness_state  # noqa: E402

HARDENING_SCHEMA = 3
HARDENING_FILENAME = ".claude-harness-hardening.json"
HARDENING_PENDING_FILENAME = ".claude-harness-hardening.pending.json"
LEGACY_MANIFEST_FILENAME = ".claude-harness-manifest.json"
VOLATILE_HARDENING_KEYS = frozenset({"applied_at"})
PURGE_VERIFY_DIRS: tuple[str, ...] = ("verify-state",)
PURGE_PLAN_DIRS: tuple[str, ...] = ("plan-state",)
LEGACY_CLEANUP_PARENTS = frozenset({"hooks", "agents", "skills", "verification-kit"})
SANDBOX_ESCAPE_FIELD = _harness_state.SANDBOX_ESCAPE_FIELD
SANDBOX_ESCAPE_OFF = _harness_state.SANDBOX_ESCAPE_OFF
SANDBOX_ESCAPE_PROMPT = _harness_state.SANDBOX_ESCAPE_PROMPT
SANDBOX_ESCAPE_CHOICES: tuple[str, ...] = (SANDBOX_ESCAPE_OFF, SANDBOX_ESCAPE_PROMPT)
ESCAPE_ASK_RULE = _harness_state.ESCAPE_ASK_RULE
_ESCAPE_SCALAR_PATH: tuple[str, ...] = ("sandbox", "allowUnsandboxedCommands")
# Blanket exclusion written by claude-harness <= 0.3.2; 0.3.3 narrows it to read-only and
# PR-creation gh subcommands (core/hardening-profile.json), so merges/deletes stay sandboxed.
LEGACY_OWNED_EXCLUDED_COMMANDS: tuple[str, ...] = ("gh *",)
_EXCLUDED_COMMANDS_KEY = "sandbox.excludedCommands"
_JSON_LOAD_ERRORS = (OSError, ValueError)
_RUNTIME_ERRORS = (OSError, PermissionError)
_CLAUDE_MD_READ_ERRORS = (UnicodeDecodeError, OSError)

LEGACY_V1_DENY_RULES: frozenset[str] = frozenset(
    {
        "Write(~/.claude/CLAUDE.md)",
        "Write(~/.claude/settings.json)",
        "Write(~/.claude/hooks/**)",
        "Write(~/.claude/agents/**)",
        "Write(~/.claude/skills/**)",
        "Write(~/.claude/verification-kit/**)",
        "Write(~/.claude/verify-state/**)",
        "Write(~/.claude/plan-state/**)",
        "Write(**/.claude/settings.json)",
        "Write(**/.claude/settings.local.json)",
        "Write(**/.git/hooks/**)",
        "Write(**/.git/config)",
        "Edit(~/.claude/plan-state/**)",
    }
)

LEGACY_AGENT_PATHS = (
    "agents/blind-reviewer.md",
    "agents/phase-verifier.md",
    "agents/phase-implementer.md",
)
LEGACY_SKILL_DIRS = (
    "skills/plan-init",
    "skills/plan-triage",
    "skills/run-verify-gate",
    "skills/verify-bootstrap",
)
_PLAN_ENGINE_MARKER_RE = re.compile(
    r"(?:\r?\n)*<!-- plan-engine:begin\b[^>]*-->.*?<!-- plan-engine:end -->(?:\r?\n)*",
    re.DOTALL,
)
_PLAN_ENGINE_BLOCK_RE = re.compile(
    r"<!-- plan-engine:begin\b[^>]*-->.*?<!-- plan-engine:end -->",
    re.DOTALL,
)
_FRONTMATTER_RE = re.compile(r"\A---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|\Z)", re.S)


class UsageError(Exception):
    """Raised on invalid CLI arguments or profile/schema errors (exit 2)."""


class RefusalError(Exception):
    """Raised on safety/drop/legacy/drift/TOCTOU refusal (exit 1)."""


def _harness_version(harness_dir: str) -> str:
    ver_p = Path(harness_dir) / "VERSION"
    try:
        text = ver_p.read_text(encoding="utf-8").strip()
        if text:
            return text
    except OSError:
        pass
    return "0.3.3"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _file_sha256_or_absent(path: str) -> str:
    if not os.path.isfile(path):
        return "ABSENT"
    return sha256_file(path)


def canonicalize_json(obj: Any) -> Any:
    """Recursively sort dict keys and list elements for order-insensitive comparison."""
    if isinstance(obj, dict):
        return {k: canonicalize_json(obj[k]) for k in sorted(obj)}
    if isinstance(obj, list):
        items = [canonicalize_json(x) for x in obj]
        return sorted(
            items,
            key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        )
    return obj


def canonical_json_hash(obj: Any) -> str:
    encoded = json.dumps(
        canonicalize_json(obj),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return sha256_bytes(encoded)


def atomic_write_text(path: str, content: str, mode: int = 0o644) -> None:
    _harness_platform.atomic_write_text(path, content, mode=mode)


def _resolve_claude_dir_arg(raw: str) -> str:
    expanded = os.path.expanduser(raw)
    if _harness_platform.is_windows():
        expanded = _harness_platform.msys_to_win_path(expanded, force_win32=True)
    return os.path.abspath(expanded)


def _unique_backup_path(base: str, ts: str) -> str:
    for n in range(100):
        cand = f"{base}.bak.{ts}-{n:02d}-harness"
        if not os.path.lexists(cand):
            return cand
    return f"{base}.bak.{ts}-{os.getpid()}-harness"


def _rotate_backups(base: str, max_backups: int = 3) -> None:
    keep = max(1, int(max_backups))
    files = sorted(glob.glob(base + ".bak.*-harness"))
    for old in files[: max(0, len(files) - keep)]:
        with contextlib.suppress(OSError):
            os.remove(old)


def _backup_file(path: str, *, max_backups: int = 3, backup_ts: str | None = None) -> str | None:
    if not os.path.isfile(path):
        return None
    ts = backup_ts or time.strftime("%Y%m%d-%H%M%S")
    bak = _unique_backup_path(path, ts)
    shutil.copy2(path, bak)
    _rotate_backups(path, max_backups=max_backups)
    return bak


def validate_rel_path(rel: str, label: str) -> str:
    if not rel or not isinstance(rel, str):
        raise UsageError(f"invalid empty {label} path")
    norm = rel.replace("\\", "/")
    if norm.startswith("/") or (len(norm) >= 2 and norm[1] == ":"):
        raise UsageError(f"path traversal / absolute path rejected for {label}: {rel!r}")
    parts = [p for p in norm.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise UsageError(f"unsafe relative path rejected for {label}: {rel!r}")
    return "/".join(parts)


def load_json_dict(path: str, label: str, *, usage_on_error: bool = True) -> dict[str, Any]:
    if not os.path.isfile(path):
        msg = f"{label} not found: {path}"
        raise UsageError(msg) if usage_on_error else RefusalError(msg)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except _JSON_LOAD_ERRORS as exc:
        msg = f"invalid JSON in {label} ({path}): {exc}"
        raise UsageError(msg) if usage_on_error else RefusalError(msg) from exc
    if not isinstance(data, dict):
        msg = f"{label} must be a JSON object: {path}"
        raise UsageError(msg) if usage_on_error else RefusalError(msg)
    return data


def load_protected_paths(
    harness_dir: str,
    *,
    platform_name: str | None = None,
) -> dict[str, list[str]]:
    prot_path = os.path.join(harness_dir, "core", "protected-paths.json")
    data = load_json_dict(prot_path, "core/protected-paths.json", usage_on_error=True)
    if data.get("schema") != 3:
        raise UsageError(f"core/protected-paths.json must have schema == 3 (got {data.get('schema')!r})")
    keys = (
        "read_deny",
        "edit_write_deny",
        "sandbox_deny_read",
        "sandbox_deny_write",
        "sandbox_allow_write",
    )
    out: dict[str, list[str]] = {}
    for key in keys:
        val = data.get(key, [])
        if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
            raise UsageError(f"core/protected-paths.json '{key}' must be a list of strings")
        out[key] = list(val)
    if _harness_platform.is_windows(platform_name):
        overlay = data.get("win32_overlay")
        if overlay is not None:
            if not isinstance(overlay, dict):
                raise UsageError("core/protected-paths.json 'win32_overlay' must be a JSON object")
            for key in keys:
                if key not in overlay:
                    continue
                extra = overlay[key]
                if not isinstance(extra, list) or not all(isinstance(item, str) for item in extra):
                    raise UsageError(
                        f"core/protected-paths.json 'win32_overlay.{key}' must be a list of strings"
                    )
                for item in extra:
                    if item not in out[key]:
                        out[key].append(item)
    return out


def apply_sandbox_escape(profile: dict[str, Any], sandbox_escape: str) -> dict[str, Any]:
    """Return the profile with the opt-in, prompt-gated sandbox escape layered on top.

    "off" returns the profile unchanged (strict: allowUnsandboxedCommands=false). "prompt" sets
    allowUnsandboxedCommands=true and adds the user-settings ask rule that makes every
    dangerouslyDisableSandbox call a user prompt (it overrides auto mode's classifier).
    """
    if sandbox_escape not in SANDBOX_ESCAPE_CHOICES:
        raise UsageError(
            f"--escape must be one of {', '.join(SANDBOX_ESCAPE_CHOICES)} (got {sandbox_escape!r})"
        )
    if sandbox_escape == SANDBOX_ESCAPE_OFF:
        return profile
    out = copy.deepcopy(profile)
    sandbox = out.setdefault("sandbox", {})
    sandbox["allowUnsandboxedCommands"] = True
    ask = out.setdefault("permissions", {}).setdefault("ask", [])
    if not isinstance(ask, list):
        raise UsageError("core/hardening-profile.json permissions.ask must be a list")
    if ESCAPE_ASK_RULE not in ask:
        ask.append(ESCAPE_ASK_RULE)
    return out


def _outdated_owned_exclusions(
    record: dict[str, Any] | None,
    live_settings: dict[str, Any],
    profile_settings: dict[str, Any],
) -> list[str]:
    """Harness-owned excludedCommands entries from an earlier release still present in settings.json."""
    owned = record.get("owned_settings") if isinstance(record, dict) else None
    lists = owned.get("lists") if isinstance(owned, dict) else None
    owned_items = lists.get(_EXCLUDED_COMMANDS_KEY) if isinstance(lists, dict) else None
    if not isinstance(owned_items, list):
        return []
    _, live_list = _get_at_path(live_settings, ("sandbox", "excludedCommands"))
    _, prof_list = _get_at_path(profile_settings, ("sandbox", "excludedCommands"))
    live_items = live_list if isinstance(live_list, list) else []
    prof_items = prof_list if isinstance(prof_list, list) else []
    return [
        item
        for item in LEGACY_OWNED_EXCLUDED_COMMANDS
        if item in owned_items and item in live_items and item not in prof_items
    ]


def _record_sandbox_escape(record: dict[str, Any] | None) -> str:
    """Escape mode stored in a hardening record; records without the field (pre-0.3.3) read as off."""
    if isinstance(record, dict) and record.get(SANDBOX_ESCAPE_FIELD) == SANDBOX_ESCAPE_PROMPT:
        return SANDBOX_ESCAPE_PROMPT
    return SANDBOX_ESCAPE_OFF


def build_hardening_profile(
    harness_dir: str,
    *,
    platform_name: str | None = None,
    sandbox_escape: str = SANDBOX_ESCAPE_OFF,
) -> dict[str, Any]:
    prot = load_protected_paths(harness_dir, platform_name=platform_name)
    profile_path = os.path.join(harness_dir, "core", "hardening-profile.json")
    raw = load_json_dict(profile_path, "core/hardening-profile.json", usage_on_error=True)
    if "hooks" in raw:
        raise UsageError("core/hardening-profile.json must not contain 'hooks'")

    profile = copy.deepcopy(raw)
    deny_list = profile.setdefault("permissions", {}).setdefault("deny", [])
    if not isinstance(deny_list, list):
        raise UsageError("core/hardening-profile.json permissions.deny must be a list")

    for pat in prot["read_deny"]:
        rule = f"Read({pat})"
        if rule not in deny_list:
            deny_list.append(rule)
    for pat in prot["edit_write_deny"]:
        rule = f"Edit({pat})"
        if rule not in deny_list:
            deny_list.append(rule)

    for rule in deny_list:
        if not isinstance(rule, str):
            raise UsageError("permissions.deny entries must be strings")
        if rule.startswith("Write("):
            raise UsageError(f"Write(...) deny rules are forbidden: {rule!r}")
        if "plan-state" in rule or "plugins/data" in rule:
            raise UsageError(f"permissions.deny must not block {rule!r}")

    fs = profile.setdefault("sandbox", {}).setdefault("filesystem", {})
    for target_key, prot_key in (
        ("denyRead", "sandbox_deny_read"),
        ("denyWrite", "sandbox_deny_write"),
        ("allowWrite", "sandbox_allow_write"),
    ):
        lst = fs.setdefault(target_key, [])
        if not isinstance(lst, list):
            raise UsageError(f"sandbox.filesystem.{target_key} must be a list")
        for pat in prot[prot_key]:
            if pat not in lst:
                lst.append(pat)
        if target_key in ("denyRead", "denyWrite"):
            for item in lst:
                if "plan-state" in item or "plugins/data" in item:
                    raise UsageError(f"sandbox.filesystem.{target_key} must not contain {item!r}")

    return apply_sandbox_escape(profile, sandbox_escape)


def _decompose_settings(
    data: dict[str, Any],
) -> tuple[
    dict[str, Any],
    dict[tuple[str, ...], Any],
    dict[tuple[str, ...], list[Any]],
]:
    env_map: dict[str, Any] = {}
    scalar_map: dict[tuple[str, ...], Any] = {}
    list_map: dict[tuple[str, ...], list[Any]] = {}

    def walk(node: dict[str, Any], prefix: tuple[str, ...]) -> None:
        for k, v in node.items():
            path = (*prefix, k)
            if isinstance(v, dict):
                walk(v, path)
            elif isinstance(v, list):
                list_map[path] = copy.deepcopy(v)
            else:
                scalar_map[path] = copy.deepcopy(v)

    for key, val in data.items():
        if key == "env":
            if isinstance(val, dict):
                env_map = copy.deepcopy(val)
        elif key == "hooks":
            continue
        elif isinstance(val, dict):
            walk(val, (key,))
        elif isinstance(val, list):
            list_map[(key,)] = copy.deepcopy(val)
        else:
            scalar_map[(key,)] = copy.deepcopy(val)
    return env_map, scalar_map, list_map


def _get_at_path(data: dict[str, Any], path: tuple[str, ...]) -> tuple[bool, Any]:
    cur: Any = data
    for seg in path:
        if not isinstance(cur, dict) or seg not in cur:
            return False, None
        cur = cur[seg]
    return True, cur


def _set_at_path(data: dict[str, Any], path: tuple[str, ...], val: Any) -> None:
    cur = data
    for seg in path[:-1]:
        nxt = cur.get(seg)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[seg] = nxt
        cur = nxt
    cur[path[-1]] = copy.deepcopy(val)


def _pop_at_path(data: dict[str, Any], path: tuple[str, ...]) -> None:
    trail: list[tuple[dict[str, Any], str]] = []
    cur: Any = data
    for seg in path[:-1]:
        if not isinstance(cur, dict) or seg not in cur:
            return
        trail.append((cur, seg))
        cur = cur[seg]
    if isinstance(cur, dict) and path[-1] in cur:
        del cur[path[-1]]
    if isinstance(cur, dict) and not cur:
        for parent, key in reversed(trail):
            if isinstance(parent.get(key), dict) and not parent[key]:
                del parent[key]
            else:
                break


def _encode_path(path: tuple[str, ...]) -> str:
    return ".".join(path)


def _decode_path(key: str, entry: Any) -> tuple[str, ...]:
    if isinstance(entry, dict) and isinstance(entry.get("path"), list):
        return tuple(str(x) for x in entry["path"])
    return tuple(key.split("."))


def _empty_owned() -> dict[str, Any]:
    return {"env": {}, "scalars": {}, "lists": {}}


def _strip_owned_layer(
    settings: dict[str, Any],
    owned: dict[str, Any],
    *,
    only_if_unchanged: bool = False,
) -> dict[str, Any]:
    res = copy.deepcopy(settings)
    if not isinstance(owned, dict):
        return res

    env_owned = owned.get("env")
    if isinstance(env_owned, dict) and isinstance(res.get("env"), dict):
        for ek, rec in env_owned.items():
            if not isinstance(rec, dict) or ek not in res["env"]:
                continue
            if only_if_unchanged and res["env"][ek] != rec.get("value"):
                continue
            if rec.get("existed"):
                res["env"][ek] = copy.deepcopy(rec.get("previous"))
            else:
                del res["env"][ek]
        if not res["env"]:
            del res["env"]

    scalars_owned = owned.get("scalars")
    if isinstance(scalars_owned, dict):
        for skey, rec in scalars_owned.items():
            if not isinstance(rec, dict):
                continue
            path = _decode_path(skey, rec)
            exists, cur_val = _get_at_path(res, path)
            if not exists:
                continue
            if only_if_unchanged and cur_val != rec.get("value"):
                continue
            if rec.get("existed"):
                _set_at_path(res, path, rec.get("previous"))
            else:
                _pop_at_path(res, path)

    lists_owned = owned.get("lists")
    list_paths = owned.get("list_paths", {}) if isinstance(owned.get("list_paths"), dict) else {}
    if isinstance(lists_owned, dict):
        for lkey, items in lists_owned.items():
            if not isinstance(items, list):
                continue
            path = tuple(list_paths[lkey]) if lkey in list_paths else tuple(lkey.split("."))
            exists, cur_val = _get_at_path(res, path)
            if not exists or not isinstance(cur_val, list):
                continue
            remaining = list(cur_val)
            for owned_item in items:
                for idx, cur_item in enumerate(remaining):
                    if cur_item == owned_item:
                        remaining.pop(idx)
                        break
            if remaining:
                _set_at_path(res, path, remaining)
            else:
                _pop_at_path(res, path)

    return res


def _apply_layer(
    settings: dict[str, Any],
    layer: dict[str, Any],
    *,
    force: bool,
    prior_owned: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    res = copy.deepcopy(settings)
    owned = _empty_owned()
    list_paths: dict[str, list[str]] = {}
    env_in, scalars_in, lists_in = _decompose_settings(layer)

    prior_env = (
        prior_owned.get("env", {})
        if isinstance(prior_owned, dict) and isinstance(prior_owned.get("env"), dict)
        else {}
    )
    prior_scalars_raw = (
        prior_owned.get("scalars", {})
        if isinstance(prior_owned, dict) and isinstance(prior_owned.get("scalars"), dict)
        else {}
    )
    prior_scalar_paths = {
        _decode_path(k, rec) for k, rec in prior_scalars_raw.items() if isinstance(rec, dict)
    }

    if env_in:
        dst_env = res.get("env")
        if not isinstance(dst_env, dict):
            dst_env = {}
            res["env"] = dst_env
        for ek, ev in env_in.items():
            if ek in dst_env:
                if dst_env[ek] == ev:
                    continue
                if force or ek in prior_env:
                    owned["env"][ek] = {
                        "value": copy.deepcopy(ev),
                        "existed": True,
                        "previous": copy.deepcopy(dst_env[ek]),
                    }
                    dst_env[ek] = copy.deepcopy(ev)
            else:
                owned["env"][ek] = {
                    "value": copy.deepcopy(ev),
                    "existed": False,
                    "previous": None,
                }
                dst_env[ek] = copy.deepcopy(ev)

    for path, val in scalars_in.items():
        exists, cur_val = _get_at_path(res, path)
        skey = _encode_path(path)
        entry_meta: dict[str, Any] = {"value": copy.deepcopy(val)}
        if any("." in seg for seg in path):
            entry_meta["path"] = list(path)
        if exists:
            if cur_val == val:
                continue
            if force or path in prior_scalar_paths:
                entry_meta["existed"] = True
                entry_meta["previous"] = copy.deepcopy(cur_val)
                owned["scalars"][skey] = entry_meta
                _set_at_path(res, path, val)
        else:
            entry_meta["existed"] = False
            entry_meta["previous"] = None
            owned["scalars"][skey] = entry_meta
            _set_at_path(res, path, val)

    for path, items in lists_in.items():
        exists, cur_val = _get_at_path(res, path)
        if not exists or not isinstance(cur_val, list):
            cur_list: list[Any] = []
            _set_at_path(res, path, cur_list)
            _, cur_val = _get_at_path(res, path)
        added_items: list[Any] = []
        for item in items:
            if item not in cur_val:
                cur_val.append(copy.deepcopy(item))
                added_items.append(copy.deepcopy(item))
        if added_items:
            lkey = _encode_path(path)
            owned["lists"][lkey] = added_items
            if any("." in seg for seg in path):
                list_paths[lkey] = list(path)
    if list_paths:
        owned["list_paths"] = list_paths

    return res, owned


def _check_drop_refusals(
    live_settings: dict[str, Any],
    old_state: dict[str, Any] | None,
    base_dict: dict[str, Any] | None,
    profile_settings: dict[str, Any],
    *,
    repair_owned: bool = False,
    consented_paths: frozenset[tuple[str, ...]] = frozenset(),
) -> list[str]:
    refusals: list[str] = []
    old_owned = old_state.get("owned_settings", {}) if isinstance(old_state, dict) else {}
    old_base = old_state.get("owned_base", {}) if isinstance(old_state, dict) else {}

    old_mod_env = old_owned.get("env", {}) if isinstance(old_owned.get("env"), dict) else {}
    old_base_env = old_base.get("env", {}) if isinstance(old_base.get("env"), dict) else {}

    old_mod_scalars: dict[tuple[str, ...], Any] = {}
    if isinstance(old_owned.get("scalars"), dict):
        for k, rec in old_owned["scalars"].items():
            if isinstance(rec, dict):
                old_mod_scalars[_decode_path(k, rec)] = rec.get("value")

    old_base_scalars: dict[tuple[str, ...], Any] = {}
    if isinstance(old_base.get("scalars"), dict):
        for k, rec in old_base["scalars"].items():
            if isinstance(rec, dict):
                old_base_scalars[_decode_path(k, rec)] = rec.get("value")

    live_env = live_settings.get("env", {}) if isinstance(live_settings.get("env"), dict) else {}
    b_env, b_scalars, _ = _decompose_settings(base_dict) if base_dict is not None else ({}, {}, {})
    p_env, p_scalars, _ = _decompose_settings(profile_settings)

    for ek in sorted(set(b_env) | set(p_env)):
        if ek not in live_env:
            continue
        live_val = live_env[ek]
        in_base = ek in b_env
        in_prof = ek in p_env
        eff_val = p_env[ek] if in_prof else b_env[ek]

        if ek in old_mod_env:
            is_owned = repair_owned or live_val == old_mod_env[ek].get("value")
        elif ek in old_base_env:
            is_owned = live_val == old_base_env[ek].get("value")
        else:
            is_owned = False
        if is_owned:
            continue

        if live_val != eff_val:
            refusals.append(
                f"settings.json.env.{ek}: {json.dumps(live_val)} would become {json.dumps(eff_val)}"
            )
        elif in_base and in_prof and live_val != b_env[ek]:
            refusals.append(
                f"settings.json.env.{ek}: {json.dumps(live_val)} conflicts with --base value {json.dumps(b_env[ek])}"
            )

    for path in sorted(set(b_scalars) | set(p_scalars)):
        exists, live_val = _get_at_path(live_settings, path)
        if not exists:
            continue
        in_base = path in b_scalars
        in_prof = path in p_scalars
        eff_val = p_scalars[path] if in_prof else b_scalars[path]

        if path in consented_paths:
            continue
        if path in old_mod_scalars:
            is_owned = repair_owned or live_val == old_mod_scalars[path]
        elif path in old_base_scalars:
            is_owned = live_val == old_base_scalars[path]
        else:
            is_owned = False
        if is_owned:
            continue

        if live_val != eff_val:
            refusals.append(
                f"settings.json.{'.'.join(path)}: {json.dumps(live_val)} would become {json.dumps(eff_val)}"
            )
        elif in_base and in_prof and live_val != b_scalars[path]:
            refusals.append(
                f"settings.json.{'.'.join(path)}: {json.dumps(live_val)} conflicts with --base value {json.dumps(b_scalars[path])}"
            )

    return refusals


def _resolve_base(base_arg: str | None) -> tuple[str | None, str | None, dict[str, Any] | None]:
    if not base_arg:
        return None, None, None
    abs_base = os.path.realpath(os.path.expanduser(base_arg))
    data = load_json_dict(abs_base, "--base", usage_on_error=True)
    return abs_base, canonical_json_hash(data), data


def _read_json_if_dict(path: str) -> dict[str, Any] | None:
    if not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except _JSON_LOAD_ERRORS:
        return None


def _build_hardening_record(
    *,
    version: str,
    harness_ref: str,
    base_path: str | None,
    base_hash: str | None,
    owned_settings: dict[str, Any],
    owned_base: dict[str, Any],
    applied_at: str | None = None,
    allow_uncontained_windows: bool = False,
    sandbox_escape: str = SANDBOX_ESCAPE_OFF,
) -> dict[str, Any]:
    ts = applied_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record: dict[str, Any] = {
        "schema": HARDENING_SCHEMA,
        "version": version,
        "harness_ref": harness_ref,
        "applied_at": ts,
        "base_path": base_path,
        "base_hash": base_hash,
        "owned_settings": owned_settings,
        "owned_base": owned_base,
        SANDBOX_ESCAPE_FIELD: sandbox_escape,
    }
    if allow_uncontained_windows:
        record["allow_uncontained_windows"] = True
    return record


def _load_hardening_record(
    hardening_path: str,
    *,
    allow_corrupt: bool,
) -> tuple[dict[str, Any] | None, str | None]:
    if not os.path.lexists(hardening_path):
        return None, None
    try:
        return load_json_dict(hardening_path, HARDENING_FILENAME, usage_on_error=False), None
    except RefusalError as exc:
        if not allow_corrupt:
            raise
        return None, str(exc)


def _unlink_path_if_exists(path: str) -> None:
    if not os.path.lexists(path):
        return
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    else:
        os.unlink(path)


def _reconcile_pending_hardening(claude_dir: str, *, mutate: bool) -> dict[str, Any] | None:
    pending_path = os.path.join(claude_dir, HARDENING_PENDING_FILENAME)
    if not os.path.lexists(pending_path):
        return None
    pending: dict[str, Any] | None = None
    if not os.path.islink(pending_path) and os.path.isfile(pending_path):
        pending = _read_json_if_dict(pending_path)
    settings_path = os.path.join(claude_dir, "settings.json")
    if (
        isinstance(pending, dict)
        and pending.get("schema") == 1
        and isinstance(pending.get("target_settings_sha256"), str)
        and isinstance(pending.get("record"), dict)
        and pending["target_settings_sha256"] == _file_sha256_or_absent(settings_path)
    ):
        record = pending["record"]
        if mutate:
            hardening_path = os.path.join(claude_dir, HARDENING_FILENAME)
            atomic_write_text(
                hardening_path,
                json.dumps(record, indent=2, ensure_ascii=False) + "\n",
                mode=0o644,
            )
            _unlink_path_if_exists(pending_path)
        return record
    if mutate:
        _unlink_path_if_exists(pending_path)
    return None


def _hardening_record_needs_write(
    old_hardening: dict[str, Any] | None,
    new_record: dict[str, Any],
    corrupt_hardening_err: str | None,
) -> bool:
    if old_hardening is None or corrupt_hardening_err is not None:
        return True
    old_cmp = {k: v for k, v in old_hardening.items() if k not in VOLATILE_HARDENING_KEYS}
    new_cmp = {k: v for k, v in new_record.items() if k not in VOLATILE_HARDENING_KEYS}
    return old_cmp != new_cmp


def _collect_unresealed_plans(claude_dir: str) -> list[dict[str, Any]]:
    vdir = Path(claude_dir) / "verify-state"
    out: list[dict[str, Any]] = []
    if not vdir.is_dir():
        return out
    for ppath in sorted(vdir.glob("plan-*.json")):
        if ppath.is_dir() and not ppath.is_symlink():
            continue
        data = _read_json_if_dict(str(ppath))
        if not isinstance(data, dict):
            out.append(
                {
                    "plan_state": str(ppath),
                    "project_root": "",
                    "state_dir": "",
                    "ledger_path": "",
                    "corrupt_state": True,
                }
            )
            continue
        if data.get("needs_reseal"):
            sdir = str(data.get("state_dir") or "")
            proj_root = str(data.get("project_root") or "")
            ledger_path = str(Path(sdir) / "plan-ledger.json") if sdir else ""
            out.append(
                {
                    "plan_state": str(ppath),
                    "project_root": proj_root,
                    "state_dir": sdir,
                    "ledger_path": ledger_path,
                }
            )
    return out


def _collect_installed_plugins(claude_dir: str) -> list[dict[str, str]]:
    inst_path = Path(claude_dir) / "plugins" / "installed_plugins.json"
    data = _read_json_if_dict(str(inst_path))
    if not isinstance(data, dict):
        return []
    raw_plugins = data.get("plugins") if isinstance(data.get("plugins"), dict) else data
    out: list[dict[str, str]] = []
    for key in sorted(raw_plugins):
        if not isinstance(key, str):
            continue
        if not (
            key.endswith("@claude-harness")
            or key in ("verification", "plan-engine", "python-hooks")
        ):
            continue
        val = raw_plugins[key]
        entries = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            out.append(
                {
                    "name": key,
                    "version": str(entry.get("version") or "unknown"),
                    "installPath": str(entry.get("installPath") or ""),
                }
            )
    return out


def _hmac_key_info(claude_dir: str, *, platform_name: str | None = None) -> dict[str, Any]:
    win32 = _harness_platform.is_windows(platform_name)
    kpath = Path(claude_dir) / "verify-state" / "hmac.key"
    if not os.path.lexists(str(kpath)):
        return {
            "expected": not win32,
            "present": False,
            "path": str(kpath),
            "mode": None,
            "valid_length": False,
        }
    try:
        st = os.lstat(str(kpath))
        mode_str = "ntfs-default" if win32 else f"{stat.S_IMODE(st.st_mode):04o}"
        is_reg = stat.S_ISREG(st.st_mode)
        valid_len = is_reg and len(kpath.read_bytes()) == 32
    except OSError:
        return {
            "expected": not win32,
            "present": True,
            "path": str(kpath),
            "mode": None,
            "valid_length": False,
        }
    return {
        "expected": not win32,
        "present": True,
        "path": str(kpath),
        "mode": mode_str,
        "valid_length": valid_len,
    }


def cmd_harden(
    args: argparse.Namespace,
    *,
    _pre_swap_hook: Callable[[], None] | None = None,
) -> tuple[int, dict[str, Any]]:
    win32 = _harness_platform.is_windows()
    claude_dir = _resolve_claude_dir_arg(args.claude_dir)
    harness_dir = os.path.abspath(os.path.expanduser(args.harness_dir))
    home = str(Path(claude_dir).parent)
    escape_arg = getattr(args, "escape", None)
    if escape_arg is not None and escape_arg not in SANDBOX_ESCAPE_CHOICES:
        raise UsageError(
            f"--escape must be one of {', '.join(SANDBOX_ESCAPE_CHOICES)} (got {escape_arg!r})"
        )
    if win32 and escape_arg == SANDBOX_ESCAPE_PROMPT:
        raise UsageError(
            "--escape=prompt is not available on native Windows: hardened_no_sandbox has no OS "
            "sandbox to escape from. Use --escape=off (the default), or run inside WSL2 + bwrap."
        )

    # RM-7: Refuse if legacy v0.1.0/v0.2.0 artifacts remain
    legacy_findings = _harness_state.detect_legacy_v2(claude_dir)
    if legacy_findings:
        raise RefusalError(
            "Legacy v0.2.0 installation detected; run 'claude-harness migrate' before hardening:\n  - "
            + "\n  - ".join(legacy_findings)
        )

    hardening_path = os.path.join(claude_dir, HARDENING_FILENAME)
    reconciled_record = _reconcile_pending_hardening(claude_dir, mutate=not args.dry_run)
    corrupt_hardening_err: str | None = None
    if reconciled_record is not None:
        old_hardening: dict[str, Any] | None = reconciled_record
    else:
        old_hardening, corrupt_hardening_err = _load_hardening_record(
            hardening_path, allow_corrupt=bool(args.force)
        )

    # RM-5/RM-6: Refuse plain harden during degraded_drift; require --rotate-key
    cur_status, cur_missing = _harness_state.host_hardening_status(claude_dir)
    if cur_status == "degraded_drift" and not args.rotate_key:
        raise RefusalError(
            f"Host is in degraded_drift (missing controls: {', '.join(cur_missing)}; "
            "hmac.key exists on disk). Run 'claude-harness harden --rotate-key' to re-harden, "
            "purge untrusted caches, and rotate hmac.key."
        )

    prior_win32_opt_in = (
        isinstance(old_hardening, dict) and old_hardening.get("allow_uncontained_windows") is True
    )
    allow_win32 = bool(getattr(args, "allow_uncontained_windows", False)) or prior_win32_opt_in
    if win32 and not allow_win32:
        raise RefusalError(
            "Native Windows has no OS sandbox containment (no sandbox-exec or bwrap). "
            "Pass --allow-uncontained-windows to opt in to hardened_no_sandbox mode, "
            "or run inside WSL2 + bwrap."
        )

    # --escape omitted keeps the recorded mode (like --allow-uncontained-windows); a host
    # without a record, or with a pre-0.3.3 record, stays strict.
    if escape_arg is not None:
        sandbox_escape = escape_arg
    elif win32:
        sandbox_escape = SANDBOX_ESCAPE_OFF
    else:
        sandbox_escape = _record_sandbox_escape(old_hardening)

    profile_settings = build_hardening_profile(harness_dir, sandbox_escape=sandbox_escape)
    base_path, base_hash, base_dict = _resolve_base(args.base)

    settings_path = os.path.join(claude_dir, "settings.json")
    warnings: list[str] = []
    if corrupt_hardening_err is not None:
        warnings.append(f"--force: replacing invalid {HARDENING_FILENAME} ({corrupt_hardening_err})")
    live_settings: dict[str, Any] = {}
    if os.path.lexists(settings_path):
        try:
            live_settings = load_json_dict(settings_path, "settings.json", usage_on_error=False)
        except RefusalError as exc:
            if not args.force:
                raise
            live_settings = {}
            warnings.append(f"--force: replacing invalid live settings.json ({exc})")

    for item in _outdated_owned_exclusions(old_hardening, live_settings, profile_settings):
        warnings.append(
            f"replaced harness-owned sandbox.excludedCommands entry {item!r} from an earlier release "
            "with read-only and PR-creation gh subcommands"
        )

    refusals = _check_drop_refusals(
        live_settings,
        old_hardening,
        base_dict,
        profile_settings,
        repair_owned=bool(args.rotate_key) or (win32 and prior_win32_opt_in),
        # Asking for prompt mode is consent to flip allowUnsandboxedCommands to true.
        consented_paths=(
            frozenset({_ESCAPE_SCALAR_PATH})
            if sandbox_escape == SANDBOX_ESCAPE_PROMPT
            else frozenset()
        ),
    )
    if refusals and not args.force:
        raise RefusalError("\n".join(refusals))

    stripped = copy.deepcopy(live_settings)
    if isinstance(old_hardening, dict) and isinstance(old_hardening.get("owned_settings"), dict):
        stripped = _strip_owned_layer(
            stripped,
            old_hardening["owned_settings"],
            only_if_unchanged=not (args.force or args.rotate_key),
        )

    if base_dict is not None:
        old_owned_base = (
            old_hardening.get("owned_base")
            if isinstance(old_hardening, dict) and isinstance(old_hardening.get("owned_base"), dict)
            else None
        )
        if old_owned_base is not None:
            stripped = _strip_owned_layer(
                stripped, old_owned_base, only_if_unchanged=not args.force
            )
        post_base, new_owned_base = _apply_layer(
            stripped,
            base_dict,
            force=args.force,
            prior_owned=old_owned_base,
        )
        eff_base_path = base_path
        eff_base_hash = base_hash
    else:
        post_base = stripped
        if isinstance(old_hardening, dict) and isinstance(old_hardening.get("owned_base"), dict):
            new_owned_base = copy.deepcopy(old_hardening["owned_base"])
            eff_base_path = old_hardening.get("base_path")
            eff_base_hash = old_hardening.get("base_hash")
        else:
            new_owned_base = _empty_owned()
            eff_base_path = None
            eff_base_hash = None

    final_settings, new_owned_settings = _apply_layer(post_base, profile_settings, force=True)
    new_record = _build_hardening_record(
        version=_harness_version(harness_dir),
        harness_ref=args.harness_ref or "local",
        base_path=eff_base_path,
        base_hash=eff_base_hash,
        owned_settings=new_owned_settings,
        owned_base=new_owned_base,
        allow_uncontained_windows=(win32 and allow_win32),
        sandbox_escape=sandbox_escape,
    )

    kpath = _harness_state.verify_state_dir(home, claude_dir=claude_dir) / "hmac.key"
    if args.dry_run:
        return 0, {
            "status": "ok",
            "action": "harden",
            "dry_run": True,
            "claude_dir": claude_dir,
            "hardening_state": cur_status,
            "sandbox_escape": sandbox_escape,
            "hmac_key_path": str(kpath),
            "rotated_key": bool(args.rotate_key),
            "deleted_checks": [],
            "cleared_stops": [],
            "unresealed_plans": _collect_unresealed_plans(claude_dir),
            "resealed_plans": [],
            "backup_path": None,
            "warnings": warnings,
        }

    os.makedirs(claude_dir, exist_ok=True)
    deleted_checks: list[str] = []
    cleared_stops: list[str] = []
    if args.rotate_key:
        revoked = _harness_state.purge_untrusted_state_and_revoke_key(home, claude_dir=claude_dir)
        deleted_checks = list(revoked.get("deleted_checks", []))
        cleared_stops = list(revoked.get("cleared_stops", []))

    pending_path = os.path.join(claude_dir, HARDENING_PENDING_FILENAME)
    settings_changed = (
        (not os.path.isfile(settings_path))
        or os.path.islink(settings_path)
        or (final_settings != live_settings)
    )
    backup_path: str | None = None
    if settings_changed:
        settings_hash_before = _file_sha256_or_absent(settings_path)
        max_backups = getattr(args, "max_backups", 3)
        backup_ts = getattr(args, "backup_ts", None)
        settings_text = json.dumps(final_settings, indent=2, ensure_ascii=False) + "\n"
        target_sha = sha256_bytes(settings_text.encode("utf-8"))
        pending_payload = {
            "schema": 1,
            "target_settings_sha256": target_sha,
            "record": new_record,
        }
        fd, tmp_settings = tempfile.mkstemp(prefix=".settings.", dir=claude_dir)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(settings_text)
            if not win32:
                os.chmod(tmp_settings, 0o600)
            if _pre_swap_hook is not None:
                _pre_swap_hook()
            settings_hash_now = _file_sha256_or_absent(settings_path)
            if settings_hash_now != settings_hash_before:
                raise RefusalError(
                    f"refusing to overwrite {settings_path}: settings.json changed while harden was running"
                )
            backup_path = _backup_file(settings_path, max_backups=max_backups, backup_ts=backup_ts)
            atomic_write_text(
                pending_path,
                json.dumps(pending_payload, indent=2, ensure_ascii=False) + "\n",
                mode=0o644,
            )
            _harness_platform.atomic_replace(tmp_settings, settings_path)
        except BaseException:
            if os.path.lexists(tmp_settings):
                with contextlib.suppress(OSError):
                    os.unlink(tmp_settings)
            raise

        atomic_write_text(
            hardening_path,
            json.dumps(new_record, indent=2, ensure_ascii=False) + "\n",
            mode=0o644,
        )
        if os.path.lexists(pending_path):
            with contextlib.suppress(OSError):
                os.unlink(pending_path)
    else:
        if _hardening_record_needs_write(old_hardening, new_record, corrupt_hardening_err):
            atomic_write_text(
                hardening_path,
                json.dumps(new_record, indent=2, ensure_ascii=False) + "\n",
                mode=0o644,
            )
        if os.path.lexists(pending_path):
            with contextlib.suppress(OSError):
                os.unlink(pending_path)

    # Mint / rotate / reseal hmac.key ONLY after settings.json succeeded
    hardened_now, missing_now = (
        _harness_state.is_host_hardened_win32(claude_dir)
        if win32
        else _harness_state.is_host_hardened(claude_dir)
    )
    if not hardened_now:
        raise RefusalError(
            f"settings.json written, but host is still not hardened ({', '.join(missing_now)})"
        )

    if not win32:
        _harness_state.mint_hmac_key(home, rotate=bool(args.rotate_key), claude_dir=claude_dir)

    resealed_plans: list[dict[str, Any]] = []
    reseal_error: str | None = None
    if args.reseal_plans:
        try:
            resealed_plans = _harness_state.reseal_plans(home, claude_dir=claude_dir)
        except _RUNTIME_ERRORS as exc:
            reseal_error = str(exc)

    unresealed_plans = _collect_unresealed_plans(claude_dir)
    final_status, _ = _harness_state.host_hardening_status(claude_dir)
    actually_resealed = [r for r in resealed_plans if r.get("status") == "resealed"]
    failed_reseal = [
        r for r in resealed_plans if r.get("status") not in ("resealed", "already_sealed")
    ]
    if args.reseal_plans and (reseal_error is not None or failed_reseal or unresealed_plans):
        return 1, {
            "status": "partial_reseal_failure",
            "action": "harden",
            "dry_run": False,
            "claude_dir": claude_dir,
            "hardening_state": final_status,
            "sandbox_escape": sandbox_escape,
            "hmac_key_path": str(kpath),
            "rotated_key": bool(args.rotate_key),
            "deleted_checks": deleted_checks,
            "cleared_stops": cleared_stops,
            "unresealed_plans": unresealed_plans,
            "resealed_plans": resealed_plans,
            "resealed_count": len(actually_resealed),
            "failed_reseal_plans": failed_reseal,
            "recovery_action": "claude-harness harden --reseal-plans",
            "error": reseal_error,
            "backup_path": backup_path,
            "warnings": warnings,
        }

    return 0, {
        "status": "ok",
        "action": "harden",
        "dry_run": False,
        "claude_dir": claude_dir,
        "hardening_state": final_status,
        "sandbox_escape": sandbox_escape,
        "hmac_key_path": str(kpath),
        "rotated_key": bool(args.rotate_key),
        "deleted_checks": deleted_checks,
        "cleared_stops": cleared_stops,
        "unresealed_plans": unresealed_plans,
        "resealed_plans": resealed_plans,
        "backup_path": backup_path,
        "warnings": warnings,
    }


def _enumerate_plan_state_dirs(claude_dir: str) -> list[dict[str, Any]]:
    projects_dir = Path(claude_dir) / "plan-state" / "projects"
    out: list[dict[str, Any]] = []
    if not projects_dir.is_dir() or projects_dir.is_symlink():
        return out
    for entry in sorted(projects_dir.iterdir(), key=lambda p: p.name):
        if entry.is_symlink() or not entry.is_dir():
            continue
        ledger_path = entry / "plan-ledger.json"
        active = ledger_path.is_file()
        plan_id: str | None = None
        if active:
            data = _read_json_if_dict(str(ledger_path))
            if isinstance(data, dict):
                raw_id = data.get("plan_id")
                if isinstance(raw_id, str) and raw_id:
                    plan_id = raw_id
        archive_dir = entry / "archive"
        archive_count = 0
        if archive_dir.is_dir() and not archive_dir.is_symlink():
            with contextlib.suppress(OSError):
                archive_count = sum(
                    1
                    for item in archive_dir.iterdir()
                    if not item.name.startswith(".") and not item.is_symlink()
                )
        out.append(
            {
                "key": entry.name,
                "plan_id": plan_id,
                "active": active,
                "archive_count": archive_count,
            }
        )
    return out


def _format_plan_state_lines(claude_dir: str, entries: list[dict[str, Any]]) -> list[str]:
    plan_root = os.path.join(claude_dir, "plan-state")
    if not entries:
        return [f"Plan-state directory ({plan_root}) contains non-empty data."]
    lines = [f"Discovered plan-state entries under {plan_root}:"]
    for ent in entries:
        pid = ent.get("plan_id") or "(unknown)"
        lines.append(
            f"  - key={ent.get('key')} plan_id={pid} active={ent.get('active')} "
            f"archives={ent.get('archive_count', 0)}"
        )
    return lines


def _is_nonempty_plan_state(target: str, entries: list[dict[str, Any]]) -> bool:
    if not os.path.lexists(target):
        return False
    if os.path.islink(target) or not os.path.isdir(target):
        return True
    if entries:
        return True
    for dirpath, dirnames, filenames in os.walk(target, followlinks=False):
        if filenames:
            return True
        for dname in dirnames:
            if os.path.islink(os.path.join(dirpath, dname)):
                return True
    return False


def cmd_unharden(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    claude_dir = _resolve_claude_dir_arg(args.claude_dir)
    hardening_path = os.path.join(claude_dir, HARDENING_FILENAME)
    pending_path = os.path.join(claude_dir, HARDENING_PENDING_FILENAME)
    reconciled_record = _reconcile_pending_hardening(claude_dir, mutate=False)
    if reconciled_record is not None:
        record: dict[str, Any] | None = reconciled_record
    else:
        record, _ = _load_hardening_record(hardening_path, allow_corrupt=bool(args.force))
    settings_path = os.path.join(claude_dir, "settings.json")
    purge_state = bool(getattr(args, "purge_state", False) or getattr(args, "purge", False))
    purge_plan_state = bool(getattr(args, "purge_plan_state", False))
    yes_flag = bool(getattr(args, "yes", False))
    max_backups = getattr(args, "max_backups", 3)
    backup_ts = getattr(args, "backup_ts", None)

    settings_action = "unchanged"
    stripped_settings: dict[str, Any] | None = None
    if record is not None and os.path.isfile(settings_path) and isinstance(record.get("owned_settings"), dict):
        try:
            live_settings = load_json_dict(settings_path, "settings.json", usage_on_error=False)
        except RefusalError as exc:
            if not args.force:
                raise
            settings_action = f"skipped invalid JSON ({exc})"
        else:
            stripped = _strip_owned_layer(
                live_settings, record["owned_settings"], only_if_unchanged=not args.force
            )
            if stripped != live_settings:
                settings_action = "stripped_owned"
                stripped_settings = stripped
            elif not args.force:
                forced = _strip_owned_layer(live_settings, record["owned_settings"], only_if_unchanged=False)
                if forced != live_settings:
                    settings_action = "preserved_modified"

    plan_state_entries = _enumerate_plan_state_dirs(claude_dir) if purge_plan_state else []
    plan_targets = [
        os.path.join(claude_dir, pdir)
        for pdir in PURGE_PLAN_DIRS
        if os.path.lexists(os.path.join(claude_dir, pdir))
    ]
    purged_plan_state = bool(purge_plan_state and plan_targets)

    if (
        purged_plan_state
        and not args.dry_run
        and not (yes_flag or args.force)
        and any(_is_nonempty_plan_state(pt, plan_state_entries) for pt in plan_targets)
    ):
        if not sys.stdin.isatty():
            raise RefusalError(
                "refusing --purge-plan-state on non-interactive stdin without --yes or --force"
            )
        for line in _format_plan_state_lines(claude_dir, plan_state_entries):
            sys.stderr.write(line + "\n")
        sys.stderr.write("Delete plan-state/ permanently? [y/N] ")
        sys.stderr.flush()
        ans = sys.stdin.readline().strip().lower()
        if ans not in ("y", "yes"):
            raise RefusalError("aborted by user")

    if not args.dry_run and reconciled_record is not None:
        _reconcile_pending_hardening(claude_dir, mutate=True)
    if not args.dry_run and stripped_settings is not None:
        _backup_file(settings_path, max_backups=max_backups, backup_ts=backup_ts)
        atomic_write_text(
            settings_path,
            json.dumps(stripped_settings, indent=2, ensure_ascii=False) + "\n",
            mode=0o600,
        )

    removed_hardening_file = False
    if os.path.lexists(hardening_path) or (args.dry_run and reconciled_record is not None):
        removed_hardening_file = True
        if not args.dry_run:
            _unlink_path_if_exists(hardening_path)
    if not args.dry_run and os.path.lexists(pending_path):
        _unlink_path_if_exists(pending_path)

    purged_paths: list[str] = []
    if purge_state:
        for pdir in PURGE_VERIFY_DIRS:
            target = os.path.join(claude_dir, pdir)
            if os.path.lexists(target):
                purged_paths.append(pdir)
                if not args.dry_run:
                    _unlink_path_if_exists(target)

    if purged_plan_state and not args.dry_run:
        for target in plan_targets:
            _unlink_path_if_exists(target)

    status_str = (
        "ok"
        if (record is not None or purged_paths or purged_plan_state or removed_hardening_file)
        else "not_hardened"
    )
    return 0, {
        "status": status_str,
        "action": "unharden",
        "dry_run": bool(args.dry_run),
        "claude_dir": claude_dir,
        "settings_action": settings_action,
        "removed_hardening_file": removed_hardening_file,
        "purged_paths": purged_paths,
        "purged_plan_state": purged_plan_state,
        "plan_state_entries": plan_state_entries,
    }


def _legacy_hook_prefixes(claude_dir: str) -> tuple[str, ...]:
    cdir = claude_dir.replace("\\", "/").rstrip("/")
    abs_cdir = os.path.abspath(claude_dir).replace("\\", "/").rstrip("/")
    real_cdir = _harness_platform.canonical_path(claude_dir).replace("\\", "/").rstrip("/")
    return (
        "~/.claude/hooks/",
        "$HOME/.claude/hooks/",
        "${HOME}/.claude/hooks/",
        f"{cdir}/hooks/",
        f"{abs_cdir}/hooks/",
        f"{real_cdir}/hooks/",
    )


def _is_legacy_hook_command(cmd: str, prefixes: tuple[str, ...]) -> bool:
    cmd_norm = cmd.replace("\\", "/")
    for script in _harness_state.LEGACY_V2_HOOK_SCRIPTS:
        if any(f"{prefix}{script}" in cmd_norm for prefix in prefixes):
            return True
    return False


def _strip_legacy_settings_entries(
    settings: dict[str, Any],
    claude_dir: str,
    *,
    strip_v1_deny_rules: bool = False,
) -> tuple[dict[str, Any], list[str], bool]:
    res = copy.deepcopy(settings)
    prefixes = _legacy_hook_prefixes(claude_dir)
    stripped_hooks: list[str] = []
    stripped_env = False

    hooks = res.get("hooks")
    if isinstance(hooks, dict):
        new_events: dict[str, Any] = {}
        for event, groups in hooks.items():
            if not isinstance(groups, list):
                new_events[event] = groups
                continue
            new_groups: list[Any] = []
            for group in groups:
                if not isinstance(group, dict):
                    new_groups.append(group)
                    continue
                inner = group.get("hooks")
                if not isinstance(inner, list):
                    new_groups.append(group)
                    continue
                kept_inner: list[Any] = []
                for hk in inner:
                    cmd = hk.get("command") if isinstance(hk, dict) else None
                    if isinstance(cmd, str) and _is_legacy_hook_command(cmd, prefixes):
                        stripped_hooks.append(cmd)
                        continue
                    kept_inner.append(hk)
                if kept_inner:
                    g_copy = copy.deepcopy(group)
                    g_copy["hooks"] = kept_inner
                    new_groups.append(g_copy)
            if new_groups:
                new_events[event] = new_groups
        if new_events:
            res["hooks"] = new_events
        else:
            del res["hooks"]

    env = res.get("env")
    if isinstance(env, dict):
        cli_val = env.get("PLAN_ENGINE_CLI")
        if isinstance(cli_val, str):
            cli_norm = cli_val.replace("\\", "/")
            cli_targets = tuple(f"{prefix}ledger-cli.py" for prefix in prefixes)
            if any(target in cli_norm for target in cli_targets):
                del env["PLAN_ENGINE_CLI"]
                stripped_env = True
                if not env:
                    del res["env"]

    if strip_v1_deny_rules:
        perms = res.get("permissions")
        if isinstance(perms, dict) and isinstance(perms.get("deny"), list):
            new_deny = [r for r in perms["deny"] if r not in LEGACY_V1_DENY_RULES]
            if len(new_deny) != len(perms["deny"]):
                if new_deny:
                    perms["deny"] = new_deny
                else:
                    del perms["deny"]
                    if not perms:
                        del res["permissions"]

    return res, stripped_hooks, stripped_env


def _matches_legacy_agent_signature(rel: str, content: str) -> bool:
    fm_match = _FRONTMATTER_RE.match(content)
    fm = fm_match.group(1) if fm_match else ""
    if rel == "agents/blind-reviewer.md":
        if "name: blind-reviewer" in fm and (
            ".claude/hooks/guard_blind_reviewer.py" in fm
            or "omitClaudeMd: true" in fm
            or "clean-room code reviewer" in content
        ):
            return True
    elif rel == "agents/phase-verifier.md":
        if "name: phase-verifier" in fm and (
            ".claude/hooks/verifier-readonly-bash.sh" in fm
            or "You are an independent verifier." in content
            or "PLAN_ENGINE_CLI" in content
        ):
            return True
    elif rel == "agents/phase-implementer.md" and (
        "name: phase-implementer" in fm
        and (
            "You implement exactly one phase of the project's active plan." in content
            or ".claude/hooks/ack-reanchor.sh" in content
            or "PLAN_ENGINE_CLI" in content
        )
    ):
        return True
    return False


def _matches_legacy_skill_signature(skill_rel: str, skill_dir: Path) -> bool:
    if not skill_dir.is_dir() or skill_dir.is_symlink():
        return False
    skill_md = skill_dir / "SKILL.md"
    if not os.path.lexists(str(skill_md)) or skill_md.is_symlink() or not skill_md.is_file():
        return False
    try:
        content = skill_md.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False

    fm_match = _FRONTMATTER_RE.match(content)
    fm = fm_match.group(1) if fm_match else ""
    skill_name = skill_rel.split("/")[-1]
    if f"name: {skill_name}" not in fm:
        return False

    if skill_name == "plan-init":
        return (
            "PLAN_ENGINE_CLI" in content
            or "plan-ledger.schema.json" in content
            or "ledger-cli" in content
        )
    if skill_name == "plan-triage":
        return (
            "PLAN_ENGINE_CLI" in content
            or "plan-ledger.schema.json" in content
            or "ledger-cli" in content
        )
    if skill_name == "run-verify-gate":
        return "blind-reviewer" in content or "just check-fast" in content
    if skill_name == "verify-bootstrap":
        return (
            "verification-kit" in content
            or ".claude/verification.lock" in content
            or "Tier-1 deterministic verification" in content
        )
    return False


def _validate_manifest_structure(data: dict[str, Any], path: str) -> None:
    if "owned_files" in data:
        owned_files = data["owned_files"]
        if not isinstance(owned_files, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in owned_files.items()
        ):
            raise RefusalError(
                f"invalid legacy manifest ({path}): 'owned_files' must map string paths to string hashes"
            )
    if "owned_settings" in data and not isinstance(data["owned_settings"], dict):
        raise RefusalError(f"invalid legacy manifest ({path}): 'owned_settings' must be a JSON object")
    if "claude_md_markers" in data:
        markers = data["claude_md_markers"]
        if not isinstance(markers, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in markers.items()
        ):
            raise RefusalError(
                f"invalid legacy manifest ({path}): 'claude_md_markers' must map string names to string hashes"
            )


def _extract_plan_engine_marker_block(text: str) -> str | None:
    m = _PLAN_ENGINE_BLOCK_RE.search(text)
    if not m:
        return None
    return m.group(0).replace("\r\n", "\n").strip() + "\n"


def _remove_legacy_skill_files(skill_dir: Path, *, dry_run: bool) -> bool:
    if not os.path.lexists(str(skill_dir)):
        return False
    if skill_dir.is_symlink() or not skill_dir.is_dir():
        if not dry_run:
            skill_dir.unlink()
        return True
    removed_any = False
    skill_md = skill_dir / "SKILL.md"
    if os.path.lexists(str(skill_md)) and (skill_md.is_symlink() or not skill_md.is_dir()):
        removed_any = True
        if not dry_run:
            skill_md.unlink()
    pycache = skill_dir / "__pycache__"
    if os.path.lexists(str(pycache)) and pycache.is_dir() and not pycache.is_symlink():
        removed_any = True
        if not dry_run:
            shutil.rmtree(pycache, ignore_errors=True)
    if not dry_run:
        with contextlib.suppress(OSError):
            skill_dir.rmdir()
    return removed_any


def _strip_plan_engine_markers(text: str) -> tuple[str, bool]:
    if not _PLAN_ENGINE_MARKER_RE.search(text):
        return text, False
    # Replace one or more marker blocks cleanly, preserving surrounding text spacing
    cur = text
    while True:
        m = _PLAN_ENGINE_MARKER_RE.search(cur)
        if not m:
            break
        before = cur[: m.start()]
        after = cur[m.end() :]
        if before.strip() and after.strip():
            cur = before.rstrip("\r\n") + "\n\n" + after.lstrip("\r\n")
        elif before.strip():
            cur = before.rstrip("\r\n") + "\n"
        elif after.strip():
            cur = after.lstrip("\r\n")
        else:
            cur = ""
    return cur, True


def _cleanup_legacy_empty_dirs(claude_dir: str, rel_paths: list[str]) -> None:
    root_real = _harness_platform.canonical_path(claude_dir)
    for rel in rel_paths:
        parent = os.path.dirname(os.path.join(claude_dir, rel))
        while parent:
            parent_real = _harness_platform.canonical_path(parent)
            if parent_real == root_real or not _harness_platform.is_under(parent_real, root_real):
                break
            rel_parent = os.path.relpath(parent_real, root_real).replace(os.sep, "/")
            top = rel_parent.split("/")[0]
            if top not in LEGACY_CLEANUP_PARENTS:
                break
            pycache = os.path.join(parent, "__pycache__")
            if os.path.isdir(pycache) and not os.path.islink(pycache):
                shutil.rmtree(pycache, ignore_errors=True)
            try:
                os.rmdir(parent)
            except OSError:
                break
            parent = os.path.dirname(parent)


def cmd_migrate(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    claude_dir = _resolve_claude_dir_arg(args.claude_dir)
    manifest_path = os.path.join(claude_dir, LEGACY_MANIFEST_FILENAME)
    settings_path = os.path.join(claude_dir, "settings.json")
    claude_md_path = os.path.join(claude_dir, "CLAUDE.md")
    max_backups = getattr(args, "max_backups", 3)
    backup_ts = getattr(args, "backup_ts", None)

    manifest: dict[str, Any] | None = None
    warnings: list[str] = []
    ignored_invalid_manifest = False
    if os.path.lexists(manifest_path):
        try:
            manifest = load_json_dict(manifest_path, LEGACY_MANIFEST_FILENAME, usage_on_error=False)
            _validate_manifest_structure(manifest, manifest_path)
        except RefusalError as exc:
            if not args.force:
                raise
            ignored_invalid_manifest = True
            warnings.append(f"--force: ignoring invalid legacy manifest ({exc})")
            manifest = None

    live_settings: dict[str, Any] | None = None
    if os.path.lexists(settings_path):
        live_settings = load_json_dict(settings_path, "settings.json", usage_on_error=False)

    orig_md: str | None = None
    if os.path.lexists(claude_md_path) and os.path.isfile(claude_md_path):
        try:
            orig_md = Path(claude_md_path).read_text(encoding="utf-8").replace("\r\n", "\n")
        except _CLAUDE_MD_READ_ERRORS as exc:
            raise RefusalError(f"cannot read CLAUDE.md ({claude_md_path}): {exc}") from exc

    override_custom = bool(args.force and not ignored_invalid_manifest)
    removed_files: list[str] = []
    skipped_modified: list[str] = []
    skipped_custom: list[str] = []
    manifest_handled_skills: set[str] = set()

    # 1. Remove manifest-tracked owned_files (excluding plan-state / verify-state)
    owned_files = manifest.get("owned_files") if isinstance(manifest, dict) else None
    if isinstance(owned_files, dict):
        for rel, expected_sha in sorted(owned_files.items()):
            try:
                safe_rel = validate_rel_path(rel, "manifest.owned_files")
            except UsageError:
                continue
            top = safe_rel.split("/")[0]
            if top in PURGE_VERIFY_DIRS or top in PURGE_PLAN_DIRS:
                continue
            target = os.path.join(claude_dir, safe_rel)
            if not os.path.lexists(target):
                continue
            if os.path.isdir(target) and not os.path.islink(target):
                continue
            if os.path.islink(target):
                if not override_custom:
                    skipped_custom.append(safe_rel)
                    warnings.append(f"skipping symlinked legacy path: {safe_rel} (use --force to remove)")
                    continue
            elif (
                not override_custom
                and os.path.isfile(target)
                and isinstance(expected_sha, str)
                and sha256_file(target) != expected_sha
            ):
                skipped_modified.append(safe_rel)
                warnings.append(f"skipping locally modified legacy file: {safe_rel}")
                continue
            removed_files.append(safe_rel)
            if not args.dry_run:
                os.unlink(target)
            for sd in LEGACY_SKILL_DIRS:
                if safe_rel == f"{sd}/SKILL.md":
                    manifest_handled_skills.add(sd)
                    break

    # 2. Signature-matched legacy agents & skills (catches manifest-deleted or partial states)
    for rel in LEGACY_AGENT_PATHS:
        if rel in removed_files or rel in skipped_modified or rel in skipped_custom:
            continue
        target = os.path.join(claude_dir, rel)
        if not os.path.lexists(target):
            continue
        if os.path.isdir(target) and not os.path.islink(target):
            continue
        if os.path.islink(target) or not os.path.isfile(target):
            if override_custom:
                removed_files.append(rel)
                if not args.dry_run:
                    os.unlink(target)
            else:
                skipped_custom.append(rel)
                warnings.append(f"skipping unrecognized/custom agent entry: {rel}")
            continue
        text = Path(target).read_text(encoding="utf-8", errors="replace")
        if override_custom or _matches_legacy_agent_signature(rel, text):
            removed_files.append(rel)
            if not args.dry_run:
                os.unlink(target)
        else:
            skipped_custom.append(rel)
            warnings.append(f"skipping unrecognized/custom agent file: {rel} (use --force to remove)")

    for skill_rel in LEGACY_SKILL_DIRS:
        if skill_rel in manifest_handled_skills or any(
            f.startswith(skill_rel + "/") for f in skipped_modified
        ):
            continue
        sdir = Path(claude_dir) / skill_rel
        if not os.path.lexists(str(sdir)):
            continue
        if override_custom or _matches_legacy_skill_signature(skill_rel, sdir):
            if _remove_legacy_skill_files(sdir, dry_run=args.dry_run):
                removed_files.append(skill_rel)
        else:
            skipped_custom.append(skill_rel)
            warnings.append(f"skipping unrecognized/custom skill dir: {skill_rel} (use --force to remove)")

    if not args.dry_run and removed_files:
        _cleanup_legacy_empty_dirs(claude_dir, removed_files)
        for pdir in LEGACY_CLEANUP_PARENTS:
            p_abs = Path(claude_dir) / pdir
            if p_abs.is_dir() and not p_abs.is_symlink():
                pycache = p_abs / "__pycache__"
                if pycache.is_dir() and not pycache.is_symlink():
                    shutil.rmtree(pycache, ignore_errors=True)
                with contextlib.suppress(OSError):
                    p_abs.rmdir()

    # 3. Clean settings.json (manifest owned_settings if present + all 19 legacy hooks + env.PLAN_ENGINE_CLI)
    settings_action = "unchanged"
    stripped_hooks_count = 0
    stripped_plan_engine_cli = False
    if live_settings is not None:
        updated = copy.deepcopy(live_settings)
        if isinstance(manifest, dict) and isinstance(manifest.get("owned_settings"), dict):
            updated = _strip_owned_layer(
                updated, manifest["owned_settings"], only_if_unchanged=not override_custom
            )
        updated, stripped_hooks, stripped_plan_engine_cli = _strip_legacy_settings_entries(
            updated, claude_dir, strip_v1_deny_rules=(manifest is None)
        )
        stripped_hooks_count = len(stripped_hooks)
        if updated != live_settings:
            settings_action = "migrated"
            if not args.dry_run:
                _backup_file(settings_path, max_backups=max_backups, backup_ts=backup_ts)
                atomic_write_text(
                    settings_path,
                    json.dumps(updated, indent=2, ensure_ascii=False) + "\n",
                    mode=0o600,
                )

    # 4. Strip <!-- plan-engine:begin ... -->...<!-- plan-engine:end --> from CLAUDE.md
    claude_md_action = "unchanged"
    if orig_md is not None:
        live_block = _extract_plan_engine_marker_block(orig_md)
        if live_block is not None:
            preserve_modified_md = False
            if (
                not override_custom
                and isinstance(manifest, dict)
                and isinstance(manifest.get("claude_md_markers"), dict)
            ):
                expected_block_sha = manifest["claude_md_markers"].get("plan-engine")
                if (
                    isinstance(expected_block_sha, str)
                    and sha256_bytes(live_block.encode("utf-8")) != expected_block_sha
                ):
                    preserve_modified_md = True
            if preserve_modified_md:
                claude_md_action = "preserved_modified"
                warnings.append(
                    "skipping locally modified CLAUDE.md plan-engine block (use --force to strip)"
                )
            else:
                new_md, stripped_marker = _strip_plan_engine_markers(orig_md)
                if stripped_marker:
                    if not new_md.strip():
                        claude_md_action = "deleted"
                        if not args.dry_run:
                            _backup_file(claude_md_path, max_backups=max_backups, backup_ts=backup_ts)
                            os.unlink(claude_md_path)
                    else:
                        claude_md_action = "stripped_markers"
                        if not args.dry_run:
                            _backup_file(claude_md_path, max_backups=max_backups, backup_ts=backup_ts)
                            atomic_write_text(claude_md_path, new_md.rstrip("\n") + "\n", mode=0o644)

    # 5. Retain trimmed manifest for modified legacy agents/skills or delete legacy manifest
    removed_manifest = False
    blocking_modified: dict[str, str] = {}
    if manifest is not None and isinstance(owned_files, dict):
        blocking_modified = {
            rel: owned_files[rel]
            for rel in skipped_modified
            if rel in LEGACY_AGENT_PATHS or any(rel.startswith(sd + "/") for sd in LEGACY_SKILL_DIRS)
        }
    if blocking_modified:
        trimmed = {
            "schema": 1,
            "version": manifest.get("version", "0.2.0") if isinstance(manifest, dict) else "0.2.0",
            "owned_files": blocking_modified,
        }
        if not args.dry_run:
            atomic_write_text(
                manifest_path,
                json.dumps(trimmed, indent=2, ensure_ascii=False) + "\n",
                mode=0o644,
            )
        removed_manifest = False
        protected_list = ", ".join(sorted(blocking_modified))
        warnings.append(
            f"retaining trimmed {LEGACY_MANIFEST_FILENAME} so modified legacy agent/skill path(s) "
            f"({protected_list}) remain protected until edited/removed or 'claude-harness migrate --force' is run"
        )
    elif os.path.lexists(manifest_path):
        removed_manifest = True
        if not args.dry_run:
            os.unlink(manifest_path)

    return 0, {
        "status": "ok",
        "action": "migrate",
        "dry_run": bool(args.dry_run),
        "claude_dir": claude_dir,
        "removed_files": removed_files,
        "skipped_modified": skipped_modified,
        "skipped_custom": skipped_custom,
        "stripped_hooks_count": stripped_hooks_count,
        "stripped_plan_engine_cli": stripped_plan_engine_cli,
        "settings_action": settings_action,
        "claude_md_action": claude_md_action,
        "removed_manifest": removed_manifest,
        "warnings": warnings,
    }


def cmd_check(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    win32 = _harness_platform.is_windows()
    claude_dir = _resolve_claude_dir_arg(args.claude_dir)
    harness_dir = os.path.abspath(os.path.expanduser(args.harness_dir))
    hardening_path = os.path.join(claude_dir, HARDENING_FILENAME)

    legacy_findings = _harness_state.detect_legacy_v2(claude_dir)
    if legacy_findings:
        raise RefusalError(
            "Legacy v0.2.0 installation detected; run 'claude-harness migrate' before checking:\n  - "
            + "\n  - ".join(legacy_findings)
        )

    base_path, base_hash, base_dict = _resolve_base(args.base)
    reconciled_record = _reconcile_pending_hardening(claude_dir, mutate=False)
    old_hardening = (
        reconciled_record if reconciled_record is not None else _read_json_if_dict(hardening_path)
    )
    sandbox_escape = _record_sandbox_escape(old_hardening)

    h_state, missing_controls = _harness_state.host_hardening_status(claude_dir)
    drift_items: list[str] = []
    diffs: list[str] = []

    if win32 and sandbox_escape == SANDBOX_ESCAPE_PROMPT:
        drift_items.append(
            f"unsupported: {HARDENING_FILENAME} records sandbox_escape=prompt on native Windows"
        )
        sandbox_escape = SANDBOX_ESCAPE_OFF
    # The expected profile follows the recorded mode, so check flags a strict settings.json under
    # a prompt record and a prompt-mode settings.json under an off record.
    profile_settings = build_hardening_profile(harness_dir, sandbox_escape=sandbox_escape)

    expected_state = "hardened_no_sandbox" if win32 else "hardened"
    if h_state != expected_state:
        for ctrl in missing_controls:
            drift_items.append(f"missing control: {ctrl}")

    key_info = _hmac_key_info(claude_dir)
    if win32:
        if key_info["present"]:
            drift_items.append("unexpected: verify-state/hmac.key present on native Windows")
    else:
        if not key_info["present"]:
            drift_items.append("missing: verify-state/hmac.key")
        elif not key_info["valid_length"]:
            drift_items.append("invalid: verify-state/hmac.key (must be 32-byte regular file)")
        elif key_info["mode"] != "0600":
            drift_items.append(f"mode drift: verify-state/hmac.key ({key_info['mode']} != 0600)")

    if old_hardening is None:
        drift_items.append(f"missing: {HARDENING_FILENAME}")
    elif old_hardening.get("schema") != HARDENING_SCHEMA:
        drift_items.append(f"schema mismatch: {HARDENING_FILENAME} (expected {HARDENING_SCHEMA})")
    elif win32 and old_hardening.get("allow_uncontained_windows") is not True:
        drift_items.append(f"missing opt-in: {HARDENING_FILENAME} (allow_uncontained_windows != true)")

    settings_path = os.path.join(claude_dir, "settings.json")
    if not os.path.isfile(settings_path):
        if "missing control: settings.json missing or invalid" not in drift_items:
            drift_items.append("missing: settings.json")
    else:
        try:
            live_settings = load_json_dict(settings_path, "settings.json", usage_on_error=False)
        except RefusalError as exc:
            drift_items.append(str(exc))
        else:
            for item in _outdated_owned_exclusions(old_hardening, live_settings, profile_settings):
                drift_items.append(
                    f"outdated: sandbox.excludedCommands has {item!r} from an earlier claude-harness "
                    "release (runs every gh command unsandboxed); re-run 'claude-harness harden'"
                )
            stripped = copy.deepcopy(live_settings)
            if isinstance(old_hardening, dict) and isinstance(old_hardening.get("owned_settings"), dict):
                stripped = _strip_owned_layer(stripped, old_hardening["owned_settings"])
            if base_dict is not None:
                if isinstance(old_hardening, dict) and isinstance(old_hardening.get("owned_base"), dict):
                    stripped = _strip_owned_layer(
                        stripped, old_hardening["owned_base"], only_if_unchanged=True
                    )
                post_base, _ = _apply_layer(stripped, base_dict, force=True)
            else:
                post_base = stripped
            expected_settings, _ = _apply_layer(post_base, profile_settings, force=True)
            if canonicalize_json(live_settings) != canonicalize_json(expected_settings):
                drift_items.append("differs: settings.json")
                live_pretty = json.dumps(
                    canonicalize_json(live_settings), indent=2, ensure_ascii=False
                ).splitlines()
                exp_pretty = json.dumps(
                    canonicalize_json(expected_settings), indent=2, ensure_ascii=False
                ).splitlines()
                diffs.extend(
                    difflib.unified_diff(
                        live_pretty,
                        exp_pretty,
                        fromfile="live/settings.json",
                        tofile="expected/settings.json",
                        lineterm="",
                    )
                )

    _ = base_path, base_hash
    has_drift = bool(drift_items)
    payload: dict[str, Any] = {
        "status": "drift" if has_drift else "clean",
        "action": "check",
        "claude_dir": claude_dir,
        "hardening_state": h_state,
        "sandbox_escape": sandbox_escape,
        "missing_controls": missing_controls,
        "drift": has_drift,
        "drift_items": drift_items,
        "diffs": diffs,
    }
    return (1 if has_drift else 0), payload


def _project_key(root: str) -> str:
    key_str = _harness_platform.path_key_str(root)
    base_src = root.replace("\\", "/").rstrip("/")
    base = re.sub(r"[^A-Za-z0-9._-]", "-", os.path.basename(base_src) or "root")[:40]
    digest = hashlib.sha256(key_str.encode("utf-8", "surrogateescape")).hexdigest()[:10]
    return f"{base}-{digest}"


def _resolve_git_root(path_canon: str) -> str:
    if os.path.isdir(path_canon):
        try:
            out = subprocess.run(
                ["git", "-C", path_canon, "rev-parse", "--show-toplevel"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                **_harness_platform.UTF8_SUBPROCESS_KWARGS,
            )
            if out.returncode == 0 and out.stdout.strip():
                return _harness_platform.canonical_path(out.stdout.strip())
        except (OSError, subprocess.SubprocessError):
            pass
    cur = path_canon
    while True:
        if os.path.lexists(os.path.join(cur, ".git")):
            return cur
        parent = os.path.dirname(cur)
        if parent == cur:
            return path_canon
        cur = parent


def _resolve_reseal_target(target_arg: str, claude_dir: str) -> str:
    if not isinstance(target_arg, str) or not target_arg.strip():
        raise UsageError("reseal-plan target cannot be empty")
    expanded = os.path.expanduser(target_arg)
    if _harness_platform.is_windows():
        expanded = _harness_platform.msys_to_win_path(expanded, force_win32=True)
    cand = Path(expanded)
    if cand.name == "plan-ledger.json":
        if not cand.is_file():
            raise UsageError(f"plan-ledger.json not found: {target_arg}")
        return _harness_platform.canonical_path(str(cand.parent))
    if not cand.exists():
        raise UsageError(f"target path does not exist: {target_arg}")
    if cand.is_file():
        raise UsageError(f"target file must be plan-ledger.json, got: {target_arg}")
    if cand.is_dir() and (cand / "plan-ledger.json").is_file():
        return _harness_platform.canonical_path(str(cand))

    cand_canon = _harness_platform.canonical_path(expanded)
    root = _resolve_git_root(cand_canon)
    key = _project_key(root)
    state_dir = Path(claude_dir) / "plan-state" / "projects" / key
    ledger_path = state_dir / "plan-ledger.json"
    if not ledger_path.is_file():
        raise UsageError(
            f"no plan-ledger.json found for target {target_arg!r} (checked {ledger_path})"
        )
    return _harness_platform.canonical_path(str(state_dir))


def _find_plan_engine_hooks_dir(claude_dir: str, harness_dir: str) -> str | None:
    local_hooks = Path(harness_dir) / "plugins" / "plan-engine" / "hooks"
    if (local_hooks / "plan_engine" / "render.py").is_file():
        return str(local_hooks)
    inst_path = Path(claude_dir) / "plugins" / "installed_plugins.json"
    data = _read_json_if_dict(str(inst_path))
    if isinstance(data, dict):
        raw_plugins = data.get("plugins") if isinstance(data.get("plugins"), dict) else data
        if isinstance(raw_plugins, dict):
            for key in ("plan-engine@claude-harness", "plan-engine"):
                val = raw_plugins.get(key)
                entries = val if isinstance(val, list) else ([val] if isinstance(val, dict) else [])
                for entry in entries:
                    if not isinstance(entry, dict):
                        continue
                    ip = entry.get("installPath")
                    if not isinstance(ip, str) or not ip:
                        continue
                    ip_norm = ip.replace("\\", "/")
                    if ip_norm == "~" or ip_norm.startswith("~/"):
                        ip_norm = _harness_platform.resolve_home() + ip_norm[1:]
                    elif _harness_platform.is_windows():
                        ip_norm = _harness_platform.msys_to_win_path(ip_norm)
                    cand = Path(ip_norm) / "hooks"
                    if (cand / "plan_engine" / "render.py").is_file():
                        return str(cand)
    return None


def _refresh_reconcile_checkpoint(
    state_dir: str,
    claude_dir: str,
    harness_dir: str,
    project_root: str,
) -> bool:
    cp_path = Path(state_dir) / "reconcile-checkpoint.md"
    if not cp_path.is_file() or cp_path.is_symlink():
        return False

    hooks_dir = _find_plan_engine_hooks_dir(claude_dir, harness_dir)
    if hooks_dir is not None:
        import importlib

        added_path = False
        old_cdir = os.environ.get("CLAUDE_DIR")
        old_plan_home = os.environ.get("CLAUDE_PLAN_STATE_HOME")
        try:
            os.environ["CLAUDE_DIR"] = claude_dir
            os.environ["CLAUDE_PLAN_STATE_HOME"] = str(Path(claude_dir) / "plan-state")
            if hooks_dir not in sys.path:
                sys.path.insert(0, hooks_dir)
                added_path = True
            plan_core = importlib.import_module("plan_engine.core")
            plan_render = importlib.import_module("plan_engine.render")
            ledger = plan_core.read_json(os.path.join(state_dir, plan_core.LEDGER))
            if isinstance(ledger, dict):
                proj = plan_core.Project.__new__(plan_core.Project)
                proj.root = project_root or state_dir
                proj.cwd = proj.root
                proj.is_git = bool(project_root and os.path.lexists(os.path.join(project_root, ".git")))
                proj.key = os.path.basename(state_dir)
                proj.state_dir = state_dir
                proj.shipped_state = None
                plan_render.write_checkpoint(proj, ledger, tampered=False)
                return True
        except (
            ImportError,
            OSError,
            KeyError,
            TypeError,
            ValueError,
            AttributeError,
            subprocess.SubprocessError,
        ):
            pass
        finally:
            if added_path and hooks_dir in sys.path:
                sys.path.remove(hooks_dir)
            if old_cdir is None:
                os.environ.pop("CLAUDE_DIR", None)
            else:
                os.environ["CLAUDE_DIR"] = old_cdir
            if old_plan_home is None:
                os.environ.pop("CLAUDE_PLAN_STATE_HOME", None)
            else:
                os.environ["CLAUDE_PLAN_STATE_HOME"] = old_plan_home

    try:
        orig_text = cp_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    tamper_markers = (
        "!! LEDGER TAMPER DETECTED",
        "plan-ledger.json was modified outside ledger-cli.py",
        "No trusted restore snapshot exists",
    )
    if not any(marker in orig_text for marker in tamper_markers):
        return False
    cleaned: list[str] = []
    for line in orig_text.splitlines():
        if "!! LEDGER TAMPER DETECTED" in line:
            continue
        if (
            "plan-ledger.json was modified outside ledger-cli.py" in line
            or "No trusted restore snapshot exists" in line
        ):
            cleaned.append("Plan resealed via claude-harness reseal-plan.")
        else:
            cleaned.append(line)
    atomic_write_text(str(cp_path), "\n".join(cleaned).rstrip("\n") + "\n", mode=0o644)
    return True


def _format_reseal_inspection(res: dict[str, Any], diff_text: str) -> list[str]:
    summary = res.get("summary") or {}
    plan_id = summary.get("plan_id") or "(unknown)"
    active_phase = summary.get("active_phase_id")
    lines = [
        f"Plan: {plan_id} (active_phase={active_phase})",
        f"Project: {res.get('project_root') or '(unknown)'}",
        f"State dir: {res.get('state_dir')}",
        f"Ledger: {res.get('ledger_path')}",
        (
            f"ADRs: {summary.get('adr_count', 0)} | "
            f"Preserved verdicts: {res.get('preserved_verdicts', 0)} | "
            f"Preserved gate passes: {res.get('preserved_gate_passes', 0)}"
        ),
    ]
    if res.get("has_previous_snapshot"):
        if diff_text:
            lines.append("Changes since last host-sealed snapshot:")
            lines.extend(diff_text.splitlines())
        else:
            lines.append("No byte changes since last host-sealed snapshot (re-signing metadata/key).")
            lines.append("Phases:")
            for ph in summary.get("phases") or []:
                lines.append(
                    f"  - {ph.get('id')}: status={ph.get('status')} "
                    f"criteria={ph.get('passed')}/{ph.get('total')}"
                )
    else:
        lines.append("No previous host-sealed snapshot found; current ledger summary:")
        lines.append("Phases:")
        for ph in summary.get("phases") or []:
            lines.append(
                f"  - {ph.get('id')}: status={ph.get('status')} "
                f"criteria={ph.get('passed')}/{ph.get('total')}"
            )
    return lines


def cmd_reseal_plan(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    claude_dir = _resolve_claude_dir_arg(args.claude_dir)
    harness_dir = os.path.abspath(os.path.expanduser(args.harness_dir))
    home = str(Path(claude_dir).parent)
    target_arg = getattr(args, "target", ".") or "."
    state_dir = _resolve_reseal_target(target_arg, claude_dir)

    try:
        preview = _harness_state.reseal_single_plan(
            home, state_dir, claude_dir=claude_dir, dry_run=True
        )
    except (PermissionError, ValueError) as exc:
        raise RefusalError(str(exc)) from exc

    diff_text = ""
    if preview.get("has_previous_snapshot") and preview.get("previous_text") is not None:
        diff_lines = list(
            difflib.unified_diff(
                str(preview["previous_text"]).splitlines(),
                str(preview["current_text"]).splitlines(),
                fromfile="sealed/plan-ledger.json",
                tofile="current/plan-ledger.json",
                lineterm="",
            )
        )
        diff_text = "\n".join(diff_lines)

    def _build_payload(
        res: dict[str, Any],
        *,
        dry_run: bool,
        checkpoint_refreshed: bool,
    ) -> dict[str, Any]:
        return {
            "status": res["status"],
            "action": "reseal-plan",
            "dry_run": dry_run,
            "claude_dir": claude_dir,
            "plan_state": res["plan_state"],
            "state_dir": res["state_dir"],
            "project_root": res["project_root"],
            "ledger_path": res["ledger_path"],
            "has_previous_snapshot": res["has_previous_snapshot"],
            "diff": diff_text,
            "summary": res["summary"],
            "preserved_verdicts": res["preserved_verdicts"],
            "preserved_gate_passes": res["preserved_gate_passes"],
            "checkpoint_refreshed": checkpoint_refreshed,
        }

    if preview["status"] == "already_sealed":
        return 0, _build_payload(preview, dry_run=bool(args.dry_run), checkpoint_refreshed=False)

    if args.dry_run:
        return 0, _build_payload(preview, dry_run=True, checkpoint_refreshed=False)

    if not getattr(args, "yes", False):
        if not sys.stdin.isatty():
            raise RefusalError(
                "refusing reseal-plan on non-interactive stdin without --yes; "
                "inspect with --dry-run and pass --yes to confirm"
            )
        for line in _format_reseal_inspection(preview, diff_text):
            sys.stderr.write(line + "\n")
        sys.stderr.write("Reseal this plan? [y/N] ")
        sys.stderr.flush()
        ans = sys.stdin.readline().strip().lower()
        if ans not in ("y", "yes"):
            raise RefusalError("aborted by user")

    try:
        final_res = _harness_state.reseal_single_plan(
            home, state_dir, claude_dir=claude_dir, dry_run=False
        )
    except (PermissionError, ValueError) as exc:
        raise RefusalError(str(exc)) from exc

    checkpoint_refreshed = _refresh_reconcile_checkpoint(
        final_res["state_dir"],
        claude_dir,
        harness_dir,
        final_res["project_root"],
    )
    return 0, _build_payload(
        final_res,
        dry_run=False,
        checkpoint_refreshed=checkpoint_refreshed,
    )


def cmd_status(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    win32 = _harness_platform.is_windows()
    claude_dir = _resolve_claude_dir_arg(args.claude_dir)
    home = str(Path(claude_dir).parent)
    hardening_path = os.path.join(claude_dir, HARDENING_FILENAME)
    reconciled_record = _reconcile_pending_hardening(claude_dir, mutate=False)
    record = reconciled_record if reconciled_record is not None else _read_json_if_dict(hardening_path)

    h_state, missing_controls = _harness_state.host_hardening_status(claude_dir)
    key_info = _hmac_key_info(claude_dir)
    plugins = _collect_installed_plugins(claude_dir)
    legacy_findings = _harness_state.detect_legacy_v2(claude_dir)
    audited = _harness_state.audit_sealed_plans(home, claude_dir=claude_dir)
    unresealed_plans = [
        {
            "plan_state": item["plan_state"],
            "project_root": item["project_root"],
            "state_dir": item["state_dir"],
            "ledger_path": item["ledger_path"],
        }
        for item in audited
        if item.get("issue") == "needs_reseal"
    ]
    tampered_plans = [
        item
        for item in audited
        if item.get("issue")
        in ("hmac_mismatch", "digest_mismatch", "missing_ledger", "corrupt_ledger", "corrupt_state")
    ]

    return 0, {
        "status": "ok",
        "action": "status",
        "claude_dir": claude_dir,
        "hardened": h_state == "hardened",
        "os_sandbox": not win32,
        "hardening_state": h_state,
        "sandbox_escape": _record_sandbox_escape(record),
        "missing_controls": missing_controls,
        "hmac_key": key_info,
        "hardening_file_present": record is not None,
        "version": record.get("version") if record else None,
        "applied_at": record.get("applied_at") if record else None,
        "plugins": plugins,
        "legacy_findings": legacy_findings,
        "unresealed_plans": unresealed_plans,
        "tampered_plans": tampered_plans,
        "settings_exists": os.path.isfile(os.path.join(claude_dir, "settings.json")),
    }


def _format_human(payload: dict[str, Any]) -> str:
    action = payload.get("action")
    if action == "harden":
        prefix = "[dry-run] " if payload.get("dry_run") else ""
        lines = [
            f"{prefix}hardening_state: {payload.get('hardening_state')} ({payload.get('claude_dir')})"
        ]
        if payload.get("sandbox_escape") == SANDBOX_ESCAPE_PROMPT:
            lines.append(
                f"{prefix}sandbox_escape: prompt (each sandbox escape asks you first; "
                "an approved command runs outside the sandbox)"
            )
        if payload.get("rotated_key"):
            lines.append(
                f"rotated hmac.key (deleted {len(payload.get('deleted_checks', []))} check cache(s), "
                f"cleared {len(payload.get('cleared_stops', []))} stop state(s))"
            )
        resealed = payload.get("resealed_plans") or []
        resealed_count = sum(1 for r in resealed if isinstance(r, dict) and r.get("status") == "resealed")
        if resealed_count:
            lines.append(f"resealed plans: {resealed_count}")
        failed_reseal = payload.get("failed_reseal_plans") or []
        if failed_reseal:
            lines.append("Failed to re-seal plans:")
            for plan in failed_reseal:
                target = plan.get("ledger_path") or plan.get("plan_state") or "(unknown)"
                lines.append(f"  - status={plan.get('status')} target={target}")
        if payload.get("error"):
            lines.append(f"error: {payload.get('error')}")
        unresealed = payload.get("unresealed_plans") or []
        if unresealed:
            lines.append("Unresealed active plans (inspect plan-ledger.json before re-sealing):")
            for plan in unresealed:
                target = plan.get("ledger_path") or plan.get("plan_state") or "(unknown)"
                lines.append(
                    f"  - project={plan.get('project_root') or '(unknown)'} ledger={target}"
                )
        if (
            unresealed
            or payload.get("status") == "partial_reseal_failure"
            or failed_reseal
            or payload.get("error")
        ):
            rec = payload.get("recovery_action") or "claude-harness harden --reseal-plans"
            lines.append(f"Next: inspect each plan-ledger.json, then run '{rec}'")
        for w in payload.get("warnings", []):
            lines.append(f"warning: {w}")
        return "\n".join(lines)
    if action == "unharden":
        prefix = "[dry-run] " if payload.get("dry_run") else ""
        if payload.get("status") == "not_hardened":
            return f"{prefix}host is not hardened ({payload.get('claude_dir')})"
        lines = [
            f"{prefix}unhardened {payload.get('claude_dir')}: "
            f"settings={payload.get('settings_action')}, purged={payload.get('purged_paths')}"
        ]
        if payload.get("purged_plan_state"):
            entries = payload.get("plan_state_entries") or []
            lines.append(f"{prefix}purged_plan_state: True (plans={len(entries)})")
            if payload.get("dry_run") and entries:
                lines.extend(_format_plan_state_lines(str(payload.get("claude_dir") or ""), entries))
        return "\n".join(lines)
    if action == "reseal-plan":
        status_val = payload.get("status")
        plan_id = (payload.get("summary") or {}).get("plan_id") or "(unknown)"
        ledger_path = payload.get("ledger_path")
        if status_val == "already_sealed":
            return f"already sealed: {plan_id} ({ledger_path})"
        if status_val == "would_reseal":
            lines = [f"[dry-run] would reseal: {plan_id} ({ledger_path})"]
            lines.extend(_format_reseal_inspection(payload, payload.get("diff") or ""))
            return "\n".join(lines)
        return (
            f"resealed: {plan_id} ({ledger_path})\n"
            f"preserved: verdicts={payload.get('preserved_verdicts', 0)}, "
            f"gate_passes={payload.get('preserved_gate_passes', 0)}, "
            f"checkpoint_refreshed={payload.get('checkpoint_refreshed', False)}"
        )
    if action == "migrate":
        prefix = "[dry-run] " if payload.get("dry_run") else ""
        lines = [
            f"{prefix}migrated {payload.get('claude_dir')}: "
            f"removed {len(payload.get('removed_files', []))} item(s), "
            f"settings={payload.get('settings_action')}, claude_md={payload.get('claude_md_action')}"
        ]
        for w in payload.get("warnings", []):
            lines.append(f"warning: {w}")
        return "\n".join(lines)
    if action == "check":
        if not payload.get("drift"):
            if payload.get("hardening_state") == "hardened_no_sandbox":
                return f"clean: {payload['claude_dir']} is hardened (hardened_no_sandbox) and matches profile"
            if payload.get("sandbox_escape") == SANDBOX_ESCAPE_PROMPT:
                return (
                    f"clean: {payload['claude_dir']} is hardened (sandbox_escape=prompt) and matches profile"
                )
            return f"clean: {payload['claude_dir']} is hardened and matches profile"
        lines = [f"drift detected in {payload['claude_dir']} (state={payload.get('hardening_state')}):"]
        lines.extend(f"  - {item}" for item in payload.get("drift_items", []))
        lines.extend(payload.get("diffs", []))
        return "\n".join(lines)
    if action == "status":
        hmac_info = payload.get("hmac_key") or {}
        lines = [
            f"claude_dir: {payload.get('claude_dir')}",
            f"hardening_state: {payload.get('hardening_state')}",
            f"os_sandbox: {payload.get('os_sandbox')}",
            f"sandbox_escape: {payload.get('sandbox_escape')}",
            (
                f"hmac_key: expected={hmac_info.get('expected')} "
                f"present={hmac_info.get('present')} mode={hmac_info.get('mode')}"
            ),
            f"plugins: {len(payload.get('plugins', []))}",
        ]
        for p in payload.get("plugins", []):
            lines.append(f"  - {p.get('name')} ({p.get('version')})")
        if payload.get("missing_controls"):
            lines.append(f"missing_controls: {', '.join(payload['missing_controls'])}")
        if payload.get("legacy_findings"):
            lines.append("legacy_findings:")
            for lf in payload["legacy_findings"]:
                lines.append(f"  - {lf}")
        if payload.get("unresealed_plans"):
            lines.append("unresealed_plans:")
            for up in payload["unresealed_plans"]:
                lines.append(f"  - {up.get('ledger_path') or up.get('plan_state')}")
        if payload.get("tampered_plans"):
            lines.append("tampered_plans:")
            for tp in payload["tampered_plans"]:
                issue = tp.get("issue") or "unknown"
                target = tp.get("project_root") or tp.get("state_dir") or ""
                loc = tp.get("ledger_path") or tp.get("plan_state")
                if target:
                    lines.append(
                        f'  - [{issue}] {loc} (recover: claude-harness reseal-plan "{target}")'
                    )
                else:
                    lines.append(f"  - [{issue}] {loc}")
        return "\n".join(lines)
    return json.dumps(payload, indent=2)


def build_parser() -> argparse.ArgumentParser:
    default_harness = str(_CORE_DIR.parent)
    parser = argparse.ArgumentParser(
        prog="harden.py",
        description="Host hardening, drift check, key rotation/reseal, and v0.2.0 migrator for claude-harness.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("harden", "unharden", "migrate", "check", "status"):
        sp = sub.add_parser(name)
        sp.add_argument("--claude-dir", default=None, help="Target .claude directory")
        sp.add_argument("--harness-dir", default=default_harness, help="Path to claude-harness root")
        sp.add_argument("--base", default=None, help="Optional user settings.base.json")
        sp.add_argument("--harness-ref", default=None, help="Harness ref/tag recorded in metadata")
        sp.add_argument("--dry-run", action="store_true", help="Compute changes without writing")
        sp.add_argument("--force", action="store_true", help="Override drop/conflict refusals")
        sp.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout")
        sp.add_argument("--max-backups", type=int, default=3, help="Max retained backup files")
        sp.add_argument("--backup-ts", default=None, help="Override backup timestamp")
        if name == "harden":
            sp.add_argument(
                "--rotate-key",
                action="store_true",
                help="Purge untrusted caches/stops, mark active plans needs_reseal, and rotate hmac.key",
            )
            sp.add_argument(
                "--reseal-plans",
                action="store_true",
                help="Re-sign inspected active plans with active hmac.key",
            )
            sp.add_argument(
                "--allow-uncontained-windows",
                action="store_true",
                help="Explicitly allow hardening on native Windows without OS sandbox containment",
            )
            sp.add_argument(
                "--escape",
                choices=SANDBOX_ESCAPE_CHOICES,
                default=None,
                help=(
                    "Sandbox escape mode: off (strict, allowUnsandboxedCommands=false) or prompt "
                    "(allowUnsandboxedCommands=true behind a permissions.ask rule, so each escape "
                    "prompts the user). Omitted: keep the recorded mode, off on first harden"
                ),
            )
        if name == "unharden":
            sp.add_argument(
                "--purge-state",
                "--purge",
                dest="purge_state",
                action="store_true",
                help="Remove disposable verify-state/ on unharden (preserves plan-state/)",
            )
            sp.add_argument(
                "--purge-plan-state",
                dest="purge_plan_state",
                action="store_true",
                help="Permanently remove plan-state/ on unharden (requires confirmation or --yes/--force)",
            )
            sp.add_argument(
                "-y",
                "--yes",
                action="store_true",
                help="Skip interactive confirmation for --purge-plan-state",
            )
    sp_reseal = sub.add_parser("reseal-plan")
    sp_reseal.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Project root/subdir, plan-state directory, or plan-ledger.json path (default: .)",
    )
    sp_reseal.add_argument("--claude-dir", default=None, help="Target .claude directory")
    sp_reseal.add_argument("--harness-dir", default=default_harness, help="Path to claude-harness root")
    sp_reseal.add_argument(
        "-y",
        "--yes",
        action="store_true",
        help="Confirm reseal without interactive prompt",
    )
    sp_reseal.add_argument("--dry-run", action="store_true", help="Preview diff/summary without writing")
    sp_reseal.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    _harness_platform.configure_stdio()
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    if not args.claude_dir:
        args.claude_dir = str(_harness_state.resolve_claude_dir())

    try:
        if args.command == "harden":
            rc, payload = cmd_harden(args)
        elif args.command == "unharden":
            rc, payload = cmd_unharden(args)
        elif args.command == "migrate":
            rc, payload = cmd_migrate(args)
        elif args.command == "check":
            rc, payload = cmd_check(args)
        elif args.command == "status":
            rc, payload = cmd_status(args)
        elif args.command == "reseal-plan":
            rc, payload = cmd_reseal_plan(args)
        else:
            raise UsageError(f"unknown subcommand: {args.command}")
    except UsageError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"harden.py: error: {exc}", file=sys.stderr)
        return 2
    except RefusalError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"status": "refused", "error": str(exc)}, indent=2))
        else:
            print(f"harden.py: refused: {exc}", file=sys.stderr)
        return 1
    except _RUNTIME_ERRORS as exc:
        if getattr(args, "json", False):
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"harden.py: error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(_format_human(payload))
    return rc


if __name__ == "__main__":
    sys.exit(main())
