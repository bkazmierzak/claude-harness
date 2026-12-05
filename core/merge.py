#!/usr/bin/env python3
"""Non-destructive overlay, manifest, semantic drift-check, and uninstall engine for claude-harness."""

from __future__ import annotations

import argparse
import contextlib
import copy
import datetime
import difflib
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

HARNESS_VERSION = "0.2.0"
MANIFEST_FILENAME = ".claude-harness-manifest.json"
CANONICAL_ORDER = ("verification", "verification-kit", "plan-engine", "python-hooks")
VOLATILE_MANIFEST_KEYS = frozenset({"installed_at"})
KNOWN_RUNTIME_PARENTS = frozenset({"hooks", "agents", "skills", "verification-kit", "plan-state"})
PURGE_DIRS = ("verify-state", "plan-state")


class UsageError(Exception):
    """Raised on invalid CLI arguments, schema, or module definitions (exit 2)."""


class RefusalError(Exception):
    """Raised on safety/drop/conflict refusal or drift (exit 1)."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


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
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".merge-", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        if os.path.lexists(tmp_path):
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        raise


def atomic_copy_file(src: str, dst: str, mode: int) -> None:
    parent = os.path.dirname(dst) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".merge-cp-", dir=parent)
    try:
        os.close(fd)
        shutil.copyfile(src, tmp_path)
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dst)
    except BaseException:
        if os.path.lexists(tmp_path):
            with contextlib.suppress(OSError):
                os.unlink(tmp_path)
        raise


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


def parse_mode(mode_raw: Any) -> int:
    if mode_raw is None:
        return 0o644
    if isinstance(mode_raw, int):
        return mode_raw
    if isinstance(mode_raw, str):
        try:
            return int(mode_raw, 8)
        except ValueError as exc:
            raise UsageError(f"invalid file mode {mode_raw!r}") from exc
    raise UsageError(f"invalid file mode {mode_raw!r}")


def module_sort_key(name: str) -> tuple[int, str]:
    if name in CANONICAL_ORDER:
        return (CANONICAL_ORDER.index(name), name)
    return (len(CANONICAL_ORDER), name)


def load_json_dict(path: str, label: str, *, usage_on_error: bool = True) -> dict[str, Any]:
    if not os.path.isfile(path):
        msg = f"{label} not found: {path}"
        raise UsageError(msg) if usage_on_error else RefusalError(msg)
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError) as exc:
        msg = f"invalid JSON in {label} ({path}): {exc}"
        raise UsageError(msg) if usage_on_error else RefusalError(msg) from exc
    if not isinstance(data, dict):
        msg = f"{label} must be a JSON object: {path}"
        raise UsageError(msg) if usage_on_error else RefusalError(msg)
    return data


def load_protected_paths(harness_dir: str) -> dict[str, list[str]]:
    prot_path = os.path.join(harness_dir, "core", "protected-paths.json")
    data = load_json_dict(prot_path, "core/protected-paths.json", usage_on_error=True)
    if data.get("schema") != 2:
        raise UsageError(f"core/protected-paths.json must have schema == 2 (got {data.get('schema')!r})")
    out: dict[str, list[str]] = {}
    for key in ("edit_write_deny", "sandbox_deny_write", "sandbox_deny_read"):
        val = data.get(key, [])
        if not isinstance(val, list) or not all(isinstance(item, str) for item in val):
            raise UsageError(f"core/protected-paths.json '{key}' must be a list of strings")
        out[key] = list(val)
    return out


def discover_modules(harness_dir: str) -> dict[str, dict[str, Any]]:
    modules_root = os.path.join(harness_dir, "modules")
    if not os.path.isdir(modules_root):
        raise UsageError(f"modules directory not found in harness dir: {modules_root}")
    found: dict[str, dict[str, Any]] = {}
    for entry in sorted(os.listdir(modules_root)):
        mod_dir = os.path.join(modules_root, entry)
        manifest_p = os.path.join(mod_dir, "module.json")
        if not os.path.isdir(mod_dir) or not os.path.isfile(manifest_p):
            continue
        meta = load_json_dict(manifest_p, f"modules/{entry}/module.json", usage_on_error=True)
        name = meta.get("name")
        if not isinstance(name, str) or not name or name != entry:
            raise UsageError(f"modules/{entry}/module.json must declare matching 'name'")
        meta["_dir"] = mod_dir
        found[name] = meta
    if not found:
        raise UsageError(f"no modules found under {modules_root}")
    return found


def resolve_modules(
    spec: str | None,
    available: dict[str, dict[str, Any]],
    *,
    manifest: dict[str, Any] | None = None,
    for_check: bool = False,
) -> list[str]:
    _ = for_check  # kept for caller compatibility; manifest modules always apply when spec is None
    if spec is None:
        if isinstance(manifest, dict) and isinstance(manifest.get("modules"), list):
            raw_mods = manifest["modules"]
            if all(isinstance(m, str) and m in available for m in raw_mods):
                return sorted(set(raw_mods), key=module_sort_key)
        defaults = [name for name, meta in available.items() if meta.get("default_enabled") is True]
        return sorted(defaults, key=module_sort_key)

    stripped = spec.strip()
    if stripped in ("", "none"):
        return []
    parts = [tok.strip() for tok in stripped.split(",")]
    if any(not tok for tok in parts):
        raise UsageError(f"invalid empty token in --modules {spec!r}")
    if "none" in parts:
        raise UsageError("'none' cannot be combined with other module names")
    unknown = [tok for tok in parts if tok not in available]
    if unknown:
        raise UsageError(f"unknown module(s): {', '.join(unknown)}")
    return sorted(set(parts), key=module_sort_key)


def expand_claude_path(val: str, claude_dir: str, *, preserve_home_token: bool) -> str:
    target_real = os.path.realpath(claude_dir)
    default_real = os.path.realpath(os.path.join(os.path.expanduser("~"), ".claude"))
    if preserve_home_token and target_real == default_real:
        return val
    if val == "$HOME/.claude":
        return target_real
    if val.startswith("$HOME/.claude/"):
        return os.path.join(target_real, val[len("$HOME/.claude/") :])
    return val.replace("$HOME/.claude/", target_real + "/")


def _merge_settings_dict(
    dst: dict[str, Any],
    src: dict[str, Any],
    *,
    claude_dir: str,
    expand_paths: bool,
) -> None:
    for key, val in src.items():
        if key == "env":
            if not isinstance(val, dict):
                raise UsageError("settings 'env' must be an object")
            dst_env = dst.setdefault("env", {})
            for ek, ev in val.items():
                if expand_paths and isinstance(ev, str):
                    dst_env[ek] = expand_claude_path(ev, claude_dir, preserve_home_token=False)
                else:
                    dst_env[ek] = copy.deepcopy(ev)
        elif key == "hooks":
            if not isinstance(val, dict):
                raise UsageError("settings 'hooks' must be an object")
            dst_hooks = dst.setdefault("hooks", {})
            for event, groups in val.items():
                if not isinstance(groups, list):
                    raise UsageError(f"hooks.{event} must be a list")
                target_groups = dst_hooks.setdefault(event, [])
                existing_cmds = {
                    h.get("command")
                    for g in target_groups
                    if isinstance(g, dict)
                    for h in g.get("hooks", [])
                    if isinstance(h, dict) and isinstance(h.get("command"), str)
                }
                for group in groups:
                    if not isinstance(group, dict):
                        continue
                    matcher = group.get("matcher")
                    for hook in group.get("hooks", []):
                        if not isinstance(hook, dict):
                            continue
                        hook_copy = copy.deepcopy(hook)
                        cmd = hook_copy.get("command")
                        if expand_paths and isinstance(cmd, str):
                            cmd = expand_claude_path(cmd, claude_dir, preserve_home_token=True)
                            hook_copy["command"] = cmd
                        if isinstance(cmd, str) and cmd in existing_cmds:
                            continue
                        if isinstance(cmd, str):
                            existing_cmds.add(cmd)
                        new_group: dict[str, Any] = {}
                        if matcher:
                            new_group["matcher"] = matcher
                        new_group["hooks"] = [hook_copy]
                        target_groups.append(new_group)
        elif isinstance(val, dict):
            sub = dst.get(key)
            if not isinstance(sub, dict):
                sub = {}
                dst[key] = sub
            _merge_settings_dict(sub, val, claude_dir=claude_dir, expand_paths=expand_paths)
        elif isinstance(val, list):
            lst = dst.get(key)
            if not isinstance(lst, list):
                lst = []
                dst[key] = lst
            for item in val:
                if item not in lst:
                    lst.append(copy.deepcopy(item))
        else:
            dst[key] = copy.deepcopy(val)


def build_module_settings(
    selected: list[str],
    available: dict[str, dict[str, Any]],
    protected_paths: dict[str, list[str]],
    claude_dir: str,
) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    uses_prot = False
    for name in selected:
        meta = available[name]
        mod_dir = meta["_dir"]
        if meta.get("uses_protected_paths") is True:
            uses_prot = True
        frag_rel = meta.get("settings_fragment")
        if frag_rel:
            frag_safe = validate_rel_path(frag_rel, f"modules/{name}.settings_fragment")
            frag_path = os.path.join(mod_dir, frag_safe)
            frag_data = load_json_dict(frag_path, f"modules/{name}/{frag_safe}", usage_on_error=True)
            _merge_settings_dict(merged, frag_data, claude_dir=claude_dir, expand_paths=True)
        inline = {k: meta[k] for k in ("env", "sandbox", "permissions", "hooks") if k in meta}
        if inline:
            _merge_settings_dict(merged, inline, claude_dir=claude_dir, expand_paths=True)

    if uses_prot:
        deny_list = merged.setdefault("permissions", {}).setdefault("deny", [])
        for pat in protected_paths.get("edit_write_deny", []):
            rule = f"Edit({pat})"
            if rule not in deny_list:
                deny_list.append(rule)
        fs = merged.setdefault("sandbox", {}).setdefault("filesystem", {})
        sb_deny_read = fs.setdefault("denyRead", [])
        for pat in protected_paths.get("sandbox_deny_read", []):
            if pat not in sb_deny_read:
                sb_deny_read.append(pat)
            clean = pat.rstrip("/")
            for rule in (f"Read({clean})", f"Read({clean}/**)"):
                if rule not in deny_list:
                    deny_list.append(rule)
        sb_deny = fs.setdefault("denyWrite", [])
        for pat in protected_paths.get("sandbox_deny_write", []):
            if pat not in sb_deny:
                sb_deny.append(pat)
    return merged


def collect_module_artifacts(
    selected: list[str],
    available: dict[str, dict[str, Any]],
    harness_dir: str | None = None,
) -> tuple[dict[str, tuple[str, int, str]], list[str], dict[str, str]]:
    files: dict[str, tuple[str, int, str]] = {}
    runtime_dirs: list[str] = []
    claude_md_blocks: dict[str, str] = {}

    for name in selected:
        meta = available[name]
        mod_dir = meta["_dir"]
        for entry in meta.get("files", []):
            if not isinstance(entry, dict):
                raise UsageError(f"modules/{name}/module.json file entry must be an object")
            src_rel = validate_rel_path(entry.get("src", ""), f"modules/{name}.files.src")
            dest_rel = validate_rel_path(entry.get("dest", ""), f"modules/{name}.files.dest")
            mode = parse_mode(entry.get("mode"))
            src_abs = os.path.join(mod_dir, src_rel)
            if not os.path.isfile(src_abs):
                raise UsageError(f"module '{name}' missing source file: {src_abs}")
            if dest_rel in files:
                raise UsageError(f"duplicate file destination '{dest_rel}' across enabled modules")
            files[dest_rel] = (src_abs, mode, sha256_file(src_abs))

        for rdir in meta.get("runtime_dirs", []):
            r_rel = validate_rel_path(rdir, f"modules/{name}.runtime_dirs")
            if r_rel not in runtime_dirs:
                runtime_dirs.append(r_rel)

        block_spec = meta.get("claude_md_block")
        if block_spec is not None:
            if not isinstance(block_spec, dict):
                raise UsageError(f"modules/{name}.claude_md_block must be an object")
            marker = block_spec.get("marker", "")
            block_rel = validate_rel_path(
                block_spec.get("file", ""), f"modules/{name}.claude_md_block.file"
            )
            if not isinstance(marker, str) or not marker:
                raise UsageError(f"modules/{name}.claude_md_block.marker must be a non-empty string")
            if marker in claude_md_blocks:
                raise UsageError(f"duplicate claude_md_block marker '{marker}'")
            block_abs = os.path.join(mod_dir, block_rel)
            if not os.path.isfile(block_abs):
                raise UsageError(f"module '{name}' missing claude_md_block file: {block_abs}")
            with open(block_abs, encoding="utf-8") as fh:
                raw_block = fh.read().replace("\r\n", "\n").strip() + "\n"
            claude_md_blocks[marker] = raw_block

    if selected:
        eff_harness = harness_dir
        if eff_harness is None:
            first_dir = available.get(selected[0], {}).get("_dir")
            if isinstance(first_dir, str) and first_dir:
                eff_harness = os.path.dirname(os.path.dirname(first_dir))
            else:
                eff_harness = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        runtime_hooks_dir = os.path.join(eff_harness, "core", "runtime", "hooks")
        if os.path.isdir(runtime_hooks_dir):
            for fn in sorted(os.listdir(runtime_hooks_dir)):
                if not fn.endswith(".py") or fn.startswith("."):
                    continue
                src_abs = os.path.join(runtime_hooks_dir, fn)
                if not os.path.isfile(src_abs):
                    continue
                dest_rel = f"hooks/{fn}"
                if dest_rel in files:
                    raise UsageError(f"duplicate file destination '{dest_rel}' across enabled modules")
                files[dest_rel] = (src_abs, 0o644, sha256_file(src_abs))

    return files, runtime_dirs, claude_md_blocks


def _decompose_settings(
    data: dict[str, Any],
) -> tuple[
    dict[str, Any],
    dict[tuple[str, ...], Any],
    dict[tuple[str, ...], list[Any]],
    dict[str, list[dict[str, Any]]],
]:
    env_map: dict[str, Any] = {}
    scalar_map: dict[tuple[str, ...], Any] = {}
    list_map: dict[tuple[str, ...], list[Any]] = {}
    hook_map: dict[str, list[dict[str, Any]]] = {}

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
            if isinstance(val, dict):
                hook_map = copy.deepcopy(val)
        elif isinstance(val, dict):
            walk(val, (key,))
        elif isinstance(val, list):
            list_map[(key,)] = copy.deepcopy(val)
        else:
            scalar_map[(key,)] = copy.deepcopy(val)
    return env_map, scalar_map, list_map, hook_map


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


def _normalize_hook_entry(hook: dict[str, Any], matcher: str | None) -> tuple[str | None, dict[str, Any]]:
    norm_matcher = matcher if matcher else None
    norm_hook = {k: v for k, v in hook.items()}
    return norm_matcher, norm_hook


def _live_hooks_by_event(
    settings: dict[str, Any],
) -> dict[str, dict[str, tuple[str | None, dict[str, Any]]]]:
    out: dict[str, dict[str, tuple[str | None, dict[str, Any]]]] = {}
    hooks = settings.get("hooks")
    if not isinstance(hooks, dict):
        return out
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        ev_map = out.setdefault(event, {})
        for group in groups:
            if not isinstance(group, dict):
                continue
            matcher = group.get("matcher")
            for h in group.get("hooks", []):
                if isinstance(h, dict) and isinstance(h.get("command"), str):
                    ev_map[h["command"]] = _normalize_hook_entry(h, matcher)
    return out


def _owned_hook_records(owned_layer: dict[str, Any]) -> dict[str, dict[str, dict[str, Any]]]:
    raw = owned_layer.get("hooks")
    out: dict[str, dict[str, dict[str, Any]]] = {}
    if not isinstance(raw, dict):
        return out
    for event, entries in raw.items():
        if not isinstance(entries, list):
            continue
        recs = out.setdefault(event, {})
        for item in entries:
            if isinstance(item, dict) and isinstance(item.get("command"), str):
                recs[item["command"]] = item
            elif isinstance(item, str):
                recs[item] = {"command": item}
    return out


def _empty_owned() -> dict[str, Any]:
    return {"env": {}, "scalars": {}, "lists": {}, "hooks": {}}


def _strip_owned_layer(
    settings: dict[str, Any],
    owned: dict[str, Any],
    *,
    only_if_unchanged: bool = False,
) -> dict[str, Any]:
    res = copy.deepcopy(settings)
    if not isinstance(owned, dict):
        return res

    # 1. env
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

    # 2. scalars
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

    # 3. lists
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
            remaining = [x for x in cur_val]
            for owned_item in items:
                for idx, cur_item in enumerate(remaining):
                    if cur_item == owned_item:
                        remaining.pop(idx)
                        break
            if remaining:
                _set_at_path(res, path, remaining)
            else:
                _pop_at_path(res, path)

    # 4. hooks
    hooks_owned = owned.get("hooks")
    if isinstance(hooks_owned, dict) and isinstance(res.get("hooks"), dict):
        for event, entries in hooks_owned.items():
            if not isinstance(entries, list) or event not in res["hooks"]:
                continue
            groups = res["hooks"][event]
            if not isinstance(groups, list):
                continue
            owned_map: dict[str, dict[str, Any]] = {}
            for item in entries:
                if isinstance(item, dict) and isinstance(item.get("command"), str):
                    owned_map[item["command"]] = item
                elif isinstance(item, str):
                    owned_map[item] = {"command": item}

            new_groups: list[dict[str, Any]] = []
            for group in groups:
                if not isinstance(group, dict):
                    continue
                group_matcher = group.get("matcher") if group.get("matcher") else None
                kept_hooks: list[dict[str, Any]] = []
                restored_groups: list[dict[str, Any]] = []
                for h in group.get("hooks", []):
                    if not isinstance(h, dict):
                        continue
                    cmd = h.get("command")
                    if isinstance(cmd, str) and cmd in owned_map:
                        rec = owned_map[cmd]
                        if only_if_unchanged and isinstance(rec.get("hook"), dict):
                            rec_matcher = rec.get("matcher") if rec.get("matcher") else None
                            if (group_matcher, h) != (rec_matcher, rec["hook"]):
                                kept_hooks.append(h)
                                continue
                        if rec.get("existed") and isinstance(rec.get("previous_hook"), dict):
                            prev_hook = copy.deepcopy(rec["previous_hook"])
                            if "previous_matcher" in rec:
                                raw_pm = rec["previous_matcher"]
                                prev_matcher = raw_pm if raw_pm else None
                            else:
                                prev_matcher = group_matcher
                            if prev_matcher == group_matcher:
                                kept_hooks.append(prev_hook)
                            else:
                                rg: dict[str, Any] = {}
                                if prev_matcher is not None:
                                    rg["matcher"] = prev_matcher
                                rg["hooks"] = [prev_hook]
                                restored_groups.append(rg)
                        continue
                    kept_hooks.append(h)
                if kept_hooks:
                    g_copy = copy.deepcopy(group)
                    g_copy["hooks"] = kept_hooks
                    new_groups.append(g_copy)
                new_groups.extend(restored_groups)
            if new_groups:
                res["hooks"][event] = new_groups
            else:
                del res["hooks"][event]
        if not res["hooks"]:
            del res["hooks"]

    return res


def _apply_layer(
    settings: dict[str, Any],
    layer: dict[str, Any],
    *,
    force: bool,
) -> tuple[dict[str, Any], dict[str, Any]]:
    res = copy.deepcopy(settings)
    owned = _empty_owned()
    list_paths: dict[str, list[str]] = {}
    env_in, scalars_in, lists_in, hooks_in = _decompose_settings(layer)

    # 1. env
    if env_in:
        dst_env = res.get("env")
        if not isinstance(dst_env, dict):
            dst_env = {}
            res["env"] = dst_env
        for ek, ev in env_in.items():
            if ek in dst_env:
                if dst_env[ek] == ev:
                    continue
                if force:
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

    # 2. scalars
    for path, val in scalars_in.items():
        exists, cur_val = _get_at_path(res, path)
        skey = _encode_path(path)
        entry_meta: dict[str, Any] = {"value": copy.deepcopy(val)}
        if any("." in seg for seg in path):
            entry_meta["path"] = list(path)
        if exists:
            if cur_val == val:
                continue
            if force:
                entry_meta["existed"] = True
                entry_meta["previous"] = copy.deepcopy(cur_val)
                owned["scalars"][skey] = entry_meta
                _set_at_path(res, path, val)
        else:
            entry_meta["existed"] = False
            entry_meta["previous"] = None
            owned["scalars"][skey] = entry_meta
            _set_at_path(res, path, val)

    # 3. lists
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

    # 4. hooks (per-event deduplication)
    if hooks_in:
        dst_hooks = res.get("hooks")
        if not isinstance(dst_hooks, dict):
            dst_hooks = {}
            res["hooks"] = dst_hooks
        for event, groups in hooks_in.items():
            target_groups = dst_hooks.get(event)
            if not isinstance(target_groups, list):
                target_groups = []
                dst_hooks[event] = target_groups
            for group in groups:
                if not isinstance(group, dict):
                    continue
                matcher = group.get("matcher")
                norm_matcher = matcher if matcher else None
                for hook in group.get("hooks", []):
                    if not isinstance(hook, dict):
                        continue
                    cmd = hook.get("command")
                    if not isinstance(cmd, str):
                        continue
                    found_pos: tuple[int, int] | None = None
                    for tg_idx, tg in enumerate(target_groups):
                        if not isinstance(tg, dict):
                            continue
                        for th_idx, th in enumerate(tg.get("hooks", [])):
                            if isinstance(th, dict) and th.get("command") == cmd:
                                found_pos = (tg_idx, th_idx)
                                break
                        if found_pos is not None:
                            break
                    if found_pos is not None:
                        if force:
                            tg_idx, th_idx = found_pos
                            tg = target_groups[tg_idx]
                            prev_hook = copy.deepcopy(tg["hooks"][th_idx])
                            prev_matcher = tg.get("matcher") if tg.get("matcher") else None
                            if prev_hook != hook or prev_matcher != norm_matcher:
                                owned["hooks"].setdefault(event, []).append(
                                    {
                                        "command": cmd,
                                        "matcher": norm_matcher,
                                        "hook": copy.deepcopy(hook),
                                        "existed": True,
                                        "previous_hook": prev_hook,
                                        "previous_matcher": prev_matcher,
                                    }
                                )
                                if prev_matcher == norm_matcher:
                                    tg["hooks"][th_idx] = copy.deepcopy(hook)
                                elif len(tg.get("hooks", [])) == 1:
                                    tg["hooks"][th_idx] = copy.deepcopy(hook)
                                    if norm_matcher is not None:
                                        tg["matcher"] = norm_matcher
                                    else:
                                        tg.pop("matcher", None)
                                else:
                                    tg["hooks"].pop(th_idx)
                                    extracted_group: dict[str, Any] = {}
                                    if norm_matcher is not None:
                                        extracted_group["matcher"] = norm_matcher
                                    extracted_group["hooks"] = [copy.deepcopy(hook)]
                                    target_groups.append(extracted_group)
                        continue
                    new_group: dict[str, Any] = {}
                    if norm_matcher is not None:
                        new_group["matcher"] = norm_matcher
                    new_group["hooks"] = [copy.deepcopy(hook)]
                    target_groups.append(new_group)
                    owned["hooks"].setdefault(event, []).append(
                        {
                            "command": cmd,
                            "matcher": norm_matcher,
                            "hook": copy.deepcopy(hook),
                            "existed": False,
                        }
                    )
        if not res["hooks"]:
            del res["hooks"]

    return res, owned


def _check_drop_refusals(
    live_settings: dict[str, Any],
    old_manifest: dict[str, Any] | None,
    base_dict: dict[str, Any] | None,
    module_settings: dict[str, Any],
) -> list[str]:
    refusals: list[str] = []
    old_owned = old_manifest.get("owned_settings", {}) if isinstance(old_manifest, dict) else {}
    old_base = old_manifest.get("owned_base", {}) if isinstance(old_manifest, dict) else {}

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

    old_mod_hooks = _owned_hook_records(old_owned)
    old_base_hooks = _owned_hook_records(old_base)

    live_env = live_settings.get("env", {}) if isinstance(live_settings.get("env"), dict) else {}
    live_hooks = _live_hooks_by_event(live_settings)

    b_env, b_scalars, _b_lists, b_hooks = (
        _decompose_settings(base_dict) if base_dict is not None else ({}, {}, {}, {})
    )
    m_env, m_scalars, _m_lists, m_hooks = _decompose_settings(module_settings)

    for ek in sorted(set(b_env) | set(m_env)):
        if ek not in live_env:
            continue
        live_val = live_env[ek]
        in_base = ek in b_env
        in_mod = ek in m_env
        eff_val = m_env[ek] if in_mod else b_env[ek]

        if ek in old_mod_env:
            is_owned = live_val == old_mod_env[ek].get("value") or (
                ek == "PLAN_ENGINE_CLI" and str(live_val).endswith("/hooks/ledger-cli.py")
            )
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
        elif in_base and in_mod and live_val != b_env[ek]:
            refusals.append(
                f"settings.json.env.{ek}: {json.dumps(live_val)} conflicts with --base value {json.dumps(b_env[ek])}"
            )

    for path in sorted(set(b_scalars) | set(m_scalars)):
        exists, live_val = _get_at_path(live_settings, path)
        if not exists:
            continue
        in_base = path in b_scalars
        in_mod = path in m_scalars
        eff_val = m_scalars[path] if in_mod else b_scalars[path]

        if path in old_mod_scalars:
            is_owned = live_val == old_mod_scalars[path]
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
        elif in_base and in_mod and live_val != b_scalars[path]:
            refusals.append(
                f"settings.json.{'.'.join(path)}: {json.dumps(live_val)} conflicts with --base value {json.dumps(b_scalars[path])}"
            )

    def _hooks_by_cmd(
        hook_map: dict[str, list[dict[str, Any]]],
    ) -> dict[str, dict[str, tuple[str | None, dict[str, Any]]]]:
        out: dict[str, dict[str, tuple[str | None, dict[str, Any]]]] = {}
        for ev, groups in hook_map.items():
            ev_out = out.setdefault(ev, {})
            for g in groups:
                if not isinstance(g, dict):
                    continue
                matcher = g.get("matcher")
                for h in g.get("hooks", []):
                    if not isinstance(h, dict):
                        continue
                    c = h.get("command")
                    if isinstance(c, str):
                        ev_out[c] = _normalize_hook_entry(h, matcher)
        return out

    b_hooks_cmd = _hooks_by_cmd(b_hooks)
    m_hooks_cmd = _hooks_by_cmd(m_hooks)
    for event in sorted(set(b_hooks_cmd) | set(m_hooks_cmd)):
        ev_live = live_hooks.get(event, {})
        b_ev = b_hooks_cmd.get(event, {})
        m_ev = m_hooks_cmd.get(event, {})
        ev_old_mod = old_mod_hooks.get(event, {})
        ev_old_base = old_base_hooks.get(event, {})
        for cmd in sorted(set(b_ev) | set(m_ev)):
            if cmd not in ev_live:
                continue
            live_norm = ev_live[cmd]
            in_base = cmd in b_ev
            in_mod = cmd in m_ev
            eff_norm = m_ev[cmd] if in_mod else b_ev[cmd]

            if cmd in ev_old_mod:
                rec = ev_old_mod[cmd]
                if isinstance(rec.get("hook"), dict):
                    rec_matcher = rec.get("matcher") if rec.get("matcher") else None
                    is_owned = live_norm == (rec_matcher, rec["hook"])
                else:
                    is_owned = True
            elif cmd in ev_old_base:
                rec = ev_old_base[cmd]
                if isinstance(rec.get("hook"), dict):
                    rec_matcher = rec.get("matcher") if rec.get("matcher") else None
                    is_owned = live_norm == (rec_matcher, rec["hook"])
                else:
                    is_owned = True
            else:
                is_owned = False
            if is_owned:
                continue

            if live_norm != eff_norm:
                refusals.append(
                    f"settings.json.hooks.{event} ({cmd}): existing hook differs and would be overwritten"
                )
            elif in_base and in_mod and live_norm != b_ev[cmd]:
                refusals.append(
                    f"settings.json.hooks.{event} ({cmd}): existing hook conflicts with --base hook"
                )

    return refusals


def _marker_block_pattern(marker: str) -> re.Pattern[str]:
    return re.compile(
        rf"<!-- {re.escape(marker)}:begin\b[^>]*-->.*?<!-- {re.escape(marker)}:end -->",
        re.DOTALL,
    )


def _marker_strip_pattern(marker: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?:\r?\n)*<!-- {re.escape(marker)}:begin\b[^>]*-->.*?<!-- {re.escape(marker)}:end -->(?:\r?\n)*",
        re.DOTALL,
    )


def extract_marker_block(text: str, marker: str) -> str | None:
    m = _marker_block_pattern(marker).search(text)
    if not m:
        return None
    return m.group(0).replace("\r\n", "\n").strip() + "\n"


def strip_marker_block(text: str, marker: str) -> str:
    pat = _marker_strip_pattern(marker)
    m = pat.search(text)
    if not m:
        return text
    before = text[: m.start()]
    after = text[m.end() :]
    if before.strip() and after.strip():
        return before.rstrip("\r\n") + "\n\n" + after.lstrip("\r\n")
    if before.strip():
        return before.rstrip("\r\n") + "\n"
    if after.strip():
        return after.lstrip("\r\n")
    return ""


def compute_claude_md(
    live_claude_md: str | None,
    old_markers: dict[str, str],
    new_blocks: dict[str, str],
    *,
    force: bool,
) -> tuple[str | None, dict[str, str], list[str]]:
    """Return (new_text_or_None_if_delete, new_marker_hashes, refusals)."""
    refusals: list[str] = []
    text = (live_claude_md or "").replace("\r\n", "\n")

    # Check modifications inside marker blocks before stripping/updating
    for marker in set(old_markers) | set(new_blocks):
        live_block = extract_marker_block(text, marker)
        if live_block is None:
            continue
        live_hash = sha256_bytes(live_block.encode("utf-8"))
        old_hash = old_markers.get(marker)
        new_block = new_blocks.get(marker)
        if new_block is None:
            if old_hash and live_hash != old_hash:
                refusals.append(
                    f"CLAUDE.md marker '{marker}' has local modifications inside the managed block"
                )
        else:
            if live_block != new_block and (old_hash is None or live_hash != old_hash):
                refusals.append(
                    f"CLAUDE.md marker '{marker}' has local modifications inside the managed block"
                )

    if refusals and not force:
        return live_claude_md, old_markers, refusals

    for marker in list(old_markers) + [m for m in new_blocks if m not in old_markers]:
        text = strip_marker_block(text, marker)

    new_hashes: dict[str, str] = {}
    for marker in sorted(new_blocks):
        block = new_blocks[marker]
        new_hashes[marker] = sha256_bytes(block.encode("utf-8"))
        text = text.rstrip("\n") + "\n\n" + block if text.strip() else block

    if not text.strip():
        return None, new_hashes, refusals
    return text.rstrip("\n") + "\n", new_hashes, refusals


def _cleanup_empty_dirs(claude_dir: str, rel_paths: list[str]) -> None:
    root_real = os.path.realpath(claude_dir)
    for rel in rel_paths:
        parent = os.path.dirname(os.path.join(claude_dir, rel))
        while parent:
            parent_real = os.path.realpath(parent)
            if parent_real == root_real or not parent_real.startswith(root_real + os.sep):
                break
            rel_parent = os.path.relpath(parent_real, root_real).replace(os.sep, "/")
            top = rel_parent.split("/")[0]
            if top not in KNOWN_RUNTIME_PARENTS:
                break
            pycache = os.path.join(parent, "__pycache__")
            if os.path.isdir(pycache):
                shutil.rmtree(pycache, ignore_errors=True)
            try:
                os.rmdir(parent)
            except OSError:
                break
            parent = os.path.dirname(parent)


def _read_live_manifest(manifest_path: str) -> dict[str, Any] | None:
    if not os.path.isfile(manifest_path):
        return None
    try:
        with open(manifest_path, encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _build_manifest(
    *,
    harness_ref: str,
    modules: list[str],
    base_path: str | None,
    base_hash: str | None,
    owned_files: dict[str, str],
    runtime_dirs: list[str],
    claude_md_markers: dict[str, str],
    owned_settings: dict[str, Any],
    owned_base: dict[str, Any],
    installed_at: str | None = None,
) -> dict[str, Any]:
    ts = installed_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "schema": 1,
        "version": HARNESS_VERSION,
        "harness_ref": harness_ref,
        "installed_at": ts,
        "modules": list(modules),
        "base_path": base_path,
        "base_hash": base_hash,
        "owned_files": dict(sorted(owned_files.items())),
        "runtime_dirs": list(runtime_dirs),
        "claude_md_markers": dict(sorted(claude_md_markers.items())),
        "owned_settings": owned_settings,
        "owned_base": owned_base,
    }


def _resolve_base(base_arg: str | None) -> tuple[str | None, str | None, dict[str, Any] | None]:
    if not base_arg:
        return None, None, None
    abs_base = os.path.realpath(os.path.expanduser(base_arg))
    data = load_json_dict(abs_base, "--base", usage_on_error=True)
    return abs_base, canonical_json_hash(data), data


def cmd_apply(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    claude_dir = os.path.abspath(os.path.expanduser(args.claude_dir))
    harness_dir = os.path.abspath(os.path.expanduser(args.harness_dir))
    manifest_path = os.path.abspath(
        os.path.expanduser(args.manifest or os.path.join(claude_dir, MANIFEST_FILENAME))
    )

    protected = load_protected_paths(harness_dir)
    available = discover_modules(harness_dir)
    old_manifest = _read_live_manifest(manifest_path)
    selected = resolve_modules(args.modules, available, manifest=old_manifest, for_check=False)
    base_path, base_hash, base_dict = _resolve_base(args.base)

    new_files, runtime_dirs, claude_md_blocks = collect_module_artifacts(
        selected, available, harness_dir=harness_dir
    )
    module_settings = build_module_settings(selected, available, protected, claude_dir)

    settings_path = os.path.join(claude_dir, "settings.json")
    live_settings: dict[str, Any] = {}
    if os.path.lexists(settings_path):
        try:
            live_settings = load_json_dict(settings_path, "settings.json", usage_on_error=False)
        except RefusalError as exc:
            if not args.force:
                raise
            live_settings = {}
            warnings = [f"--force: replacing invalid live settings.json ({exc})"]
        else:
            warnings = []
    else:
        warnings = []

    refusals = _check_drop_refusals(live_settings, old_manifest, base_dict, module_settings)

    old_owned_files = (
        old_manifest.get("owned_files", {})
        if isinstance(old_manifest, dict) and isinstance(old_manifest.get("owned_files"), dict)
        else {}
    )
    for dest, (_src_abs, _mode, new_sha) in new_files.items():
        live_p = os.path.join(claude_dir, dest)
        if os.path.lexists(live_p) and dest not in old_owned_files:
            if os.path.isfile(live_p) and not os.path.islink(live_p) and sha256_file(live_p) == new_sha:
                continue
            refusals.append(f"conflict: {dest} already exists and is not owned by claude-harness")

    claude_md_path = os.path.join(claude_dir, "CLAUDE.md")
    live_claude_md: str | None = None
    if os.path.isfile(claude_md_path):
        with open(claude_md_path, encoding="utf-8") as fh:
            live_claude_md = fh.read()

    old_markers = (
        old_manifest.get("claude_md_markers", {})
        if isinstance(old_manifest, dict) and isinstance(old_manifest.get("claude_md_markers"), dict)
        else {}
    )
    new_claude_md, new_marker_hashes, md_refusals = compute_claude_md(
        live_claude_md, old_markers, claude_md_blocks, force=args.force
    )
    refusals.extend(md_refusals)

    if refusals and not args.force:
        raise RefusalError("\n".join(refusals))

    # Strip old harness ownership
    stripped = copy.deepcopy(live_settings)
    if isinstance(old_manifest, dict) and isinstance(old_manifest.get("owned_settings"), dict):
        stripped = _strip_owned_layer(
            stripped, old_manifest["owned_settings"], only_if_unchanged=not args.force
        )

    if base_dict is not None:
        if isinstance(old_manifest, dict) and isinstance(old_manifest.get("owned_base"), dict):
            stripped = _strip_owned_layer(
                stripped, old_manifest["owned_base"], only_if_unchanged=not args.force
            )
        post_base, new_owned_base = _apply_layer(stripped, base_dict, force=args.force)
        eff_base_path = base_path
        eff_base_hash = base_hash
    else:
        post_base = stripped
        if isinstance(old_manifest, dict) and isinstance(old_manifest.get("owned_base"), dict):
            new_owned_base = copy.deepcopy(old_manifest["owned_base"])
            eff_base_path = old_manifest.get("base_path")
            eff_base_hash = old_manifest.get("base_hash")
        else:
            new_owned_base = _empty_owned()
            eff_base_path = None
            eff_base_hash = None

    final_settings, new_owned_settings = _apply_layer(post_base, module_settings, force=True)

    stale_files = sorted(set(old_owned_files) - set(new_files))
    old_runtime_dirs = (
        old_manifest.get("runtime_dirs", [])
        if isinstance(old_manifest, dict) and isinstance(old_manifest.get("runtime_dirs"), list)
        else []
    )
    stale_runtime_dirs = [d for d in old_runtime_dirs if d not in runtime_dirs]

    delete_claude_md = new_claude_md is None and live_claude_md is not None
    write_claude_md = new_claude_md is not None and (
        live_claude_md is None or new_claude_md != live_claude_md.replace("\r\n", "\n")
    )

    owned_file_hashes = {dest: sha for dest, (_src, _mode, sha) in new_files.items()}
    harness_ref = args.harness_ref or "local"
    new_manifest = _build_manifest(
        harness_ref=harness_ref,
        modules=selected,
        base_path=eff_base_path,
        base_hash=eff_base_hash,
        owned_files=owned_file_hashes,
        runtime_dirs=runtime_dirs,
        claude_md_markers=new_marker_hashes,
        owned_settings=new_owned_settings,
        owned_base=new_owned_base,
    )

    payload: dict[str, Any] = {
        "status": "ok",
        "action": "apply",
        "dry_run": bool(args.dry_run),
        "claude_dir": claude_dir,
        "stage_dir": os.path.abspath(os.path.expanduser(args.stage_dir)) if args.stage_dir else None,
        "modules": selected,
        "owned_files": sorted(new_files),
        "stale_files": stale_files,
        "runtime_dirs": runtime_dirs,
        "stale_runtime_dirs": stale_runtime_dirs,
        "write_claude_md": write_claude_md,
        "delete_claude_md": delete_claude_md,
        "warnings": warnings,
    }

    if args.dry_run:
        return 0, payload

    target_dir = payload["stage_dir"] or claude_dir
    os.makedirs(target_dir, exist_ok=True)
    for rdir in runtime_dirs:
        os.makedirs(os.path.join(target_dir, rdir), exist_ok=True)
    for dest, (src_abs, mode, _sha) in new_files.items():
        atomic_copy_file(src_abs, os.path.join(target_dir, dest), mode)

    atomic_write_text(
        os.path.join(target_dir, "settings.json"),
        json.dumps(final_settings, indent=2, ensure_ascii=False) + "\n",
        mode=0o600,
    )
    if new_claude_md is not None:
        atomic_write_text(os.path.join(target_dir, "CLAUDE.md"), new_claude_md, mode=0o644)

    target_manifest = (
        os.path.join(target_dir, MANIFEST_FILENAME) if payload["stage_dir"] else manifest_path
    )
    atomic_write_text(
        target_manifest,
        json.dumps(new_manifest, indent=2, ensure_ascii=False) + "\n",
        mode=0o644,
    )

    if not payload["stage_dir"]:
        for rel in stale_files:
            stale_p = os.path.join(claude_dir, rel)
            if os.path.lexists(stale_p) and not os.path.isdir(stale_p):
                os.unlink(stale_p)
        _cleanup_empty_dirs(claude_dir, stale_files)
        for rdir in sorted(stale_runtime_dirs, key=len, reverse=True):
            r_abs = os.path.join(claude_dir, rdir)
            if os.path.isdir(r_abs):
                with contextlib.suppress(OSError):
                    os.rmdir(r_abs)
                parent = os.path.dirname(r_abs)
                if parent != claude_dir and os.path.isdir(parent):
                    with contextlib.suppress(OSError):
                        os.rmdir(parent)
        if delete_claude_md and os.path.lexists(claude_md_path):
            os.unlink(claude_md_path)

    return 0, payload


def _compute_drift(
    claude_dir: str,
    harness_dir: str,
    manifest_path: str,
    modules_spec: str | None,
    base_arg: str | None,
    harness_ref_arg: str | None,
    stage_dir: str | None = None,
) -> tuple[bool, list[str], list[str], dict[str, Any]]:
    protected = load_protected_paths(harness_dir)
    available = discover_modules(harness_dir)
    old_manifest = _read_live_manifest(manifest_path)
    selected = resolve_modules(modules_spec, available, manifest=old_manifest, for_check=True)
    base_path, base_hash, base_dict = _resolve_base(base_arg)

    new_files, runtime_dirs, claude_md_blocks = collect_module_artifacts(
        selected, available, harness_dir=harness_dir
    )
    module_settings = build_module_settings(selected, available, protected, claude_dir)

    drift_items: list[str] = []
    diffs: list[str] = []

    settings_path = os.path.join(claude_dir, "settings.json")
    live_settings: dict[str, Any] = {}
    settings_valid = True
    if not os.path.isfile(settings_path):
        drift_items.append("missing: settings.json")
        settings_valid = False
    else:
        try:
            live_settings = load_json_dict(settings_path, "settings.json", usage_on_error=False)
        except RefusalError as exc:
            drift_items.append(str(exc))
            settings_valid = False

    # Compute expected settings
    if settings_valid:
        stripped = copy.deepcopy(live_settings)
        if isinstance(old_manifest, dict) and isinstance(old_manifest.get("owned_settings"), dict):
            stripped = _strip_owned_layer(stripped, old_manifest["owned_settings"])
        if base_dict is not None:
            if isinstance(old_manifest, dict) and isinstance(old_manifest.get("owned_base"), dict):
                stripped = _strip_owned_layer(stripped, old_manifest["owned_base"], only_if_unchanged=True)
            post_base, expected_owned_base = _apply_layer(stripped, base_dict, force=True)
            eff_base_path = base_path
            eff_base_hash = base_hash
        else:
            post_base = stripped
            if isinstance(old_manifest, dict) and isinstance(old_manifest.get("owned_base"), dict):
                expected_owned_base = copy.deepcopy(old_manifest["owned_base"])
                eff_base_path = old_manifest.get("base_path")
                eff_base_hash = old_manifest.get("base_hash")
            else:
                expected_owned_base = _empty_owned()
                eff_base_path = None
                eff_base_hash = None
        expected_settings, expected_owned_settings = _apply_layer(post_base, module_settings, force=True)
        if canonicalize_json(live_settings) != canonicalize_json(expected_settings):
            drift_items.append("differs: settings.json")
            live_pretty = json.dumps(canonicalize_json(live_settings), indent=2, ensure_ascii=False).splitlines()
            exp_pretty = json.dumps(canonicalize_json(expected_settings), indent=2, ensure_ascii=False).splitlines()
            diffs.extend(difflib.unified_diff(live_pretty, exp_pretty, fromfile="live/settings.json", tofile="expected/settings.json", lineterm=""))
    else:
        expected_settings = module_settings
        expected_owned_base = _empty_owned()
        expected_owned_settings = _empty_owned()
        eff_base_path = base_path
        eff_base_hash = base_hash

    # Check owned files + exec bit
    for rel, (_src_abs, mode, expected_sha) in sorted(new_files.items()):
        live_p = os.path.join(claude_dir, rel)
        if not os.path.isfile(live_p) or os.path.islink(live_p):
            drift_items.append(f"missing: {rel}")
            continue
        if sha256_file(live_p) != expected_sha:
            drift_items.append(f"differs: {rel}")
            continue
        if (mode & 0o100) and not (os.stat(live_p).st_mode & 0o100):
            drift_items.append(f"not executable: {rel}")

    # Check runtime_dirs
    for rdir in runtime_dirs:
        if not os.path.isdir(os.path.join(claude_dir, rdir)):
            drift_items.append(f"missing dir: {rdir}")

    # Check stale files
    old_owned_files = (
        old_manifest.get("owned_files", {})
        if isinstance(old_manifest, dict) and isinstance(old_manifest.get("owned_files"), dict)
        else {}
    )
    for rel in sorted(set(old_owned_files) - set(new_files)):
        if os.path.lexists(os.path.join(claude_dir, rel)):
            drift_items.append(f"stale: {rel}")

    # Check CLAUDE.md blocks
    claude_md_path = os.path.join(claude_dir, "CLAUDE.md")
    live_claude_md = ""
    if os.path.isfile(claude_md_path):
        with open(claude_md_path, encoding="utf-8") as fh:
            live_claude_md = fh.read().replace("\r\n", "\n")

    new_marker_hashes: dict[str, str] = {}
    for marker, expected_block in sorted(claude_md_blocks.items()):
        new_marker_hashes[marker] = sha256_bytes(expected_block.encode("utf-8"))
        if not os.path.isfile(claude_md_path):
            drift_items.append(f"missing: CLAUDE.md (expected block '{marker}')")
            continue
        live_block = extract_marker_block(live_claude_md, marker)
        if live_block is None:
            drift_items.append(f"missing CLAUDE.md block: {marker}")
        elif live_block != expected_block:
            drift_items.append(f"differs CLAUDE.md block: {marker}")

    old_markers = (
        old_manifest.get("claude_md_markers", {})
        if isinstance(old_manifest, dict) and isinstance(old_manifest.get("claude_md_markers"), dict)
        else {}
    )
    for marker in sorted(set(old_markers) - set(claude_md_blocks)):
        if os.path.isfile(claude_md_path) and extract_marker_block(live_claude_md, marker) is not None:
            drift_items.append(f"stale CLAUDE.md block: {marker}")

    # Check manifest
    eff_ref = harness_ref_arg
    if eff_ref is None:
        eff_ref = (
            old_manifest.get("harness_ref")
            if isinstance(old_manifest, dict) and isinstance(old_manifest.get("harness_ref"), str)
            else "local"
        )
    expected_manifest = _build_manifest(
        harness_ref=eff_ref,
        modules=selected,
        base_path=eff_base_path,
        base_hash=eff_base_hash,
        owned_files={rel: sha for rel, (_s, _m, sha) in new_files.items()},
        runtime_dirs=runtime_dirs,
        claude_md_markers=new_marker_hashes,
        owned_settings=expected_owned_settings,
        owned_base=expected_owned_base,
    )
    if old_manifest is None:
        drift_items.append(f"missing: {MANIFEST_FILENAME}")
    else:
        live_clean = {k: v for k, v in old_manifest.items() if k not in VOLATILE_MANIFEST_KEYS}
        exp_clean = {k: v for k, v in expected_manifest.items() if k not in VOLATILE_MANIFEST_KEYS}
        if canonicalize_json(live_clean) != canonicalize_json(exp_clean):
            drift_items.append(f"differs: {MANIFEST_FILENAME}")

    if stage_dir:
        stage_abs = os.path.abspath(os.path.expanduser(stage_dir))
        os.makedirs(stage_abs, exist_ok=True)
        for rdir in runtime_dirs:
            os.makedirs(os.path.join(stage_abs, rdir), exist_ok=True)
        for rel, (src_abs, mode, _sha) in new_files.items():
            atomic_copy_file(src_abs, os.path.join(stage_abs, rel), mode)
        atomic_write_text(
            os.path.join(stage_abs, "settings.json"),
            json.dumps(expected_settings, indent=2, ensure_ascii=False) + "\n",
            mode=0o600,
        )
        if claude_md_blocks:
            staged_md, _, _ = compute_claude_md(live_claude_md or None, old_markers, claude_md_blocks, force=True)
            if staged_md is not None:
                atomic_write_text(os.path.join(stage_abs, "CLAUDE.md"), staged_md, mode=0o644)
        atomic_write_text(
            os.path.join(stage_abs, MANIFEST_FILENAME),
            json.dumps(expected_manifest, indent=2, ensure_ascii=False) + "\n",
            mode=0o644,
        )

    info = {
        "modules": selected,
        "drift_items": drift_items,
        "diffs": diffs,
    }
    return bool(drift_items), drift_items, diffs, info


def cmd_check(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    claude_dir = os.path.abspath(os.path.expanduser(args.claude_dir))
    harness_dir = os.path.abspath(os.path.expanduser(args.harness_dir))
    manifest_path = os.path.abspath(
        os.path.expanduser(args.manifest or os.path.join(claude_dir, MANIFEST_FILENAME))
    )
    has_drift, drift_items, diffs, info = _compute_drift(
        claude_dir,
        harness_dir,
        manifest_path,
        args.modules,
        args.base,
        args.harness_ref,
        args.stage_dir,
    )
    payload: dict[str, Any] = {
        "status": "drift" if has_drift else "clean",
        "action": "check",
        "claude_dir": claude_dir,
        "modules": info["modules"],
        "drift": has_drift,
        "drift_items": drift_items,
        "diffs": diffs,
    }
    return (1 if has_drift else 0), payload


def cmd_uninstall(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    claude_dir = os.path.abspath(os.path.expanduser(args.claude_dir))
    manifest_path = os.path.abspath(
        os.path.expanduser(args.manifest or os.path.join(claude_dir, MANIFEST_FILENAME))
    )
    manifest = _read_live_manifest(manifest_path)

    removed_files: list[str] = []
    skipped_modified: list[str] = []
    removed_markers: list[str] = []
    skipped_markers: list[str] = []
    purged_paths: list[str] = []
    claude_md_action = "unchanged"
    settings_action = "unchanged"

    if manifest is None:
        if args.purge:
            for pdir in PURGE_DIRS:
                target = os.path.join(claude_dir, pdir)
                if os.path.lexists(target):
                    purged_paths.append(pdir)
                    if not args.dry_run:
                        if os.path.isdir(target) and not os.path.islink(target):
                            shutil.rmtree(target)
                        else:
                            os.unlink(target)
            if os.path.lexists(manifest_path):
                purged_paths.append(MANIFEST_FILENAME)
                if not args.dry_run:
                    os.unlink(manifest_path)
        return 0, {
            "status": "not_installed",
            "action": "uninstall",
            "dry_run": bool(args.dry_run),
            "claude_dir": claude_dir,
            "removed_files": removed_files,
            "skipped_modified": skipped_modified,
            "removed_markers": removed_markers,
            "skipped_markers": skipped_markers,
            "claude_md_action": claude_md_action,
            "settings_action": settings_action,
            "purged_paths": purged_paths,
        }

    owned_files = manifest.get("owned_files")
    if isinstance(owned_files, dict):
        for rel, expected_sha in sorted(owned_files.items()):
            try:
                safe_rel = validate_rel_path(rel, "manifest.owned_files")
            except UsageError:
                continue
            target = os.path.join(claude_dir, safe_rel)
            if not os.path.lexists(target):
                continue
            if (
                not args.force
                and os.path.isfile(target)
                and not os.path.islink(target)
                and isinstance(expected_sha, str)
                and sha256_file(target) != expected_sha
            ):
                skipped_modified.append(safe_rel)
                continue
            removed_files.append(safe_rel)
            if not args.dry_run and not os.path.isdir(target):
                os.unlink(target)

    if not args.dry_run and removed_files:
        _cleanup_empty_dirs(claude_dir, removed_files)

    # Remove empty runtime_dirs if not purging
    runtime_dirs = manifest.get("runtime_dirs")
    if isinstance(runtime_dirs, list) and not args.dry_run and not args.purge:
        for rdir in sorted(runtime_dirs, key=len, reverse=True):
            try:
                safe_rdir = validate_rel_path(rdir, "manifest.runtime_dirs")
            except UsageError:
                continue
            r_abs = os.path.join(claude_dir, safe_rdir)
            if os.path.isdir(r_abs):
                with contextlib.suppress(OSError):
                    os.rmdir(r_abs)
                parent = os.path.dirname(r_abs)
                if parent != claude_dir and os.path.isdir(parent):
                    with contextlib.suppress(OSError):
                        os.rmdir(parent)

    # Strip owned_settings from settings.json (preserving owned_base & user keys)
    settings_path = os.path.join(claude_dir, "settings.json")
    if os.path.isfile(settings_path) and isinstance(manifest.get("owned_settings"), dict):
        try:
            live_settings = load_json_dict(settings_path, "settings.json", usage_on_error=False)
        except RefusalError as exc:
            if not args.force:
                raise
            settings_action = f"skipped invalid JSON ({exc})"
        else:
            stripped = _strip_owned_layer(
                live_settings, manifest["owned_settings"], only_if_unchanged=not args.force
            )
            if stripped != live_settings:
                settings_action = "stripped_owned"
                if not args.dry_run:
                    atomic_write_text(
                        settings_path,
                        json.dumps(stripped, indent=2, ensure_ascii=False) + "\n",
                        mode=0o600,
                    )
            elif not args.force:
                forced_stripped = _strip_owned_layer(
                    live_settings, manifest["owned_settings"], only_if_unchanged=False
                )
                if forced_stripped != live_settings:
                    settings_action = "preserved_modified"

    # Strip CLAUDE.md markers
    claude_md_path = os.path.join(claude_dir, "CLAUDE.md")
    markers = manifest.get("claude_md_markers")
    if os.path.isfile(claude_md_path) and isinstance(markers, dict) and markers:
        with open(claude_md_path, encoding="utf-8") as fh:
            orig_md = fh.read().replace("\r\n", "\n")
        cur_md = orig_md
        for marker in sorted(markers):
            live_block = extract_marker_block(cur_md, marker)
            if live_block is None:
                continue
            expected_hash = markers.get(marker)
            live_hash = sha256_bytes(live_block.encode("utf-8"))
            if (
                not args.force
                and isinstance(expected_hash, str)
                and expected_hash
                and live_hash != expected_hash
            ):
                skipped_markers.append(marker)
                continue
            removed_markers.append(marker)
            cur_md = strip_marker_block(cur_md, marker)
        if removed_markers:
            if not cur_md.strip():
                claude_md_action = "deleted"
                if not args.dry_run:
                    os.unlink(claude_md_path)
            else:
                claude_md_action = "stripped_markers"
                if not args.dry_run:
                    atomic_write_text(claude_md_path, cur_md.rstrip("\n") + "\n", mode=0o644)
        elif skipped_markers:
            claude_md_action = "preserved_modified"

    if not args.dry_run and os.path.lexists(manifest_path):
        os.unlink(manifest_path)

    if args.purge:
        for pdir in PURGE_DIRS:
            target = os.path.join(claude_dir, pdir)
            if os.path.lexists(target):
                purged_paths.append(pdir)
                if not args.dry_run:
                    if os.path.isdir(target) and not os.path.islink(target):
                        shutil.rmtree(target)
                    else:
                        os.unlink(target)
        if os.path.lexists(manifest_path) and MANIFEST_FILENAME not in purged_paths:
            purged_paths.append(MANIFEST_FILENAME)
            if not args.dry_run:
                os.unlink(manifest_path)

    return 0, {
        "status": "ok",
        "action": "uninstall",
        "dry_run": bool(args.dry_run),
        "claude_dir": claude_dir,
        "removed_files": removed_files,
        "skipped_modified": skipped_modified,
        "removed_markers": removed_markers,
        "skipped_markers": skipped_markers,
        "claude_md_action": claude_md_action,
        "settings_action": settings_action,
        "purged_paths": purged_paths,
    }


def cmd_status(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    claude_dir = os.path.abspath(os.path.expanduser(args.claude_dir))
    manifest_path = os.path.abspath(
        os.path.expanduser(args.manifest or os.path.join(claude_dir, MANIFEST_FILENAME))
    )
    manifest = _read_live_manifest(manifest_path)
    installed = manifest is not None
    drift_status = "unknown"
    drift_items: list[str] = []

    if installed and args.harness_dir:
        harness_dir = os.path.abspath(os.path.expanduser(args.harness_dir))
        if os.path.isfile(os.path.join(harness_dir, "core", "protected-paths.json")):
            has_drift, drift_items, _, _ = _compute_drift(
                claude_dir,
                harness_dir,
                manifest_path,
                args.modules,
                args.base,
                args.harness_ref,
            )
            drift_status = "drifted" if has_drift else "clean"

    payload: dict[str, Any] = {
        "status": "ok",
        "action": "status",
        "installed": installed,
        "claude_dir": claude_dir,
        "manifest_path": manifest_path,
        "version": manifest.get("version") if manifest else None,
        "harness_ref": manifest.get("harness_ref") if manifest else None,
        "installed_at": manifest.get("installed_at") if manifest else None,
        "modules": manifest.get("modules", []) if manifest else [],
        "base_path": manifest.get("base_path") if manifest else None,
        "owned_files_count": len(manifest.get("owned_files", {})) if manifest else 0,
        "settings_exists": os.path.isfile(os.path.join(claude_dir, "settings.json")),
        "claude_md_exists": os.path.isfile(os.path.join(claude_dir, "CLAUDE.md")),
        "drift": drift_status,
        "drift_items": drift_items,
    }
    return 0, payload


def _format_human(payload: dict[str, Any]) -> str:
    action = payload.get("action")
    if action == "apply":
        prefix = "[dry-run] " if payload.get("dry_run") else ""
        mods = ", ".join(payload.get("modules", [])) or "none"
        lines = [
            f"{prefix}applied modules: {mods} ({len(payload.get('owned_files', []))} files) -> {payload.get('stage_dir') or payload.get('claude_dir')}",
        ]
        if payload.get("stale_files"):
            lines.append(f"stale files: {', '.join(payload['stale_files'])}")
        for w in payload.get("warnings", []):
            lines.append(f"warning: {w}")
        return "\n".join(lines)
    if action == "check":
        if not payload.get("drift"):
            return f"clean: {payload['claude_dir']} matches harness ({', '.join(payload['modules']) or 'none'})"
        lines = [f"drift detected in {payload['claude_dir']}:"]
        lines.extend(f"  - {item}" for item in payload.get("drift_items", []))
        lines.extend(payload.get("diffs", []))
        return "\n".join(lines)
    if action == "uninstall":
        prefix = "[dry-run] " if payload.get("dry_run") else ""
        if payload.get("status") == "not_installed":
            extra = f" (purged: {', '.join(payload['purged_paths'])})" if payload.get("purged_paths") else ""
            return f"{prefix}claude-harness is not installed in {payload['claude_dir']}{extra}"
        return (
            f"{prefix}uninstalled from {payload['claude_dir']}: "
            f"removed {len(payload.get('removed_files', []))} file(s), "
            f"settings={payload.get('settings_action')}, claude_md={payload.get('claude_md_action')}"
        )
    if action == "status":
        if not payload.get("installed"):
            return f"installed: no ({payload['claude_dir']})"
        mods = ", ".join(payload.get("modules", [])) or "none"
        lines = [
            f"installed: yes ({payload['claude_dir']})",
            f"version: {payload.get('version')} (ref: {payload.get('harness_ref')})",
            f"modules: {mods}",
            f"owned files: {payload.get('owned_files_count')}",
            f"drift: {payload.get('drift')}",
        ]
        if payload.get("base_path"):
            lines.append(f"base: {payload['base_path']}")
        return "\n".join(lines)
    return json.dumps(payload, indent=2)


def build_parser() -> argparse.ArgumentParser:
    default_harness = str(Path(__file__).resolve().parents[1])
    parser = argparse.ArgumentParser(
        prog="merge.py",
        description="Non-destructive settings/module merge engine for claude-harness.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("apply", "check", "uninstall", "status"):
        sp = sub.add_parser(name)
        sp.add_argument("--claude-dir", default=None, help="Target .claude directory")
        sp.add_argument("--harness-dir", default=default_harness, help="Path to claude-harness root")
        sp.add_argument("--modules", default=None, help="Comma-separated modules or 'none'")
        sp.add_argument("--base", default=None, help="Optional user settings.base.json")
        sp.add_argument("--manifest", default=None, help="Override manifest path")
        sp.add_argument("--stage-dir", default=None, help="Stage build without mutating --claude-dir")
        sp.add_argument("--harness-ref", default=None, help="Harness ref/tag recorded in manifest")
        sp.add_argument("--dry-run", action="store_true", help="Compute changes without writing")
        sp.add_argument("--purge", action="store_true", help="Remove verify-state/plan-state on uninstall")
        sp.add_argument("--force", action="store_true", help="Override drop/conflict refusals")
        sp.add_argument("--json", action="store_true", help="Emit machine-readable JSON on stdout")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 2
        return 0 if code == 0 else 2

    if not args.claude_dir:
        args.claude_dir = (
            os.environ.get("CLAUDE_DIR")
            or os.environ.get("CLAUDE_CONFIG_DIR")
            or os.path.join(os.path.expanduser("~"), ".claude")
        )

    try:
        if args.command == "apply":
            rc, payload = cmd_apply(args)
        elif args.command == "check":
            rc, payload = cmd_check(args)
        elif args.command == "uninstall":
            rc, payload = cmd_uninstall(args)
        elif args.command == "status":
            rc, payload = cmd_status(args)
        else:
            raise UsageError(f"unknown subcommand: {args.command}")
    except UsageError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"merge.py: error: {exc}", file=sys.stderr)
        return 2
    except RefusalError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"status": "refused", "error": str(exc)}, indent=2))
        else:
            print(f"merge.py: refused: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        if getattr(args, "json", False):
            print(json.dumps({"status": "error", "error": str(exc)}, indent=2))
        else:
            print(f"merge.py: I/O error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print(_format_human(payload))
    return rc


if __name__ == "__main__":
    sys.exit(main())
