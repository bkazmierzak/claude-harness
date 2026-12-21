#!/usr/bin/env python3
"""Sync canonical core/runtime/*.py modules and core/recorder/ data into plugins/*/hooks/_shared/ and
verify repo parity."""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

SYNC_MAP: dict[str, tuple[str, ...]] = {
    "verification": ("_harness_platform.py", "_harness_contain.py", "_harness_state.py", "_verify_state.py"),
    "plan-engine": ("_harness_platform.py", "_harness_contain.py", "_harness_state.py", "_verify_state.py"),
    "python-hooks": ("_harness_platform.py", "_harness_contain.py"),
}

# Recorder data synced next to the vendored modules in every plugin (DL §4.1).
RECORDER_DATA: tuple[str, ...] = ("denial-sites.json",)

EXPECTED_PLUGINS = tuple(SYNC_MAP.keys())
_PYPROJECT_VERSION_RE = re.compile(r'^version\s*=\s*"([^"]+)"', re.M)
_JSON_LOAD_ERRORS = (OSError, ValueError)
_ATOMIC_REPLACE_RETRIES = 20
_PROTECTED_DENY_KEYS = ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _atomic_write_copy(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if os.path.islink(str(dst)):
        dst.unlink()
    data = src.read_bytes()
    mode = stat.S_IMODE(src.stat().st_mode) & 0o777
    fd, tmp = tempfile.mkstemp(prefix=f".{dst.stem}.", dir=str(dst.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        if sys.platform != "win32":
            os.chmod(tmp, mode or 0o644)
        for attempt in range(_ATOMIC_REPLACE_RETRIES):
            try:
                os.replace(tmp, str(dst))
                break
            except PermissionError:
                if attempt == _ATOMIC_REPLACE_RETRIES - 1:
                    raise
                time.sleep(min(0.025, 0.005 * (attempt + 1)))
    except BaseException:
        with contextlib.suppress(OSError):
            os.remove(tmp)
        raise


def _shared_pairs(root: Path) -> list[tuple[Path, Path]]:
    """(canonical source, synced copy) for every file vendored into a plugin's hooks/_shared/."""
    pairs: list[tuple[Path, Path]] = []
    for plugin, filenames in SYNC_MAP.items():
        shared_dir = root / "plugins" / plugin / "hooks" / "_shared"
        pairs += [(root / "core" / "runtime" / fname, shared_dir / fname) for fname in filenames]
        pairs += [(root / "core" / "recorder" / fname, shared_dir / fname) for fname in RECORDER_DATA]
    return pairs


def sync_all(root: Path) -> list[Path]:
    written: list[Path] = []
    for src, dst in _shared_pairs(root):
        if not src.is_file():
            raise FileNotFoundError(f"Canonical runtime file missing: {src}")
        _atomic_write_copy(src, dst)
        written.append(dst)
    return written


def _find_symlinks(base: Path) -> list[Path]:
    found: list[Path] = []
    if not base.exists() and not base.is_symlink():
        return found
    if base.is_symlink():
        found.append(base)
        return found
    for dirpath, dirnames, filenames in os.walk(str(base), followlinks=False):
        dpath = Path(dirpath)
        for name in dirnames + filenames:
            p = dpath / name
            if p.is_symlink():
                found.append(p)
    return found


def _check_shared_copies(root: Path, errors: list[str]) -> None:
    for src, dst in _shared_pairs(root):
        if not src.is_file():
            errors.append(f"Canonical source missing: {src}")
            continue
        if os.path.islink(str(dst)):
            errors.append(f"Symlink forbidden in _shared/: {dst}")
            continue
        if not dst.is_file():
            errors.append(f"Missing synced copy: {dst} (run 'python3 scripts/sync-shared.py')")
            continue
        src_bytes = src.read_bytes()
        dst_bytes = dst.read_bytes()
        if _sha256_bytes(src_bytes) != _sha256_bytes(dst_bytes) or src_bytes != dst_bytes:
            errors.append(
                f"Drift detected in {dst} vs {src} "
                f"(sha256 { _sha256_bytes(dst_bytes)[:12] } != { _sha256_bytes(src_bytes)[:12] })"
            )


def _check_denial_sites(root: Path, errors: list[str]) -> None:
    """Shape of the denial-site registry; tests/test_denial_sites.py checks its content against the code."""
    path = root / "core" / "recorder" / "denial-sites.json"
    if not path.is_file():
        return  # reported by _check_shared_copies as a missing canonical source
    reg = _load_json(path, "core/recorder/denial-sites.json", errors)
    if reg is None:
        return
    if reg.get("schema") != 1:
        errors.append(f"core/recorder/denial-sites.json schema must be 1 (got {reg.get('schema')!r})")
    sites = reg.get("sites")
    if not isinstance(sites, dict) or not sites:
        errors.append("core/recorder/denial-sites.json 'sites' must be a non-empty JSON object")
    if not isinstance(reg.get("aliases"), dict):
        errors.append("core/recorder/denial-sites.json 'aliases' must be a JSON object")


def _check_symlinks(root: Path, errors: list[str]) -> None:
    for rel in ("plugins", ".claude-plugin"):
        for link in _find_symlinks(root / rel):
            errors.append(f"Symlink forbidden under {rel}/: {link}")


def _load_json(path: Path, label: str, errors: list[str]) -> dict[str, Any] | None:
    if not path.is_file():
        errors.append(f"Missing {label}: {path}")
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except _JSON_LOAD_ERRORS as exc:
        errors.append(f"Invalid JSON in {label} ({path}): {exc}")
        return None
    if not isinstance(data, dict):
        errors.append(f"{label} must be a JSON object: {path}")
        return None
    return data


def _check_versions(root: Path, errors: list[str]) -> None:
    ver_path = root / "VERSION"
    if not ver_path.is_file():
        errors.append(f"Missing VERSION file: {ver_path}")
        return
    version = ver_path.read_text(encoding="utf-8").strip()
    if not version:
        errors.append("VERSION file is empty")
        return

    pyproject_path = root / "pyproject.toml"
    if not pyproject_path.is_file():
        errors.append(f"Missing pyproject.toml: {pyproject_path}")
    else:
        m = _PYPROJECT_VERSION_RE.search(pyproject_path.read_text(encoding="utf-8"))
        if not m:
            errors.append("version missing in pyproject.toml")
        elif m.group(1) != version:
            errors.append(f"pyproject.toml version {m.group(1)!r} != VERSION {version!r}")

    mp = _load_json(root / ".claude-plugin" / "marketplace.json", "marketplace.json", errors)
    if mp is not None:
        meta = mp.get("metadata")
        if not isinstance(meta, dict) or meta.get("version") != version:
            errors.append(
                f"marketplace.json metadata.version {meta.get('version') if isinstance(meta, dict) else None!r} != VERSION {version!r}"
            )
        plugins = mp.get("plugins")
        if not isinstance(plugins, list):
            errors.append("marketplace.json 'plugins' must be a list")
        else:
            by_name = {p.get("name"): p for p in plugins if isinstance(p, dict)}
            for name in EXPECTED_PLUGINS:
                entry = by_name.get(name)
                if entry is None:
                    errors.append(f"marketplace.json missing plugin {name!r}")
                elif entry.get("version") != version:
                    errors.append(
                        f"marketplace.json plugin {name!r} version {entry.get('version')!r} != VERSION {version!r}"
                    )

    for name in EXPECTED_PLUGINS:
        pj = _load_json(
            root / "plugins" / name / ".claude-plugin" / "plugin.json",
            f"plugins/{name}/plugin.json",
            errors,
        )
        if pj is not None and pj.get("version") != version:
            errors.append(
                f"plugins/{name}/.claude-plugin/plugin.json version {pj.get('version')!r} != VERSION {version!r}"
            )


def _check_protected_paths(root: Path, errors: list[str]) -> None:
    pp = _load_json(root / "core" / "protected-paths.json", "core/protected-paths.json", errors)
    if pp is None:
        return
    if pp.get("schema") != 3:
        errors.append(f"core/protected-paths.json schema must be 3 (got {pp.get('schema')!r})")
    for key in ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write", "sandbox_allow_write"):
        val = pp.get(key)
        if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
            errors.append(f"core/protected-paths.json '{key}' must be a list of non-empty strings")
    allow_w = pp.get("sandbox_allow_write") or []
    if "~/.claude/plan-state" not in allow_w:
        errors.append("core/protected-paths.json must include '~/.claude/plan-state' in sandbox_allow_write")
    for deny_key in _PROTECTED_DENY_KEYS:
        entries = pp.get(deny_key) or []
        if not any("verify-state" in item for item in entries if isinstance(item, str)):
            errors.append(f"core/protected-paths.json '{deny_key}' must protect verify-state")
        for item in entries:
            if isinstance(item, str) and ("plan-state" in item or "plugins/data" in item):
                errors.append(f"core/protected-paths.json '{deny_key}' must not contain {item!r}")

    if "win32_overlay" in pp:
        overlay = pp["win32_overlay"]
        if not isinstance(overlay, dict):
            errors.append("core/protected-paths.json 'win32_overlay' must be a JSON object")
        else:
            for key, val in overlay.items():
                if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
                    errors.append(f"core/protected-paths.json 'win32_overlay.{key}' must be a list of non-empty strings")
                    continue
                if key in _PROTECTED_DENY_KEYS:
                    for item in val:
                        if "plan-state" in item or "plugins/data" in item:
                            errors.append(
                                f"core/protected-paths.json 'win32_overlay.{key}' must not contain {item!r}"
                            )


def _check_hardening_profile(root: Path, errors: list[str]) -> None:
    hp_path = root / "core" / "hardening-profile.json"
    if not hp_path.exists() and not hp_path.is_symlink():
        return
    hp = _load_json(hp_path, "core/hardening-profile.json", errors)
    if hp is None:
        return
    if "hooks" in hp:
        errors.append("core/hardening-profile.json must contain zero 'hooks' keys")
    perms = hp.get("permissions")
    deny = perms.get("deny") if isinstance(perms, dict) else None
    if isinstance(deny, list):
        for rule in deny:
            if not isinstance(rule, str):
                continue
            if rule.startswith("Write("):
                errors.append(f"core/hardening-profile.json must never emit Write(...) deny rules: {rule!r}")
            if "plan-state" in rule or "plugins/data" in rule:
                errors.append(f"core/hardening-profile.json permissions.deny must not contain {rule!r}")
    sandbox = hp.get("sandbox")
    fs = sandbox.get("filesystem") if isinstance(sandbox, dict) else None
    deny_write = fs.get("denyWrite") if isinstance(fs, dict) else None
    if isinstance(deny_write, list):
        for item in deny_write:
            if isinstance(item, str) and ("plan-state" in item or "plugins/data" in item):
                errors.append(f"core/hardening-profile.json sandbox.filesystem.denyWrite must not contain {item!r}")


def check_all(root: Path) -> list[str]:
    errors: list[str] = []
    _check_symlinks(root, errors)
    _check_shared_copies(root, errors)
    _check_denial_sites(root, errors)
    _check_versions(root, errors)
    _check_protected_paths(root, errors)
    _check_hardening_profile(root, errors)
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync and verify shared runtime modules in plugins/")
    parser.add_argument("--check", action="store_true", help="Verify parity without writing files")
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parents[1]),
        help="Repository root (defaults to parent of scripts/)",
    )
    args = parser.parse_args(argv)
    root = Path(args.root).resolve()

    if args.check:
        errors = check_all(root)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print("sync-shared: OK")
        return 0

    written = sync_all(root)
    print(f"sync-shared: synced {len(written)} files")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
