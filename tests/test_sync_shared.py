"""Tests for v0.3.0 marketplace/plugin manifests, version parity, and _shared runtime sync."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SYNC_SCRIPT = REPO_ROOT / "scripts" / "sync-shared.py"
EXPECTED_PLUGINS = ("verification", "plan-engine", "python-hooks")
EXPECTED_SHARED_MAP = {
    "verification": ("_harness_platform.py", "_harness_contain.py", "_harness_state.py", "_verify_state.py"),
    "plan-engine": ("_harness_platform.py", "_harness_contain.py", "_harness_state.py", "_verify_state.py"),
    "python-hooks": ("_harness_platform.py", "_harness_contain.py"),
}
EXPECTED_RECORDER_DATA = ("denial-sites.json",)
_SYMLINK_ERRORS = (OSError, NotImplementedError)


def _can_symlink(base: Path) -> bool:
    probe = base / ".symlink-probe"
    target = base / "VERSION"
    try:
        os.symlink(str(target), str(probe))
    except _SYMLINK_ERRORS:
        return False
    probe.unlink()
    return True


def _seed_temp_repo(tmp: Path) -> Path:
    root = tmp / "repo"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / "core" / "runtime").mkdir(parents=True)
    (root / "core" / "recorder").mkdir(parents=True)
    (root / "scripts").mkdir(parents=True)

    shutil.copy2(REPO_ROOT / "VERSION", root / "VERSION")
    shutil.copy2(REPO_ROOT / "pyproject.toml", root / "pyproject.toml")
    shutil.copy2(REPO_ROOT / ".claude-plugin" / "marketplace.json", root / ".claude-plugin" / "marketplace.json")
    shutil.copy2(REPO_ROOT / "core" / "protected-paths.json", root / "core" / "protected-paths.json")
    for fname in ("_harness_platform.py", "_harness_contain.py", "_harness_state.py", "_verify_state.py"):
        shutil.copy2(REPO_ROOT / "core" / "runtime" / fname, root / "core" / "runtime" / fname)
    for fname in EXPECTED_RECORDER_DATA:
        shutil.copy2(REPO_ROOT / "core" / "recorder" / fname, root / "core" / "recorder" / fname)
    for plugin in EXPECTED_PLUGINS:
        pdir = root / "plugins" / plugin / ".claude-plugin"
        pdir.mkdir(parents=True)
        shutil.copy2(
            REPO_ROOT / "plugins" / plugin / ".claude-plugin" / "plugin.json",
            pdir / "plugin.json",
        )
    shutil.copy2(SYNC_SCRIPT, root / "scripts" / "sync-shared.py")
    return root


def _run_sync(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(root / "scripts" / "sync-shared.py"), *args],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )


class TestManifestsAndVersion(unittest.TestCase):
    def test_version_and_pyproject_are_031(self) -> None:
        version_text = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(version_text, "0.3.3")

        pyproject_text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        match = re.search(r'^version\s*=\s*"([^"]+)"', pyproject_text, re.M)
        self.assertIsNotNone(match, "version not found in pyproject.toml")
        assert match is not None
        self.assertEqual(match.group(1), version_text)

    def test_marketplace_manifest_schema_and_plugins(self) -> None:
        mp_path = REPO_ROOT / ".claude-plugin" / "marketplace.json"
        self.assertTrue(mp_path.is_file(), f"Missing {mp_path}")
        data = json.loads(mp_path.read_text(encoding="utf-8"))
        self.assertIsInstance(data, dict)
        self.assertEqual(data.get("name"), "claude-harness")
        self.assertIsInstance(data.get("owner"), dict)
        self.assertTrue(data["owner"].get("name"))
        version_text = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
        metadata = data.get("metadata")
        self.assertIsInstance(metadata, dict)
        self.assertEqual(metadata.get("version"), version_text)

        plugins = data.get("plugins")
        self.assertIsInstance(plugins, list)
        self.assertEqual(len(plugins), 3)
        by_name = {p.get("name"): p for p in plugins if isinstance(p, dict)}
        self.assertEqual(set(by_name.keys()), set(EXPECTED_PLUGINS))
        for name in EXPECTED_PLUGINS:
            entry = by_name[name]
            self.assertIs(entry.get("strict"), True, f"{name} must set strict: true")
            self.assertEqual(entry.get("version"), version_text)
            self.assertEqual(entry.get("source"), f"./plugins/{name}")
            src_dir = REPO_ROOT / "plugins" / name
            self.assertTrue(src_dir.is_dir(), f"Missing plugin source dir {src_dir}")
            self.assertTrue(entry.get("description"))

    def test_plugin_manifests_schema_and_version_parity(self) -> None:
        version_text = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
        for name in EXPECTED_PLUGINS:
            with self.subTest(plugin=name):
                pj_path = REPO_ROOT / "plugins" / name / ".claude-plugin" / "plugin.json"
                self.assertTrue(pj_path.is_file(), f"Missing {pj_path}")
                data = json.loads(pj_path.read_text(encoding="utf-8"))
                self.assertEqual(data.get("name"), name)
                self.assertEqual(data.get("version"), version_text)
                self.assertEqual(data.get("license"), "MIT")
                self.assertTrue(data.get("description"))
                self.assertIsInstance(data.get("author"), dict)
                self.assertTrue(data["author"].get("name"))
                self.assertTrue(data.get("repository"))
                self.assertIsInstance(data.get("keywords"), list)
                self.assertGreater(len(data["keywords"]), 0)


class TestSyncSharedScript(unittest.TestCase):
    def test_repo_sync_shared_check_passes(self) -> None:
        self.assertTrue(SYNC_SCRIPT.is_file(), f"Missing {SYNC_SCRIPT}")
        res = subprocess.run(
            [sys.executable, str(SYNC_SCRIPT), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        for plugin, files in EXPECTED_SHARED_MAP.items():
            for fname in files:
                dst = REPO_ROOT / "plugins" / plugin / "hooks" / "_shared" / fname
                src = REPO_ROOT / "core" / "runtime" / fname
                self.assertTrue(dst.is_file(), f"Missing {dst}")
                self.assertFalse(dst.is_symlink(), f"Must not be symlink: {dst}")
                self.assertEqual(dst.read_bytes(), src.read_bytes(), f"Drift in {dst}")
            for fname in EXPECTED_RECORDER_DATA:
                dst = REPO_ROOT / "plugins" / plugin / "hooks" / "_shared" / fname
                src = REPO_ROOT / "core" / "recorder" / fname
                self.assertTrue(dst.is_file(), f"Missing {dst}")
                self.assertFalse(dst.is_symlink(), f"Must not be symlink: {dst}")
                self.assertEqual(dst.read_bytes(), src.read_bytes(), f"Drift in {dst}")

    def test_sync_copies_denial_site_registry_and_check_validates_it(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _seed_temp_repo(Path(td))
            self.assertEqual(_run_sync(root).returncode, 0)
            self.assertEqual(_run_sync(root, "--check").returncode, 0)
            for plugin in EXPECTED_PLUGINS:
                copy = root / "plugins" / plugin / "hooks" / "_shared" / "denial-sites.json"
                self.assertTrue(copy.is_file(), f"Missing {copy}")

            # Drift in a synced registry copy fails --check
            target = root / "plugins" / "plan-engine" / "hooks" / "_shared" / "denial-sites.json"
            orig = target.read_bytes()
            target.write_bytes(orig + b"\n")
            drift = _run_sync(root, "--check")
            self.assertEqual(drift.returncode, 1)
            self.assertIn("denial-sites.json", drift.stdout + drift.stderr)
            target.write_bytes(orig)

            # A canonical registry with the wrong schema or no sites fails --check
            canon = root / "core" / "recorder" / "denial-sites.json"
            canon_orig = canon.read_bytes()
            for bad in ({"schema": 2, "sites": {"vf.gb.x": {}}, "aliases": {}}, {"schema": 1, "sites": {}, "aliases": {}}):
                canon.write_text(json.dumps(bad), encoding="utf-8")
                self.assertEqual(_run_sync(root).returncode, 0)
                res = _run_sync(root, "--check")
                self.assertEqual(res.returncode, 1, res.stdout + res.stderr)
                self.assertIn("denial-sites.json", res.stdout + res.stderr)
            canon.write_bytes(canon_orig)

            # A missing canonical registry fails --check
            canon.unlink()
            missing = _run_sync(root, "--check")
            self.assertEqual(missing.returncode, 1)
            self.assertIn("denial-sites.json", missing.stdout + missing.stderr)

    def test_sync_creates_copies_and_check_detects_drift_symlinks_version_and_schema(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _seed_temp_repo(Path(td))

            # Before sync, --check fails
            pre = _run_sync(root, "--check")
            self.assertNotEqual(pre.returncode, 0)

            # Sync creates all regular copies and --check passes
            sync_res = _run_sync(root)
            self.assertEqual(sync_res.returncode, 0, sync_res.stdout + sync_res.stderr)
            chk_ok = _run_sync(root, "--check")
            self.assertEqual(chk_ok.returncode, 0, chk_ok.stdout + chk_ok.stderr)

            # Single-byte drift fails --check
            target = root / "plugins" / "python-hooks" / "hooks" / "_shared" / "_harness_contain.py"
            orig = target.read_bytes()
            target.write_bytes(orig + b"\n")
            chk_drift = _run_sync(root, "--check")
            self.assertEqual(chk_drift.returncode, 1)
            self.assertIn("_harness_contain.py", chk_drift.stdout + chk_drift.stderr)
            target.write_bytes(orig)

            # Symlink inside plugins/ fails --check (skip only symlink creation if runner lacks privilege)
            if _can_symlink(root):
                sym = root / "plugins" / "verification" / "hooks" / "bad-link"
                os.symlink(str(root / "VERSION"), str(sym))
                chk_sym = _run_sync(root, "--check")
                self.assertEqual(chk_sym.returncode, 1)
                self.assertIn("symlink", (chk_sym.stdout + chk_sym.stderr).lower())
                sym.unlink()

                # Symlink in _shared/ is replaced by regular file when sync runs
                target.unlink()
                os.symlink(str(root / "core" / "runtime" / "_harness_contain.py"), str(target))
                self.assertEqual(_run_sync(root, "--check").returncode, 1)
                self.assertEqual(_run_sync(root).returncode, 0)
                self.assertFalse(target.is_symlink())
                self.assertEqual(_run_sync(root, "--check").returncode, 0)

            # Version mismatch in plugin.json fails --check
            pj = root / "plugins" / "verification" / ".claude-plugin" / "plugin.json"
            pj_orig = pj.read_text(encoding="utf-8")
            pj_bad = json.loads(pj_orig)
            pj_bad["version"] = "0.2.9"
            pj.write_text(json.dumps(pj_bad), encoding="utf-8")
            self.assertEqual(_run_sync(root, "--check").returncode, 1)
            pj.write_text(pj_orig, encoding="utf-8")

            # hardening-profile.json validation when present
            hp = root / "core" / "hardening-profile.json"
            hp.write_text(json.dumps({"hooks": {"PreToolUse": []}}), encoding="utf-8")
            self.assertEqual(_run_sync(root, "--check").returncode, 1)
            hp.write_text(
                json.dumps(
                    {
                        "permissions": {"deny": ["Read(~/.claude/verify-state)"]},
                        "sandbox": {"enabled": True, "filesystem": {"allowWrite": ["~/.claude/plan-state"]}},
                        "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"},
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(_run_sync(root, "--check").returncode, 0)

    def test_check_protected_paths_validates_win32_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = _seed_temp_repo(Path(td))
            self.assertEqual(_run_sync(root).returncode, 0)
            pp_path = root / "core" / "protected-paths.json"
            base = json.loads(pp_path.read_text(encoding="utf-8"))

            # Valid win32_overlay passes --check
            valid = dict(base)
            valid["win32_overlay"] = {
                "read_deny": ["~/_netrc", "~/AppData/Roaming/GitHub CLI/**"],
                "sandbox_deny_read": ["~/_netrc"],
                "sandbox_allow_write": ["~/AppData/Local/uv/cache"],
            }
            pp_path.write_text(json.dumps(valid), encoding="utf-8")
            res_ok = _run_sync(root, "--check")
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)

            # Non-dict win32_overlay fails --check
            bad_type = dict(base)
            bad_type["win32_overlay"] = ["not-a-dict"]
            pp_path.write_text(json.dumps(bad_type), encoding="utf-8")
            self.assertEqual(_run_sync(root, "--check").returncode, 1)

            # Non-list or empty string entry in win32_overlay fails --check
            bad_list = dict(base)
            bad_list["win32_overlay"] = {"read_deny": [""]}
            pp_path.write_text(json.dumps(bad_list), encoding="utf-8")
            self.assertEqual(_run_sync(root, "--check").returncode, 1)

            # Forbidden plan-state or plugins/data entries inside win32_overlay deny lists fail --check
            for deny_key in ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write"):
                for forbidden in ("~/.claude/plan-state", "~/.claude/plugins/data"):
                    with self.subTest(deny_key=deny_key, forbidden=forbidden):
                        bad_overlay = dict(base)
                        bad_overlay["win32_overlay"] = {deny_key: [forbidden]}
                        pp_path.write_text(json.dumps(bad_overlay), encoding="utf-8")
                        res = _run_sync(root, "--check")
                        self.assertEqual(res.returncode, 1)
                        self.assertIn("win32_overlay", res.stdout + res.stderr)

    def test_atomic_write_copy_retries_on_permission_error_and_skips_chmod_on_win32(self) -> None:
        import importlib.util
        from unittest import mock

        spec = importlib.util.spec_from_file_location("sync_shared_mod", SYNC_SCRIPT)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src.py"
            dst = Path(td) / "dst.py"
            src.write_bytes(b"print('ok')\n")

            real_replace = os.replace
            attempts = {"count": 0}

            def flaky_replace(a: str, b: str) -> None:
                attempts["count"] += 1
                if attempts["count"] <= 3:
                    raise PermissionError("sharing violation")
                real_replace(a, b)

            with (
                mock.patch.object(mod.os, "replace", side_effect=flaky_replace),
                mock.patch.object(mod.os, "chmod") as mock_chmod,
                mock.patch.object(mod.sys, "platform", "win32"),
            ):
                mod._atomic_write_copy(src, dst)

            self.assertEqual(attempts["count"], 4)
            mock_chmod.assert_not_called()
            self.assertEqual(dst.read_bytes(), b"print('ok')\n")


if __name__ == "__main__":
    unittest.main()
