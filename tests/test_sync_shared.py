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
    "verification": ("_harness_contain.py", "_harness_state.py", "_verify_state.py"),
    "plan-engine": ("_harness_contain.py", "_harness_state.py", "_verify_state.py"),
    "python-hooks": ("_harness_contain.py",),
}


def _seed_temp_repo(tmp: Path) -> Path:
    root = tmp / "repo"
    (root / ".claude-plugin").mkdir(parents=True)
    (root / "core" / "runtime").mkdir(parents=True)
    (root / "scripts").mkdir(parents=True)

    shutil.copy2(REPO_ROOT / "VERSION", root / "VERSION")
    shutil.copy2(REPO_ROOT / "pyproject.toml", root / "pyproject.toml")
    shutil.copy2(REPO_ROOT / ".claude-plugin" / "marketplace.json", root / ".claude-plugin" / "marketplace.json")
    shutil.copy2(REPO_ROOT / "core" / "protected-paths.json", root / "core" / "protected-paths.json")
    for fname in ("_harness_contain.py", "_harness_state.py", "_verify_state.py"):
        shutil.copy2(REPO_ROOT / "core" / "runtime" / fname, root / "core" / "runtime" / fname)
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
    def test_version_and_pyproject_are_030(self) -> None:
        version_text = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(version_text, "0.3.0")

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

            # Symlink inside plugins/ fails --check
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


if __name__ == "__main__":
    unittest.main()
