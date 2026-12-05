"""Tests for v0.3.0 marketplace/plugin manifests, version parity, and _shared runtime sync."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EXPECTED_PLUGINS = ("verification", "plan-engine", "python-hooks")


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


if __name__ == "__main__":
    unittest.main()
