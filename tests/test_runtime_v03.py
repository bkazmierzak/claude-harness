"""Tests for v0.3.0 Schema 3 protected-paths and canonical core/runtime modules."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PROTECTED_PATHS_FILE = REPO_ROOT / "core" / "protected-paths.json"


class TestProtectedPathsSchema3(unittest.TestCase):
    def test_schema_3_structure_and_invariants(self) -> None:
        data = json.loads(PROTECTED_PATHS_FILE.read_text(encoding="utf-8"))
        self.assertEqual(data.get("schema"), 3)
        for key in (
            "read_deny",
            "edit_write_deny",
            "sandbox_deny_read",
            "sandbox_deny_write",
            "sandbox_allow_write",
        ):
            val = data.get(key)
            self.assertIsInstance(val, list, f"{key} must be a list")
            self.assertTrue(all(isinstance(x, str) and x for x in val), f"{key} items must be non-empty strings")

        read_deny = data["read_deny"]
        edit_write_deny = data["edit_write_deny"]
        sandbox_deny_read = data["sandbox_deny_read"]
        sandbox_deny_write = data["sandbox_deny_write"]
        sandbox_allow_write = data["sandbox_allow_write"]

        # Verify-state protected everywhere
        self.assertIn("~/.claude/verify-state", read_deny)
        self.assertIn("~/.claude/verify-state/**", read_deny)
        self.assertIn("~/.claude/verify-state/**", edit_write_deny)
        self.assertIn("~/.claude/verify-state", sandbox_deny_read)
        self.assertIn("~/.claude/verify-state", sandbox_deny_write)

        # Plugin cache, registries, hardening marker protected from edits/writes
        self.assertIn("~/.claude/plugins/cache/**", edit_write_deny)
        self.assertIn("~/.claude/plugins/installed_plugins.json", edit_write_deny)
        self.assertIn("~/.claude/plugins/known_marketplaces.json", edit_write_deny)
        self.assertIn("~/.claude/.claude-harness-hardening.json", edit_write_deny)

        self.assertIn("~/.claude/plugins/cache", sandbox_deny_write)
        self.assertIn("~/.claude/plugins/installed_plugins.json", sandbox_deny_write)
        self.assertIn("~/.claude/plugins/known_marketplaces.json", sandbox_deny_write)
        self.assertIn("~/.claude/.claude-harness-hardening.json", sandbox_deny_write)

        # plan-state allowed in sandbox_allow_write and NEVER in deny lists
        self.assertIn("~/.claude/plan-state", sandbox_allow_write)
        for deny_key in ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write"):
            for entry in data[deny_key]:
                self.assertNotIn("plan-state", entry, f"plan-state must not appear in {deny_key}")

        # plugins/data must NOT appear in any deny list (D3-P3 coexistence)
        for deny_key in ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write"):
            for entry in data[deny_key]:
                self.assertNotIn("plugins/data", entry, f"plugins/data must not appear in {deny_key}")


if __name__ == "__main__":
    unittest.main()
