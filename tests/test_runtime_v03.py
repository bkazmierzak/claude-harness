"""Tests for v0.3.0 Schema 3 protected-paths and canonical core/runtime modules."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
PROTECTED_PATHS_FILE = REPO_ROOT / "core" / "protected-paths.json"
CORE_RUNTIME_DIR = REPO_ROOT / "core" / "runtime"

LEGACY_19_SCRIPTS = (
    "guard_bash.py",
    "guard_files.py",
    "guard_blind_reviewer.py",
    "verify_on_stop.py",
    "verify_session.py",
    "ack-reanchor.sh",
    "capture-user-answers.sh",
    "ledger-cli.py",
    "post-bash-scope-audit.sh",
    "post-compact-audit.sh",
    "pre-compact-snapshot.sh",
    "pre-tool-scope-and-integrity.sh",
    "session-reinject.sh",
    "stop-completion-gate.sh",
    "task-completed-gate.sh",
    "user-prompt-steering-guard.sh",
    "verifier-readonly-bash.sh",
    "pip_guard.py",
    "ruff_on_edit.py",
)


def _hardened_settings_dict(prefix: str = "~/.claude") -> dict[str, object]:
    return {
        "permissions": {
            "deny": [
                f"Read({prefix}/verify-state)",
                f"Read({prefix}/verify-state/**)",
                f"Edit({prefix}/plugins/cache/**)",
                f"Edit({prefix}/plugins/installed_plugins.json)",
                f"Edit({prefix}/plugins/known_marketplaces.json)",
                f"Edit({prefix}/.claude-harness-hardening.json)",
            ],
            "ask": ["Bash(git push *)"],
        },
        "sandbox": {
            "enabled": True,
            "allowUnsandboxedCommands": False,
            "filesystem": {
                "denyRead": [f"{prefix}/verify-state"],
                "denyWrite": [
                    f"{prefix}/verify-state",
                    f"{prefix}/plugins/cache",
                    f"{prefix}/plugins/installed_plugins.json",
                    f"{prefix}/plugins/known_marketplaces.json",
                    f"{prefix}/.claude-harness-hardening.json",
                ],
                "allowWrite": [f"{prefix}/plan-state"],
            },
        },
        "env": {"CLAUDE_CODE_ENABLE_TODO_TOOLS": "1"},
    }


def _write_hardened_settings(claude_dir: Path, prefix: str = "~/.claude") -> None:
    claude_dir.mkdir(parents=True, exist_ok=True)
    (claude_dir / "settings.json").write_text(
        json.dumps(_hardened_settings_dict(prefix), indent=2),
        encoding="utf-8",
    )


def _import_canonical(name: str):
    if str(CORE_RUNTIME_DIR) not in sys.path:
        sys.path.insert(0, str(CORE_RUNTIME_DIR))
    # Ensure we load from core/runtime/ rather than legacy core/runtime/hooks/
    mod = sys.modules.get(name)
    if mod is not None:
        mod_file = getattr(mod, "__file__", "") or ""
        if str(CORE_RUNTIME_DIR) not in str(Path(mod_file).resolve().parent):
            del sys.modules[name]
    return __import__(name)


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

        self.assertIn("~/.claude/verify-state", read_deny)
        self.assertIn("~/.claude/verify-state/**", read_deny)
        self.assertIn("~/.claude/verify-state/**", edit_write_deny)
        self.assertIn("~/.claude/verify-state", sandbox_deny_read)
        self.assertIn("~/.claude/verify-state", sandbox_deny_write)

        self.assertIn("~/.claude/plugins/cache/**", edit_write_deny)
        self.assertIn("~/.claude/plugins/installed_plugins.json", edit_write_deny)
        self.assertIn("~/.claude/plugins/known_marketplaces.json", edit_write_deny)
        self.assertIn("~/.claude/.claude-harness-hardening.json", edit_write_deny)

        self.assertIn("~/.claude/plugins/cache", sandbox_deny_write)
        self.assertIn("~/.claude/plugins/installed_plugins.json", sandbox_deny_write)
        self.assertIn("~/.claude/plugins/known_marketplaces.json", sandbox_deny_write)
        self.assertIn("~/.claude/.claude-harness-hardening.json", sandbox_deny_write)

        self.assertIn("~/.claude/plan-state", sandbox_allow_write)
        for deny_key in ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write"):
            for entry in data[deny_key]:
                self.assertNotIn("plan-state", entry, f"plan-state must not appear in {deny_key}")

        for deny_key in ("read_deny", "edit_write_deny", "sandbox_deny_read", "sandbox_deny_write"):
            for entry in data[deny_key]:
                self.assertNotIn("plugins/data", entry, f"plugins/data must not appear in {deny_key}")


class TestCanonicalHarnessContain(unittest.TestCase):
    def setUp(self) -> None:
        self.hc = _import_canonical("_harness_contain")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_plugin_and_home_protected_rel_schema3(self) -> None:
        self.assertEqual(
            self.hc.PLUGIN_PROTECTED_REL,
            (
                ".claude/plugins/cache",
                ".claude/plugins/installed_plugins.json",
                ".claude/plugins/known_marketplaces.json",
                ".claude/.claude-harness-hardening.json",
            ),
        )
        for rel in (
            ".claude/CLAUDE.md",
            ".claude/settings.json",
            ".claude/settings.local.json",
            ".claude/plugins/cache",
            ".claude/plugins/installed_plugins.json",
            ".claude/plugins/known_marketplaces.json",
            ".claude/verify-state",
            ".claude/.claude-harness-hardening.json",
            ".local/share/claude-harness",
            ".local/bin/claude-harness",
        ):
            self.assertIn(rel, self.hc.HOME_PROTECTED_REL)
        self.assertNotIn(".claude", self.hc.HOME_PROTECTED_REL)
        self.assertNotIn(".claude/plan-state", self.hc.HOME_PROTECTED_REL)
        self.assertNotIn(".claude/plugins/data", self.hc.HOME_PROTECTED_REL)

    def test_plugin_root_paths_collects_roots_and_excludes_data(self) -> None:
        home = self.tmp / "home"
        cdir = home / ".claude"
        cdir.mkdir(parents=True)
        dev_plugin = self.tmp / "dev-plugin"
        (dev_plugin / ".claude-plugin").mkdir(parents=True)
        (dev_plugin / ".claude-plugin" / "plugin.json").write_text('{"name":"dev"}', encoding="utf-8")
        hook_file = dev_plugin / "hooks" / "guard_files.py"
        hook_file.parent.mkdir(parents=True)
        hook_file.write_text("# stub\n", encoding="utf-8")

        env_plugin = self.tmp / "env-plugin"
        env_plugin.mkdir(parents=True)

        installed_path = self.tmp / "installed-plugin"
        installed_path.mkdir(parents=True)
        data_plugin = cdir / "plugins" / "data" / "third-party"
        data_plugin.mkdir(parents=True)
        (cdir / "plugins" / "installed_plugins.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "plugins": {
                        "p1@local": [{"installPath": str(installed_path)}],
                        "data-sneak@local": [{"installPath": str(data_plugin)}],
                    },
                }
            ),
            encoding="utf-8",
        )

        with mock.patch.dict(
            os.environ,
            {"HOME": str(home), "USERPROFILE": str(home), "CLAUDE_PLUGIN_ROOT": str(env_plugin)},
            clear=False,
        ):
            roots = self.hc.plugin_root_paths(str(hook_file))

        resolved_roots = {os.path.realpath(r) for r in roots}
        self.assertIn(os.path.realpath(str(dev_plugin)), resolved_roots)
        self.assertIn(os.path.realpath(str(env_plugin)), resolved_roots)
        self.assertIn(os.path.realpath(str(installed_path)), resolved_roots)
        self.assertIn(os.path.realpath(str(cdir / "plugins" / "cache")), resolved_roots)

        data_real = os.path.realpath(str(cdir / "plugins" / "data"))
        for r in resolved_roots:
            self.assertFalse(
                r == data_real or r.startswith(data_real + "/"),
                f"plugins/data must be excluded, got {r}",
            )


class TestCanonicalHarnessState(unittest.TestCase):
    def setUp(self) -> None:
        self.hs = _import_canonical("_harness_state")
        self.vs = _import_canonical("_verify_state")
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir(parents=True)
        self.cdir = self.home / ".claude"
        self.state_dir = self.tmp / "plan-state" / "projects" / "demo-123"
        self.state_dir.mkdir(parents=True)
        self.repo = self.tmp / "repo"
        self.repo.mkdir(parents=True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_resolve_claude_dir_precedence(self) -> None:
        explicit_cdir = self.tmp / "explicit-cdir"
        with mock.patch.dict(
            os.environ,
            {"CLAUDE_DIR": str(self.tmp / "env-cdir"), "CLAUDE_CONFIG_DIR": str(self.tmp / "cfg-cdir")},
            clear=False,
        ):
            self.assertEqual(self.hs.resolve_claude_dir(str(self.home), explicit_cdir), explicit_cdir)
            # Explicit non-default home is not hijacked by CLAUDE_DIR
            self.assertEqual(self.hs.resolve_claude_dir(str(self.home)), self.home / ".claude")
            # Default home uses CLAUDE_DIR over CLAUDE_CONFIG_DIR
            self.assertEqual(self.hs.resolve_claude_dir(""), self.tmp / "env-cdir")

        with mock.patch.dict(
            os.environ,
            {"CLAUDE_CONFIG_DIR": str(self.tmp / "cfg-cdir")},
            clear=False,
        ):
            os.environ.pop("CLAUDE_DIR", None)
            self.assertEqual(self.hs.resolve_claude_dir(""), self.tmp / "cfg-cdir")

    def test_is_host_hardened_and_status_all_3_states_and_5_controls(self) -> None:
        with mock.patch.object(self.hs._harness_platform, "is_windows", return_value=False):
            # Unhardened: missing settings.json, no hmac.key
            hardened, missing = self.hs.is_host_hardened(self.cdir)
            self.assertFalse(hardened)
            self.assertGreater(len(missing), 0)
            status, st_missing = self.hs.host_hardening_status(self.cdir)
            self.assertEqual(status, "unhardened")
            self.assertGreater(len(st_missing), 0)
            self.assertFalse(self.hs.has_hmac_key(str(self.home)))

            # Hardened with tilde paths
            _write_hardened_settings(self.cdir, "~/.claude")
            self.assertEqual(self.hs.is_host_hardened(self.cdir), (True, []))
            self.assertEqual(self.hs.host_hardening_status(self.cdir), ("hardened", []))

            # Hardened with $HOME and resolved paths
            _write_hardened_settings(self.cdir, "$HOME/.claude")
            self.assertEqual(self.hs.is_host_hardened(self.cdir), (True, []))
            _write_hardened_settings(self.cdir, str(self.cdir))
            self.assertEqual(self.hs.is_host_hardened(self.cdir), (True, []))

            # Mint key while hardened
            _write_hardened_settings(self.cdir, "~/.claude")
            key = self.hs.mint_hmac_key(str(self.home))
            self.assertEqual(len(key), 32)
            self.assertTrue(self.hs.has_hmac_key(str(self.home)))

            # Drop each of the 5 controls individually -> must report degraded_drift (since hmac.key exists)
            def check_dropped(mutator) -> None:
                cfg = _hardened_settings_dict("~/.claude")
                mutator(cfg)
                (self.cdir / "settings.json").write_text(json.dumps(cfg), encoding="utf-8")
                ok, m = self.hs.is_host_hardened(self.cdir)
                self.assertFalse(ok)
                self.assertGreater(len(m), 0)
                st, sm = self.hs.host_hardening_status(self.cdir)
                self.assertEqual(st, "degraded_drift")
                self.assertEqual(sm, m)

            # Control 1a: sandbox.enabled
            check_dropped(lambda c: c["sandbox"].__setitem__("enabled", False))
            # Control 1b: allowUnsandboxedCommands
            check_dropped(lambda c: c["sandbox"].__setitem__("allowUnsandboxedCommands", True))
            # Control 1b with the escape ask rule but no hardening-record opt-in is still dropped (Q83)
            check_dropped(
                lambda c: (
                    c["sandbox"].__setitem__("allowUnsandboxedCommands", True),
                    c["permissions"]["ask"].append("Bash(dangerouslyDisableSandbox:true)"),
                )
            )
            # Control 2: verify-state in denyRead
            check_dropped(lambda c: c["sandbox"]["filesystem"].__setitem__("denyRead", []))
            # Control 3: verify-state in denyWrite
            check_dropped(
                lambda c: c["sandbox"]["filesystem"].__setitem__(
                    "denyWrite", ["~/.claude/plugins/cache"]
                )
            )
            # Control 4a: Read(verify-state) missing
            check_dropped(
                lambda c: c["permissions"]["deny"].remove("Read(~/.claude/verify-state)")
            )
            # Control 4b: Read(verify-state/**) missing
            check_dropped(
                lambda c: c["permissions"]["deny"].remove("Read(~/.claude/verify-state/**)")
            )
            # Control 5a: plugins/cache missing from denyWrite
            check_dropped(
                lambda c: c["sandbox"]["filesystem"].__setitem__(
                    "denyWrite", ["~/.claude/verify-state"]
                )
            )
            # Control 5b: Edit(plugins/cache/**) missing from permissions.deny
            check_dropped(
                lambda c: c["permissions"]["deny"].remove("Edit(~/.claude/plugins/cache/**)")
            )

            # Truncated/corrupt hmac.key while unhardened still counts as degraded_drift
            (self.cdir / "verify-state" / "hmac.key").write_bytes(b"short")
            self.assertTrue(self.hs.has_hmac_key(str(self.home)))
            st, _ = self.hs.host_hardening_status(self.cdir)
            self.assertEqual(st, "degraded_drift")

    def test_runtime_functions_never_mint_hmac_key_when_unhardened_or_drifted(self) -> None:
        self.assertFalse(hasattr(self.hs, "ensure_hmac_key"))
        ledger_bytes = b'{"plan_id":"p1"}\n'

        # Unhardened: none of the runtime calls mint hmac.key or verify-state
        self.assertIsNone(self.hs._read_trusted_hmac_key(str(self.home)))
        self.assertIsNone(self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes))
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t1", "status", "abc")
        self.hs.record_check_pass(str(self.home), str(self.repo), "pytest", "fp1", "cf1", "out1")
        self.hs.record_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1")
        self.assertIsNone(self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest", "fp1", "cf1"))
        self.assertFalse(self.hs.lookup_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1"))
        self.assertFalse((self.cdir / "verify-state" / "hmac.key").exists())
        self.assertFalse((self.cdir / "verify-state").exists())

        # Genuine unhardened verify_ledger_hmac returns True (unkeyed .ledger-digest mode) without sealing
        self.assertTrue(
            self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes, seal_if_missing=True)
        )
        self.assertFalse(self.hs.has_hmac_key(str(self.home)))
        self.assertFalse(self.hs.is_sealed(str(self.home), str(self.state_dir)))

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key minting & 0600 mode checks")
    def test_mint_hmac_key_refuses_when_unhardened_and_creates_0600_when_hardened(self) -> None:
        with self.assertRaises(PermissionError):
            self.hs.mint_hmac_key(str(self.home))
        self.assertFalse(self.hs.has_hmac_key(str(self.home)))

        _write_hardened_settings(self.cdir)
        key1 = self.hs.mint_hmac_key(str(self.home))
        self.assertEqual(len(key1), 32)
        vdir = self.cdir / "verify-state"
        kpath = vdir / "hmac.key"
        self.assertEqual(stat.S_IMODE(vdir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(kpath.stat().st_mode), 0o600)
        # Idempotent without rotate=True
        self.assertEqual(self.hs.mint_hmac_key(str(self.home)), key1)
        # Rotates with rotate=True
        key2 = self.hs.mint_hmac_key(str(self.home), rotate=True)
        self.assertEqual(len(key2), 32)
        self.assertNotEqual(key1, key2)
        self.assertEqual(self.hs._read_trusted_hmac_key(str(self.home)), key2)

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key degraded_drift flow")
    def test_degraded_drift_distrusts_caches_verdicts_and_sealed_ledgers(self) -> None:
        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        ledger_bytes = b'{"plan_id":"p1","active_phase_id":"P1"}\n'
        (self.state_dir / "plan-ledger.json").write_bytes(ledger_bytes)
        sig = self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes)
        self.assertIsNotNone(sig)
        self.assertTrue(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes))

        self.hs.record_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf1", "out1")
        self.assertIsNotNone(
            self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf1")
        )
        self.hs.record_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1")
        self.assertTrue(self.hs.lookup_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1"))

        verdict = {"phase_id": "P1", "verdict": "PASS", "tree_fingerprint": "fp1"}
        pre_sha = hashlib.sha256(ledger_bytes).hexdigest()
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "t-verdict",
            "record-verdict",
            pre_sha,
            agent_type="plan-engine:phase-verifier",
        )
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home),
                str(self.state_dir),
                "t-verdict",
                ledger_bytes,
                verdict_record=verdict,
            )
        )
        self.assertTrue(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))

        # Trigger degraded_drift by removing verify-state from denyRead
        cfg = _hardened_settings_dict()
        cfg["sandbox"]["filesystem"]["denyRead"] = []
        (self.cdir / "settings.json").write_text(json.dumps(cfg), encoding="utf-8")

        self.assertEqual(self.hs.host_hardening_status(self.cdir)[0], "degraded_drift")
        self.assertIsNone(self.hs._read_trusted_hmac_key(str(self.home)))
        self.assertIsNone(
            self.hs.lookup_check_pass(str(self.home), str(self.repo), "pytest -q", "fp1", "cf1")
        )
        self.assertFalse(self.hs.lookup_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1"))
        self.assertFalse(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))
        self.assertFalse(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), ledger_bytes))

        # Unsealed second plan with seal_if_missing=True also fails during degraded_drift
        sdir2 = self.tmp / "plan-state" / "projects" / "unsealed-2"
        sdir2.mkdir(parents=True)
        self.assertFalse(
            self.hs.verify_ledger_hmac(str(self.home), str(sdir2), ledger_bytes, seal_if_missing=True)
        )

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key rotation & needs_reseal flow")
    def test_purge_and_rotate_key_clears_state_and_enforces_needs_reseal_lock(self) -> None:
        _write_hardened_settings(self.cdir)
        old_key = self.hs.mint_hmac_key(str(self.home))

        ledger_obj = {"plan_id": "p1", "active_phase_id": "P1", "project_root": str(self.repo)}
        ledger_bytes = (json.dumps(ledger_obj, indent=2) + "\n").encode("utf-8")
        (self.state_dir / "plan-ledger.json").write_bytes(ledger_bytes)
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes)
        self.hs.record_check_pass(str(self.home), str(self.repo), "ruff", "fp1", "cf1", "out1")
        self.hs.record_gate_pass(str(self.home), str(self.state_dir), "P1", "fp1", "dig1")
        self.vs.write_state(str(self.repo), str(self.home), {"verified": ["k1"], "retries": {"s1": 1}})

        # Pre-seed a ticket before rotation
        pre_sha = hashlib.sha256(ledger_bytes).hexdigest()
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-pre", "status", pre_sha)

        result = self.hs.purge_untrusted_state_and_rotate_key(str(self.home))
        self.assertEqual(len(result["deleted_checks"]), 1)
        self.assertEqual(len(result["cleared_stops"]), 1)
        self.assertEqual(len(result["unresealed_plans"]), 1)
        self.assertEqual(result["unresealed_plans"][0]["state_dir"], os.path.realpath(str(self.state_dir)))
        self.assertEqual(
            result["unresealed_plans"][0]["ledger_path"],
            str(Path(os.path.realpath(str(self.state_dir))) / "plan-ledger.json"),
        )

        # checks-*.json deleted
        self.assertEqual(list((self.cdir / "verify-state").glob("checks-*.json")), [])
        # stop-*.json verified cleared
        stop_data = self.vs.read_state(str(self.repo), str(self.home))
        self.assertIsNotNone(stop_data)
        assert stop_data is not None
        self.assertEqual(stop_data.get("verified"), [])
        self.assertEqual(stop_data.get("retries"), {"s1": 1})

        # Key rotated with 0600
        new_key = self.hs._read_trusted_hmac_key(str(self.home))
        self.assertIsNotNone(new_key)
        self.assertNotEqual(new_key, old_key)
        self.assertEqual(stat.S_IMODE((self.cdir / "verify-state" / "hmac.key").stat().st_mode), 0o600)

        # Anti-laundering needs_reseal lock enforced in is_sealed, is_needs_reseal, verify_ledger_hmac, consume_cli_ticket_and_sign
        self.assertTrue(self.hs.is_needs_reseal(str(self.home), str(self.state_dir)))
        self.assertTrue(self.hs.is_sealed(str(self.home), str(self.state_dir)))
        self.assertFalse(
            self.hs.verify_ledger_hmac(
                str(self.home), str(self.state_dir), ledger_bytes, seal_if_missing=True
            )
        )
        # Even if a ticket is issued for status or restore-ledger, consume_cli_ticket_and_sign MUST refuse
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-status", "status", pre_sha)
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), "t-status", ledger_bytes)
        )
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-restore", "restore-ledger", pre_sha)
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-restore", ledger_bytes
            )
        )
        # Deactivate is still permitted when needs_reseal=True
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-deact", "deactivate", pre_sha)
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-deact", None, deactivate=True
            )
        )

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key reseal flow")
    def test_reseal_plans_refuses_unhardened_skips_corrupt_and_resigns_valid(self) -> None:
        # Refuses when unhardened
        with self.assertRaises(PermissionError):
            self.hs.reseal_plans(str(self.home))

        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        # Valid plan
        valid_obj = {"plan_id": "p-valid", "active_phase_id": "P1", "project_root": str(self.repo)}
        valid_bytes = (json.dumps(valid_obj, indent=2) + "\n").encode("utf-8")
        (self.state_dir / "plan-ledger.json").write_bytes(valid_bytes)
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), valid_bytes)

        # Missing ledger plan
        sdir_missing = self.tmp / "plan-state" / "projects" / "missing-led"
        sdir_missing.mkdir(parents=True)
        self.hs.sign_ledger_host(str(self.home), str(sdir_missing), b"{}")

        # Corrupt JSON ledger plan
        sdir_corrupt = self.tmp / "plan-state" / "projects" / "corrupt-led"
        sdir_corrupt.mkdir(parents=True)
        (sdir_corrupt / "plan-ledger.json").write_bytes(b"{not-json")
        self.hs.sign_ledger_host(str(self.home), str(sdir_corrupt), b"{}")

        self.hs.purge_untrusted_state_and_rotate_key(str(self.home))
        new_key = self.hs._read_trusted_hmac_key(str(self.home))
        assert new_key is not None

        res = self.hs.reseal_plans(str(self.home))
        by_sdir = {r["state_dir"]: r for r in res}
        self.assertEqual(by_sdir[os.path.realpath(str(self.state_dir))]["status"], "resealed")
        self.assertEqual(by_sdir[os.path.realpath(str(sdir_missing))]["status"], "skipped_missing_ledger")
        self.assertEqual(by_sdir[os.path.realpath(str(sdir_corrupt))]["status"], "skipped_corrupt_ledger")

        self.assertFalse(self.hs.is_needs_reseal(str(self.home), str(self.state_dir)))
        self.assertTrue(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), valid_bytes))
        expected_dig = hashlib.sha256(
            json.dumps(valid_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        self.assertEqual((self.state_dir / ".ledger-digest").read_text(encoding="utf-8").strip(), expected_dig)

        # Corrupt one stays locked with needs_reseal=True
        self.assertTrue(self.hs.is_needs_reseal(str(self.home), str(sdir_corrupt)))

    @unittest.skipIf(sys.platform == "win32", "POSIX hmac.key verdict flow")
    def test_matches_agent_type_and_consume_ticket_namespaced_verifier(self) -> None:
        self.assertTrue(self.hs.matches_agent_type("phase-verifier", "phase-verifier"))
        self.assertTrue(self.hs.matches_agent_type("plan-engine:phase-verifier", "phase-verifier"))
        self.assertTrue(self.hs.matches_agent_type("verification:blind-reviewer", "blind-reviewer"))
        self.assertFalse(self.hs.matches_agent_type("", "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type(None, "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type(123, "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type(":phase-verifier", "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type("evil-phase-verifier", "phase-verifier"))
        self.assertFalse(self.hs.matches_agent_type("phase-verifier-spoof", "phase-verifier"))

        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))
        ledger_bytes = b'{"plan_id":"p1"}\n'
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes)
        pre_sha = hashlib.sha256(ledger_bytes).hexdigest()
        verdict = {"phase_id": "P1", "verdict": "PASS"}

        # Spoof rejected
        self.hs.issue_cli_ticket(
            str(self.home), str(self.state_dir), "t-spoof", "record-verdict", pre_sha, agent_type="evil-phase-verifier"
        )
        self.assertFalse(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-spoof", ledger_bytes, verdict_record=verdict
            )
        )

        # Plugin-namespaced accepted
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "t-ns",
            "record-verdict",
            pre_sha,
            agent_type="plan-engine:phase-verifier",
        )
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-ns", ledger_bytes, verdict_record=verdict
            )
        )
        self.assertTrue(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))
        _ = hmac  # keep import used if needed

    def test_detect_legacy_v2_all_4_signals(self) -> None:
        self.cdir.mkdir(parents=True, exist_ok=True)
        # Clean host -> empty
        self.assertEqual(self.hs.detect_legacy_v2(self.cdir), [])

        # Signal 1: manifest
        manifest = self.cdir / ".claude-harness-manifest.json"
        manifest.write_text('{"version":"0.2.0"}\n', encoding="utf-8")
        findings = self.hs.detect_legacy_v2(self.cdir)
        self.assertGreater(len(findings), 0)
        manifest.unlink()

        # Signal 2: all 19 legacy scripts in settings.json (with ~/.claude/hooks/, $HOME/.claude/hooks/, resolved)
        for idx, script in enumerate(LEGACY_19_SCRIPTS):
            prefix = ("~/.claude/hooks/", "$HOME/.claude/hooks/", f"{self.cdir}/hooks/")[idx % 3]
            (self.cdir / "settings.json").write_text(
                json.dumps(
                    {
                        "hooks": {
                            "PreToolUse": [
                                {"matcher": "Bash", "hooks": [{"type": "command", "command": f'bash "{prefix}{script}"'}]}
                            ]
                        }
                    }
                ),
                encoding="utf-8",
            )
            with self.subTest(script=script):
                self.assertGreater(len(self.hs.detect_legacy_v2(self.cdir)), 0, script)
        (self.cdir / "settings.json").unlink()

        # Signal 3: residual env.PLAN_ENGINE_CLI
        (self.cdir / "settings.json").write_text(
            json.dumps({"env": {"PLAN_ENGINE_CLI": "$HOME/.claude/hooks/ledger-cli.py"}}),
            encoding="utf-8",
        )
        self.assertGreater(len(self.hs.detect_legacy_v2(self.cdir)), 0)
        (self.cdir / "settings.json").unlink()

        # Signal 4: legacy agent frontmatter hooks
        agents_dir = self.cdir / "agents"
        agents_dir.mkdir(parents=True)
        for agent_md in ("blind-reviewer.md", "phase-verifier.md"):
            p = agents_dir / agent_md
            p.write_text(
                "---\nname: test\nhooks:\n  PreToolUse:\n    - command: \"$HOME/.claude/hooks/x.py\"\n---\nBody\n",
                encoding="utf-8",
            )
            with self.subTest(agent=agent_md):
                self.assertGreater(len(self.hs.detect_legacy_v2(self.cdir)), 0)
            p.unlink()

    def test_verify_state_uses_stop_prefix_filename_and_resolve_claude_dir(self) -> None:
        sp = self.vs.state_path(str(self.repo), str(self.home))
        self.assertEqual(sp.parent, self.home / ".claude" / "verify-state")
        self.assertTrue(sp.name.startswith("stop-"), f"Expected stop- prefix, got {sp.name}")
        self.assertTrue(sp.name.endswith(".json"))

        # Single-arg call uses CLAUDE_DIR
        custom_cdir = self.tmp / "custom-cdir"
        with mock.patch.dict(os.environ, {"CLAUDE_DIR": str(custom_cdir)}, clear=False):
            sp1 = self.vs.state_path(str(self.repo))
            self.assertEqual(sp1.parent, custom_cdir / "verify-state")
            self.assertTrue(sp1.name.startswith("stop-"))

    def test_win32_path_key_and_host_hardening_status(self) -> None:
        with mock.patch.object(sys, "platform", "win32"):
            k1 = self.hs._path_key("c:\\Repo\\Foo")
            k2 = self.hs._path_key("C:/repo/foo")
            k3 = self.hs._path_key("/c/Repo/Foo")
            self.assertEqual(k1, k2)
            self.assertEqual(k2, k3)

            _write_hardened_settings(self.cdir, "~/.claude")
            st_no_opt, missing_no_opt = self.hs.host_hardening_status(self.cdir)
            self.assertEqual(st_no_opt, "unhardened")
            self.assertEqual(missing_no_opt, ["allow_uncontained_windows"])

            (self.cdir / ".claude-harness-hardening.json").write_text(
                json.dumps({"schema": 3, "allow_uncontained_windows": True}),
                encoding="utf-8",
            )
            self.assertEqual(self.hs.host_hardening_status(self.cdir), ("hardened_no_sandbox", []))

            with self.assertRaises(PermissionError):
                self.hs.mint_hmac_key(str(self.home))

    @unittest.skipIf(sys.platform == "win32", "POSIX sealed snapshot & deactivate cleanup")
    def test_sealed_snapshot_writes_and_deactivate_cleanup(self) -> None:
        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        raw1 = json.dumps(
            {"plan_id": "p1", "project_root": str(self.repo), "active_phase_id": "P1", "phases": []},
            indent=4,
        ).encode("utf-8") + b"\n"
        (self.state_dir / "plan-ledger.json").write_bytes(raw1)
        sig1 = self.hs.sign_ledger_host(str(self.home), str(self.state_dir), raw1)
        self.assertIsNotNone(sig1)

        snap_path = self.hs._plan_sealed_snapshot_path(str(self.home), str(self.state_dir))
        self.assertTrue(snap_path.name.startswith("sealed-"))
        self.assertFalse(snap_path.name.startswith("plan-"))
        self.assertEqual(stat.S_IMODE(snap_path.stat().st_mode), 0o600)
        self.assertEqual(snap_path.read_bytes(), raw1)
        self.assertEqual((self.state_dir / self.hs.PLAN_SEALED_MIRROR).read_bytes(), raw1)
        self.assertTrue((self.state_dir / self.hs.PLAN_SEALED_MARKER).is_file())
        # Host snapshot filename must not collide with plan-*.json glob in sealed_roots
        vdir = self.hs.verify_state_dir(str(self.home))
        self.assertEqual(len(list(vdir.glob("plan-*.json"))), 1)
        self.assertEqual(self.hs.sealed_roots(str(self.home)), [os.path.realpath(str(self.repo))])

        # Ticketed mutation updates both host snapshot and mirror
        pre_sha1 = hashlib.sha256(raw1).hexdigest()
        raw2 = b'{\n    "plan_id": "p1",\n    "active_phase_id": "P2",\n    "phases": []\n}\n'
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-mut", "transition-phase", pre_sha1)
        self.assertTrue(self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), "t-mut", raw2))
        self.assertEqual(snap_path.read_bytes(), raw2)
        self.assertEqual((self.state_dir / self.hs.PLAN_SEALED_MIRROR).read_bytes(), raw2)

        # Deactivate with pending extra ticket cleans snapshot, .sealed, and .pending-cli-tickets.json
        (self.state_dir / self.hs.PLAN_PENDING_TICKETS).write_text("{}", encoding="utf-8")
        pre_sha2 = hashlib.sha256(raw2).hexdigest()
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-extra", "status", pre_sha2)
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-deact-1", "deactivate", pre_sha2)
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-deact-1", None, deactivate=True
            )
        )
        self.assertFalse(snap_path.exists())
        self.assertFalse((self.state_dir / self.hs.PLAN_SEALED_MARKER).exists())
        self.assertFalse((self.state_dir / self.hs.PLAN_PENDING_TICKETS).exists())
        # plan-<key>.json retained because t-extra remained, with sealed=False
        pstate = self.hs._plan_state_path(str(self.home), str(self.state_dir))
        self.assertTrue(pstate.is_file())
        self.assertFalse(self.hs.is_sealed(str(self.home), str(self.state_dir)))

        # Re-seal and deactivate as the sole ticket -> also unlinks plan-<key>.json
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), raw2)
        (self.state_dir / self.hs.PLAN_PENDING_TICKETS).write_text("{}", encoding="utf-8")
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-deact-2", "deactivate", pre_sha2)
        # Consume t-extra first so t-deact-2 is last
        self.assertTrue(self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), "t-extra", raw2))
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-deact-2", None, deactivate=True
            )
        )
        self.assertFalse(snap_path.exists())
        self.assertFalse((self.state_dir / self.hs.PLAN_SEALED_MARKER).exists())
        self.assertFalse((self.state_dir / self.hs.PLAN_PENDING_TICKETS).exists())
        self.assertFalse(pstate.exists())

    @unittest.skipIf(sys.platform == "win32", "POSIX readonly ticket behavior under tamper")
    def test_readonly_ticket_subs_allow_unchanged_under_tamper_and_reject_mutation(self) -> None:
        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        orig = b'{"plan_id":"p1","phases":[]}\n'
        (self.state_dir / "plan-ledger.json").write_bytes(orig)
        orig_sig = self.hs.sign_ledger_host(str(self.home), str(self.state_dir), orig)
        assert orig_sig is not None

        tampered = b'{"plan_id":"p1","tampered":true,"phases":[]}\n'
        (self.state_dir / "plan-ledger.json").write_bytes(tampered)
        tampered_sha = hashlib.sha256(tampered).hexdigest()

        snap_path = self.hs._plan_sealed_snapshot_path(str(self.home), str(self.state_dir))
        pstate_path = self.hs._plan_state_path(str(self.home), str(self.state_dir))

        for subcmd in ("status", "resolve-dir", "detect-baseline"):
            with self.subTest(subcmd=subcmd):
                tid = f"t-{subcmd}"
                self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), tid, subcmd, tampered_sha)
                self.assertTrue(
                    self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), tid, tampered)
                )
                # Replay rejected
                self.assertFalse(
                    self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), tid, tampered)
                )
                # Tampered ledger is NOT signed or snapshotted
                state = json.loads(pstate_path.read_text(encoding="utf-8"))
                self.assertEqual(state["ledger_hmac"], orig_sig)
                self.assertEqual(state["valid_ledger_hmacs"], [orig_sig])
                self.assertTrue(state["sealed"])
                self.assertEqual(snap_path.read_bytes(), orig)
                self.assertEqual((self.state_dir / self.hs.PLAN_SEALED_MIRROR).read_bytes(), orig)

                # Mutating plan-ledger.json during a readonly ticket still fails
                tid_mut = f"t-{subcmd}-mut"
                self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), tid_mut, subcmd, tampered_sha)
                self.assertFalse(
                    self.hs.consume_cli_ticket_and_sign(
                        str(self.home),
                        str(self.state_dir),
                        tid_mut,
                        b'{"plan_id":"p1","mutated_during_status":true}\n',
                    )
                )

                # Empty pre_sha256 when ledger bytes exist also fails
                tid_empty = f"t-{subcmd}-empty"
                self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), tid_empty, subcmd, "")
                self.assertFalse(
                    self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), tid_empty, tampered)
                )

        # Strict non-readonly commands still reject pre-existing tamper
        for strict_sub in ("run-checks", "log-event", "ack-reanchor", "record-verdict"):
            tid_strict = f"t-{strict_sub}"
            self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), tid_strict, strict_sub, tampered_sha)
            self.assertFalse(
                self.hs.consume_cli_ticket_and_sign(str(self.home), str(self.state_dir), tid_strict, tampered)
            )

    @unittest.skipIf(sys.platform == "win32", "POSIX Layer A ticket check")
    def test_check_cli_mutation_ticket_layer_a_modes(self) -> None:
        # Missing plan-<key>.json -> allow
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
            ("allow", ""),
        )

        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        # Unsealed plan-<key>.json (e.g. only ticket present before init signs) -> allow
        pstate = self.hs._plan_state_path(str(self.home), str(self.state_dir))
        self.hs._atomic_write_json(
            pstate,
            {"version": 1, "state_dir": str(self.state_dir), "sealed": False, "needs_reseal": False},
        )
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
            ("allow", ""),
        )

        # Sealed without tickets -> refuse
        ledger_bytes = b'{"plan_id":"p1","phases":[]}\n'
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), ledger_bytes)
        status, reason = self.hs.check_cli_mutation_ticket(
            str(self.home), str(self.state_dir), "mark-criterion"
        )
        self.assertEqual(status, "refuse")
        self.assertIn("mark-criterion", reason)
        self.assertIn("claude-harness reseal-plan", reason)

        # Expired ticket -> refuse
        self.hs._atomic_write_json(
            pstate,
            {
                "version": 1,
                "state_dir": str(self.state_dir),
                "sealed": True,
                "needs_reseal": False,
                "ledger_hmac": "abc",
                "tickets": {
                    "t-old": {
                        "subcmd": "mark-criterion",
                        "pre_sha256": "abc",
                        "issued_at": time.time() - self.hs.TICKET_TTL_S - 10,
                    }
                },
            },
        )
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion")[0],
            "refuse",
        )

        # Matching live ticket -> allow, non-matching -> refuse
        pre_sha = hashlib.sha256(ledger_bytes).hexdigest()
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-mc", "mark-criterion", pre_sha)
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
            ("allow", ""),
        )
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "transition-phase")[0],
            "refuse",
        )

        # Chained ticket -> allows CHAINABLE_MUTATING_SUBS, refuses deactivate/restore-ledger
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-chain", "chained", pre_sha)
        for sub in ("mark-criterion", "link-task", "log-adr", "transition-phase"):
            self.assertEqual(
                self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), sub),
                ("allow", ""),
                sub,
            )
        for non_chain in ("deactivate", "restore-ledger"):
            self.assertEqual(
                self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), non_chain)[0],
                "refuse",
                non_chain,
            )

        # needs_reseal=True without ticket -> refuse
        self.hs._atomic_write_json(
            pstate,
            {"version": 1, "state_dir": str(self.state_dir), "sealed": False, "needs_reseal": True},
        )
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion")[0],
            "refuse",
        )

        # Corrupt JSON in plan-<key>.json -> fail-closed refuse
        pstate.write_text("{corrupt", encoding="utf-8")
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion")[0],
            "refuse",
        )

        # Mocked PermissionError (Seatbelt/bwrap sandbox) -> unreadable
        with mock.patch.object(Path, "read_text", side_effect=PermissionError("Operation not permitted")):
            self.assertEqual(
                self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
                ("unreadable", ""),
            )

    @unittest.skipIf(sys.platform == "win32", "POSIX Linux bwrap verify-state tmpfs check")
    def test_check_cli_mutation_ticket_linux_bwrap_missing_verify_state(self) -> None:
        # Unhardened + missing verify-state -> allow
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
            ("allow", ""),
        )

        # Hardened settings.json + missing verify-state (simulating Linux bwrap --tmpfs) -> unreadable
        _write_hardened_settings(self.cdir)
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
            ("unreadable", ""),
        )
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "restore-ledger"),
            ("unreadable", ""),
        )

        # Hardened settings.json + empty verify-state directory (exact bwrap --tmpfs shape) -> unreadable
        vdir = self.hs.verify_state_dir(str(self.home))
        vdir.mkdir(parents=True, exist_ok=True)
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "restore-ledger"),
            ("unreadable", ""),
        )

        # Windows does not use bwrap tmpfs -> missing plan-<key>.json returns allow
        with mock.patch.object(sys, "platform", "win32"):
            self.assertEqual(
                self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
                ("allow", ""),
            )

        # On hardened host with hmac.key present and no plan-<key>.json -> allow
        self.hs.mint_hmac_key(str(self.home))
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
            ("allow", ""),
        )

    @unittest.skipIf(sys.platform == "win32", "POSIX revoke_cli_ticket")
    def test_revoke_cli_ticket_pops_target_prunes_expired_and_preserves_siblings(self) -> None:
        # Missing plan-<key>.json -> False without creating file
        pstate = self.hs._plan_state_path(str(self.home), str(self.state_dir))
        self.assertFalse(self.hs.revoke_cli_ticket(str(self.home), str(self.state_dir), "t-missing"))
        self.assertFalse(pstate.exists())

        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))
        raw = b'{"plan_id":"p1","phases":[]}\n'
        (self.state_dir / "plan-ledger.json").write_bytes(raw)
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), raw)
        pre_sha = hashlib.sha256(raw).hexdigest()

        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-1", "restore-ledger", pre_sha)
        self.hs.issue_cli_ticket(str(self.home), str(self.state_dir), "t-2", "mark-criterion", pre_sha)
        state = json.loads(pstate.read_text(encoding="utf-8"))
        state["tickets"]["t-old"] = {
            "subcmd": "deactivate",
            "pre_sha256": pre_sha,
            "issued_at": time.time() - self.hs.TICKET_TTL_S - 10,
        }
        self.hs._atomic_write_json(pstate, state)

        # Revoking t-1 returns True, prunes t-old, and preserves t-2
        self.assertTrue(self.hs.revoke_cli_ticket(str(self.home), str(self.state_dir), "t-1"))
        self.assertIsNone(self.hs.get_ticket(str(self.home), str(self.state_dir), "t-1"))
        self.assertIsNotNone(self.hs.get_ticket(str(self.home), str(self.state_dir), "t-2"))
        self.assertNotIn("t-old", json.loads(pstate.read_text(encoding="utf-8"))["tickets"])
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "restore-ledger")[0],
            "refuse",
        )
        self.assertEqual(
            self.hs.check_cli_mutation_ticket(str(self.home), str(self.state_dir), "mark-criterion"),
            ("allow", ""),
        )
        # Second revoke returns False
        self.assertFalse(self.hs.revoke_cli_ticket(str(self.home), str(self.state_dir), "t-1"))

    @unittest.skipIf(sys.platform == "win32", "POSIX can_restore_trusted precedence")
    def test_can_restore_trusted_three_tier_precedence_and_fail_closed(self) -> None:
        _write_hardened_settings(self.cdir)
        key = self.hs.mint_hmac_key(str(self.home))

        # Non-canonical 4-space ledger signed
        raw = b'{\n    "plan_id": "p1",\n    "phases": []\n}\n'
        (self.state_dir / "plan-ledger.json").write_bytes(raw)
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), raw)
        self.assertTrue(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        snap_path = self.hs._plan_sealed_snapshot_path(str(self.home), str(self.state_dir))
        mirror_path = self.state_dir / self.hs.PLAN_SEALED_MIRROR
        good_path = self.state_dir / ".ledger.last-good.json"
        pstate_path = self.hs._plan_state_path(str(self.home), str(self.state_dir))

        # Tier 1 valid even if Tier 2 & 3 are forged/missing
        mirror_path.write_bytes(b'{"forged":true}\n')
        good_path.write_bytes(b"{bad")
        self.assertTrue(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        # Tier 1 invalid/missing -> Tier 2 valid succeeds
        snap_path.unlink()
        mirror_path.write_bytes(raw)
        self.assertTrue(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        # Tier 1 & 2 missing/invalid -> Tier 3 legacy .ledger.last-good.json valid succeeds
        mirror_path.write_bytes(b'{"forged":true}\n')
        good_path.write_bytes(raw)
        self.assertTrue(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        # All 3 forged or non-dict JSON -> False
        good_path.write_bytes(b"[1, 2, 3]\n")
        self.assertFalse(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        # Restore valid host snapshot, then check needs_reseal, empty valid_ledger_hmacs, degraded_drift, unreadable key
        snap_path.write_bytes(raw)
        self.assertTrue(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        state = json.loads(pstate_path.read_text(encoding="utf-8"))
        state_empty_hist = dict(state, valid_ledger_hmacs=[])
        self.hs._atomic_write_json(pstate_path, state_empty_hist)
        self.assertFalse(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        state_reseal = dict(state, needs_reseal=True)
        self.hs._atomic_write_json(pstate_path, state_reseal)
        self.assertFalse(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        self.hs._atomic_write_json(pstate_path, state)
        self.assertTrue(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        # degraded_drift -> False
        cfg = _hardened_settings_dict()
        cfg["sandbox"]["enabled"] = False
        (self.cdir / "settings.json").write_text(json.dumps(cfg), encoding="utf-8")
        self.assertFalse(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

        # Restore hardened, test unreadable/invalid hmac.key -> False
        _write_hardened_settings(self.cdir)
        (self.cdir / "verify-state" / "hmac.key").write_bytes(b"short")
        self.assertFalse(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))
        (self.cdir / "verify-state" / "hmac.key").write_bytes(key)
        self.assertTrue(self.hs.can_restore_trusted(str(self.home), str(self.state_dir)))

    @unittest.skipIf(sys.platform == "win32", "POSIX host mirror repair and snapshot read")
    def test_repair_sealed_mirror_from_host_and_read_snapshot_bytes(self) -> None:
        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        raw = b'{\n    "plan_id": "p1",\n    "phases": []\n}\n'
        (self.state_dir / "plan-ledger.json").write_bytes(raw)
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), raw)

        snap_path = self.hs._plan_sealed_snapshot_path(str(self.home), str(self.state_dir))
        mirror_path = self.state_dir / self.hs.PLAN_SEALED_MIRROR

        # Already matching -> (True, False)
        self.assertEqual(
            self.hs.repair_sealed_mirror_from_host(str(self.home), str(self.state_dir)),
            (True, False),
        )
        self.assertEqual(self.hs.read_sealed_snapshot_bytes(str(self.home), str(self.state_dir)), raw)

        # Missing mirror -> repaired (True, True)
        mirror_path.unlink()
        self.assertEqual(
            self.hs.repair_sealed_mirror_from_host(str(self.home), str(self.state_dir)),
            (True, True),
        )
        self.assertEqual(mirror_path.read_bytes(), raw)

        # Forged mirror -> overwritten with exact raw bytes (True, True)
        mirror_path.write_bytes(b'{"plan_id":"p1","forged":true}\n')
        self.assertEqual(
            self.hs.repair_sealed_mirror_from_host(str(self.home), str(self.state_dir)),
            (True, True),
        )
        self.assertEqual(mirror_path.read_bytes(), raw)

        # Forged host snapshot -> (False, False) and does NOT overwrite mirror
        snap_path.write_bytes(b'{"forged_host":true}\n')
        mirror_path.write_bytes(b'{"kept":1}\n')
        self.assertEqual(
            self.hs.repair_sealed_mirror_from_host(str(self.home), str(self.state_dir)),
            (False, False),
        )
        self.assertEqual(mirror_path.read_bytes(), b'{"kept":1}\n')

        # Key rotation preserves sealed-<key>.json as pre-rotation diff baseline for read_sealed_snapshot_bytes
        snap_path.write_bytes(raw)
        self.hs.purge_untrusted_state_and_rotate_key(str(self.home))
        self.assertEqual(self.hs.read_sealed_snapshot_bytes(str(self.home), str(self.state_dir)), raw)
        self.assertEqual(
            self.hs.repair_sealed_mirror_from_host(str(self.home), str(self.state_dir)),
            (False, False),
        )

    @unittest.skipIf(sys.platform == "win32", "POSIX audit_sealed_plans classification")
    def test_audit_sealed_plans_classifies_all_issues(self) -> None:
        self.assertEqual(self.hs.audit_sealed_plans(str(self.home)), [])
        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        # 1. Healthy sealed plan -> excluded
        s1 = self.tmp / "plan-state" / "projects" / "p-ok"
        s1.mkdir(parents=True)
        d1 = {"plan_id": "p-ok", "project_root": str(self.repo), "phases": []}
        b1 = json.dumps(d1).encode("utf-8")
        (s1 / "plan-ledger.json").write_bytes(b1)
        (s1 / ".ledger-digest").write_text(
            self.hs._sha256_bytes(self.hs._canonical_json_bytes(d1)) + "\n",
            encoding="utf-8",
        )
        self.hs.sign_ledger_host(str(self.home), str(s1), b1)

        # 1b. Sealed plan with valid HMAC but missing or mismatched .ledger-digest -> digest_mismatch
        s_dig_miss = self.tmp / "plan-state" / "projects" / "p-dig-miss"
        s_dig_miss.mkdir(parents=True)
        b_dm = json.dumps({"plan_id": "p-dm", "project_root": "/tmp/r-dm", "phases": []}).encode("utf-8")
        (s_dig_miss / "plan-ledger.json").write_bytes(b_dm)
        self.hs.sign_ledger_host(str(self.home), str(s_dig_miss), b_dm)

        s_dig_bad = self.tmp / "plan-state" / "projects" / "p-dig-bad"
        s_dig_bad.mkdir(parents=True)
        b_db = json.dumps({"plan_id": "p-db", "project_root": "/tmp/r-db", "phases": []}).encode("utf-8")
        (s_dig_bad / "plan-ledger.json").write_bytes(b_db)
        (s_dig_bad / ".ledger-digest").write_text("0" * 64 + "\n", encoding="utf-8")
        self.hs.sign_ledger_host(str(self.home), str(s_dig_bad), b_db)

        # 2. Unsealed plan -> excluded
        s_unsealed = self.tmp / "plan-state" / "projects" / "p-unsealed"
        s_unsealed.mkdir(parents=True)
        self.hs._atomic_write_json(
            self.hs._plan_state_path(str(self.home), str(s_unsealed)),
            {"version": 1, "state_dir": str(s_unsealed), "sealed": False, "needs_reseal": False},
        )

        # 3. HMAC mismatch
        s_hmac = self.tmp / "plan-state" / "projects" / "p-hmac"
        s_hmac.mkdir(parents=True)
        b_hmac = json.dumps({"plan_id": "p-hmac", "project_root": "/tmp/r-hmac", "phases": []}).encode("utf-8")
        (s_hmac / "plan-ledger.json").write_bytes(b_hmac)
        self.hs.sign_ledger_host(str(self.home), str(s_hmac), b_hmac)
        (s_hmac / "plan-ledger.json").write_bytes(b'{"plan_id":"p-hmac","tampered":true,"phases":[]}\n')

        # 4. Missing ledger
        s_miss = self.tmp / "plan-state" / "projects" / "p-miss"
        s_miss.mkdir(parents=True)
        self.hs.sign_ledger_host(str(self.home), str(s_miss), b'{"plan_id":"p-miss","phases":[]}\n')

        # 5. Corrupt ledger (invalid JSON & non-dict JSON)
        s_cor_led = self.tmp / "plan-state" / "projects" / "p-cor-led"
        s_cor_led.mkdir(parents=True)
        self.hs.sign_ledger_host(str(self.home), str(s_cor_led), b'{"plan_id":"p-cor","phases":[]}\n')
        (s_cor_led / "plan-ledger.json").write_bytes(b"{not-json")

        s_cor_nondict = self.tmp / "plan-state" / "projects" / "p-cor-nondict"
        s_cor_nondict.mkdir(parents=True)
        self.hs.sign_ledger_host(str(self.home), str(s_cor_nondict), b'{"plan_id":"p-nd","phases":[]}\n')
        (s_cor_nondict / "plan-ledger.json").write_bytes(b"[1, 2, 3]\n")

        # 6. needs_reseal with valid ledger
        s_reseal = self.tmp / "plan-state" / "projects" / "p-reseal"
        s_reseal.mkdir(parents=True)
        b_reseal = json.dumps({"plan_id": "p-reseal", "project_root": "/tmp/r-res", "phases": []}).encode("utf-8")
        (s_reseal / "plan-ledger.json").write_bytes(b_reseal)
        p_reseal = self.hs._plan_state_path(str(self.home), str(s_reseal))
        self.hs._atomic_write_json(
            p_reseal,
            {
                "version": 1,
                "state_dir": str(s_reseal),
                "project_root": "/tmp/r-res",
                "sealed": False,
                "needs_reseal": True,
            },
        )

        # 7. Corrupt plan state JSON & plan state missing state_dir
        vdir = self.hs.verify_state_dir(str(self.home))
        corrupt_state_path = vdir / "plan-deadbeef00000000.json"
        corrupt_state_path.write_text("{corrupt", encoding="utf-8")
        missing_sdir_path = vdir / "plan-deadbeef11111111.json"
        self.hs._atomic_write_json(missing_sdir_path, {"version": 1, "sealed": True})

        items = self.hs.audit_sealed_plans(str(self.home))
        expected_keys = {"issue", "plan_state", "project_root", "state_dir", "ledger_path"}
        for item in items:
            self.assertEqual(set(item.keys()), expected_keys)
        by_state = {item["plan_state"]: item for item in items}

        self.assertNotIn(str(self.hs._plan_state_path(str(self.home), str(s1))), by_state)
        self.assertNotIn(str(self.hs._plan_state_path(str(self.home), str(s_unsealed))), by_state)
        self.assertEqual(by_state[str(self.hs._plan_state_path(str(self.home), str(s_dig_miss)))]["issue"], "digest_mismatch")
        self.assertEqual(by_state[str(self.hs._plan_state_path(str(self.home), str(s_dig_bad)))]["issue"], "digest_mismatch")
        self.assertEqual(by_state[str(self.hs._plan_state_path(str(self.home), str(s_hmac)))]["issue"], "hmac_mismatch")
        self.assertEqual(by_state[str(self.hs._plan_state_path(str(self.home), str(s_miss)))]["issue"], "missing_ledger")
        self.assertEqual(by_state[str(self.hs._plan_state_path(str(self.home), str(s_cor_led)))]["issue"], "corrupt_ledger")
        self.assertEqual(by_state[str(self.hs._plan_state_path(str(self.home), str(s_cor_nondict)))]["issue"], "corrupt_ledger")
        self.assertEqual(by_state[str(p_reseal)]["issue"], "needs_reseal")
        self.assertEqual(by_state[str(corrupt_state_path)]["issue"], "corrupt_state")
        self.assertEqual(by_state[str(missing_sdir_path)]["issue"], "corrupt_state")

    @unittest.skipIf(sys.platform == "win32", "POSIX reseal_single_plan flow")
    def test_reseal_single_plan_all_statuses_raw_bytes_verdict_preservation_and_errors(self) -> None:
        # Unhardened -> PermissionError
        with self.assertRaises(PermissionError):
            self.hs.reseal_single_plan(str(self.home), str(self.state_dir))

        _write_hardened_settings(self.cdir)
        # Missing hmac.key while hardened -> PermissionError
        with self.assertRaises(PermissionError):
            self.hs.reseal_single_plan(str(self.home), str(self.state_dir))

        self.hs.mint_hmac_key(str(self.home))

        # Missing / invalid plan-ledger.json -> ValueError
        with self.assertRaises(ValueError):
            self.hs.reseal_single_plan(str(self.home), str(self.state_dir))
        (self.state_dir / "plan-ledger.json").write_bytes(b'{"plan_id": "p1"}')  # missing phases list
        with self.assertRaises(ValueError):
            self.hs.reseal_single_plan(str(self.home), str(self.state_dir))
        (self.state_dir / "plan-ledger.json").write_bytes(b'{"plan_id": 123, "phases": []}')
        with self.assertRaises(ValueError):
            self.hs.reseal_single_plan(str(self.home), str(self.state_dir))
        (self.state_dir / "plan-ledger.json").write_bytes(b"[1, 2]")
        with self.assertRaises(ValueError):
            self.hs.reseal_single_plan(str(self.home), str(self.state_dir))

        # Seed original signed plan with verdict + gate_pass + ADRs + reminder state
        orig_obj = {
            "plan_id": "demo-plan",
            "project_root": str(self.repo),
            "active_phase_id": "P1",
            "phases": [
                {
                    "id": "P1",
                    "status": "in_progress",
                    "acceptance_criteria": [
                        {"id": "P1-AC1", "passes": True},
                        {"id": "P1-AC2", "passes": False},
                        {"id": "P1-AC3", "passes": False, "retired_by": "ADR-1"},
                    ],
                },
                {
                    "id": "P2",
                    "status": "pending",
                    "acceptance_criteria": [{"id": "P2-AC1", "passes": False}],
                },
            ],
        }
        orig_bytes = (json.dumps(orig_obj, indent=2) + "\n").encode("utf-8")
        (self.state_dir / "plan-ledger.json").write_bytes(orig_bytes)
        sig_orig = self.hs.sign_ledger_host(str(self.home), str(self.state_dir), orig_bytes)
        assert sig_orig is not None
        (self.state_dir / ".ledger-digest").write_text(
            self.hs._sha256_bytes(self.hs._canonical_json_bytes(orig_obj)) + "\n",
            encoding="utf-8",
        )
        verdict = {"phase_id": "P1", "verdict": "PASS", "tree_fingerprint": "fp-keep"}
        self.hs.issue_cli_ticket(
            str(self.home),
            str(self.state_dir),
            "t-v",
            "record-verdict",
            hashlib.sha256(orig_bytes).hexdigest(),
            agent_type="plan-engine:phase-verifier",
        )
        self.assertTrue(
            self.hs.consume_cli_ticket_and_sign(
                str(self.home), str(self.state_dir), "t-v", orig_bytes, verdict_record=verdict
            )
        )
        self.hs.record_gate_pass(str(self.home), str(self.state_dir), "P1", "fp-keep", "dig-keep")
        (self.state_dir / "decisions-adr.jsonl").write_text(
            '{"id":"ADR-1"}\n\n{"id":"ADR-2"}\n',
            encoding="utf-8",
        )

        # Already sealed -> idempotent
        already = self.hs.reseal_single_plan(str(self.home), str(self.state_dir))
        expected_keys = {
            "status",
            "plan_state",
            "state_dir",
            "project_root",
            "ledger_path",
            "has_previous_snapshot",
            "previous_text",
            "current_text",
            "summary",
            "preserved_verdicts",
            "preserved_gate_passes",
        }
        self.assertEqual(set(already.keys()), expected_keys)
        self.assertEqual(already["status"], "already_sealed")
        self.assertEqual(already["preserved_verdicts"], 1)
        self.assertEqual(already["preserved_gate_passes"], 1)
        self.assertEqual(
            already["summary"],
            {
                "plan_id": "demo-plan",
                "active_phase_id": "P1",
                "phases": [
                    {"id": "P1", "status": "in_progress", "passed": 1, "total": 2},
                    {"id": "P2", "status": "pending", "passed": 0, "total": 1},
                ],
                "adr_count": 2,
            },
        )

        # Hand-edit plan-ledger.json with non-canonical 4-space indentation
        edited_obj = json.loads(orig_bytes.decode("utf-8"))
        edited_obj["phases"][0]["acceptance_criteria"][1]["passes"] = True
        edited_raw = (json.dumps(edited_obj, indent=4) + "\n").encode("utf-8")
        (self.state_dir / "plan-ledger.json").write_bytes(edited_raw)
        reminder_path = self.state_dir / ".last-reminder-state.json"
        reminder_path.write_text('{"tampered":true}\n', encoding="utf-8")

        # dry_run=True -> would_reseal, writes nothing
        dry = self.hs.reseal_single_plan(str(self.home), str(self.state_dir), dry_run=True)
        self.assertEqual(set(dry.keys()), expected_keys)
        self.assertEqual(dry["status"], "would_reseal")
        self.assertIs(dry["has_previous_snapshot"], True)
        self.assertEqual(dry["previous_text"], orig_bytes.decode("utf-8"))
        self.assertEqual(dry["current_text"], edited_raw.decode("utf-8"))
        self.assertEqual(dry["preserved_verdicts"], 1)
        self.assertEqual(dry["preserved_gate_passes"], 1)
        self.assertFalse(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), edited_raw))
        self.assertTrue(reminder_path.exists())

        # Real reseal -> resealed, raw 4-space bytes exact, verdicts & gate_passes preserved
        res = self.hs.reseal_single_plan(str(self.home), str(self.state_dir), dry_run=False)
        self.assertEqual(set(res.keys()), expected_keys)
        self.assertEqual(res["status"], "resealed")
        self.assertEqual(res["preserved_verdicts"], 1)
        self.assertEqual(res["preserved_gate_passes"], 1)
        self.assertEqual((self.state_dir / "plan-ledger.json").read_bytes(), edited_raw)
        self.assertEqual((self.state_dir / ".ledger.last-good.json").read_bytes(), edited_raw)
        self.assertEqual((self.state_dir / self.hs.PLAN_SEALED_MIRROR).read_bytes(), edited_raw)
        self.assertEqual(
            self.hs._plan_sealed_snapshot_path(str(self.home), str(self.state_dir)).read_bytes(),
            edited_raw,
        )
        self.assertTrue((self.state_dir / self.hs.PLAN_SEALED_MARKER).is_file())
        self.assertFalse(reminder_path.exists())
        expected_dig = self.hs._sha256_bytes(self.hs._canonical_json_bytes(edited_obj))
        self.assertEqual((self.state_dir / ".ledger-digest").read_text(encoding="utf-8").strip(), expected_dig)
        self.assertTrue(self.hs.verify_ledger_hmac(str(self.home), str(self.state_dir), edited_raw))
        self.assertTrue(self.hs.verify_verdict_hmac(str(self.home), str(self.state_dir), verdict))
        self.assertTrue(self.hs.lookup_gate_pass(str(self.home), str(self.state_dir), "P1", "fp-keep", "dig-keep"))
        self.assertEqual(self.hs.audit_sealed_plans(str(self.home)), [])
        # valid_ledger_hmacs preserves prior sig + new sig
        pstate = json.loads(self.hs._plan_state_path(str(self.home), str(self.state_dir)).read_text(encoding="utf-8"))
        self.assertIn(sig_orig, pstate["valid_ledger_hmacs"])
        self.assertIn(pstate["ledger_hmac"], pstate["valid_ledger_hmacs"])

        # Second call -> already_sealed
        self.assertEqual(self.hs.reseal_single_plan(str(self.home), str(self.state_dir))["status"], "already_sealed")

        # No previous snapshot -> has_previous_snapshot=False, previous_text=None
        self.hs._plan_sealed_snapshot_path(str(self.home), str(self.state_dir)).unlink()
        (self.state_dir / ".ledger-digest").unlink()
        no_snap = self.hs.reseal_single_plan(str(self.home), str(self.state_dir), dry_run=True)
        self.assertEqual(no_snap["status"], "would_reseal")
        self.assertIs(no_snap["has_previous_snapshot"], False)
        self.assertIsNone(no_snap["previous_text"])

        # degraded_drift -> PermissionError
        cfg = _hardened_settings_dict()
        cfg["sandbox"]["filesystem"]["denyRead"] = []
        (self.cdir / "settings.json").write_text(json.dumps(cfg), encoding="utf-8")
        with self.assertRaises(PermissionError):
            self.hs.reseal_single_plan(str(self.home), str(self.state_dir))

    @unittest.skipIf(sys.platform == "win32", "POSIX reseal_plans mirror/last-good/reminder parity")
    def test_reseal_plans_writes_last_good_snapshots_and_clears_reminder(self) -> None:
        _write_hardened_settings(self.cdir)
        self.hs.mint_hmac_key(str(self.home))

        raw = b'{\n    "plan_id": "p-bulk",\n    "active_phase_id": "P1",\n    "project_root": "R",\n    "phases": []\n}\n'
        (self.state_dir / "plan-ledger.json").write_bytes(raw)
        self.hs.sign_ledger_host(str(self.home), str(self.state_dir), raw)
        self.hs.purge_untrusted_state_and_rotate_key(str(self.home))
        (self.state_dir / ".last-reminder-state.json").write_text("{}", encoding="utf-8")
        (self.state_dir / ".ledger.last-good.json").unlink(missing_ok=True)
        (self.state_dir / self.hs.PLAN_SEALED_MIRROR).unlink(missing_ok=True)
        (self.state_dir / self.hs.PLAN_SEALED_MARKER).unlink(missing_ok=True)

        res = self.hs.reseal_plans(str(self.home))
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["status"], "resealed")
        self.assertEqual((self.state_dir / ".ledger.last-good.json").read_bytes(), raw)
        self.assertEqual((self.state_dir / self.hs.PLAN_SEALED_MIRROR).read_bytes(), raw)
        self.assertEqual(
            self.hs._plan_sealed_snapshot_path(str(self.home), str(self.state_dir)).read_bytes(),
            raw,
        )
        self.assertTrue((self.state_dir / self.hs.PLAN_SEALED_MARKER).is_file())
        self.assertFalse((self.state_dir / ".last-reminder-state.json").exists())

    def test_win32_reseal_single_plan_and_audit_parity(self) -> None:
        with mock.patch.object(sys, "platform", "win32"):
            # Unhardened -> PermissionError
            with self.assertRaises(PermissionError):
                self.hs.reseal_single_plan(str(self.home), str(self.state_dir))

            _write_hardened_settings(self.cdir, "~/.claude")
            (self.cdir / ".claude-harness-hardening.json").write_text(
                json.dumps({"schema": 3, "allow_uncontained_windows": True}),
                encoding="utf-8",
            )

            raw = b'{\n    "plan_id": "p-win",\n    "active_phase_id": "P1",\n    "phases": []\n}\n'
            (self.state_dir / "plan-ledger.json").write_bytes(raw)
            (self.state_dir / ".last-reminder-state.json").write_text("{}", encoding="utf-8")

            dry = self.hs.reseal_single_plan(str(self.home), str(self.state_dir), dry_run=True)
            self.assertEqual(dry["status"], "would_reseal")
            self.assertFalse((self.state_dir / ".ledger-digest").exists())

            res = self.hs.reseal_single_plan(str(self.home), str(self.state_dir), dry_run=False)
            self.assertEqual(res["status"], "resealed")
            self.assertEqual((self.state_dir / ".ledger.last-good.json").read_bytes(), raw)
            expected_dig = self.hs._sha256_bytes(self.hs._canonical_json_bytes(json.loads(raw.decode("utf-8"))))
            self.assertEqual((self.state_dir / ".ledger-digest").read_text(encoding="utf-8").strip(), expected_dig)
            self.assertFalse((self.state_dir / ".last-reminder-state.json").exists())
            # Windows unkeyed mode must not mint hmac.key or write .sealed / sealed-<key>.json
            self.assertFalse(self.hs.has_hmac_key(str(self.home)))
            self.assertFalse((self.state_dir / self.hs.PLAN_SEALED_MARKER).exists())
            self.assertFalse(self.hs._plan_sealed_snapshot_path(str(self.home), str(self.state_dir)).exists())

            self.assertEqual(
                self.hs.reseal_single_plan(str(self.home), str(self.state_dir))["status"],
                "already_sealed",
            )
            self.assertEqual(self.hs.audit_sealed_plans(str(self.home)), [])

            # Stray sealed=True on Windows flagged as hmac_mismatch in audit_sealed_plans
            pstate = self.hs._plan_state_path(str(self.home), str(self.state_dir))
            self.hs._atomic_write_json(
                pstate,
                {
                    "version": 1,
                    "state_dir": self.hs._canonical_path(str(self.state_dir)),
                    "sealed": True,
                    "needs_reseal": False,
                },
            )
            audited = self.hs.audit_sealed_plans(str(self.home))
            self.assertEqual(len(audited), 1)
            self.assertEqual(audited[0]["issue"], "hmac_mismatch")

            # Stray hmac.key on Windows -> PermissionError in reseal_single_plan
            vdir = self.hs.verify_state_dir(str(self.home))
            vdir.mkdir(parents=True, exist_ok=True)
            (vdir / "hmac.key").write_bytes(b"k" * 32)
            with self.assertRaises(PermissionError):
                self.hs.reseal_single_plan(str(self.home), str(self.state_dir))


if __name__ == "__main__":
    unittest.main()
