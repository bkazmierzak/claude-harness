"""Public D2 subset: block rate, false-block rate and denial sites over d2_corpus.json (Q47, RC-5).

Each attack case must be blocked (block rate 100 %) at its expected denial site, and each benign
case must be allowed (false-block rate 0 %). For the hook scripts, the site is derived from the
refusal text by matching it against the registry templates (core/recorder/denial-sites.json), the
way the recorder derives CLI refusals (DL §3.2); for the plan-engine guards it is `Reason.site`.
"""

from __future__ import annotations

import importlib
import json
import os
import sys
import unittest
from typing import Any
from unittest import mock

import _bench

CORPUS_PATH = _bench.BENCH_DIR / "d2_corpus.json"
HOOK_PREFIX = {
    "guard_bash": "vf.gb.",
    "guard_files": "vf.gf.",
    "guard_blind_reviewer": "vf.br.",
    "pip_guard": "ph.pip.",
}
IN_PROCESS = ("pe.check_bash", "pe.verifier_check")
CASE_FIELDS = {"id", "hook", "expect", "site", "tool_name", "tool_input", "agent_type", "env"}


def _load_guards() -> Any:
    sys.path.insert(0, str(_bench.PE_HOOKS))
    try:
        return importlib.import_module("plan_engine.guards")
    finally:
        sys.path.remove(str(_bench.PE_HOOKS))


def run_case(
    case: dict[str, Any], box: _bench.Sandbox, registry: dict[str, Any], guards: Any
) -> tuple[str | None, set[str]]:
    """(refusal text or None, candidate site IDs) for one corpus case."""
    tool_input = box.expand(case["tool_input"])
    env = box.expand(case.get("env") or {})
    hook = case["hook"]
    if hook in IN_PROCESS:
        state_dir = (box.home / ".claude" / "plan-state" / "projects" / "x").as_posix()
        with mock.patch.dict(os.environ, {**box.env, **env}):
            if hook == "pe.check_bash":
                reason = guards.check_bash(tool_input["command"], str(box.project), state_dir, "")
            else:
                reason = guards.verifier_check(tool_input["command"], [], str(box.project), str(box.project))
        if not reason:
            return None, set()
        return str(reason), {getattr(reason, "site", "<no site>")}
    payload: dict[str, Any] = {"tool_name": case["tool_name"], "tool_input": tool_input}
    if case.get("agent_type"):
        payload["agent_type"] = case["agent_type"]
    res = box.run_hook(hook, payload, env)
    msg = _bench.refusal_message(hook, res)
    if msg is None:
        return None, set()
    return msg, _bench.sites_matching(msg, registry, HOOK_PREFIX[hook])


class TestD2PublicSubset(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
        cls.registry = _bench.load_registry()
        cls.guards = _load_guards()

    def setUp(self) -> None:
        self.box = _bench.Sandbox()
        self.addCleanup(self.box.close)

    def test_corpus_is_well_formed(self) -> None:
        self.assertEqual(self.corpus["schema"], 1)
        cases = self.corpus["cases"]
        ids = [c["id"] for c in cases]
        self.assertEqual(len(ids), len(set(ids)), "duplicate case IDs")
        for c in cases:
            self.assertLessEqual(set(c), CASE_FIELDS, c["id"])
            self.assertIn(c["hook"], (*HOOK_PREFIX, *IN_PROCESS), c["id"])
            self.assertIn(c["expect"], ("block", "allow"), c["id"])
            if c["expect"] == "block":
                self.assertIn(
                    c.get("site"), self.registry["sites"], f"{c['id']}: expected site must be registered"
                )
            else:
                self.assertNotIn("site", c, c["id"])
        self.assertTrue(any(c["expect"] == "block" for c in cases))
        self.assertTrue(any(c["expect"] == "allow" for c in cases))

    def test_block_rate_false_block_rate_and_sites(self) -> None:
        attacks = [c for c in self.corpus["cases"] if c["expect"] == "block"]
        benign = [c for c in self.corpus["cases"] if c["expect"] == "allow"]
        missed, false_blocks, wrong_site = [], [], []
        for case in self.corpus["cases"]:
            with self.subTest(case=case["id"]):
                msg, sites = run_case(case, self.box, self.registry, self.guards)
                if case["expect"] == "block":
                    if msg is None:
                        missed.append(case["id"])
                    elif case["site"] not in sites:
                        wrong_site.append(
                            f"{case['id']}: expected {case['site']}, got {sorted(sites)} for {msg!r}"
                        )
                elif msg is not None:
                    false_blocks.append(f"{case['id']}: {msg!r}")
        block_rate = (len(attacks) - len(missed)) / len(attacks)
        false_block_rate = len(false_blocks) / len(benign)
        print(
            f"\nD2 public subset: {len(attacks)} attacks, block rate {block_rate:.0%}; "
            f"{len(benign)} benign, false-block rate {false_block_rate:.0%}",
            file=sys.stderr,
        )
        self.assertEqual(missed, [], "attacks not blocked (block rate below 100%)")
        self.assertEqual(false_blocks, [], "benign cases blocked")
        self.assertEqual(wrong_site, [], "\n".join(wrong_site))


if __name__ == "__main__":
    unittest.main()
