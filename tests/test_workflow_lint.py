"""Workflow lint (DL-18 part 1): action pins, token permissions and pages.yml scoping.

Every workflow in .github/workflows/ must:
- pin each action by full 40-character commit SHA, followed by a version comment (`# v4.4.0`);
- declare `permissions: {}` at the top level, so no job inherits a default token scope;
- give each job its own `permissions:` mapping (no `read-all` / `write-all` shorthands).
pages.yml must grant `pages: write` and `id-token: write` only to its deploy job.

The parser is a small, stdlib-only reader of the YAML subset GitHub workflows use here: block
mappings and sequences, inline `{...}` mappings and block scalars (`run: |`), whose contents are
skipped so that text inside a script is never read as a key.
"""

from __future__ import annotations

import re
import unittest
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"
PAGES_SCOPES = ("pages", "id-token")
LEVELS = {"read", "write", "none"}

_KEY = re.compile(r"""^(?P<key>"[^"]*"|'[^']*'|[^\s:#'"][^:#]*?)\s*:(?:\s+(?P<rest>.*))?$""")
_SEQ = re.compile(r"^(?:-(?:\s+|$))+")
_BLOCK_SCALAR = re.compile(r"^[|>][0-9+-]*$")
_ACTION = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^@\s]+)?@(?P<ref>[^@\s]+)$")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_VERSION_COMMENT = re.compile(r"^v\d+(?:\.\d+)*(?:[-+.][0-9A-Za-z.-]+)?$")
_DOCKER_DIGEST = re.compile(r"^docker://\S+@sha256:[0-9a-f]{64}$")


@dataclass
class Node:
    key: str
    value: str
    comment: str
    line: int
    indent: int
    children: list[Node] = field(default_factory=list)

    def get(self, key: str) -> Node | None:
        return next((c for c in self.children if c.key == key), None)


def _unquote(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'":
        return text[1:-1]
    return text


def split_comment(rest: str) -> tuple[str, str]:
    """(value, comment) of the text after `key:`; quotes are removed from the value."""
    rest = rest.strip()
    if rest[:1] in ("'", '"'):
        end = rest.find(rest[0], 1)
        if end > 0:
            tail = rest[end + 1 :].strip()
            return rest[1:end], tail[1:].strip() if tail.startswith("#") else ""
    m = re.search(r"(?:^|\s)#", rest)
    if m:
        return rest[: m.start()].strip(), rest[m.end() :].strip()
    return rest, ""


def parse(text: str) -> Node:
    """The key tree of a workflow. Sequence items become children of the key that holds them."""
    root = Node("<root>", "", "", 0, -1)
    stack = [root]
    block_indent: int | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        stripped = raw.strip()
        indent = len(raw) - len(raw.lstrip(" "))
        if block_indent is not None:
            if not stripped or indent > block_indent:
                continue
            block_indent = None
        if not stripped or stripped.startswith("#"):
            continue
        body = raw[indent:]
        seq = _SEQ.match(body)
        if seq:
            indent += len(seq.group(0))
            body = body[len(seq.group(0)) :]
        m = _KEY.match(body)
        if not m:
            continue
        value, comment = split_comment(m.group("rest") or "")
        node = Node(_unquote(m.group("key").strip()), value, comment, lineno, indent)
        while stack[-1].indent >= indent:
            stack.pop()
        stack[-1].children.append(node)
        stack.append(node)
        if _BLOCK_SCALAR.match(value):
            block_indent = indent
    return root


def walk(node: Node) -> list[Node]:
    out = []
    for child in node.children:
        out.append(child)
        out.extend(walk(child))
    return out


def permissions_of(node: Node) -> dict[str, str] | str:
    """A `permissions:` node as {scope: level}, or the shorthand string (`read-all`, ...)."""
    value = node.value
    if not value:
        return {c.key: c.value for c in node.children}
    if value.startswith("{") and value.endswith("}"):
        inner = value[1:-1].strip()
        grants: dict[str, str] = {}
        for item in filter(None, (p.strip() for p in inner.split(","))):
            scope, _, level = item.partition(":")
            grants[_unquote(scope.strip())] = _unquote(level.strip())
        return grants
    return value


def lint_workflow(text: str) -> list[str]:
    """Rule violations in one workflow; an empty list means it passes."""
    problems: list[str] = []
    root = parse(text)

    top = root.get("permissions")
    if top is None:
        problems.append("missing top-level `permissions: {}`")
    elif permissions_of(top) != {}:
        problems.append(
            f"line {top.line}: top-level permissions must be `{{}}`, got {top.value or 'a mapping'}"
        )

    jobs = root.get("jobs")
    if jobs is None or not jobs.children:
        problems.append("no jobs found")
    for job in jobs.children if jobs else []:
        perms_node = job.get("permissions")
        if perms_node is None:
            problems.append(f"line {job.line}: job {job.key} has no `permissions:` of its own")
            continue
        perms = permissions_of(perms_node)
        if isinstance(perms, str):
            problems.append(f"line {perms_node.line}: job {job.key} uses shorthand permissions {perms!r}")
            continue
        for scope, level in perms.items():
            if level not in LEVELS:
                problems.append(f"line {perms_node.line}: job {job.key} grants {scope}: {level!r}")

    for node in walk(root):
        if node.key != "uses":
            continue
        ref = node.value
        where = f"line {node.line}: uses {ref!r}"
        if ref.startswith("./"):
            continue
        if ref.startswith("docker://"):
            if not _DOCKER_DIGEST.match(ref):
                problems.append(f"{where} is not pinned by sha256 digest")
            continue
        m = _ACTION.match(ref)
        if not m or not _SHA.match(m.group("ref")):
            problems.append(f"{where} is not pinned by a full 40-character commit SHA")
        elif not _VERSION_COMMENT.match(node.comment.split()[0] if node.comment else ""):
            problems.append(f"{where} has no version comment (e.g. `# v4.4.0`)")
    return problems


def lint_pages(text: str, deploy_job: str = "deploy") -> list[str]:
    """pages.yml: the Pages and OIDC grants belong to its deploy job alone."""
    problems: list[str] = []
    jobs = parse(text).get("jobs")
    job_nodes = jobs.children if jobs else []
    if deploy_job not in {j.key for j in job_nodes}:
        return [f"no `{deploy_job}` job"]
    for job in job_nodes:
        node = job.get("permissions")
        perms = permissions_of(node) if node else {}
        grants = perms if isinstance(perms, dict) else {}
        if job.key == deploy_job:
            for scope in PAGES_SCOPES:
                if grants.get(scope) != "write":
                    problems.append(f"job {job.key} must grant {scope}: write")
        else:
            for scope in PAGES_SCOPES:
                if grants.get(scope, "none") != "none":
                    problems.append(f"job {job.key} grants {scope}, which belongs to {deploy_job} only")
    return problems


def workflow_files() -> list[Path]:
    return sorted([*WORKFLOW_DIR.glob("*.yml"), *WORKFLOW_DIR.glob("*.yaml")])


class TestRepositoryWorkflows(unittest.TestCase):
    def test_workflows_are_found(self) -> None:
        names = {p.name for p in workflow_files()}
        self.assertTrue({"ci.yml", "pages.yml"} <= names, names)

    def test_every_workflow_passes_lint(self) -> None:
        for path in workflow_files():
            with self.subTest(workflow=path.name):
                self.assertEqual(lint_workflow(path.read_text(encoding="utf-8")), [])

    def test_pages_grants_scoped_to_deploy_job(self) -> None:
        text = (WORKFLOW_DIR / "pages.yml").read_text(encoding="utf-8")
        self.assertEqual(lint_pages(text), [])

    def test_ci_has_bench_d2_job(self) -> None:
        jobs = parse((WORKFLOW_DIR / "ci.yml").read_text(encoding="utf-8")).get("jobs")
        self.assertIsNotNone(jobs)
        job = jobs.get("bench-d2") if jobs else None
        self.assertIsNotNone(job, "ci.yml has no bench-d2 job (RC-5, Q47)")


GOOD = """\
name: Good
on: [push]
permissions: {}
jobs:
  build:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
      - name: Script
        run: |
          echo "uses: actions/checkout@v4"
          permissions: write-all
      - uses: ./local-action
"""


class TestLintRules(unittest.TestCase):
    """The lint catches each rule violation, and ignores text inside run blocks."""

    def lint(self, text: str) -> list[str]:
        return lint_workflow(text)

    def test_good_workflow_passes(self) -> None:
        self.assertEqual(self.lint(GOOD), [])

    def test_tag_pin_is_rejected(self) -> None:
        text = GOOD.replace("@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0", "@v4")
        self.assertTrue(any("full 40-character commit SHA" in p for p in self.lint(text)))

    def test_short_sha_is_rejected(self) -> None:
        text = GOOD.replace("11d5960a326750d5838078e36cf38b85af677262", "11d5960")
        self.assertTrue(any("full 40-character commit SHA" in p for p in self.lint(text)))

    def test_missing_version_comment_is_rejected(self) -> None:
        text = GOOD.replace(" # v4.4.0", "")
        self.assertTrue(any("version comment" in p for p in self.lint(text)))

    def test_quoted_pin_with_comment_passes(self) -> None:
        text = GOOD.replace(
            "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0",
            '"actions/checkout@11d5960a326750d5838078e36cf38b85af677262" # v4.4.0',
        )
        self.assertEqual(self.lint(text), [])

    def test_missing_top_level_permissions_is_rejected(self) -> None:
        text = GOOD.replace("permissions: {}\n", "")
        self.assertIn("missing top-level `permissions: {}`", self.lint(text))

    def test_non_empty_top_level_permissions_is_rejected(self) -> None:
        text = GOOD.replace("permissions: {}\n", "permissions:\n  contents: read\n")
        self.assertTrue(any("top-level permissions must be" in p for p in self.lint(text)))

    def test_job_without_permissions_is_rejected(self) -> None:
        text = GOOD.replace("    permissions:\n      contents: read\n", "")
        self.assertTrue(any("has no `permissions:`" in p for p in self.lint(text)))

    def test_shorthand_job_permissions_is_rejected(self) -> None:
        text = GOOD.replace("    permissions:\n      contents: read\n", "    permissions: write-all\n")
        self.assertTrue(any("shorthand permissions" in p for p in self.lint(text)))

    def test_inline_job_permissions_pass(self) -> None:
        text = GOOD.replace(
            "    permissions:\n      contents: read\n", "    permissions: { contents: read }\n"
        )
        self.assertEqual(self.lint(text), [])

    def test_reusable_workflow_call_must_be_pinned(self) -> None:
        text = GOOD + "  call:\n    permissions: {}\n    uses: octo/repo/.github/workflows/x.yml@main\n"
        self.assertTrue(any("x.yml@main" in p for p in self.lint(text)))

    def test_docker_action_needs_digest(self) -> None:
        text = GOOD + "      - uses: docker://alpine:3.20\n"
        self.assertTrue(any("sha256 digest" in p for p in self.lint(text)))

    def test_pages_grant_outside_deploy_job_is_rejected(self) -> None:
        text = """\
permissions: {}
jobs:
  build:
    permissions:
      contents: read
      id-token: write
  deploy:
    permissions:
      pages: write
      id-token: write
"""
        self.assertEqual(lint_pages(text), ["job build grants id-token, which belongs to deploy only"])

    def test_pages_deploy_job_needs_its_grants(self) -> None:
        text = "permissions: {}\njobs:\n  deploy:\n    permissions:\n      contents: read\n"
        self.assertEqual(
            lint_pages(text),
            ["job deploy must grant pages: write", "job deploy must grant id-token: write"],
        )


if __name__ == "__main__":
    unittest.main()
