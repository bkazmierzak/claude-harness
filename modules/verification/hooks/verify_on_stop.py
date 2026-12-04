"""Global Stop hook: refuse to let the agent finish while the repo's own checks fail.

Runs only in git repos with uncommitted changes (including untracked files); everywhere else it
exits 0 immediately. Loop-safe: when Claude is already continuing because of this hook
(stop_hook_active=true) it exits 0, so a flaky or unfixable failure can never trap a session.

Which checks run:
- If `just` is installed and the justfile defines `check-fast`, that recipe is the whole gate.
- Otherwise it falls back to checks the repo already defines (Python and JS/TS only), per project:
  - The changed paths come from `git status --porcelain -z --untracked-files=normal`; both sides
    of a rename count, and paths under node_modules/ or .venv/ are ignored. Each path belongs to
    the nearest directory at or above it, up to the git root, that has a Python marker or
    package.json; a path with no such directory runs nothing. Projects run root first, each in
    its own directory, so in a monorepo only the subprojects that changed are checked.
  - uv.lock, poetry.lock, .venv, node_modules, the JS lockfiles and `packageManager` are looked
    up from the project directory up to the git root, nearest first, so uv, pnpm and yarn
    workspaces resolve their tools from the workspace root.
  - With more than one project, failures are labelled `[<project>]` (the root is `[.]`).
  - Python (pyproject.toml, uv.lock, setup.py or setup.cfg), in this order:
    - type checkers, each only when configured: the pyright family (pyrightconfig.json,
      [tool.pyright or [tool.basedpyright), running `basedpyright` when it resolves, else
      `pyright`; and `mypy .` (mypy.ini, .mypy.ini, [tool.mypy, or [mypy] in setup.cfg).
      Both families run when both are configured.
    - `ruff check .` when ruff is configured (ruff.toml, .ruff.toml or [tool.ruff]).
    - `pytest -q`; its "no tests collected" (exit 5) counts as a pass.
    A tool runs through the first runner that has it: `uv run --frozen` (listed in uv.lock and
    uv installed), then `.venv/bin`, then `poetry run` (listed in poetry.lock and poetry
    installed), then PATH for ruff only. Ruff does not depend on the project's interpreter;
    pytest, mypy and pyright from PATH would see the wrong environment, so they never use PATH.
  - JS/TS (package.json with node_modules installed): the first of the typecheck scripts, then
    `lint`, then `test` (npm's "no test specified" placeholder is skipped), run with the package
    manager named by `packageManager` or the lockfile, and with CI=true.
  A check whose tool cannot be started is skipped rather than blocking: exit 127, uv failing
  before the tool printed anything, poetry reporting "Command not found" or "Poetry could not
  find ..." with no output, or a PyPI pyright that could not get Node.js.

Opt-outs for the fallback only (an explicit `check-fast` recipe always runs):
`git config claude.autoVerify false` per repo, or CLAUDE_AUTO_VERIFY=0 in the environment.
`CLAUDE_VERIFY_TIMEOUT` sets the time budget in seconds for all checks of all projects together
(default 110, below the hook's 120 s timeout in settings.json). Python 3.9+, stdlib only.

Containment:
`just check-fast` and every auto-detected fallback check execute inside `contained()` using macOS
`/usr/bin/sandbox-exec` (no network, `denyRead` paths unreadable, writes limited to the git repo,
git common dir, `$TMPDIR`, and the fragment tool caches) with secret-looking environment variables
stripped. When the hook is already running inside an outer sandbox (`sandbox_check == 1`), nested
`sandbox-exec` is impossible, so checks run directly under the outer sandbox with secret env vars
stripped and a note printed to stderr. When neither an outer sandbox nor `sandbox-exec` is
available, the hook blocks (exit 2) with instructions to run the checks via the sandboxed Bash tool.
"""

from __future__ import annotations

import contextlib
import ctypes
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from pathlib import Path

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
if _HOOK_DIR not in sys.path:
    sys.path.insert(0, _HOOK_DIR)

import _verify_state  # noqa: E402

DEFAULT_TIMEOUT_SECONDS = 110  # below the hook's 120 s timeout in settings.json
TAIL_LINES = 40
SANDBOX_EXEC = "/usr/bin/sandbox-exec"
DENY_READ = (
    "~/.ssh",
    "~/.aws",
    "~/.gnupg",
    "~/.config/gh",
    "~/.kube",
    "~/.npmrc",
    "~/.netrc",
)
ALLOW_WRITE = ("~/.cache/uv", "~/.npm", "~/.cache/huggingface")
SANDBOX_CHECK_ERRORS = (OSError, AttributeError, ValueError)
SETTINGS_ERRORS = (OSError, ValueError)
SECRET_ENV_TOKENS = frozenset(
    {
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PASSPHRASE",
        "CREDENTIAL",
        "CREDENTIALS",
        "APIKEY",
        "AUTH",
        "COOKIE",
    }
)
KEY_PREFIX_TOKENS = frozenset(
    {
        "API",
        "ACCESS",
        "PRIVATE",
        "SECRET",
        "SESSION",
        "SIGNING",
    }
)
SECRET_ENV_PREFIXES = ("AWS_", "AZURE_", "GCP_", "ANTHROPIC_", "OPENAI_")
INHERIT_NOTE = (
    "verify: checks ran inside the existing sandbox (nested sandbox-exec is not possible)"
)
OPT_OUT_VALUES = {"0", "false", "no", "off"}
PYTHON_MARKERS = ("pyproject.toml", "uv.lock", "setup.py", "setup.cfg")
JS_MARKER = "package.json"
IGNORED_DIRS = ("node_modules", ".venv")  # changes under these never pick a project
RUFF_CONFIGS = ("ruff.toml", ".ruff.toml")
PYRIGHT_CONFIGS = ("pyrightconfig.json",)
PYRIGHT_SECTIONS = ("[tool.pyright", "[tool.basedpyright")
PYRIGHT_TOOLS = ("basedpyright", "pyright")  # preference order
MYPY_CONFIGS = ("mypy.ini", ".mypy.ini")
MYPY_SECTIONS = ("[tool.mypy",)
MYPY_CFG_SECTIONS = ("[mypy]",)
RUFF_SECTIONS = ("[tool.ruff",)
# Tools that may come from PATH when no project runner has them. Only ruff: it does not import
# the project, while pytest, mypy and pyright from PATH would see the wrong environment.
PATH_TOOLS = ("ruff",)
JS_TYPECHECK_SCRIPTS = ("typecheck", "type-check", "check-types", "tsc")
JS_LOCKFILES = (
    ("pnpm-lock.yaml", "pnpm"),
    ("yarn.lock", "yarn"),
    ("bun.lockb", "bun"),
    ("bun.lock", "bun"),
    ("package-lock.json", "npm"),
)
NPM_TEST_PLACEHOLDER = "no test specified"
ALLOWED_JS_MANAGERS_RE = re.compile(r"^(npm|pnpm|yarn|bun)(@[^\s/\\]+)?$")
# A named tuple, not `except (A, B):`, so ruff's py314 formatter cannot strip the parentheses
# into PEP 758 syntax that Python 3.9-3.13 rejects.
PACKAGE_JSON_ERRORS = (OSError, ValueError)
OPT_OUT_HINT = (
    "(No `just check-fast` recipe, so these checks were auto-detected. Opt out per repo with "
    "`git config claude.autoVerify false`, or per session with CLAUDE_AUTO_VERIFY=0.)"
)


class ContainmentUnavailable(Exception):
    """Raised when neither an outer sandbox nor sandbox-exec is available."""


def is_secret_env(name: str) -> bool:
    upper = name.upper()
    if upper == "NETRC" or upper.startswith(SECRET_ENV_PREFIXES):
        return True
    tokens = [tok for tok in upper.split("_") if tok]
    for index, tok in enumerate(tokens):
        if tok in SECRET_ENV_TOKENS:
            return True
        if tok == "KEY" and index > 0 and tokens[index - 1] in KEY_PREFIX_TOKENS:
            return True
    return False


def sanitized_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not is_secret_env(k)}
    if extra:
        env.update(extra)
    return env


def in_sandbox() -> bool:
    try:
        libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        fn = libc.sandbox_check
        fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        fn.restype = ctypes.c_int
        return int(fn(os.getpid(), None, 0)) == 1
    except SANDBOX_CHECK_ERRORS:
        return False


def expand_home(raw: str, home: str) -> str:
    if raw == "~":
        return home
    if raw.startswith("~/"):
        return os.path.join(home, raw[2:])
    return raw


def add_path_variants(out: list[str], seen: set[str], raw: str) -> None:
    for candidate in (os.path.abspath(raw), os.path.realpath(raw)):
        if candidate not in seen:
            seen.add(candidate)
            out.append(candidate)


def deny_read_paths(home: str) -> list[str]:
    entries: list[str] = list(DENY_READ)
    settings_path = Path(home) / ".claude" / "settings.json"
    try:
        data = json.loads(settings_path.read_text(encoding="utf-8"))
    except SETTINGS_ERRORS:
        data = None
    if isinstance(data, dict):
        sandbox = data.get("sandbox")
        fs = sandbox.get("filesystem") if isinstance(sandbox, dict) else None
        extra = fs.get("denyRead") if isinstance(fs, dict) else None
        if isinstance(extra, list):
            entries.extend(item for item in extra if isinstance(item, str) and item)
    out: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        add_path_variants(out, seen, expand_home(entry, home))
    return out


def allow_write_paths(
    root: str,
    home: str,
    deadline: float | None = None,
    budget: int = DEFAULT_TIMEOUT_SECONDS,
) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    add_path_variants(out, seen, root)
    common = run(
        ["git", "rev-parse", "--git-common-dir"],
        root,
        timeout=remaining_budget(deadline, ["git", "rev-parse", "--git-common-dir"], budget)
        if deadline is not None
        else 3.0,
    )
    if common.returncode == 0:
        raw_common = common.stdout.strip()
        if raw_common:
            common_path = (
                raw_common if os.path.isabs(raw_common) else os.path.join(root, raw_common)
            )
            add_path_variants(out, seen, common_path)
    tmp = os.environ.get("TMPDIR") or tempfile.gettempdir()
    add_path_variants(out, seen, tmp)
    for entry in ALLOW_WRITE:
        add_path_variants(out, seen, expand_home(entry, home))
    return out


def sandbox_profile_args(
    root: str,
    home: str,
    deadline: float | None = None,
    budget: int = DEFAULT_TIMEOUT_SECONDS,
) -> list[str]:
    params: list[str] = []
    deny_clauses: list[str] = []
    for index, path in enumerate(deny_read_paths(home)):
        key = f"DR{index}"
        params.extend(["-D", f"{key}={path}"])
        deny_clauses.append(f'(subpath (param "{key}"))')
    allow_clauses: list[str] = []
    for index, path in enumerate(allow_write_paths(root, home, deadline=deadline, budget=budget)):
        key = f"AW{index}"
        params.extend(["-D", f"{key}={path}"])
        allow_clauses.append(f'(subpath (param "{key}"))')
    allow_clauses.extend(
        [
            '(literal "/dev/null")',
            '(literal "/dev/zero")',
            '(literal "/dev/tty")',
            '(literal "/dev/dtracehelper")',
            '(regex #"^/dev/fd/")',
        ]
    )
    profile = (
        "(version 1)(allow default)(deny network*)"
        f"(deny file-read* {' '.join(deny_clauses)})"
        "(deny file-write*)"
        f"(allow file-write* {' '.join(allow_clauses)})"
    )
    return ["-p", profile, *params]


def contained(
    args: list[str],
    cwd: str,
    root: str,
    timeout: float,
    extra_env: dict[str, str] | None = None,
    noted: list[bool] | None = None,
    deadline: float | None = None,
    budget: int = DEFAULT_TIMEOUT_SECONDS,
) -> subprocess.CompletedProcess[str]:
    env = sanitized_env(extra_env)
    if in_sandbox():
        if noted is None or not noted:
            print(INHERIT_NOTE, file=sys.stderr)
            if noted is not None:
                noted.append(True)
        step_timeout = remaining_budget(deadline, args, budget) if deadline is not None else timeout
        return run(args, cwd, timeout=step_timeout, env=env)
    if os.path.isfile(SANDBOX_EXEC) and os.access(SANDBOX_EXEC, os.X_OK):
        home = env.get("HOME") or os.path.expanduser("~")
        sb_args = sandbox_profile_args(root, home, deadline=deadline, budget=budget)
        step_timeout = remaining_budget(deadline, args, budget) if deadline is not None else timeout
        cmd = [SANDBOX_EXEC, *sb_args, *args]
        return run(cmd, cwd, timeout=step_timeout, env=env)
    raise ContainmentUnavailable


def containment_blocked_message(commands: list[str]) -> str:
    joined = ", ".join(f"`{cmd}`" for cmd in commands)
    return (
        "Blocked completion: Stop hook checks were not run because containment "
        f"({SANDBOX_EXEC}) is unavailable here. Run the checks yourself with the "
        f"sandboxed Bash tool ({joined}), fix any failures, and then finish."
    )


def print_containment_blocked(commands: list[str]) -> int:
    print(containment_blocked_message(commands), file=sys.stderr)
    return 2


def run(
    args: list[str], cwd: str, timeout: float = 3.0, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.Popen(
        args,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        env=env,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        with contextlib.suppress(subprocess.TimeoutExpired):
            proc.communicate(timeout=5)
        raise
    return subprocess.CompletedProcess(args, proc.returncode, stdout, stderr)


def check_timeout() -> int:
    raw = os.environ.get("CLAUDE_VERIFY_TIMEOUT", "").strip()
    try:
        value = int(raw)
    except ValueError:
        return DEFAULT_TIMEOUT_SECONDS
    return value if value > 0 else DEFAULT_TIMEOUT_SECONDS


def now() -> float:
    return time.monotonic()


def remaining_budget(deadline: float, args: list[str], budget: int) -> float:
    left = deadline - now()
    if left <= 0:
        raise subprocess.TimeoutExpired(args, budget)
    return left


def tail(result: subprocess.CompletedProcess[str]) -> str:
    lines = result.stdout.splitlines() + result.stderr.splitlines()
    return "\n".join(lines[-TAIL_LINES:])


def changed_paths(porcelain_z: str) -> list[str]:
    """Paths from `git status --porcelain -z`; renames and copies give both paths."""
    entries = porcelain_z.split("\0")
    paths: list[str] = []
    index = 0
    while index < len(entries):
        entry = entries[index]
        index += 1
        if len(entry) < 4:
            continue
        status, path = entry[:2], entry[3:]
        paths.append(path)
        if ("R" in status or "C" in status) and index < len(entries):
            paths.append(entries[index])
            index += 1
    return [
        path
        for path in paths
        if not any(part in IGNORED_DIRS for part in path.rstrip("/").split("/"))
    ]


def is_project(directory: Path) -> bool:
    return any((directory / name).is_file() for name in (*PYTHON_MARKERS, JS_MARKER))


def project_of(root: Path, path: str) -> Path | None:
    """Nearest directory at or above `path`, up to `root`, that has a project marker."""
    parts = [part for part in path.rstrip("/").split("/") if part]
    for depth in range(len(parts), -1, -1):
        directory = root.joinpath(*parts[:depth])
        if is_project(directory):
            return directory
    return None


def projects_of(root: Path, paths: list[str]) -> list[Path]:
    """The de-duplicated projects the changed paths belong to, root first."""
    found = {project for project in (project_of(root, path) for path in paths) if project}
    return sorted(found, key=lambda project: project.relative_to(root).parts)


def upward(project: Path, root: Path) -> list[Path]:
    """`project` and its parents up to and including `root`, nearest first."""
    dirs = [project]
    while dirs[-1] != root and dirs[-1].parent != dirs[-1]:
        dirs.append(dirs[-1].parent)
    return dirs


def find_up(project: Path, root: Path, name: str, want_dir: bool = False) -> Path | None:
    """The nearest `name` from `project` up to `root` (a file, or a directory if `want_dir`)."""
    for directory in upward(project, root):
        candidate = directory / name
        if candidate.is_dir() if want_dir else candidate.is_file():
            return candidate
    return None


def auto_verify_disabled(
    root: str,
    deadline: float | None = None,
    budget: int = DEFAULT_TIMEOUT_SECONDS,
) -> bool:
    if os.environ.get("CLAUDE_AUTO_VERIFY", "").strip().lower() in OPT_OUT_VALUES:
        return True
    args = ["git", "config", "--bool", "--get", "claude.autoVerify"]
    timeout = remaining_budget(deadline, args, budget) if deadline is not None else 3.0
    cfg = run(args, root, timeout=timeout)
    return cfg.returncode == 0 and cfg.stdout.strip() == "false"


def locked_packages(lockfile: Path | None) -> set[str]:
    """Package names in a uv.lock or poetry.lock (both use `name = "..."` lines)."""
    if lockfile is None:
        return set()
    try:
        text = lockfile.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return set()
    names = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('name = "') and stripped.endswith('"'):
            names.add(stripped[len('name = "') : -1].lower())
    return names


def which_trusted(name: str, root: Path) -> str | None:
    """Resolve a bare executable name from absolute PATH entries outside `root`."""
    if not name or "/" in name or "\\" in name:
        return None
    try:
        root_real = os.path.realpath(str(root))
    except OSError:
        return None
    root_prefix = root_real if root_real.endswith(os.sep) else root_real + os.sep
    trusted: list[str] = []
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        if not entry or not os.path.isabs(entry):
            continue
        try:
            entry_real = os.path.realpath(entry)
        except OSError:
            continue
        if entry_real == root_real or entry_real.startswith(root_prefix):
            continue
        trusted.append(entry)
    if not trusted:
        return None
    return shutil.which(name, path=os.pathsep.join(trusted))


class PythonRunners:
    """The ways a project can start its Python tools, probed once per project.

    Lockfiles and .venv are the nearest ones from the project up to the git root.
    """

    def __init__(self, project: Path, root: Path) -> None:
        self.root = root
        uv_lock = find_up(project, root, "uv.lock")
        self.uv = which_trusted("uv", root) if uv_lock is not None else None
        self.uv_locked = locked_packages(uv_lock) if self.uv is not None else set()
        poetry_lock = find_up(project, root, "poetry.lock")
        self.poetry = which_trusted("poetry", root) if poetry_lock is not None else None
        self.poetry_locked = locked_packages(poetry_lock) if self.poetry is not None else set()
        self.venv = find_up(project, root, ".venv", want_dir=True)


def python_tool(runners: PythonRunners, tool: str) -> list[str] | None:
    """Command prefix that starts `tool`: uv, then .venv/bin, then poetry, then PATH (ruff)."""
    if runners.uv is not None and tool in runners.uv_locked:
        return [runners.uv, "run", "--frozen", tool]
    if runners.venv is not None:
        exe = runners.venv / "bin" / tool
        if exe.is_file() and os.access(exe, os.X_OK):
            return [str(exe)]
    if runners.poetry is not None and tool in runners.poetry_locked:
        return [runners.poetry, "run", tool]
    if tool in PATH_TOOLS:
        found = which_trusted(tool, runners.root)
        if found is not None:
            return [found]
    return None


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def configured(
    root: Path,
    files: tuple[str, ...],
    sections: tuple[str, ...],
    cfg_sections: tuple[str, ...] = (),
) -> bool:
    """True when a config file exists, or pyproject.toml / setup.cfg has one of the sections."""
    if any((root / name).is_file() for name in files):
        return True
    pyproject = read_text(root / "pyproject.toml") if sections else ""
    if any(section in pyproject for section in sections):
        return True
    setup_cfg = read_text(root / "setup.cfg") if cfg_sections else ""
    return any(section in setup_cfg for section in cfg_sections)


def python_checks(project: Path, root: Path) -> list[tuple[list[str], set[int], Path]]:
    if not any((project / name).is_file() for name in PYTHON_MARKERS):
        return []
    runners = PythonRunners(project, root)
    checks: list[tuple[list[str], set[int], Path]] = []
    if configured(project, PYRIGHT_CONFIGS, PYRIGHT_SECTIONS):
        for tool in PYRIGHT_TOOLS:
            pyright = python_tool(runners, tool)
            if pyright is not None:
                checks.append((pyright, {0}, project))
                break
    if configured(project, MYPY_CONFIGS, MYPY_SECTIONS, MYPY_CFG_SECTIONS):
        mypy = python_tool(runners, "mypy")
        if mypy is not None:
            checks.append(([*mypy, "."], {0}, project))
    if configured(project, RUFF_CONFIGS, RUFF_SECTIONS):
        ruff = python_tool(runners, "ruff")
        if ruff is not None:
            checks.append(([*ruff, "check", "."], {0}, project))
    pytest = python_tool(runners, "pytest")
    if pytest is not None:
        checks.append(([*pytest, "-q"], {0, 5}, project))
    return checks


def read_package_json(directory: Path) -> dict[str, object] | None:
    try:
        package = json.loads((directory / JS_MARKER).read_text(encoding="utf-8"))
    except PACKAGE_JSON_ERRORS:
        return None
    return package if isinstance(package, dict) else None


def js_package_manager(project: Path, root: Path, package: dict[str, object]) -> str | None:
    """The manager named by the nearest `packageManager` or JS lockfile, else npm."""
    name = None
    for directory in upward(project, root):
        manifest = package if directory == project else read_package_json(directory)
        declared = manifest.get("packageManager") if manifest is not None else None
        if isinstance(declared, str) and declared:
            if ALLOWED_JS_MANAGERS_RE.match(declared):
                name = declared.split("@", 1)[0]
                break
            print(
                f"auto-verify: ignored packageManager '{declared}' "
                "(not one of npm, pnpm, yarn, bun)",
                file=sys.stderr,
            )
        name = next(
            (manager for lockfile, manager in JS_LOCKFILES if (directory / lockfile).is_file()),
            None,
        )
        if name is not None:
            break
    return which_trusted(name or "npm", root)


def js_checks(project: Path, root: Path) -> list[tuple[list[str], set[int], Path]]:
    if find_up(project, root, "node_modules", want_dir=True) is None:
        return []
    package = read_package_json(project)
    if package is None:
        return []
    scripts = package.get("scripts")
    if not isinstance(scripts, dict):
        return []
    manager = js_package_manager(project, root, package)
    if manager is None:
        return []
    names = [name for name in JS_TYPECHECK_SCRIPTS if isinstance(scripts.get(name), str)][:1]
    if isinstance(scripts.get("lint"), str):
        names.append("lint")
    test = scripts.get("test")
    if isinstance(test, str) and NPM_TEST_PLACEHOLDER not in test:
        names.append("test")
    return [([manager, "run", name], {0}, project) for name in names]


def display(args: list[str]) -> str:
    return " ".join([Path(args[0]).name, *args[1:]])


def not_runnable(args: list[str], result: subprocess.CompletedProcess[str]) -> bool:
    """True when the tool never ran, so the failure says nothing about the code."""
    if "sandbox-exec:" in result.stderr:
        return False
    if result.returncode == 127:
        return True
    if result.stdout.strip():
        return False
    first = next((line for line in result.stderr.splitlines() if line.strip()), "").strip()
    runner = Path(args[0]).name
    if runner == "uv" and first.startswith("error:"):
        return True
    if runner == "poetry" and (
        "Command not found" in result.stderr or first.startswith("Poetry could not find")
    ):
        return True
    if "pyright" in (Path(arg).name for arg in args):
        # The PyPI pyright wrapper fetches Node.js on first use; a failed fetch is not a finding.
        stderr = result.stderr.lower()
        return "node" in stderr or "download" in stderr
    return False


def run_fallback(
    root: str,
    budget: int,
    paths: list[str],
    deadline: float | None = None,
) -> tuple[int, str]:
    top = Path(root)
    projects = projects_of(top, paths)
    checks = [
        check
        for project in projects
        for check in python_checks(project, top) + js_checks(project, top)
    ]
    if not checks:
        return 0, ""

    def label(cwd: Path) -> str:
        """`[<project>] ` when more than one project changed, else nothing."""
        return f"[{cwd.relative_to(top).as_posix()}] " if len(projects) > 1 else ""

    noted: list[bool] = []
    if deadline is None:
        deadline = now() + budget  # one budget shared by every project
    failures: list[str] = []
    for args, ok_codes, cwd in checks:
        remaining = deadline - now()
        try:
            if remaining <= 0:
                raise subprocess.TimeoutExpired(args, budget)
            result = contained(
                args,
                str(cwd),
                root,
                timeout=remaining,
                extra_env={"CI": "true"},
                noted=noted,
                deadline=deadline,
                budget=budget,
            )
        except ContainmentUnavailable:
            return 2, containment_blocked_message([display(check[0]) for check in checks])
        except subprocess.TimeoutExpired:
            msg = (
                f"Blocked completion: auto-detected checks did not finish within {budget}s "
                f"(stopped at {label(cwd)}`{display(args)}`). Make them faster, raise "
                f"CLAUDE_VERIFY_TIMEOUT, or fix what hangs.\n{OPT_OUT_HINT}"
            )
            return 2, msg
        except OSError:
            continue
        if result.returncode in ok_codes:
            continue
        if not_runnable(args, result):
            print(
                f"auto-verify: skipped {label(cwd)}`{display(args)}` (could not run it)",
                file=sys.stderr,
            )
            continue
        heading = f"{label(cwd)}$ {display(args)}  (exit {result.returncode})"
        failures.append(f"{heading}\n{tail(result)}")
    if not failures:
        return 0, ""
    msg = (
        "Blocked completion: auto-detected checks failed. Fix before finishing:\n"
        + "\n\n".join(failures)
        + f"\n{OPT_OUT_HINT}"
    )
    return 2, msg


def check_fast_runner(
    root: str,
    deadline: float | None = None,
    budget: int = DEFAULT_TIMEOUT_SECONDS,
) -> str | None:
    """Path of `just` when the repo's justfile defines a `check-fast` recipe, else None."""
    just = which_trusted("just", Path(root))
    if just is None:
        return None
    args = [just, "--summary"]
    timeout = remaining_budget(deadline, args, budget) if deadline is not None else 3.0
    recipes = run(args, root, timeout=timeout)
    if recipes.returncode == 0 and "check-fast" in recipes.stdout.split():
        return just
    return None


def _run_checks(
    root: str,
    paths: list[str],
    budget: int,
    deadline: float,
) -> tuple[int, str]:
    just = check_fast_runner(root, deadline=deadline, budget=budget)
    if just is None:
        if auto_verify_disabled(root, deadline=deadline, budget=budget):
            return 0, ""
        return run_fallback(root, budget, paths, deadline=deadline)
    result = contained(
        [just, "check-fast"],
        root,
        root,
        timeout=remaining_budget(deadline, [just, "check-fast"], budget),
        deadline=deadline,
        budget=budget,
    )
    if result.returncode == 0:
        return 0, ""
    msg = f"Blocked completion: deterministic checks failed. Fix before finishing:\n{tail(result)}"
    return 2, msg


def _record_clean_pass(
    root: str,
    home: str,
    state: dict[str, object],
    session_id: str,
    state_key: str,
    add_verified: bool,
) -> None:
    last_stop = state.get("last_stop")
    expected_last = {"session_id": session_id, "blocked": False, "state_key": state_key}
    verified_raw = state.get("verified")
    verified = (
        [v for v in verified_raw if isinstance(v, str)] if isinstance(verified_raw, list) else []
    )
    retries_raw = state.get("retries")
    retries = dict(retries_raw) if isinstance(retries_raw, dict) else {}
    needs_write = last_stop != expected_last or retries.get(session_id, 0) != 0
    if add_verified and state_key not in verified:
        verified.append(state_key)
        state["verified"] = verified[-_verify_state.MAX_VERIFIED_KEYS :]
        needs_write = True
    if not needs_write:
        return
    retries[session_id] = 0
    state["retries"] = retries
    state["last_stop"] = expected_last
    _verify_state.write_state(root, home, state)


def _handle_block(
    root: str,
    home: str,
    state: dict[str, object],
    session_id: str,
    stop_hook_active: bool,
    state_key: str,
    message: str,
) -> int:
    retries_raw = state.get("retries")
    retries = dict(retries_raw) if isinstance(retries_raw, dict) else {}
    prev = retries.get(session_id, 0)
    prev_int = prev if isinstance(prev, int) and not isinstance(prev, bool) else 0
    attempt = 1 if not stop_hook_active else prev_int + 1
    retries[session_id] = attempt
    blocked = attempt <= _verify_state.MAX_STOP_RETRIES
    state["retries"] = retries
    state["last_stop"] = {"session_id": session_id, "blocked": blocked, "state_key": state_key}
    _verify_state.write_state(root, home, state)
    if not blocked:
        print(
            f"Stop gate: letting turn end after {_verify_state.MAX_STOP_RETRIES} failed "
            f"retries; user intervention needed.\n{message}",
            file=sys.stderr,
        )
        return 0
    if attempt == _verify_state.MAX_STOP_RETRIES:
        print(
            f"{message}\nStop gate attempt {attempt}/{_verify_state.MAX_STOP_RETRIES}: "
            "end your turn and ask the user how to proceed.",
            file=sys.stderr,
        )
        return 2
    print(
        f"{message}\n(Stop gate attempt {attempt}/{_verify_state.MAX_STOP_RETRIES})",
        file=sys.stderr,
    )
    return 2


def _committed_changed_paths(
    root: str,
    start_head: str,
    head: str,
    deadline: float,
    budget: int,
) -> list[str]:
    if not head or head == start_head:
        return []
    args = (
        ["git", "diff", "-z", "--name-only", f"{start_head}..{head}"]
        if start_head
        else ["git", "diff-tree", "--no-commit-id", "--name-only", "-r", "-z", head]
    )
    res = run(args, root, timeout=remaining_budget(deadline, args, budget))
    if res.returncode != 0:
        return []
    return [
        path
        for path in res.stdout.split("\0")
        if path and not any(part in IGNORED_DIRS for part in path.rstrip("/").split("/"))
    ]


def main() -> int:
    try:
        data = json.loads(sys.stdin.read())
    except ValueError:
        data = {}
    session_id = (
        data.get("session_id")
        if isinstance(data, dict) and isinstance(data.get("session_id"), str)
        else ""
    )
    stop_hook_active = isinstance(data, dict) and data.get("stop_hook_active") is True
    if not session_id and stop_hook_active:
        return 0

    start = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    repo_root = start
    home = os.path.expanduser("~")
    budget = check_timeout()
    deadline = now() + budget

    def d_run(args: list[str], cwd: str) -> subprocess.CompletedProcess[str]:
        return run(args, cwd, timeout=remaining_budget(deadline, args, budget))

    try:
        top = d_run(["git", "rev-parse", "--show-toplevel"], start)
        if top.returncode != 0:
            return 0
        root = top.stdout.strip()
        repo_root = root
        status = d_run(["git", "status", "--porcelain", "-z", "--untracked-files=normal"], root)
        if status.returncode != 0:
            return 0
        dirty = bool(status.stdout.strip("\0\n "))

        if not session_id:
            if not dirty:
                return 0
            rc, msg = _run_checks(root, changed_paths(status.stdout), budget, deadline)
            if rc != 0 and msg:
                print(msg, file=sys.stderr)
            return rc

        state = _verify_state.record_baseline(root, home, session_id, run_fn=d_run, force=False)
        head, stash = _verify_state.git_head_and_stash(root, run_fn=d_run)
        start_head = str(state.get("start_head") or "")
        start_stash = str(state.get("start_stash") or "")
        state_key = f"{head}:{_verify_state.sha256_text(status.stdout)}:{stash}"

        pinned_cf = state.get("check_fast_hash")
        if isinstance(pinned_cf, str) and pinned_cf:
            current_cf = _verify_state.compute_check_fast_hash(root)
            if current_cf != pinned_cf:
                return _handle_block(
                    root,
                    home,
                    state,
                    session_id,
                    stop_hook_active,
                    state_key,
                    "Blocked completion: the justfile `check-fast` recipe changed or was "
                    "removed during this session; ask the user to confirm the change or "
                    "restore justfile.",
                )

        head_moved = head != start_head
        stash_changed = stash != start_stash
        if not dirty and not head_moved and not stash_changed:
            _record_clean_pass(root, home, state, session_id, state_key, add_verified=False)
            return 0

        verified_raw = state.get("verified")
        verified = (
            [v for v in verified_raw if isinstance(v, str)]
            if isinstance(verified_raw, list)
            else []
        )
        if not stash_changed and state_key in verified:
            _record_clean_pass(root, home, state, session_id, state_key, add_verified=False)
            return 0

        paths = (
            changed_paths(status.stdout)
            if dirty
            else _committed_changed_paths(root, start_head, head, deadline, budget)
        )
        rc, msg = _run_checks(root, paths, budget, deadline)
        if rc != 0:
            return _handle_block(root, home, state, session_id, stop_hook_active, state_key, msg)
        if stash_changed:
            return _handle_block(
                root,
                home,
                state,
                session_id,
                stop_hook_active,
                state_key,
                "Blocked completion: uncommitted changes were stashed during this session "
                "without verification (`git stash list` changed). Pop or inspect the stash, "
                "verify it, or ask the user before finishing.",
            )
        _record_clean_pass(root, home, state, session_id, state_key, add_verified=True)
        return 0
    except ContainmentUnavailable:
        msg = containment_blocked_message(["just check-fast"])
        if session_id:
            state = _verify_state.read_state(repo_root, home) or {}
            return _handle_block(
                repo_root, home, state, session_id, stop_hook_active, "containment", msg
            )
        print(msg, file=sys.stderr)
        return 2
    except subprocess.TimeoutExpired:
        msg = (
            f"Blocked completion: checks did not finish within {budget}s. "
            "Make the fast gate fast, or fix what hangs."
        )
        if session_id:
            state = _verify_state.read_state(repo_root, home) or {}
            return _handle_block(
                repo_root, home, state, session_id, stop_hook_active, "timeout", msg
            )
        print(msg, file=sys.stderr)
        return 2
    except OSError:
        return 0


if __name__ == "__main__":
    sys.exit(main())
