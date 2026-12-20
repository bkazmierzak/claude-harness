"""Global PreToolUse(Bash) guard for Claude Code. Exit 2 blocks; stderr is shown to the agent.

Everywhere:      git hook bypasses (--no-verify / --no-v.. abbreviations, core.hooksPath,
                 LEFTHOOK=0/HUSKY=0, commit -n) without false-blocking commit messages; shell and
                 inline-interpreter writes to Claude settings, Schema 3 plugin cache/registries,
                 dynamic plugin roots, verify-state, and .git/hooks (case-insensitive for
                 APFS/Windows safety), while keeping ~/.claude/plugins/data/** writable.
Opted-in repos   (a committed .claude/verification.lock at $CLAUDE_PROJECT_DIR): also writes to the
                 repo's verification files, and re-baselining or mass-suppressing lint/type issues.
BLOCK_GIT_HISTORY=1 (exported before starting claude): git history commands.

Unparseable input fails closed. Tokenizes commands with shlex for accurate option and path
checking; regexes remain best-effort feedback while the sandbox's denyWrite is the security layer
for shell writes. Python 3.9+ (macOS /usr/bin/python3), stdlib only.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import NoReturn

_HOOK_DIR = os.path.dirname(os.path.abspath(__file__))
_SHARED_DIR = os.path.join(_HOOK_DIR, "_shared")
if os.path.isdir(_SHARED_DIR) and _SHARED_DIR not in sys.path:
    sys.path.insert(0, _SHARED_DIR)
if _HOOK_DIR not in sys.path:
    sys.path.insert(0, _HOOK_DIR)

import _harness_contain  # noqa: E402
import _harness_platform  # noqa: E402
import _verify_state  # noqa: E402

_harness_platform.configure_stdio()

TOKEN_ERRORS = (ValueError,)
_B64_ERRORS = (binascii.Error, ValueError)
_DECODE_ERRORS = (UnicodeDecodeError,)
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:/")
MAX_SUBST_DEPTH = 4

CMD_SEPS = frozenset({";", "&&", "||", "|", "|&", "&", "(", ")", ";;"})
WRAPPERS = frozenset(
    {"sudo", "env", "command", "nohup", "time", "exec", "builtin", "nice", "timeout"}
)
WRAPPER_VAL_OPTS = frozenset({"-u", "-g", "-C", "-n", "-s", "-k"})
WRITE_VERBS = frozenset(
    {
        "tee",
        "rm",
        "rmdir",
        "unlink",
        "mv",
        "cp",
        "chmod",
        "chown",
        "ln",
        "truncate",
        "install",
        "dd",
    }
)
INTERPRETERS = frozenset({"python", "py", "node", "perl", "ruby", "php", "lua"})
SHELL_RUNNERS = frozenset({"bash", "sh", "zsh"})
OPAQUE_WIN_SHELLS = frozenset({"cmd", "powershell", "pwsh", "wsl", "cscript", "wscript"})

GIT_VALUE_GLOBAL_OPTS = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env", "--attr-source"}
)
HOOK_GIT_SUBS = frozenset(
    {"commit", "push", "merge", "am", "rebase", "cherry-pick", "pull", "revert"}
)
HOOK_VALUE_OPTS = frozenset(
    {
        "-m",
        "-F",
        "-C",
        "-c",
        "-t",
        "-u",
        "-o",
        "--message",
        "--file",
        "--reuse-message",
        "--reedit-message",
        "--author",
        "--date",
        "--fixup",
        "--squash",
        "--template",
        "--trailer",
        "--cleanup",
        "--push-option",
    }
)
COMMIT_SHORT_VALUE_FLAGS = frozenset({"m", "F", "C", "c", "t"})
GIT_WRITE_SUBS = frozenset({"checkout", "restore", "rm", "mv"})
GIT_HISTORY_SUBS = frozenset(
    {"log", "reflog", "rev-list", "cat-file", "whatchanged", "blame", "shortlog", "show"}
)
GIT_GREP_VAL_OPTS = frozenset(
    {"-e", "-f", "-m", "-A", "-B", "-C", "--threads", "--parent-basename"}
)

DANGEROUS_GIT_CONFIG_EXACT = frozenset(
    {
        "core.fsmonitor",
        "core.sshcommand",
        "core.hookspath",
        "core.pager",
        "credential.helper",
        "diff.external",
    }
)
DANGEROUS_GIT_CONFIG_PREFIXES = ("filter.", "alias.")
GIT_REMOTE_EXEC_SUBS = frozenset({"push", "fetch", "pull", "clone", "ls-remote", "archive"})

PROT_ALWAYS_PATTERN = (
    r"\.claude/settings(?:\.local)?\.json(?=$|[^A-Za-z0-9_.-])"
    r"|\.claude/CLAUDE\.md(?=$|[^A-Za-z0-9_.-])"
    r"|\.claude/hooks(?:/|$|[^A-Za-z0-9_.-])"
    r"|\.claude/agents(?:/|$|[^A-Za-z0-9_.-])"
    r"|\.claude/skills(?:/|$|[^A-Za-z0-9_.-])"
    r"|\.claude/verification-kit(?:/|$|[^A-Za-z0-9_.-])"
    r"|\.claude/verify-state(?:/|$|[^A-Za-z0-9_.-])"
    r"|\.claude/plugins/cache(?:/|$|[^A-Za-z0-9_.-])"
    r"|\.claude/plugins/installed_plugins\.json(?=$|[^A-Za-z0-9_.-])"
    r"|\.claude/plugins/known_marketplaces\.json(?=$|[^A-Za-z0-9_.-])"
    r"|\.claude/\.claude-harness-hardening\.json(?=$|[^A-Za-z0-9_.-])"
    r"|\.claude/\.claude-harness-manifest\.json(?=$|[^A-Za-z0-9_.-])"
    r"|\.local/share/claude-harness(?:/|$|[^A-Za-z0-9_.-])"
    r"|\.local/bin/claude-harness(?=$|[^A-Za-z0-9_.-])"
    r"|\.git/hooks(?:/|$|[^A-Za-z0-9_.-])"
)
VERIFY_STATE_RE = re.compile(r"(?:^|/)\.claude/verify-state(?:/|$|[^A-Za-z0-9_.-])", re.IGNORECASE)
PROT_OPTIN_PATTERN = (
    r"(?:justfile|lefthook\.yml|sgconfig\.yml|ruff\.toml|pyrightconfig\.json|pytest\.ini"
    r"|\.basedpyright(?:/|$|[^A-Za-z0-9_.-])|scripts/hooks(?:/|$|[^A-Za-z0-9_.-])"
    r"|scripts/blind-diff-review\.sh|scripts/verify-selftest\.sh"
    r"|\.claude/verification\.lock|rules(?:/|$|[^A-Za-z0-9_.-]))"
)
PROT_ALWAYS_RE = re.compile(r"(?:^|/)" + PROT_ALWAYS_PATTERN, re.IGNORECASE)
PROT_OPTIN_RE = re.compile(r"(?:^|/)" + PROT_OPTIN_PATTERN, re.IGNORECASE)
PROT_ALWAYS_INLINE_RE = re.compile(PROT_ALWAYS_PATTERN, re.IGNORECASE)
PROT_OPTIN_INLINE_RE = re.compile(PROT_OPTIN_PATTERN, re.IGNORECASE)
ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
INPLACE_OPT_RE = re.compile(r"^(?:-[A-Za-z]*i|--in-place(?:=.*)?)$")
ENV_BYPASS_RE = re.compile(r"^(?:LEFTHOOK|HUSKY)=(?:0|false)$", re.IGNORECASE)
REV_ARG_RE = re.compile(r"(?:~|\^|@\{|\.\.|[0-9a-f]{7,40})")
PLUGIN_ROOT_VAR_RE = re.compile(r"(?:^|/)(?:\$\{CLAUDE_PLUGIN_ROOT\}|\$CLAUDE_PLUGIN_ROOT)(?:/|$)")

OWNED = (
    "this would modify verification infrastructure (Claude settings, hooks, plugins, justfile, "
    "lefthook.yml, ast-grep rules or lint/type configs). Those files are human-owned; "
    "ask the user to change them."
)


def deny(site: str, message: str) -> NoReturn:
    """Refuse with message. site is the literal denial-site ID (DL §4.1, core/recorder/denial-sites.json)."""
    print(f"BLOCKED by verification/hooks/guard_bash.py: {message}", file=sys.stderr)
    sys.exit(2)


def read_input() -> tuple[str, str]:
    try:
        data = json.loads(sys.stdin.read())
    except ValueError:
        deny("vf.gb.bad_json_input", "could not parse the hook input as JSON; refusing to run an unchecked command.")
    if not isinstance(data, dict):
        deny("vf.gb.input_not_object", "hook input is not a JSON object; refusing to run an unchecked command.")
    session_id = data.get("session_id")
    sid = session_id if isinstance(session_id, str) else ""
    tool_input = data.get("tool_input")
    command = tool_input.get("command") if isinstance(tool_input, dict) else None
    if command is None:
        command = data.get("command")
    if command is None:
        return "", sid
    if not isinstance(command, str):
        deny("vf.gb.command_not_string", "the command is not a string; refusing to run an unchecked command.")
    return command, sid


def opted_in() -> bool:
    root = os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
    return (Path(root) / ".claude" / "verification.lock").is_file()


def _extract_subst_and_split_newlines(cmd: str) -> tuple[str, list[str]]:
    """Replace unquoted newlines with ';' and collect inner $(...) / `...` command strings."""
    out: list[str] = []
    substs: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_sq:
            out.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\":
            if i + 1 < n and cmd[i + 1] == "\n":
                i += 2
                continue
            out.append(cmd[i : i + 2])
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = True
            out.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = not in_dq
            out.append(ch)
            i += 1
            continue
        if ch == "\n" and not in_dq:
            out.append(" ; ")
            i += 1
            continue
        if ch == "$" and i + 1 < n and cmd[i + 1] == "(" and cmd[i : i + 3] != "$((":
            body, end = _read_paren_body(cmd, i + 2)
            substs.append(body)
            out.append("__subst__")
            i = end
            continue
        if ch == "`":
            j = i + 1
            while j < n and cmd[j] != "`":
                if cmd[j] == "\\":
                    j += 2
                else:
                    j += 1
            if j < n:
                substs.append(cmd[i + 1 : j])
                out.append("__subst__")
                i = j + 1
                continue
        out.append(ch)
        i += 1
    return "".join(out), substs


def _read_paren_body(text: str, start: int) -> tuple[str, int]:
    depth = 1
    in_sq = False
    in_dq = False
    i = start
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "'" and not in_dq:
            in_sq = True
        elif ch == '"':
            in_dq = not in_dq
        elif not in_dq:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return text[start:i], i + 1
        i += 1
    return text[start:], n


def _tokenize_segments(prepared: str) -> list[list[str]]:
    lx = shlex.shlex(prepared, posix=True, punctuation_chars=";&|()<>")
    lx.whitespace_split = True
    lx.commenters = ""
    tokens = list(lx)
    segments: list[list[str]] = []
    cur: list[str] = []
    for tok in tokens:
        if tok in CMD_SEPS:
            if cur:
                segments.append(cur)
                cur = []
        else:
            cur.append(tok)
    if cur:
        segments.append(cur)
    return segments


_GIT_TEXT_OPT_RE = re.compile(r"^-[A-Za-z]*m$")


def _parse_segment(
    tokens: list[str],
) -> tuple[list[str], list[str], list[str], list[str]]:
    """Return (assignments, argv, write_redirect_targets, path_redirect_targets) for one command segment."""
    write_targets: list[str] = []
    path_redirect_targets: list[str] = []
    clean: list[str] = []
    i = 0
    n = len(tokens)
    while i < n:
        tok = tokens[i]
        is_fd = tok.isdigit() and i + 1 < n and any(op in tokens[i + 1] for op in ("<", ">"))
        if is_fd:
            i += 1
            tok = tokens[i]
        if tok in (">", ">>", ">|", "&>", "&>>", "<>", "<", "<<", "<<<", "<&", ">&"):
            if i + 1 < n:
                target = tokens[i + 1]
                if (
                    tok in (">", ">>", ">|", "&>", "&>>", "<>", "<")
                    and target not in ("/dev/null", "-")
                    and not target.startswith("&")
                ):
                    path_redirect_targets.append(target)
                if (
                    ">" in tok
                    and tok != ">&"
                    and target not in ("/dev/null", "-")
                    and not target.startswith("&")
                ):
                    write_targets.append(target)
                i += 2
                continue
            i += 1
            continue
        clean.append(tok)
        i += 1

    assignments: list[str] = []
    idx = 0
    while idx < len(clean) and ASSIGN_RE.match(clean[idx]):
        assignments.append(clean[idx])
        idx += 1

    # Unwrap sudo/env/command/nohup/time/exec/builtin/nice/timeout plus env flags.
    while idx < len(clean):
        base = _harness_platform.norm_cmd_name(clean[idx])
        if base == "export":
            for arg in clean[idx + 1 :]:
                if not arg.startswith("-") and "=" in arg:
                    assignments.append(arg)
            break
        if base not in WRAPPERS:
            break
        j = idx + 1
        while j < len(clean):
            w = clean[j]
            if ASSIGN_RE.match(w):
                assignments.append(w)
                j += 1
                continue
            if w == "--":
                j += 1
                break
            if w.startswith("-"):
                is_val_opt = w in WRAPPER_VAL_OPTS or (
                    base == "timeout" and w in ("-k", "-s", "--kill-after", "--signal")
                )
                j += 2 if is_val_opt and j + 1 < len(clean) else 1
                continue
            if base == "timeout" and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", w):
                j += 1
                continue
            break
        idx = j

    return assignments, clean[idx:], write_targets, path_redirect_targets


def _norm_path_token(tok: str) -> str:
    p = _harness_platform.msys_to_win_path(tok).replace("\\", "/")
    if p.startswith("~/"):
        p = p[2:]
    elif p.startswith("$HOME/"):
        p = p[6:]
    elif p.startswith("${HOME}/"):
        p = p[8:]
    while p.startswith("./"):
        p = p[2:]
    return p


def _plugin_roots_cf() -> list[str]:
    home = _harness_platform.resolve_home()
    roots = _harness_contain.plugin_root_paths(__file__, home=home)
    out: list[str] = []
    seen: set[str] = set()
    for r in roots:
        cf = _harness_platform.msys_to_win_path(r).replace("\\", "/").rstrip("/").casefold()
        if cf and cf not in seen:
            seen.add(cf)
            out.append(cf)
    return out


def _data_bases_cf() -> list[str]:
    home = _harness_platform.resolve_home()
    cdir = _harness_contain._resolve_claude_dir(home)
    out: list[str] = []
    seen: set[str] = set()
    for candidate in (
        str(cdir / "plugins" / "data"),
        os.path.join(home, ".claude", "plugins", "data"),
    ):
        for form in (os.path.abspath(candidate), _harness_platform.canonical_path(candidate)):
            cf = _harness_platform.msys_to_win_path(form).replace("\\", "/").rstrip("/").casefold()
            if cf and cf not in seen:
                seen.add(cf)
                out.append(cf)
    return out


def _is_under_cf(path_cf: str, bases_cf: list[str]) -> bool:
    return any(path_cf == b or path_cf.startswith(b + "/") for b in bases_cf)


def _token_hits_plugin_root(tok: str) -> bool:
    raw = _harness_platform.msys_to_win_path(tok).replace("\\", "/")
    if PLUGIN_ROOT_VAR_RE.search(raw):
        return True
    home = _harness_platform.resolve_home()
    if raw == "~":
        exp = home
    elif raw.startswith("~/"):
        exp = os.path.join(home, raw[2:])
    elif raw.startswith("$HOME/"):
        exp = os.path.join(home, raw[6:])
    elif raw.startswith("${HOME}/"):
        exp = os.path.join(home, raw[8:])
    else:
        plugin_env = _harness_platform.msys_to_win_path(os.environ.get("CLAUDE_PLUGIN_ROOT", ""))
        if plugin_env and raw.startswith("$CLAUDE_PLUGIN_ROOT/"):
            exp = os.path.join(plugin_env, raw[len("$CLAUDE_PLUGIN_ROOT/") :])
        elif plugin_env and raw.startswith("${CLAUDE_PLUGIN_ROOT}/"):
            exp = os.path.join(plugin_env, raw[len("${CLAUDE_PLUGIN_ROOT}/") :])
        elif os.path.isabs(raw) or _WIN_ABS_RE.match(raw):
            exp = raw
        else:
            cwd = _harness_platform.msys_to_win_path(
                os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd()
            )
            exp = os.path.join(cwd, raw)

    data_bases = _data_bases_cf()
    plugin_roots = _plugin_roots_cf()
    exp_norm = exp.replace("\\", "/")
    forms = [exp_norm]
    if not (_WIN_ABS_RE.match(exp_norm) and not _harness_platform.IS_WINDOWS):
        forms.append(os.path.normpath(exp_norm))
        forms.append(_harness_platform.canonical_path(exp_norm))
    for form in forms:
        cf = _harness_platform.msys_to_win_path(form).replace("\\", "/").rstrip("/").casefold()
        if _is_under_cf(cf, data_bases):
            continue
        if _is_under_cf(cf, plugin_roots):
            return True
    return False


def _inline_hits_plugin_root(code: str) -> bool:
    norm = code.replace("\\", "/")
    if "CLAUDE_PLUGIN_ROOT" in norm:
        return True
    low = norm.casefold()
    for root in _plugin_roots_cf():
        if len(root) > 1 and root in low:
            return True
        if len(root) >= 3 and root[1:3] == ":/":
            msys_root = f"/{root[0]}{root[2:]}"
            if msys_root in low:
                return True
    return False


def _is_protected_token(tok: str, optin: bool) -> bool:
    p = _norm_path_token(tok)
    if PROT_ALWAYS_RE.search(p):
        return True
    if optin and PROT_OPTIN_RE.search(p):
        return True
    return _token_hits_plugin_root(tok)


def _dangerous_git_config_key(raw: str) -> str | None:
    key = raw.split("=", 1)[0].strip().lower()
    if key in DANGEROUS_GIT_CONFIG_EXACT:
        return key
    for prefix in DANGEROUS_GIT_CONFIG_PREFIXES:
        if key.startswith(prefix):
            return key
    return None


def _is_git_remote_exec_flag(tok: str) -> bool:
    if not tok.startswith("--"):
        return False
    opt_name = tok.split("=", 1)[0]
    if opt_name in ("--exec", "--receive-pack", "--upload-pack"):
        return True
    if len(opt_name) >= 6 and "--receive-pack".startswith(opt_name):
        return True
    return len(opt_name) >= 8 and "--upload-pack".startswith(opt_name)


def _check_assignments(assignments: list[str]) -> None:
    for item in assignments:
        if ENV_BYPASS_RE.match(item):
            deny("vf.gb.lefthook_disabled", "LEFTHOOK=0 / HUSKY=0 disables the git hooks. Fix the failing check instead.")
        if item.startswith("LEFTHOOK_EXCLUDE="):
            deny("vf.gb.lefthook_exclude", "LEFTHOOK_EXCLUDE skips git hook jobs.")
        name, _, val = item.partition("=")
        low_val = val.lower()
        if name == "GIT_CONFIG_PARAMETERS" or re.fullmatch(r"GIT_CONFIG_KEY_\d+", name):
            if "core.hookspath" in low_val:
                deny("vf.gb.hookspath", "changing core.hooksPath disables the git hooks.")
            for key in DANGEROUS_GIT_CONFIG_EXACT:
                if key in low_val:
                    deny("vf.gb.env_config_program", f"{name} setting '{key}' can execute arbitrary programs.")
            for pfx in DANGEROUS_GIT_CONFIG_PREFIXES:
                if pfx in low_val:
                    deny("vf.gb.env_config_program_prefix", f"{name} setting '{pfx}*' can execute arbitrary programs.")


def _split_git(argv: list[str]) -> tuple[list[tuple[str, str]], str | None, list[str]]:
    """Return (global_opts_with_values, subcommand, subcommand_args)."""
    gopts: list[tuple[str, str]] = []
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            i += 1
            break
        if tok in GIT_VALUE_GLOBAL_OPTS:
            val = argv[i + 1] if i + 1 < n else ""
            gopts.append((tok, val))
            i += 2
            continue
        if tok.startswith("-c") and len(tok) > 2:
            gopts.append(("-c", tok[2:]))
            i += 1
            continue
        if tok.startswith("--config-env="):
            gopts.append(("--config-env", tok.split("=", 1)[1]))
            i += 1
            continue
        if tok.startswith("-"):
            gopts.append((tok, ""))
            i += 1
            continue
        return gopts, tok, argv[i + 1 :]
    return gopts, None, []


def _check_hook_bypass_options(sub: str, args: list[str]) -> None:
    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            break
        if tok in HOOK_VALUE_OPTS:
            i += 2
            continue
        if tok.startswith("-") and "=" not in tok:
            if len(tok) >= 6 and "--no-verify".startswith(tok):
                deny(
                    "vf.gb.no_verify_abbrev",
                    "--no-verify skips the git hooks. "
                    "Fix the failing check instead of bypassing it."
                )
            if sub == "commit" and not tok.startswith("--") and len(tok) > 1:
                for idx, ch in enumerate(tok[1:]):
                    if ch == "n":
                        deny(
                            "vf.gb.commit_n",
                            "'git commit -n' is --no-verify. "
                            "Commit without it and fix what the hooks report."
                        )
                    if ch in COMMIT_SHORT_VALUE_FLAGS:
                        # If it ends the cluster (e.g. -m, -am), the next token is its value.
                        if idx == len(tok[1:]) - 1:
                            i += 1
                        break
        elif tok.startswith("--no-verify="):
            deny("vf.gb.no_verify", "--no-verify skips the git hooks. Fix the failing check instead.")
        i += 1


_GIT_MESSAGE_SUBCMDS = frozenset({"commit", "tag", "merge", "notes", "stash"})


def _has_verify_state_git_arg(sub: str, args: list[str]) -> bool:
    allow_msg_opt = sub in _GIT_MESSAGE_SUBCMDS
    i = 0
    saw_dd = False
    while i < len(args):
        tok = args[i]
        if not saw_dd and tok == "--":
            saw_dd = True
            i += 1
            continue
        if allow_msg_opt and not saw_dd:
            if tok in ("-m", "--message") or _GIT_TEXT_OPT_RE.match(tok):
                i += 2
                continue
            if tok.startswith("--message=") or (tok.startswith("-m") and len(tok) > 2):
                i += 1
                continue
        if VERIFY_STATE_RE.search(tok.replace("\\", "/")):
            return True
        i += 1
    return False


def _check_git(argv: list[str], optin: bool, history_blocked: bool) -> None:
    gopts, sub, args = _split_git(argv)
    for opt, val in gopts:
        if VERIFY_STATE_RE.search(opt.replace("\\", "/")) or VERIFY_STATE_RE.search(val.replace("\\", "/")):
            deny("vf.gb.verify_state_access", "~/.claude/verify-state is host-only verification state and cannot be accessed.")
        if opt in ("-c", "--config-env"):
            key = _dangerous_git_config_key(val)
            if key == "core.hookspath":
                deny("vf.gb.git_c_hookspath", "changing core.hooksPath disables the git hooks.")
            if key is not None:
                deny("vf.gb.git_c_config_program", f"git {opt} setting '{key}' can execute arbitrary programs.")
    if sub is None:
        return
    if VERIFY_STATE_RE.search(sub.replace("\\", "/")) or _has_verify_state_git_arg(sub, args):
        deny("vf.gb.git_verify_state", "~/.claude/verify-state is host-only verification state and cannot be accessed.")
    if sub == "config":
        is_readonly = any(
            a
            in (
                "--get",
                "--get-all",
                "--get-regexp",
                "--get-urlmatch",
                "--get-color",
                "--get-colorbool",
                "--list",
                "-l",
            )
            for a in args
        ) or (bool(args) and args[0] in ("get", "list"))
        has_mutating = any(
            a in ("--add", "--replace-all", "--unset", "--unset-all", "set", "unset")
            for a in args
        )
        if not is_readonly or has_mutating:
            for a in args:
                key = _dangerous_git_config_key(a)
                if key == "core.hookspath":
                    deny("vf.gb.git_config_hookspath", "changing core.hooksPath disables the git hooks.")
                if key is not None:
                    deny("vf.gb.git_config_program", f"git config mutating '{key}' can execute arbitrary programs.")
    if sub in GIT_REMOTE_EXEC_SUBS:
        for tok in args:
            if tok == "--":
                break
            if _is_git_remote_exec_flag(tok):
                deny("vf.gb.remote_helper_override", f"git {sub} '{tok}' overrides the remote helper program.")
    if sub in HOOK_GIT_SUBS:
        _check_hook_bypass_options(sub, args)
    if sub in GIT_WRITE_SUBS and any(_is_protected_token(a, optin) for a in args if a != "--"):
        deny("vf.gb.git_checkout_owned", "git checkout/restore/rm/mv: " + OWNED)
    if history_blocked:
        if sub in GIT_HISTORY_SUBS:
            deny("vf.gb.git_history_blocked", "git history is off-limits in this session (BLOCK_GIT_HISTORY=1).")
        if sub == "grep":
            i = 0
            saw_dd = False
            while i < len(args):
                t = args[i]
                if not saw_dd and t == "--":
                    saw_dd = True
                    i += 1
                    continue
                if not saw_dd and t in GIT_GREP_VAL_OPTS:
                    i += 2
                    continue
                if not saw_dd and t.startswith("-"):
                    i += 1
                    continue
                if REV_ARG_RE.search(t):
                    deny("vf.gb.git_grep_history", "git grep against past revisions is off-limits (BLOCK_GIT_HISTORY=1).")
                i += 1


def _inline_scripts(argv: list[str]) -> list[str]:
    """Extract inline eval code strings from python/node/perl/ruby/php/lua invocations."""
    scripts: list[str] = []
    i = 1
    n = len(argv)
    while i < n:
        tok = argv[i]
        if tok == "--":
            break
        if tok in ("-c", "-e", "-E", "--eval"):
            if i + 1 < n:
                scripts.append(argv[i + 1])
                i += 2
                continue
        elif (
            (tok.startswith("-c") or tok.startswith("-e"))
            and not tok.startswith("--")
            and len(tok) > 2
        ):
            scripts.append(tok[2:])
        elif tok.startswith("--eval="):
            scripts.append(tok.split("=", 1)[1])
        i += 1
    return scripts


def _check_inline_protected(text: str, optin: bool, label: str) -> None:
    norm = _harness_platform.msys_to_win_path(text).replace("\\", "/")
    if VERIFY_STATE_RE.search(norm):
        deny("vf.gb.inline_verify_state", "~/.claude/verify-state is host-only verification state and cannot be accessed.")
    if (
        PROT_ALWAYS_INLINE_RE.search(norm)
        or (optin and PROT_OPTIN_INLINE_RE.search(norm))
        or _inline_hits_plugin_root(text)
    ):
        deny("vf.gb.inline_protected", f"{label} targeting protected file: " + OWNED)


def _decode_powershell_encoded(b64: str) -> str:
    try:
        raw = base64.b64decode(b64, validate=True)
    except _B64_ERRORS:
        deny("vf.gb.pwsh_encoded_unreadable", "powershell -EncodedCommand with unreadable base64 payload: " + OWNED)
    if len(raw) % 2 == 0:
        try:
            return raw.decode("utf-16-le")
        except _DECODE_ERRORS:
            pass
    try:
        return raw.decode("utf-8")
    except _DECODE_ERRORS:
        deny("vf.gb.pwsh_encoded_undecodable", "powershell -EncodedCommand with undecodable payload: " + OWNED)


def _check_opaque_win_shell(
    base: str,
    args: list[str],
    optin: bool,
    history_blocked: bool,
    depth: int,
) -> None:
    for arg in args:
        if _is_protected_token(arg, optin):
            deny("vf.gb.opaque_shell_protected", f"{base} targeting protected file: " + OWNED)
        _check_inline_protected(arg, optin, base)

    if base == "cmd":
        for idx, arg in enumerate(args):
            low = arg.lower()
            if low.startswith("//"):
                low = "/" + low.lstrip("/")
            if low in ("/c", "/k") and idx + 1 < len(args):
                subcmd = args[idx + 1] if idx + 2 == len(args) else " ".join(args[idx + 1 :])
                _check_inline_protected(subcmd, optin, f"{base} {arg}")
                if depth < MAX_SUBST_DEPTH:
                    _check_command(subcmd, optin, history_blocked, depth + 1)
                break
            if low.startswith(("/c", "/k")) and len(low) > 2:
                tail_parts = [low[2:], *args[idx + 1 :]]
                subcmd = " ".join(p for p in tail_parts if p)
                _check_inline_protected(subcmd, optin, f"{base} {arg[:2]}")
                if depth < MAX_SUBST_DEPTH:
                    _check_command(subcmd, optin, history_blocked, depth + 1)
                break
        return

    if base in ("powershell", "pwsh"):
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if not arg.startswith("-"):
                subcmd = arg if idx + 1 == len(args) else " ".join(args[idx:])
                _check_inline_protected(subcmd, optin, base)
                if depth < MAX_SUBST_DEPTH:
                    _check_command(subcmd, optin, history_blocked, depth + 1)
                break
            flag_raw, sep, colon_val = arg.partition(":")
            low = flag_raw.lower()
            if low in ("-e", "-ec", "-enc", "-encoded", "-encodedcommand") or (
                low.startswith("-en") and "-encodedcommand".startswith(low)
            ):
                if sep == ":":
                    b64 = colon_val
                    step = 1
                elif idx + 1 < len(args):
                    b64 = args[idx + 1]
                    step = 2
                else:
                    deny("vf.gb.opaque_shell_missing_payload", f"{base} {arg} missing payload: " + OWNED)
                decoded = _decode_powershell_encoded(b64)
                _check_inline_protected(decoded, optin, f"{base} {flag_raw}")
                if depth < MAX_SUBST_DEPTH:
                    _check_command(decoded, optin, history_blocked, depth + 1)
                idx += step
                continue
            if (
                low in ("-c", "-cwa", "-commandwithargs")
                or (low.startswith("-co") and "-command".startswith(low) and not low.startswith("-con"))
                or (low.startswith("-commandwithargs") and "-commandwithargs".startswith(low))
            ):
                if sep == ":":
                    subcmd = colon_val if idx + 1 == len(args) else " ".join([colon_val, *args[idx + 1 :]])
                elif idx + 1 < len(args):
                    subcmd = args[idx + 1] if idx + 2 == len(args) else " ".join(args[idx + 1 :])
                else:
                    break
                _check_inline_protected(subcmd, optin, f"{base} {flag_raw}")
                if depth < MAX_SUBST_DEPTH:
                    _check_command(subcmd, optin, history_blocked, depth + 1)
                break
            if low.startswith("-f") and "-file".startswith(low):
                target = colon_val if sep == ":" else (args[idx + 1] if idx + 1 < len(args) else "")
                if target:
                    if _is_protected_token(target, optin):
                        deny("vf.gb.opaque_shell_flag_protected", f"{base} {flag_raw} targeting protected file: " + OWNED)
                    _check_inline_protected(target, optin, f"{base} {flag_raw}")
                break
            is_two_token_opt = (
                low in ("-ep", "-ex", "-w", "-win", "-of", "-o", "-if", "-wd", "-v")
                or (low.startswith("-ex") and "-executionpolicy".startswith(low))
                or (low.startswith("-wi") and "-windowstyle".startswith(low))
                or (low.startswith("-ou") and "-outputformat".startswith(low))
                or (low.startswith("-in") and "-inputformat".startswith(low))
                or (low.startswith("-con") and "-configurationname".startswith(low))
                or (low.startswith("-wo") and "-workingdirectory".startswith(low))
                or (low.startswith("-se") and "-settingsfile".startswith(low))
                or (low.startswith("-ve") and "-version".startswith(low))
                or (low.startswith("-cu") and "-custompipename".startswith(low))
            )
            if sep == ":":
                if colon_val:
                    if _is_protected_token(colon_val, optin):
                        deny("vf.gb.opaque_shell_arg_protected", f"{base} targeting protected file: " + OWNED)
                    _check_inline_protected(colon_val, optin, base)
                idx += 1
                continue
            idx += 2 if is_two_token_opt and idx + 1 < len(args) else 1
        return

    if base == "wsl":
        idx = 0
        while idx < len(args):
            arg = args[idx]
            if arg in ("--", "-e", "--exec"):
                idx += 1
                break
            if arg in ("-d", "--distribution", "-u", "--user", "--cd"):
                idx += 2
                continue
            if arg.startswith("-"):
                idx += 1
                continue
            break
        if idx < len(args):
            subcmd = args[idx] if idx + 1 == len(args) else " ".join(args[idx:])
            _check_inline_protected(subcmd, optin, base)
            if depth < MAX_SUBST_DEPTH:
                _check_command(subcmd, optin, history_blocked, depth + 1)


def _check_segment(tokens: list[str], optin: bool, history_blocked: bool, depth: int) -> None:
    assignments, argv, write_targets, redirect_targets = _parse_segment(tokens)
    _check_assignments(assignments)
    for target in redirect_targets:
        if VERIFY_STATE_RE.search(_harness_platform.msys_to_win_path(target).replace("\\", "/")):
            deny("vf.gb.redirect_verify_state", "~/.claude/verify-state is host-only verification state and cannot be accessed.")
    for target in write_targets:
        if _is_protected_token(target, optin):
            deny("vf.gb.owned_redirect", "redirection: " + OWNED)
    if not argv:
        return

    if VERIFY_STATE_RE.search(_harness_platform.msys_to_win_path(argv[0]).replace("\\", "/")):
        deny("vf.gb.segment_verify_state", "~/.claude/verify-state is host-only verification state and cannot be accessed.")

    base = _harness_platform.norm_cmd_name(argv[0])
    stem = base.rstrip("0123456789.")
    args = argv[1:]

    if base == "git":
        _check_git(argv, optin, history_blocked)
    else:
        for tok in args:
            if VERIFY_STATE_RE.search(_harness_platform.msys_to_win_path(tok).replace("\\", "/")):
                deny("vf.gb.argv_verify_state", "~/.claude/verify-state is host-only verification state and cannot be accessed.")
        if base in WRITE_VERBS:
            if any(_is_protected_token(a, optin) for a in args if not a.startswith("-")):
                deny("vf.gb.owned_write", OWNED)
        elif (
            base in ("sed", "perl")
            and any(INPLACE_OPT_RE.match(a) for a in args)
            and any(_is_protected_token(a, optin) for a in args if not a.startswith("-"))
        ):
            deny("vf.gb.inplace_edit_owned", f"{base} -i: " + OWNED)

    if base in OPAQUE_WIN_SHELLS:
        _check_opaque_win_shell(base, args, optin, history_blocked, depth)

    if stem in INTERPRETERS:
        for code in _inline_scripts(argv):
            norm = code.replace("\\", "/")
            if (
                PROT_ALWAYS_INLINE_RE.search(norm)
                or (optin and PROT_OPTIN_INLINE_RE.search(norm))
                or _inline_hits_plugin_root(code)
            ):
                deny("vf.gb.inline_code_owned", f"inline {base} code targeting protected file: " + OWNED)

    if depth < MAX_SUBST_DEPTH:
        if base in SHELL_RUNNERS:
            for idx, a in enumerate(args):
                has_c = a in ("-c", "-ec", "-ce") or (
                    a.startswith("-") and not a.startswith("--") and "c" in a[1:]
                )
                if has_c and idx + 1 < len(args):
                    _check_command(args[idx + 1], optin, history_blocked, depth + 1)
                    break
        elif base == "eval" and args:
            _check_command(" ".join(args), optin, history_blocked, depth + 1)

    if optin:
        for a in args:
            if a == "--writebaseline":
                deny(
                    "vf.gb.type_baseline",
                    "re-baselining type errors hides new ones; ask the user to update the baseline."
                )
            if a == "--add-noqa":
                deny("vf.gb.noqa_mass_add", "mass-adding noqa comments hides lint findings; fix them or ask the user.")


def _check_fallback_regex(flat: str, optin: bool) -> None:
    """Fail-safe fallback when unbalanced quotes prevent full shlex tokenization."""
    if re.search(r"(?:^|\s)--no-v(?:erify|erif|eri|er|e)?(?=\s|=|$)", flat):
        deny("vf.gb.fallback_no_verify", "--no-verify skips the git hooks. Fix the failing check instead of bypassing it.")
    low = flat.lower()
    if "git" in low:
        if "core.hookspath" in low:
            deny("vf.gb.fallback_hookspath", "changing core.hooksPath disables the git hooks.")
        for key in DANGEROUS_GIT_CONFIG_EXACT:
            if key in low:
                deny("vf.gb.fallback_config_program", f"git config setting '{key}' can execute arbitrary programs.")
        if re.search(r"(?:^|\s)--(?:receive-pack|upload-pack|exec)(?:\s|=|$)", low):
            deny("vf.gb.fallback_remote_helper", "git remote helper override (--receive-pack/--upload-pack/--exec) is blocked.")
    if re.search(r"(?:^|[^A-Za-z0-9_])(?:LEFTHOOK|HUSKY)=[\"']?(?:0|false)", flat, re.IGNORECASE):
        deny("vf.gb.fallback_lefthook_disabled", "LEFTHOOK=0 / HUSKY=0 disables the git hooks. Fix the failing check instead.")
    norm = flat.replace("\\", "/")
    if (
        PROT_ALWAYS_INLINE_RE.search(norm)
        or (optin and PROT_OPTIN_INLINE_RE.search(norm))
        or _inline_hits_plugin_root(norm)
    ) and re.search(r"(?:^|[;&|(`\s])(?:rm|mv|cp|tee|sed\s+-i|perl\s+-i|python|node|>\s*)", norm):
        deny("vf.gb.fallback_owned", OWNED)


def _check_command(command: str, optin: bool, history_blocked: bool, depth: int = 0) -> None:
    prepared, substs = _extract_subst_and_split_newlines(command)
    if depth < MAX_SUBST_DEPTH:
        for body in substs:
            _check_command(body, optin, history_blocked, depth + 1)
    try:
        segments = _tokenize_segments(prepared)
    except TOKEN_ERRORS:
        _check_fallback_regex(re.sub(r"[\n\t]", " ", command), optin)
        return
    for seg in segments:
        _check_segment(seg, optin, history_blocked, depth)


def main() -> int:
    command, session_id = read_input()
    if not command:
        return 0
    _check_command(command, opted_in(), os.environ.get("BLOCK_GIT_HISTORY") == "1")
    if session_id:
        root = _harness_platform.msys_to_win_path(os.environ.get("CLAUDE_PROJECT_DIR") or os.getcwd())
        _verify_state.ensure_baseline_fast(root, _harness_platform.resolve_home(), session_id)
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) and not isinstance(exc.code, bool) else 2
        sys.exit(0 if code == 0 else 2)
    except BaseException as exc:
        print(f"BLOCKED: internal guard error ({type(exc).__name__}: {exc})", file=sys.stderr)
        sys.exit(2)
    sys.exit(0 if rc == 0 else 2)
