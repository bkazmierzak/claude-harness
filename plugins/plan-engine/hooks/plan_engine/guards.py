"""Scope matching, protected paths, Bash anti-bypass checks, verifier read-only classifier.

These are deterministic heuristics. The hard guarantees come from the completion gate, which
re-executes every check and binds verdicts to a content fingerprint instead of trusting flags.
"""

from __future__ import annotations

import fnmatch
import glob
import itertools
import os
import re
import shlex
import sys
from typing import Any, Callable, Dict, FrozenSet, List, NamedTuple, Optional, Sequence, Set, Tuple

from .core import HOOKS_DIR, Reason, claude_dir, harness_contain, harness_platform, harness_state, home, plan_home

_GLOB_ERRORS = (OSError, ValueError, re.error)
_PATH_ERRORS = (OSError, ValueError)
_JSON_ERRORS = (OSError, ValueError)
_TAR_ERRORS_BASE = (OSError,)
_SUBPROCESS_ERRORS = (OSError, ValueError)
_WIN_ABS_RE = re.compile(r"^[A-Za-z]:[/\\]")
_WIN_DRIVE_PREFIX_RE = re.compile(r"^([A-Za-z]):(?:/(.*))?$")
_PY_LAUNCHER_VER_RE = re.compile(r"-3(?:\.\d+)?")
_PY_ANY_LAUNCHER_VER_RE = re.compile(r"-[23](?:\.\d+)?")


def _is_win() -> bool:
    hp = harness_platform()
    if hp is not None:
        return hp.is_windows()
    return sys.platform == "win32"


def _norm_cmd(token: str) -> str:
    hp = harness_platform()
    if hp is not None:
        return hp.norm_cmd_name(token)
    if not token:
        return ""
    name = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _is_abs(path: str) -> bool:
    if os.path.isabs(path):
        return True
    return _is_win() and bool(_WIN_ABS_RE.match(path))


def _canon(path: str) -> str:
    hp = harness_platform()
    if hp is not None:
        return hp.canonical_path(path, force_win32=_is_win())
    return os.path.realpath(path)


def _same_path(a: str, b: str) -> bool:
    hp = harness_platform()
    if hp is not None and _is_win():
        return hp.path_key_str(a, force_win32=True) == hp.path_key_str(b, force_win32=True)
    return a == b or os.path.realpath(a) == os.path.realpath(b)


def _matches_agent_type(agent_type: Any, expected: str) -> bool:
    hs = harness_state()
    if hs is not None and hasattr(hs, "matches_agent_type"):
        return bool(hs.matches_agent_type(agent_type, expected))
    if not isinstance(agent_type, str) or not agent_type or not expected:
        return False
    prefix, sep, suffix = agent_type.rpartition(":")
    return agent_type == expected or (sep == ":" and bool(prefix) and suffix == expected)

GLOB_CHARS = set("*?[")
STATE_FILE_MARKERS = (
    "plan-ledger.json", "decisions-adr.jsonl", "progress-log.jsonl", "prompts.jsonl",
    ".needs-reanchor", ".gate-retries.json", ".allow-dirty-compact", ".ledger-digest",
    ".ledger.last-good.json", ".ledger.last-sealed.json", ".pending-cli-tickets.json", ".sealed",
    ".claude/plan-state", ".claude/hooks", ".claude/settings.json",
)
WRITE_CMDS = {"rm", "rmdir", "unlink", "mv", "cp", "tee", "truncate", "touch", "chmod", "chown",
              "ln", "dd", "install", "rsync", "shred", "mkdir"}
WRAPPERS = {"sudo", "env", "command", "nohup", "time", "exec", "builtin", "nice"}
INTERPRETERS = {"python", "python3", "node", "perl", "ruby", "bash", "sh", "zsh"}
FIND_DANGER = {"-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0",
               "-fprintf", "-fls"}
# READONLY_CMDS (the verifier's command allowlist) is derived from VERIFIER_ARG_POLICY below, so the
# allowlist and the per-command option policy are one table.
GIT_READONLY = {"diff", "status", "show", "log", "rev-parse", "ls-files", "ls-tree", "blame",
                "cat-file", "merge-base", "grep", "describe", "shortlog", "rev-list", "branch",
                "diff-tree", "name-rev", "check-ignore", "check-attr", "reflog", "for-each-ref",
                "show-ref", "count-objects", "whatchanged", "range-diff"}
# git reflog subcommands that rewrite or delete reflog entries (all other forms list them).
GIT_REFLOG_WRITERS = {"expire", "delete", "drop", "write"}
VERIFIER_CLI = {"status", "record-verdict", "resolve-dir", "run-checks"}
# Every git global option git 2.50 accepts (git.c handle_options), ONE table for both the argv split
# (all agents) and the verifier policy, so arity and the allowed set cannot drift apart. Arity was
# probed on this machine with `git <opt> [value] version`:
#   "flag"  no value                      "value"  --opt <v> or --opt=<v>
#   "sep"   -C <v> only (-C<v> is an error)
#   "eq"    --opt=<v> only (bare --list-cmds is an error)
#   "flag_or_eq"  --exec-path prints and exits; --exec-path=<dir> sets the program directory
# (--super-prefix was removed from git and is rejected as unknown.)
# The second field is None if the read-only verifier may use the option, else the rejection reason.
_GIT_NOT_NEEDED = "not needed by the read-only verifier."
GIT_GLOBAL_OPTS: Dict[str, Tuple[str, Optional[str]]] = {
    "-C": ("sep", None),
    "-P": ("flag", None),
    "--no-pager": ("flag", None),
    "--git-dir": ("value", None),
    "--work-tree": ("value", None),
    "--no-optional-locks": ("flag", None),
    "--literal-pathspecs": ("flag", None),
    "--glob-pathspecs": ("flag", None),
    "--noglob-pathspecs": ("flag", None),
    "--icase-pathspecs": ("flag", None),
    "-c": ("sep", "git -c is not allowed for the verifier."),
    "--config-env": ("value", "sets configuration (like -c); not allowed for the verifier."),
    "--exec-path": ("flag_or_eq", "runs git programs from another directory; not allowed for the "
                                  "verifier."),
    "--attr-source": ("value", _GIT_NOT_NEEDED),
    "--namespace": ("value", _GIT_NOT_NEEDED),
    "--list-cmds": ("eq", _GIT_NOT_NEEDED),
    "-p": ("flag", _GIT_NOT_NEEDED),
    "--paginate": ("flag", _GIT_NOT_NEEDED),
    "--bare": ("flag", _GIT_NOT_NEEDED),
    "--no-replace-objects": ("flag", _GIT_NOT_NEEDED),
    "--no-lazy-fetch": ("flag", _GIT_NOT_NEEDED),
    "--no-advice": ("flag", _GIT_NOT_NEEDED),
    "--html-path": ("flag", _GIT_NOT_NEEDED),
    "--man-path": ("flag", _GIT_NOT_NEEDED),
    "--info-path": ("flag", _GIT_NOT_NEEDED),
    "-v": ("flag", _GIT_NOT_NEEDED),
    "--version": ("flag", _GIT_NOT_NEEDED),
    "-h": ("flag", _GIT_NOT_NEEDED),
    "--help": ("flag", _GIT_NOT_NEEDED),
}
# git commit options that take a required value (parse-options; `git commit -h`). Short ones may be
# the last letter of a cluster. -S/--gpg-sign take an OPTIONAL attached value only, so they are not
# listed: in `-S -n` the -n must still be seen.
COMMIT_SHORT_VAL = "mFCct"
COMMIT_LONG_VAL = {"--message", "--file", "--reuse-message", "--reedit-message", "--author", "--date",
                   "--fixup", "--squash", "--template", "--trailer", "--cleanup"}


# ---------------------------------------------------------------- paths

def under(path: str, base: str) -> bool:
    hp = harness_platform()
    if hp is not None:
        return hp.is_under(path, base, force_win32=_is_win())
    base = base.rstrip("/") or "/"
    if base == "/":
        return path.startswith("/")
    return path == base or path.startswith(base + "/")


def expand(token: str) -> str:
    hp = harness_platform()
    win = _is_win()
    h = hp.resolve_home() if (hp is not None and win) else os.path.expanduser("~")
    cli = os.environ.get("PLAN_ENGINE_CLI") or os.path.join(HOOKS_DIR, "ledger-cli.py")
    ack = os.environ.get("PLAN_ENGINE_ACK") or os.path.join(HOOKS_DIR, "ack-reanchor.sh")
    if hp is not None and win:
        cli = hp.msys_to_win_path(cli, force_win32=True)
        ack = hp.msys_to_win_path(ack, force_win32=True)
    for var in ("${PLAN_ENGINE_CLI}", "$PLAN_ENGINE_CLI"):
        token = token.replace(var, cli)
    for var in ("${PLAN_ENGINE_ACK}", "$PLAN_ENGINE_ACK"):
        token = token.replace(var, ack)
    for var in ("${HOME}", "$HOME"):
        token = token.replace(var, h)
    if token == "~" or token.startswith("~/") or (win and token.startswith("~\\")):
        token = h + ("/" + token[2:] if len(token) > 2 else token[1:])
    return token


def resolve(path: str, cwd: str) -> str:
    path = expand(path)
    hp = harness_platform()
    if hp is not None and _is_win():
        path = hp.msys_to_win_path(path, force_win32=True)
    if not _is_abs(path):
        path = os.path.join(cwd, path)
    return _canon(path)


def path_allowed(rel: str, patterns: Sequence[str]) -> bool:
    """True if root-relative `rel` matches any entry.

    A glob entry (any of '*?[') is an fnmatch pattern ('*' crosses '/'). Any other entry is a
    file-or-prefix: it matches the path itself (a trailing '/' is ignored) or any path that starts
    with the entry's exact text. So 'src/' covers 'src/a.py' but not 'srcx/a.py', and
    'tests/test_p1_' covers 'tests/test_p1_x.py'. Both the scope lock and the tamper-scan
    allowlist use this one matcher.
    """
    for raw in patterns:
        p = raw.strip()
        while p.startswith("./"):
            p = p[2:]
        if p in ("", ".", "*", "**", "**/*"):
            return True
        if GLOB_CHARS & set(p):
            candidates = {p, p.replace("**/", ""), p.rstrip("/") + "/*"}
            if any(fnmatch.fnmatchcase(rel, c) for c in candidates):
                return True
        else:
            if rel == p.rstrip("/") or rel.startswith(p):
                return True
    return False


def _protected_entries(state_dir: Optional[str]) -> Tuple[List[Tuple[str, str]], List[Tuple[str, str]], str]:
    h = home()
    claude = claude_dir()
    hc = harness_contain()
    dirs = [
        (plan_home(), "plan state (mutate it only through ledger-cli.py)"),
        (os.path.join(claude, "hooks"), "Claude Code hook scripts"),
        (HOOKS_DIR, "plan-engine code"),
        (os.path.join(claude, "skills", "plan-init"), "plan-engine skill"),
        (os.path.join(claude, "skills", "plan-triage"), "plan-engine skill"),
        (os.path.join(claude, "verify-state"), "host-only verification state"),
        (os.path.join(claude, "verification-kit"), "verification-kit templates"),
        (os.path.join(h, ".local", "share", "claude-harness"), "claude-harness installation"),
    ]
    if state_dir:
        dirs.insert(0, (state_dir, "plan state (mutate it only through ledger-cli.py)"))
    files = [
        (os.path.join(claude, "settings.json"), "global Claude Code settings"),
        (os.path.join(claude, "CLAUDE.md"), "global Claude Code instructions"),
        (os.path.join(claude, ".claude-harness-manifest.json"), "claude-harness install manifest"),
        (os.path.join(h, ".local", "bin", "claude-harness"), "claude-harness CLI"),
    ]
    plugin_rel = getattr(hc, "PLUGIN_PROTECTED_REL", ()) if hc is not None else (
        ".claude/plugins/cache",
        ".claude/plugins/installed_plugins.json",
        ".claude/plugins/known_marketplaces.json",
        ".claude/.claude-harness-hardening.json",
    )
    for rel in plugin_rel:
        sub_rel = rel[len(".claude/"):] if rel.startswith(".claude/") else rel
        target = os.path.join(claude, sub_rel)
        if rel.endswith(".json"):
            files.append((target, "Claude Code plugin registry / hardening state"))
        else:
            dirs.append((target, "Claude Code plugin cache"))
    if hc is not None and hasattr(hc, "plugin_root_paths"):
        for proot in hc.plugin_root_paths(__file__, home=h, claude_dir=claude):
            dirs.append((proot, "active Claude Code plugin root"))
    agents_dir = os.path.join(claude, "agents")
    return dirs, files, agents_dir


def protected_reason(abs_path: str, state_dir: Optional[str]) -> Optional[str]:
    dirs, files, agents_dir = _protected_entries(state_dir)
    win = _is_win()
    for base, what in dirs:
        if under(abs_path, base) or under(abs_path, _canon(base)):
            return what
    for fpath, what in files:
        if _same_path(abs_path, fpath) or _same_path(abs_path, _canon(fpath)):
            return what
    norm_abs = abs_path.replace("\\", "/")
    for adir in (agents_dir, _canon(agents_dir)):
        pat = adir.replace("\\", "/").rstrip("/") + "/phase-*.md"
        if win:
            if fnmatch.fnmatchcase(norm_abs.lower(), pat.lower()):
                return Reason("pe.guards.protected_agent_definition", "plan-engine agent definition")
        elif fnmatch.fnmatchcase(abs_path, os.path.join(adir, "phase-*.md")):
            return Reason("pe.guards.protected_agent_definition_2", "plan-engine agent definition")
    return None


def protected_roots(state_dir: Optional[str]) -> List[str]:
    """The paths protected_reason() protects, as real paths (for the agents/phase-*.md pattern,
    its directory). Deleting, moving or overwriting any ancestor of one of them destroys it too."""
    dirs, files, agents_dir = _protected_entries(state_dir)
    roots = [p for p, _ in dirs] + [p for p, _ in files] + [agents_dir]
    return [_canon(r) for r in roots]


def destroys_protected_reason(abs_path: str, state_dir: Optional[str]) -> Optional[str]:
    """What a delete/move/overwrite of abs_path (a real path) would destroy: a protected path itself
    or, for an ancestor of one (~, ~/.claude, the plan home's parent, /), everything under it."""
    what = protected_reason(abs_path, state_dir)
    if what:
        return what
    for root in protected_roots(state_dir):
        if not _same_path(root, abs_path) and under(root, abs_path):
            return Reason("pe.guards.destroys_protected_ancestor_path", f"an ancestor of the protected path {root}")
    return None


def outside_root_allowed(abs_path: str, scratchpad: Optional[str]) -> bool:
    hp = harness_platform()
    win = _is_win()
    bases: List[Optional[str]] = [
        scratchpad,
        os.environ.get("TMPDIR"),
        os.environ.get("TEMP") if win else None,
        os.environ.get("TMP") if win else None,
        "/tmp",
        "/private/tmp",
        "/private/var/folders",
        os.path.join(home(), ".claude", "plans"),
    ]
    if hp is not None:
        bases.extend(hp.temp_dirs(force_win32=win))
    for b in bases:
        if b and under(abs_path, _canon(b)):
            return True
    mem_base = _canon(os.path.join(home(), ".claude", "projects")).replace("\\", "/")
    norm_abs = abs_path.replace("\\", "/")
    if win:
        return re.match(re.escape(mem_base.lower()) + r"/[^/]+/memory(/|$)", norm_abs.lower()) is not None
    mem = re.escape(os.path.join(home(), ".claude", "projects")) + r"/[^/]+/memory(/|$)"
    return re.match(mem, abs_path) is not None


# ---------------------------------------------------------------- shell parsing
# One lexer for every guard (check_bash for all agents, verifier_check for the verifier), modelled on
# the bash/zsh grammar rather than on shlex:
#   * blanks are space and tab only; an UNQUOTED newline ends a command (token ';'), a quoted one is
#     part of the word; backslash-newline is a line continuation (removed) outside single quotes;
#   * '...' literal; "..." where \ escapes only $ ` " \ and newline; $'...' ANSI-C (decoded);
#     $"..." locale quoting (read as "...");
#   * operators are split greedily from SHELL_OPERATORS (so ';>' is ';' then '>');
#   * '#' at the start of a word starts a comment only with comments=True (shells disagree:
#     non-interactive bash/zsh treat it as a comment, interactive zsh without INTERACTIVE_COMMENTS
#     does not), so callers read both ways or reject it;
#   * here-documents (<<, <<-) are recognised only as unquoted operators; their bodies are consumed
#     at the next unquoted newline; a body is expanded by the shell unless its delimiter is quoted.
# Every character of a word records how it was quoted (Tok.kinds): 'u' unquoted, 's' single-quoted
# or backslash-escaped, 'd' inside "...", 'a' inside $'...', 'l' inside $"...". Brace, glob and
# parameter expansion only happen on 'u' characters ($ also on 'd').

SHELL_BLANKS = " \t"
PUNCT_CHARS = "();<>|&"
SHELL_OPERATORS = ("<<<", "<<-", "&>>", ";;&", "<<", ">>", "<&", ">&", "<>", ">|", "&&", "||", "|&",
                   ";;", ";&", "&>", "<", ">", "|", "&", ";", "(", ")")
COMMAND_SEPARATORS = {";", "&", "&&", "||", "|", "|&", ";;", ";&", ";;&", "("}
_ANSI_SIMPLE = {"a": "\a", "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "n": "\n", "r": "\r",
                "t": "\t", "v": "\v", "\\": "\\", "'": "'", '"': '"', "?": "?"}


class Tok(NamedTuple):
    value: str
    kinds: str      # one quoting letter per character of value (see above)
    punct: bool     # a shell operator (or ';' for an unquoted newline)
    glued: bool     # no blank between this token and the previous one


class Lexed(NamedTuple):
    toks: List[Tok]
    heredocs: List[Tuple[str, bool, str]]  # (delimiter, delimiter quoted, body)
    exec_text: str                         # the command without quoted-delimiter heredoc bodies
    hash_word: bool                        # an unquoted '#' started a word (a comment in some shells)
    ansi_ambiguous: bool                   # a $'...' escape that bash and zsh decode differently


def _ansi_c(text: str, i: int) -> Optional[Tuple[str, int, bool]]:
    """Decode a $'...' body starting at text[i]: (value, index after the closing quote, ambiguous).
    ambiguous: an escape bash 3.2, bash 5 and zsh decode differently (\\c, \\u, \\U, unknown
    escapes such as \\q); the value is then bash 5's reading."""
    out: List[str] = []
    ambiguous = False
    n = len(text)
    while i < n:
        c = text[i]
        if c == "'":
            return "".join(out), i + 1, ambiguous
        if c != "\\":
            out.append(c)
            i += 1
            continue
        if i + 1 >= n:
            return None
        e = text[i + 1]
        if e in _ANSI_SIMPLE:
            out.append(_ANSI_SIMPLE[e])
            i += 2
        elif e in "01234567":
            j = i + 1
            while j < n and j < i + 4 and text[j] in "01234567":
                j += 1
            out.append(chr(int(text[i + 1:j], 8) & 0xFF))
            i = j
        elif e in "xuU":
            ambiguous = ambiguous or e != "x"
            width = {"x": 2, "u": 4, "U": 8}[e]
            j = i + 2
            while j < n and j < i + 2 + width and text[j] in "0123456789abcdefABCDEF":
                j += 1
            if j == i + 2:
                out.append("\\" + e)
            else:
                code = int(text[i + 2:j], 16)
                out.append(chr(code) if code < 0x110000 else "�")
            i = j
        elif e == "c" and i + 2 < n:
            ambiguous = True
            out.append(chr(ord(text[i + 2]) & 0x1F))
            i += 3
        else:
            ambiguous = True
            out.append("\\" + e)
            i += 2
    return None


def lex(cmd: str, comments: bool = False) -> Optional[Lexed]:
    """Tokens of cmd as bash/zsh read them (see the block comment above), or None if the text can't
    be read (unclosed quote, trailing backslash, a here-document operator without a delimiter)."""
    text = cmd
    n = len(text)
    toks: List[Tok] = []
    heredocs: List[Tuple[str, bool, str]] = []
    excluded: List[Tuple[int, int]] = []
    pending: List[Tuple[str, bool, bool]] = []    # heredocs whose body starts at the next newline
    want_delim: Optional[str] = None               # '<<' / '<<-' seen, delimiter word next
    word: List[str] = []
    kinds: List[str] = []
    in_word = False
    glued = False
    blank_before = True
    hash_word = False
    ansi_ambiguous = False
    i = 0

    def end_word() -> bool:
        nonlocal in_word, want_delim, glued
        if not in_word:
            return True
        value, k = "".join(word), "".join(kinds)
        toks.append(Tok(value, k, False, glued))
        if want_delim is not None:
            pending.append((value, any(c != "u" for c in k), want_delim == "<<-"))
            want_delim = None
        word.clear()
        kinds.clear()
        in_word = False
        return True

    def read_bodies(pos: int) -> int:
        """Consume the pending here-document bodies starting at pos (just after a newline).

        With an UNQUOTED delimiter, bash and zsh treat a body line ending in an odd number of
        backslashes as continued: the backslash-newline is removed and the next physical line
        (its leading tabs kept, even for <<-) is appended BEFORE the line is compared with the
        delimiter, so `EO\\` + `F` ends the body. A quoted delimiter makes the body literal."""
        for delim, quoted, strip_tabs in pending:
            start = pos
            body_lines: List[str] = []
            while pos <= n:
                end = text.find("\n", pos)
                line = text[pos:] if end == -1 else text[pos:end]
                nxt = n + 1 if end == -1 else end + 1
                if strip_tabs:
                    line = line.lstrip("\t")
                while not quoted and end != -1 and \
                        (len(line) - len(line.rstrip("\\"))) % 2 == 1:
                    pos = nxt
                    end = text.find("\n", pos)
                    line = line[:-1] + (text[pos:] if end == -1 else text[pos:end])
                    nxt = n + 1 if end == -1 else end + 1
                if line == delim:
                    pos = nxt
                    break
                body_lines.append(line)
                pos = nxt
                if end == -1:
                    break
            heredocs.append((delim, quoted, "\n".join(body_lines)))
            if quoted:
                excluded.append((start, min(pos, n)))
        pending.clear()
        return min(pos, n)

    while i < n:
        c = text[i]
        if c == "\\" and i + 1 < n and text[i + 1] == "\n":
            i += 2  # line continuation (outside quotes)
            continue
        if c in SHELL_BLANKS:
            end_word()
            blank_before = True
            i += 1
            continue
        if c == "\n":
            end_word()
            if want_delim is not None:
                return None
            toks.append(Tok(";", "u", True, not blank_before))
            blank_before = True
            i = read_bodies(i + 1) if pending else i + 1
            continue
        if c in PUNCT_CHARS:
            end_word()
            op = next(o for o in SHELL_OPERATORS if text.startswith(o, i))
            if want_delim is not None:
                return None
            toks.append(Tok(op, "u" * len(op), True, not blank_before))
            if op in ("<<", "<<-"):
                want_delim = op
            blank_before = False
            i += len(op)
            continue
        if c == "#" and not in_word:
            if comments:
                j = text.find("\n", i)
                i = n if j == -1 else j
                continue
            hash_word = True
        if not in_word:
            in_word = True
            glued = not blank_before
        blank_before = False
        if c == "'":
            j = text.find("'", i + 1)
            if j == -1:
                return None
            word.append(text[i + 1:j])
            kinds.append("s" * (j - i - 1))
            i = j + 1
            continue
        if c == "$" and i + 1 < n and text[i + 1] == "'":
            dec = _ansi_c(text, i + 2)
            if dec is None:
                return None
            word.append(dec[0])
            kinds.append("a" * len(dec[0]))
            i = dec[1]
            ansi_ambiguous = ansi_ambiguous or dec[2]
            continue
        if c == '"' or (c == "$" and i + 1 < n and text[i + 1] == '"'):
            kind = "d" if c == '"' else "l"
            i += 1 if c == '"' else 2
            while True:
                if i >= n:
                    return None
                d = text[i]
                if d == '"':
                    i += 1
                    break
                if d == "\\" and i + 1 < n:
                    e = text[i + 1]
                    if e == "\n":
                        i += 2
                        continue
                    if e in '$`"\\':
                        word.append(e)
                        kinds.append(kind)
                        i += 2
                        continue
                word.append(d)
                kinds.append(kind)
                i += 1
            continue
        if c == "\\":
            if i + 1 >= n:
                return None
            word.append(text[i + 1])
            kinds.append("s")
            i += 2
            continue
        word.append(c)
        kinds.append("u")
        i += 1
    end_word()
    if want_delim is not None:
        return None
    if pending:
        read_bodies(n)
    exec_parts: List[str] = []
    pos = 0
    for a, b in excluded:
        exec_parts.append(text[pos:a])
        pos = b
    exec_parts.append(text[pos:])
    return Lexed(toks, heredocs, "".join(exec_parts), hash_word, ansi_ambiguous)


def tokenize(cmd: str) -> Optional[List[str]]:
    lexed = lex(cmd)
    return None if lexed is None else [t.value for t in lexed.toks]


def _is_punct(tok: str) -> bool:
    return bool(tok) and all(c in PUNCT_CHARS for c in tok)


_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")


class Segment:
    def __init__(self) -> None:
        self.argv: List[str] = []
        self.redirects: List[Tuple[str, str]] = []
        self.assignments: List[str] = []
        self.wrappers: List[str] = []  # stripped wrapper tokens, e.g. ['env', '-i', 'FOO=1']
        # Quoting of each argv word and redirect target (Tok.kinds); all 'u' if unknown.
        self.argv_kinds: List[str] = []
        self.redirect_kinds: List[str] = []
        self.assignment_kinds: List[str] = []
        self.wrapper_kinds: List[str] = []

    def words(self) -> List[str]:
        """The whole simple command without redirections: assignments + wrappers + argv."""
        return self.assignments + self.wrappers + self.argv


def segments(tokens: Sequence[Any]) -> List[Segment]:
    """Simple commands of a token list: Tok objects from lex(), or plain strings (then every
    character counts as unquoted and an all-punctuation string as an operator)."""
    toks: List[Tok] = [t if isinstance(t, Tok) else Tok(t, "u" * len(t), _is_punct(t), True)
                       for t in tokens]
    segs: List[Segment] = []
    cur = Segment()
    i = 0
    while i < len(toks):
        t = toks[i]
        if t.punct and ("<" in t.value or ">" in t.value):
            # A digit word right before the operator, with no blank between, is its fd (2>&1).
            if cur.argv and t.glued and cur.argv[-1].isdigit() and set(cur.argv_kinds[-1]) <= {"u"}:
                cur.argv.pop()
                cur.argv_kinds.pop()
            nxt = toks[i + 1] if i + 1 < len(toks) and not toks[i + 1].punct else None
            cur.redirects.append((t.value, nxt.value if nxt else ""))
            cur.redirect_kinds.append(nxt.kinds if nxt else "")
            i += 2 if nxt else 1
            continue
        if t.punct:
            if cur.argv or cur.redirects or cur.assignments:
                segs.append(cur)
            cur = Segment()
            i += 1
            continue
        m = _ASSIGNMENT_RE.match(t.value)
        if not cur.argv and m and set(t.kinds[:m.end()]) <= {"u"}:
            cur.assignments.append(t.value)
            cur.assignment_kinds.append(t.kinds)
        else:
            cur.argv.append(t.value)
            cur.argv_kinds.append(t.kinds)
        i += 1
    if cur.argv or cur.redirects or cur.assignments:
        segs.append(cur)
    for s in segs:
        while s.argv and _norm_cmd(s.argv[0]) in WRAPPERS and len(s.argv) > 1:
            s.wrappers.append(s.argv.pop(0))
            s.wrapper_kinds.append(s.argv_kinds.pop(0))
            while s.argv and (s.argv[0].startswith("-") or "=" in s.argv[0]):
                s.wrappers.append(s.argv.pop(0))
                s.wrapper_kinds.append(s.argv_kinds.pop(0))
    return segs


# ---- shell expansions the guards must see through (brace, glob, parameter)
GLOB_META = "*?["       # POSIX globs
EXTGLOB_META = "^#"     # zsh EXTENDED_GLOB: ^pat (negation), pat# / pat## (repetition)


def _brace_spans(word: str, kinds: str) -> List[Tuple[int, int]]:
    """(open, close) index pairs of unquoted {...} groups, outermost first. A '{' right after an
    unquoted '$' opens a parameter expansion ${...} and is skipped with its contents."""
    spans: List[Tuple[int, int]] = []
    i = 0
    n = len(word)
    while i < n:
        if word[i] == "{" and kinds[i] == "u":
            depth, j = 0, i
            while j < n:
                if kinds[j] == "u":
                    if word[j] == "{":
                        depth += 1
                    elif word[j] == "}":
                        depth -= 1
                        if depth == 0:
                            break
                j += 1
            if j >= n:
                i += 1
                continue
            if not (i > 0 and word[i - 1] == "$" and kinds[i - 1] == "u"):
                spans.append((i, j))
            i = j + 1
            continue
        i += 1
    return spans


def brace_problem(word: str, kinds: str) -> Optional[str]:
    """A reason if the shell may expand an unquoted {...} in word into several words: bash/zsh
    {a,b} and {x..y}, and (zsh BRACE_CCL) {abc}. Empty or one-character groups ({}, HEAD@{1})
    stay one word and pass."""
    for i, j in _brace_spans(word, kinds):
        inner, inner_kinds = word[i + 1:j], kinds[i + 1:j]
        if len(inner) > 1 or any(c == "," and k == "u" for c, k in zip(inner, inner_kinds)):
            return (Reason("pe.guards.brace_unquoted_expansion", f"unquoted brace expansion in '{word}' turns one word into several; quote it "
                    "or write the words out."))
    return None


_BRACE_SEQ_RE = re.compile(r"^(-?\d+|[A-Za-z])\.\.(-?\d+|[A-Za-z])(?:\.\.(-?\d+))?$")
BRACE_EXPANSION_LIMIT = 1024


class BraceLimit(Exception):
    pass


def brace_expand(word: str, kinds: str) -> List[Tuple[str, str]]:
    """bash brace expansion of one word (quoting respected): [(word, kinds)], 1 entry if nothing
    expands. Raises BraceLimit past BRACE_EXPANSION_LIMIT words."""
    for i, j in _brace_spans(word, kinds):
        inner, ik = word[i + 1:j], kinds[i + 1:j]
        parts: List[Tuple[str, str]] = []
        depth, start = 0, 0
        for p, (c, k) in enumerate(zip(inner, ik)):
            if k != "u":
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            elif c == "," and depth == 0:
                parts.append((inner[start:p], ik[start:p]))
                start = p + 1
        if parts:
            parts.append((inner[start:], ik[start:]))
        else:
            m = _BRACE_SEQ_RE.match(inner) if set(ik) <= {"u"} else None
            if not m:
                continue
            a, b, step = m.group(1), m.group(2), abs(int(m.group(3) or 1)) or 1
            if a.lstrip("-").isdigit() and b.lstrip("-").isdigit():
                lo, hi = int(a), int(b)
                rng = range(lo, hi + 1, step) if lo <= hi else range(lo, hi - 1, -step)
                if len(rng) > BRACE_EXPANSION_LIMIT:
                    raise BraceLimit()
                vals = [str(v) for v in rng]
            elif a.isalpha() and b.isalpha():
                lo, hi = ord(a), ord(b)
                rng = range(lo, hi + 1, step) if lo <= hi else range(lo, hi - 1, -step)
                vals = [chr(v) for v in rng]
            else:
                continue
            parts = [(v, "u" * len(v)) for v in vals]
        out: List[Tuple[str, str]] = []
        for part, pk in parts:
            for w in brace_expand(word[:i] + part + word[j + 1:], kinds[:i] + pk + kinds[j + 1:]):
                out.append(w)
                if len(out) > BRACE_EXPANSION_LIMIT:
                    raise BraceLimit()
        return out
    return [(word, kinds)]


def unquoted_chars(word: str, kinds: str, chars: str) -> str:
    return "".join(sorted({c for c, k in zip(word, kinds) if k == "u" and c in chars}))


GLOB_MATCH_LIMIT = 4096


def _symbolic_protected_matches(abs_pat: str) -> List[str]:
    """Match a glob pattern symbolically against protected_roots(None) and their ancestors so
    patterns like `~/.cl*` or `~/.claude/hoo*` stay blocked under a clean hermetic HOME."""
    win = _is_win()
    targets: Set[str] = set()
    for root in protected_roots(None):
        cur = root.replace("\\", "/")
        while cur and cur != "/" and not re.fullmatch(r"[A-Za-z]:/", cur):
            targets.add(cur)
            parent = os.path.dirname(cur).replace("\\", "/")
            if parent == cur:
                break
            cur = parent
    norm_pat = abs_pat.replace("\\", "/")
    if not win:
        norm_pat = os.path.normpath(abs_pat)
    else:
        norm_pat = norm_pat.lower()
    pat_parts = norm_pat.split("/")
    hits: List[str] = []
    for tgt in sorted(targets):
        tgt_cmp = tgt.lower() if win else os.path.normpath(tgt)
        if "**" in norm_pat:
            if fnmatch.fnmatchcase(tgt_cmp, norm_pat):
                hits.append(tgt)
            continue
        tgt_parts = tgt_cmp.split("/")
        if len(tgt_parts) == len(pat_parts) and all(
            fnmatch.fnmatchcase(tp, pp) for tp, pp in zip(tgt_parts, pat_parts)
        ):
            hits.append(tgt)
    return hits


def _realpath_glob_prefix(abs_pat: str) -> str:
    """Resolve symlinks (e.g. macOS /var -> /private/var) on the non-glob prefix of abs_pat."""
    norm = abs_pat.replace("\\", "/")
    parts = norm.split("/")
    split_at = len(parts)
    for idx, part in enumerate(parts):
        if any(ch in part for ch in GLOB_CHARS):
            split_at = idx
            break
    prefix = "/".join(parts[:split_at]) or "/"
    if _is_win() and re.fullmatch(r"[A-Za-z]:", prefix):
        prefix += "/"
    real_prefix = _canon(prefix)
    if split_at >= len(parts):
        return real_prefix
    suffix = "/".join(parts[split_at:])
    return real_prefix.rstrip("/") + "/" + suffix


def _glob_matches(word: str, kinds: str, cwd: str) -> List[str]:
    """What the shell's pathname expansion of word gives in cwd (quoted characters literal,
    [^...] read as [!...] like bash/zsh, ** recursive like zsh), as the shell would pass them."""
    pat: List[str] = []
    for i, (c, k) in enumerate(zip(word, kinds)):
        if k != "u":
            pat.append(glob.escape(c))
        elif c == "^" and i > 0 and word[i - 1] == "[" and kinds[i - 1] == "u":
            pat.append("!")
        else:
            pat.append(c)
    pattern = "".join(pat)
    sym_pat = None
    h = home()
    if kinds[:1] == "u" and (pattern == "~" or pattern.startswith("~/")):
        sym_pat = h + pattern[1:]
        pattern = h + pattern[1:]
    try:
        matches = list(itertools.islice(glob.iglob(pattern, root_dir=cwd, recursive=True),
                                       GLOB_MATCH_LIMIT))
    except _GLOB_ERRORS:
        matches = []
    if sym_pat is None:
        exp_home = os.path.expanduser("~")
        if pattern == exp_home or pattern.startswith(exp_home + "/"):
            sym_pat = h + pattern[len(exp_home):]
        elif _is_abs(pattern):
            sym_pat = pattern
        else:
            sym_pat = os.path.join(_canon(cwd), pattern)
    sym_pat = _realpath_glob_prefix(sym_pat)
    sym_matches = _symbolic_protected_matches(sym_pat)
    if not sym_matches:
        return matches
    return list(dict.fromkeys(matches + sym_matches))


def _extglob_candidates(word: str, kinds: str, cwd: str) -> List[str]:
    """Over-approximation of a zsh EXTENDED_GLOB word (^pat, pat#): every entry of the directory the
    pattern starts in, with the word's literal directory prefix."""
    first = next(i for i, (c, k) in enumerate(zip(word, kinds)) if k == "u" and c in EXTGLOB_META)
    prefix = word[:first]
    dir_part = prefix[:prefix.rfind("/") + 1] if "/" in prefix else ""
    base = expand(dir_part) if dir_part else "."
    if not _is_abs(base):
        base = os.path.join(cwd, base)
    real_base = _canon(base).rstrip("/")
    prefix_s = real_base + "/"
    sym: Set[str] = set()
    for root in protected_roots(None):
        if root.startswith(prefix_s):
            child = root[len(prefix_s):].split("/", 1)[0]
            if child:
                sym.add(child)
    try:
        disk = sorted(set(os.listdir(base)) - sym)[:max(0, GLOB_MATCH_LIMIT - len(sym))]
    except OSError:
        disk = []
    names = sorted(sym | set(disk))[:GLOB_MATCH_LIMIT]
    return [dir_part + name for name in names]


def shell_words(word: str, kinds: str, cwd: str) -> Optional[List[str]]:
    """The words the shell may pass for one argv word: brace expansion, then pathname expansion (the
    matches if any, else the literal word, as bash does), with zsh extended-glob words
    over-approximated. None if the brace expansion is too large to check."""
    try:
        alts = brace_expand(word, kinds)
    except BraceLimit:
        return None
    out: List[str] = []
    for w, k in alts:
        words: List[str] = []
        if unquoted_chars(w, k, GLOB_META):
            words = _glob_matches(w, k, cwd)
        if unquoted_chars(w, k, EXTGLOB_META):
            words += _extglob_candidates(w, k, cwd)
        out.extend(words or [w])
    return out


_PYTHON_RE = re.compile(r"python(\d+(\.\d+)*)?")
_INTERP_WORD_RE = re.compile(r"\b(?:python|node|ruby|perl)(?:\d+(?:\.\d+)*)?\b")


def _installed_paths(name: str) -> Set[str]:
    """Real paths at which the installed plan-engine script `name` may be invoked: beside this
    package, in <claude_dir>/hooks (legacy), and beside $PLAN_ENGINE_CLI / $PLAN_ENGINE_ACK
    (SessionStart env, which the agent cannot change). All of these are protected from writes."""
    dirs = [HOOKS_DIR, os.path.join(claude_dir(), "hooks")]
    hp = harness_platform()
    win = _is_win()
    for env_name in ("PLAN_ENGINE_CLI", "PLAN_ENGINE_ACK"):
        env = os.environ.get(env_name)
        if env:
            if hp is not None and win:
                env = hp.msys_to_win_path(env, force_win32=True)
            if _is_abs(env):
                dirs.append(os.path.dirname(env))
    if hp is not None and win:
        return {hp.path_key_str(os.path.join(d, name), force_win32=True) for d in dirs}
    return {os.path.realpath(os.path.join(d, name)) for d in dirs}


def _is_installed(word: str, name: str) -> bool:
    """True only if `word` (after ~, $HOME and $PLAN_ENGINE_CLI expansion) is an absolute path whose
    real path is the installed `name`; a word that merely ends with the name is not enough."""
    path = expand(word)
    hp = harness_platform()
    win = _is_win()
    if hp is not None and win:
        path = hp.msys_to_win_path(path, force_win32=True)
    if not _is_abs(path) or any(c in path for c in "$`*?[\n"):
        return False
    key = hp.path_key_str(path, force_win32=True) if (hp is not None and win) else os.path.realpath(path)
    return key in _installed_paths(name)


def _cli_subcommand(args: List[str]) -> Optional[str]:
    """The ledger-cli subcommand in args (what follows the script path). Its only global option is
    --cwd VALUE (argparse also accepts the abbreviations --c/--cw); any other option before the
    subcommand gives None (unknown), so a value is never mistaken for the subcommand."""
    i = 0
    while i < len(args):
        t = args[i]
        if not t.startswith("-"):
            return t
        name, eq, _v = t.partition("=")
        if len(name) >= 3 and "--cwd".startswith(name):
            i += 1 if eq else 2
            continue
        return None
    return None


def _strip_exe_no_sep(tok: str) -> Optional[str]:
    """Lowercase bare command name without `.exe` when tok has no `/` or `\\` path separator."""
    if not tok or "/" in tok or "\\" in tok:
        return None
    low = tok.lower()
    return low[:-4] if low.endswith(".exe") else low


def _is_plan_engine_py_ref(tok: str) -> bool:
    if tok not in ("$PLAN_ENGINE_PY", "${PLAN_ENGINE_PY}"):
        return False
    env_py = os.environ.get("PLAN_ENGINE_PY")
    if not env_py:
        return True
    base = _strip_exe_no_sep(env_py)
    return base is not None and _PYTHON_RE.fullmatch(base) is not None


def _sanctioned_script_offset(argv: Sequence[str]) -> int:
    """Index in argv where the sanctioned script path sits (2 for py -3, 1 for python/shell, 0 direct)."""
    if not argv:
        return 0
    if _is_plan_engine_py_ref(argv[0]):
        return 1
    base = _strip_exe_no_sep(argv[0])
    if base == "py" and len(argv) >= 2 and _PY_LAUNCHER_VER_RE.fullmatch(argv[1]):
        return 2
    if base is not None and (_PYTHON_RE.fullmatch(base) or base in ("bash", "sh", "zsh")):
        return 1
    return 0


def sanctioned(argv: List[str]) -> Optional[Tuple[str, Optional[str]]]:
    """('cli', subcommand) for ledger-cli.py calls, ('ack', None) for ack-reanchor.sh.

    Accepts bare interpreter names without path separators:
      - python[3[.x]][.exe] + installed ledger-cli.py
      - py[.exe] -3[.x] + installed ledger-cli.py
      - "$PLAN_ENGINE_PY" / "${PLAN_ENGINE_PY}" + installed ledger-cli.py
      - bash[.exe] / sh[.exe] / zsh + installed ack-reanchor.sh
      - Direct installed ledger-cli.py or ack-reanchor.sh.
    """
    if not argv:
        return None
    rest = argv[1:]
    if _is_plan_engine_py_ref(argv[0]):
        if rest and _is_installed(rest[0], "ledger-cli.py"):
            return ("cli", _cli_subcommand(rest[1:]))
        return None
    base = _strip_exe_no_sep(argv[0])
    if base == "py":
        if len(rest) >= 2 and _PY_LAUNCHER_VER_RE.fullmatch(rest[0]) and _is_installed(rest[1], "ledger-cli.py"):
            return ("cli", _cli_subcommand(rest[2:]))
        return None
    if base is not None and _PYTHON_RE.fullmatch(base):
        if rest and _is_installed(rest[0], "ledger-cli.py"):
            return ("cli", _cli_subcommand(rest[1:]))
        return None
    if base in ("bash", "sh", "zsh"):
        if rest and _is_installed(rest[0], "ack-reanchor.sh"):
            return ("ack", None)
        return None
    if _is_installed(argv[0], "ledger-cli.py"):
        return ("cli", _cli_subcommand(rest))
    if _is_installed(argv[0], "ack-reanchor.sh"):
        return ("ack", None)
    return None


# sanctioned() above is STRICT: it decides when a call may be TRUSTED (exempted) as a ledger-cli call.
# Restrictions on ledger-cli calls need the opposite, a BROAD detector that over-approximates, so that
# a call sanctioned() does not recognise (interpreter options, a relative path, a symlink, a variable
# subcommand, xargs, bash -c, inline code importing plan_engine) is still restricted.
#   exemptions  -> sanctioned():          check_bash (skip the other checks), verifier_check (allow)
#   restrictions -> may_record_verdict(): check_bash (record-verdict is verifier-only)
_CLI_MARKERS = ("ledger-cli", "PLAN_ENGINE_CLI", "PLAN_ENGINE_ACK", "ack-reanchor", "plan_engine")
_RECORD_VERDICT = "record-verdict"
_ARGS_FROM_INPUT = {"xargs", "parallel"}


def invokes_ledger_cli(argv: List[str], cwd: Optional[str] = None) -> bool:
    """BROAD, fail-closed: True if any word of argv may name the plan-engine CLI (or its package or
    the ack script): a marker anywhere in the word ($PLAN_ENGINE_CLI and ${PLAN_ENGINE_CLI} in any
    quoting, ledger-cli.py by any path, plan_engine in inline code), or a path that resolves (e.g.
    through a symlink) to an installed plan-engine script."""
    installed = _installed_paths("ledger-cli.py") | _installed_paths("ack-reanchor.sh")
    hp = harness_platform()
    win = _is_win()
    for w in argv:
        if any(m in w for m in _CLI_MARKERS):
            return True
        if cwd is not None and w and "\0" not in w:
            try:
                resolved = resolve(w, cwd)
                key = hp.path_key_str(resolved, force_win32=True) if (hp is not None and win) else resolved
                if key in installed:
                    return True
            except _PATH_ERRORS:
                return True
    return False


_GLOB_LEFT = "*?["        # a pattern the guard could not expand (no match yet, unknown cwd)
_PY_VALUE_OPTS = frozenset({"-W", "-X", "--check-hash-based-pycs"})
_SHELL_VALUE_OPTS = frozenset({"-o", "+o", "-O", "+O", "--rcfile", "--init-file"})


def _unknown_flags(argv: Sequence[str], unknown: Optional[Sequence[bool]]) -> List[bool]:
    """unknown[i]: the value of argv[i] can't be known. check_bash passes it from its expansion
    (Word.known); a caller with raw words (unknown=None) gets '$' or a backtick as unknown."""
    if unknown is None:
        return [any(c in expand(w) for c in "$`") for w in argv]
    return list(unknown) + [False] * (len(argv) - len(unknown))


def _program_positions(argv: Sequence[str]) -> List[int]:
    """Indices of words that may name the program or script that runs: the command word; after an
    interpreter or shell (python*, py, node, perl, ruby, sh/bash/zsh/...) its option words and its
    first operand, the script (a python -m value too; -c means inline code, no script); after xargs
    or parallel every later word."""
    pos = [0]
    i = 0
    while i < len(argv):
        base = _norm_cmd(argv[i])
        if base in _ARGS_FROM_INPUT:
            return pos + list(range(i + 1, len(argv)))
        python = bool(_PYTHON_RE.fullmatch(base)) or base == "py"
        if not (python or base.rstrip("0123456789.") in INTERPRETERS or base in SHELLS):
            i += 1
            continue
        j = i + 1
        if base == "py" and j < len(argv) and _PY_ANY_LAUNCHER_VER_RE.fullmatch(argv[j]):
            pos.append(j)
            j += 1
        while j < len(argv):
            w = argv[j]
            pos.append(j)
            if w == "--":
                j += 1
                if j < len(argv):
                    pos.append(j)
                break
            if len(w) > 1 and w[0] in "-+":
                if w.startswith("--"):
                    j += 2 if w in _PY_VALUE_OPTS | _SHELL_VALUE_OPTS else 1
                    continue
                letters = w[1:]
                if python:
                    handled_val = False
                    for li, ch in enumerate(letters):
                        if ch in ("W", "X"):
                            j += 1 if li + 1 < len(letters) else 2
                            handled_val = True
                            break
                        if ch == "c":
                            return pos
                        if ch == "m":
                            if li + 1 == len(letters) and j + 1 < len(argv):
                                pos.append(j + 1)
                            return pos
                    if not handled_val:
                        j += 1
                    continue
                if "c" in letters or ("e" in letters and base in ("node", "perl", "ruby")):
                    return pos   # inline code, not a script (checked for markers on its own)
                j += 2 if w in _SHELL_VALUE_OPTS else 1
                continue
            break   # the script operand (already recorded)
        if j < len(argv):
            pos.append(j)
        return sorted(set(pos))
    return pos


def _verdict_word(word: str) -> bool:
    """True if a known word may be (or contain) the record-verdict subcommand: it contains it
    (bash -c, inline code), is a prefix of it of length >= 3 (argparse may resolve abbreviated
    subcommands), or is a glob/zsh-extglob pattern that may match a file named record-verdict."""
    if _RECORD_VERDICT in word or (len(word) >= 3 and _RECORD_VERDICT.startswith(word)):
        return True
    if any(c in word for c in "*?[^#"):
        return fnmatch.fnmatchcase(_RECORD_VERDICT, re.sub(r"[\^#]", "*", word))
    return False


def may_invoke_ledger_cli(argv: List[str], cwd: Optional[str] = None,
                          unknown: Optional[Sequence[bool]] = None) -> bool:
    """BROAD, fail-closed: invokes_ledger_cli(), or a program or script word (_program_positions)
    the guard can't pin down: an unknown value (a variable, a substitution) or a glob pattern it
    could not expand. `python3 $X ...`, `python3 "$(ls ...)" ...` and `python3 led*.py ...` in a
    directory the guard can't list may all be the CLI."""
    if not argv:
        return False
    if invokes_ledger_cli(argv, cwd):
        return True
    flags = _unknown_flags(argv, unknown)
    return any(flags[i] or any(c in argv[i] for c in _GLOB_LEFT) for i in _program_positions(argv))


def may_record_verdict(argv: List[str], cwd: Optional[str] = None,
                       unknown: Optional[Sequence[bool]] = None) -> bool:
    """BROAD, fail-closed: True if argv may run `ledger-cli record-verdict`:
    - a CLI call (invokes_ledger_cli) with any word that may be the subcommand (_verdict_word) or
      whose value is unknown (a subcommand from a variable or a substitution), or whose arguments
      come from input (xargs);
    - a program or script word the guard can't pin down (may_invoke_ledger_cli) followed by such a
      word: `python3 $HOME/.claude/hooks/led*.py record-verdict`, `python3 $X "$Y"`;
    - an unknown word anywhere followed by a literal record-verdict word (`timeout 9 $X
      record-verdict`)."""
    if not argv:
        return False
    flags = _unknown_flags(argv, unknown)
    if invokes_ledger_cli(argv, cwd):
        if _norm_cmd(argv[0]) in _ARGS_FROM_INPUT:
            return True
        return any(flags[i] or _verdict_word(w) for i, w in enumerate(argv))
    programs = [i for i in _program_positions(argv)
                if flags[i] or any(c in argv[i] for c in _GLOB_LEFT)]
    if programs and (_norm_cmd(argv[0]) in _ARGS_FROM_INPUT or any(
            flags[j] or _verdict_word(argv[j]) for j in range(programs[0] + 1, len(argv)))):
        return True
    unknowns = [i for i, f in enumerate(flags) if f]
    return bool(unknowns) and any(_verdict_word(w) for w in argv[unknowns[0] + 1:])


def command_may_record_verdict(argvs: Sequence[Sequence[str]], cwd: Optional[str] = None,
                               unknowns: Optional[Sequence[Sequence[bool]]] = None,
                               texts: Sequence[str] = ()) -> bool:
    """BROAD, fail-closed, over a whole command line: may_record_verdict() for any simple command,
    or a possible CLI call anywhere in the line (or a CLI marker in a here-document body, which a
    shell or interpreter may read as code: `bash <<EOF`) together with a literal record-verdict word
    anywhere in it (`cp "$PLAN_ENGINE_CLI" v.py && python3 v.py record-verdict`)."""
    unk: List[Optional[Sequence[bool]]] = list(unknowns) if unknowns is not None else []
    unk += [None] * (len(argvs) - len(unk))
    if any(may_record_verdict(list(a), cwd, u) for a, u in zip(argvs, unk)):
        return True
    cli = any(may_invoke_ledger_cli(list(a), cwd, u) for a, u in zip(argvs, unk)) \
        or any(m in t for t in texts for m in _CLI_MARKERS)
    return cli and (any(_verdict_word(w) for a in argvs for w in a)
                    or any(_RECORD_VERDICT in t for t in texts))


_INPUT_REDIRECTS = frozenset({"<", "<<", "<<-", "<<<"})
_OUTPUT_REDIRECTS = frozenset({">", ">>", "&>", "&>>", ">|"})


SAFE_TICKET_PLUMBING = frozenset({
    "cd", "pwd", "true", "false", "echo", "printf", "cat", "head", "tail", "wc", "jq", "test", "[", "ls",
})
_CLI_SUBCOMMANDS = (
    "resolve-dir",
    "status",
    "detect-baseline",
    "init",
    "log-adr",
    "mark-criterion",
    "record-verdict",
    "transition-phase",
    "deactivate",
    "ack-reanchor",
    "link-task",
    "log-event",
    "run-checks",
    "restore-ledger",
    "hook",
)
_READONLY_TICKET_SUBS = frozenset({
    "resolve-dir", "status", "detect-baseline", "run-checks", "log-event", "ack-reanchor",
})
_EXCLUSIVE_TICKET_SUBS = frozenset({"init", "deactivate", "restore-ledger", "record-verdict"})
_SAFE_CLI_ARG_VARS = frozenset({"TMPDIR", "TEMP", "TMP", "HOME", "PWD"})
_MUTATING_CLI_SUBS = frozenset(_CLI_SUBCOMMANDS) - _READONLY_TICKET_SUBS


def _has_split_var(cmd: str) -> bool:
    """True if cmd has a `$NAME` (outside `'...'` / `$'...'`) split from following identifier chars
    by quote boundaries (`""`, `''`, `$""`, `$''`, `"`+`"`/`'`/`$`) or `\\<newline>`, e.g.
    `"$T""MPDIR"`, `"$T"''"MPDIR"`, `$T''MPDIR`, `$T""MPDIR`, `$T$''MPDIR`, or `$T\\\nMPDIR`."""
    i, n = 0, len(cmd)
    in_dq = False
    while i < n:
        c = cmd[i]
        if not in_dq:
            if c == "\\":
                i += 2
                continue
            if cmd.startswith("$'", i):
                dec = _ansi_c(cmd, i + 2)
                i = n if dec is None else dec[1]
                continue
            if c == "'":
                j = cmd.find("'", i + 1)
                i = n if j == -1 else j + 1
                continue
            if c == '"':
                in_dq = True
                i += 1
                continue
        else:
            if c == "\\":
                i += 2
                continue
            if c == '"':
                in_dq = False
                i += 1
                continue
        if c == "$":
            m = _NAME_RE.match(cmd, i + 1)
            if m and m.group(0) not in _SAFE_CLI_ARG_VARS:
                j = m.end()
                cur_dq = in_dq
                saw_split = False
                while j < n:
                    if cur_dq:
                        if cmd.startswith("\\\n", j):
                            j += 2
                            saw_split = True
                            continue
                        if cmd[j] == '"':
                            cur_dq = False
                            j += 1
                            saw_split = True
                            continue
                        break
                    if cmd.startswith("\\\n", j):
                        j += 2
                        saw_split = True
                        continue
                    if cmd.startswith(("''", '""'), j):
                        j += 2
                        saw_split = True
                        continue
                    if cmd.startswith(("$''", '$""'), j):
                        j += 3
                        saw_split = True
                        continue
                    if cmd[j] == '"':
                        cur_dq = True
                        j += 1
                        saw_split = True
                        continue
                    if cmd[j] == "'" and j + 1 < n:
                        k = cmd.find("'", j + 1)
                        if k != -1 and any(ch.isalnum() or ch == "_" for ch in cmd[j + 1:k]):
                            return True
                    break
                if saw_split and j < n and (cmd[j].isalnum() or cmd[j] == "_"):
                    return True
        i += 1
    return False


def _expand_cli_arg(token: str, cwd: str) -> str:
    val = expand(token)
    tmp = os.environ.get("TMPDIR") or "/tmp"
    temp_v = os.environ.get("TEMP") or tmp
    tmp_v = os.environ.get("TMP") or tmp
    for var, repl in (
        ("${PWD}", cwd), ("$PWD", cwd),
        ("${TMPDIR}", tmp), ("$TMPDIR", tmp),
        ("${TEMP}", temp_v), ("$TEMP", temp_v),
        ("${TMP}", tmp_v), ("$TMP", tmp_v),
    ):
        val = val.replace(var, repl)
    return val


def _token_mentions_verify_state(w: str, cwds: Sequence[str], state_dir: Optional[str]) -> bool:
    cands = [w]
    if "=" in w:
        cands.append(w.split("=", 1)[1])
    vdir_real = _canon(os.path.join(claude_dir(), "verify-state"))
    hp = harness_platform()
    win = _is_win()
    for raw in cands:
        if not raw:
            continue
        for c in cwds:
            for cand in (raw, _expand_cli_arg(raw, c)):
                norm = os.path.normpath(cand).replace("\\", "/")
                if ".claude/verify-state" in cand.lower() or ".claude/verify-state" in norm.lower():
                    return True
                if not any(ch in cand for ch in "$`*?[\n"):
                    cand_exp = hp.msys_to_win_path(cand, force_win32=True) if (hp is not None and win) else cand
                    try:
                        real = _canon(cand_exp if _is_abs(cand_exp) else os.path.join(c, cand_exp))
                    except _PATH_ERRORS:
                        return True
                    if under(real, vdir_real):
                        return True
                    if state_dir and ".claude/verify-state" in real.lower():
                        return True
    return False


def _expand_safe_vars_with_kinds(w: str, k: str, cwd: str) -> Tuple[str, str]:
    kinds = k or "u" * len(w)
    out_w: List[str] = []
    out_k: List[str] = []
    i, n = 0, len(w)
    tmp = os.environ.get("TMPDIR") or "/tmp"
    vals = {
        "HOME": home(),
        "PWD": cwd,
        "TMPDIR": tmp,
        "TEMP": os.environ.get("TEMP") or tmp,
        "TMP": os.environ.get("TMP") or tmp,
    }
    while i < n:
        c, q = w[i], kinds[i]
        if c == "$" and q in "udl":
            m = _NAME_RE.match(w, i + 1)
            mb = _BRACED_NAME_RE.match(w, i + 1) if (not m and i + 1 < n and w[i + 1] == "{") else None
            name = m.group(0) if m else (mb.group(1) if mb else None)
            end = m.end() if m else (mb.end() if mb else i + 1)
            if name in vals and set(kinds[i:end]) == {q}:
                rep = vals[name]
                out_w.append(rep)
                out_k.append(("s" if q in "dl" else "u") * len(rep))
                i = end
                continue
        out_w.append(c)
        out_k.append(q)
        i += 1
    return "".join(out_w), "".join(out_k)


def _has_disallowed_tilde(w: str, k: str) -> bool:
    """True if an unquoted leading `~` is anything other than `~` or `~/...` (`~+`, `~-`, `~user`)."""
    kinds = k or "u" * len(w)
    if not w.startswith("~") or kinds[:1] != "u":
        return False
    return w != "~" and not w.startswith("~/")


def _cli_token_has_disallowed_tilde(w: str, k: str) -> bool:
    if _has_disallowed_tilde(w, k):
        return True
    if "=" in w:
        eq = w.index("=")
        return _has_disallowed_tilde(w[eq + 1:], k[eq + 1:] if len(k) == len(w) else "")
    return False


def _glob_or_brace_candidates(w: str, k: str, cwd: str) -> Optional[List[str]]:
    ew, ek = _expand_safe_vars_with_kinds(w, k, cwd)
    if not unquoted_chars(ew, ek, GLOB_META + EXTGLOB_META + "{}"):
        return [ew]
    try:
        alts = brace_expand(ew, ek or "u" * len(ew))
    except BraceLimit:
        return None
    out: List[str] = []
    for aw, ak in alts:
        if _has_disallowed_tilde(aw, ak):
            return None
        prefixes: List[Tuple[str, str]] = []
        if unquoted_chars(aw, ak, GLOB_META + EXTGLOB_META):
            for idx, ch in enumerate(aw):
                if ch == "/" and idx > 0 and unquoted_chars(aw[:idx], ak[:idx], GLOB_META + EXTGLOB_META):
                    prefixes.append((aw[:idx], ak[:idx]))
        prefixes.append((aw, ak))
        for pw, pk in prefixes:
            expanded = shell_words(pw, pk, cwd)
            if expanded is None:
                return None
            out.extend(expanded)
    return out


def _plumbing_arg_hits_protected(w: str, k: str, cwds: Sequence[str], state_dir: Optional[str]) -> bool:
    if _has_disallowed_tilde(w, k):
        return True
    if _token_mentions_verify_state(w, cwds, state_dir):
        return True
    if any(_mentions_protected(w, c, state_dir) for c in cwds):
        return True
    if unquoted_chars(w, k, GLOB_META + EXTGLOB_META + "{}"):
        for c in cwds:
            cands = _glob_or_brace_candidates(w, k, c)
            if cands is None:
                return True
            for cand in cands:
                if (
                    _has_disallowed_tilde(cand, "u" * len(cand))
                    or _token_mentions_verify_state(cand, cwds, state_dir)
                    or _mentions_protected(cand, c, state_dir)
                ):
                    return True
    return False


def _cli_glob_hits_verify_state(w: str, k: str, cwds: Sequence[str], state_dir: Optional[str]) -> bool:
    parts: List[Tuple[str, str]] = [(w, k)]
    if "=" in w:
        eq_idx = w.index("=")
        parts.append((w[eq_idx + 1:], k[eq_idx + 1:] if len(k) == len(w) else ""))
    for pw, pk in parts:
        if not pw or not unquoted_chars(pw, pk, GLOB_META + EXTGLOB_META + "{}"):
            continue
        for c in cwds:
            cands = _glob_or_brace_candidates(pw, pk, c)
            if cands is None:
                return True
            for cand in cands:
                if _has_disallowed_tilde(cand, "u" * len(cand)) or _token_mentions_verify_state(
                    cand, cwds, state_dir
                ):
                    return True
    return False


def _has_unsafe_cli_var(w: str, k: str) -> bool:
    """True if CLI argument `w` (quoting kinds `k`) contains `.claude/verify-state` or any
    shell expansion (`$`, backtick in `udl` quoting) other than simple `_SAFE_CLI_ARG_VARS`
    references (`$TMPDIR`, `${TMPDIR}`, `$HOME`, `${HOME}`, `$PWD`, `${PWD}`)."""
    if ".claude/verify-state" in w.lower():
        return True
    kinds = k or "u" * len(w)
    i = 0
    n = len(w)
    while i < n:
        c, q = w[i], kinds[i]
        if q not in "udl":
            i += 1
            continue
        if c == "`":
            return True
        if c == "$":
            if i + 1 >= n:
                return True
            m = _NAME_RE.match(w, i + 1)
            if m:
                name, end = m.group(0), m.end()
            elif w[i + 1] == "{":
                mb = _BRACED_NAME_RE.match(w, i + 1)
                if not mb:
                    return True
                name, end = mb.group(1), mb.end()
            else:
                return True
            if name not in _SAFE_CLI_ARG_VARS:
                return True
            if set(kinds[i:end]) != {q}:
                return True
            if end < n and w[end] == "[":
                return True
            i = end
            continue
        i += 1
    return False


def _canonical_cli_subcmd(sub: Optional[str]) -> Optional[str]:
    if not sub:
        return None
    if sub in _CLI_SUBCOMMANDS:
        return sub
    matches = [name for name in _CLI_SUBCOMMANDS if name.startswith(sub)]
    return matches[0] if len(matches) == 1 else None


def _parse_transition_args(argv: Sequence[str]) -> Tuple[Optional[str], Optional[str]]:
    """Return (phase_id, target_status) from a sanctioned transition-phase argv."""
    idx = (_sanctioned_script_offset(argv) + 1) if argv else 0
    # Skip --cwd before subcommand and the subcommand word itself.
    while idx < len(argv):
        tok = argv[idx]
        if not tok.startswith("-"):
            idx += 1
            break
        name, eq, _ = tok.partition("=")
        if len(name) >= 3 and "--cwd".startswith(name):
            idx += 1 if eq else 2
            continue
        idx += 1
    phase_id: Optional[str] = None
    target_status: Optional[str] = None
    saw_unknown_flag = False
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--":
            saw_unknown_flag = True
            break
        if not tok.startswith("-"):
            if phase_id is None:
                phase_id = tok
            idx += 1
            continue
        name, eq, val = tok.partition("=")
        if len(name) >= 3 and "--status".startswith(name):
            if eq:
                target_status = val
                idx += 1
            elif idx + 1 < len(argv):
                target_status = argv[idx + 1]
                idx += 2
            else:
                target_status = "completed"  # fail closed if ambiguous trailing flag
                idx += 1
            continue
        if (len(name) >= 3 and "--cwd".startswith(name)) or (len(name) >= 3 and "--reason".startswith(name)):
            idx += 1 if eq else 2
            continue
        if name in ("-h", "--help"):
            idx += 1
            continue
        if name == "--allow-in-scope-dirty" and not eq:
            idx += 1
            continue
        saw_unknown_flag = True
        idx += 1
    if saw_unknown_flag or (isinstance(target_status, str) and target_status.startswith("comp")):
        target_status = "completed"
    return phase_id, target_status


def _parse_deactivate_args(argv: Sequence[str]) -> Optional[Dict[str, Any]]:
    """Return parsed flags from a sanctioned deactivate argv, or None on invalid/ambiguous flags."""
    if not argv:
        return None
    idx = _sanctioned_script_offset(argv) + 1
    subcmd: Optional[str] = None
    while idx < len(argv):
        tok = argv[idx]
        if not tok.startswith("-"):
            subcmd = tok
            idx += 1
            break
        name, eq, _ = tok.partition("=")
        if name == "--cwd":
            if eq:
                idx += 1
            elif idx + 1 < len(argv) and not argv[idx + 1].startswith("--"):
                idx += 2
            else:
                return None
            continue
        return None
    if _canonical_cli_subcmd(subcmd) != "deactivate":
        return None
    abandon = False
    reason: Optional[str] = None
    prompt: Optional[str] = None
    adr: Optional[str] = None
    while idx < len(argv):
        tok = argv[idx]
        if tok == "--" or not tok.startswith("-"):
            return None
        name, eq, val = tok.partition("=")
        if name == "--abandon":
            if eq:
                return None
            abandon = True
            idx += 1
            continue
        if name in ("--reason", "--prompt", "--adr", "--cwd"):
            if eq:
                flag_val = val
                idx += 1
            elif idx + 1 < len(argv) and not argv[idx + 1].startswith("--"):
                flag_val = argv[idx + 1]
                idx += 2
            else:
                return None
            if name == "--reason":
                reason = flag_val
            elif name == "--prompt":
                prompt = flag_val
            elif name == "--adr":
                adr = flag_val
            continue
        return None
    return {"abandon": abandon, "reason": reason, "prompt": prompt, "adr": adr}


def _collect_ticket_cli_calls(
    cmd: str,
    cwd: str,
    state_dir: Optional[str],
    agent_type: str = "",
) -> Optional[List[List[Tuple[str, List[str]]]]]:
    """Lex `cmd` under both comment modes and collect sanctioned CLI calls per mode.

    Rejects substitutions, subshells, assignments/wrappers, non-/dev/null output redirects,
    non-plumbing commands, and unsafe variables. Returns `[calls_true, calls_false]` or None.
    """
    if not isinstance(cmd, str) or not cmd.strip() or "\0" in cmd:
        return None
    if any(m in cmd for m in ("$(", "`", "<(", ">(")):
        try:
            _t, inners = substitutions(cmd, 0, lenient=True)
        except ValueError:
            return None
        if inners:
            return None

    per_mode_calls: List[List[Tuple[str, List[str]]]] = []
    for comments in (True, False):
        lexed = lex(cmd, comments=comments)
        if lexed is None or lexed.ansi_ambiguous:
            return None
        if _has_split_var(lexed.exec_text):
            return None
        if any(not quoted and ("$" in body or "`" in body) for _d, quoted, body in lexed.heredocs):
            return None
        if any(t.punct and t.value in ("(", ")", "&") for t in lexed.toks):
            return None
        segs = segments(lexed.toks)
        if not segs:
            return None

        cur_cwds: List[str] = [cwd]
        cli_calls: List[Tuple[str, List[str]]] = []
        for seg in segs:
            if seg.assignments or seg.wrappers or not seg.argv:
                return None
            for (op, target), k in zip(seg.redirects, seg.redirect_kinds):
                if not target or any(c in "$`" and q in "udl" for c, q in zip(target, k)):
                    return None
                if op in _INPUT_REDIRECTS:
                    if _plumbing_arg_hits_protected(target, k, cur_cwds, state_dir):
                        return None
                    continue
                if op in (">&", "<&") and (target.isdigit() or target == "-"):
                    continue
                if op in _OUTPUT_REDIRECTS and target == "/dev/null":
                    continue
                return None

            kind = sanctioned(seg.argv)
            if kind is not None:
                script = _sanctioned_script_offset(seg.argv)
                py_env_ok = _is_plan_engine_py_ref(seg.argv[0])
                for i, (w, k) in enumerate(zip(seg.argv, seg.argv_kinds)):
                    allow_py_ref = i == 0 and py_env_ok
                    if i != script and not allow_py_ref and _has_unsafe_cli_var(w, k):
                        return None
                    if i != script and _cli_token_has_disallowed_tilde(w, k):
                        return None
                    if _token_mentions_verify_state(w, cur_cwds, state_dir):
                        return None
                    if i != script and not allow_py_ref and _cli_glob_hits_verify_state(w, k, cur_cwds, state_dir):
                        return None
                if kind[0] == "cli":
                    sub = _canonical_cli_subcmd(kind[1])
                    if sub is None or sub == "hook":
                        return None
                    if sub == "record-verdict" and not _matches_agent_type(agent_type, "phase-verifier"):
                        return None
                    cli_calls.append((sub, seg.argv))
                else:
                    cli_calls.append(("ack-reanchor", seg.argv))
                continue

            cmd_word = seg.argv[0]
            cmd_kind = seg.argv_kinds[0] if seg.argv_kinds else ""
            if any(c in "$`" and q in "udl" for c, q in zip(cmd_word, cmd_kind)):
                return None
            if "/" in cmd_word or cmd_word not in SAFE_TICKET_PLUMBING:
                return None
            if cmd_word == "cd":
                if len(seg.argv) > 2:
                    return None
                if len(seg.argv) == 1:
                    h_dir = _canon(home())
                    if h_dir not in cur_cwds:
                        cur_cwds.append(h_dir)
                elif len(seg.argv) == 2:
                    arg = seg.argv[1]
                    arg_k = seg.argv_kinds[1] if len(seg.argv_kinds) > 1 else "u" * len(arg)
                    if arg.startswith(("-", "+")) or "[" in arg or _has_unsafe_cli_var(arg, arg_k):
                        return None
                    if _plumbing_arg_hits_protected(arg, arg_k, cur_cwds, state_dir):
                        return None
                    if unquoted_chars(arg, arg_k, GLOB_META + EXTGLOB_META + "{}"):
                        return None
                    for c in list(cur_cwds):
                        exp_cd = _expand_cli_arg(arg, c)
                        if any(ch in exp_cd for ch in "$`*?[{}\n"):
                            return None
                        hp = harness_platform()
                        if hp is not None and _is_win():
                            exp_cd = hp.msys_to_win_path(exp_cd, force_win32=True)
                        cand_c = _canon(exp_cd if _is_abs(exp_cd) else os.path.join(c, exp_cd))
                        if cand_c not in cur_cwds:
                            cur_cwds.append(cand_c)
            else:
                if cmd_word == "printf":
                    p_argv = (
                        [cmd_word, *seg.argv[2:]]
                        if len(seg.argv) >= 2 and seg.argv[1] == "--"
                        else seg.argv
                    )
                    if _printf_policy(p_argv) is not None:
                        return None
                elif cmd_word in ("test", "["):
                    if _test_policy(seg.argv) is not None:
                        return None
                for w, k in zip(seg.argv[1:], seg.argv_kinds[1:]):
                    if any(c in "$`" and q in "udl" for c, q in zip(w, k)):
                        return None
                    if _plumbing_arg_hits_protected(w, k, cur_cwds, state_dir):
                        return None

        if not cli_calls:
            return None
        per_mode_calls.append(cli_calls)
    return per_mode_calls


def extract_deactivate_args(cmd: str, cwd: str, state_dir: Optional[str]) -> Optional[Dict[str, Any]]:
    """Return parsed flags from a sole sanctioned `deactivate` call in `cmd`, or None if invalid."""
    per_mode = _collect_ticket_cli_calls(cmd, cwd, state_dir)
    if per_mode is None:
        return None
    readings: List[Dict[str, Any]] = []
    for cli_calls in per_mode:
        if len(cli_calls) != 1 or cli_calls[0][0] != "deactivate":
            return None
        parsed = _parse_deactivate_args(cli_calls[0][1])
        if parsed is None:
            return None
        readings.append(parsed)
    if readings[0] != readings[1]:
        return None
    return readings[0]


def ledger_cli_ticket_info(
    cmd: str,
    cwd: str,
    state_dir: Optional[str],
    agent_type: str = "",
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """Return (subcmd, transition_target_status, transition_phase) if `cmd` is eligible for a host HMAC ticket.

    Only approves commands containing at least one sanctioned ledger-cli.py / ack-reanchor.sh call
    and at most harmless plumbing commands (cd/pwd/echo/printf/cat/head/tail/wc/jq/test/[/ls).
    Rejects substitutions, subshells, assignments/wrappers, non-/dev/null output redirects,
    mixed mutating+restore/init/deactivate commands, and arbitrary scripts or interpreters.
    """
    per_mode = _collect_ticket_cli_calls(cmd, cwd, state_dir, agent_type)
    if per_mode is None:
        return None, None, None

    readings: List[Tuple[str, Optional[str], Optional[str]]] = []
    for cli_calls in per_mode:
        if any(s in _EXCLUSIVE_TICKET_SUBS for s, _ in cli_calls) and len(cli_calls) > 1:
            # Do not combine lifecycle/verdict operations with other CLI calls.
            return None, None, None
        mutating = [(s, argv) for s, argv in cli_calls if s not in _READONLY_TICKET_SUBS]
        transitions = [_parse_transition_args(argv) for s, argv in mutating if s == "transition-phase"]
        if any(st == "completed" for _ph, st in transitions):
            if len(mutating) > 1:
                return None, None, None
            t_phase, t_status = transitions[0]
            readings.append(("transition-phase", t_status, t_phase))
        elif len(mutating) == 1:
            chosen_sub, _chosen_argv = mutating[0]
            t_phase, t_status = transitions[0] if transitions else (None, None)
            readings.append((chosen_sub, t_status, t_phase))
        elif len(mutating) > 1:
            t_phase, t_status = transitions[-1] if transitions else (None, None)
            readings.append(("chained", t_status, t_phase))
        else:
            chosen_sub, _chosen_argv = cli_calls[-1]
            readings.append((chosen_sub, None, None))

    if readings[0] != readings[1]:
        return None, None, None
    return readings[0]


def ledger_cli_ticket_subcmd(
    cmd: str,
    cwd: str,
    state_dir: Optional[str],
    agent_type: str = "",
) -> Optional[str]:
    sub, _target, _phase = ledger_cli_ticket_info(cmd, cwd, state_dir, agent_type)
    return sub


_SIMPLE_LAUNCHERS = {
    "stdbuf": "ioe",
    "ionice": "cnpPu",
    "taskset": "c",
    "setsid": "",
    "caffeinate": "tw",
    "watch": "nd",
    "strace": "eops",
    "ltrace": "eops",
}
_SIMPLE_LAUNCHER_LONG_VALS = frozenset({
    "--input", "--output", "--error", "--class", "--classdata", "--interval",
})


def _skip_cli_launcher_opts(
    out_a: List[str],
    out_u: List[bool],
    short_val_opts: str,
    long_val_opts: FrozenSet[str],
) -> None:
    while out_a and not out_u[0]:
        v = out_a[0]
        if v == "--":
            out_a.pop(0)
            out_u.pop(0)
            return
        if not v.startswith("-") or v == "-":
            return
        if v.startswith("--"):
            pop_cnt = 2 if ("=" not in v and v in long_val_opts and len(out_a) > 1) else 1
        else:
            takes_next = False
            for c_idx, ch in enumerate(v[1:]):
                if ch in short_val_opts:
                    if c_idx == len(v) - 2:
                        takes_next = True
                    break
            pop_cnt = 2 if (takes_next and len(out_a) > 1) else 1
        for _ in range(pop_cnt):
            out_a.pop(0)
            out_u.pop(0)


def _strip_cli_wrappers(argv: Sequence[str], unk: Sequence[bool]) -> Tuple[List[str], List[bool]]:
    out_a = list(argv)
    out_u = list(unk)
    while out_a and not out_u[0]:
        base = _norm_cmd(out_a[0])
        if base in WRAPPERS:
            out_a.pop(0)
            out_u.pop(0)
            while out_a and not out_u[0]:
                w = out_a[0]
                if w == "--":
                    out_a.pop(0)
                    out_u.pop(0)
                    break
                if w in ("-u", "-C", "-n", "-g", "-p"):
                    out_a.pop(0)
                    out_u.pop(0)
                    if out_a:
                        out_a.pop(0)
                        out_u.pop(0)
                    continue
                if w.startswith("-") or "=" in w:
                    out_a.pop(0)
                    out_u.pop(0)
                    continue
                break
            continue
        if base in ("timeout", "gtimeout"):
            out_a.pop(0)
            out_u.pop(0)
            _skip_cli_launcher_opts(out_a, out_u, "ks", frozenset({"--kill-after", "--signal"}))
            if out_a and not out_u[0] and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", out_a[0]):
                out_a.pop(0)
                out_u.pop(0)
            continue
        if base in _SIMPLE_LAUNCHERS:
            out_a.pop(0)
            out_u.pop(0)
            _skip_cli_launcher_opts(out_a, out_u, _SIMPLE_LAUNCHERS[base], _SIMPLE_LAUNCHER_LONG_VALS)
            continue
        break
    return out_a, out_u


def _cli_args_may_mutate(
    rest: Sequence[str], rest_unk: Sequence[bool], *, from_input: bool = False
) -> bool:
    i = 0
    while i < len(rest):
        if rest_unk[i]:
            return True
        t = rest[i]
        if t == "--":
            i += 1
            continue
        if not t.startswith("-"):
            canon = _canonical_cli_subcmd(t)
            if canon is not None:
                return canon not in _READONLY_TICKET_SUBS
            return any(m.startswith(t) for m in _MUTATING_CLI_SUBS)
        name, eq, _v = t.partition("=")
        if len(name) >= 3 and "--cwd".startswith(name):
            i += 1 if eq else 2
            continue
        if name in ("-h", "--help"):
            return False
        return False
    return from_input


def _is_cli_target_word(w: str, cwds: Sequence[Optional[str]]) -> bool:
    if not w or "\0" in w:
        return False
    if _is_installed(w, "ledger-cli.py") or _norm_cmd(w) == "ledger-cli.py":
        return True
    installed = _installed_paths("ledger-cli.py")
    for c in cwds:
        if c is None:
            continue
        try:
            if resolve(w, c) in installed:
                return True
        except _PATH_ERRORS:
            return True
    return False


def _candidate_argvs(
    seg: Segment, env: Env, cwds: Sequence[Optional[str]]
) -> List[Tuple[List[str], List[bool]]]:
    words = seg.wrappers + seg.argv
    kinds = (seg.wrapper_kinds or [""] * len(seg.wrappers)) + (seg.argv_kinds or [""] * len(seg.argv))
    per_word: List[List[Tuple[List[str], List[bool]]]] = []
    for w, k in zip(words, kinds):
        wk = k or "u" * len(w)
        if SUBST_WORD in w:
            per_word.append([([w.replace(SUBST_WORD, "$(...)")], [True])])
            continue
        exp = _param_expand(w, wk, env, cwds)
        if exp is None:
            per_word.append([([w], [True])])
            continue
        opts: List[Tuple[List[str], List[bool]]] = []
        non_empty = [(v, vk) for v, vk in exp if v != ""]
        items = non_empty if non_empty else exp[:1]
        for v, vk in items:
            if not v:
                if set(wk) - {"u"}:
                    opts.append(([""], [False]))
                continue
            if any(ch in " \t\n" and vkc == "x" for ch, vkc in zip(v, vk)):
                parts = v.split()
                if parts:
                    opts.append((parts, [False] * len(parts)))
            opts.append(([v], [False]))
        if not opts:
            opts.append(([], []))
        dedup: List[Tuple[List[str], List[bool]]] = []
        seen: Set[Tuple[Tuple[str, ...], Tuple[bool, ...]]] = set()
        for vs, us in opts:
            key = (tuple(vs), tuple(us))
            if key not in seen:
                seen.add(key)
                dedup.append((vs, us))
        per_word.append(dedup)
    if not per_word:
        return []
    combos: List[Tuple[List[str], List[bool]]] = [([], [])]
    for opts in per_word:
        nxt: List[Tuple[List[str], List[bool]]] = []
        for a_vs, a_us in combos:
            for o_vs, o_us in opts:
                nxt.append((a_vs + o_vs, a_us + o_us))
                if len(nxt) >= 64:
                    break
            if len(nxt) >= 64:
                break
        combos = nxt
    return combos


def _text_has_cli_marker(text: str) -> bool:
    return any(m in text for m in _CLI_MARKERS)


def _is_direct_readonly_sanctioned_cli(argv: Sequence[str], unk: Sequence[bool]) -> bool:
    if len(argv) >= 1 and unk[0]:
        return False
    if len(argv) >= 2 and unk[1]:
        return False
    kind = sanctioned(list(argv))
    if kind is None:
        return False
    if kind[0] == "ack":
        return True
    script = _sanctioned_script_offset(argv)
    if any(unk[j] for j in range(min(len(argv), script + 1))):
        return False
    return not _cli_args_may_mutate(argv[script + 1:], unk[script + 1:], from_input=False)


def _scan_shell_c(
    shell_name: str,
    tokens: Sequence[str],
    is_unk: Sequence[bool],
    start: int,
    *,
    stop_on_unk: bool,
) -> Tuple[int, bool, bool]:
    """Scan POSIX/bash/zsh/ksh options after a shell command; return (operand_idx, saw_c, saw_unk)."""
    j = start
    saw_c = False
    saw_unk = False
    n = len(tokens)
    while j < n:
        if is_unk[j]:
            saw_unk = True
            if stop_on_unk:
                break
            j += 1
            continue
        x = tokens[j]
        if x in ("--rcfile", "--init-file"):
            j += 2
            continue
        if x in ("--", "-"):
            j += 1
            break
        if x == "+":
            j += 1
            continue
        if x.startswith("--"):
            j += 1
            continue
        if len(x) > 1 and x[0] in "-+":
            extra = 0
            if shell_name in ("zsh", "ksh", "mksh"):
                for ci, ch in enumerate(x[1:]):
                    if ch == "c":
                        saw_c = True
                    elif ch == "o":
                        if ci == len(x) - 2:
                            extra += 1
                        else:
                            break
            else:
                for ch in x[1:]:
                    if ch == "c":
                        saw_c = True
                    elif ch in ("o", "O"):
                        extra += 1
            j += 1 + extra
            continue
        break
    return j, saw_c, saw_unk


def _argv_invokes_mutating_cli(
    argv: List[str],
    unk: List[bool],
    cwds: List[Optional[str]],
    state_dir: Optional[str],
    depth: int,
    has_cli_marker: bool = False,
) -> bool:
    argv, unk = _strip_cli_wrappers(argv, unk)
    if not argv:
        return False
    if _is_direct_readonly_sanctioned_cli(argv, unk):
        return False
    base = _norm_cmd(argv[0]) if not unk[0] else ""
    pos = _program_positions(argv)
    if base not in DATA_ONLY_CMDS and has_cli_marker and any(
        not unk[i] and _norm_cmd(w) in _ARGS_FROM_INPUT for i, w in enumerate(argv)
    ):
        return True
    if base not in DATA_ONLY_CMDS:
        for i in range(len(argv)):
            if unk[i]:
                continue
            name = _norm_cmd(argv[i])
            if name == "eval":
                if all(not u for u in unk[i + 1:]):
                    code = " ".join(argv[i + 1:])
                    if depth >= CHECK_BASH_MAX_DEPTH:
                        if has_cli_marker or _text_has_cli_marker(code):
                            return True
                    elif _mentions_mutating_cli_text(
                        code, cwds, state_dir, depth + 1, has_cli_marker
                    ):
                        return True
                elif has_cli_marker:
                    return True
                continue
            if name in SHELLS:
                j, saw_c, saw_unk = _scan_shell_c(name, argv, unk, i + 1, stop_on_unk=False)
                c_code = argv[j] if saw_c and j < len(argv) and not unk[j] else None
                c_unk = saw_c and j < len(argv) and unk[j]
                if saw_c:
                    if c_unk or c_code is None:
                        if has_cli_marker:
                            return True
                    elif depth >= CHECK_BASH_MAX_DEPTH:
                        if has_cli_marker or _text_has_cli_marker(c_code):
                            return True
                    elif _mentions_mutating_cli_text(
                        c_code, cwds, state_dir, depth + 1, has_cli_marker
                    ):
                        return True
                if saw_unk and has_cli_marker:
                    return True
                continue
            is_py = _PYTHON_RE.fullmatch(name) is not None or name == "py"
            base_no_ver = name.rstrip("0123456789.")
            if is_py:
                j = i + 1
                if name == "py" and j < len(argv) and not unk[j] and _PY_ANY_LAUNCHER_VER_RE.fullmatch(argv[j]):
                    j += 1
                saw_unk = False
                first_unk: Optional[int] = None
                saw_c_or_m = False
                while j < len(argv):
                    if unk[j]:
                        saw_unk = True
                        if first_unk is None:
                            first_unk = j
                        j += 1
                        continue
                    x = argv[j]
                    if x == "--":
                        j += 1
                        break
                    if not x.startswith("-"):
                        break
                    if x.startswith("--"):
                        j += 2 if x in _PY_VALUE_OPTS else 1
                        continue
                    found_cm = False
                    step = 1
                    for li, ch in enumerate(x[1:]):
                        if ch in ("W", "X"):
                            step = 1 if li + 1 < len(x[1:]) else 2
                            break
                        if ch == "m":
                            saw_c_or_m = True
                            after_m = x[2 + li:]
                            if after_m:
                                if after_m in ("plan_engine", "plan_engine.cli") and _cli_args_may_mutate(
                                    argv[j + 1:], unk[j + 1:], from_input=False
                                ):
                                    return True
                            elif j + 1 < len(argv):
                                if unk[j + 1] and has_cli_marker:
                                    return True
                                if argv[j + 1] in ("plan_engine", "plan_engine.cli") and _cli_args_may_mutate(
                                    argv[j + 2:], unk[j + 2:], from_input=False
                                ):
                                    return True
                            found_cm = True
                            break
                        if ch == "c":
                            saw_c_or_m = True
                            inline = x[2 + li:]
                            code_str = (
                                inline
                                if inline
                                else (argv[j + 1] if j + 1 < len(argv) and not unk[j + 1] else None)
                            )
                            if code_str is None and j + 1 < len(argv) and unk[j + 1] and has_cli_marker:
                                return True
                            if code_str is not None and _text_has_cli_marker(code_str):
                                return True
                            if any(
                                (unk[m] and has_cli_marker)
                                or (not unk[m] and _text_has_cli_marker(argv[m]))
                                for m in range(j + 1, len(argv))
                            ):
                                return True
                            found_cm = True
                            break
                    if found_cm:
                        break
                    j += step
                if saw_unk and not saw_c_or_m and has_cli_marker and first_unk is not None:
                    rest_a = argv[first_unk + 1:]
                    rest_u = unk[first_unk + 1:]
                    if not rest_a:
                        return True
                    for k in range(first_unk + 1, len(argv)):
                        if unk[k]:
                            if k == first_unk + 1 and _cli_args_may_mutate(argv[k + 1:], unk[k + 1:]):
                                return True
                            continue
                        if _is_cli_target_word(argv[k], cwds):
                            if _cli_args_may_mutate(argv[k + 1:], unk[k + 1:]):
                                return True
                        elif _text_has_cli_marker(argv[k]):
                            return True
                    if _cli_args_may_mutate(rest_a, rest_u, from_input=False):
                        return True
                continue
            if base_no_ver in INTERPRETERS:
                has_inline_flag = False
                saw_unk = False
                k = i + 1
                while k < len(argv):
                    if unk[k]:
                        saw_unk = True
                        k += 1
                        continue
                    xk = argv[k]
                    if (
                        xk in ("--eval", "--print")
                        or xk.startswith(("--eval=", "--print="))
                        or (
                            xk.startswith("-")
                            and not xk.startswith("--")
                            and any(f in xk[1:] for f in ("e", "E", "p"))
                        )
                    ):
                        has_inline_flag = True
                        break
                    if xk == "--" or not xk.startswith("-"):
                        if not saw_unk and k == i + 1:
                            break
                        k += 1
                        continue
                    k += 1
                if saw_unk and has_cli_marker:
                    return True
                if has_inline_flag and any(
                    (unk[m] and has_cli_marker) or (not unk[m] and _text_has_cli_marker(argv[m]))
                    for m in range(i + 1, len(argv))
                ):
                    return True

    for idx in pos:
        if unk[idx]:
            continue
        w = argv[idx]
        has_py = any(
            not unk[j] and (_PYTHON_RE.fullmatch(_norm_cmd(argv[j])) is not None or _norm_cmd(argv[j]) == "py")
            for j in range(idx)
        )
        m_mod: Optional[str] = None
        if has_py and w.startswith("-") and not w.startswith("--") and "m" in w[1:]:
            _before, _sep, after_m = w[1:].partition("m")
            if after_m in ("plan_engine", "plan_engine.cli"):
                m_mod = after_m
        is_mod = (
            has_py
            and idx >= 2
            and not unk[idx - 1]
            and argv[idx - 1].startswith("-")
            and not argv[idx - 1].startswith("--")
            and argv[idx - 1].endswith("m")
            and w in ("plan_engine", "plan_engine.cli")
        ) or (m_mod is not None)
        if is_mod or _is_cli_target_word(w, cwds):
            if _cli_args_may_mutate(argv[idx + 1:], unk[idx + 1:], from_input=False):
                return True
    return False


def _mentions_mutating_cli_text(
    cmd: str,
    cwds: List[Optional[str]],
    state_dir: Optional[str],
    depth: int,
    parent_has_marker: bool = False,
) -> bool:
    if not isinstance(cmd, str) or not cmd.strip() or "\0" in cmd:
        return False
    has_cli_marker = parent_has_marker or _text_has_cli_marker(cmd)
    text = cmd
    if any(m in cmd for m in ("$(", "`", "<(", ">(")):
        try:
            text, inners = substitutions(cmd, 0, lenient=True)
        except ValueError:
            text, inners = cmd, []
        if depth < CHECK_BASH_MAX_NESTING:
            body_cwds = cwds
            lx = lex(text)
            if lx is not None:
                segs = segments(lx.toks)
                for seg in segs:
                    _strip_keywords(seg)
                body_cwds = _cd_candidates(segs, cwds, _shell_env(segs, cwds))
            for body in inners:
                if _mentions_mutating_cli_text(body, body_cwds, state_dir, depth + 1, has_cli_marker):
                    return True
    for comments in (True, False):
        lexed = lex(text, comments=comments)
        if lexed is None:
            continue
        segs = segments(lexed.toks)
        for seg in segs:
            _strip_keywords(seg)
        env = _shell_env(segs, cwds)
        seg_cwds = _cd_candidates(segs, cwds, env)
        env = _shell_env(segs, seg_cwds)
        for seg in segs:
            if not seg.argv:
                continue
            for argv, unk in _candidate_argvs(seg, env, seg_cwds):
                if _argv_invokes_mutating_cli(
                    argv, unk, seg_cwds, state_dir, depth, has_cli_marker=has_cli_marker
                ):
                    return True
                stripped, stripped_unk = _strip_cli_wrappers(argv, unk)
                if not stripped or _is_direct_readonly_sanctioned_cli(stripped, stripped_unk):
                    continue
                if not stripped_unk[0] and _norm_cmd(stripped[0]) in DATA_ONLY_CMDS:
                    continue
                argv_non_unk = [w for w, u in zip(argv, unk) if not u]
                tok_bases = [_norm_cmd(w) for w in argv_non_unk]
                is_sh = any(tb in SHELLS for tb in tok_bases)
                is_interp = any(
                    tb not in SHELLS
                    and (
                        _PYTHON_RE.fullmatch(tb) is not None
                        or tb == "py"
                        or tb.rstrip("0123456789.") in INTERPRETERS
                    )
                    for tb in tok_bases
                ) or (is_sh and any(_INTERP_WORD_RE.search(w) is not None for w in argv_non_unk))
                if not (is_sh or is_interp):
                    continue
                if lexed.heredocs:
                    if depth >= CHECK_BASH_MAX_DEPTH:
                        if has_cli_marker or any(_text_has_cli_marker(b) for _d, _q, b in lexed.heredocs):
                            return True
                    else:
                        for _d, _q, body in lexed.heredocs:
                            if is_interp and _text_has_cli_marker(body):
                                return True
                            if is_sh and _mentions_mutating_cli_text(
                                body, seg_cwds, state_dir, depth + 1, has_cli_marker
                            ):
                                return True
                for (op, target), rk in zip(seg.redirects, seg.redirect_kinds):
                    if op != "<<<":
                        continue
                    if SUBST_WORD in target:
                        if has_cli_marker:
                            return True
                        continue
                    exp = _param_expand(target, rk or "u" * len(target), env, seg_cwds)
                    if exp is None:
                        if has_cli_marker:
                            return True
                        continue
                    for tv, _tk in exp:
                        if is_interp and _text_has_cli_marker(tv):
                            return True
                        if is_sh:
                            if depth >= CHECK_BASH_MAX_DEPTH:
                                if has_cli_marker or _text_has_cli_marker(tv):
                                    return True
                            elif _mentions_mutating_cli_text(
                                tv, seg_cwds, state_dir, depth + 1, has_cli_marker
                            ):
                                return True
    return False


def mentions_mutating_ledger_cli(cmd: str, cwd: str, state_dir: Optional[str]) -> bool:
    """True if `cmd` invokes `ledger-cli.py` (or `plan_engine`) with a subcommand outside
    `_READONLY_TICKET_SUBS` (including via shell variable aliases or mixed compound commands)."""
    return _mentions_mutating_cli_text(cmd, [_canon(cwd)], state_dir, 0)


def sanctioned_command(cmd: str, agent_type: str = "") -> bool:
    """STRICT, for hooks.py's fail-closed path on an internal guard error: True only if EVERY simple
    command of cmd, in both '#' readings, is a sanctioned() ledger-cli / ack-reanchor call, with no
    assignment or wrapper, no '$' or backtick outside the script path itself (which sanctioned()
    resolves), no here-document body the shell expands that holds '$' or a backtick, and only
    redirections that read input, duplicate an fd or write /dev/null. record-verdict (or an unknown
    or abbreviated subcommand) counts only for the phase-verifier. Text that can't be lexed is never
    sanctioned. A substring such as '#ledger-cli.py' in a comment is not enough."""
    if not isinstance(cmd, str) or not cmd.strip() or "\0" in cmd:
        return False
    for comments in (True, False):
        lexed = lex(cmd, comments=comments)
        if lexed is None or lexed.ansi_ambiguous:
            return False
        if any(not quoted and ("$" in body or "`" in body) for _d, quoted, body in lexed.heredocs):
            return False
        if any(t.punct and t.value in ("(", ")") for t in lexed.toks):
            return False
        segs = segments(lexed.toks)
        if not segs:
            return False
        for seg in segs:
            if seg.assignments or seg.wrappers or not seg.argv:
                return False
            kind = sanctioned(seg.argv)
            if kind is None:
                return False
            if kind[0] == "cli" and not _matches_agent_type(agent_type, "phase-verifier"):
                sub = kind[1]
                if sub is None or _RECORD_VERDICT in sub or _RECORD_VERDICT.startswith(sub):
                    return False
            script = _sanctioned_script_offset(seg.argv)
            py_env_ok = _is_plan_engine_py_ref(seg.argv[0])
            for i, (w, k) in enumerate(zip(seg.argv, seg.argv_kinds)):
                if i != script and not (i == 0 and py_env_ok) and any(c in "$`" and q in "udl" for c, q in zip(w, k)):
                    return False
            for (op, target), k in zip(seg.redirects, seg.redirect_kinds):
                if not target or any(c in "$`" and q in "udl" for c, q in zip(target, k)):
                    return False
                if op in _INPUT_REDIRECTS:
                    continue
                if op in (">&", "<&") and (target.isdigit() or target == "-"):
                    continue
                if op in _OUTPUT_REDIRECTS and target == "/dev/null":
                    continue
                return False
    return True


GitSplit = Tuple[List[Tuple[str, Optional[str]]], Optional[str], List[str]]


def _git_global_arity(tok: str) -> Optional[int]:
    """Tokens a git global option token takes from the following argv (0 or 1), or None if git does
    not know the option (GIT_GLOBAL_OPTS)."""
    name, eq, _ = tok.partition("=")
    entry = GIT_GLOBAL_OPTS.get(name)
    if entry is None:
        return None
    arity = entry[0]
    if eq:
        return 0 if arity in ("value", "eq", "flag_or_eq") else None
    if arity in ("flag", "flag_or_eq"):
        return 0
    if arity in ("value", "sep"):
        return 1
    return None


def _git_split(argv: List[str], unknown_takes_value: bool = False) -> GitSplit:
    """([(global option token, its separate value or None)], subcommand, subcommand args), with each
    global option's arity from GIT_GLOBAL_OPTS. An option git does not know is read as a flag, or as
    taking a value with unknown_takes_value=True (_git_splits reads it both ways)."""
    i = 1
    opts: List[Tuple[str, Optional[str]]] = []
    while i < len(argv) and argv[i].startswith("-"):
        tok = argv[i]
        n = _git_global_arity(tok)
        if n is None:
            n = 1 if unknown_takes_value else 0
        value = argv[i + 1] if n and i + 1 < len(argv) else None
        opts.append((tok, value))
        i += 1 + n
    sub = argv[i] if i < len(argv) else None
    return opts, sub, argv[i + 1:]


def _git_splits(argv: List[str]) -> List[GitSplit]:
    """Every reading of git's global options: one, or two if an option's arity is unknown."""
    first = _git_split(argv)
    if all(_git_global_arity(t) is not None for t, _v in first[0]):
        return [first]
    return [first, _git_split(argv, unknown_takes_value=True)]


# ---------------------------------------------------------------- anti-bypass (all agents)
# check_bash reads a command the way the shell will run it, so that a rule does not depend on one
# spelling (P4, INV-2):
#   * leading keywords (if/then/do/{/!) are stripped as for the verifier, and a destructive or git
#     command is found at ANY word of a simple command, not only the first, unless the first word is
#     a command that never runs its arguments (DATA_ONLY_CMDS): `nice -n 5 rm`, `timeout 9 rm`,
#     `xargs rm`, `find -exec rm`, `coproc rm`, `then git commit ...` are all seen;
#   * the code of `sh/bash/zsh ... -c CODE` and of `eval WORDS` is checked as a command of its own;
#   * an operand is evaluated as the shell does: brace expansion, tilde, parameter expansion with
#     the values the command itself (assignments, for loops) or the environment gives a variable,
#     word splitting, pathname expansion, and each relative path against every directory a
#     cd/pushd in the command may have changed to;
#   * deleting, moving or overwriting a protected path OR AN ANCESTOR of one is blocked (rm -rf ~,
#     rm -rf ~/.claude, mv ~/.claude x, cp -r x ~/.claude, find ~ -delete, > ancestor);
#   * a delete/move (REMOVE_CMDS, find -delete/-exec...) whose operand the guard can't evaluate (an
#     unknown variable, a substitution, a relative path after a cd it can't follow) is blocked.
REMOVE_CMDS = frozenset({"rm", "rmdir", "unlink", "shred", "mv"})
ANCESTOR_CMDS = REMOVE_CMDS | {"cp", "ln", "install", "rsync", "chmod", "chown", "dd"}
DATA_ONLY_CMDS = frozenset({
    "echo", "printf", "grep", "egrep", "fgrep", "rg", "ag", "ack", "cat", "head", "tail", "less",
    "more", "wc", "ls", "jq", "yq", "sort", "uniq", "cut", "tr", "diff", "cmp", "comm", "basename",
    "dirname", "realpath", "readlink", "stat", "file", "which", "type", "whence", "test", "[",
    "true", "false", "pwd", "column", "nl", "md5", "md5sum", "shasum", "sha1sum", "sha256sum", "du",
    "df", "date", "tree", "printenv", "whoami", "id", "uname", "hostname"})
SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "yash"})
# Builtins that assign the variables named in their arguments (values unknown unless NAME=literal).
VAR_BINDERS = frozenset({"read", "mapfile", "readarray", "getopts", "vared", "printf", "let",
                         "declare", "typeset", "local", "unset", "select", "integer", "float"})
CHECK_BASH_MAX_DEPTH = 3
VALUE_LIMIT = 256
_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_BRACED_NAME_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SPECIAL_PARAM_START = "@*#?$!-0123456789({[\"'"
_CD_OPTS_RE = re.compile(r"-[LPe@qs]+")
Env = Dict[str, Optional[List[str]]]   # variable -> its possible values; None: unknown


def _param_expand(word: str, kinds: str, env: Env,
                  cwds: Sequence[Optional[str]]) -> Optional[List[Tuple[str, str]]]:
    """Tilde and parameter expansion of one brace-expanded word: [(value, kinds)], one per
    combination of the variables' possible values. Substituted text gets the kind 'x' if its '$' was
    unquoted (then subject to word splitting and pathname expansion), else 'd'. None if an expansion
    is unknown: a variable without known values, a special parameter ($1, $@, $$, ...), ${...} with
    an operator, a zsh subscript, $( ), $[ ], $(( )), a backtick, or a trailing '$' (the lexer leaves
    `$(` as a '$' word followed by an operator)."""
    known = [c for c in cwds if c is not None]
    outs: List[Tuple[str, str]] = [("", "")]
    i, n = 0, len(word)
    if n and word[0] == "~" and kinds[0] == "u":
        j = word.find("/")
        j = n if j == -1 else j
        prefix = word[:j]
        if set(kinds[:j]) <= {"u"}:
            if prefix == "~":
                vals = [home()]
            elif prefix == "~+":
                if None in cwds:
                    return None
                vals = known
            elif prefix[1:2] in ("+", "-"):   # ~-, ~+N, ~-N: the directory stack
                return None
            else:
                vals = [os.path.expanduser(prefix)]  # ~user (an unknown user stays literal)
            outs = [(v, "s" * len(v)) for v in vals]
            i = j
    while i < n:
        c, k = word[i], kinds[i]
        if c == "`" and k in "udl":
            return None
        if c == "$" and k in "udl":
            if i + 1 >= n:
                return None
            m = _NAME_RE.match(word, i + 1)
            name: Optional[str] = None
            end = i + 1
            if m:
                name, end = m.group(0), m.end()
            elif word[i + 1] == "{":
                mb = _BRACED_NAME_RE.match(word, i + 1)
                if not mb:
                    return None
                name, end = mb.group(1), mb.end()
            elif word[i + 1] in _SPECIAL_PARAM_START:
                return None
            if name is not None:
                if end < n and word[end] == "[":
                    return None   # zsh subscript
                vals = env.get(name)
                if vals is None:
                    return None
                vk = "x" if k == "u" else "d"
                outs = [(o + v, ok + vk * len(v)) for o, ok in outs for v in vals]
                if len(outs) > VALUE_LIMIT:
                    return None
                i = end
                continue
        outs = [(o + c, ok + k) for o, ok in outs]
        i += 1
    return outs


def _fields(value: str, kinds: str) -> List[Tuple[str, str]]:
    """The word whole (zsh does not split) and, if unquoted substituted text holds blanks, also the
    fields bash splits it into."""
    out = [(value, kinds)]
    if any(c in " \t\n" and k == "x" for c, k in zip(value, kinds)):
        cur: List[str] = []
        ck: List[str] = []
        for c, k in zip(value, kinds):
            if c in " \t\n" and k == "x":
                if cur:
                    out.append(("".join(cur), "".join(ck)))
                cur, ck = [], []
            else:
                cur.append(c)
                ck.append(k)
        if cur:
            out.append(("".join(cur), "".join(ck)))
    return out


def _word_expansion(word: str, kinds: str, env: Env,
                    cwds: Sequence[Optional[str]]) -> Optional[Tuple[List[str], bool]]:
    """(the words the shell may pass for one word, multi), or None if that can't be known. The
    expansion is brace, tilde, parameter (the _shell_env model), word splitting and pathname
    expansion in every known cwd, in the shell's order. Brace and glob results are a SEQUENCE of
    words; multi is True if a variable has several possible values or bash and zsh split the word
    differently, so the words are partly ALTERNATIVES (fine for operands, not for a command word)."""
    if SUBST_WORD in word:
        return None   # a substitution's output can't be known
    try:
        alts = brace_expand(word, kinds or "u" * len(word))
    except BraceLimit:
        return None
    known = [c for c in cwds if c is not None]
    out: List[str] = []
    multi = False
    for w, k in alts:
        exp = _param_expand(w, k, env, cwds)
        if exp is None:
            return None
        multi = multi or len(exp) > 1
        for v, vk in exp:
            fields = _fields(v, vk)
            multi = multi or len(fields) > 1
            for f, fk in fields:
                if not f:
                    continue
                gk = fk.replace("x", "u")
                words: List[str] = []
                if unquoted_chars(f, gk, GLOB_META + EXTGLOB_META):
                    if None in cwds and not f.startswith("/"):
                        return None
                    for c in known:
                        if unquoted_chars(f, gk, GLOB_META):
                            words += _glob_matches(f, gk, c)
                        if unquoted_chars(f, gk, EXTGLOB_META):
                            words += _extglob_candidates(f, gk, c)
                out.extend(words or [f])
                if len(out) > 4 * GLOB_MATCH_LIMIT:
                    return None
    return out, multi


def _word_strings(word: str, kinds: str, env: Env,
                  cwds: Sequence[Optional[str]]) -> Optional[List[str]]:
    """The strings the shell may pass for one word (see _word_expansion), or None if unknown."""
    exp = _word_expansion(word, kinds, env, cwds)
    return None if exp is None else exp[0]


def _operand_paths(word: str, kinds: str, env: Env,
                   cwds: Sequence[Optional[str]]) -> Optional[List[str]]:
    """Real paths one operand word may name (see _word_strings), or None if unknown."""
    words = _word_strings(word, kinds, env, cwds)
    if words is None:
        return None
    known = [c for c in cwds if c is not None]
    paths: List[str] = []
    hp = harness_platform()
    win = _is_win()
    try:
        for w in words:
            w_exp = hp.msys_to_win_path(w, force_win32=True) if (hp is not None and win) else w
            if _is_abs(w_exp):
                paths.append(_canon(w_exp))
            elif None in cwds:
                return None
            else:
                paths.extend(_canon(os.path.join(c, w_exp)) for c in known)
    except _PATH_ERRORS:
        return None
    return paths


def _assignment_values(value: str, kinds: str, env: Env,
                       cwds: Sequence[Optional[str]]) -> Optional[List[str]]:
    """Values of NAME=VALUE (tilde and parameter expansion; no splitting or globbing)."""
    if SUBST_WORD in value:
        return None
    exp = _param_expand(value, kinds or "u" * len(value), env, cwds)
    return None if exp is None else [v for v, _k in exp]


def _shell_env(segs: Sequence[Segment], cwds: Sequence[Optional[str]]) -> Env:
    """Possible values of every variable the command may expand: the environment, PWD (each
    candidate cwd), and every value the command assigns (NAME=VALUE, export/declare NAME=VALUE,
    for NAME in WORDS), all unioned (order-insensitive: a loop may run anything twice). A variable a
    builtin assigns otherwise (read, printf -v, ...) or from a substitution is unknown, and so is
    one neither assigned nor in the environment. A name the command assigns but the environment
    lacks may also be unset (empty) where it is used."""
    base: Env = {k: [v] for k, v in os.environ.items()}
    base.pop("OLDPWD", None)
    base.setdefault("HOME", [home()])
    base.setdefault("PLAN_ENGINE_CLI", [expand("$PLAN_ENGINE_CLI")])
    base.setdefault("PLAN_ENGINE_ACK", [expand("$PLAN_ENGINE_ACK")])
    base.setdefault(
        "PLAN_ENGINE_PY",
        [os.environ.get("PLAN_ENGINE_PY") or ("python" if _is_win() else "python3")],
    )
    base["PWD"] = None if None in cwds else [c for c in cwds if c is not None]
    assigned: Dict[str, Optional[Set[str]]] = {}

    def bind(name: str, vals: Optional[List[str]]) -> None:
        if name in assigned and assigned[name] is None:
            return
        if vals is None:
            assigned[name] = None
            return
        cur = assigned.setdefault(name, set())
        if cur is not None:
            cur.update(vals)

    def bind_word(word: str, kinds: str, env: Env) -> None:
        m = _ASSIGNMENT_RE.match(word)
        if m and _unquoted(kinds[:m.end()]):
            name = word[:m.end() - 1]
            if name.endswith("+"):
                bind(name[:-1], None)   # NAME+=value appends
            else:
                bind(name, _assignment_values(word[m.end():], kinds[m.end():], env, cwds))
        elif _NAME_RE.fullmatch(word):
            bind(word, None)
        else:
            m2 = re.match(r"[A-Za-z_][A-Za-z0-9_]*(?=\[)", word)
            if m2:
                bind(m2.group(0), None)

    env: Env = dict(base)
    for _ in range(2):  # a second pass sees values assigned later in the text (loops)
        for seg in segs:
            for a, ak in zip(seg.assignments, seg.assignment_kinds or [""] * len(seg.assignments)):
                bind_word(a, ak or "u" * len(a), env)
            if not seg.argv:
                continue
            w0, b0 = seg.argv[0], _norm_cmd(seg.argv[0])
            if w0 == "for" and _unquoted(seg.argv_kinds[0]) and len(seg.argv) > 1:
                if len(seg.argv) > 2 and seg.argv[2] == "in":
                    vals: Optional[List[str]] = []
                    for w, k in zip(seg.argv[3:], seg.argv_kinds[3:]):
                        ws = _word_strings(w, k, env, cwds)
                        if ws is None or vals is None:
                            vals = None
                            break
                        vals.extend(ws)
                    bind(seg.argv[1], vals)
                else:
                    bind(seg.argv[1], None)
            elif b0 in VAR_BINDERS or b0 in ("export", "readonly"):
                if b0 == "printf":
                    p_args = seg.argv[1:]
                    i_arg = 0
                    while i_arg < len(p_args):
                        pw = p_args[i_arg]
                        if pw == "--":
                            break
                        if pw == "-v":
                            if i_arg + 1 < len(p_args):
                                tgt_base = p_args[i_arg + 1].split("[", 1)[0]
                                if _NAME_RE.fullmatch(tgt_base):
                                    bind(tgt_base, None)
                                else:
                                    for existing_name in list(assigned) + list(env):
                                        if existing_name in (
                                            "HOME", "PWD", "PLAN_ENGINE_CLI", "PLAN_ENGINE_ACK", "PLAN_ENGINE_PY"
                                        ):
                                            continue
                                        bind(existing_name, None)
                            i_arg += 2
                            continue
                        if pw.startswith("-v"):
                            tgt_base = pw[2:].split("[", 1)[0]
                            if _NAME_RE.fullmatch(tgt_base):
                                bind(tgt_base, None)
                            else:
                                for existing_name in list(assigned) + list(env):
                                    if existing_name in (
                                        "HOME", "PWD", "PLAN_ENGINE_CLI", "PLAN_ENGINE_ACK", "PLAN_ENGINE_PY"
                                    ):
                                        continue
                                    bind(existing_name, None)
                            i_arg += 1
                            continue
                        break
                    continue
                for w, k in zip(seg.argv[1:], seg.argv_kinds[1:]):
                    if b0 in ("export", "readonly") and _NAME_RE.fullmatch(w):
                        continue  # exporting does not change the value
                    bind_word(w, k, env)
        env = dict(base)
        for name, vals_set in assigned.items():
            if vals_set is None or (name in base and base[name] is None):
                env[name] = None
            else:
                env[name] = sorted(set(base.get(name) or [""]) | vals_set)
    return env


def _cd_candidates(segs: Sequence[Segment], cwds: Sequence[Optional[str]],
                   env: Env) -> List[Optional[str]]:
    """Every directory a segment of the command may run in: the given ones plus each cd/pushd target
    (None: a directory the guard can't know, e.g. cd "$x", cd -, cd +1, or a relative cd while
    CDPATH is set). Order-insensitive over-approximation, like _shell_env."""
    out: List[Optional[str]] = list(cwds)

    def add(c: Optional[str]) -> None:
        if c not in out:
            out.append(c)

    for seg in segs:
        if not seg.argv:
            continue
        b0 = _norm_cmd(seg.argv[0])
        args = list(zip(seg.argv[1:], seg.argv_kinds[1:]))
        if b0 not in ("cd", "pushd", "chdir"):
            # zsh AUTO_CD: a lone word naming a directory changes to it.
            if len(seg.argv) == 1 and ("/" in seg.argv[0] or seg.argv[0] in ("~", "..")):
                vals = _operand_paths(seg.argv[0], seg.argv_kinds[0], env, out)
                for v in vals or []:
                    if os.path.isdir(v):
                        add(v)
            continue
        while args and _CD_OPTS_RE.fullmatch(args[0][0]):
            args.pop(0)
        if args and args[0][0] == "--":
            args.pop(0)
        if not args:
            if b0 != "pushd":
                add(_canon(home()))
            continue
        if len(args) > 1:
            add(None)   # zsh `cd old new`
            continue
        strs = None if SUBST_WORD in args[0][0] else _word_strings(args[0][0], args[0][1], env, out)
        if strs is None:
            add(None)
            continue
        hp = harness_platform()
        win = _is_win()
        for v in strs:
            v_exp = hp.msys_to_win_path(v, force_win32=True) if (hp is not None and win) else v
            if v == "-" or re.fullmatch(r"[+-]\d+", v):
                add(None)
            elif _is_abs(v_exp):
                add(_canon(v_exp))
            elif os.environ.get("CDPATH") and not v.startswith(("./", "../")) and v not in (".", ".."):
                add(None)
            else:
                for c in [c for c in out if c is not None]:
                    add(_canon(os.path.join(c, v_exp)))
    return out


def _mentions_protected(token: str, cwd: str, state_dir: Optional[str]) -> bool:
    low = token.lower()
    norm_low = token.replace("\\", "/").lower() if token else ""
    if any(m in token for m in STATE_FILE_MARKERS) or any(
        m in low or m in norm_low for m in STATE_FILE_MARKERS
    ):
        return True
    exp = expand(token)
    norm_exp = exp.replace("\\", "/").lower() if exp else ""
    if ".claude/verify-state" in norm_exp:
        return True
    if state_dir:
        s_canon = _canon(state_dir).replace("\\", "/")
        if _is_win():
            if s_canon.lower() in norm_exp:
                return True
        elif s_canon in exp:
            return True
    if token.startswith("-"):
        return False
    return protected_reason(resolve(token, cwd), state_dir) is not None


def _mentions_protected_any(token: str, cwds: Sequence[str], state_dir: Optional[str]) -> bool:
    return any(_mentions_protected(token, c, state_dir) for c in cwds)


# Threat model (ADR-008, plan-engine/README.md): check_bash guards write-capable agents against
# accidents and drift; it is not a security boundary (such an agent can write and run a script no
# command-line guard sees). verifier_check is the adversarial boundary.
_IFS_RE = re.compile(r"(?<![A-Za-z0-9_])IFS(?![A-Za-z0-9_])")


def ifs_may_change(cmd: str) -> bool:
    """True if word splitting may not be the default: the command mentions IFS anywhere (an
    assignment, export/declare/read/for/unset, inside sh -c or eval code, which is part of the same
    text) or the environment sets a non-default IFS. Then a delete/move operand that comes from an
    expansion can split into anything (IFS=:; X=-rf:$HOME; rm $X), so it is refused."""
    env_ifs = os.environ.get("IFS")
    return bool(_IFS_RE.search(cmd)) or (env_ifs is not None and env_ifs != " \t\n")


def check_bash(cmd: str, cwd: str, state_dir: Optional[str], agent_type: str,
               scope: Optional[Tuple[str, Sequence[str], Optional[str]]] = None) -> Optional[str]:
    return _check_bash_text(cmd, [_canon(cwd)], state_dir, agent_type, 0,
                            ifs_may_change(cmd), scope=scope)


CHECK_BASH_MAX_NESTING = 8   # substitutions and sh -c / eval code, all levels together


def _check_substitutions(cmd: str, cwds: List[Optional[str]], state_dir: Optional[str],
                         agent_type: str, depth: int, ifs: bool = False,
                         scope: Optional[Tuple[str, Sequence[str], Optional[str]]] = None) -> Tuple[Optional[str], str]:
    """The full check_bash rule set on the body of every $( ), backtick, <( ), >( ) and $(( )) in
    cmd, in any quoting and position (arguments of any command, assignments, redirect targets,
    here-strings, unquoted-delimiter here-document bodies), with the scanner the verifier uses
    (lenient mode, see _scan_subst). Text the scanner can't read is refused (fail closed).
    Returns (reason, cmd with each substitution replaced by the one word SUBST_WORD): the outer
    command is read from that text, so an unquoted $( ) is one word of unknown value and does not
    split the command (`timeout 9 $(echo rm) -rf ~`)."""
    if not any(m in cmd for m in ("$(", "`", "<(", ">(")):
        return None, cmd
    try:
        text, inners = substitutions(cmd, 0, lenient=True)
    except ValueError as e:
        if lex(cmd) is None:
            return None, cmd  # the shell can't parse it either; _fallback_bash handles it
        return (Reason("pe.guards.substitutions_command_substitution", f"the guard can't read a command substitution in this command ({e}); a substitution "
                "it can't read could run anything. Simplify the command.")), cmd
    if depth >= CHECK_BASH_MAX_NESTING:
        return (Reason("pe.guards.substitutions_shell_code", f"substitutions and shell code nested more than {CHECK_BASH_MAX_NESTING} levels deep "
                "can't be checked.")), text
    body_cwds = cwds
    lx = lex(text)
    if lx is not None:   # a cd before the substitution changes where its command runs
        segs = segments(lx.toks)
        for seg in segs:
            _strip_keywords(seg)
        body_cwds = _cd_candidates(segs, cwds, _shell_env(segs, cwds))
    for body in inners:
        reason = _check_bash_text(body, body_cwds, state_dir, agent_type, depth + 1, ifs, scope=scope)
        if reason:
            return Reason("pe.guards.substitutions_substitution", f"in the substitution '{body.strip()[:60]}': {reason}"), text
    return None, text


def _check_bash_text(cmd: str, cwds: List[Optional[str]], state_dir: Optional[str],
                     agent_type: str, depth: int, ifs: bool = False,
                     scope: Optional[Tuple[str, Sequence[str], Optional[str]]] = None) -> Optional[str]:
    ifs = ifs or ifs_may_change(cmd)
    reason, text = _check_substitutions(cmd, cwds, state_dir, agent_type, depth, ifs, scope=scope)
    if reason:
        return reason
    # Read the command both ways shells disagree on ('#' at a word start: comment or word) and
    # block if either reading finds a problem.
    for comments in (True, False):
        lexed = lex(text, comments=comments)
        if lexed is None:
            return _fallback_bash(cmd)
        if lexed.ansi_ambiguous:
            return (Reason("pe.guards.bash_text_escape_unknown", "a $'...' escape (\\c, \\u, \\U or an unknown one) is decoded differently by bash "
                    "and zsh; write the character directly."))
        reason = _check_bash_toks(lexed.toks, cwds, state_dir, agent_type, depth, ifs,
                                  [body for _d, _q, body in lexed.heredocs], scope=scope)
        if reason:
            return reason
    return None


class Word(NamedTuple):
    """One word a program receives, after the shell's expansions (see _expand_words)."""
    value: str      # the expanded text, or the raw word if it can't be known
    raw: str        # the word as written
    known: bool     # False: the value can't be known (unknown variable, substitution, ...)
    multi: bool     # one of several alternatives (a variable with several possible values)


def _expand_words(words: Sequence[str], kinds: Sequence[str], env: Env,
                  cwds: Sequence[Optional[str]]) -> List[Word]:
    """The words a simple command passes, expanded ONCE for every check_bash rule (P4 verification
    round 3: different rules used to see raw and expanded words). Brace expansion may turn one
    written word into several (`{rm,-rf} x` gives rm -rf x), so the result is split into command
    and arguments only after expansion."""
    out: List[Word] = []
    for w, k in zip(words, list(kinds) + [""] * (len(words) - len(kinds))):
        exp = _word_expansion(w, k or "u" * len(w), env, cwds)
        if exp is None:
            shown = w.replace(SUBST_WORD, "$(...)")
            out.append(Word(shown, shown, False, False))
        else:
            out.extend(Word(v, w, True, exp[1]) for v in exp[0])
    return out


def _resolved(w: Word) -> bool:
    return w.known and not w.multi


def _strip_word_wrappers(seq: List[Word]) -> List[Word]:
    """seq without leading WRAPPERS (env, nice, command, builtin, exec, sudo, ...) and their option
    and NAME=VALUE words, like segments() but on expanded words. A word whose value can't be known
    stops the stripping, so it becomes the command word (and is refused there)."""
    seq = list(seq)
    while len(seq) > 1 and _resolved(seq[0]) and _norm_cmd(seq[0].value) in WRAPPERS:
        seq.pop(0)
        while seq:
            w = seq[0]
            if not _resolved(w):
                return seq
            if not (w.value.startswith("-") or "=" in w.value):
                break
            seq.pop(0)
    return seq


def _word_paths(w: Word, cwds: Sequence[Optional[str]]) -> Optional[List[str]]:
    """Real paths an expanded operand may name, or None if unknown."""
    if not w.known:
        return None
    hp = harness_platform()
    win = _is_win()
    val = hp.msys_to_win_path(w.value, force_win32=True) if (hp is not None and win) else w.value
    try:
        if _is_abs(val):
            return [_canon(val)]
        if None in cwds:
            return None
        return [_canon(os.path.join(c, val)) for c in cwds if c is not None]
    except _PATH_ERRORS:
        return None


# git subcommands that run hooks a flag could skip; an unknown word in option position there is
# refused (it may expand to the hook-skip option). Values of these options may be unknown.
HOOK_RUNNING_SUBS = frozenset({"commit", "merge", "push", "am", "rebase", "pull", "cherry-pick",
                               "revert"})
_GIT_VALUE_OPTS = frozenset({"-m", "-F", "-C", "-c", "-t", "--message", "--file", "--author",
                             "--date", "--template", "--trailer", "--cleanup", "--fixup", "--squash",
                             "--reuse-message", "--reedit-message"})


def _git_unknown_arg_problem(seq: List[Word]) -> Optional[str]:
    """A reason if a hook-running git subcommand gets a word whose value can't be known in option
    position (not the value of -m/-F/...): it could be the hook-skip option."""
    argv = [w.value for w in seq]
    if not all(_resolved(w) for w in seq[:1]):
        return None
    for opts, sub, _args in _git_splits(argv):
        if sub not in HOOK_RUNNING_SUBS:
            continue
        start = 1 + sum(1 if v is None else 2 for _t, v in opts)   # index of the subcommand
        prev = ""
        for w in seq[start + 1:]:
            if w.known:
                prev = w.value
                continue
            raw = w.raw
            attached = re.match(r"-[mFCct]|--(message|file|author|date|template|trailer)=", raw)
            if not (prev in _GIT_VALUE_OPTS or re.fullmatch(r"-[A-Za-z]*[mFCct]", prev)
                    or attached):
                return (Reason("pe.guards.git_unknown_arg_gets_value", f"git {sub} gets '{raw}', whose value the guard can't know, in option "
                        "position: it could be the hook-skip option. Write the options out."))
            prev = ""
    return None


_RECORD_VERDICT_REASON = (
    "ledger-cli.py record-verdict may only be run by plan-engine:phase-verifier (independent "
    "fresh-context verification). A command that may run it (any interpreter option or path to the "
    "CLI, an abbreviated, pattern or variable subcommand, a script path from a variable, glob or "
    "substitution, xargs, inline code) is treated as running it.")


Scope = Tuple[str, Sequence[str], Optional[str]]


def _scope_violation(abs_path: str, scope: Scope) -> Optional[str]:
    """Return a scope-lock error reason if real path `abs_path` is outside `scope`, else None."""
    if abs_path == "/dev/null" or (_is_win() and abs_path.lower() == "nul"):
        return None
    root, allowed, scratchpad = scope
    real_root = _canon(root)
    if under(abs_path, real_root):
        norm_abs = abs_path.replace("\\", "/")
        norm_root = real_root.replace("\\", "/").rstrip("/")
        if _is_win():
            if norm_abs.casefold() == norm_root.casefold():
                rel = "."
            elif norm_abs.casefold().startswith(norm_root.casefold() + "/"):
                rel = norm_abs[len(norm_root) + 1:]
            else:
                rel = os.path.relpath(norm_abs, norm_root).replace("\\", "/")
        else:
            rel = os.path.relpath(abs_path, real_root).replace(os.sep, "/")
        if rel == "." or not path_allowed(rel, allowed):
            return Reason("pe.guards.scope_violation_outside", f"'{rel}' is outside allowed_paths {list(allowed)}")
        return None
    if outside_root_allowed(abs_path, scratchpad):
        return None
    return Reason("pe.guards.scope_violation_outside_project", f"'{abs_path}' is outside the project root {real_root}")


def _check_target_words(cmd_name: str, targets: Sequence[Word],
                        cwds: Sequence[Optional[str]], scope: Scope) -> Optional[str]:
    for w in targets:
        if w.known and w.value == "-":
            continue
        paths = _word_paths(w, cwds)
        if paths is None:
            return (Reason("pe.guards.target_words_resolved_verify", f"scope lock: '{cmd_name}' target '{w.raw}' can't be resolved to verify it stays "
                    "in allowed_paths; write the path out."))
        for p in paths:
            sv = _scope_violation(p, scope)
            if sv:
                return Reason("pe.guards.scope_target_outside", f"scope lock: '{cmd_name}' target {sv}.")
    return None


def _check_scope_paths(cmd_name: str, paths_raw: Sequence[str],
                       base_cwds: Sequence[Optional[str]], scope: Scope) -> Optional[str]:
    known = [c for c in base_cwds if c is not None]
    hp = harness_platform()
    win = _is_win()
    if not known or None in base_cwds:
        if any(not _is_abs(hp.msys_to_win_path(p, force_win32=True) if (hp is not None and win) else p) for p in paths_raw):
            return Reason("pe.guards.scope_paths_runs_unknown", f"scope lock: '{cmd_name}' runs in an unknown working directory; cannot verify targets.")
    for p in paths_raw:
        if p == "/dev/null" or (win and p.lower() == "nul"):
            continue
        p_exp = hp.msys_to_win_path(p, force_win32=True) if (hp is not None and win) else p
        try:
            cands = [_canon(p_exp)] if _is_abs(p_exp) else [
                _canon(os.path.join(c, p_exp)) for c in known
            ]
        except _PATH_ERRORS:
            return Reason("pe.guards.scope_paths_target_invalid", f"scope lock: '{cmd_name}' target '{p}' is invalid.")
        for cand in cands:
            sv = _scope_violation(cand, scope)
            if sv:
                return Reason("pe.guards.scope_paths_target_outside", f"scope lock: '{cmd_name}' target {sv}.")
    return None


def _strip_components(path: str, strip: int) -> str:
    if strip <= 0:
        return path
    parts = [x for x in path.split("/") if x]
    return "/".join(parts[strip:]) if len(parts) > strip else ""


def _extract_diff_targets(patch_text: str, strip: int) -> List[str]:
    """Extract target file paths from a unified/context diff after applying -p`strip`."""
    targets: List[str] = []
    for line in patch_text.splitlines():
        if line.startswith(("--- ", "+++ ")):
            raw = line[4:].split("\t", 1)[0].strip()
            if raw == "/dev/null" or not raw:
                continue
            cleaned = _strip_components(raw, strip)
            if cleaned and cleaned not in targets:
                targets.append(cleaned)
        elif line.startswith("diff --git "):
            parts = line.split()
            if len(parts) >= 4:
                for raw in (parts[2], parts[3]):
                    cleaned = _strip_components(raw, 1 if strip == 1 else strip)
                    if cleaned and cleaned not in targets:
                        targets.append(cleaned)
    return targets


def _diff_scope_problem(cmd_name: str, patch_words: Sequence[Word], redirects: Sequence[Tuple[str, str]],
                        redirect_kinds: Sequence[str], strip: int, cwds: Sequence[Optional[str]],
                        env: Env, scope: Scope) -> Optional[str]:
    sources: List[str] = []
    for pw in patch_words:
        if pw.known and pw.value == "-":
            return Reason("pe.guards.diff_scope_reading_stdin", f"scope lock: '{cmd_name}' reading from stdin '-' cannot be verified against allowed_paths.")
        paths = _word_paths(pw, cwds)
        if paths is None:
            return Reason("pe.guards.diff_scope_patch_file_resolved", f"scope lock: '{cmd_name}' patch file '{pw.raw}' can't be resolved.")
        sources.extend(paths)
    if not sources:
        rk_list = list(redirect_kinds) + [""] * (len(redirects) - len(redirect_kinds))
        for (op, raw_target), rk in zip(redirects, rk_list):
            if op == "<" and raw_target:
                expanded = _operand_paths(raw_target, rk or "u" * len(raw_target), env, cwds)
                if expanded is None:
                    return Reason("pe.guards.diff_scope_input_redirect", f"scope lock: '{cmd_name}' input redirect '{raw_target}' can't be resolved.")
                sources.extend(expanded)
    if not sources:
        return (Reason("pe.guards.diff_scope_reads_stdin", f"scope lock: '{cmd_name}' reads diff from stdin/pipe, so target paths cannot be "
                "verified against allowed_paths."))
    for src in sources:
        try:
            with open(src, encoding="utf-8", errors="replace") as fh:
                text = fh.read(2 * 1024 * 1024)
        except OSError:
            return Reason("pe.guards.diff_scope_patch_file_verify", f"scope lock: '{cmd_name}' patch file '{src}' cannot be read to verify allowed_paths.")
        targets = _extract_diff_targets(text, strip)
        if not targets:
            return Reason("pe.guards.diff_scope_patch_no", f"scope lock: '{cmd_name}' patch '{src}' has no recognizable target file headers.")
        problem = _check_scope_paths(cmd_name, targets, cwds, scope)
        if problem:
            return problem
    return None


def _tar_scope_problem(rest: List[Word], cwds: Sequence[Optional[str]],
                       state_dir: Optional[str], scope: Scope) -> Optional[str]:
    extract = False
    create = False
    archive_word: Optional[Word] = None
    target_dir_words: List[Word] = []
    i = 0
    if rest and rest[0].known and not rest[0].value.startswith("-") and rest[0].value != "-":
        flags = rest[0].value
        extract = "x" in flags
        create = "c" in flags
        i = 1
        if "f" in flags and i < len(rest):
            archive_word = rest[i]
            i += 1
    while i < len(rest):
        w = rest[i]
        i += 1
        if not w.known:
            continue
        v = w.value
        if v == "--":
            break
        if v in ("-x", "--extract", "--get"):
            extract = True
        elif v in ("-c", "--create"):
            create = True
        elif v in ("-f", "--file"):
            if i < len(rest):
                archive_word = rest[i]
                i += 1
        elif v.startswith("--file="):
            archive_word = w._replace(value=v[7:])
        elif v in ("-C", "--directory"):
            if i < len(rest):
                target_dir_words.append(rest[i])
                i += 1
        elif v.startswith("--directory="):
            target_dir_words.append(w._replace(value=v[12:]))
        elif v.startswith("-") and not v.startswith("--"):
            if "x" in v[1:]:
                extract = True
            if "c" in v[1:]:
                create = True
            if "f" in v[1:]:
                after_f = v.split("f", 1)[1]
                if after_f:
                    archive_word = w._replace(value=after_f)
                elif i < len(rest):
                    archive_word = rest[i]
                    i += 1
            if "C" in v[1:]:
                after_c = v.split("C", 1)[1]
                if after_c:
                    target_dir_words.append(w._replace(value=after_c))
                elif i < len(rest):
                    target_dir_words.append(rest[i])
                    i += 1
    extract_cwds: List[Optional[str]] = list(cwds)
    if target_dir_words:
        resolved_dirs = _word_paths(target_dir_words[-1], cwds)
        if resolved_dirs is None:
            return Reason("pe.guards.tar_scope_target_directory", "scope lock: 'tar -C' target directory can't be resolved.")
        extract_cwds = list(resolved_dirs)
    if create and archive_word is not None:
        problem = _check_target_words("tar", [archive_word], cwds, scope)
        if problem:
            return problem
    if not extract:
        return None
    if archive_word is None or (archive_word.known and archive_word.value == "-"):
        return Reason("pe.guards.tar_scope_extracting_stdin", "scope lock: 'tar' extracting from stdin/unknown archive cannot be verified against allowed_paths.")
    arch_paths = _word_paths(archive_word, cwds)
    if arch_paths is None:
        return Reason("pe.guards.tar_scope_archive_resolved", f"scope lock: 'tar' archive '{archive_word.raw}' can't be resolved.")
    import tarfile
    tar_errors = (OSError, tarfile.TarError)
    for ap in arch_paths:
        try:
            with tarfile.open(ap, "r:*") as tf:
                members = tf.getmembers()
        except tar_errors:
            return Reason("pe.guards.tar_scope_archive_opened", f"scope lock: 'tar' archive '{ap}' cannot be opened to verify allowed_paths.")
        if len(members) > 2000:
            return Reason("pe.guards.tar_scope_archive_too", f"scope lock: 'tar' archive '{ap}' has too many entries ({len(members)}) to verify.")
        names = [m.name for m in members]
        for c in extract_cwds:
            if c is None:
                return Reason("pe.guards.tar_scope_extraction_runs", "scope lock: 'tar' extraction runs in an unknown working directory.")
            for nm in names:
                real_m = _canon(os.path.join(c, nm))
                what = destroys_protected_reason(real_m, state_dir)
                if what:
                    return Reason("pe.guards.tar_scope_extract_over", f"'tar' would extract over '{real_m}' ({what}).")
                sv = _scope_violation(real_m, scope)
                if sv:
                    return Reason("pe.guards.tar_scope_member", f"scope lock: 'tar' member {sv}.")
    return None


def _sed_scope_problem(rest: List[Word], cwds: Sequence[Optional[str]], scope: Scope) -> Optional[str]:
    in_place = False
    bare_i = False
    has_script_opt = False
    operands: List[Word] = []
    i = 0
    while i < len(rest):
        w = rest[i]
        i += 1
        if not w.known:
            operands.append(w)
            continue
        v = w.value
        if v == "--":
            operands.extend(rest[i:])
            break
        if v == "--in-place" or v.startswith("--in-place="):
            in_place = True
            bare_i = bare_i or (v == "--in-place")
            continue
        if v in ("--expression", "--file"):
            has_script_opt = True
            i += 1
            continue
        if v.startswith(("--expression=", "--file=")):
            has_script_opt = True
            continue
        if v.startswith("--"):
            continue
        if v.startswith("-") and v != "-":
            if "e" in v[1:] or "f" in v[1:]:
                has_script_opt = True
                if v.endswith(("e", "f")):
                    i += 1
            if "i" in v[1:]:
                in_place = True
                if v.endswith("i"):
                    bare_i = True
            continue
        operands.append(w)
    if not in_place:
        return None
    if bare_i and operands and operands[0].known and operands[0].value == "":
        operands.pop(0)  # BSD sed -i '' empty suffix
    if not has_script_opt and operands:
        operands.pop(0)  # positional script expression
    return _check_target_words("sed -i", operands, cwds, scope)


def _perl_scope_problem(rest: List[Word], cwds: Sequence[Optional[str]], scope: Scope) -> Optional[str]:
    in_place = False
    has_e = False
    operands: List[Word] = []
    i = 0
    while i < len(rest):
        w = rest[i]
        i += 1
        if not w.known:
            operands.append(w)
            continue
        v = w.value
        if v == "--":
            operands.extend(rest[i:])
            break
        if v.startswith("-") and v != "-":
            if not v.startswith("--"):
                if "i" in v[1:]:
                    in_place = True
                if "e" in v[1:] or "E" in v[1:]:
                    has_e = True
                    if v.endswith(("e", "E")):
                        i += 1
                elif v.endswith(("I", "M", "m")):
                    i += 1
            continue
        operands.append(w)
    if not in_place:
        return None
    if not has_e and operands:
        operands.pop(0)
    return _check_target_words("perl -i", operands, cwds, scope)


def _awk_redirect_targets(prog: str) -> Tuple[List[str], bool]:
    """Return (literal_quoted_targets, has_unresolved_redirect) from print/printf statements."""
    literals: List[str] = []
    unresolved = False
    for m in re.finditer(r"\bprintf?\b", prog):
        depth = 0
        in_dq = False
        j = m.end()
        n = len(prog)
        while j < n:
            ch = prog[j]
            if in_dq:
                if ch == "\\" and j + 1 < n:
                    j += 2
                    continue
                if ch == '"':
                    in_dq = False
                j += 1
                continue
            if ch == '"':
                in_dq = True
                j += 1
                continue
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth = max(0, depth - 1)
            elif ch in ";}\n" and depth == 0:
                break
            elif ch == ">" and depth == 0:
                k = j + (2 if prog.startswith(">>", j) else 1)
                while k < n and prog[k] in " \t":
                    k += 1
                if k < n and prog[k] == '"':
                    q = k + 1
                    buf: List[str] = []
                    while q < n and prog[q] != '"':
                        if prog[q] == "\\" and q + 1 < n:
                            buf.append(prog[q + 1])
                            q += 2
                        else:
                            buf.append(prog[q])
                            q += 1
                    literals.append("".join(buf))
                    j = q + 1
                    continue
                if k < n and prog[k] not in "=&":
                    unresolved = True
                break
            j += 1
    return literals, unresolved


def _awk_scope_problem(rest: List[Word], cwds: Sequence[Optional[str]], scope: Scope) -> Optional[str]:
    has_prog_file = False
    inplace = False
    operands: List[Word] = []
    i = 0
    while i < len(rest):
        w = rest[i]
        i += 1
        if not w.known:
            operands.append(w)
            continue
        v = w.value
        if v == "--":
            operands.extend(rest[i:])
            break
        if v in ("-f", "--file"):
            has_prog_file = True
            i += 1
            continue
        if v.startswith("--file="):
            has_prog_file = True
            continue
        if v in ("-i", "--include"):
            val = rest[i].value if i < len(rest) and rest[i].known else ""
            if val == "inplace":
                inplace = True
            i += 1
            continue
        if v.startswith("--include=") and v[10:] == "inplace":
            inplace = True
            continue
        if v in ("-F", "-v", "-W") or (v.startswith("-W") and len(v) == 2):
            i += 1
            continue
        if v.startswith("-") and v != "-":
            continue
        operands.append(w)
    files = operands if has_prog_file else operands[1:]
    if not has_prog_file and operands:
        prog_w = operands[0]
        if prog_w.known:
            lits, bad = _awk_redirect_targets(prog_w.value)
            if lits:
                prob = _check_scope_paths("awk", lits, cwds, scope)
                if prob:
                    return prob
            if bad:
                return Reason("pe.guards.awk_scope_print_redirection", "scope lock: awk print redirection target cannot be verified against allowed_paths.")
    if inplace and files:
        return _check_target_words("awk -i inplace", files, cwds, scope)
    return None


def _patch_scope_problem(rest: List[Word], redirects: Sequence[Tuple[str, str]],
                         redirect_kinds: Sequence[str], cwds: Sequence[Optional[str]],
                         env: Env, scope: Scope) -> Optional[str]:
    strip = 0
    patch_words: List[Word] = []
    target_dirs: List[Word] = []
    operands: List[Word] = []
    i = 0
    while i < len(rest):
        w = rest[i]
        i += 1
        if not w.known:
            operands.append(w)
            continue
        v = w.value
        if v == "--":
            operands.extend(rest[i:])
            break
        if v in ("-i", "--input"):
            if i < len(rest):
                patch_words.append(rest[i])
                i += 1
            continue
        if v.startswith("--input="):
            patch_words.append(w._replace(value=v[8:]))
            continue
        if v in ("-d", "--directory"):
            if i < len(rest):
                target_dirs.append(rest[i])
                i += 1
            continue
        if v.startswith("--directory="):
            target_dirs.append(w._replace(value=v[12:]))
            continue
        if v in ("-p", "--strip"):
            if i < len(rest) and rest[i].known and rest[i].value.isdigit():
                strip = int(rest[i].value)
            i += 1
            continue
        if v.startswith("-p") and v[2:].isdigit():
            strip = int(v[2:])
            continue
        if v.startswith("--strip=") and v[8:].isdigit():
            strip = int(v[8:])
            continue
        if v in ("-b", "-B", "-D", "-F", "-g", "-o", "-r", "-V", "-Y", "-z"):
            if v == "-o" and i < len(rest):
                prob = _check_target_words("patch -o", [rest[i]], cwds, scope)
                if prob:
                    return prob
            i += 1
            continue
        if v.startswith("-") and v != "-":
            continue
        operands.append(w)
    eff_cwds = cwds
    if target_dirs:
        resolved = _word_paths(target_dirs[-1], cwds)
        if resolved is None:
            return Reason("pe.guards.patch_scope_directory_resolved", "scope lock: 'patch -d' directory can't be resolved.")
        eff_cwds = resolved
    if operands:
        # patch [origfile [patchfile]]
        prob = _check_target_words("patch", [operands[0]], eff_cwds, scope)
        if prob:
            return prob
        if len(operands) > 1 and not patch_words:
            patch_words.append(operands[1])
    return _diff_scope_problem("patch", patch_words, redirects, redirect_kinds, strip, eff_cwds, env, scope)


def _skip_launcher_opts(rest: Sequence[Word], short_val_opts: str,
                        long_val_opts: FrozenSet[str]) -> List[Word]:
    """Advance past launcher options (stopping at '--' or the first positional operand)."""
    idx = 0
    n = len(rest)
    while idx < n:
        w = rest[idx]
        if not w.known:
            return list(rest[idx:])
        v = w.value
        if v == "--":
            return list(rest[idx + 1:])
        if not v.startswith("-") or v == "-":
            return list(rest[idx:])
        if v.startswith("--"):
            if "=" not in v and v in long_val_opts and idx + 1 < n:
                idx += 2
            else:
                idx += 1
            continue
        takes_next = False
        for c_idx, ch in enumerate(v[1:]):
            if ch in short_val_opts:
                if c_idx == len(v) - 2:
                    takes_next = True
                break
        idx += 2 if (takes_next and idx + 1 < n) else 1
    return []


def _find_roots(rest: Sequence[Word]) -> Tuple[List[Word], int]:
    """Extract search root paths from `find` arguments and the index where expressions start."""
    idx = 0
    n = len(rest)
    while idx < n and rest[idx].known and rest[idx].value in (
        "-H", "-L", "-P", "-E", "-X", "-d", "-s", "-x"
    ):
        idx += 1
    roots: List[Word] = []
    while idx < n:
        w = rest[idx]
        if w.known and (w.value.startswith("-") or w.value in ("(", ")", "!", ",")):
            break
        roots.append(w)
        idx += 1
    if not roots:
        roots = [Word(".", ".", True, False)]
    return roots, idx


def _launched_cmds(seq: List[Word], depth: int = 0) -> List[List[Word]]:
    """Return command invocations in execution position (direct or via wrapper/launcher)."""
    if depth > 4:
        return []
    seq = _strip_word_wrappers(seq)
    if not seq or not seq[0].known:
        return []
    b0 = _norm_cmd(seq[0].value)
    if b0 in ("timeout", "gtimeout"):
        rest = _skip_launcher_opts(seq[1:], "ks", frozenset({"--kill-after", "--signal"}))
        return _launched_cmds(rest[1:], depth + 1) if len(rest) > 1 else []
    if b0 in _SIMPLE_LAUNCHERS:
        rest = _skip_launcher_opts(seq[1:], _SIMPLE_LAUNCHERS[b0], _SIMPLE_LAUNCHER_LONG_VALS)
        return _launched_cmds(rest, depth + 1) if rest else []
    if b0 == "xargs":
        rest = _skip_launcher_opts(
            seq[1:], "IJLnPRSsEda",
            frozenset({"--replace", "--max-args", "--max-lines", "--max-procs",
                       "--max-chars", "--eof", "--delimiter", "--arg-file"}),
        )
        return _launched_cmds(rest, depth + 1) if rest else []
    if b0 == "find":
        roots, root_end = _find_roots(seq[1:])
        expr = seq[1 + root_end:]
        out: List[List[Word]] = []
        j = 0
        while j < len(expr):
            if expr[j].known and expr[j].value in ("-exec", "-execdir", "-ok", "-okdir"):
                clause: List[Word] = []
                k = j + 1
                while k < len(expr):
                    if expr[k].known and expr[k].value in (";", "+"):
                        k += 1
                        break
                    w = expr[k]
                    if w.known and w.value == "{}":
                        clause.extend(roots)
                    elif w.known and "{}" in w.value:
                        if all(r.known for r in roots):
                            clause.extend(w._replace(value=w.value.replace("{}", r.value)) for r in roots)
                        else:
                            clause.append(Word("", w.raw, False, False))
                    else:
                        clause.append(w)
                    k += 1
                out.extend(_launched_cmds(clause, depth + 1))
                j = k
            else:
                j += 1
        return out
    return [seq]


def _archive_download_scope_problem(
    name: str,
    rest: List[Word],
    cwds: Sequence[Optional[str]],
    state_dir: Optional[str],
    scope: Scope,
) -> Optional[str]:
    if name == "unzip":
        return _unzip_scope_problem(rest, cwds, state_dir, scope)
    if name in ("7z", "7za", "7zz"):
        return _sevenzip_scope_problem(name, rest, cwds, scope)
    if name == "cpio":
        return _cpio_scope_problem(rest, cwds, scope)
    if name == "curl":
        return _curl_scope_problem(rest, cwds, scope)
    if name == "wget":
        return _wget_scope_problem(rest, cwds, scope)
    return None


def _split_short_opt_val(flags: str, val_letters: str) -> Tuple[str, Optional[str], Optional[str], bool]:
    """Return (prefix_flags, matched_val_letter, attached_rest, unresolved_flag)."""
    for idx, ch in enumerate(flags):
        if ch in ("$", "("):
            return flags[:idx], None, None, True
        if ch in val_letters:
            return flags[:idx], ch, flags[idx + 1 :], False
    return flags, None, None, False


def _long_opt_parts(w: Word) -> Tuple[str, bool, str, bool]:
    """Return (opt_name, has_eq, opt_val, unresolved_name) for a '--...' token."""
    opt_name, eq, opt_val = w.value.partition("=")
    unresolved_name = not w.known and (not eq or "$" in opt_name or "(" in opt_name)
    return opt_name, bool(eq), opt_val, unresolved_name


def _unzip_scope_problem(
    rest: List[Word],
    cwds: Sequence[Optional[str]],
    state_dir: Optional[str],
    scope: Scope,
) -> Optional[str]:
    readonly = False
    dest_word: Optional[Word] = None
    operands: List[Word] = []
    i = 0
    opts_done = False
    expect_dest = False
    skip_next = False
    while i < len(rest):
        w = rest[i]
        i += 1
        if expect_dest:
            dest_word = w
            expect_dest = False
            continue
        if skip_next:
            skip_next = False
            continue
        v = w.value
        if not opts_done and w.known and v == "--":
            opts_done = True
            operands.extend(rest[i:])
            break
        if not opts_done and v.startswith("-") and v != "-":
            if v.startswith("--"):
                _opt_name, _has_eq, _opt_val, bad_name = _long_opt_parts(w)
                if bad_name:
                    return _check_target_words("unzip", [Word("", w.raw, False, False)], cwds, scope)
                continue
            prefix, letter, after, bad_short = _split_short_opt_val(v[1:], "dxP")
            if bad_short:
                return _check_target_words("unzip", [Word("", w.raw, False, False)], cwds, scope)
            if w.known and any(ch in prefix for ch in "lZtvpc"):
                readonly = True
            if letter == "d":
                if after:
                    dest_word = w._replace(value=after)
                else:
                    expect_dest = True
            elif letter in ("x", "P") and not after:
                skip_next = True
            elif w.known and letter is None and any(ch in v[1:] for ch in "lZtvpc"):
                readonly = True
            continue
        operands.append(w)
    if expect_dest:
        dest_word = Word("", "", False, False)
    if dest_word is not None and not dest_word.known:
        return _check_target_words("unzip", [dest_word], cwds, scope)
    if readonly:
        return None
    target_dir = dest_word if dest_word is not None else Word(".", ".", True, False)
    if operands and operands[0].known:
        arch_paths = _word_paths(operands[0], cwds)
        if arch_paths is not None:
            existing = [p for p in arch_paths if os.path.isfile(p)]
            if existing:
                extract_cwds = _word_paths(target_dir, cwds)
                if extract_cwds is None:
                    return Reason("pe.guards.unzip_scope_target_directory", "scope lock: 'unzip -d' target directory can't be resolved.")
                import zipfile
                zip_errors = (OSError, zipfile.BadZipFile)
                for ap in existing:
                    try:
                        with zipfile.ZipFile(ap, "r") as zf:
                            names = zf.namelist()
                    except zip_errors:
                        return Reason("pe.guards.unzip_scope_archive_opened", f"scope lock: 'unzip' archive '{ap}' cannot be opened to verify allowed_paths.")
                    if len(names) > 2000:
                        return Reason("pe.guards.unzip_scope_archive_too", f"scope lock: 'unzip' archive '{ap}' has too many entries ({len(names)}) to verify.")
                    for c in extract_cwds:
                        if c is None:
                            return Reason("pe.guards.unzip_scope_extraction_runs", "scope lock: 'unzip' extraction runs in an unknown working directory.")
                        for nm in names:
                            real_m = _canon(os.path.join(c, nm))
                            what = destroys_protected_reason(real_m, state_dir)
                            if what:
                                return Reason("pe.guards.unzip_scope_extract_over", f"'unzip' would extract over '{real_m}' ({what}).")
                            sv = _scope_violation(real_m, scope)
                            if sv:
                                return Reason("pe.guards.unzip_scope_member", f"scope lock: 'unzip' member {sv}.")
                return None
    return _check_target_words("unzip", [target_dir], cwds, scope)


def _sevenzip_scope_problem(
    name: str,
    rest: List[Word],
    cwds: Sequence[Optional[str]],
    scope: Scope,
) -> Optional[str]:
    out_dir: Optional[Word] = None
    operands: List[Word] = []
    opts_done = False
    expect_out = False
    for w in rest:
        if expect_out:
            out_dir = w
            expect_out = False
            continue
        v = w.value
        if not opts_done and w.known and v == "--":
            opts_done = True
            continue
        if not opts_done and v.startswith("-") and v != "-":
            if v.startswith("--"):
                _opt_name, _has_eq, _opt_val, bad_name = _long_opt_parts(w)
                if bad_name:
                    return _check_target_words(name, [Word("", w.raw, False, False)], cwds, scope)
                continue
            _prefix, letter, after, bad_short = _split_short_opt_val(v[1:], "o")
            if bad_short:
                return _check_target_words(name, [Word("", w.raw, False, False)], cwds, scope)
            if letter == "o":
                if after:
                    out_dir = w._replace(value=after)
                else:
                    expect_out = True
            continue
        operands.append(w)
    if expect_out:
        out_dir = Word("", "", False, False)
    if out_dir is not None and not out_dir.known:
        return _check_target_words(name, [out_dir], cwds, scope)
    if operands and not operands[0].known:
        return _check_target_words(name, [operands[0]], cwds, scope)
    sub = operands[0].value if operands and operands[0].known else ""
    if sub in ("l", "t", "i", "h"):
        return None
    if sub in ("a", "u", "d", "rn") and len(operands) > 1:
        return _check_target_words(name, [operands[1]], cwds, scope)
    target = out_dir if out_dir is not None else Word(".", ".", True, False)
    return _check_target_words(name, [target], cwds, scope)


def _cpio_scope_problem(
    rest: List[Word],
    cwds: Sequence[Optional[str]],
    scope: Scope,
) -> Optional[str]:
    mode_extract = False
    mode_create = False
    mode_pass = False
    mode_list = False
    dir_word: Optional[Word] = None
    out_file: Optional[Word] = None
    operands: List[Word] = []
    i = 0
    opts_done = False
    expect_dir = False
    expect_file = False
    while i < len(rest):
        w = rest[i]
        i += 1
        if expect_dir:
            dir_word = w
            expect_dir = False
            continue
        if expect_file:
            out_file = w
            expect_file = False
            continue
        v = w.value
        if not opts_done and w.known and v == "--":
            opts_done = True
            operands.extend(rest[i:])
            break
        if not opts_done and v.startswith("--"):
            opt_name, has_eq, opt_val, bad_name = _long_opt_parts(w)
            if bad_name:
                return _check_target_words("cpio", [Word("", w.raw, False, False)], cwds, scope)
            if opt_name == "--directory":
                if has_eq:
                    dir_word = w._replace(value=opt_val)
                else:
                    expect_dir = True
            elif opt_name == "--file":
                if has_eq:
                    out_file = w._replace(value=opt_val)
                else:
                    expect_file = True
            elif w.known:
                if v == "--extract":
                    mode_extract = True
                elif v == "--create":
                    mode_create = True
                elif v == "--pass-through":
                    mode_pass = True
                elif v == "--list":
                    mode_list = True
            continue
        if not opts_done and v.startswith("-") and v != "-":
            prefix, letter, after, bad_short = _split_short_opt_val(v[1:], "DFO")
            if bad_short:
                return _check_target_words("cpio", [Word("", w.raw, False, False)], cwds, scope)
            if "t" in prefix:
                mode_list = True
            if "i" in prefix:
                mode_extract = True
            if "o" in prefix:
                mode_create = True
            if "p" in prefix:
                mode_pass = True
            if letter == "D":
                if after:
                    dir_word = w._replace(value=after)
                else:
                    expect_dir = True
            elif letter in ("F", "O"):
                if after:
                    out_file = w._replace(value=after)
                else:
                    expect_file = True
            continue
        operands.append(w)
    if expect_dir:
        dir_word = Word("", "", False, False)
    if expect_file:
        out_file = Word("", "", False, False)
    if dir_word is not None and not dir_word.known:
        return _check_target_words("cpio", [dir_word], cwds, scope)
    if out_file is not None and not out_file.known:
        return _check_target_words("cpio", [out_file], cwds, scope)
    if mode_list:
        return None
    if mode_extract:
        target = dir_word if dir_word is not None else Word(".", ".", True, False)
        return _check_target_words("cpio", [target], cwds, scope)
    if mode_create and out_file is not None:
        return _check_target_words("cpio", [out_file], cwds, scope)
    if mode_pass and operands:
        return _check_target_words("cpio", [operands[-1]], cwds, scope)
    return None


def _curl_scope_problem(
    rest: List[Word],
    cwds: Sequence[Optional[str]],
    scope: Scope,
) -> Optional[str]:
    targets: List[Word] = []
    out_dir: Optional[Word] = None
    remote_name = False
    i = 0
    opts_done = False
    expect_output = False
    expect_outdir = False
    while i < len(rest):
        w = rest[i]
        i += 1
        if expect_output:
            targets.append(w)
            expect_output = False
            continue
        if expect_outdir:
            out_dir = w
            expect_outdir = False
            continue
        v = w.value
        if not opts_done and w.known and v == "--":
            opts_done = True
            continue
        if opts_done or not v.startswith("-") or v == "-":
            continue
        if v.startswith("--"):
            opt_name, has_eq, opt_val, bad_name = _long_opt_parts(w)
            if bad_name:
                return _check_target_words("curl", [Word("", w.raw, False, False)], cwds, scope)
            if opt_name == "--output":
                if has_eq:
                    targets.append(w._replace(value=opt_val))
                else:
                    expect_output = True
            elif opt_name == "--output-dir":
                if has_eq:
                    out_dir = w._replace(value=opt_val)
                else:
                    expect_outdir = True
            elif w.known and opt_name in ("--remote-name", "--remote-name-all"):
                remote_name = True
            continue
        prefix, letter, after, bad_short = _split_short_opt_val(v[1:], "o")
        if "O" in prefix:
            remote_name = True
        if bad_short:
            return _check_target_words("curl", [Word("", w.raw, False, False)], cwds, scope)
        if letter == "o":
            if after:
                targets.append(w._replace(value=after))
            else:
                expect_output = True
    if expect_output:
        targets.append(Word("", "", False, False))
    if expect_outdir:
        out_dir = Word("", "", False, False)
    if out_dir is not None and not out_dir.known:
        return _check_target_words("curl --output-dir", [out_dir], cwds, scope)
    non_stdout = [t for t in targets if not (t.known and t.value == "-")]
    if non_stdout:
        if out_dir is not None:
            resolved_targets: List[Word] = []
            for t in non_stdout:
                if t.known and not _is_abs(t.value):
                    resolved_targets.append(t._replace(value=os.path.join(out_dir.value, t.value)))
                else:
                    resolved_targets.append(t)
            non_stdout = resolved_targets
        prob = _check_target_words("curl", non_stdout, cwds, scope)
        if prob:
            return prob
    if remote_name:
        dest_dir = out_dir if out_dir is not None else Word(".", ".", True, False)
        return _check_target_words("curl -O", [dest_dir], cwds, scope)
    return None


def _wget_scope_problem(
    rest: List[Word],
    cwds: Sequence[Optional[str]],
    scope: Scope,
) -> Optional[str]:
    targets: List[Word] = []
    dir_prefix: Optional[Word] = None
    spider = False
    has_operands = False
    i = 0
    opts_done = False
    expect_output = False
    expect_dirprefix = False
    while i < len(rest):
        w = rest[i]
        i += 1
        if expect_output:
            targets.append(w)
            expect_output = False
            continue
        if expect_dirprefix:
            dir_prefix = w
            expect_dirprefix = False
            continue
        v = w.value
        if not opts_done and w.known and v == "--":
            opts_done = True
            if i < len(rest):
                has_operands = True
            break
        if not opts_done and v.startswith("-") and v != "-":
            if v.startswith("--"):
                opt_name, has_eq, opt_val, bad_name = _long_opt_parts(w)
                if bad_name:
                    return _check_target_words("wget", [Word("", w.raw, False, False)], cwds, scope)
                if w.known and opt_name == "--spider":
                    spider = True
                elif opt_name == "--output-document":
                    if has_eq:
                        targets.append(w._replace(value=opt_val))
                    else:
                        expect_output = True
                elif opt_name == "--directory-prefix":
                    if has_eq:
                        dir_prefix = w._replace(value=opt_val)
                    else:
                        expect_dirprefix = True
                continue
            _prefix, letter, after, bad_short = _split_short_opt_val(v[1:], "OP")
            if bad_short:
                return _check_target_words("wget", [Word("", w.raw, False, False)], cwds, scope)
            if letter == "P":
                if after:
                    dir_prefix = w._replace(value=after)
                else:
                    expect_dirprefix = True
            elif letter == "O":
                if after:
                    targets.append(w._replace(value=after))
                else:
                    expect_output = True
            continue
        has_operands = True
    if expect_output:
        targets.append(Word("", "", False, False))
    if expect_dirprefix:
        dir_prefix = Word("", "", False, False)
    if dir_prefix is not None and not dir_prefix.known:
        return _check_target_words("wget -P", [dir_prefix], cwds, scope)
    if spider:
        return None
    if targets:
        non_stdout = [t for t in targets if not (t.known and t.value == "-")]
        if not non_stdout:
            return None
        return _check_target_words("wget", non_stdout, cwds, scope)
    if has_operands:
        dest_dir = dir_prefix if dir_prefix is not None else Word(".", ".", True, False)
        return _check_target_words("wget", [dest_dir], cwds, scope)
    return None


def _bash_scope_problem(seg: Segment, seq: List[Word], cwds: Sequence[Optional[str]],
                        env: Env, state_dir: Optional[str], scope: Scope) -> Optional[str]:
    """Enforce active-phase allowed_paths on non-git Bash commands when scope lock is active."""
    if not seq or not seq[0].known:
        return None
    b0 = _norm_cmd(seq[0].value)
    if b0 in DATA_ONLY_CMDS or b0 == "git":
        return None
    if b0 == "find" and any(w.known and w.value == "-delete" for w in seq[1:]):
        roots, _ = _find_roots(seq[1:])
        prob = _check_target_words("find -delete", roots, cwds, scope)
        if prob:
            return prob
    for cmd_seq in _launched_cmds(seq):
        if not cmd_seq or not cmd_seq[0].known:
            continue
        name = _norm_cmd(cmd_seq[0].value)
        if name in DATA_ONLY_CMDS or name == "git":
            continue
        rest = cmd_seq[1:]
        if name == "sed":
            prob = _sed_scope_problem(rest, cwds, scope)
            if prob:
                return prob
            continue
        if name == "perl":
            prob = _perl_scope_problem(rest, cwds, scope)
            if prob:
                return prob
            continue
        if name in ("awk", "gawk", "mawk", "nawk"):
            prob = _awk_scope_problem(rest, cwds, scope)
            if prob:
                return prob
            continue
        if name == "patch":
            prob = _patch_scope_problem(rest, seg.redirects, seg.redirect_kinds, cwds, env, scope)
            if prob:
                return prob
            continue
        if name == "tar":
            prob = _tar_scope_problem(rest, cwds, state_dir, scope)
            if prob:
                return prob
            continue
        if name in ("unzip", "7z", "7za", "7zz", "cpio", "curl", "wget"):
            prob = _archive_download_scope_problem(name, rest, cwds, state_dir, scope)
            if prob:
                return prob
            continue
        if name not in WRITE_CMDS:
            continue
        if name == "dd":
            dd_targets = [x._replace(value=x.value[3:]) if (x.known and x.value.startswith("of=")) else x
                          for x in rest if not x.known or x.value.startswith("of=")]
            prob = _check_target_words("dd", dd_targets, cwds, scope)
            if prob:
                return prob
            continue
        # Parse options & operands uniformly for copy/move/tee/delete/mkdir/chmod/chown/touch/truncate
        t_dir: Optional[Word] = None
        operands: List[Word] = []
        opts_done = False
        skip_next = False
        value_short = {
            "cp": "tS", "install": "tSgmog", "ln": "tS", "mv": "tS", "rsync": "",
            "mkdir": "m", "truncate": "sr", "touch": "dtr", "shred": "ns",
        }.get(name, "")
        for x in rest:
            if skip_next:
                skip_next = False
                continue
            if not opts_done and x.known and x.value == "--":
                opts_done = True
                continue
            if not opts_done and x.known and x.value.startswith("-") and x.value != "-":
                xv = x.value
                if name in ("cp", "install", "ln", "mv"):
                    if xv in ("-t", "--target-directory"):
                        t_dir = Word("", "", False, False)  # sentinel: capture next token
                        continue
                    if xv.startswith("--target-directory="):
                        t_dir = x._replace(value=xv[19:])
                        continue
                    if xv.startswith("-t") and len(xv) > 2:
                        t_dir = x._replace(value=xv[2:])
                        continue
                if name == "cp" and xv in ("--suffix",):
                    skip_next = True
                elif name == "mkdir" and xv in ("--mode",):
                    skip_next = True
                elif name == "truncate" and xv in ("--size", "--reference"):
                    skip_next = True
                elif name == "touch" and xv in ("--date", "--time", "--reference"):
                    skip_next = True
                elif not xv.startswith("--") and xv[-1] in value_short:
                    skip_next = True
                continue
            if t_dir is not None and not t_dir.known and t_dir.value == "":
                t_dir = x
                continue
            operands.append(x)
        targets: List[Word] = []
        if name in ("cp", "install", "ln", "rsync"):
            if t_dir is not None:
                targets = [t_dir]
            elif operands:
                targets = [operands[-1]]
        elif name == "mv":
            targets = ([t_dir] if t_dir is not None else []) + operands
        elif name in ("chmod", "chown"):
            has_ref = any(x.known and x.value.startswith("--reference=") for x in rest)
            targets = operands if has_ref else operands[1:]
        else:
            targets = operands
        prob = _check_target_words(name, targets, cwds, scope)
        if prob:
            return prob
    return None


def _check_cli_authority(argv: List[str], cwds: Sequence[Optional[str]]) -> Optional[str]:
    """Enforce AskUserQuestion authorization requirements on sanctioned ledger-cli calls."""
    sanc = sanctioned(argv)
    known = [c for c in cwds if c is not None]
    cwd = known[0] if known else None
    sub = sanc[1] if (sanc and sanc[0] == "cli") else None
    if sub is None:
        if not invokes_ledger_cli(argv, cwd):
            return None
        for t in argv[1:]:
            if not t.startswith("-"):
                if "deactivate".startswith(t) and len(t) >= 3:
                    sub = "deactivate"
                elif "log-adr".startswith(t) and len(t) >= 3:
                    sub = "log-adr"
                break
    if sub is None:
        return None
    if len(sub) >= 3 and "deactivate".startswith(sub):
        has_abandon = any(a == "--abandon" or (a.startswith("--ab") and "--abandon".startswith(a))
                          for a in argv)
        has_auth = any(a == "--prompt" or a.startswith("--prompt=")
                       or a == "--adr" or a.startswith("--adr=") for a in argv)
        if has_abandon and not has_auth:
            return (Reason("pe.guards.cli_authority_deactivate_abandon", "deactivate --abandon requires human authorization via AskUserQuestion "
                    "(--prompt latest|<seq> or --adr <ADR-ID>)."))
    if len(sub) >= 3 and "log-adr".startswith(sub):
        if any(a == "--unverified-verbatim" or (len(a) >= 5 and "--unverified-verbatim".startswith(a))
               for a in argv):
            trigger = None
            patch_arg = None
            idx = 0
            while idx < len(argv):
                a = argv[idx]
                if a == "--trigger" and idx + 1 < len(argv):
                    trigger = argv[idx + 1]
                    idx += 2
                    continue
                if a.startswith("--trigger="):
                    trigger = a.partition("=")[2]
                elif a == "--patch" and idx + 1 < len(argv):
                    patch_arg = argv[idx + 1]
                    idx += 2
                    continue
                elif a.startswith("--patch="):
                    patch_arg = a.partition("=")[2]
                idx += 1
            if trigger in ("scope_change", "invariant_amendment"):
                return (Reason("pe.guards.cli_authority_log_adr_trigger", f"log-adr --trigger {trigger} may not use --unverified-verbatim; cite a "
                        "verified AskUserQuestion answer (--prompt latest|<seq> or --excerpt-stdin)."))
            if patch_arg is not None:
                if patch_arg == "-" or not cwd:
                    return (Reason("pe.guards.cli_authority_log_adr_patch_unverified", "log-adr with --patch cannot use --unverified-verbatim; cite a "
                            "verified AskUserQuestion answer (--prompt latest|<seq> or --excerpt-stdin)."))
                import json
                from .ledger import WEAKENING_OPS
                pfile = resolve(patch_arg, cwd)
                try:
                    with open(pfile, encoding="utf-8") as fh:
                        ops = json.load(fh)
                except _JSON_ERRORS:
                    return (Reason("pe.guards.cli_authority_log_adr_patch_verified", "log-adr with --patch could not be verified at PreToolUse; weakening "
                            "ops require a verified AskUserQuestion answer (do not pass --unverified-verbatim)."))
                if isinstance(ops, list) and any(
                    isinstance(o, dict) and o.get("op") in WEAKENING_OPS for o in ops
                ):
                    return (Reason("pe.guards.cli_authority_weakening_adr", "weakening ADR patch ops require a verified AskUserQuestion answer "
                            "(--prompt latest|<seq> or --excerpt-stdin), never --unverified-verbatim."))
    return None


def _check_bash_toks(toks: List[Tok], cwds: List[Optional[str]], state_dir: Optional[str],
                     agent_type: str, depth: int, ifs: bool = False,
                     heredoc_bodies: Sequence[str] = (),
                     scope: Optional[Scope] = None) -> Optional[str]:
    segs = segments(toks)
    for seg in segs:
        _strip_keywords(seg)
    env = _shell_env(segs, cwds)
    cwds = _cd_candidates(segs, cwds, env)
    env = _shell_env(segs, cwds)
    known = [c for c in cwds if c is not None]
    cwd = known[0]
    # ONE expansion of every simple command (wrappers included) feeds every rule below.
    seqs = [_strip_word_wrappers(_expand_words(seg.wrappers + seg.argv,
                                               seg.wrapper_kinds + seg.argv_kinds, env, cwds))
            for seg in segs]
    # Restriction first, with the broad detector over the whole line; then the strict exemption.
    if not _matches_agent_type(agent_type, "phase-verifier") and command_may_record_verdict(
            [[w.value for w in q] for q in seqs if q], cwd,
            [[not w.known for w in q] for q in seqs if q], heredoc_bodies):
        return Reason("pe.guards.bash_toks_record_verdict", _RECORD_VERDICT_REASON)
    for seg, seq in zip(segs, seqs):
        if not (seg.argv or seg.redirects or seg.wrappers):
            continue  # assignment-only segment ('X=1;'): check_bash has always skipped these
        for a, ak in zip(seg.assignments, seg.assignment_kinds or [""] * len(seg.assignments)):
            name, _eq, value = a.partition("=")
            vals = _assignment_values(value, (ak or "u" * len(a))[len(name) + 1:], env, cwds)
            for text in [a] + [f"{name}={v}" for v in vals or []]:
                if re.match(r"^(HUSKY|LEFTHOOK)=['\"]?(0|false)", text):
                    return Reason("pe.guards.bash_toks_disables_git", f"'{a}' disables git hooks.")
                if "core.hookspath" in text.lower():
                    return Reason("pe.guards.bash_toks_changing_core", "changing core.hooksPath disables git hooks.")
                if name == "GIT_CONFIG_PARAMETERS" or re.fullmatch(r"GIT_CONFIG_KEY_\d+", name):
                    low_t = text.lower()
                    for dkey in _DANGEROUS_GIT_CONFIG_EXACT:
                        if dkey in low_t:
                            return Reason("pe.guards.bash_toks_setting_execute_arbitrary_programs", f"{name} setting '{dkey}' can execute arbitrary programs.")
                    for dpfx in _DANGEROUS_GIT_CONFIG_PREFIXES:
                        if dpfx in low_t:
                            return Reason("pe.guards.bash_toks_setting_execute_arbitrary_programs_2", f"{name} setting '{dpfx}*' can execute arbitrary programs.")
        for (op, raw_target), tk in zip(seg.redirects, seg.redirect_kinds):
            if ">" not in op or not raw_target or raw_target.isdigit() or raw_target == "-":
                continue
            if raw_target == "/dev/null" or (_is_win() and raw_target.lower() == "nul"):
                continue
            # zsh MULTIOS writes to every word a brace/glob target expands to.
            targets = _word_strings(raw_target, tk, env, cwds)
            for target in targets if targets is not None else [raw_target]:
                if target and not target.isdigit() and target != "-" and target != "/dev/null" \
                        and _mentions_protected_any(target, known, state_dir):
                    return Reason("pe.guards.bash_toks_shell_redirection_protected", f"shell redirection into protected path '{target}'.")
            op_paths = _operand_paths(raw_target, tk, env, cwds)
            if scope is not None and op_paths is None:
                return (Reason("pe.guards.bash_toks_shell_redirection_target", f"scope lock: shell redirection target '{raw_target}' can't be resolved "
                        "to verify it stays inside allowed_paths; write the path out."))
            for p in op_paths or []:
                what = destroys_protected_reason(p, state_dir)
                if what:
                    return Reason("pe.guards.bash_toks_shell_redirection", f"shell redirection into '{p}' ({what}).")
                if scope is not None:
                    sv = _scope_violation(p, scope)
                    if sv:
                        return Reason("pe.guards.bash_toks_redirection_target", f"scope lock: redirection target {sv}.")
        if not seq:
            continue
        argv = [w.value for w in seq]
        base = _norm_cmd(argv[0])
        if not _resolved(seq[0]):
            return (Reason("pe.guards.bash_toks_command_word", f"the command word '{seq[0].raw}' can't be resolved to one literal command (an "
                    "unknown variable, a substitution, or a variable with several values), so the "
                    "guard can't tell what would run. Write the command name out."))
        auth_err = _check_cli_authority(argv, cwds)
        if auth_err:
            return auth_err
        if sanctioned(argv):
            continue
        reason = (_destructive_problem(seq, cwds, state_dir, ifs)
                  or _unknown_command_problem(seq, cwds, state_dir)
                  or _nested_shell_problem(seq, cwds, state_dir, agent_type, depth, ifs, scope=scope))
        if reason:
            return reason
        if scope is not None:
            reason = _bash_scope_problem(seg, seq, cwds, env, state_dir, scope)
            if reason:
                return reason
        if base == "git":
            reason = (_check_git(argv, cwd, state_dir, scope=scope, redirects=seg.redirects,
                                 redirect_kinds=seg.redirect_kinds, env=env, cwds=cwds)
                      or _git_unknown_arg_problem(seq))
            if reason:
                return reason
            continue
        if base not in DATA_ONLY_CMDS:
            # git run by another program (xargs, timeout, nice -n 5, find -exec, ...).
            for i in range(1, len(argv)):
                if _norm_cmd(argv[i]) == "git" and _resolved(seq[i]):
                    reason = (_check_git(argv[i:], cwd, state_dir, scope=scope,
                                         redirects=seg.redirects, redirect_kinds=seg.redirect_kinds,
                                         env=env, cwds=cwds)
                              or _git_unknown_arg_problem(seq[i:]))
                    if reason:
                        return reason
        args = [a for a in argv[1:] if not a.startswith("-")]
        if base in WRITE_CMDS and any(_mentions_protected_any(a, known, state_dir) for a in args):
            return Reason("pe.guards.bash_toks_targets_protected", f"'{base}' targets a protected plan-engine/Claude path.")
        if base in ("sed", "perl") and any(t.startswith("-i") or t == "--in-place" for t in argv) \
                and any(_mentions_protected_any(a, known, state_dir) for a in args):
            return Reason("pe.guards.bash_toks_place_edit", f"in-place '{base}' edit of a protected path.")
        if base == "find" and FIND_DANGER & set(argv) \
                and any(_mentions_protected_any(a, known, state_dir) for a in args):
            return Reason("pe.guards.bash_toks_find_delete", "find -delete/-exec on a protected path.")
        if (base == "py" or base.rstrip("0123456789.") in INTERPRETERS) and any(t in ("-c", "-e") for t in argv):
            if any(_mentions_protected_any(t, known, state_dir) for t in argv[1:] if len(t) > 3) \
                    or any(m in " ".join(argv) for m in STATE_FILE_MARKERS):
                return (Reason("pe.guards.bash_toks_inline_code", f"inline {base} code touching a protected plan-engine/Claude path. To read "
                        "plan state, use the Read tool, jq on the file, or "
                        "python3 \"$PLAN_ENGINE_CLI\" status --json."))
    return None


def _destructive_problem(seq: List[Word], cwds: Sequence[Optional[str]],
                         state_dir: Optional[str], ifs: bool = False) -> Optional[str]:
    """A reason if any write command in the expanded command (at any word, see above) deletes,
    moves or overwrites a protected path, or (ANCESTOR_CMDS, find -delete/-exec) an ancestor of one,
    or if a delete/move operand can't be evaluated."""
    if not seq:
        return None
    b0 = _norm_cmd(seq[0].value)
    if b0 in DATA_ONLY_CMDS or b0 == "git":
        return None
    for i, w in enumerate(seq):
        name = _norm_cmd(w.value)
        if not w.known or (name not in WRITE_CMDS and name != "find"):
            continue
        rest = seq[i + 1:]
        ops: List[Word] = []
        if name == "find":
            if not any(x.value in FIND_DANGER for x in rest):
                continue
            if ifs and any("$" in x.raw or "`" in x.raw for x in rest):
                return (Reason("pe.guards.destructive_find_delete", "find -delete/-exec with an operand from an expansion while IFS may not be "
                        "the default; write the operands out."))
            ops = [x for x in rest if not x.known or not (
                x.value.startswith("-") or x.value in ("!", "(", ")", ",", ";", "+", "{}"))]
            strict = ancestors = True
        else:
            if ifs and name in REMOVE_CMDS:
                for x in rest:   # options included: IFS=:; X=-rf:$HOME; rm $X
                    if "$" in x.raw or "`" in x.raw:
                        return (Reason("pe.guards.destructive_operand_comes", f"'{name}' operand '{x.raw}' comes from an expansion while IFS may not "
                                "be the default (the command mentions IFS or the environment sets "
                                "it), so the guard can't tell how it splits. Write the operands out."))
            opts_done = False
            for x in rest:
                if x.known and not opts_done and x.value == "--":
                    opts_done = True
                    continue
                if x.known and not opts_done and x.value.startswith("-") and x.value != "-":
                    continue
                if name == "dd":
                    if x.known and x.value.startswith("of="):
                        ops.append(x._replace(value=x.value[3:]))
                    elif not x.known:
                        ops.append(x)
                    continue
                ops.append(x)
            strict, ancestors = name in REMOVE_CMDS, name in ANCESTOR_CMDS
            if strict and any(_norm_cmd(x.value) in _ARGS_FROM_INPUT for x in seq[:i]):
                return (Reason("pe.guards.destructive_run_xargs", f"'{name}' run by xargs/parallel takes its operands from input, which the guard "
                        "can't see; a delete or move of a protected path or an ancestor of one must be "
                        "blocked. Use find ... -delete or list the paths."))
        for x in ops:
            paths = _word_paths(x, cwds)
            if paths is None:
                if strict:
                    return (Reason("pe.guards.destructive_operand_tell", f"'{name}' operand '{x.raw}': the guard can't tell which path it names "
                            "(an unknown variable, a substitution, or a relative path after a cd it "
                            "can't follow), and a delete or move of a protected path or of an "
                            "ancestor of one must be blocked. Write the path out."))
                continue
            for p in paths:
                what = (destroys_protected_reason(p, state_dir) if ancestors
                        else protected_reason(p, state_dir))
                if what:
                    return Reason("pe.guards.destructive_delete_move", f"'{name}' would delete, move or overwrite '{p}' ({what}).")
    return None


def _unknown_command_problem(seq: List[Word], cwds: Sequence[Optional[str]],
                             state_dir: Optional[str]) -> Optional[str]:
    """A word whose value can't be known, after the command word of a program that may run its
    arguments (xargs "$R" ..., timeout 9 $(...) ..., find -exec "$R" ...), may itself be a command.
    Refuse if what follows it is something a destructive or git command would act on dangerously:
    a protected path or an ancestor of one, or a hook-skip option."""
    if not seq or _norm_cmd(seq[0].value) in DATA_ONLY_CMDS:
        return None
    for i, w in enumerate(seq[1:], 1):
        if w.known:
            continue
        after = [x.value for x in seq[i + 1:] if x.known]
        short_n = any(re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", a) for a in after)
        for x in seq[i + 1:]:
            if not x.known:
                continue
            if hook_skip_spelling(x.value) or (short_n and x.value in HOOK_SKIP_SHORT):
                return (Reason("pe.guards.unknown_command_resolved_followed", f"'{w.raw}' can't be resolved to a command and is followed by a hook-skip "
                        f"option ('{x.value}'); write the command out."))
            if x.value.startswith("-"):
                continue
            for p in _word_paths(x, cwds) or []:
                what = destroys_protected_reason(p, state_dir)
                if what:
                    return (Reason("pe.guards.unknown_command_resolved_follows", f"'{w.raw}' can't be resolved to a command and '{p}' follows it ({what}); "
                            "if it were rm, mv, cp or similar, it would destroy that path. Write the "
                            "command out."))
    return None


_OPAQUE_WIN_WRAPPERS = frozenset({"cmd", "powershell", "pwsh", "wsl", "cscript", "wscript"})
_WIN_WRITE_VERBS = frozenset({
    "del", "erase", "rd", "rmdir", "move", "copy", "ren", "rename", "mkdir", "md",
    "remove-item", "ri", "set-content", "sc", "add-content", "ac", "out-file",
    "new-item", "ni", "copy-item", "cpi", "move-item", "mi", "clear-content", "clc",
    "rename-item", "rni",
})
_WIN_PROTECTED_MARKERS = STATE_FILE_MARKERS + (
    ".claude/verify-state", ".git/hooks", ".git/config", "core.hookspath", "--no-verify",
)


def _split_ps_opt(tok: str) -> Optional[Tuple[str, Optional[str]]]:
    if not tok or tok[0] not in ("-", "/"):
        return None
    body = tok[1:]
    if ":" in body:
        opt, val = body.split(":", 1)
        return opt.lower(), val
    return body.lower(), None


def _is_ps_encoded_opt(tok: str) -> bool:
    parsed = _split_ps_opt(tok)
    if parsed is None:
        return False
    low = parsed[0]
    return low in ("e", "ec", "ea") or (
        len(low) >= 2 and ("encodedcommand".startswith(low) or "encodedarguments".startswith(low))
    )


def _is_ps_command_opt(tok: str) -> bool:
    parsed = _split_ps_opt(tok)
    if parsed is None:
        return False
    low = parsed[0]
    return low == "c" or (len(low) >= 2 and "command".startswith(low))


def _is_ps_file_opt(tok: str) -> bool:
    parsed = _split_ps_opt(tok)
    if parsed is None:
        return False
    low = parsed[0]
    return low == "f" or (len(low) >= 2 and "file".startswith(low))


_PS_ZERO_ARG_EXACT = frozenset(("h", "?", "help", "l", "s", "sshs", "mta", "sta", "noni"))
_PS_ZERO_ARG_PREFIX3 = ("noexit", "nologo", "noprofile", "noninteractive", "interactive", "login")
_PS_ONE_ARG_EXACT = frozenset(("ep", "w", "wd", "of", "if", "v"))
_PS_ONE_ARG_PREFIX2 = (
    "executionpolicy", "windowstyle", "workingdirectory", "outputformat",
    "version", "settingsfile", "custompipename", "psconsolefile",
)
_PS_ONE_ARG_PREFIX3 = ("inputformat", "configurationname", "configurationfile")


def _is_ps_zero_arg_opt(opt: str) -> bool:
    if opt in _PS_ZERO_ARG_EXACT:
        return True
    return len(opt) >= 3 and any(p.startswith(opt) for p in _PS_ZERO_ARG_PREFIX3)


def _is_ps_one_arg_opt(opt: str) -> bool:
    if opt in _PS_ONE_ARG_EXACT:
        return True
    if len(opt) >= 2 and any(p.startswith(opt) for p in _PS_ONE_ARG_PREFIX2):
        return True
    return len(opt) >= 3 and any(p.startswith(opt) for p in _PS_ONE_ARG_PREFIX3)


def _win_shell_payload_problem(
    shell_name: str,
    code: str,
    cwds: List[Optional[str]],
    state_dir: Optional[str],
    agent_type: str,
    depth: int,
    ifs: bool,
    scope: Optional[Scope],
) -> Optional[str]:
    norm_code = code.replace("\\", "/")
    low_code = norm_code.lower()
    for m in _WIN_PROTECTED_MARKERS:
        if m in low_code:
            return Reason("pe.guards.win_shell_payload_code_references", f"in '{shell_name}' code: references protected marker '{m}'.")
    known = [c for c in cwds if c is not None]
    try:
        tokens = shlex.split(norm_code)
    except ValueError:
        tokens = norm_code.split()
    has_win_write = False
    for tok in tokens:
        clean_tok = tok.strip("\"'")
        if clean_tok.lower() in _WIN_WRITE_VERBS:
            has_win_write = True
        if clean_tok and not clean_tok.startswith("-") and not (clean_tok.startswith("/") and len(clean_tok) <= 3):
            if any(_mentions_protected(clean_tok, c, state_dir) for c in known):
                return Reason("pe.guards.win_shell_payload_code_targets", f"in '{shell_name}' code: '{clean_tok}' targets a protected path.")
            for c in known:
                try:
                    resolved = resolve(clean_tok, c)
                except _PATH_ERRORS:
                    resolved = ""
                if resolved:
                    what = destroys_protected_reason(resolved, state_dir)
                    if what and has_win_write:
                        return Reason("pe.guards.win_shell_payload_code", f"in '{shell_name}' code: '{resolved}' ({what}).")
    if scope is not None and (has_win_write or ">" in norm_code):
        return (
            Reason("pe.guards.win_shell_payload_executes_redirection", f"scope lock: '{shell_name}' executes a write/redirection whose targets cannot be "
            "verified against allowed_paths.")
        )
    if depth >= CHECK_BASH_MAX_DEPTH:
        return (
            Reason("pe.guards.win_shell_payload_code_nested", f"shell code nested more than {CHECK_BASH_MAX_DEPTH} levels deep ({shell_name}) "
            "can't be checked; run the command directly.")
        )
    reason = _check_bash_text(norm_code, cwds, state_dir, agent_type, depth + 1, ifs, scope=scope)
    if reason:
        return Reason("pe.guards.win_shell_payload_code_run", f"in the code run by '{shell_name}': {reason}")
    return None


def _opaque_win_shell_problem(
    name: str,
    args: Sequence[Word],
    cwds: List[Optional[str]],
    state_dir: Optional[str],
    agent_type: str,
    depth: int,
    ifs: bool,
    scope: Optional[Scope],
) -> Optional[str]:
    known = [c for c in cwds if c is not None]
    if name in ("cscript", "wscript", "wsl"):
        if scope is not None:
            return Reason("pe.guards.opaque_win_shell_windows_wrapper", f"scope lock: '{name}' is an opaque Windows wrapper whose targets cannot be verified.")
        for w in args:
            if w.known:
                norm_v = w.value.replace("\\", "/")
                if any(m in norm_v.lower() for m in _WIN_PROTECTED_MARKERS):
                    return Reason("pe.guards.opaque_win_shell_argument_references", f"'{name}' argument '{w.value}' references a protected path.")
                if any(_mentions_protected(norm_v, c, state_dir) for c in known):
                    return Reason("pe.guards.opaque_win_shell_argument_targets", f"'{name}' argument '{w.value}' targets a protected path.")
        return None
    if name == "cmd":
        saw_c = False
        code_parts: List[str] = []
        unk_code = False
        for w in args:
            if not w.known:
                unk_code = True
                continue
            norm_w = w.value[1:] if w.value.startswith("//") else w.value
            low = norm_w.lower()
            if not saw_c:
                if low == "/k":
                    if scope is not None:
                        return Reason("pe.guards.opaque_win_shell_cmd_windows_wrapper_commands", "scope lock: 'cmd /k' is an opaque Windows wrapper whose commands cannot be verified.")
                    continue
                if low == "/c":
                    saw_c = True
                    continue
                if low.startswith("/c") and len(norm_w) > 2:
                    saw_c = True
                    code_parts.append(norm_w[2:])
                    continue
                if low.startswith("/k") and len(norm_w) > 2:
                    if scope is not None:
                        return Reason("pe.guards.opaque_win_shell_cmd_windows_wrapper_commands_2", "scope lock: 'cmd /k' is an opaque Windows wrapper whose commands cannot be verified.")
                    code_parts.append(norm_w[2:])
                    continue
                if low.startswith("/"):
                    continue
                if scope is not None:
                    return Reason("pe.guards.opaque_win_shell_cmd_without_windows_wrapper", "scope lock: 'cmd' without '/c' is an opaque Windows wrapper.")
                code_parts.append(w.value)
            else:
                code_parts.append(w.value)
        if not saw_c and scope is not None:
            return Reason("pe.guards.opaque_win_shell_cmd_without_windows_wrapper_2", "scope lock: 'cmd' without '/c' is an opaque Windows wrapper.")
        if unk_code and scope is not None:
            return Reason("pe.guards.opaque_win_shell_cmd_code", "scope lock: 'cmd' code cannot be resolved to verify allowed_paths.")
        if code_parts:
            return _win_shell_payload_problem(
                name, " ".join(code_parts), cwds, state_dir, agent_type, depth, ifs, scope
            )
        return None
    # powershell / pwsh
    saw_enc = False
    saw_file = False
    file_vals: List[str] = []
    cmd_parts: List[str] = []
    unk_cmd = False
    unk_opt: Optional[str] = None
    j = 0
    while j < len(args):
        w = args[j]
        if not w.known:
            unk_cmd = True
            j += 1
            continue
        v = w.value
        if v in ("--", "--%"):
            if j + 1 < len(args):
                if not saw_file:
                    cmd_parts.extend(x.value for x in args[j + 1:] if x.known)
                    if any(not x.known for x in args[j + 1:]):
                        unk_cmd = True
            if scope is not None and v == "--%":
                unk_opt = v
            break
        parsed = _split_ps_opt(v)
        if parsed is not None:
            opt, colon_val = parsed
            if _is_ps_encoded_opt(v):
                saw_enc = True
                j += 1 if colon_val is not None else 2
                continue
            if _is_ps_file_opt(v):
                saw_file = True
                if colon_val is not None:
                    file_vals.append(colon_val)
                    j += 1
                else:
                    if j + 1 < len(args) and args[j + 1].known:
                        file_vals.append(args[j + 1].value)
                    j += 2
                continue
            if _is_ps_command_opt(v):
                if colon_val is not None:
                    if colon_val:
                        cmd_parts.append(colon_val)
                    cmd_parts.extend(x.value for x in args[j + 1:] if x.known)
                    if any(not x.known for x in args[j + 1:]):
                        unk_cmd = True
                elif j + 1 < len(args):
                    if not args[j + 1].known:
                        unk_cmd = True
                    else:
                        cmd_parts.extend(x.value for x in args[j + 1:] if x.known)
                        if any(not x.known for x in args[j + 1:]):
                            unk_cmd = True
                break
            if _is_ps_zero_arg_opt(opt):
                j += 1
                continue
            if _is_ps_one_arg_opt(opt):
                if colon_val is None and j + 1 < len(args) and not args[j + 1].known:
                    unk_cmd = True
                j += 1 if colon_val is not None else 2
                continue
            unk_opt = v
            j += 1
            continue
        cmd_parts.extend(x.value for x in args[j:] if x.known)
        if any(not x.known for x in args[j:]):
            unk_cmd = True
        break
    if saw_enc and scope is not None:
        return Reason("pe.guards.opaque_win_shell_encodedcommand_enc", f"scope lock: '{name}' with -EncodedCommand/-enc cannot be verified against allowed_paths.")
    if saw_file and scope is not None:
        return Reason("pe.guards.opaque_win_shell_file_verified", f"scope lock: '{name}' with -File cannot be verified against allowed_paths.")
    if unk_opt is not None and scope is not None:
        return Reason("pe.guards.opaque_win_shell_option_safely", f"scope lock: '{name}' option '{unk_opt}' cannot be safely parsed to verify allowed_paths.")
    if unk_cmd and scope is not None:
        return Reason("pe.guards.opaque_win_shell_command_resolved", f"scope lock: '{name}' command cannot be resolved to verify allowed_paths.")
    for fv in file_vals:
        norm_fv = fv.replace("\\", "/")
        if any(m in norm_fv.lower() for m in _WIN_PROTECTED_MARKERS):
            return Reason("pe.guards.opaque_win_shell_file_target_references", f"'{name}' -File target '{fv}' references a protected path.")
        if any(_mentions_protected(norm_fv, c, state_dir) for c in known):
            return Reason("pe.guards.opaque_win_shell_file_target_targets", f"'{name}' -File target '{fv}' targets a protected path.")
    if cmd_parts:
        return _win_shell_payload_problem(
            name, " ".join(cmd_parts), cwds, state_dir, agent_type, depth, ifs, scope
        )
    return None


def _nested_shell_problem(seq: List[Word], cwds: List[Optional[str]], state_dir: Optional[str],
                          agent_type: str, depth: int, ifs: bool = False,
                          scope: Optional[Scope] = None) -> Optional[str]:
    """check_bash on the code of `sh/bash/zsh ... -c CODE` and `eval WORDS` anywhere in the expanded
    command (`xargs sh -c`, `find -exec bash -c` included). Code the guard can't know is refused."""
    if not seq or _norm_cmd(seq[0].value) in DATA_ONLY_CMDS:
        return None
    for i, w in enumerate(seq):
        name = _norm_cmd(w.value) if w.known else ""
        if name in _OPAQUE_WIN_WRAPPERS:
            reason = _opaque_win_shell_problem(
                name, seq[i + 1:], cwds, state_dir, agent_type, depth, ifs, scope
            )
            if reason:
                return reason
            continue
        code: Optional[str] = None
        unknown = False
        if name == "eval":
            rest = seq[i + 1:]
            unknown = not all(x.known for x in rest)
            code = " ".join(x.value for x in rest)
        elif name in SHELLS:
            j, has_c, _saw_unk = _scan_shell_c(
                name, [s.value for s in seq], [not s.known for s in seq], i + 1, stop_on_unk=True
            )
            if has_c and j < len(seq):
                code = seq[j].value
                unknown = not seq[j].known
        if code is None:
            continue
        if unknown:
            return (Reason("pe.guards.nested_shell_run_code", f"'{name}' would run code the guard can't know (an unknown variable or a "
                    "substitution); write the code out."))
        if depth >= CHECK_BASH_MAX_DEPTH:
            return (Reason("pe.guards.nested_shell_code_levels", f"shell code nested more than {CHECK_BASH_MAX_DEPTH} levels deep (sh -c, eval) "
                    "can't be checked; run the command directly."))
        reason = _check_bash_text(code, cwds, state_dir, agent_type, depth + 1, ifs, scope=scope)
        if reason:
            return Reason("pe.guards.nested_shell_code_run", f"in the code run by '{name}': {reason}")
    return None


# git's hook-skip options. git parse-options accepts any unique abbreviation of a long option, and
# which abbreviations are unique depends on the subcommand and the git version (`--no-veri` skips
# hooks in git 2.50 commit, `--no-ver` is ambiguous there), so EVERY prefix of the name counts, with
# or without '=value'. A `--no-` negation of an option named `verify` is such a prefix too, and
# `--no-no-verify` (which turns the option off) is not. Short form: -n of commit and am, alone or
# anywhere in a short cluster (git commit -h, git am -h).
HOOK_SKIP_LONG = ("no-verify", "no-post-rewrite")
HOOK_SKIP_SHORT = {"commit": COMMIT_SHORT_VAL, "am": "Cp"}
_HOOK_SKIP_RE = re.compile(
    r"--(?:" + "|".join(re.escape(n[:k]) for n in HOOK_SKIP_LONG for k in range(len(n), 0, -1))
    + r")(?![\w-])")


def hook_skip_spelling(tok: str) -> bool:
    """True if a git long-option token may turn on a hook-skip option (see HOOK_SKIP_LONG)."""
    if not tok.startswith("--"):
        return False
    name = tok[2:].partition("=")[0]
    return bool(name) and any(n.startswith(name) for n in HOOK_SKIP_LONG)


def _alias_problem(key: str, value: Optional[str]) -> Optional[str]:
    """A reason if a git alias definition skips hooks or runs a shell command."""
    if not key.lower().startswith("alias."):
        return None
    if value is None:
        return Reason("pe.guards.alias_git_value", f"git alias '{key}' with a value the guard can't see (--config-env) may skip hooks.")
    v = value.strip()
    if v.startswith("!"):
        return (Reason("pe.guards.alias_git_runs", f"git alias '{key}' runs a shell command ('!...'), which the guard can't check; run "
                "the command directly."))
    words = v.split()
    if any(hook_skip_spelling(t) for t in words) or (
            words and words[0] in HOOK_SKIP_SHORT
            and any(re.fullmatch(r"-[A-Za-z]*n[A-Za-z]*", t) for t in words[1:])):
        return Reason("pe.guards.alias_git_skips", f"git alias '{key}' skips git hooks; fix the failing check instead of bypassing it.")
    return None


def _git_effective_cwds(opts: List[Tuple[str, Optional[str]]], cwd: str,
                        cwds: Optional[Sequence[Optional[str]]]) -> List[Optional[str]]:
    base = list(cwds) if cwds is not None else [cwd]
    for t, v in opts:
        dir_val: Optional[str] = None
        if t == "-C" and v is not None:
            dir_val = v
        elif t.startswith("-C") and len(t) > 2:
            dir_val = t[2:]
        if dir_val is not None:
            if _is_abs(dir_val):
                base = [_canon(dir_val)]
            else:
                base = [None if c is None else _canon(os.path.join(c, dir_val)) for c in base]
    return base


def _check_git_scope(opts: List[Tuple[str, Optional[str]]], sub: Optional[str], args: List[str],
                     cwd: str, cwds: Optional[Sequence[Optional[str]]],
                     redirects: Sequence[Tuple[str, str]], redirect_kinds: Sequence[str],
                     env: Optional[Env], scope: Scope) -> Optional[str]:
    if not sub:
        return None
    git_cwds = _git_effective_cwds(opts, cwd, cwds)
    if sub == "reset":
        for t in args:
            if t == "--":
                break
            if t in ("--hard", "--merge", "--keep"):
                return (Reason("pe.guards.git_scope_reset_discards", f"scope lock: 'git reset {t}' discards uncommitted work across the "
                        "repository during an active plan; revert specific in-scope files instead."))
    elif sub == "clean":
        has_force = False
        has_dry = False
        operands: List[str] = []
        opts_done = False
        for t in args:
            if not opts_done and t == "--":
                opts_done = True
                continue
            if not opts_done and t.startswith("-"):
                if t in ("-f", "--force") or (not t.startswith("--") and "f" in t[1:]):
                    has_force = True
                if t in ("-n", "--dry-run") or (not t.startswith("--") and "n" in t[1:]):
                    has_dry = True
                continue
            operands.append(t)
        if has_force or not has_dry:
            if not operands:
                return (Reason("pe.guards.git_scope_clean_without", "scope lock: 'git clean' without pathspecs deletes untracked/ignored "
                        "files across the repository during an active plan."))
            return _check_scope_paths("git clean", operands, git_cwds, scope)
    elif sub == "stash":
        action: Optional[str] = None
        skip = False
        for t in args:
            if skip:
                skip = False
                continue
            if t == "--":
                break
            if t in ("-m", "--message", "--pathspec-from-file"):
                skip = True
                continue
            if t.startswith("-"):
                continue
            action = t
            break
        if action not in ("list", "show"):
            return (
                Reason("pe.guards.stash_mutating", "scope lock: mutating 'git stash' is disabled for Claude during an active plan "
                "(stash pop/apply cannot be statically verified against allowed_paths). "
                "If pre-existing uncommitted files belong to this phase, use "
                "`transition-phase <Pn> --status in_progress --allow-in-scope-dirty` after confirming "
                "with the user; otherwise ask the user to stash unrelated work in their own shell "
                "(never running ledger-cli.py themselves).")
            )
    elif sub == "checkout":
        if "--" in args:
            idx = args.index("--")
            pathspecs = args[idx + 1:]
            if pathspecs:
                return _check_scope_paths("git checkout", pathspecs, git_cwds, scope)
            return None
        has_force = False
        operands = []
        skip = False
        for t in args:
            if skip:
                skip = False
                continue
            if t in ("-b", "-B", "--orphan"):
                skip = True
                continue
            if t in ("-f", "--force"):
                has_force = True
                continue
            if t.startswith("-"):
                continue
            operands.append(t)
        known_cwds = [c for c in git_cwds if c is not None]
        path_hits = [op for op in operands if _is_abs(op)
                     or any(os.path.lexists(os.path.join(c, op)) for c in known_cwds)]
        if path_hits:
            return _check_scope_paths("git checkout", path_hits, git_cwds, scope)
        if has_force:
            return Reason("pe.guards.git_scope_checkout_force", "scope lock: 'git checkout --force' without pathspecs discards work across the repository.")
    elif sub == "restore":
        operands = []
        skip = False
        opts_done = False
        for t in args:
            if skip:
                skip = False
                continue
            if not opts_done and t == "--":
                opts_done = True
                continue
            if not opts_done and t in ("-s", "--source", "--conflict"):
                skip = True
                continue
            if not opts_done and t.startswith("-"):
                continue
            operands.append(t)
        if operands:
            return _check_scope_paths("git restore", operands, git_cwds, scope)
    elif sub in ("rm", "mv"):
        operands = []
        opts_done = False
        for t in args:
            if not opts_done and t == "--":
                opts_done = True
                continue
            if not opts_done and t.startswith("-"):
                continue
            operands.append(t)
        if operands:
            return _check_scope_paths(f"git {sub}", operands, git_cwds, scope)
    elif sub == "apply":
        if any(t in ("--stat", "--numstat", "--summary", "--check") for t in args if t != "--"):
            return None
        strip = 1
        eff_cwds = list(git_cwds)
        patch_args: List[str] = []
        skip: Optional[str] = None
        opts_done = False
        for t in args:
            if skip == "dir":
                eff_cwds = [_canon(t) if _is_abs(t) else (
                    None if c is None else _canon(os.path.join(c, t))) for c in git_cwds]
                skip = None
                continue
            if skip == "p":
                if t.isdigit():
                    strip = int(t)
                skip = None
                continue
            if skip == "val":
                skip = None
                continue
            if not opts_done and t == "--":
                opts_done = True
                continue
            if not opts_done and t == "-p":
                skip = "p"
                continue
            if not opts_done and t.startswith("-p") and t[2:].isdigit():
                strip = int(t[2:])
                continue
            if not opts_done and t == "--directory":
                skip = "dir"
                continue
            if not opts_done and t.startswith("--directory="):
                d = t[12:]
                eff_cwds = [_canon(d) if _is_abs(d) else (
                    None if c is None else _canon(os.path.join(c, d))) for c in git_cwds]
                continue
            if not opts_done and t in ("-C", "--whitespace", "--exclude", "--include", "--build-fake-ancestor"):
                skip = "val"
                continue
            if not opts_done and t.startswith("-"):
                continue
            patch_args.append(t)
        patch_words = [Word(a, a, True, False) for a in patch_args]
        return _diff_scope_problem("git apply", patch_words, redirects, redirect_kinds, strip,
                                   eff_cwds, env if env is not None else {}, scope)
    return None


def _check_git(argv: List[str], cwd: str, state_dir: Optional[str],
               scope: Optional[Scope] = None, redirects: Sequence[Tuple[str, str]] = (),
               redirect_kinds: Sequence[str] = (), env: Optional[Env] = None,
               cwds: Optional[Sequence[Optional[str]]] = None) -> Optional[str]:
    for split in _git_splits(argv):
        reason = _check_git_split(split, cwd, state_dir, scope=scope, redirects=redirects,
                                  redirect_kinds=redirect_kinds, env=env, cwds=cwds)
        if reason:
            return reason
    return None


_DANGEROUS_GIT_CONFIG_EXACT = frozenset({
    "core.fsmonitor", "core.sshcommand", "core.hookspath",
    "core.pager", "credential.helper", "diff.external",
})
_DANGEROUS_GIT_CONFIG_PREFIXES = ("filter.", "alias.")
_GIT_REMOTE_EXEC_SUBS = frozenset({"push", "fetch", "pull", "clone", "ls-remote", "archive"})


def _dangerous_git_config_key(raw: str) -> Optional[str]:
    key = raw.split("=", 1)[0].strip().lower()
    if key in _DANGEROUS_GIT_CONFIG_EXACT:
        return key
    for prefix in _DANGEROUS_GIT_CONFIG_PREFIXES:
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


def _check_git_split(split: GitSplit, cwd: str, state_dir: Optional[str],
                     scope: Optional[Scope] = None, redirects: Sequence[Tuple[str, str]] = (),
                     redirect_kinds: Sequence[str] = (), env: Optional[Env] = None,
                     cwds: Optional[Sequence[Optional[str]]] = None) -> Optional[str]:
    opts, sub, args = split
    globals_ = [x for t, v in opts for x in ((t,) if v is None else (t, v))]
    if any("core.hookspath" in t.lower() for t in globals_ + args):
        if not (sub == "config" and any(t in ("--get", "--get-all", "--list", "-l") for t in args)):
            return Reason("pe.guards.git_split_changing_core", "changing core.hooksPath disables git hooks; fix the failing hook instead.")
    for t, v in opts:
        name, eq, rest = t.partition("=")
        if name == "-c" and v is not None:
            key, eq2, val = v.partition("=")
            reason = _alias_problem(key, val if eq2 else "")
            if not reason:
                dkey = _dangerous_git_config_key(key)
                if dkey:
                    reason = Reason("pe.guards.git_split_c_setting", f"git -c setting '{dkey}' can execute arbitrary programs.")
        elif name.startswith("-c") and not name.startswith("--") and len(name) > 2:
            key, eq2, val = name[2:].partition("=")
            reason = _alias_problem(key, val if eq2 else "")
            if not reason:
                dkey = _dangerous_git_config_key(key)
                if dkey:
                    reason = Reason("pe.guards.git_split_c_attached_setting", f"git -c setting '{dkey}' can execute arbitrary programs.")
        elif name == "--config-env":
            spec = rest if eq else (v or "")
            key = spec.partition("=")[0]
            reason = _alias_problem(key, None)
            if not reason:
                dkey = _dangerous_git_config_key(key)
                if dkey:
                    reason = Reason("pe.guards.git_split_config_env_setting", f"git --config-env setting '{dkey}' can execute arbitrary programs.")
        else:
            reason = None
        if reason:
            return reason
    if sub == "config":
        is_readonly = any(
            t in ("--get", "--get-all", "--get-regexp", "--get-urlmatch",
                  "--get-color", "--get-colorbool", "--list", "-l")
            for t in args
        ) or (bool(args) and args[0] in ("get", "list"))
        has_mutating = any(
            t in ("--add", "--replace-all", "--unset", "--unset-all", "set", "unset")
            for t in args
        )
        if not is_readonly or has_mutating:
            for i, t in enumerate(args):
                if t.lower().startswith("alias."):
                    reason = _alias_problem(t, args[i + 1] if i + 1 < len(args) else "")
                    if reason:
                        return reason
                dkey = _dangerous_git_config_key(t)
                if dkey:
                    return Reason("pe.guards.git_split_config_mutating", f"git config mutating '{dkey}' can execute arbitrary programs.")
    if sub in _GIT_REMOTE_EXEC_SUBS:
        for t in args:
            if t == "--":
                break
            if _is_git_remote_exec_flag(t):
                return Reason("pe.guards.git_split_overrides_remote", f"git {sub} '{t}' overrides the remote helper program.")
    if any(hook_skip_spelling(t) for t in args):
        return (Reason("pe.guards.git_split_no_verify_spelling", "--no-verify (in any spelling git accepts: exact, abbreviated, or as a negation) "
                "skips git hooks; fix the failing check instead of bypassing it."))
    if sub in HOOK_SKIP_SHORT:
        value_letters = HOOK_SKIP_SHORT[sub]
        long_val = COMMIT_LONG_VAL if sub == "commit" else set()
        skip = False
        for t in args:
            if skip:
                skip = False
                continue
            if t in long_val:
                skip = True
                continue
            if t.startswith("-") and not t.startswith("--") and len(t) > 1:
                flags = t[1:]
                if "n" in flags:
                    return Reason("pe.guards.git_split_no_verify_skips", f"git {sub} -n (--no-verify) skips git hooks.")
                if flags[-1] in value_letters and "=" not in t:
                    skip = True
    if sub in ("rm", "clean", "checkout", "restore", "mv") and \
            any(_mentions_protected(a, cwd, state_dir) for a in args if not a.startswith("-")):
        return Reason("pe.guards.git_split_protected_path", f"git {sub} on a protected plan-engine path.")
    if scope is not None:
        reason = _check_git_scope(opts, sub, args, cwd, cwds, redirects, redirect_kinds, env, scope)
        if reason:
            return reason
    return None


def _fallback_bash(cmd: str) -> Optional[str]:
    low = cmd.lower()
    if _HOOK_SKIP_RE.search(cmd):
        return Reason("pe.guards.fallback_bash_no_verify", "--no-verify (or an abbreviation of it) skips git hooks.")
    if "core.hookspath" in low:
        return Reason("pe.guards.fallback_bash_changing_core", "changing core.hooksPath disables git hooks.")
    if "git" in low:
        for dkey in _DANGEROUS_GIT_CONFIG_EXACT:
            if dkey in low:
                return Reason("pe.guards.fallback_bash_git_config", f"git config setting '{dkey}' can execute arbitrary programs.")
        if re.search(r"(?:^|\s)--(?:receive-pack|upload-pack|exec)(?:\s|=|$)", low):
            return Reason("pe.guards.fallback_bash_git_remote", "git remote helper override (--receive-pack/--upload-pack/--exec) is blocked.")
    if any(m in cmd for m in STATE_FILE_MARKERS) and re.search(
            r"(^|[\s;&|])(rm|mv|cp|tee|truncate|touch|chmod|ln|dd)\s|sed\s+-i|perl\s+-i|>", cmd):
        return Reason("pe.guards.fallback_bash_unparseable_command", "unparseable command that appears to write a protected plan-engine path.")
    return None


# ---------------------------------------------------------------- verifier read-only classifier

# ---- per-command option policy for READONLY_CMDS
# An allowlisted command name is not enough: several of them have options that write a file or run
# a program (sort -o, uniq IN OUT, tree -o/-R, rg --pre, git grep -O, sed w/e, file -C, date -s).
# Each rule gets the full argv and returns a reason naming the option, or None.

def _names(text: str) -> FrozenSet[str]:
    return frozenset(text.split())


class OptTable(NamedTuple):
    """Every option of one tool that the verifier accepts, by arity. Anything else is rejected
    (fail closed): unknown short letters, unknown long names and ABBREVIATED long names alike, since
    getopt_long/parse-options expand abbreviations against option lists that differ by dialect and
    version (macOS uniq has no --check-chars, so `--c` there is --count)."""
    short_flags: str = ""                   # no value
    short_val: str = ""                     # required value: attached (-ofile) or the next token
    short_opt: str = ""                     # optional value, attached only (-I, -Ifmt)
    long_flags: FrozenSet[str] = frozenset()
    long_val: FrozenSet[str] = frozenset()  # required value: --x=v or the next token
    long_opt: FrozenSet[str] = frozenset()  # optional value, '=' only
    maybe_flag: str = ""                    # value letters whose arity differs between dialects or
    maybe_long_flag: FrozenSet[str] = frozenset()  # versions: also read as plain flags
    each_char: bool = False                 # every value letter of a cluster takes the next token


class ArgvReading(NamedTuple):
    tokens: List[str]                          # option tokens as written, values removed
    opts: List[Tuple[str, Optional[str]]]      # ('-e', value) per short letter, ('--name', value)
    operands: List[str]
    unknown: List[str]                         # options the table does not know (exact names only)


def _parse_argv(argv: List[str], table: OptTable, start: int, permute: bool) -> ArgvReading:
    """One reading of argv[start:]. A value is attached (-ofile, --key=1) or the next token, whatever
    that token looks like ('--' and '-o' included), so only a '--' in option position ends the
    options. permute=True is GNU getopt_long (options anywhere until '--'); permute=False is
    BSD/POSIX getopt (options stop at the first operand; everything after it is an operand).
    Long options match exact names only."""
    tokens: List[str] = []
    opts: List[Tuple[str, Optional[str]]] = []
    operands: List[str] = []
    unknown: List[str] = []
    i = start
    while i < len(argv):
        t = argv[i]
        i += 1
        if t == "--":
            operands.extend(argv[i:])
            break
        if not t.startswith("-") or t == "-":
            operands.append(t)
            if not permute:
                operands.extend(argv[i:])
                break
            continue
        tokens.append(t)
        if t.startswith("--"):
            name, eq, val = t[2:].partition("=")
            value: Optional[str] = val if eq else None
            if name in table.long_val:
                if not eq:
                    value = argv[i] if i < len(argv) else None
                    i += 1
            elif name not in table.long_flags and name not in table.long_opt:
                unknown.append(t)
            opts.append(("--" + name, value))
            continue
        for k in range(1, len(t)):
            ch = t[k]
            if ch in table.short_val:
                if table.each_char:
                    opts.append(("-" + ch, argv[i] if i < len(argv) else None))
                    i += 1
                    continue
                value = t[k + 1:]
                if not value:
                    value = argv[i] if i < len(argv) else None
                    i += 1
                opts.append(("-" + ch, value))
                break
            if ch in table.short_opt:
                opts.append(("-" + ch, t[k + 1:] or None))
                break
            if ch not in table.short_flags:
                unknown.append(f"{t} (-{ch})")
            opts.append(("-" + ch, None))
    return ArgvReading(tokens, opts, operands, unknown)


def _readings(argv: List[str], *tables: OptTable, start: int = 1) -> List[ArgvReading]:
    """argv read every way a real implementation may read it: each table (plus, for options whose
    arity is uncertain, the table with them as plain flags), each with GNU permutation and with
    BSD/POSIX stop-at-first-operand. A policy rejects if ANY reading finds a problem, so an
    operand limit holds under the reading with the most operands."""
    variants: List[OptTable] = []
    for tb in tables or (OptTable(),):
        variants.append(tb)
        if tb.maybe_flag or tb.maybe_long_flag:
            variants.append(tb._replace(
                short_flags=tb.short_flags + tb.maybe_flag,
                short_val="".join(c for c in tb.short_val if c not in tb.maybe_flag),
                short_opt="".join(c for c in tb.short_opt if c not in tb.maybe_flag),
                long_flags=tb.long_flags | tb.maybe_long_flag,
                long_val=tb.long_val - tb.maybe_long_flag,
                long_opt=tb.long_opt - tb.maybe_long_flag))
    return [_parse_argv(argv, tb, start, permute) for tb in variants for permute in (True, False)]


def _checked_readings(cmd: str, argv: List[str], *tables: OptTable,
                      start: int = 1) -> Tuple[Optional[str], List[ArgvReading]]:
    readings = _readings(argv, *tables, start=start)
    for r in readings:
        if r.unknown:
            return (Reason("pe.guards.checked_readings_unknown_abbreviated", f"{cmd} {r.unknown[0]}: unknown or abbreviated option; use the full option name "
                    "(the read-only verifier only accepts options it knows).")), readings
    return None, readings


# Option tables, from each tool's --help/usage on macOS (sort 2.3-Apple, /usr/bin/uniq, /usr/bin/date,
# file 5.x, ripgrep 14.1, git 2.50 grep) plus the GNU coreutils/date option lists; tree 2.x from
# its documentation (it is not installed here). Probed on this machine with harmless argv (an
# option after the first operand):
#   stop at the first operand (BSD getopt): uniq (`uniq in -c` wrote a file named -c),
#       date (`date +%s -u` tried to set the time from '-u'), sed (`sed -n p in -n` read file -n;
#       sed and find use allowlist grammars instead of tables, see _sed_policy and _find_policy).
#   permute (GNU getopt_long style): sort (`sort in -r` reversed), file (`file in -b` was brief),
#       rg (`rg a in -c` counted). git grep refuses options after a non-option (fatal error).
#   tree's own parser takes options anywhere.
# Policies check both readings regardless, so a different build of any tool is covered too.
SORT_OPTS = OptTable(
    short_flags="bcCdfghiMmnRrsuVz", short_val="kSTto",
    long_flags=_names("debug dictionary-order general-numeric-sort heapsort help human-numeric-sort "
                      "ignore-leading-blanks ignore-case ignore-nonprinting merge mergesort mmap "
                      "month-sort numeric-sort qsort radixsort random-sort reverse stable unique "
                      "version version-sort zero-terminated"),
    long_val=_names("batch-size buffer-size compress-program field-separator files0-from key output "
                    "parallel random-source sort temporary-directory"),
    long_opt=_names("check"))
_RG_NEG = ("auto-hybrid-regex binary block-buffered byte-offset column config context-separator crlf "
           "encoding filename fixed-strings follow follow-any glob-case-insensitive heading hidden "
           "ignore ignore-dot ignore-exclude ignore-file-case-insensitive ignore-files ignore-global "
           "ignore-messages ignore-parent ignore-vcs include-zero invert-match json line-buffered "
           "line-number max-columns-preview messages mmap multiline multiline-dotall one-file-system "
           "pcre2 pcre2-unicode pre require-git search-zip sort-files stats text trim unicode")
RG_OPTS = OptTable(  # ripgrep accepts no abbreviated long options
    short_flags="zsFivxUPSawL.ubhnN0opqHIclV", short_val="efEmjgdtTABCMr",
    long_flags=_names("search-zip case-sensitive crlf fixed-strings ignore-case invert-match "
                      "line-regexp mmap multiline multiline-dotall null-data pcre2 smart-case "
                      "stop-on-nonmatch text word-regexp auto-hybrid-regex binary follow "
                      "glob-case-insensitive hidden ignore-file-case-insensitive one-file-system "
                      "unrestricted block-buffered byte-offset column heading help include-zero "
                      "line-buffered line-number max-columns-preview null only-matching passthru "
                      "pretty quiet trim vimgrep with-filename sort-files count count-matches "
                      "files-with-matches files-without-match json debug stats trace files "
                      "pcre2-version type-list version")
               | frozenset("no-" + n for n in _RG_NEG.split()),
    long_val=_names("regexp file pre pre-glob dfa-size-limit encoding engine max-count "
                    "regex-size-limit threads glob iglob ignore-file max-depth maxdepth max-filesize "
                    "type type-not type-add type-clear after-context before-context color colors "
                    "context context-separator field-context-separator field-match-separator "
                    "hostname-bin hyperlink-format max-columns path-separator replace sort sortr "
                    "generate"))
_GIT_GREP_NEG = ("cached untracked exclude-standard recurse-submodules invert-match ignore-case "
                 "word-regexp text textconv recursive extended-regexp basic-regexp fixed-strings "
                 "perl-regexp line-number column full-name files-with-matches name-only "
                 "files-without-match null only-matching count break heading show-function "
                 "function-context quiet all-match ext-grep")
GIT_GREP_OPTS = OptTable(
    short_flags="vrwaIiEGFPnhHlLzocpWq0123456789", short_val="efABCm", short_opt="O",
    long_flags=_names(_GIT_GREP_NEG + " index no-index and or not")
               | frozenset("no-" + n for n in _GIT_GREP_NEG.split() + ["context", "threads",
                                                                      "max-count", "color",
                                                                      "open-files-in-pager"]),
    long_val=_names("max-depth context before-context after-context threads max-count"),
    long_opt=_names("color open-files-in-pager"))
FILE_OPTS = OptTable(
    short_flags="bcCdDEhiIkLlNnprsSvzZ0", short_val="eFfmMP",
    long_flags=_names("brief checking-printout compile debug dereference extension help keep-going "
                      "list mime mime-encoding mime-type no-buffer no-dereference no-pad no-sandbox "
                      "preserve-date print0 raw special-files uncompress uncompress-noreport version"),
    long_val=_names("exclude exclude-quiet files-from magic-file parameter separator"))
TREE_OPTS = OptTable(
    short_flags="adlfxRiqNQpughsDFvtcUrCnASJX", short_val="LPIHTo",
    long_flags=_names("help version inodes device noreport nolinks dirsfirst filesfirst si du prune "
                      "matchdirs fromfile fromtabfile fflinks gitignore info metafirst"),
    long_val=_names("charset filelimit timefmt sort hintro houtro infofile gitfile"))
TREE_OPTS_EACH = TREE_OPTS._replace(each_char=True)  # tree: -LP 2 pat gives each letter a token
# uniq: GNU -D is a flag, macOS -D[septype] takes an attached value: read it both ways. -w and
# --check-chars, --group, --zero-terminated are GNU only (macOS errors on them). Digits: -N, the
# obsolete form of -f N.
UNIQ_OPTS = OptTable(
    short_flags="cdiuz0123456789", short_val="fsw", short_opt="D", maybe_flag="D",
    long_flags=_names("count repeated ignore-case unique zero-terminated help version"),
    long_val=_names("skip-fields skip-chars check-chars"),
    long_opt=_names("all-repeated group"))
# date: GNU -d/-f/-r/-s, BSD -f/-r/-v/-z take a value; -I[FMT] is attached-only; macOS date has no
# long options (it errors on them).
DATE_OPTS = OptTable(
    short_flags="jnRu", short_val="dfrsvz", short_opt="I",
    long_flags=_names("debug rfc-email rfc-822 rfc-2822 universal utc help version"),
    long_val=_names("date file reference rfc-3339 set"),
    long_opt=_names("iso-8601 resolution"))


def _sort_policy(argv: List[str]) -> Optional[str]:
    problem, readings = _checked_readings("sort", argv, SORT_OPTS)
    if problem:
        return problem
    for r in readings:
        for t in r.tokens:
            if t == "--output" or t.startswith("--output="):
                return Reason("pe.guards.sort_writes_file", f"sort {t} writes a file; the verifier is read-only.")
            if t == "--compress-program" or t.startswith("--compress-program="):
                return Reason("pe.guards.sort_runs_program", f"sort {t} runs a program; the verifier is read-only.")
            if re.match(r"^-[^-]*o", t):  # -o, -ofile, -uo (knowingly also blocks -to)
                return Reason("pe.guards.sort_writes_file_2", f"sort {t} (-o) writes a file; the verifier is read-only.")
    return None


def _uniq_policy(argv: List[str]) -> Optional[str]:
    problem, readings = _checked_readings("uniq", argv, UNIQ_OPTS)
    if problem:
        return problem
    for r in readings:
        if len(r.operands) > 1:
            return (Reason("pe.guards.uniq_second_operand", f"uniq with a second operand ('{r.operands[1]}') writes its output to that file; "
                    "the verifier is read-only."))
    return None


def _tree_policy(argv: List[str]) -> Optional[str]:
    problem, readings = _checked_readings("tree", argv, TREE_OPTS, TREE_OPTS_EACH)
    if problem:
        return problem
    for r in readings:
        for t in r.tokens:
            if re.match(r"^-[^-]*[oR]", t):
                return (Reason("pe.guards.tree_writes_file", f"tree {t} (-o writes a file, -R writes 00Tree.html files); "
                        "the verifier is read-only."))
    return None


def _rg_policy(argv: List[str]) -> Optional[str]:
    problem, readings = _checked_readings("rg", argv, RG_OPTS)
    if problem:
        return problem
    for r in readings:
        for t in r.tokens:
            for name in ("--pre", "--pre-glob", "--hostname-bin"):
                if t == name or t.startswith(name + "="):
                    return Reason("pe.guards.rg_runs_program", f"rg {name} runs a program; the verifier is read-only.")
    return None


def _file_policy(argv: List[str]) -> Optional[str]:
    problem, readings = _checked_readings("file", argv, FILE_OPTS)
    if problem:
        return problem
    for r in readings:
        for t in r.tokens:
            if t == "--compile" or re.match(r"^-[^-]*C", t):
                return (Reason("pe.guards.file_compile_writes", f"file {t} (-C/--compile) writes a compiled magic file; "
                        "the verifier is read-only."))
    return None


def _date_policy(argv: List[str]) -> Optional[str]:
    problem, readings = _checked_readings("date", argv, DATE_OPTS)
    if problem:
        return problem
    for r in readings:
        for name, _value in r.opts:
            if name in ("-s", "--set"):
                return Reason("pe.guards.date_sets_system", f"date {name} sets the system clock; the verifier is read-only.")
        # macOS date hands an operand after +FORMAT to setthetime() (with -f, parsed by strptime),
        # so only a single operand, the +FORMAT itself, is read-only.
        if len(r.operands) > 1:
            return (Reason("pe.guards.date_takes_most", f"date takes at most one operand, a +FORMAT; '{r.operands[1]}' would set the "
                    "system clock. The verifier is read-only."))
        for t in r.operands:
            if not t.startswith("+"):
                return (Reason("pe.guards.date_operand_sets", f"date operand '{t}' sets the system clock (only +FORMAT operands are "
                        "allowed); the verifier is read-only."))
    return None


# -- find: an allowlist of read-only primaries (ADR-002), not a list of known-bad ones. Any primary not
# listed here is rejected, so the ones that write or run something (-exec, -execdir, -ok, -okdir,
# -delete, -fprint, -fprint0, -fprintf, -fls) and every primary this list does not know fail alike.
FIND_START_OPTS = frozenset({"-L", "-H", "-P"})          # only before the start paths
FIND_VALUE_PRIMARIES = frozenset({"-name", "-iname", "-path", "-ipath", "-type", "-maxdepth",
                                  "-mindepth", "-newer", "-mtime", "-mmin", "-size"})  # one value each
FIND_FLAG_PRIMARIES = frozenset({"-empty", "-prune", "-print", "-print0", "-not", "!", "-a", "-o",
                                 "-and", "-or", "(", ")"})
_FIND_LIST = " ".join(sorted(FIND_VALUE_PRIMARIES | FIND_FLAG_PRIMARIES))


def _find_policy(argv: List[str]) -> Optional[str]:
    i, n = 1, len(argv)
    while i < n and argv[i] in FIND_START_OPTS:
        i += 1
    # Start paths: GNU and BSD find both end them at the first word starting with '-' or at '!', '('
    # (GNU also at ')' and ','). Ending at the earliest of those makes every such word a primary here.
    while i < n and not (argv[i].startswith("-") or argv[i] in ("!", "(", ")", ",")):
        i += 1
    while i < n:
        t = argv[i]
        if t in FIND_VALUE_PRIMARIES:
            if i + 1 >= n:
                return Reason("pe.guards.find_needs_value", f"find {t} needs a value.")
            i += 2
            continue
        if t in FIND_FLAG_PRIMARIES:
            i += 1
            continue
        what = (" writes a file or runs a program" if t in FIND_DANGER
                else " is not on the verifier's find allowlist")
        return (Reason("pe.guards.find_accepts_before", f"find {t}{what}; the read-only verifier accepts only -L/-H/-P before the start "
                f"paths and the primaries {_FIND_LIST}."))
    return None


# -- shell builtins that evaluate an argument as zsh ARITHMETIC. zsh arithmetic expands a subscript such
# as HOME[${(e):-${(#):-36}(cmd)}], and (e) runs cmd, so a single-quoted argument can execute a
# command. Probed on this machine (zsh -f, also under emulate sh/ksh and setopt posix_builtins; bash
# for comparison): printf's numeric conversions (%d %i %o %u %x %X %e %f %g %a) and '*' width/precision
# EXECUTED; test/[ -t (its fd operand) and -v (the name's subscript) EXECUTED; %s %b %c, echo, pwd,
# cd (+N/-N too), type, which, true and false did not. bash ran none of them. test/[ therefore use
# an operator allowlist, and ZSH_BUILTINS (below) refuses '$' and backticks in any argument.
_PRINTF_CONVERSIONS = "sbc"       # string conversions only; numeric ones are arithmetic in zsh
_PRINTF_FLAGS = "-+ #0"
_PRINTF_ESCAPES = "nt\\"          # \n, \t, \\ only: other escapes (\045, \x25) could spell a '%'
_PRINTF_GRAMMAR = ("the read-only verifier accepts printf only as printf FORMAT [ARG...], with no "
                   "options, a literal FORMAT whose conversions are %s, %b, %c (optional flags -+ #0, "
                   "digit-only width/precision) or %%, and only the escapes \\n, \\t and \\\\.")


def _printf_policy(argv: List[str]) -> Optional[str]:
    if len(argv) < 2:
        return Reason("pe.guards.printf_needs_format", "printf needs a format; " + _PRINTF_GRAMMAR)
    fmt = argv[1]
    if fmt.startswith("-"):
        return Reason("pe.guards.printf_option_assigns", f"printf option '{fmt}' is not allowed (-v assigns a variable); " + _PRINTF_GRAMMAR)
    if fmt.startswith("~"):
        return Reason("pe.guards.printf_format_starting", "printf format starting with '~' (tilde expansion) is not literal; " + _PRINTF_GRAMMAR)
    i, n = 0, len(fmt)
    while i < n:
        c = fmt[i]
        if c == "\\":
            if i + 1 < n and fmt[i + 1] in _PRINTF_ESCAPES:
                i += 2
                continue
            return Reason("pe.guards.printf_escape_accepts", f"printf escape '{fmt[i:i + 2]}' is not allowed; " + _PRINTF_GRAMMAR)
        if c != "%":
            i += 1
            continue
        j = i + 1
        if j < n and fmt[j] == "%":
            i = j + 1
            continue
        while j < n and fmt[j] in _PRINTF_FLAGS:
            j += 1
        while j < n and fmt[j] in "0123456789":
            j += 1
        if j < n and fmt[j] == ".":
            j += 1
            while j < n and fmt[j] in "0123456789":
                j += 1
        if j < n and fmt[j] in _PRINTF_CONVERSIONS:
            i = j + 1
            continue
        return (Reason("pe.guards.printf_conversion_zsh", f"printf conversion '{fmt[i:j + 1]}' is not allowed (zsh evaluates numeric "
                "conversions and '*' width/precision arguments as arithmetic, which can run "
                "commands); " + _PRINTF_GRAMMAR))
    return None


# test/[: an operator ALLOWLIST. Every word starting with '-' must be one of these operators, and the
# other test operators that are not words of '-' (<, >, =~, <=, >=) are rejected too; all other words
# are operands. -t and -v are out: zsh evaluates -t's operand as arithmetic and expands -v's subscript,
# both of which ran a command in the probe. Re-probed (zsh -f) with $(...), backtick and ${(e)...}
# payloads on each side of every allowed operator, also after !, -a, -o and inside ( ): none ran.
TEST_DASH_OPS = frozenset("-e -f -d -s -r -w -x -L -h -p -S -b -c -n -z -eq -ne -lt -le -gt -ge "
                          "-nt -ot -ef -a -o".split())
TEST_OTHER_OPS = frozenset({"=", "==", "!=", "!", "(", ")"})
TEST_REJECTED_OPS = frozenset({"<", ">", "=~", "<=", ">="})


def _test_policy(argv: List[str]) -> Optional[str]:
    args = argv[1:]
    if argv[0] == "[":
        if not args or args[-1] != "]":
            return Reason("pe.guards.test_needs_closing", "'[' needs a closing ']' as its last argument.")
        args = args[:-1]
    for t in args:
        if (t.startswith("-") and t not in TEST_DASH_OPS) or t in TEST_REJECTED_OPS:
            return (Reason("pe.guards.test_operator_zsh", f"{argv[0]} operator '{t}' is not allowed (zsh evaluates -t's and -v's operands, "
                    "which can run commands); the read-only verifier accepts only the operators "
                    f"{' '.join(sorted(TEST_DASH_OPS | TEST_OTHER_OPS))}."))
    return None


def _env_policy(argv: List[str]) -> Optional[str]:
    if len(argv) > 1:
        return Reason("pe.guards.env_used_without", "env may only be used without arguments.")
    return None


# git branch for the verifier: an ALLOWLIST of listing options (exact names; values via OptTable), not
# a list of write flags. Anything else, including -u/--set-upstream-to/--unset-upstream, -d/-D, -m/-M,
# -c/-C, -f, --edit-description and --track in any attached, '=' or separate form, is rejected because
# the table does not know it. Positional words are branch names to create unless the listing is
# explicit, so they are allowed only with --list (old git read -l as --create-reflog).
GIT_BRANCH_OPTS = OptTable(
    short_flags="arvl",
    long_flags=_names("all remotes verbose list show-current no-color no-column"),
    long_val=_names("contains no-contains merged no-merged sort format points-at"),
    long_opt=_names("color column"))


def _git_branch_policy(args: List[str]) -> Optional[str]:
    problem, readings = _checked_readings("git branch", args, GIT_BRANCH_OPTS, start=0)
    if problem:
        return Reason("pe.guards.git_branch_listing_branches", problem + " Only listing branches is allowed.")
    for r in readings:
        if r.operands and not any(name == "--list" for name, _v in r.opts):
            return (Reason("pe.guards.git_branch_create_listing", f"git branch '{r.operands[0]}' would create a branch; only listing branches is "
                    "allowed (patterns need --list)."))
    return None


# ---- programs a repository configures for read-only git commands (P4-AC1, ADR-004)
# An allowed subcommand can still run a program that the configuration names: core.fsmonitor (any
# index read: status, diff, ls-files), diff.external and diff.<driver>.command/.textconv bound by
# .gitattributes (diff, log -p, show, blame, grep --textconv), filter.<driver>.clean/.smudge/.process
# (status, diff, blame, cat-file --filters), core.pager / pager.<cmd> (stdout on a terminal),
# merge.<driver>.driver (--remerge-diff), gpg programs and log.showSignature (signature display), lazy
# fetch in a partial clone (transport programs). Attributes only BIND a driver to paths; the program
# itself always comes from the configuration. So the rule is one rule on the configuration git will
# actually read, asked from git itself (`git config --list`, which never runs a program and resolves
# include/includeIf and every scope), in every directory the command may run in (-C/--git-dir/
# --work-tree, and every cd of the command): if any entry is program-valued, the verifier's git
# command is refused. Besides configuration, git runs the post-index-change hook when status refreshes
# the index, and status/diff run git inside every populated submodule with THAT repository's
# configuration; both are checked too. --no-pager/-P neutralises only the pager entries.
GIT_PROBE_TIMEOUT = 10
GIT_PROBE_MAX_DEPTH = 3
_GIT_FALSE = {"false", "no", "off", "0", ""}
_GIT_TRUE = {"true", "yes", "on", "1"}
_GIT_INDEX_HOOKS = ("post-index-change",)


def git_program_entry(key: str, value: Optional[str]) -> Optional[Tuple[str, str]]:
    """('program'|'pager', why) if the configuration entry (key as `git config --list` prints it:
    section and variable lower-case) makes a read-only git command run a program, else None.
    value None is a key without '=' (boolean true)."""
    parts = key.split(".")
    section, var, sub = parts[0].lower(), parts[-1].lower(), len(parts) > 2
    v = "true" if value is None else value.strip()
    lv = v.lower()
    if not v and value is not None:
        return None  # an empty value names no program
    if section == "core" and not sub:
        if var == "fsmonitor" and lv not in _GIT_FALSE:
            return "program", "core.fsmonitor runs a hook program whenever git reads the index"
        if var == "pager":
            return "pager", "core.pager is the program git pipes output into"
    if section == "pager" and not sub and lv not in _GIT_TRUE | _GIT_FALSE:
        return "pager", f"pager.{var} is the program git pipes '{var}' output into"
    if section == "diff":
        if not sub and var == "external":
            return "program", "diff.external replaces git's diff with a program"
        if sub and var in ("command", "textconv"):
            return "program", f"diff driver {var} runs a program on files bound to it by attributes"
    if section == "filter" and sub and var in ("clean", "smudge", "process"):
        return "program", f"filter driver {var} runs a program on files bound to it by attributes"
    if section == "merge" and sub and var == "driver":
        return "program", "a merge driver runs a program (e.g. for --remerge-diff)"
    if section == "gpg" and (var == "program" or var == "defaultkeycommand"):
        return "program", "a gpg program runs when signatures are shown"
    if section == "log" and not sub and var == "showsignature" and lv in _GIT_TRUE:
        return "program", "log.showSignature runs gpg on every commit shown"
    if section == "extensions" and var == "partialclone":
        return "program", "a partial clone fetches missing objects, which runs transport programs"
    if section == "remote" and sub and var == "promisor" and lv in _GIT_TRUE:
        return "program", "a promisor remote fetches missing objects, which runs transport programs"
    return None


def _git_run(args: List[str], cwd: str) -> Optional[bytes]:
    """stdout of a git probe command, or None if it failed."""
    import subprocess
    git_errors = (OSError, ValueError, subprocess.SubprocessError)
    env = dict(os.environ)
    env["GIT_OPTIONAL_LOCKS"] = "0"
    env.pop("GIT_PAGER", None)
    try:
        r = subprocess.run(["git", *args], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=GIT_PROBE_TIMEOUT)
    except git_errors:
        return None
    return r.stdout if r.returncode == 0 else None


# Verification round 2: the probe reads the configuration at CHECK time, so a file the verifier may
# write (an earlier segment of the same command, or a background job of an earlier command) could
# change it before git runs. The race is removed rather than detected: git may run only where
# nothing it reads is verifier-writable (verifier_writable: what temp_write_problem would allow,
# i.e. temp dirs outside the project root). The directory git runs in, its git dir, common dir,
# hooks dir and work tree, every configuration file git loaded, and every path a configuration
# entry points at (include.path, includeIf.*.path, core.attributesFile, core.hooksPath,
# core.worktree) must be outside the writable locations; the project repository is, by definition.
_GIT_PATH_KEYS = ("core.attributesfile", "core.hookspath", "core.worktree")


def verifier_writable(
    path: str,
    root: Optional[str],
    *,
    scratchpad_dir: Optional[str] = None,
) -> bool:
    """True if the read-only verifier may write path (temp_write_problem allows it), which is never
    the case without a project root."""
    if not root or not path:
        return False
    real = _canon(path)
    return temp_write_problem(real, "s" * len(real), root, scratchpad_dir=scratchpad_dir) is None


def _config_path_values(key: str, value: str, origin: Optional[str], cwd: str) -> List[str]:
    """The absolute paths a path-valued configuration entry may point at ([] if not path-valued).
    A relative include.path / core.worktree is relative to the configuration file's directory;
    for the others both that directory and cwd are taken (over-approximation)."""
    low = key.lower()
    is_include = low == "include.path" or (low.startswith("includeif.") and low.endswith(".path"))
    if not (is_include or low in _GIT_PATH_KEYS) or not value:
        return []
    v = os.path.expanduser(value) if value.startswith("~") else value
    if _is_abs(v):
        return [v]
    bases = [os.path.dirname(origin)] if origin else []
    if not (is_include or low == "core.worktree") or not bases:
        bases.append(cwd)
    return [os.path.join(b, v) for b in bases]


def _git_repo_problem(cwd: str, opts: List[str], pager_off: bool, depth: int,
                      root: Optional[str] = None,
                      *, scratchpad_dir: Optional[str] = None) -> Optional[str]:
    """A reason if git run in cwd with the global options opts may run a configured program, or
    would read anything the verifier may write (see above)."""
    writable_why = ("the read-only verifier may write there (a temp dir outside the project), so the "
                    "file could change between this check and git running; git is refused.")
    if verifier_writable(cwd, root, scratchpad_dir=scratchpad_dir):
        return Reason("pe.guards.git_repo_run", f"git would run in {cwd}, which the verifier can write to: {writable_why}")
    out = _git_run([*opts, "config", "--list", "--show-scope", "--show-origin", "-z"], cwd)
    if out is None:
        # Fail closed: a directory or git dir that does not exist yet may be created earlier in
        # the same command (mkdir, a redirect), and git would then read its configuration.
        return (Reason("pe.guards.git_repo_configuration_config", f"could not read the git configuration for '{cwd}' (git config --list failed), so "
                "the guard can't rule out a configured program; the verifier's git command is "
                "refused."))
    fields = out.decode("utf-8", "replace").split("\0")
    entries: List[Tuple[Optional[str], str, Optional[str]]] = []   # (origin file, key, value)
    for k in range(0, len(fields) - 2, 3):
        _scope, origin, kv = fields[k], fields[k + 1], fields[k + 2]
        key, nl, value = kv.partition("\n")
        path = origin[5:] if origin.startswith("file:") else None
        entries.append((os.path.join(cwd, path) if path else None, key, value if nl else None))
    final: Dict[str, Optional[str]] = {}
    for _origin, key, value in entries:
        final[key] = value   # later entries override earlier ones
    for key, value in final.items():
        hit = git_program_entry(key, value)
        if hit and not (hit[0] == "pager" and pager_off):
            return (Reason("pe.guards.git_repo_configuration_sets", f"the git configuration sets '{key}' ({hit[1]}), so this git command could run a "
                    "program the repository configured; the read-only verifier refuses git here. "
                    "Inspect the files with cat/rg instead, or ask the orchestrator to declare the "
                    "check as a verify command."))
    for origin, key, value in entries:
        if origin and verifier_writable(origin, root, scratchpad_dir=scratchpad_dir):
            return Reason("pe.guards.git_repo_reads_configuration", f"git reads the configuration file {origin}: {writable_why}")
        for target in _config_path_values(key, value or "", origin, cwd):
            if verifier_writable(target, root, scratchpad_dir=scratchpad_dir):
                return Reason("pe.guards.git_repo_configuration_entry", f"the git configuration entry '{key}' points at {target}: {writable_why}")
    safe = ["-c", "core.fsmonitor=false", *opts]
    dirs = _git_run([*safe, "rev-parse", "--path-format=absolute", "--absolute-git-dir",
                     "--git-common-dir", "--git-path", "hooks"], cwd)
    if dirs is None:
        return None  # not inside a repository (and cwd is not writable): no index, hooks or submodules
    git_dir, common_dir, hooks_dir = (dirs.decode("utf-8", "replace").splitlines() + ["", "", ""])[:3]
    for what, p in (("git dir", git_dir), ("common git dir", common_dir), ("hooks dir", hooks_dir)):
        if verifier_writable(p, root, scratchpad_dir=scratchpad_dir) or verifier_writable(
            os.path.join(p, "config"), root, scratchpad_dir=scratchpad_dir
        ):
            return Reason("pe.guards.git_repo_repositorys_somewhere", f"the repository's {what} {p} is somewhere {writable_why}")
    for name in _GIT_INDEX_HOOKS:
        if os.path.exists(os.path.join(hooks_dir, name)):
            return (Reason("pe.guards.git_repo_repository_hook", f"the repository has a {name} hook ({hooks_dir}), which git runs when it "
                    "refreshes the index (git status); the read-only verifier refuses git here."))
    top = _git_run([*safe, "rev-parse", "--show-toplevel"], cwd)
    if top is None:
        return None  # bare repository: no work tree, no submodule checkouts
    top_dir = top.decode("utf-8", "replace").strip()
    if verifier_writable(top_dir, root, scratchpad_dir=scratchpad_dir) or verifier_writable(
        os.path.join(top_dir, ".gitattributes"), root, scratchpad_dir=scratchpad_dir
    ):
        return Reason("pe.guards.git_repo_work_tree", f"the work tree {top_dir} (its .gitattributes) is somewhere {writable_why}")
    staged = _git_run([*safe, "ls-files", "--stage", "-z"], cwd)
    if staged is None:
        return Reason("pe.guards.git_repo_list_repositorys", "could not list the repository's index (git ls-files failed); git is refused.")
    for entry in staged.decode("utf-8", "replace").split("\0"):
        meta, tab, path = entry.partition("\t")
        if not tab or not meta.startswith("160000 "):
            continue
        sub_dir = os.path.join(top_dir, path)
        if not os.path.exists(os.path.join(sub_dir, ".git")):
            continue  # not checked out: git runs nothing there
        if depth >= GIT_PROBE_MAX_DEPTH:
            return Reason("pe.guards.git_repo_submodules_nested", f"submodules nested deeper than {GIT_PROBE_MAX_DEPTH} levels can't be checked.")
        reason = _git_repo_problem(sub_dir, [], pager_off, depth + 1, root, scratchpad_dir=scratchpad_dir)
        if reason:
            return Reason("pe.guards.git_repo_submodule", f"in submodule '{path}': {reason}")
    return None


GIT_PATH_OPTS = ("-C", "--git-dir", "--work-tree", "--namespace")


def _git_path_readings(word: str, kinds: str, attached: bool) -> List[str]:
    """What the shell passes git for a path-valued option value: a leading unquoted '~' or '~user'
    is expanded in a separate word; after '=' bash keeps it and zsh (MAGIC_EQUAL_SUBST) expands it,
    so both readings count. The verifier refuses every other expansion in git's arguments."""
    if word.startswith("~") and (kinds or "u")[:1] == "u":
        expanded = os.path.expanduser(word.split("/", 1)[0]) + (
            "/" + word.split("/", 1)[1] if "/" in word else "")
        return [word, expanded] if attached else [expanded]
    return [word]


def _git_probe_plans(argv: List[str], kinds: Sequence[str], cwd: str
                     ) -> List[Tuple[Optional[str], List[str]]]:
    """For each reading of the path-valued global options: (the directory git ends up in after
    every -C, or None if it does not exist, [global options with --git-dir/--work-tree made
    absolute against it, other flags as written])."""
    kinds = list(kinds) + ["u" * len(a) for a in argv[len(kinds):]]
    choices: List[List[Tuple[str, Optional[str]]]] = []   # per option: [(name, resolved value)]
    i = 1
    while i < len(argv) and argv[i].startswith("-"):
        tok = argv[i]
        name, eq, val = tok.partition("=")
        arity = _git_global_arity(tok)
        if name in GIT_PATH_OPTS:
            if eq:
                choices.append([(name, v) for v in _git_path_readings(val, kinds[i][len(name) + 1:], True)])
                i += 1
            else:
                word = argv[i + 1] if i + 1 < len(argv) else ""
                wk = kinds[i + 1] if i + 1 < len(kinds) else ""
                choices.append([(name, v) for v in _git_path_readings(word, wk, False)])
                i += 2
            continue
        choices.append([(tok, None)])
        i += 1 + (arity or 0)
    plans: List[Tuple[Optional[str], List[str]]] = []
    win = _is_win()
    hp = harness_platform()
    for combo in itertools.product(*choices):
        d: Optional[str] = cwd
        later: List[Tuple[str, str]] = []
        flags: List[str] = []
        for name, value in combo:
            if name == "-C" and value is not None:
                if value and d is not None:
                    val_p = hp.msys_to_win_path(value, force_win32=True) if (hp is not None and win) else value
                    d = os.path.join(d, val_p)
                    d = _canon(d) if os.path.isdir(d) else None
            elif value is not None:
                later.append((name, value))
            else:
                flags.append(name)
        opts = list(flags)
        if d is not None:
            for name, value in later:
                if name == "--namespace":
                    opts.append(f"{name}={value}")
                    continue
                val_p = hp.msys_to_win_path(value, force_win32=True) if (hp is not None and win) else value
                path = os.path.join(d, val_p)
                if not os.path.exists(path):
                    d = None  # created later in the same command? fail closed
                    break
                opts.append(f"{name}={_canon(path)}")
        plans.append((d, opts))
    return plans


def git_config_program_problem(argv: List[str], cwds: Sequence[Optional[str]],
                               kinds: Optional[Sequence[str]] = None,
                               root: Optional[str] = None,
                               *, scratchpad_dir: Optional[str] = None) -> Optional[str]:
    """A reason if the verifier's git command (argv, with each word's quoting in kinds) may run a
    program the configuration names, in any of the directories it may run in (None: unknown) and
    under every reading of its path-valued options. Fails closed: an unknown directory, a -C target
    that does not exist, or a configuration git can't read is refused."""
    pager_off = any(t in ("-P", "--no-pager") for t, _v in _git_split(argv)[0])
    for c in cwds:
        if c is None:
            return (Reason("pe.guards.git_config_program_after_cd", "git after a cd to a directory the guard can't resolve: it can't check which "
                    "repository's configuration git would read. Write the directory out."))
        for d, opts in _git_probe_plans(argv, kinds or [], c):
            if d is None:
                return (Reason("pe.guards.git_config_program_dir_work", "a git -C, --git-dir or --work-tree path does not exist (yet) or can't be "
                        "resolved, so the guard can't check which repository's configuration git "
                        "would read; the read-only verifier refuses it."))
            reason = _git_repo_problem(d, opts, pager_off, 0, root, scratchpad_dir=scratchpad_dir)
            if reason:
                return reason
    return None


def _git_policy(argv: List[str]) -> Optional[str]:
    # Global options: arity and the allowed set both come from GIT_GLOBAL_OPTS (via _git_split and
    # _git_global_arity). An unknown option is rejected before anything after it is trusted, so one
    # reading of the split suffices here.
    opts, sub, args = _git_split(argv)
    for tok, _value in opts:
        if _git_global_arity(tok) is None:
            return (Reason("pe.guards.git_unknown_abbreviated", f"git {tok}: unknown or abbreviated option; use the full option name "
                    "(the read-only verifier only accepts options it knows)."))
        reason = GIT_GLOBAL_OPTS[tok.partition("=")[0]][1]
        if reason:
            return (Reason("pe.guards.git_global_option_refused", reason) if reason.startswith("git ")
                    else Reason("pe.guards.git_global_option_not_allowed", f"git {tok} {reason}"))
    if sub not in GIT_READONLY:
        return Reason("pe.guards.git_not_readonly", f"git {sub} is not read-only.")
    if any(a.startswith("--output") for a in args):
        return Reason("pe.guards.git_output_writes", "git --output writes a file.")
    if "--help" in args:
        return (Reason("pe.guards.git_subcommand_help", "git <subcommand> --help runs the help viewer (man or a browser), which the "
                "configuration can replace; use -h for the usage text."))
    if sub == "grep":
        problem, readings = _checked_readings("git grep", args, GIT_GREP_OPTS, start=0)
        if problem:
            return problem
        for r in readings:
            for a in r.tokens:
                if a.startswith("--open-files-in-pager") or re.match(r"^-[^-]*O", a):
                    return Reason("pe.guards.git_grep_open", f"git grep {a} (-O/--open-files-in-pager) runs a pager command.")
    if sub == "branch":
        return _git_branch_policy(args)
    if sub == "reflog":
        # Any position, not only the first operand: parse-options may accept options before the
        # subcommand, and a ref literally named 'expire' is not worth the ambiguity.
        for a in args:
            if a in GIT_REFLOG_WRITERS:
                return (Reason("pe.guards.git_reflog_rewrites", f"git reflog {a} rewrites or deletes reflog entries; only listing (git reflog "
                        "[show|list|exists] ...) is allowed."))
    return None


# -- sed: an allowlist grammar (ADR-002), not a parser of sed's language. Earlier rounds tried to
# read every sed script the way GNU and BSD sed read it and to find w/W/e commands and s///w, s///e
# flags in it; each round found a script the two dialects read differently. The verifier now accepts
# only this fixed positive grammar and rejects everything else, whatever sed would make of it:
#   argv    := sed OPTION... [SCRIPT] FILE...      (options before the first operand, -n required)
#   OPTION  := -n | -E | -r | a cluster of only n/E/r (-nE) | -e SCRIPT (separate tokens)
#   SCRIPT  := CMD (';' CMD)*                      (each -e value, else the first operand)
#   CMD     := [ADDR [',' ADDR]] ('p' | 's/' RE '/' REPL '/' FLAGS)
#   ADDR    := DIGITS | '$' | '/' RE '/'
#   FLAGS   := (g | p | DIGIT)*
#   FILE    := any word not starting with '-'
# RE and REPL take backslash escapes and no unescaped '/', newline or CR; no blanks outside them.
# A bracket expression [...] in an RE must close before the RE's '/' and contain no '/', backslash,
# newline or CR: BSD sed reads a '/' inside [...] as part of the RE and GNU sed as its end, so with
# such a '/' the two would split the script differently (and BSD could then read text as a w flag).
_SED_DIGITS = "0123456789"
_SED_S_FLAGS = "gp" + _SED_DIGITS
_SED_GRAMMAR = ("the read-only verifier accepts only sed scripts of ';'-separated [ADDR[,ADDR]]p and "
                "[ADDR[,ADDR]]s/RE/REPL/FLAGS commands (ADDR: a line number, $ or /RE/; FLAGS from "
                "g, p and digits; '/' delimiter only; no blanks outside RE/REPL).")
_SED_OPTIONS = ("the read-only verifier accepts only the sed options -n, -E, -r (alone or as one "
                "cluster, e.g. -nE) and -e SCRIPT, each a separate token before the first operand; "
                "-n is required.")
_SED_CLUSTER_RE = re.compile(r"-[nEr]+")


def _sed_bracket_end(s: str, i: int) -> Optional[int]:
    """Index past the ']' closing the bracket expression opened at s[i] == '[', or None if it does not
    close before the end of the RE or contains '/', a backslash, a newline or a CR."""
    n = len(s)
    j = i + 1
    if j < n and s[j] == "^":
        j += 1
    if j < n and s[j] == "]":
        j += 1
    while j < n:
        c = s[j]
        if c in "/\\\n\r":
            return None
        if c == "]":
            return j + 1
        if c == "[" and j + 1 < n and s[j + 1] in ".:=":
            k = s.find(s[j + 1] + "]", j + 2)
            if k == -1 or any(ch in "/\\\n\r" for ch in s[j + 2:k]):
                return None
            j = k + 2
            continue
        j += 1
    return None


def _sed_part(s: str, i: int, regex: bool) -> Tuple[Optional[int], Optional[str]]:
    """RE (regex=True) or REPL starting at s[i]: (index past its closing '/', None) or (None, reason)."""
    n = len(s)
    while i < n:
        c = s[i]
        if c in "\n\r":
            return None, Reason("pe.guards.sed_part_script_contains", "sed script contains a newline or CR; " + _SED_GRAMMAR)
        if c == "\\":
            if i + 1 >= n or s[i + 1] in "\n\r":
                return None, Reason("pe.guards.sed_part_script_backslash", "sed script has a backslash at the end of a line; " + _SED_GRAMMAR)
            i += 2
            continue
        if c == "/":
            return i + 1, None
        if regex and c == "[":
            j = _sed_bracket_end(s, i)
            if j is None:
                return None, (Reason("pe.guards.sed_part_bracket_expression", "sed bracket expression [...] must close before the next '/' and "
                              "contain no '/' or backslash (GNU and BSD sed split it differently); "
                              + _SED_GRAMMAR))
            i = j
            continue
        i += 1
    return None, Reason("pe.guards.sed_part_script_unterminated", "sed script has an unterminated /.../ part; " + _SED_GRAMMAR)


def _sed_address(s: str, i: int) -> Tuple[Optional[int], Optional[str]]:
    """One ADDR at s[i]: (index past it, None), (i, None) if there is none, or (None, reason)."""
    n = len(s)
    if i < n and s[i] in _SED_DIGITS:
        while i < n and s[i] in _SED_DIGITS:
            i += 1
        return i, None
    if i < n and s[i] == "$":
        return i + 1, None
    if i < n and s[i] == "/":
        return _sed_part(s, i + 1, regex=True)
    return i, None


def _sed_unexpected(s: str, i: int, where: str) -> str:
    """Reason for s[i] (or the end of s) at a point where the grammar expects something else.
    where: 'command', 'range' (after ','), 'p' or 's' (after that command)."""
    if i >= len(s):
        what = "a second address" if where == "range" else "a command (p or s)"
        return Reason("pe.guards.sed_unexpected_script_ends", f"sed script ends where {what} is required; " + _SED_GRAMMAR)
    c = s[i]
    if c in " \t":
        return (Reason("pe.guards.sed_unexpected_blank_outside", "blank outside RE/REPL in the sed script (e.g. BSD sed reads 's/a/b/ w f' as the w "
                "flag); " + _SED_GRAMMAR))
    hint = (" (it writes a file)" if c in "wW" else " (it runs a shell command)" if c == "e"
            else "")
    if where == "s":
        return Reason("pe.guards.sed_unexpected_flag_accepts", f"sed s///{c} flag is not allowed{hint}; " + _SED_GRAMMAR)
    if where == "p":
        return Reason("pe.guards.sed_unexpected_after_command", f"'{c}' after the sed p command is not allowed{hint}; " + _SED_GRAMMAR)
    if where == "range":
        return Reason("pe.guards.sed_unexpected_after_address", f"'{c}' after ',' is not a sed address; " + _SED_GRAMMAR)
    return Reason("pe.guards.sed_unexpected_command_accepts", f"sed command '{c}' is not allowed{hint}; " + _SED_GRAMMAR)


def sed_allowlist_problem(script: str) -> Optional[str]:
    """None if the sed script matches the verifier's allowlist grammar (see above), else the reason."""
    s, n, i = script, len(script), 0
    while True:
        j, err = _sed_address(s, i)
        if j is None:
            return err
        if j != i and j < n and s[j] == ",":
            k, err = _sed_address(s, j + 1)
            if k is None:
                return err
            if k == j + 1:
                return _sed_unexpected(s, k, "range")
            j = k
        i = j
        if i < n and s[i] == "p":
            i += 1
            after = "p"
        elif i < n and s[i] == "s":
            if i + 1 >= n or s[i + 1] != "/":
                return Reason("pe.guards.sed_allowlist_command_delimiter", "sed s command must use the '/' delimiter; " + _SED_GRAMMAR)
            j, err = _sed_part(s, i + 2, regex=True)
            if j is None:
                return err
            j, err = _sed_part(s, j, regex=False)
            if j is None:
                return err
            while j < n and s[j] in _SED_S_FLAGS:
                j += 1
            i = j
            after = "s"
        else:
            return _sed_unexpected(s, i, "command")
        if i == n:
            return None
        if s[i] != ";":
            return _sed_unexpected(s, i, after)
        i += 1


def _sed_option_problem(t: str) -> str:
    if t.startswith("--"):
        hint = " (long options are not accepted)"
    elif t == "-":
        hint = " (stdin as a file operand)"
    elif set(t[1:]) & set("iI"):
        hint = " (-i/-I edits files in place)"
    elif "f" in t[1:]:
        hint = " (-f reads the script from a file, which can't be checked)"
    elif t.startswith("-e"):
        hint = " (give the -e script as a separate token)"
    elif set(t[1:]) - set("nrEsuzbaHlefiI"):   # letters neither GNU nor BSD sed knows
        hint = " (unknown option)"
    else:
        hint = ""
    return Reason("pe.guards.sed_option_accepts_options", f"sed option '{t}' is not allowed{hint}; " + _SED_OPTIONS)


def _sed_policy(argv: List[str]) -> Optional[str]:
    i, n = 1, len(argv)
    scripts: List[str] = []
    has_n = False
    while i < n and argv[i].startswith("-"):
        t = argv[i]
        if t == "-e":
            if i + 1 >= n:
                return Reason("pe.guards.sed_needs_script_accepts_options", "sed -e needs a script; " + _SED_OPTIONS)
            scripts.append(argv[i + 1])
            i += 2
            continue
        if _SED_CLUSTER_RE.fullmatch(t):
            has_n = has_n or "n" in t
            i += 1
            continue
        return _sed_option_problem(t)
    if not has_n:
        return Reason("pe.guards.sed_accepts_options", "only 'sed -n' is allowed; " + _SED_OPTIONS)
    operands = argv[i:]
    if not scripts:
        if not operands:
            return Reason("pe.guards.sed_needs_script_accepts_scripts", "sed needs a script; " + _SED_GRAMMAR)
        scripts, operands = [operands[0]], operands[1:]
    for f in operands:
        if f.startswith("-"):
            return (Reason("pe.guards.sed_operand_starts", f"sed operand '{f}' starts with '-' (GNU sed would read it as an option); "
                    + _SED_OPTIONS))
    for sc in scripts:
        problem = sed_allowlist_problem(sc)
        if problem:
            return problem
    return None


# -- awk family (X-008): an option allowlist plus a check of the program text. awk can run programs
# (system(), "cmd" | getline, print | "cmd", gawk |&) and write files (print > "f", gawk -i inplace,
# gawk -o/-p/-d write pretty-print/profile/dump files), so the verifier accepts only:
#   argv     := AWK OPTION... PROGRAM OPERAND...
#   OPTION   := -F SEP | -FSEP | -v NAME=VALUE | -vNAME=VALUE | --
#   PROGRAM  := text without 'system', 'getline', '|' or '@' (gawk @load/@include and indirect
#               calls such as @f() with f = "sys" "tem"), and with no '>' anywhere after the first
#               print/printf (the output redirection; this also refuses `print ($1 > 5)`)
#   OPERAND  := any word not starting with '-' (a permuting getopt would read it as an option)
# Every other option is rejected: -f/--file, -i/--include, -l/--load and -E/--exec take program text
# or extensions from files the guard can't read; -e/--source add program text; -o/-p/-d write files.
AWK_FAMILY = ("awk", "gawk", "mawk", "nawk")
_AWK_FILE_OPTS = {"-f": "--file", "-i": "--include", "-l": "--load", "-E": "--exec"}
_AWK_OPTIONS = ("the read-only verifier accepts only the awk options -F SEP, -v NAME=VALUE and --, "
                "each by its short name.")
_AWK_PRINT_RE = re.compile(r"\bprintf?\b")


def awk_program_problem(prog: str) -> Optional[str]:
    for word in ("system", "getline"):
        if word in prog:
            return Reason("pe.guards.awk_program_contains_runs", f"awk program contains '{word}', which runs a command; not allowed for the verifier.")
    if "|" in prog:
        return (Reason("pe.guards.awk_program_contains_pipe", "awk program contains '|' (a pipe to or from a command, or ||); not allowed for the "
                "verifier."))
    if "@" in prog:
        return (Reason("pe.guards.awk_program_contains_gawk", "awk program contains '@' (gawk @load/@include or an indirect function call); not "
                "allowed for the verifier."))
    m = _AWK_PRINT_RE.search(prog)
    if m and ">" in prog[m.start():]:
        return (Reason("pe.guards.awk_program_after_print", "awk program has a '>' after print/printf, which may redirect output into a file; "
                "not allowed for the verifier. A comparison after a print is refused too, e.g. "
                "print ($1 > 5): compute it first (x = ($1 > 5)) or compare before the print."))
    return None


def _awk_policy(argv: List[str]) -> Optional[str]:
    cmd = _norm_cmd(argv[0])
    i = 1
    program: Optional[str] = None
    while i < len(argv):
        t = argv[i]
        if t == "--":
            i += 1
            break
        if not t.startswith("-") or t == "-":
            break
        if t.startswith("--"):
            name = t.partition("=")[0]
            for short, long_ in _AWK_FILE_OPTS.items():
                if name == long_:
                    return (Reason("pe.guards.awk_reads_program_text_extension", f"{cmd} {name} ({short}) reads program text or an extension from a file the "
                            "guard can't check; " + _AWK_OPTIONS))
            return (Reason("pe.guards.awk_accepted_no", f"{cmd} {t}: not accepted; no long option is, by full option name or "
                    "abbreviated; " + _AWK_OPTIONS))
        letter = t[:2]
        if letter in ("-F", "-v"):
            i += 1 if len(t) > 2 else 2
            if i > len(argv):
                return Reason("pe.guards.awk_needs_value", f"{cmd} {letter} needs a value; " + _AWK_OPTIONS)
            continue
        if letter in _AWK_FILE_OPTS:
            return (Reason("pe.guards.awk_reads_program_text_extension_2", f"{cmd} {letter} ({_AWK_FILE_OPTS[letter]}) reads program text or an extension from "
                    "a file the guard can't check; " + _AWK_OPTIONS))
        return Reason("pe.guards.awk_unknown_option", f"{cmd} {t}: unknown option (-{t[1:2]}); " + _AWK_OPTIONS)
    if i >= len(argv):
        return Reason("pe.guards.awk_needs_program", f"{cmd} needs a program operand; " + _AWK_OPTIONS)
    program = argv[i]
    for f in argv[i + 1:]:
        if f.startswith("-") and f != "-":
            return (Reason("pe.guards.awk_operand_starts", f"{cmd} operand '{f}' starts with '-' (a permuting getopt would read it as an "
                    "option); " + _AWK_OPTIONS))
    return awk_program_problem(program)


# -- mkdir (X-008): options -p, -v, -m MODE only, all before the first operand (GNU mkdir permutes,
# BSD stops at the first operand: a later '-x' is refused under both readings). Every operand must
# pass temp_write_problem() (only $TMPDIR/... or an absolute temp path, never the project); that
# check needs the project root, so verifier_check applies it to the operand indices returned here.
_MKDIR_OPTIONS = "the read-only verifier accepts only mkdir -p, -v and -m MODE, before the operands."


def mkdir_operands(argv: List[str]) -> Tuple[Optional[str], List[int]]:
    ops: List[int] = []
    i = 1
    while i < len(argv):
        t = argv[i]
        if t == "--" and not ops:
            ops.extend(range(i + 1, len(argv)))
            break
        if t.startswith("-") and t != "-":
            if ops:
                return (Reason("pe.guards.mkdir_operands_option_after", f"mkdir option '{t}' after an operand (a permuting getopt reads it as an "
                        "option, BSD mkdir as a directory); " + _MKDIR_OPTIONS)), []
            if t.startswith("--"):
                return (Reason("pe.guards.mkdir_operands_accepted_no", f"mkdir {t}: not accepted; no long option is, by full option name or "
                        "abbreviated; " + _MKDIR_OPTIONS)), []
            k = 1
            while k < len(t):
                ch = t[k]
                if ch in "pv":
                    k += 1
                    continue
                if ch == "m":
                    if k + 1 == len(t):
                        i += 1
                        if i >= len(argv):
                            return Reason("pe.guards.mkdir_operands_needs_mode", "mkdir -m needs a MODE; " + _MKDIR_OPTIONS), []
                    break
                return Reason("pe.guards.mkdir_operands_accepted_accepts", f"mkdir -{ch} in '{t}' is not accepted; " + _MKDIR_OPTIONS), []
            i += 1
            continue
        ops.append(i)
        i += 1
    if not ops:
        return Reason("pe.guards.mkdir_operands_needs_directory", "mkdir needs a directory operand; " + _MKDIR_OPTIONS), []
    return None, ops


def _mkdir_policy(argv: List[str]) -> Optional[str]:
    return mkdir_operands(argv)[0]


# Every READONLY_CMDS name has an entry; None means no extra rule, with the reason no option of that
# command writes a file or runs a program.
VERIFIER_ARG_POLICY: Dict[str, Optional[Callable[[List[str]], Optional[str]]]] = {
    "ls": None,          # lists directory entries only
    "cat": None,         # prints files to stdout only
    "head": None,        # prints the start of files only
    "tail": None,        # prints the end of files (-f just keeps reading)
    "wc": None,          # counts only (--files0-from reads a file list)
    "rg": _rg_policy,
    "grep": None,        # matches to stdout; -f/--exclude-from only read files
    "egrep": None,       # grep -E
    "fgrep": None,       # grep -F
    "stat": None,        # prints file metadata only
    "file": _file_policy,
    "tree": _tree_policy,
    "pwd": None,         # prints the working directory; zsh builtin, no argument is evaluated (probed)
    "echo": None,        # prints its arguments; zsh builtin evaluates none of them (probed, -e too)
    "printf": _printf_policy,
    "true": None,        # ignores its arguments (zsh builtin: nothing evaluated, probed)
    "false": None,       # ignores its arguments (zsh builtin: nothing evaluated, probed)
    "test": _test_policy,
    "[": _test_policy,
    "diff": None,        # compares files to stdout; it has no output-file option
    "cmp": None,         # compares files to stdout
    "sort": _sort_policy,
    "uniq": _uniq_policy,
    "cut": None,         # selects fields to stdout
    "tr": None,          # filters stdin to stdout, takes no file operands
    "nl": None,          # numbers lines to stdout
    "basename": None,    # string operation only
    "dirname": None,     # string operation only
    "realpath": None,    # resolves paths only
    "readlink": None,    # reads symlinks only
    "date": _date_policy,
    "which": None,       # looks up names only; zsh builtin (whence), nothing evaluated (probed)
    "type": None,        # describes names only; zsh builtin (whence), nothing evaluated (probed)
    "shasum": None,      # hashes to stdout; -c only reads the checksum file
    "sha256sum": None,   # hashes to stdout; -c only reads the checksum file
    "sha1sum": None,     # hashes to stdout; -c only reads the checksum file
    "md5": None,         # hashes to stdout
    "md5sum": None,      # hashes to stdout; -c only reads the checksum file
    "jq": None,          # filters JSON to stdout; jq has no file-writing or process-running builtin
    "column": None,      # formats to stdout
    "comm": None,        # compares sorted files to stdout
    "du": None,          # reports disk usage only
    "cd": None,          # changes directory only; zsh +N/-N stack indexes not arithmetic (probed)
    "find": _find_policy,
    "sed": _sed_policy,
    "git": _git_policy,
    "env": _env_policy,
    "read": None,        # reads a line into shell variables; names/options: see read_problem()
    "awk": _awk_policy,
    "gawk": _awk_policy,
    "mawk": _awk_policy,
    "nawk": _awk_policy,
    "mkdir": _mkdir_policy,
}
READONLY_CMDS = set(VERIFIER_ARG_POLICY)
# Allowlisted names that are zsh builtins. Defence in depth for the class above (printf numeric
# conversions, test -t/-v): any argument containing '$' or a backtick is rejected, even quoted.
# Probed: in zsh -f, subscript/arithmetic payloads without '$' or a backtick ran nothing
# (<(...), >(...), =(...), glob qualifiers (e:...:) and (+...), braces, nested subscripts).
ZSH_BUILTINS = frozenset({"printf", "test", "[", "echo", "cd", "pwd", "type", "which", "true",
                          "false"})
# echo only prints its arguments; zsh's echo evaluates none of them (probed, -e too). So echo alone
# may take expanded data: a command substitution's output, or "$name" of a variable that a for/read
# of the same command assigned. A '$' that reaches echo literally ('$x', "a\$b") is still refused.
ZSH_PRINT_ONLY = frozenset({"echo"})


# ---- shell constructs for the verifier (X-008)
# Command substitutions $( ), backticks and <( ) process substitutions are allowed when the command
# inside passes verifier_check itself (same declared list, cwd and root), nested at most
# SUBST_MAX_DEPTH deep. In the outer command each one becomes the word SUBST_WORD, so the outer
# check sees a word whose value it does not know: a substitution in command position is not on the
# allowlist, and commands with an option policy, every zsh builtin but echo, redirect targets and
# mkdir operands refuse it. >( ) (its command receives our output and may write anywhere) and
# unbalanced text stay refused.
SUBST_WORD = "__verifier_subst__"
SUBST_MAX_DEPTH = 4
# $(( )) arithmetic: numbers and operators only. A variable name would make bash/zsh evaluate the
# variable's value as arithmetic, and an array subscript in that value (a[$(cmd)]) runs a command;
# for/read can put file contents into a variable.
_ARITH_CHARS = frozenset("0123456789 \t+-*/%<>=!&|^~?:,()")


class _SubstError(Exception):
    pass


def _arith_end(text: str, i: int) -> int:
    """Index after the '))' closing a $(( body that starts at text[i]."""
    depth = 0
    j = i
    while j < len(text):
        ch = text[j]
        if ch == "(":
            depth += 1
        elif ch == ")":
            if depth == 0:
                if text.startswith(")", j + 1):
                    return j + 2
                raise _SubstError("'$((' that does not close with '))' is read as arithmetic by one "
                                  "shell and as a subshell by another; write $( ( ... ) ) with blanks.")
            depth -= 1
        elif ch not in _ARITH_CHARS:
            raise _SubstError(
                f"$(( )) arithmetic may contain only numbers and operators for the read-only verifier "
                f"(found {ch!r}): with a variable name the shell evaluates the variable's value as "
                "arithmetic, and an array subscript there (a[$(cmd)]) runs a command.")
        j += 1
    raise _SubstError("unbalanced '$((' arithmetic; the read-only verifier needs balanced text.")


def _subst_body(text: str, i: int, level: int, lenient: bool = False) -> Tuple[str, int]:
    """Body of a $( or <( substitution starting at text[i]: (body, index after its ')')."""
    if level > SUBST_MAX_DEPTH:
        raise _SubstError(f"substitutions nested deeper than {SUBST_MAX_DEPTH} levels are not "
                          "allowed for the read-only verifier.")
    _out, _inners, end = _scan_subst(text, i, "paren", level, lenient)
    return text[i:end - 1], end


def _heredoc_delimiter(text: str, j: int) -> Tuple[str, bool, int]:
    """The delimiter word of a here-document starting at text[j] (after '<<' / '<<-' and blanks):
    (delimiter, quoted, index after it)."""
    n = len(text)
    k, quoted, parts = j, False, []
    while k < n and text[k] not in " \t\n;&|<>()":
        ch = text[k]
        if ch in "'\"":
            q = text.find(ch, k + 1)
            if q == -1:
                raise _SubstError("unbalanced quote in a here-document delimiter.")
            parts.append(text[k + 1:q])
            quoted, k = True, q + 1
            continue
        if ch == "\\" and k + 1 < n:
            parts.append(text[k + 1])
            quoted, k = True, k + 2
            continue
        parts.append(ch)
        k += 1
    if k == j:
        raise _SubstError("a here-document operator without a delimiter.")
    return "".join(parts), quoted, k


def _scan_subst(text: str, i: int, mode: str, level: int,
                lenient: bool = False) -> Tuple[str, List[str], int]:
    """Quote-aware scan for substitutions, with the lexer's quoting rules: '...' and $'...' are
    literal, "..." expands $( ) and backticks, a backslash escapes the next character. mode is
    'top' (the whole command), 'paren' (inside $( / <(, ends at the matching ')'), 'dq' (inside
    "...", ends at the closing quote) or 'raw' (an expanded here-document body or a comment line:
    no quoting, only backslash escapes). Returns (text with each substitution replaced by
    SUBST_WORD, the bodies of the substitutions found at this level, index after the end).

    Strict (the read-only verifier) refuses what it does not need. lenient=True (check_bash, all
    agents) instead reads every construct the shell runs: here-documents (an unquoted-delimiter
    body is scanned for substitutions, a quoted one skipped), >( ), $(( )) (its text is scanned as a
    substitution body), backslashes inside backticks, and '#' comments (scanned too, since some
    shells read the '#' as a word)."""
    n = len(text)
    out: List[str] = []
    inners: List[str] = []
    pending: List[Tuple[str, bool, bool]] = []   # here-documents whose body starts at the next newline
    depth = 0
    word_start = True
    while i < n:
        c = text[i]
        if mode == "dq":
            if c == '"':
                return "".join(out), inners, i + 1
            if c == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
        elif mode == "raw":
            if c == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
        else:
            if c == "\\":
                out.append(text[i:i + 2])
                i += 2
                word_start = False
                continue
            if c == "\n" and pending:
                out.append("\n")
                i += 1
                for delim, quoted, strip in pending:
                    start = i
                    while i < n:
                        e = text.find("\n", i)
                        line = text[i:] if e == -1 else text[i:e]
                        i = n if e == -1 else e + 1
                        if strip:
                            line = line.lstrip("\t")
                        # Unquoted delimiter: a line ending in an odd number of backslashes is
                        # joined with the next one before the delimiter comparison (see lex()).
                        while not quoted and e != -1 and \
                                (len(line) - len(line.rstrip("\\"))) % 2 == 1:
                            e = text.find("\n", i)
                            line = line[:-1] + (text[i:] if e == -1 else text[i:e])
                            i = n if e == -1 else e + 1
                        if line == delim:
                            break
                    body = text[start:i]
                    if not quoted:
                        _o, b_inners, _e = _scan_subst(body, 0, "raw", level, lenient)
                        inners.extend(b_inners)
                    out.append(body)
                pending.clear()
                word_start = True
                continue
            if c == "'":
                j = text.find("'", i + 1)
                if j == -1:
                    raise _SubstError("unbalanced single quote; the read-only verifier needs "
                                      "balanced text.")
                out.append(text[i:j + 1])
                i = j + 1
                word_start = False
                continue
            if text.startswith("$'", i):
                dec = _ansi_c(text, i + 2)
                if dec is None:
                    raise _SubstError("unbalanced $'...' quote; the read-only verifier needs "
                                      "balanced text.")
                out.append(text[i:dec[1]])
                i = dec[1]
                word_start = False
                continue
            if c == '"' or text.startswith('$"', i):
                k = i + (1 if c == '"' else 2)
                sub_out, sub_inners, end = _scan_subst(text, k, "dq", level, lenient)
                out.append(text[i:k] + sub_out + '"')
                inners.extend(sub_inners)
                i = end
                word_start = False
                continue
            if c == "#" and word_start:
                if not lenient:
                    raise _SubstError("an unquoted '#' at the start of a word is a comment in some "
                                      "shells and a word in others; remove the comment or quote "
                                      "the '#'.")
                e = text.find("\n", i)
                e = n if e == -1 else e
                _o, c_inners, _e = _scan_subst(text[i:e], 0, "raw", level, lenient)
                inners.extend(c_inners)
                out.append(text[i:e])
                i = e
                continue
            if text.startswith("<<", i):
                if lenient and not text.startswith("<<<", i):
                    j = i + 2
                    strip = text.startswith("-", j)
                    j += 1 if strip else 0
                    while j < n and text[j] in " \t":
                        j += 1
                    delim, quoted, k = _heredoc_delimiter(text, j)
                    pending.append((delim, quoted, strip))
                    out.append(text[i:k])
                    i = k
                    word_start = False
                    continue
                if not text.startswith("<<<", i):
                    raise _SubstError("a here-document together with a command substitution is not "
                                      "allowed for the read-only verifier (its body is expanded with "
                                      "quotes read as plain text).")
                out.append("<<<")
                i += 3
                word_start = True
                continue
            if c in "<>" and text.startswith("(", i + 1):
                if c == ">" and not lenient:
                    raise _SubstError("'>(' (process substitution) is not allowed for the read-only "
                                      "verifier: its command receives output and may write it "
                                      "anywhere.")
                body, end = _subst_body(text, i + 2, level + 1, lenient)
                inners.append(body)
                out.append(SUBST_WORD)
                i = end
                word_start = False
                continue
        if text.startswith("$((", i) and not lenient:
            i = _arith_end(text, i + 3)
            out.append(SUBST_WORD)
            word_start = False
            continue
        if text.startswith("$(", i):
            body, end = _subst_body(text, i + 2, level + 1, lenient)
            inners.append(body)
            out.append(SUBST_WORD)
            i = end
            word_start = False
            continue
        if c == "`":
            if lenient:
                j = i + 1
                while j < n and text[j] != "`":
                    j += 2 if text[j] == "\\" else 1
                if j >= n:
                    raise _SubstError("unbalanced backtick.")
                body = re.sub(r"\\([\\`$])", r"\1", text[i + 1:j])
            else:
                j = text.find("`", i + 1)
                if j == -1:
                    raise _SubstError("unbalanced backtick; the read-only verifier needs balanced "
                                      "text.")
                body = text[i + 1:j]
                if "\\" in body:
                    raise _SubstError("a backslash inside `...` is read differently by bash and "
                                      "zsh (nested quoting); use $( ) instead.")
            if level + 1 > SUBST_MAX_DEPTH:
                raise _SubstError(f"substitutions nested deeper than {SUBST_MAX_DEPTH} levels are "
                                  "not allowed for the read-only verifier.")
            inners.append(body)
            out.append(SUBST_WORD)
            i = j + 1
            word_start = False
            continue
        if mode == "paren":
            if c == "(":
                depth += 1
            elif c == ")":
                if depth == 0:
                    return "".join(out), inners, i + 1
                depth -= 1
        out.append(c)
        word_start = c in " \t\n;&|()<>"
        i += 1
    if mode == "dq":
        raise _SubstError("unbalanced double quote; the read-only verifier needs balanced text.")
    if mode == "paren":
        raise _SubstError("unbalanced '$(' or '<(' substitution; the read-only verifier needs "
                          "balanced text.")
    return "".join(out), inners, i


def substitutions(cmd: str, level: int = 0, lenient: bool = False) -> Tuple[str, List[str]]:
    """(cmd with every top-level substitution replaced by SUBST_WORD, their bodies). Raises
    ValueError with the reason if the text can't be read safely. lenient: see _scan_subst."""
    try:
        out, inners, _end = _scan_subst(cmd, 0, "top", level, lenient)
    except _SubstError as e:
        raise ValueError(str(e)) from None
    return out, inners


# Writes confined to temp dirs: a redirect target or mkdir operand is allowed only if it is
# literally "$TMPDIR/..." or "${TMPDIR}/..." (the prefix inside double quotes) or an absolute path,
# with no '..' component and no other expansion, glob or substitution, resolving (realpath, with
# TMPDIR from the hook's environment) under realpath(/tmp) or realpath($TMPDIR), and never under the
# project root, the plan home, or a protected path. Without a project root nothing may be written.
_TEMP_PREFIXES = ("$TMPDIR/", "${TMPDIR}/")
_WIN_TEMP_PREFIXES = ("$TEMP/", "${TEMP}/", "$TMP/", "${TMP}/")
_TEMP_BAD_CHARS = "$`*?[]{}^#~\\"


def _temp_bases() -> List[str]:
    hp = harness_platform()
    if hp is not None:
        return hp.temp_dirs(force_win32=_is_win())
    bases = [os.path.realpath("/tmp")]
    tmp = os.environ.get("TMPDIR")
    if tmp and os.path.isabs(tmp):
        bases.append(os.path.realpath(tmp))
    return bases


def temp_write_problem(
    target: str,
    kinds: str,
    root: Optional[str],
    *,
    scratchpad_dir: Optional[str] = None,
) -> Optional[str]:
    """None if the verifier may write to target (see above), else the reason."""
    if not root:
        return Reason("pe.guards.temp_write_project_root", "the project root is unknown, so the verifier may not write anywhere.")
    if SUBST_WORD in target:
        return Reason("pe.guards.temp_write_substitution_target", "a substitution in a write target can name any file; write the path out.")
    kinds = kinds or "u" * len(target)
    win = _is_win()
    hp = harness_platform()
    base: Optional[str] = None
    rest = target
    prefixes = _TEMP_PREFIXES + (_WIN_TEMP_PREFIXES if win else ())
    for p in prefixes:
        if target.startswith(p) and set(kinds[:len(p)]) == {"d"}:  # "$TMPDIR/...": double-quoted
            var_name = p.strip("${}/")
            tmp = os.environ.get(var_name)
            if not tmp and win and var_name == "TMPDIR":
                tmp = os.environ.get("TEMP") or os.environ.get("TMP")
            if tmp and hp is not None and win:
                tmp = hp.msys_to_win_path(tmp, force_win32=True)
            if not tmp or not _is_abs(tmp):
                return Reason("pe.guards.temp_write_set_absolute", f"{var_name} is not set to an absolute path in the hook's environment.")
            base, rest = tmp, target[len(p):]
            break
    if base is None and not (target.startswith("/") or (win and _WIN_ABS_RE.match(target))):
        return (Reason("pe.guards.temp_write_tmpdir_absolute", "the read-only verifier may write only to \"$TMPDIR/...\" or an absolute path under "
                "/tmp or $TMPDIR, never into the project."))
    bad = sorted(set(rest) & set(_TEMP_BAD_CHARS))
    if bad:
        return (Reason("pe.guards.temp_write_target_no", f"{''.join(bad)!r} in the write target: no other expansion, glob or substitution is "
                "allowed after $TMPDIR/; write the path out."))
    if ".." in rest.split("/"):
        return Reason("pe.guards.temp_write_component_target", "a '..' component in the write target is not allowed.")
    joined = os.path.join(base, rest) if base else rest
    real = _canon(joined)
    # The specific reasons first: where the system temp dir lives must not change which one is given.
    if under(real, _canon(root)):
        return Reason("pe.guards.temp_write_inside_project", f"{real} is inside the project root {root}.")
    if under(real, _canon(plan_home())):
        return Reason("pe.guards.temp_write_inside_state", f"{real} is inside the plan state home.")
    what = protected_reason(real, None)
    if what:
        return Reason("pe.guards.temp_write_protected", f"{real} is {what}.")
    allowed_bases = list(_temp_bases())
    if scratchpad_dir:
        scratch_norm = hp.msys_to_win_path(scratchpad_dir, force_win32=True) if (hp is not None and win) else scratchpad_dir
        if _is_abs(scratch_norm):
            scratch_real = _canon(scratch_norm)
            if scratch_real not in ("/", "") and not (win and re.fullmatch(r"[A-Za-z]:/?", scratch_real)):
                allowed_bases.append(scratch_real)
    if not any(under(real, b) for b in allowed_bases):
        if scratchpad_dir:
            return Reason("pe.guards.temp_write_under_tmp_tmpdir_scratchpad", f"{real} is not under /tmp, $TMPDIR, or scratchpad_dir.")
        return Reason("pe.guards.temp_write_under_tmp_tmpdir", f"{real} is not under /tmp or $TMPDIR.")
    return None


# Shell variables the verifier may assign with for/read: unquoted lowercase names that are neither a
# zsh special parameter nor in the environment. An uppercase name can be PATH, IFS, TMPDIR, HOME or
# PLAN_ENGINE_CLI (for PATH in ./bin; do ls; done runs ./bin/ls), and lowercase zsh parameters are
# tied to them or run code: path is PATH, mapfile[f]= writes f, functions/aliases define commands,
# chpwd_functions run on cd. List: zsh -f's ${(k)parameters} (zsh/parameter, zsh/zleparameter,
# zsh/termcap, zsh/terminfo, zsh/watch) plus zsh/mapfile, zsh/system, zsh/datetime, zsh/langinfo,
# zle and hook arrays, and the lowercase proxy variables network tools read.
SHELL_SPECIAL_NAMES = frozenset((
    "aliases argv builtins cdpath commands dirstack dis_aliases dis_builtins dis_functions "
    "dis_functions_source dis_galiases dis_patchars dis_reswords dis_saliases fignore fpath "
    "funcfiletrace funcsourcetrace funcstack functions functions_source functrace galiases "
    "histchars history historywords jobdirs jobstates jobtexts keymaps mailpath manpath module_path "
    "modules nameddirs options parameters patchars path pipestatus prompt psvar reswords saliases "
    "signals status termcap terminfo userdirs usergroups watch widgets zsh_eval_context "
    "zsh_scheduled_events mapfile sysparams errnos epochtime langinfo match mbegin mend reply "
    "region_highlight zle_highlight killring registers chpwd_functions precmd_functions "
    "preexec_functions periodic_functions zshaddhistory_functions zshexit_functions all_proxy "
    "ftp_proxy grpc_proxy http_proxy https_proxy no_proxy").split())
_VAR_NAME_RE = re.compile(r"[a-z][a-z0-9_]*")


def var_name_problem(name: str, kinds: str) -> Optional[str]:
    """None if for/read may assign the shell variable `name`, else the reason."""
    if set(kinds or "u") - {"u"} or not _VAR_NAME_RE.fullmatch(name):
        return (Reason("pe.guards.var_name_shell_variable_assign", f"shell variable name '{name}': for/read in the read-only verifier may assign only "
                "unquoted lowercase names ([a-z][a-z0-9_]*); an uppercase name can be PATH, IFS, "
                "TMPDIR, HOME or PLAN_ENGINE_CLI, which change what later commands run or write."))
    if name in SHELL_SPECIAL_NAMES or name in os.environ:
        return (Reason("pe.guards.var_name_shell_variable_already", f"shell variable '{name}' already has a meaning (a zsh special parameter or an "
                "environment variable); assigning it in for/read could change what later commands "
                "run or write. Use another name."))
    return None


def read_problem(argv: List[str], kinds: List[str]) -> Optional[str]:
    """read: only -r, then variable names (see var_name_problem)."""
    for word, wk in zip(argv[1:], kinds[1:]):
        if word.startswith("-"):
            if re.fullmatch(r"-r+", word):
                continue
            return (Reason("pe.guards.read_option_accepted", f"read option '{word}' is not accepted; the read-only verifier accepts only "
                    "read [-r] NAME..."))
        problem = var_name_problem(word, wk)
        if problem:
            return problem
    return None


# Shell keywords around allowed commands: leading if/then/elif/else/do/while/until/!/{ are stripped
# from a simple command (what follows is checked as a command), a lone fi/done/} is a no-op, and
# `for NAME [in WORD...]` is a no-op (its words were checked like any word, its NAME by
# var_name_problem). Other compound commands are refused.
_LEADING_KEYWORDS = frozenset({"if", "then", "elif", "else", "do", "while", "until", "!", "{"})
_END_KEYWORDS = frozenset({"fi", "done", "}"})
_REJECTED_KEYWORDS = frozenset({"case", "esac", "select", "function", "[[", "]]", "coproc",
                                "foreach", "repeat", "end", "always"})
_KEYWORDS_ALLOWED = ("if/then/elif/else/fi, while/until/do/done, for NAME [in WORD...], ! and { } "
                     "around allowed commands")


def _unquoted(kinds: str) -> bool:
    return set(kinds) <= {"u"}


def _strip_keywords(seg: Segment) -> None:
    """Remove leading shell keywords from seg.argv; what follows them is a whole simple command, so
    its assignments and wrappers are split off as segments() does at a command start."""
    if seg.assignments:
        return  # `X=1 if ...`: 'if' after an assignment is a command name, not a keyword
    stripped = False
    while seg.argv and seg.argv[0] in _LEADING_KEYWORDS and _unquoted(seg.argv_kinds[0]):
        seg.argv.pop(0)
        seg.argv_kinds.pop(0)
        stripped = True
    if not stripped:
        return
    while seg.argv:
        m = _ASSIGNMENT_RE.match(seg.argv[0])
        if not (m and _unquoted(seg.argv_kinds[0][:m.end()])):
            break
        seg.assignments.append(seg.argv.pop(0))
        seg.assignment_kinds.append(seg.argv_kinds.pop(0))
    while seg.argv and _norm_cmd(seg.argv[0]) in WRAPPERS and len(seg.argv) > 1:
        seg.wrappers.append(seg.argv.pop(0))
        seg.wrapper_kinds.append(seg.argv_kinds.pop(0))
        while seg.argv and (seg.argv[0].startswith("-") or "=" in seg.argv[0]):
            seg.wrappers.append(seg.argv.pop(0))
            seg.wrapper_kinds.append(seg.argv_kinds.pop(0))


def _for_problem(seg: Segment) -> Optional[str]:
    argv, kinds = seg.argv, seg.argv_kinds
    if len(argv) < 2:
        return Reason("pe.guards.for_needs_name", "for needs a NAME; the read-only verifier accepts for NAME [in WORD...].")
    problem = var_name_problem(argv[1], kinds[1])
    if problem:
        return problem
    if len(argv) > 2 and not (argv[2] == "in" and _unquoted(kinds[2])):
        return (Reason("pe.guards.for_accepts_name", "the read-only verifier accepts only `for NAME` or `for NAME in WORD...` (one name; "
                "not zsh's `for a b in ...`)."))
    return None


def _bound_names(segs: Sequence[Segment]) -> Set[str]:
    """Variables assigned by for/read in this command (valid names only; others are refused)."""
    names: Set[str] = set()
    for seg in segs:
        if not seg.argv or not _unquoted(seg.argv_kinds[0]):
            continue
        if seg.argv[0] == "for" and len(seg.argv) > 1 \
                and var_name_problem(seg.argv[1], seg.argv_kinds[1]) is None:
            names.add(seg.argv[1])
        elif seg.argv[0] == "read":
            names.update(w for w, k in zip(seg.argv[1:], seg.argv_kinds[1:])
                         if not w.startswith("-") and var_name_problem(w, k) is None)
    return names


_BOUND_REF_RE = re.compile(r"[a-z][a-z0-9_]*")
# ---- expansions that may reach a verifier command (X-008, verification round 1)
# Data (a substitution's output, a for/read value) must never reach a zsh subscript, arithmetic,
# modifier, flag or glob-qualifier context: `cat $HOME[$(cmd)]` evaluates the output as subscript
# arithmetic and a nested HOME[$(...)] in it runs a command; `cat $HOME[l]` does the same with a read
# value. So the verifier accepts a POSITIVE set of expansions in every word of every command (argv,
# for words, and input-redirect/here-string targets; write targets: temp_write_problem):
#   "$name"   name assigned by for/read in the same command, or PLAN_ENGINE_CLI (the installed CLI)
#   "$( )"    / "` `" / "$(( ))": the SUBST_WORD placeholder fully inside double quotes, or a whole
#             unquoted word that is nothing but one substitution (`cat $(ls)`, `diff <(...) a`)
# each fully double-quoted (no word splitting, globbing or GLOB_SUBST) and followed by no character
# that starts a subscript, modifier, flag or qualifier (EXPANSION_FOLLOW_BAD, checked on the word's
# value, so "$l"[1] counts too). Every other '$' (unquoted $l, $HOME, $1, $@, $=x, ...) is refused, and
# '${' or '$NAME[' are refused in any quoting.
EXPANSION_FOLLOW_BAD = "[:({#%/^=~"
_TRUSTED_ENV_REFS = frozenset({"PLAN_ENGINE_CLI", "PLAN_ENGINE_ACK", "PLAN_ENGINE_PY"})
_SUBSCRIPT_RE = re.compile(r"\$\{|\$\[|\$[A-Za-z_][A-Za-z0-9_]*\[")  # ${...}, $[...], $NAME[...]
_ANY_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def literal_subscript_problem(word: str) -> Optional[str]:
    """'${' or '$NAME[' in any quoting (checked last, so command-specific reasons come first)."""
    m = _SUBSCRIPT_RE.search(word)
    if m:
        return (Reason("pe.guards.literal_subscript_parameter_expansion", f"parameter expansion '{m.group(0)}' in '{word}' (a ${{...}} or $[...] expansion or a NAME[...] "
                "subscript, which zsh evaluates as arithmetic and can run a command) is not allowed "
                "for the read-only verifier, in any quoting."))
    return None


def expansion_problem(word: str, kinds: str, bound: Set[str]) -> Optional[str]:
    """None if every expansion in word is one the verifier accepts (see above), else the reason.
    Quoted or escaped '${'/'$NAME[' text is left to literal_subscript_problem()."""
    kinds = kinds or "u" * len(word)
    for m in _SUBSCRIPT_RE.finditer(word):
        if kinds[m.start()] in ("u", "d"):
            return literal_subscript_problem(word)
    start = 0
    while True:
        j = word.find(SUBST_WORD, start)
        if j == -1:
            break
        end = j + len(SUBST_WORD)
        whole = word == SUBST_WORD and set(kinds) <= {"u"}
        quoted = set(kinds[j:end]) == {"d"} and word[end:end + 1] not in tuple(EXPANSION_FOLLOW_BAD)
        if not (whole or quoted):
            return (Reason("pe.guards.expansion_substitution_inside", f"substitution inside '{word}': the read-only verifier accepts a substitution only "
                    "as a whole unquoted word (cat $(ls)) or fully inside double quotes and not "
                    f"followed by any of {EXPANSION_FOLLOW_BAD!r} (\"$(ls)\"), so its output can't "
                    "reach a subscript, modifier or glob qualifier."))
        start = end
    for j, (ch, k) in enumerate(zip(word, kinds)):
        if ch != "$" or k not in ("u", "d"):
            continue
        n = _ANY_NAME_RE.match(word, j + 1)
        name = n.group(0) if n else ""
        end = n.end() if n else j + 1
        ok = (name and (name in bound or name in _TRUSTED_ENV_REFS)
              and set(kinds[j:end]) == {"d"}
              and word[end:end + 1] not in tuple(EXPANSION_FOLLOW_BAD))
        if not ok:
            return (Reason("pe.guards.expansion_parameter_name", f"parameter expansion in '{word}' is not allowed for the read-only verifier: only "
                    "\"$name\" of a variable assigned by for/read in the same command (or "
                    "\"$PLAN_ENGINE_CLI\") is, fully inside double quotes and not followed by any of "
                    f"{EXPANSION_FOLLOW_BAD!r}. Write the value out."))
    return None


def _dollars_are_bound(word: str, kinds: str, bound: Set[str]) -> bool:
    """True if every '$' in word expands "$name" of a for/read variable of this command."""
    for j, (ch, k) in enumerate(zip(word, kinds)):
        if ch != "$":
            continue
        if k not in ("u", "d"):
            return False
        m = _BOUND_REF_RE.match(word, j + 1)
        if not m or m.group(0) not in bound or word[m.end():m.end() + 1] == "[":
            return False  # no name, an unbound one, or a zsh subscript ($l[...] is arithmetic)
    return True


def _tok_signature(toks: Sequence[Tok]) -> Tuple[Tuple[str, str, bool], ...]:
    sig = [(t.value, t.kinds, t.punct) for t in toks]
    while sig and sig[-1] == (";", "u", True):  # a trailing newline
        sig.pop()
    return tuple(sig)


def _seg_signature(seg: Segment) -> Tuple[Any, ...]:
    return (tuple(seg.assignments), tuple(seg.wrappers), tuple(zip(seg.argv, seg.argv_kinds)))


def verifier_check(
    cmd: str,
    declared: Sequence[str],
    cwd: Optional[str] = None,
    root: Optional[str] = None,
    *,
    scratchpad_dir: Optional[str] = None,
) -> Optional[str]:
    """None if the command is allowed for plan-engine:phase-verifier, else the reason. cwd is the
    command's working directory and root the project root: writes are allowed only into temp dirs
    outside root (temp_write_problem), and not at all without root."""
    facts: Dict[str, bool] = {}
    reason = _verifier_check(
        cmd, declared, [_canon(cwd or os.getcwd())], root, 0, facts, scratchpad_dir=scratchpad_dir
    )
    if reason is None and facts.get("git") and facts.get("write"):
        # Defence in depth (P4 verification round 2): git reads files, so nothing else in the same
        # command may write one. git's own output redirection (git log > "$TMPDIR/x") stays allowed.
        return (Reason("pe.guards.verifier_command_runs", "a command that runs git may not also write a file (a redirect of another command, "
                "mkdir): the write could change what git reads. Run the write and git as separate "
                "commands; git's own output redirection is allowed."))
    return reason


def _verifier_cwds(text: str, cwds: List[Optional[str]]) -> List[Optional[str]]:
    """Directories the segments of text may run in (cd targets; None: unknown). The verifier
    accepts no environment expansion in cd, so only literal and tilde targets are known."""
    lx = lex(text)
    if lx is None:
        return list(cwds)
    segs = segments(lx.toks)
    for seg in segs:
        _strip_keywords(seg)
    return _cd_candidates(segs, cwds, {})


def _verifier_check(cmd: str, declared: Sequence[str], cwds: List[Optional[str]],
                    root: Optional[str], depth: int,
                    facts: Optional[Dict[str, bool]] = None,
                    *, scratchpad_dir: Optional[str] = None) -> Optional[str]:
    facts = {} if facts is None else facts
    lexed = lex(cmd)
    # Declared verify/check commands run as written: compare token by token (value, quoting and
    # operators), so a newline or a different quote can't turn a declared command into another one.
    decl_sigs = set()
    decl_segs = set()
    for c in declared:
        d = lex(c)
        if d is None:
            continue
        decl_sigs.add(_tok_signature(d.toks))
        dsegs = segments(d.toks)
        if len(dsegs) == 1 and not dsegs[0].redirects:
            decl_segs.add(_seg_signature(dsegs[0]))
    if lexed is not None:
        sig = _tok_signature(lexed.toks)
        if sig in decl_sigs:
            return None
        if len(sig) > 3 and sig[0][:2] == ("cd", "uu") and not sig[1][2] \
                and sig[2] == ("&&", "uu", True) and sig[3:] in decl_sigs:
            return None
    if lexed is not None and lexed.heredocs:
        # An unquoted-delimiter here-document body is expanded with its quotes read as plain text,
        # which the substitution scanner can't follow: no substitution at all next to a heredoc.
        for bad in ("$(", "`", "<(", ">("):
            if bad in lexed.exec_text:
                return (Reason("pe.guards.verifier_command_process_substitution_together", f"'{bad}' (command/process substitution) together with a here-document is "
                        "not allowed for the read-only verifier."))
        # The body of an UNQUOTED-delimiter here-document is expanded like a double-quoted word
        # ($name, $NAME[...] subscripts, ${...}, $[...], $((...)), backticks), and lex() moves it out
        # of the tokens the word checks see. Fail closed: no '$' or backtick in such a body at all.
        # A quoted delimiter (<<'EOF', <<"EOF", <<\EOF) keeps the body literal and stays allowed.
        for delim, quoted, body in lexed.heredocs:
            if not quoted and ("$" in body or "`" in body):
                return (Reason("pe.guards.verifier_document_body", f"here-document <<{delim}: its body is expanded (unquoted delimiter) and "
                        "contains '$' or a backtick, which the read-only verifier refuses there. "
                        f"Quote the delimiter (<<'{delim}') to keep the body literal."))
    else:
        try:
            text, inners = substitutions(cmd, depth)
        except ValueError as e:
            return Reason("pe.guards.verifier_substitutions_unreadable", str(e))
        outer_cwds = _verifier_cwds(text, cwds)
        for body in inners:
            reason = _verifier_check(
                body, declared, outer_cwds, root, depth + 1, facts, scratchpad_dir=scratchpad_dir
            )
            if reason:
                return Reason("pe.guards.verifier_substitution", f"in the substitution '{body.strip()[:80]}': {reason}")
        if text != cmd:
            lexed = lex(text)
    if lexed is None:
        return Reason("pe.guards.verifier_parse_command", "could not parse the command; use simple read-only commands.")
    # Constructs whose meaning differs between shells or that the guard can't follow: rejected on
    # purpose, not by accident of tokenisation.
    if lexed.hash_word:
        return (Reason("pe.guards.verifier_unquoted_start", "an unquoted '#' at the start of a word is a comment in some shells and a word in "
                "others; remove the comment or quote the '#'."))
    for ch in lexed.exec_text:
        if (ord(ch) < 32 and ch not in "\t\n") or ord(ch) == 127:
            return (Reason("pe.guards.verifier_control_character", f"control character {ch!r} in the command; shells and this guard may read it "
                    "differently. Remove it."))
    # Substitutions were checked and replaced above; what is left is quoted or escaped text, refused
    # as before (defence in depth: the scanner and the shell must agree on every one).
    for bad in ("$(", "`", "<(", ">("):
        if bad in lexed.exec_text:
            return (Reason("pe.guards.verifier_command_process_substitution_outside", f"'{bad}' (command/process substitution) is not allowed for the read-only verifier "
                    "outside a substitution it can check (quoted, escaped or next to a here-document)."))
    toks = lexed.toks
    for i, t in enumerate(toks):
        if t.punct:
            if t.value == "&":
                return (Reason("pe.guards.verifier_background_job", "'&' (a background job) is not allowed for the read-only verifier: a job that "
                        "keeps running can change files after the guard checked a later command."))
            if t.value == "(" and i + 1 < len(toks) and toks[i + 1].punct and toks[i + 1].value == "(" \
                    and toks[i + 1].glued:
                return (Reason("pe.guards.verifier_arithmetic_command", "'((' (an arithmetic command) is not allowed for the read-only verifier: it "
                        "evaluates variable values as arithmetic, where a subscript can run a command."))
            if t.value == "(" and i > 0 and not (toks[i - 1].punct
                                                and toks[i - 1].value in COMMAND_SEPARATORS):
                # zsh glob qualifiers (*(e:'cmd':) runs cmd), =(cmd), (a|b) pattern groups, <(...)
                return (Reason("pe.guards.verifier_after_glob", f"'(' after '{toks[i - 1].value}' is a glob qualifier or pattern group (zsh "
                        "glob qualifiers run code); a '(' may only open a subshell at the start of "
                        "a command. Quote it."))
            continue
        if set(t.kinds) & {"a", "l"}:
            return (Reason("pe.guards.verifier_ansi_locale", f"ANSI-C $'...' or locale $\"...\" quoting in '{t.value}' is not allowed for the "
                    "read-only verifier; use plain single or double quotes."))
        for j, (ch, k) in enumerate(zip(t.value, t.kinds)):
            if ch == "$" and k in ("u", "d") and j + 1 < len(t.value) and t.value[j + 1] in "{[(":
                if t.value.startswith("${TMPDIR}", j) or (
                    _is_win() and (t.value.startswith("${TEMP}", j) or t.value.startswith("${TMP}", j))
                ):
                    continue  # the plain braced name, for "${TMPDIR}/..." write targets
                return (Reason("pe.guards.verifier_expansion_value", f"'${t.value[j + 1]}' expansion in '{t.value}' is not allowed for the "
                        "read-only verifier; write the value out."))
    segs = segments(toks)
    for seg in segs:
        _strip_keywords(seg)
    bound = _bound_names(segs)
    cwds = _cd_candidates(segs, cwds, {})
    for seg in segs:
        # Redirects first, on every segment (keyword segments such as `done > f` included).
        for (op, target), tk in zip(seg.redirects, seg.redirect_kinds):
            if ">" not in op:
                if op not in ("<<", "<<-"):  # a here-document delimiter is never expanded
                    problem = (expansion_problem(target, tk, bound)  # < file, <<< here-string
                               or literal_subscript_problem(target))
                    if problem:
                        return Reason("pe.guards.verifier_redirection", f"redirection '{op} {target}': {problem}")
                continue
            if op in (">&", "<&") and (target.isdigit() or target == "-"):
                continue
            if target == "/dev/null":
                continue
            problem = temp_write_problem(target, tk, root, scratchpad_dir=scratchpad_dir)
            if problem:
                return (Reason("pe.guards.verifier_output_redirection", f"output redirection '{op} {target}' writes a file; the verifier is read-only "
                        f"except for temp files: {problem}"))
            if not (seg.argv and _norm_cmd(seg.argv[0]) == "git"):
                facts["write"] = True
        if _seg_signature(seg) in decl_segs:
            continue  # the whole segment, assignments and wrappers included, is a declared command
        if seg.assignments:
            return (Reason("pe.guards.verifier_variable_assignment", f"variable assignment '{seg.assignments[0]}' is not allowed for the read-only "
                    "verifier (it can change what a command runs, e.g. GIT_EXTERNAL_DIFF, PATH) "
                    "unless the whole command is a declared verify/check command."))
        if seg.wrappers:
            return (Reason("pe.guards.verifier_command_wrapper", f"command wrapper '{' '.join(seg.wrappers)}' is not allowed for the read-only "
                    "verifier; run the command directly (bare 'env' is allowed)."))
        argv = seg.argv
        if not argv:
            continue
        if len(argv) == 1 and argv[0] in _END_KEYWORDS and _unquoted(seg.argv_kinds[0]):
            continue  # fi, done, }
        if argv[0] in _REJECTED_KEYWORDS and _unquoted(seg.argv_kinds[0]):
            return (Reason("pe.guards.verifier_shell_keyword", f"shell keyword '{argv[0]}' is not allowed for the read-only verifier; only "
                    f"{_KEYWORDS_ALLOWED}."))
        # zsh ends a { } group at an unquoted '}' word even mid-line and then reads what follows
        # (probed: `{ echo hi } always { echo X }` ran echo X), so '{' and '}' must be the leading
        # or the lone word of a command; anywhere else they are refused.
        for word, wk in zip(argv, seg.argv_kinds):
            if word in ("{", "}") and _unquoted(wk):
                return (Reason("pe.guards.verifier_unquoted_inside", f"an unquoted '{word}' inside a command: zsh ends or opens a {{ }} group there "
                        "and runs what follows. End the command with ';' before '}' (or quote it)."))
        # The shell turns an unquoted {a,b} into several words AFTER this guard has read them.
        for word, wk in zip(argv, seg.argv_kinds):
            problem = brace_problem(word, wk)
            if problem:
                return problem
        # Every expansion in every word, for words included (mkdir operands: temp_write_problem).
        temp_ops: Set[int] = set()
        if _norm_cmd(argv[0]) == "mkdir":
            problem, ops = mkdir_operands(argv)
            if problem:
                return problem
            temp_ops = set(ops)
        for idx, (word, wk) in enumerate(zip(argv, seg.argv_kinds)):
            if idx in temp_ops:
                continue
            problem = expansion_problem(word, wk, bound)
            if problem:
                return problem
        if _unquoted(seg.argv_kinds[0]):
            if argv[0] == "for":
                problem = _for_problem(seg) or _literal_words_problem(argv)
                if problem:
                    return problem
                continue  # assigns NAME only; its words were checked like any other word
        if SUBST_WORD in argv[0]:
            return (Reason("pe.guards.verifier_substitution_command", "a substitution in command position runs whatever it prints; the read-only "
                    "verifier needs the command name written out."))
        base = _norm_cmd(argv[0])
        mkdir_ops: Set[int] = set()
        if base == "mkdir":
            problem, ops = mkdir_operands(argv)
            if problem:
                return problem
            mkdir_ops = set(ops)  # checked by temp_write_problem below instead
        if VERIFIER_ARG_POLICY.get(base) is not None:
            # A policy checks options and operands word by word, so every word must reach the
            # program exactly as written: no glob (it may match several files, or files named
            # like options) and no parameter expansion. Policy-free read-only commands keep globs.
            for idx, (word, wk) in enumerate(zip(argv, seg.argv_kinds)):
                if idx in mkdir_ops:
                    continue
                if SUBST_WORD in word:
                    return (Reason("pe.guards.verifier_substitution_option", f"substitution in '{word}': '{base}' has an option policy, which can't "
                            "know what a substitution prints (it may print an option). Write the "
                            "value out."))
                if "\n" in word or "\r" in word:
                    return (Reason("pe.guards.verifier_multi_line", f"multi-line word {word!r}: '{base}' has an option policy, which reads "
                            "each word as one line (sed would run every line as a command). Use "
                            "one line per word, e.g. several sed -e options."))
                if word.startswith("=") and wk[:1] == "u" and word != "=":  # a lone = is literal
                    return (Reason("pe.guards.verifier_zsh_replaces", f"'{word}': zsh replaces a word starting with an unquoted '=' by a "
                            "command's path. Quote it."))
                metas = unquoted_chars(word, wk, GLOB_META + EXTGLOB_META)
                if metas and word != "[":  # a lone '[' (e.g. the command '[') has no ']': no glob
                    return (Reason("pe.guards.verifier_unquoted_glob", f"unquoted glob character(s) {metas!r} in '{word}': '{base}' has an "
                            "option policy, which can't know what a glob expands to (several "
                            "operands, or files named like options). Quote the word or list the "
                            "files."))
                if any(c == "$" and k in ("u", "d") for c, k in zip(word, wk)):
                    return (Reason("pe.guards.verifier_parameter_expansion", f"parameter expansion in '{word}': '{base}' has an option policy, "
                            "which can't know what $... expands to. Write the value out."))
        sanc = sanctioned(argv)
        if sanc:
            if sanc[0] == "cli" and sanc[1] in VERIFIER_CLI:
                problem = _literal_words_problem(argv)
                if problem:
                    return problem
                continue
            return Reason("pe.guards.verifier_ledger_cli", f"ledger-cli.py {sanc[1]} is not available to the verifier ({sorted(VERIFIER_CLI)}).")
        if "/" in argv[0] or ("\\" in argv[0] and _is_win()):
            # `./sort` or `src/ls` runs a file from the repo, not the read-only system command.
            return (Reason("pe.guards.verifier_runs_program", f"'{argv[0]}' runs a program by path; call allowlisted commands by name "
                    f"('{base}')."))
        if base not in READONLY_CMDS:
            if base == "py" or base.rstrip("0123456789.") in INTERPRETERS or base in _OPAQUE_WIN_WRAPPERS:
                return (Reason("pe.guards.verifier_verifiers_allowlist_interpreters", f"'{base}' is not on the verifier's read-only allowlist; interpreters are "
                        "never allowed. Read the ledger with jq instead, e.g. "
                        "jq '.phases[] | select(.id==\"P2\")' \"<state_dir>/plan-ledger.json\" "
                        "(state_dir from: python3 \"$PLAN_ENGINE_CLI\" status --json)."))
            return Reason("pe.guards.verifier_verifiers_allowlist", f"'{base}' is not on the verifier's read-only allowlist.")
        policy = VERIFIER_ARG_POLICY[base]
        if policy is not None:
            problem = policy(argv)
            if problem:
                return problem
        if base == "git":
            problem = git_config_program_problem(
                argv, cwds, seg.argv_kinds, root, scratchpad_dir=scratchpad_dir
            )
            if problem:
                return problem
            facts["git"] = True
        for idx in sorted(mkdir_ops):
            problem = temp_write_problem(
                argv[idx], seg.argv_kinds[idx], root, scratchpad_dir=scratchpad_dir
            )
            if problem:
                return Reason("pe.guards.verifier_mkdir", f"mkdir '{argv[idx]}': {problem}")
            facts["write"] = True
        if base == "read":
            problem = read_problem(argv, seg.argv_kinds)
            if problem:
                return problem
        if base in ZSH_BUILTINS:
            for word, wk in zip(argv[1:], seg.argv_kinds[1:]):
                if base in ZSH_PRINT_ONLY:
                    if "`" in word or not _dollars_are_bound(word, wk, bound):
                        return (Reason("pe.guards.verifier_zsh_builtin_lets", f"'{base}' is a zsh builtin; the read-only verifier lets it take a '$' "
                                "only as \"$name\" of a variable assigned by for/read in the same "
                                f"command, never a literal '$' or backtick: {word!r}. Write the value "
                                "without '$' or backticks."))
                    continue
                if "$" in word or "`" in word:
                    return (Reason("pe.guards.verifier_zsh_builtin_re_evaluate", f"'{base}' is a zsh builtin, which may re-evaluate an argument (name "
                            "subscripts, arithmetic, (e) flags), and an argument containing '$' or a "
                            f"backtick can then run a command, even quoted: {word!r}. Write the value "
                            "without '$' or backticks."))
                if SUBST_WORD in word:
                    return (Reason("pe.guards.verifier_zsh_builtin_re_evaluate_2", f"'{base}' is a zsh builtin, which may re-evaluate an argument, so it may "
                            "not take a substitution's output (only echo may). Write the value out."))
        problem = _literal_words_problem(
            [w for idx, w in enumerate(argv) if idx not in mkdir_ops]
        )
        if problem:
            return problem
    return None


def _literal_words_problem(words: Sequence[str]) -> Optional[str]:
    for word in words:
        problem = literal_subscript_problem(word)
        if problem:
            return problem
    return None
