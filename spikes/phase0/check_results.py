"""Check Phase 0 results files and the documents that cite them.

  python3 check_results.py <platform>            results/<platform>.md has every required flag, each value valid
  python3 check_results.py --record FILE          every flag in results/*.md is named in FILE (the decision record)
  python3 check_results.py --provisional FILES    the only "provisional" mentions left refer to P0-21, P0-25 or P0-22
  python3 check_results.py --tables FILES         every Markdown table row has its table's column count
  python3 check_results.py --self-test            build good and bad temp files and assert the verdicts

Platforms: claude-only, mac, wsl, windows, cloud-browser. A results file holds one FLAG=value per line,
with any Markdown notes around them. A value is non-empty, has no whitespace and no home path, and is either
a valid value for its flag or NA:<reason>. Every platform file but `claude-only` also needs P0_CC_VERSION.
`claude-only` holds research findings written by hand, so its values may be prose: there only the first
word (trailing , ; : dropped) must be a valid value for its flag, and the whole value must still be
non-empty and free of home paths.
Results are read from the `results/` folder next to this script. Exit 0 on pass, 1 on fail.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
import tempfile
from pathlib import Path

RESULTS_DIR = Path(__file__).resolve().parent / "results"
PLATFORMS = ("claude-only", "mac", "wsl", "windows", "cloud-browser")
PROSE_PLATFORMS = ("claude-only",)  # values may carry a prose explanation after the first word

BOOL = ("true", "false")
NUM = re.compile(r"\d+(\.\d+)?")
INT = re.compile(r"\d+")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]*")
STEP = ("ok", "prompt", "denied", "unavailable")

# Allowed values per flag: a tuple of literals, or a compiled pattern (full match).
VALUES: dict = {
    "P0_CC_VERSION": re.compile(r"\d+\.\d+\.\d+[A-Za-z0-9.+-]*"),
    "P0_1_TIMEOUT_SIGNAL": ("TERM", "INT", "KILL", "none"),
    "P0_1_TIMEOUT_GRACE_MS": NUM,
    "P0_1_TREE_KILLED": BOOL,
    "P0_1_EXIT_SIGNAL": TOKEN,
    "P0_1_DEBUG_TIMEOUT_LINE": ("present", "absent"),
    "P0_3_VERSION_SOURCE": ("execpath", "transcript", "unknown"),
    "P0_3_VERSION_MS": NUM,
    "P0_3_INSTALL": ("native", "npm"),
    "P0_4_LAUNCH_ENV": BOOL,
    "P0_4_SETTINGS_ENV": BOOL,
    "P0_4_MANAGED_ENV": BOOL,
    "P0_18_CLOUD_ENV": BOOL,
    "P0_5_LOGGED_IN_CEILING_BYTES": INT,
    "P0_5_PREFILL_SURVIVES_LOGIN": BOOL,
    "P0_6_CLAUDECODE_IN_BASH": BOOL,
    "P0_6_SESSION_ID_IN_BASH": BOOL,
    "P0_6_CLIPBOARD": STEP,
    "P0_6_BROWSER_OPEN": STEP,
    "P0_6_OUTSIDE_FILE": STEP,
    "P0_9_BARE_1": ("probe", "sibling-a", "sibling-b", "ambiguous", "error"),
    "P0_9_BARE_2": ("probe", "sibling-a", "sibling-b", "ambiguous", "error"),
    "P0_9_BARE_3": ("probe", "sibling-a", "sibling-b", "ambiguous", "error"),
    "P0_11_STOP_CAP": re.compile(r"\d+|none"),
    "P0_13_HARDENING_STATE": TOKEN,
    "P0_13_HOOK_WRITE": ("ok", "denied"),
    "P0_13_BASH_WRITE": ("ok", "denied"),
    "P0_13_BASH_READ": ("ok", "denied"),
    "P0_13_FILE_MODE": re.compile(r"0?[0-7]{3,4}|ntfs"),
    "P0_14_LABELS_APPLIED": BOOL,
    "P0_15_UNPROMPTED_RAN": BOOL,
    "P0_15_WITH_NAME_RAN": BOOL,
    "P0_16_REMOTE_IN_HOOKS": BOOL,
    "P0_24_HOOKS_LOADED": BOOL,
    # `claude-only` platform (P1); values are free tokens apart from the timing,
    # which is recorded as median/max ms. Not `claude`: results/claude.md would be
    # loaded as a CLAUDE.md memory file on case-insensitive filesystems.
    "P0_23_PY_200KB_MS": re.compile(r"\d+(\.\d+)?/\d+(\.\d+)?"),
    "P0_20_SEARCH_16HEX": TOKEN,
    "P0_20_UNAUTH_ISSUE_READ": TOKEN,
    "P0_25_FIREWALL": TOKEN,
}
for _surface in ("TERMINAL", "VSCODE", "DESKTOP", "SDK", "CLOUD"):
    VALUES[f"P0_2_{_surface}_SHOWN"] = BOOL
    VALUES[f"P0_2_{_surface}_MODEL_SAW"] = BOOL


def _p2(*surfaces: str) -> list:
    return [f"P0_2_{s}_{k}" for s in surfaces for k in ("SHOWN", "MODEL_SAW")]


P0_1 = [
    "P0_1_TIMEOUT_SIGNAL",
    "P0_1_TIMEOUT_GRACE_MS",
    "P0_1_TREE_KILLED",
    "P0_1_EXIT_SIGNAL",
    "P0_1_DEBUG_TIMEOUT_LINE",
]
P0_3 = ["P0_3_VERSION_SOURCE", "P0_3_VERSION_MS", "P0_3_INSTALL"]
P0_6 = [
    "P0_6_CLAUDECODE_IN_BASH",
    "P0_6_SESSION_ID_IN_BASH",
    "P0_6_CLIPBOARD",
    "P0_6_BROWSER_OPEN",
    "P0_6_OUTSIDE_FILE",
]
P0_7 = [
    f"P0_7_{m}_{k}"
    for m in ("SPOOL", "JSONL", "PERPROC")
    for k in ("LOST", "TORN", "P95_MS", "P99_MS", "MAX_MS")
]
for _flag in P0_7:
    VALUES[_flag] = INT if _flag.endswith(("_LOST", "_TORN")) else NUM
P0_13 = [
    "P0_13_HARDENING_STATE",
    "P0_13_HOOK_WRITE",
    "P0_13_BASH_WRITE",
    "P0_13_BASH_READ",
    "P0_13_FILE_MODE",
]

REGISTRY: dict = {
    "claude-only": ["P0_23_PY_200KB_MS", "P0_20_SEARCH_16HEX", "P0_20_UNAUTH_ISSUE_READ", "P0_25_FIREWALL"],
    "mac": [
        "P0_CC_VERSION",
        *P0_1,
        *_p2("TERMINAL", "VSCODE", "DESKTOP", "SDK"),
        *P0_3,
        "P0_4_LAUNCH_ENV",
        "P0_4_SETTINGS_ENV",
        "P0_4_MANAGED_ENV",
        *P0_6,
        *P0_7,
        "P0_9_BARE_1",
        "P0_9_BARE_2",
        "P0_9_BARE_3",
        "P0_11_STOP_CAP",
        *P0_13,
        "P0_15_UNPROMPTED_RAN",
        "P0_15_WITH_NAME_RAN",
        "P0_24_HOOKS_LOADED",
    ],
    "wsl": ["P0_CC_VERSION", *P0_1, *_p2("TERMINAL"), *P0_3, *P0_6, *P0_7, *P0_13],
    "windows": ["P0_CC_VERSION", *P0_1, *_p2("TERMINAL"), *P0_3, *P0_6, *P0_7, *P0_13],
    "cloud-browser": [
        "P0_CC_VERSION",
        *_p2("CLOUD"),
        "P0_18_CLOUD_ENV",
        "P0_5_LOGGED_IN_CEILING_BYTES",
        "P0_5_PREFILL_SURVIVES_LOGIN",
        "P0_14_LABELS_APPLIED",
        "P0_16_REMOTE_IN_HOOKS",
    ],
}

FLAG_LINE = re.compile(r"^\s*(P0_[A-Z0-9_]+)=(.*)$")
NA = re.compile(r"NA:[A-Za-z0-9._-]+")
HOME_PATTERNS = re.compile(
    r"(^~)|/Users/|/home/|[A-Za-z]:[\\/]+Users[\\/]|/mnt/[a-z]/Users/|\\Users\\", re.IGNORECASE
)
ALLOWED_PROVISIONAL = {"21", "22", "25"}


def home_markers() -> list:
    out = []
    home = os.path.expanduser("~")
    if home and home not in ("/", "~"):
        out.append(home.lower())
    try:
        user = getpass.getuser()
    except (OSError, KeyError, ImportError):
        user = ""
    if len(user) >= 4:
        out.append(user.lower())
    return out


def value_problem(flag: str, value: str, prose: bool = False) -> str | None:
    if value.strip() == "":
        return "empty value"
    if HOME_PATTERNS.search(value) or any(m in value.lower() for m in home_markers()):
        return "value contains a home path or user name"
    if prose:
        value = value.split()[0].rstrip(",;:") or value.split()[0]
    elif re.search(r"\s", value):
        return "value contains whitespace"
    if value.startswith("NA:"):
        return None if NA.fullmatch(value) else "NA needs a reason of [A-Za-z0-9._-]"
    allowed = VALUES.get(flag)
    if allowed is None:
        return None
    if isinstance(allowed, tuple):
        return None if value in allowed else f"expected one of {', '.join(allowed)} or NA:<reason>"
    return None if allowed.fullmatch(value) else f"does not match {allowed.pattern} (or NA:<reason>)"


def parse_flags(text: str) -> tuple[dict, list]:
    """Return ({flag: value}, [errors]) for every FLAG=value line."""
    flags: dict = {}
    errors = []
    for n, line in enumerate(text.splitlines(), 1):
        m = FLAG_LINE.match(line)
        if not m:
            continue
        flag, value = m.group(1), m.group(2).rstrip()
        if flag in flags and flags[flag] != value:
            errors.append(f"line {n}: {flag} given twice with different values")
        flags[flag] = value
    return flags, errors


def check_platform_file(path: Path, platform: str) -> list:
    if not path.is_file():
        return [f"{path.name}: missing"]
    text = path.read_text(encoding="utf-8", errors="replace")
    flags, errors = parse_flags(text)
    errors = [f"{path.name}: {e}" for e in errors]
    if not flags:
        return [*errors, f"{path.name}: no FLAG=value lines"]
    for flag in REGISTRY[platform]:
        if flag not in flags:
            errors.append(f"{path.name}: missing {flag}")
    for flag, value in flags.items():
        problem = value_problem(flag, value, prose=platform in PROSE_PLATFORMS)
        if problem:
            errors.append(f"{path.name}: {flag}: {problem}")
        if flag not in REGISTRY[platform]:
            print(f"note: {path.name}: {flag} is not required for {platform}", file=sys.stderr)
    return errors


def check_record(record: Path, results_dir: Path) -> list:
    files = sorted(results_dir.glob("*.md"))
    flags: set = set()
    for f in files:
        flags.update(parse_flags(f.read_text(encoding="utf-8", errors="replace"))[0])
    if not flags:
        return [f"no flags found in {results_dir.name}/*.md"]
    if not record.is_file():
        return [f"{record.name}: missing"]
    text = record.read_text(encoding="utf-8", errors="replace")
    return [
        f"{record.name}: does not mention {flag}"
        for flag in sorted(flags)
        if not re.search(r"(?<![A-Za-z0-9_])" + re.escape(flag) + r"(?![A-Za-z0-9_])", text)
    ]


def _without_fences(lines: list):
    fenced = False
    for n, line in enumerate(lines, 1):
        if re.match(r"\s*(```|~~~)", line):
            fenced = not fenced
            continue
        if not fenced:
            yield n, line


def check_provisional(path: Path) -> list:
    if not path.is_file():
        return [f"{path.name}: missing"]
    errors = []
    for n, line in _without_fences(path.read_text(encoding="utf-8", errors="replace").splitlines()):
        if re.match(r"\s*#", line) or not re.search("provisional", line, re.IGNORECASE):
            continue  # headings name a section, not a mechanism
        units = [line] if line.lstrip().startswith("|") else re.split(r"(?<=[.;!?])\s+", line)
        for unit in units:
            if not re.search("provisional", unit, re.IGNORECASE):
                continue
            refs = set(re.findall(r"\bP0[-_](\d+)\b", unit))
            if not refs or refs - ALLOWED_PROVISIONAL:
                other = (
                    ", ".join(f"P0-{r}" for r in sorted(refs - ALLOWED_PROVISIONAL, key=int)) or "no spike"
                )
                errors.append(f"{path.name}:{n}: provisional mention refers to {other}")
    return errors


def strip_code_spans(text: str) -> str:
    return re.sub(r"(`+)(?:(?!\1).)+?\1", "``", text)


def cell_count(line: str) -> int:
    s = strip_code_spans(line.strip().replace("\\|", ""))
    s = s.removeprefix("|").removesuffix("|")
    return s.count("|") + 1


def check_tables(path: Path) -> list:
    if not path.is_file():
        return [f"{path.name}: missing"]
    errors = []
    expected = None
    last = -1
    for n, line in _without_fences(path.read_text(encoding="utf-8", errors="replace").splitlines()):
        if not line.lstrip().startswith("|"):
            expected = None
            continue
        if expected is None or n != last + 1:
            expected = cell_count(line)
        elif cell_count(line) != expected:
            errors.append(f"{path.name}:{n}: {cell_count(line)} columns, table has {expected}")
        last = n
    return errors


def self_test() -> int:
    failures = []
    # Home-path samples are built at run time so this file never holds a literal home path
    # (the plan's invariant greps committed spike files for one).
    someone = "someone"

    def expect(name: str, errors: list, should_pass: bool) -> None:
        if (not errors) != should_pass:
            failures.append(f"{name}: expected {'pass' if should_pass else 'fail'}, got {errors or 'pass'}")

    good_value = {
        BOOL: "true",
        STEP: "ok",
        NUM: "12.5",
        INT: "0",
        TOKEN: "hardened",
    }

    def sample(flag: str) -> str:
        allowed = VALUES[flag]
        if isinstance(allowed, tuple):
            return good_value.get(allowed, allowed[0])
        return good_value.get(
            allowed,
            {
                "P0_CC_VERSION": "2.1.300",
                "P0_11_STOP_CAP": "8",
                "P0_13_FILE_MODE": "0600",
                "P0_23_PY_200KB_MS": "31.3/32.3",
            }.get(flag, "x"),
        )

    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        results = d / "results"
        results.mkdir()

        def write(name: str, text: str) -> Path:
            p = d / name
            p.write_text(text, encoding="utf-8")
            return p

        for platform in PLATFORMS:
            body = "\n".join(f"{f}={sample(f)}" for f in REGISTRY[platform])
            expect(
                f"good {platform}",
                check_platform_file(write(f"{platform}.md", f"# {platform}\n\n{body}\n"), platform),
                True,
            )
        mac_lines = [f"{f}={sample(f)}" for f in REGISTRY["mac"]]
        mac = "\n".join(mac_lines)
        expect(
            "NA value",
            check_platform_file(
                write("na.md", mac.replace("P0_6_CLIPBOARD=ok", "P0_6_CLIPBOARD=NA:no-tool")), "mac"
            ),
            True,
        )
        expect(
            "notes around flags",
            check_platform_file(write("notes.md", "Intro text.\n\n" + mac + "\n\nSee above.\n"), "mac"),
            True,
        )
        expect("empty file", check_platform_file(write("empty.md", ""), "mac"), False)
        expect("empty claude-only file", check_platform_file(write("empty-co.md", ""), "claude-only"), False)
        prose = (
            "# claude-only\n\nP0_23_PY_200KB_MS=31.3/32.3\n"
            "P0_20_SEARCH_16HEX=yes, indexed and found unauthenticated\n"
            "- a note under the flag\n"
            "P0_20_UNAUTH_ISSUE_READ=yes\n"
            "P0_25_FIREWALL=NOT_DOCUMENTED on the docs site; no configuration key\n"
        )
        expect("claude-only prose values", check_platform_file(write("co.md", prose), "claude-only"), True)
        expect(
            "claude-only bad first word",
            check_platform_file(
                write("co-bad.md", prose.replace("=31.3/32.3", "=about 31 ms")), "claude-only"
            ),
            False,
        )
        expect(
            "claude-only home path in prose",
            check_platform_file(
                write("co-hp.md", prose.replace("no configuration key", "see /home/" + someone + "/notes")), "claude-only"
            ),
            False,
        )
        expect(
            "claude-only missing flag",
            check_platform_file(write("co-miss.md", prose.replace("P0_20_UNAUTH_ISSUE_READ=yes\n", "")), "claude-only"),
            False,
        )
        expect("notes only", check_platform_file(write("prose.md", "# mac\n\nNothing yet.\n"), "mac"), False)
        expect("missing file", check_platform_file(d / "nope.md", "mac"), False)
        expect("missing flag", check_platform_file(write("miss.md", "\n".join(mac_lines[1:])), "mac"), False)
        expect(
            "missing CC version",
            check_platform_file(
                write(
                    "nocc.md", "\n".join(f"{f}={sample(f)}" for f in REGISTRY["wsl"] if f != "P0_CC_VERSION")
                ),
                "wsl",
            ),
            False,
        )
        expect(
            "empty value",
            check_platform_file(
                write("ev.md", mac.replace("P0_24_HOOKS_LOADED=true", "P0_24_HOOKS_LOADED=")), "mac"
            ),
            False,
        )
        expect(
            "space in value",
            check_platform_file(
                write("sp.md", mac.replace("P0_24_HOOKS_LOADED=true", "P0_24_HOOKS_LOADED=yes it did")), "mac"
            ),
            False,
        )
        expect(
            "home path",
            check_platform_file(
                write(
                    "hp.md",
                    mac.replace("P0_13_HARDENING_STATE=hardened", "P0_13_HARDENING_STATE=/Users/" + someone + "/x"),
                ),
                "mac",
            ),
            False,
        )
        expect(
            "windows home path",
            check_platform_file(
                write(
                    "hw.md",
                    mac.replace("P0_13_HARDENING_STATE=hardened", "P0_13_HARDENING_STATE=C:\\Users\\" + someone),
                ),
                "mac",
            ),
            False,
        )
        expect(
            "bad enum",
            check_platform_file(
                write("be.md", mac.replace("P0_1_TIMEOUT_SIGNAL=TERM", "P0_1_TIMEOUT_SIGNAL=SIGTERM")), "mac"
            ),
            False,
        )
        expect(
            "bad number",
            check_platform_file(
                write("bn.md", mac.replace("P0_7_SPOOL_LOST=0", "P0_7_SPOOL_LOST=zero")), "mac"
            ),
            False,
        )
        expect(
            "NA without reason",
            check_platform_file(
                write("nr.md", mac.replace("P0_6_CLIPBOARD=ok", "P0_6_CLIPBOARD=NA:")), "mac"
            ),
            False,
        )
        expect(
            "conflicting duplicate",
            check_platform_file(write("dup.md", mac + "\nP0_24_HOOKS_LOADED=false\n"), "mac"),
            False,
        )

        (results / "mac.md").write_text("P0_7_SPOOL_LOST=0\nP0_24_HOOKS_LOADED=true\n", encoding="utf-8")
        expect(
            "record complete",
            check_record(write("rec.md", "| P0_7_SPOOL_LOST | 0 |\nP0_24_HOOKS_LOADED was true.\n"), results),
            True,
        )
        expect(
            "record missing flag",
            check_record(write("rec2.md", "Only P0_7_SPOOL_LOST here.\n"), results),
            False,
        )
        expect(
            "record prefix is not the flag",
            check_record(write("rec3.md", "P0_7_SPOOL_LOST_X P0_24_HOOKS_LOADED\n"), results),
            False,
        )
        expect("record with no results", check_record(write("rec4.md", "x\n"), d / "none"), False)

        expect(
            "provisional allowed",
            check_provisional(
                write(
                    "pa.md",
                    "# Provisional mechanisms\n\nThe egress allowlist is provisional on P0-21 and P0-25. P0-7 is resolved.\n"
                    "| Cache mode | provisional (P0-22) |\n",
                )
            ),
            True,
        )
        expect(
            "provisional other spike",
            check_provisional(write("pb.md", "RC-2 is **provisional** on P0-7 (Windows).\n")),
            False,
        )
        expect(
            "provisional mixed", check_provisional(write("pc.md", "Provisional on P0-21 and P0-13.\n")), False
        )
        expect("provisional no spike", check_provisional(write("pd.md", "This stays provisional.\n")), False)

        expect(
            "tables good",
            check_tables(
                write(
                    "ta.md",
                    "| a | b |\n| --- | --- |\n| `x | y` | z |\n| a \\| b | c |\n\ntext\n\n| one |\n| --- |\n",
                )
            ),
            True,
        )
        expect("tables bad", check_tables(write("tb.md", "| a | b |\n| --- | --- |\n| x | y | z |\n")), False)
        expect("tables fenced ignored", check_tables(write("tc.md", "```\n| a |\n| b | c |\n```\n")), True)

    for f in failures:
        print(f"self-test FAIL: {f}")
    if failures:
        return 1
    print("self-test: all cases passed")
    return 0


def report(errors: list, what: str) -> int:
    for e in errors:
        print(f"FAIL {e}")
    print(f"{what}: {'FAIL' if errors else 'PASS'}")
    return 1 if errors else 0


def main(argv: list | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("platform", nargs="?", choices=PLATFORMS, help="check results/<platform>.md")
    group = ap.add_mutually_exclusive_group()
    group.add_argument("--self-test", action="store_true")
    group.add_argument("--record", metavar="FILE")
    group.add_argument("--provisional", nargs="+", metavar="FILE")
    group.add_argument("--tables", nargs="+", metavar="FILE")
    args = ap.parse_args(argv)
    modes = sum(bool(x) for x in (args.platform, args.self_test, args.record, args.provisional, args.tables))
    if modes != 1:
        ap.error("give exactly one of: <platform>, --self-test, --record, --provisional, --tables")
    if args.self_test:
        return self_test()
    if args.platform:
        return report(check_platform_file(RESULTS_DIR / f"{args.platform}.md", args.platform), args.platform)
    if args.record:
        return report(check_record(Path(args.record), RESULTS_DIR), "record")
    if args.provisional:
        return report([e for f in args.provisional for e in check_provisional(Path(f))], "provisional")
    return report([e for f in args.tables for e in check_tables(Path(f))], "tables")


if __name__ == "__main__":
    sys.exit(main())
