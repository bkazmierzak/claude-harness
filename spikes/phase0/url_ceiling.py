"""Phase 0 spike 5: how long a prefilled GitHub new-issue URL can be.

server  Binary-search the logged-out server response by total URL length (plain GETs, no login).
        python3 -I url_ceiling.py server [--repo OWNER/NAME]
open    Build one URL per length and hand it to a launcher, to check in your logged-in browser.
        The payload starts with BEGIN-<n> and ends with END-<n>: if the form shows END-<n>,
        nothing was cut. Record what each length shows: full form, truncated text, or an error.
        python3 -I url_ceiling.py open --launcher open --lengths 4000 6000 6500 7000 8000
        Launchers: webbrowser (Python), open (macOS), xdg-open (Linux), start (Windows cmd),
        wslview (WSL), print (only print the URLs).
        --param picks the query parameter that carries the payload (default: body). With an
        issue form, use --template FILE.yml and --param <field id> to test one field type.

Stdlib only. Never sends anything but GET requests; never submits an issue.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
import webbrowser


def build(repo: str, length: int, param: str, template: str | None) -> str:
    base = f"https://github.com/{repo}/issues/new?"
    if template:
        base += "template=" + urllib.parse.quote(template) + "&"
    base += urllib.parse.quote(param) + "="
    head, tail = f"BEGIN-{length}-", f"-END-{length}"
    filler = max(0, length - len(base) - len(head) - len(tail))
    return base + head + "a" * filler + tail


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # report the 302 itself instead of following it
        return None


def status_once(url: str) -> str:
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(urllib.request.Request(url, method="GET"), timeout=20) as resp:
            return str(resp.status)
    except urllib.error.HTTPError as exc:
        return str(exc.code)
    except (urllib.error.URLError, OSError) as exc:
        return f"no-response ({type(exc).__name__})"


def status(url: str, tries: int = 3) -> str:
    """Retry dropped connections so one transient failure cannot move the measured edge."""
    result = ""
    for _ in range(tries):
        result = status_once(url)
        if not result.startswith("no-response"):
            return result
    return result


def server(repo: str) -> None:
    probe = {n: status(build(repo, n, "body", None)) for n in (1000, 4000, 6000, 7000, 8000, 12000, 16000)}
    for n, s in probe.items():
        print(f"{n:>6} bytes -> {s}")

    def edge(lo: int, hi: int) -> tuple[int, int]:
        ok = status(build(repo, lo, "body", None))
        while hi - lo > 16:
            mid = (lo + hi) // 2
            if status(build(repo, mid, "body", None)) == ok:
                lo = mid
            else:
                hi = mid
        return lo, hi

    lo, hi = edge(1000, 8000)
    print(
        f"first change of response between {lo} and {hi} bytes "
        f"({status(build(repo, lo, 'body', None))} -> {status(build(repo, hi, 'body', None))})"
    )


def launch(url: str, launcher: str) -> None:
    if launcher == "print":
        print(url)
        return
    if launcher == "webbrowser":
        webbrowser.open(url)
        return
    cmd = {
        "open": ["open", url],
        "xdg-open": ["xdg-open", url],
        "wslview": ["wslview", url],
        # cmd.exe treats & as a command separator; measuring that hazard is part of the spike.
        "start": ["cmd", "/c", "start", "", url],
    }[launcher]
    if shutil.which(cmd[0]) is None:
        sys.exit(f"{cmd[0]} not found on PATH")
    rc = subprocess.run(cmd, check=False).returncode
    print(f"  launcher exit code: {rc}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=("server", "open"))
    ap.add_argument("--repo", default="bkazmierzak/claude-harness")
    ap.add_argument(
        "--launcher", default="print", choices=("print", "webbrowser", "open", "xdg-open", "start", "wslview")
    )
    ap.add_argument("--lengths", type=int, nargs="+", default=[4000, 6000, 6500, 7000, 8000])
    ap.add_argument("--param", default="body")
    ap.add_argument("--template")
    args = ap.parse_args()
    if args.mode == "server":
        server(args.repo)
        return
    for n in args.lengths:
        url = build(args.repo, n, args.param, args.template)
        print(f"{n} bytes (actual {len(url)}): look for END-{n} in the form")
        launch(url, args.launcher)
        if args.launcher != "print" and n != args.lengths[-1]:
            input("  press Enter for the next length...")


if __name__ == "__main__":
    main()
