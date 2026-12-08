"""P0-7: concurrent writers: one file per event, one shared JSONL file, or one JSONL file per writer.

N writer processes start together and write small records, as hook processes would.

  mode A (spool)  one file per event: os.open(.tmp-<rand8>, O_CREAT|O_EXCL), one os.write, close,
                  then one rename to <kind>-<hook>-<pid>-<rand8>.json (the write protocol of the
                  v0.4.0 spec, section 3.6). Any OSError drops the event, as the recorder would.
  mode B (jsonl)  one shared file, opened per event with O_APPEND, one os.write, close.
  mode C (perproc) one file per writer process, <pid>-<rand8>.jsonl, opened per event with O_APPEND,
                  one os.write, close: the spec's Windows fallback (sections 3.6 and 8.2).

Each record carries its writer, sequence number and a hash, so the reader can tell a lost record
(never readable) from a torn one (present but corrupt, interleaved or truncated).

Prints exactly fifteen lines on stdout, the worst case over every writer count, for each of
SPOOL, JSONL and PERPROC: P0_7_<MODE>_LOST, _TORN, _P95_MS (the statistic of the spec's R-OVH-2
budget), _P99_MS (the spike's pass criterion) and _MAX_MS (the slowest single write, which shows
antivirus stalls). Per-run detail goes to stderr.

  python3 p07_spool.py --writers 4,8,16 --events 10000 --dir <tmp>
  python3 p07_spool.py --quick

--events is the total per run, split across the writers. Stdlib only; uses the spawn start method
everywhere so macOS, Linux and native Windows behave alike. Everything it writes is removed at the
end unless --keep is given.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import multiprocessing as mp
import os
import queue
import shutil
import sys
import tempfile
import time
from pathlib import Path

O_BINARY = getattr(os, "O_BINARY", 0)


def make_record(writer: int, seq: int, size: int) -> bytes:
    """A compact JSON record of about `size` bytes with a hash over its fields."""
    head = {"w": writer, "s": seq}
    pad_len = max(0, size - 64)
    pad = (f"{writer}-{seq}-" * (pad_len // 4 + 1))[:pad_len]
    body = json.dumps({**head, "pad": pad}, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(body.encode()).hexdigest()[:16]
    rec = {**head, "pad": pad, "h": digest}
    return json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()


def check_record(raw: bytes) -> tuple[int, int] | None:
    """Return (writer, seq) if the record is intact, else None."""
    try:
        rec = json.loads(raw.decode())
        body = json.dumps(
            {"w": rec["w"], "s": rec["s"], "pad": rec["pad"]}, sort_keys=True, separators=(",", ":")
        )
        if hashlib.sha256(body.encode()).hexdigest()[:16] != rec["h"]:
            return None
        return int(rec["w"]), int(rec["s"])
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return None


def write_spool(target: Path, data: bytes, rename) -> None:
    rand = os.urandom(4).hex()
    tmp = target / f".tmp-{rand}"
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_BINARY, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    rename(str(tmp), str(target / f"ev-p07-{os.getpid()}-{rand}.json"))


def write_jsonl(target: Path, data: bytes, rename) -> None:
    fd = os.open(str(target / "shared.jsonl"), os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_BINARY, 0o600)
    try:
        os.write(fd, data + b"\n")
    finally:
        os.close(fd)


def write_perproc(target: Path, data: bytes, rename) -> None:
    fd = os.open(str(target / PERPROC_NAME[0]), os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_BINARY, 0o600)
    try:
        os.write(fd, data + b"\n")
    finally:
        os.close(fd)


PERPROC_NAME = [""]  # set once per writer process: <pid>-<rand8>.jsonl
WRITERS = {"spool": write_spool, "jsonl": write_jsonl, "perproc": write_perproc}
MODES = (("spool", "SPOOL"), ("jsonl", "JSONL"), ("perproc", "PERPROC"))


def writer(mode: str, target: str, wid: int, count: int, size: int, rename_name: str, start, results) -> None:
    """One writer process. Top-level so the spawn start method can import it."""
    fn = WRITERS[mode]
    PERPROC_NAME[0] = f"{os.getpid()}-{os.urandom(4).hex()}.jsonl"
    rename = os.replace if rename_name == "replace" else os.rename
    path = Path(target)
    payloads = [make_record(wid, seq, size) for seq in range(count)]
    lat: list[float] = []
    errors = 0
    start.wait()
    for data in payloads:
        t0 = time.perf_counter()
        try:
            fn(path, data, rename)
        except OSError:
            errors += 1  # dropped and counted, never retried (spec section 3.6)
        lat.append(time.perf_counter() - t0)
    results.put((wid, errors, lat))


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)  # nearest-rank percentile
    return ordered[min(len(ordered) - 1, max(0, math.ceil(q / 100 * len(ordered)) - 1))]


def verify(mode: str, target: Path) -> tuple[set, int, int, int]:
    """Return (intact ids, torn count, duplicate count, leftover tmp files)."""
    seen: set = set()
    torn = dup = leftover = 0
    if mode == "spool":
        for entry in os.scandir(target):
            if entry.name.startswith(".tmp-"):
                leftover += 1
                continue
            with open(entry.path, "rb") as fh:
                got = check_record(fh.read())
            if got is None:
                torn += 1
            elif got in seen:
                dup += 1
            else:
                seen.add(got)
    else:
        raw = b"".join(f.read_bytes() for f in sorted(target.glob("*.jsonl")))
        for line in raw.split(b"\n"):
            if not line:
                continue
            got = check_record(line)
            if got is None:
                torn += 1
            elif got in seen:
                dup += 1
            else:
                seen.add(got)
    return seen, torn, dup, leftover


def run_once(ctx, mode: str, base: Path, writers: int, events: int, size: int, rename_name: str) -> dict:
    target = base / f"{mode}-{writers}"
    target.mkdir(parents=True)
    per = [events // writers + (1 if i < events % writers else 0) for i in range(writers)]
    start = ctx.Event()
    results = ctx.Queue()
    procs = [
        ctx.Process(target=writer, args=(mode, str(target), i, per[i], size, rename_name, start, results))
        for i in range(writers)
    ]
    for p in procs:
        p.start()
    time.sleep(0.2)  # let every child reach start.wait() so the writes overlap
    start.set()
    lat: list[float] = []
    errors = 0
    pending = len(procs)
    while pending:
        try:
            _wid, err, got = results.get(timeout=1)
        except queue.Empty:
            if any(p.is_alive() for p in procs):
                continue
            try:  # every writer has exited; take anything still in the pipe, then stop
                _wid, err, got = results.get(timeout=2)
            except queue.Empty:
                break
        errors += err
        lat.extend(got)
        pending -= 1
    for p in procs:
        p.join()
    crashed = sum(1 for p in procs if p.exitcode != 0)
    seen, torn, dup, leftover = verify(mode, target)
    expected = {(w, s) for w in range(writers) for s in range(per[w])}
    lost = len(expected - seen)
    shutil.rmtree(target, ignore_errors=True)
    return {
        "mode": mode,
        "writers": writers,
        "events": events,
        "lost": lost,
        "dropped_with_error": errors,
        "torn": torn,
        "dup": dup,
        "tmp_left": leftover,
        "crashed": crashed,
        "p95_ms": percentile(lat, 95) * 1000,
        "p99_ms": percentile(lat, 99) * 1000,
        "max_ms": max(lat) * 1000 if lat else 0.0,
    }


def parse_writers(text: str) -> list[int]:
    try:
        out = [int(x) for x in text.split(",") if x.strip()]
    except ValueError:
        raise argparse.ArgumentTypeError("--writers takes a comma-separated list of integers") from None
    if not out or any(n < 1 for n in out):
        raise argparse.ArgumentTypeError("--writers needs at least one positive integer")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--writers", type=parse_writers, default=[4, 8, 16], help="comma list (default 4,8,16)")
    ap.add_argument(
        "--events", type=int, default=10000, help="records per run, split across writers (default 10000)"
    )
    ap.add_argument(
        "--size", type=int, default=512, help="approximate record size in bytes (default 512; spec cap 2048)"
    )
    ap.add_argument("--dir", help="parent folder for the test files (default: the system temp folder)")
    ap.add_argument(
        "--rename",
        choices=["rename", "replace"],
        default="rename",
        help="spool commit call: os.rename as in spec section 3.6 (default), or os.replace",
    )
    ap.add_argument("--quick", action="store_true", help="small run for selfcheck: writers 2,4, 400 events")
    ap.add_argument(
        "--keep", action="store_true", help="keep the work folder (empty after each run) for inspection"
    )
    args = ap.parse_args(argv)
    if args.quick:
        args.writers, args.events = [2, 4], 400
    if args.events < 1 or not 64 <= args.size <= 65536:
        ap.error("--events must be positive and --size between 64 and 65536")

    parent = Path(os.path.expanduser(args.dir)) if args.dir else Path(tempfile.gettempdir())
    parent.mkdir(parents=True, exist_ok=True)
    base = Path(tempfile.mkdtemp(prefix="p07-", dir=str(parent)))
    ctx = mp.get_context("spawn")
    runs = []
    try:
        for mode, _flag in MODES:
            for n in args.writers:
                r = run_once(ctx, mode, base, n, args.events, args.size, args.rename)
                runs.append(r)
                print(
                    "p07 {mode:7} writers={writers:<3} events={events} lost={lost} (with error {dropped_with_error}) "
                    "torn={torn} dup={dup} tmp_left={tmp_left} crashed={crashed} "
                    "p95={p95_ms:.2f}ms p99={p99_ms:.2f}ms max={max_ms:.2f}ms".format(**r),
                    file=sys.stderr,
                )
    finally:
        if not args.keep:
            shutil.rmtree(base, ignore_errors=True)

    for mode, flag in MODES:
        mine = [r for r in runs if r["mode"] == mode]
        # A writer that crashed lost every record it never reported, which `lost` already counts.
        print(f"P0_7_{flag}_LOST={max(r['lost'] for r in mine)}")
        print(f"P0_7_{flag}_TORN={max(r['torn'] for r in mine)}")
        print(f"P0_7_{flag}_P95_MS={max(r['p95_ms'] for r in mine):.2f}")
        print(f"P0_7_{flag}_P99_MS={max(r['p99_ms'] for r in mine):.2f}")
        print(f"P0_7_{flag}_MAX_MS={max(r['max_ms'] for r in mine):.2f}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
