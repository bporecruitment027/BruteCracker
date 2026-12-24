"""Command-line interface.

    brutecracker inspect capture.pcapng
    brutecracker inspect hash.22000
    brutecracker crack hash.22000 -w rockyou.txt --rules append_digits
    brutecracker crack capture.pcapng -w passwords.txt
    brutecracker brute hash.22000 --charset lower_digits --min 8 --max 10
    brutecracker convert capture.pcapng -o hash.22000
    brutecracker benchmark
    brutecracker serve --port 8765
"""
from __future__ import annotations

import argparse
import base64
import itertools
import json
import sys
import time

from . import __version__
from .candidates import (ALL_RULES, CHARSETS, brute_candidates, brute_count,
                         candidates_from_words, read_wordlist_lines)
from .engine import CrackJob, benchmark, group_targets, check_candidate
from .formats import FormatError, detect_and_parse


def _load_targets(path: str, ssid: str | None, raw_pmk: bool = False):
    with open(path, "rb") as fh:
        data = fh.read()
    targets, warnings = detect_and_parse(data, path, raw_pmk=raw_pmk)
    for w in warnings:
        print(f"[!] {w}", file=sys.stderr)
    if ssid:
        for t in targets:
            if not t.essid:
                t.essid = ssid.encode()
                t.notes = [n for n in t.notes if "ESSID not seen" not in n]
    return targets


def _print_targets(targets):
    if not targets:
        print("(no crackable targets found)")
        return
    for i, t in enumerate(targets, 1):
        print(f"[{i}] {t.kind.upper():5}  ESSID={t.essid_str!r}  "
              f"AP={t.mac_ap.hex(':') if t.mac_ap else '-'}  "
              f"STA={t.mac_sta.hex(':') if t.mac_sta else '-'}")
        print(f"      source={t.source}  keyver={t.keyver}  "
              f"message_pair={t.message_pair:02x}")
        if t.pmkid:
            print(f"      PMKID={t.pmkid.hex()}")
        if t.mic:
            print(f"      MIC={t.mic.hex()}")
        for n in t.notes:
            print(f"      note: {n}")


def cmd_inspect(args) -> int:
    targets = _load_targets(args.file, args.ssid, args.raw_pmk)
    _print_targets(targets)
    print(f"\n{len(targets)} crackable target(s)")
    return 0 if targets else 1


def cmd_convert(args) -> int:
    targets = _load_targets(args.file, args.ssid, args.raw_pmk)
    lines = [t.to_22000() for t in targets]
    if args.output:
        with open(args.output, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        print(f"wrote {len(lines)} line(s) to {args.output}", file=sys.stderr)
    else:
        print("\n".join(lines))
    return 0


def _run_job(job: CrackJob, show_progress: bool = True) -> int:
    job.start()
    last_print = 0.0
    while job._thread.is_alive():
        time.sleep(0.2)
        if show_progress and time.time() - last_print > 2:
            last_print = time.time()
            d = job.to_dict()
            prog = f"{d['progress']:.1f}%" if d["progress"] is not None else "?"
            print(f"\r[{job.status}] tried={job.tried} progress={prog} "
                  f"rate={d['rate']:.0f}/s elapsed={d['elapsed']:.0f}s",
                  end="", flush=True, file=sys.stderr)
    if show_progress:
        print(file=sys.stderr)
    for line in job.log:
        print(line, file=sys.stderr)
    r = job.result
    if r and r.found:
        print(f"\n[+] Password found: {r.password}")
        if r.target:
            print(f"    ESSID={r.target.essid_str!r} type={r.target.kind} "
                  f"AP={r.target.mac_ap.hex(':')}")
        print(f"    {r.tried} candidates in {r.elapsed:.1f}s ({r.rate:.0f}/s)")
        return 0
    if job.status == "error":
        print(f"\n[-] Error: {job.error}", file=sys.stderr)
        return 2
    print(f"\n[-] Not found after {job.tried} candidates "
          f"({job.result.elapsed:.1f}s)" if job.result else "\n[-] Not found")
    d = job.to_dict()
    if d.get("full_total") and d.get("next_offset") is not None and d["next_offset"] < d["full_total"]:
        hint = f" --limit {job.total}" if job.total else ""
        print(f"[i] chunk complete - resume with: --start {d['next_offset']}{hint} "
              f"(offset {d['next_offset']:,} of {d['full_total']:,})", file=sys.stderr)
    return 1


def cmd_crack(args) -> int:
    targets = _load_targets(args.hashfile, args.ssid, args.raw_pmk)
    _print_targets(targets)
    if not targets:
        return 1
    if any(not t.essid and t.kind != "pmk" for t in targets):
        print("[!] Some targets have no ESSID and cannot be cracked "
              "(PBKDF2 needs the SSID). Re-capture including beacons, "
              "or pass --ssid.", file=sys.stderr)

    if args.start < 0 or (args.limit is not None and args.limit <= 0):
        print("error: --start must be >= 0 and --limit > 0", file=sys.stderr)
        return 2

    def factory():
        with open(args.wordlist, encoding="utf-8", errors="ignore") as fh:
            words = read_wordlist_lines(fh)
            stream = candidates_from_words(words, args.rules or ["identity"])
            yield from itertools.islice(
                stream, args.start,
                None if args.limit is None else args.start + args.limit)

    # total is only known cheaply for plain wordlists; with rules it is an
    # upper-bound style estimate, so leave it None unless identity-only.
    total = None
    if (args.rules or ["identity"]) == ["identity"]:
        try:
            with open(args.wordlist, "rb") as fh:
                total = sum(1 for _ in fh)
        except OSError:
            total = None
    full_total = total
    run_total = total
    if total is not None:
        if args.start >= total:
            print(f"error: --start {args.start} is beyond the {total} wordlist entries",
                  file=sys.stderr)
            return 2
        run_total = (total - args.start if args.limit is None
                     else min(args.limit, total - args.start))
    job = CrackJob("cli", targets, factory, total=run_total,
                   label=f"crack {args.hashfile}",
                   start_offset=args.start, full_total=full_total)
    try:
        return _run_job(job)
    except KeyboardInterrupt:
        job.stop()
        job._thread.join(timeout=3)
        print("\nstopped by user", file=sys.stderr)
        return 130


def cmd_brute(args) -> int:
    targets = _load_targets(args.hashfile, args.ssid, args.raw_pmk)
    _print_targets(targets)
    if not targets:
        return 1
    # The engine never tests <8-char candidates (not valid WPA passphrases),
    # so a shorter run would silently check nothing. Fail loudly instead.
    if args.raw_pmk:
        print("error: brute force cannot generate raw PMKs (22001 candidates "
              "are 64 hex chars) - use `crack -w <pmk-file> --raw-pmk`",
              file=sys.stderr)
        return 2
    if args.min < 8 or args.max > 63 or args.max < args.min:
        print("error: WPA passphrases are 8-63 characters; need "
              "8 <= --min <= --max <= 63 (shorter candidates are never tested)",
              file=sys.stderr)
        return 2
    if args.start < 0 or (args.limit is not None and args.limit <= 0):
        print("error: --start must be >= 0 and --limit > 0", file=sys.stderr)
        return 2
    total = brute_count(args.charset, args.min, args.max)
    if args.start >= total:
        print(f"error: --start {args.start:,} is beyond the {total:,} "
              "candidates in this search space - nothing to run", file=sys.stderr)
        return 2
    run_total = (total - args.start if args.limit is None
                 else min(args.limit, total - args.start))
    print(f"[i] searching {total:,} candidates "
          f"({args.charset}, length {args.min}-{args.max})", file=sys.stderr)
    if args.start or args.limit is not None:
        print(f"[i] this run: candidates #{args.start + 1:,}..#{args.start + run_total:,} "
              f"(offset {args.start:,}, limit {run_total:,})", file=sys.stderr)
    print("[i] tip: at a few hundred to a few thousand candidates/sec (CPU PBKDF2) "
          "most length>=8 spaces are infeasible - wordlist+rules is the "
          "practical attack; `benchmark` shows your rate.", file=sys.stderr)

    def factory():
        yield from brute_candidates(args.charset, args.min, args.max,
                                    start=args.start, limit=args.limit)

    job = CrackJob("cli-brute", targets, factory, total=run_total, label="brute",
                   start_offset=args.start, full_total=total)
    try:
        return _run_job(job)
    except KeyboardInterrupt:
        job.stop()
        job._thread.join(timeout=3)
        print("\nstopped by user", file=sys.stderr)
        return 130


def cmd_benchmark(args) -> int:
    print(json.dumps(benchmark(args.seconds), indent=2))
    return 0


def cmd_serve(args) -> int:
    from .server import serve
    serve(args.host, args.port)
    return 0


def cmd_make_demo(args) -> int:
    from examples.make_demo import main as demo_main
    demo_main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="brutecracker",
        description="Offline WPA/WPA2 passphrase auditing for authorised "
                    "pentesting. Crack PMKID/EAPOL handshakes from hashcat "
                    "22000/16800, .hccapx, .pcap/.pcapng files. "
                    "Only use on networks you are authorised to test.")
    p.add_argument("--version", action="version", version=f"BruteCracker {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("inspect", help="show what is in a hash/capture file")
    pi.add_argument("file")
    pi.add_argument("--ssid", help="force SSID when the capture has no beacons")
    pi.add_argument("--raw-pmk", action="store_true", help="treat lines as hashcat mode 22001 (candidates are raw PMKs, 64 hex chars)")
    pi.set_defaults(fn=cmd_inspect)

    pc = sub.add_parser("convert", help="convert any supported input to hashcat mode-22000 text")
    pc.add_argument("file")
    pc.add_argument("-o", "--output")
    pc.add_argument("--ssid")
    pc.add_argument("--raw-pmk", action="store_true", help="treat lines as hashcat mode 22001")
    pc.set_defaults(fn=cmd_convert)

    pk = sub.add_parser("crack", help="wordlist attack (with optional mutation rules)")
    pk.add_argument("hashfile", help="22000/16800 text, .hccapx, .pcap or .pcapng")
    pk.add_argument("-w", "--wordlist", required=True)
    pk.add_argument("--rules", nargs="+", metavar="RULE",
                    help=f"mutation rules: {', '.join(ALL_RULES)} (default: identity)")
    pk.add_argument("--ssid", help="force SSID when missing from the capture")
    pk.add_argument("--raw-pmk", action="store_true", help="wordlist contains raw PMKs (64 hex chars, mode 22001)")
    pk.add_argument("--start", type=int, default=0, help="skip the first N candidates (chunked runs; default 0)")
    pk.add_argument("--limit", type=int, default=None, help="try at most N candidates this run (default: all)")
    pk.set_defaults(fn=cmd_crack)

    pb = sub.add_parser("brute", help="charset brute force (small spaces only)")
    pb.add_argument("hashfile")
    pb.add_argument("--charset", default="lower_digits", choices=sorted(CHARSETS))
    pb.add_argument("--min", type=int, default=8)
    pb.add_argument("--max", type=int, default=8)
    pb.add_argument("--ssid")
    pb.add_argument("--raw-pmk", action="store_true", help="treat lines as hashcat mode 22001")
    pb.add_argument("--start", type=int, default=0, help="start at candidate offset N, e.g. 100000 to resume (default 0)")
    pb.add_argument("--limit", type=int, default=None, help="try at most N candidates this run, e.g. 100000 (default: whole space)")
    pb.set_defaults(fn=cmd_brute)

    pbn = sub.add_parser("benchmark", help="measure candidates/sec on this machine")
    pbn.add_argument("--seconds", type=float, default=3.0)
    pbn.set_defaults(fn=cmd_benchmark)

    ps = sub.add_parser("serve", help="start the web UI")
    ps.add_argument("--host", default="127.0.0.1")
    ps.add_argument("--port", type=int, default=8765)
    ps.set_defaults(fn=cmd_serve)

    sub.add_parser("make-demo", help="generate demo hash files + sample wordlist").set_defaults(
        fn=cmd_make_demo)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.fn(args)
    except FileNotFoundError as e:
        print(f"error: {e.filename}: no such file", file=sys.stderr)
        return 2
    except FormatError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    except BrokenPipeError:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
