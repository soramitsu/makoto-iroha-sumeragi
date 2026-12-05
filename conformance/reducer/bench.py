#!/usr/bin/env python3
"""Time the Makoto reducer and certificate formation against the Rust core on the same inputs.

    python3 bench.py reducer --rust R --makoto M [--samples 30] [--target-ms 150] [SCENARIO ...]
    python3 bench.py bls --rust F --makoto G [--samples 30] [--rounds 3]

`reducer`: the Rust recorder's `--bench <scenario> <passes>` (R) runs the scenario once in the
simulator and replays the captured replicas' inputs through fresh `Core`s with a no-op crypto
provider (SimCrypto hashing, every signature accepted, zero signatures), timing only the passes.
The Makoto bench (M, `bench/`) replays the same trace (`traces/<scenario>.raw.gz`) through the
reducer. Makoto CPU per pass is the child's rusage less a zero-pass run's (start-up and reading
the input), divided by the passes; its elapsed time is measured inside the process around the
passes. A third Makoto run per sample only decodes the input words (`decode`) and gives the share
of a pass that is not the reducer. Actions per pass must agree with the trace on both sides.

`bls`: the Rust formation reference (F, `../formation`) `--bench 2` verifies every arriving vote,
forms each corpus certificate and verifies it, timing each round in-process; the second (warm)
round is the sample. The Makoto formation driver (G) does the same work per round; a sample is
the difference between a `--rounds` run and a one-round run, per round.

Runs alternate (Rust first on even samples, Makoto first on odd ones). The tables give medians
per pass or per round, and the host's one-minute load average at each sample.
"""
import argparse
import math
import os
import resource
import statistics
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import compare as C  # noqa: E402

CORPUS = os.path.join(HERE, "..", "formation", "corpus", "corpus.bin")
SCENARIOS = ["normal-4", "normal-7", "normal-31", "locked-7", "lossy-7", "churn-4"]


def cpu_of(cmd, data):
    """Run `cmd` with `data` on stdin; (stdout, CPU seconds, elapsed seconds). The script runs one
    child at a time, so the change in the reaped children's rusage is exactly this child's."""
    r0 = resource.getrusage(resource.RUSAGE_CHILDREN)
    t0 = time.perf_counter()
    p = subprocess.run(cmd, input=data, capture_output=True)
    elapsed = time.perf_counter() - t0
    r1 = resource.getrusage(resource.RUSAGE_CHILDREN)
    out, code = p.stdout.decode(), p.returncode
    if code != 0:
        raise SystemExit(f"{' '.join(cmd)} exited {code}")
    cpu = (r1.ru_utime + r1.ru_stime) - (r0.ru_utime + r0.ru_stime)
    return out, cpu, elapsed


def trace_input(name):
    records = C.parse(C.load(name))
    ids = C.token_map(records)
    data = bytearray()
    for r in records:
        words = [C.word(ids, w) for w in r[2]]
        data += struct.pack("<QQ", r[1], len(words))
        data += struct.pack(f"<{len(words)}Q", *words)
    actions = sum(len(r[3]) for r in records)
    return bytes(data), actions


def med(xs):
    return statistics.median(xs) if xs else float("nan")


def reducer(args):
    rows = []
    for name in args.scenarios or SCENARIOS:
        data, want = trace_input(name)
        # Calibrate the passes so a Makoto sample takes about --target-ms of CPU (CPU, not
        # elapsed time, because a loaded host stretches elapsed time many times over).
        base = cpu_of([args.makoto, "0"], data)[1]
        cal = cpu_of([args.makoto, "100"], data)[1]
        per_pass_ms = max(1e-3, (cal - base) * 1e3 / 100)
        passes = max(1, math.ceil(args.target_ms / per_pass_ms))
        r_cpu, r_el, m_cpu, m_el, d_cpu, d_el, loads = [], [], [], [], [], [], []
        for i in range(args.samples + 1):
            def rust():
                out, _, _ = cpu_of([args.rust, "--bench", name, str(passes)], b"")
                cpu_ns, el_ns, actions, recorded = (int(x) for x in out.split())
                if actions != want or recorded != want:
                    raise SystemExit(f"{name}: Rust actions {actions}/{recorded}, trace {want}")
                return cpu_ns / passes / 1e3, el_ns / passes / 1e3

            def makoto():
                base = cpu_of([args.makoto, "0"], data)[1]
                out, cpu, _ = cpu_of([args.makoto, str(passes)], data)
                ms, actions = (int(x) for x in out.split())
                if actions != want:
                    raise SystemExit(f"{name}: Makoto actions {actions}, trace {want}")
                dout, dcpu, _ = cpu_of([args.makoto, str(passes), "decode"], data)
                dms = int(dout.split()[0])
                return ((cpu - base) / passes * 1e6, ms / passes * 1e3,
                        (dcpu - base) / passes * 1e6, dms / passes * 1e3)

            load = os.getloadavg()[0]
            if i % 2 == 0:
                rs = rust()
                ms = makoto()
            else:
                ms = makoto()
                rs = rust()
            if i == 0:
                continue  # warm-up
            r_cpu.append(rs[0]); r_el.append(rs[1])
            m_cpu.append(ms[0]); m_el.append(ms[1]); d_cpu.append(ms[2]); d_el.append(ms[3])
            loads.append(load)
        row = dict(name=name, actions=want, passes=passes, r_cpu=med(r_cpu), r_el=med(r_el),
                   m_cpu=med(m_cpu), m_el=med(m_el), d_cpu=med(d_cpu), d_el=med(d_el),
                   load=(min(loads), med(loads), max(loads)), n=len(r_cpu))
        rows.append(row)
        print(f"{name}: {row}", flush=True)
    print()
    print(f"samples per scenario: {args.samples} (alternating; medians in microseconds per pass)")
    print("| scenario | actions/pass | passes | Rust CPU | Rust elapsed | Makoto CPU | Makoto elapsed "
          "| of which decode (CPU) | Makoto/Rust CPU | load 1m min/median/max |")
    print("|---|---|---|---|---|---|---|---|---|---|")
    for r in rows:
        lo, mid, hi = r["load"]
        print(f"| {r['name']} | {r['actions']} | {r['passes']} | {r['r_cpu']:.0f} | {r['r_el']:.0f} "
              f"| {r['m_cpu']:.0f} | {r['m_el']:.0f} | {r['d_cpu']:.0f} | {r['m_cpu'] / r['r_cpu']:.2f} "
              f"| {lo:.0f}/{mid:.0f}/{hi:.0f} |")


def bls(args):
    corpus = open(CORPUS, "rb").read()

    def makoto_run(rounds):
        data = struct.pack("<QQQ", 9, 1, rounds) + corpus
        _, cpu, elapsed = cpu_of([args.makoto], data)
        return cpu, elapsed

    r_cpu, r_el, m_cpu, m_el, loads = [], [], [], [], []
    for i in range(args.samples + 1):
        def rust():
            out, _, _ = cpu_of([args.rust, "--bench", "2"], b"")
            el_ns, cpu_ns = (int(x) for x in out.splitlines()[-1].split())
            return cpu_ns / 1e6, el_ns / 1e6

        def makoto():
            c1, e1 = makoto_run(1)
            ck, ek = makoto_run(args.rounds)
            k = args.rounds - 1
            return (ck - c1) / k * 1e3, (ek - e1) / k * 1e3

        load = os.getloadavg()[0]
        if i % 2 == 0:
            rs = rust()
            ms = makoto()
        else:
            ms = makoto()
            rs = rust()
        if i == 0:
            continue
        r_cpu.append(rs[0]); r_el.append(rs[1]); m_cpu.append(ms[0]); m_el.append(ms[1])
        loads.append(load)
        print(f"sample {i}: Rust {rs[0]:.1f}/{rs[1]:.1f} ms, Makoto {ms[0]:.1f}/{ms[1]:.1f} ms, "
              f"load {load:.0f}", flush=True)
    print()
    print(f"samples: {len(r_cpu)} (alternating; medians in milliseconds per round of 24 certificates)")
    print("| side | CPU | elapsed |")
    print("|---|---|---|")
    print(f"| Rust | {med(r_cpu):.1f} | {med(r_el):.1f} |")
    print(f"| Makoto | {med(m_cpu):.1f} | {med(m_el):.1f} |")
    print(f"Makoto/Rust CPU {med(m_cpu) / med(r_cpu):.2f}; load 1m min/median/max "
          f"{min(loads):.0f}/{med(loads):.0f}/{max(loads):.0f}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="what", required=True)
    a = sub.add_parser("reducer")
    a.add_argument("--rust", required=True)
    a.add_argument("--makoto", required=True)
    a.add_argument("--samples", type=int, default=30)
    a.add_argument("--target-ms", type=int, default=150)
    a.add_argument("scenarios", nargs="*")
    b = sub.add_parser("bls")
    b.add_argument("--rust", required=True)
    b.add_argument("--makoto", required=True)
    b.add_argument("--samples", type=int, default=30)
    b.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args()
    if args.samples < 1:
        raise SystemExit("--samples must be at least 1")
    reducer(args) if args.what == "reducer" else bls(args)


if __name__ == "__main__":
    main()
