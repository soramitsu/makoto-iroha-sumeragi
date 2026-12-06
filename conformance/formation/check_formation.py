#!/usr/bin/env python3
"""Form certificates from recorded real-BLS votes in native Makoto and compare each frame byte
for byte with the frame Rust's `form_qc`/`form_tc` produced (corpus/expected.txt), then check
that each mutation control makes the comparison fail.

A second set (corpus/flood.bin, corpus/flood-expected.txt) crowds each certificate's valid
votes with 32 arrivals that Rust's verification refuses (another seat's signature, a flipped
byte), so more arrivals are decided than one intake batch holds. Its frames must match too,
and the number of arrivals counted must be the number Rust counted.

The streaming intake (certificate::open_intake/offer_vote) is then driven one arrival at a time,
batched (driver mode 1) and verifying each vote as it arrives (mode 2): the QC cases of both sets
must give Rust's frames, and a third set (corpus/interleaved.bin) of interleaved Prepare and Commit
pools with competing values, refused, repeated and equivocating votes must give exactly the events
and pools of the reference's model of Rust's core intake (corpus/interleaved-expected.txt).

    MAKOTO_BLST_PREFIX=... python3 check_formation.py [--no-mutants] [--binary B] [--bench R]
"""
import argparse, os, re, shutil, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
LIB = os.path.dirname(os.path.dirname(HERE))
LIBS = os.path.dirname(LIB)
_TOOLCHAIN = os.path.join(LIBS, "..", ".toolchain", "target-observer", "release", "kamotsu")
KAMOTSU = os.environ.get("KAMOTSU") or (_TOOLCHAIN if os.path.exists(_TOOLCHAIN) else "kamotsu")
CORPUS = os.path.join(HERE, "corpus", "corpus.bin")
EXPECTED = os.path.join(HERE, "corpus", "expected.txt")
FLOOD = os.path.join(HERE, "corpus", "flood.bin")
FLOOD_EXPECTED = os.path.join(HERE, "corpus", "flood-expected.txt")
STREAMS = os.path.join(HERE, "corpus", "interleaved.bin")
STREAMS_EXPECTED = os.path.join(HERE, "corpus", "interleaved-expected.txt")

# (name, rule, [(old, new)]) applied to src/certificate.mkt.
MUTANTS = [
    ("qc-superset", "exact signers: a QC takes one vote more than q",
     [("    valid < q\n", "    valid <= q\n")]),
    ("tc-ties-higher-index", "TC selection: equal hq goes to the higher index",
     [("        a_signer < b_signer\n", "        a_signer > b_signer\n")]),
    ("tc-lowest-hq", "TC selection: the lowest hq first",
     [("        a_hq > b_hq\n", "        a_hq < b_hq\n")]),
    ("compress-sign-flipped", "compression: the sign flag of y is inverted",
     [("(if sign { 32u8 } else { 0u8 })", "(if sign { 0u8 } else { 32u8 })")]),
    ("vote-unverified", "intake: a vote is counted without its signature check",
     [("            if decision.valid[p] {\n", "            if true {\n")]),
    ("spill-forgotten", "intake: votes decided in an earlier batch are summed from the last one",
     [("    if t.spilled {\n", "    if false {\n")]),
    ("stream-unverified", "streaming intake: a waiting vote is pooled without its signature check",
     [("        let accepted = verdicts.valid[p];\n", "        let accepted = true;\n")]),
    ("stream-no-cheap-reject", "streaming intake: a pooled seat's repeat of its value is verified and reported",
     [("    if pooled && v == i.value_of[seat] {\n", "    if false {\n")]),
    ("stream-refused-evidence", "streaming intake: a refused vote of another value is reported as equivocation",
     [("        if i.p_conflict[p] {\n            if accepted {\n", "        if i.p_conflict[p] {\n            if true {\n")]),
    ("stream-late-quorum", "streaming intake: a completable quorum waits for a later settle",
     [("        if !i.formed && !qc_takes(i.verified[v] + i.queued[v], i.q) {\n", "        if false {\n")]),
]


def build(pkg):
    p = subprocess.run([KAMOTSU, "--package", pkg, "build"], capture_output=True, text=True)
    binary = os.path.join(pkg, "target", "debug", "sumeragi_formation")
    if p.returncode != 0 or not os.path.exists(binary):
        sys.stderr.write(p.stdout + p.stderr)
        raise SystemExit(f"build failed: {pkg}")
    return binary


def run(binary, rounds=None, corpus=CORPUS, mode=0):
    data = open(corpus, "rb").read()
    if rounds:
        data = struct.pack("<QQQ", 9, 1, rounds) + data
    if mode:
        data = struct.pack("<QQQ", 8, 1, mode) + data
    p = subprocess.run([binary], input=data, capture_output=True)
    return p.returncode, p.stdout.decode().splitlines()


def compare_set(binary, corpus, frames, title, quiet, mode=0):
    code, lines = run(binary, corpus=corpus, mode=mode)
    # The intake modes form QCs only (a timeout certificate is not a vote pool).
    expected = [line.split() for line in open(frames) if not mode or line.startswith("QC")]
    matched = 0
    for i, want in enumerate(expected):
        got = lines[i].split() if i < len(lines) else []
        bar = got.index("|") if "|" in got else len(got)
        frame, tail = got[:bar], got[bar + 1:]
        # An expected line may end with `| <arrivals Rust counted>`.
        cut = want.index("|") if "|" in want else len(want)
        ok = frame == want[:cut] and tail[1:] == ["1"] and (cut == len(want) or tail[:1] == want[cut + 1:])
        matched += ok
        if not ok and not quiet:
            print(f"  case {i} {want[0]}: Rust {cut - 1} bytes{' counting ' + want[cut + 1] if cut < len(want) else ''}, "
                  f"Makoto {max(len(frame) - 1, 0)}; valid/verified {tail}")
    if not quiet:
        qcs = sum(1 for w in expected if w[0] == "QC")
        print(f"{title}: {matched}/{len(expected)} ({qcs} QCs, {len(expected) - qcs} TCs; exit {code})")
    return code == 0 and matched == len(expected)


def compare_streams(binary, mode, quiet):
    code, lines = run(binary, corpus=STREAMS, mode=mode)
    expected = open(STREAMS_EXPECTED).read().splitlines()
    cases = [[]]
    for line in expected:
        cases[-1].append(line)
        if line == ".":
            cases.append([])
    cases.pop()
    got = [[]]
    for line in lines:
        got[-1].append(line)
        if line == ".":
            got.append([])
    matched = sum(1 for i, case in enumerate(cases) if i < len(got) and got[i] == case)
    if not quiet:
        events = sum(1 for line in expected if line[:1] in "FE")
        print(f"interleaved streams, mode {mode}: {matched}/{len(cases)} with every event and pool as in Rust's intake "
              f"({events} events; exit {code})")
    return code == 0 and matched == len(cases) and lines == expected


def compare(binary, quiet=False):
    plain = compare_set(binary, CORPUS, EXPECTED, "formed certificates matching Rust byte for byte", quiet)
    crowded = compare_set(binary, FLOOD, FLOOD_EXPECTED,
                          "certificates formed among refused arrivals matching Rust byte for byte and in the arrivals counted",
                          quiet)
    ok = plain and crowded
    for mode, name in ((1, "batched intake"), (2, "per-vote intake")):
        ok = compare_set(binary, CORPUS, EXPECTED, f"{name}: recorded QCs matching Rust", quiet, mode) and ok
        ok = compare_set(binary, FLOOD, FLOOD_EXPECTED, f"{name}: crowded QCs matching Rust and in the votes pooled",
                         quiet, mode) and ok
        ok = compare_streams(binary, mode, quiet) and ok
    return ok


def mutant_package(name, edits, scratch):
    # Kamotsu takes only relative dependency paths, so the copy rewrites the library's
    # sibling dependencies relative to its own location.
    root = os.path.join(scratch, name)
    if os.path.exists(root):
        shutil.rmtree(root)
    lib = os.path.join(root, "lib")
    shutil.copytree(LIB, lib, ignore=shutil.ignore_patterns("target", "conformance", ".git"))
    toml = open(os.path.join(lib, "Kamotsu.toml")).read()
    toml = re.sub(r'path = "\.\./([A-Za-z0-9_\-]+)"',
                  lambda m: f'path = "{os.path.relpath(os.path.join(LIBS, m.group(1)), lib)}"', toml)
    open(os.path.join(lib, "Kamotsu.toml"), "w").write(toml)
    path = os.path.join(lib, "src", "certificate.mkt")
    src = open(path).read()
    for old, new in edits:
        if src.count(old) != 1:
            raise SystemExit(f"mutant {name}: edit site found {src.count(old)} times: {old!r}")
        src = src.replace(old, new)
    open(path, "w").write(src)
    pkg = os.path.join(root, "driver")
    os.makedirs(os.path.join(pkg, "src"))
    shutil.copy(os.path.join(HERE, "src", "main.mkt"), os.path.join(pkg, "src", "main.mkt"))
    toml = open(os.path.join(HERE, "Kamotsu.toml")).read().replace('path = "../.."', 'path = "../lib"')
    open(os.path.join(pkg, "Kamotsu.toml"), "w").write(toml)
    return pkg


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-mutants", action="store_true")
    ap.add_argument("--binary")
    ap.add_argument("--bench", type=int, help="time this many passes over the corpus, alternately")
    args = ap.parse_args()
    binary = args.binary or build(HERE)
    if args.bench:
        for _ in range(args.bench):
            t0 = time.perf_counter()
            r0 = os.times()
            code, _ = run(binary, rounds=1)
            r1 = os.times()
            print(f"{(time.perf_counter() - t0) * 1e9:.0f} {(r1.children_user + r1.children_system - r0.children_user - r0.children_system) * 1e9:.0f} {code}")
        return
    ok = compare(binary)
    if not ok:
        raise SystemExit(1)
    if args.no_mutants:
        return
    killed = 0
    # Mutation scratch packages live under this package's (ignored) target directory.
    scratch = os.environ.get("FORMATION_MUTANT_DIR", os.path.join(HERE, "target", "mutants"))
    for name, rule, edits in MUTANTS:
        pkg = mutant_package(name, edits, scratch)
        survived = compare(build(pkg), quiet=True)
        killed += not survived
        print(f"mutant {name} [{rule}]: {'survives' if survived else 'fails as intended'}")
    print(f"mutation controls failing as intended: {killed}/{len(MUTANTS)}")
    if killed != len(MUTANTS):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
