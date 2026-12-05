#!/usr/bin/env python3
"""Form certificates from recorded real-BLS votes in native Makoto and compare each frame byte
for byte with the frame Rust's `form_qc`/`form_tc` produced (corpus/expected.txt), then check
that each mutation control makes the comparison fail.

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
     [("            if vote_valid(c, &key, &sig) {\n", "            if true {\n")]),
]


def build(pkg):
    p = subprocess.run([KAMOTSU, "--package", pkg, "build"], capture_output=True, text=True)
    binary = os.path.join(pkg, "target", "debug", "sumeragi_formation")
    if p.returncode != 0 or not os.path.exists(binary):
        sys.stderr.write(p.stdout + p.stderr)
        raise SystemExit(f"build failed: {pkg}")
    return binary


def run(binary, rounds=None):
    data = open(CORPUS, "rb").read()
    if rounds:
        data = struct.pack("<QQQ", 9, 1, rounds) + data
    p = subprocess.run([binary], input=data, capture_output=True)
    return p.returncode, p.stdout.decode().splitlines()


def compare(binary, quiet=False):
    code, lines = run(binary)
    expected = [line.split() for line in open(EXPECTED)]
    matched = 0
    for i, want in enumerate(expected):
        got = lines[i].split() if i < len(lines) else []
        bar = got.index("|") if "|" in got else len(got)
        frame, tail = got[:bar], got[bar + 1:]
        ok = frame == want and tail[1:] == ["1"]
        matched += ok
        if not ok and not quiet:
            print(f"  case {i} {want[0]}: Rust {len(want) - 1} bytes, Makoto {max(len(frame) - 1, 0)}; valid/verified {tail}")
    if not quiet:
        qcs = sum(1 for w in expected if w[0] == "QC")
        print(f"formed certificates matching Rust byte for byte: {matched}/{len(expected)} "
              f"({qcs} QCs, {len(expected) - qcs} TCs; exit {code})")
    return code == 0 and matched == len(expected)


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
