"""Replay stock Rust view-change wire vectors (makoto_pacemaker_wire) through the checked Makoto build.

Usage: compare.py --kamotsu KAMOTSU --corpus DIR, where DIR holds vectors.txt and the <n>.roster and
<n>.pops files written by the Rust example. Every line must match byte for byte.
"""
import argparse
import collections
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
OPS = {"vote": 1, "form": 2, "tc": 3, "att": 4, "justify": 5, "record": 6, "status": 7}


def blob(data):
    return struct.pack("<I", len(data)) + data


def case(op, blobs):
    return bytes([op, len(blobs)]) + b"".join(blob(b) for b in blobs)


def word(value):
    return struct.pack("<Q", int(value))


def opt(text):
    return b"" if text == "-" else bytes.fromhex(text)


def encode(fields):
    op, n, args = fields[0], fields[1], fields[2:]
    if op in ("vote", "status"):
        return case(OPS[op], [bytes.fromhex(args[0])])
    if op == "form":
        return case(OPS[op], [bytes.fromhex(a) for a in args[1:]])
    if op in ("tc", "justify"):
        return case(OPS[op], [word(args[0]), opt(args[1])])
    if op == "att":
        return case(OPS[op], [opt(args[0]), opt(args[1])])
    if op == "record":
        return case(OPS[op], [word(args[0])] + ([] if args[1] == "-" else [bytes.fromhex(args[1])]))
    raise ValueError(op)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    inputs = bytearray()
    expected = []
    kinds = []
    current = None
    for line in (args.corpus / "vectors.txt").read_text().splitlines():
        left, right = line.split(" = ")
        fields = left.split()
        if fields[1] != current:
            current = fields[1]
            keys = (args.corpus / f"{current}.roster").read_bytes()
            pops = (args.corpus / f"{current}.pops").read_bytes()
            inputs += case(0, [keys, pops])
            expected.append("roster ok")
            kinds.append(("roster", True))
        inputs += encode(fields)
        expected.append(right)
        accepted = right.split()[0] in ("Valid", "ok", "same", "None") or len(right.split()[0]) > 40
        kinds.append((fields[0], accepted))
    proc = subprocess.run([HERE / "target/debug/pacemaker_wire"], input=bytes(inputs),
                          capture_output=True, check=False)
    got = proc.stdout.decode().splitlines()
    if proc.returncode != 0 or len(got) != len(expected):
        raise SystemExit(f"checker exit {proc.returncode}: {len(got)} of {len(expected)} lines")
    tally = collections.Counter()
    bad = 0
    for i, (want, have) in enumerate(zip(expected, got)):
        if want != have:
            bad += 1
            if bad <= 5:
                print(f"line {i} {kinds[i][0]}: Rust {want[:160]} | Makoto {have[:160]}")
        tally[kinds[i]] += 1
    vectors = len(expected) - tally[("roster", True)]
    summary = ", ".join(f"{op} {tally[(op, True)]}/{tally[(op, False)]}" for op in OPS)
    if bad:
        raise SystemExit(f"{bad} of {vectors} vectors differ")
    print(f"{vectors} Rust view-change vectors matched byte for byte (accepted/rejected: {summary})")


if __name__ == "__main__":
    main()
