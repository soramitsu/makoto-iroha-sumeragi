"""Replay stock Rust demotion-evidence vectors (sumeragi.md §2.1, topology::skip_is_evidence)
in the checked Makoto build and require the same demoted set for every case.

Usage: compare.py --kamotsu K --vectors FILE, where FILE is the output of
`makoto_pacemaker_demotion <seed> <cases>` (reference.rs here)."""
import argparse
import os
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent


def encode(lines):
    data = bytearray()
    expected = []
    for line in lines:
        head, answer = line.split(" -> ")
        fields = head.split()
        n, height, window, k = (int(x) for x in fields[1:5])
        data += struct.pack("<4Q", n, height, window, k)
        for record in fields[5:5 + k]:
            data += struct.pack("<3Q", *(int(x) for x in record.split(":")))
        expected.append(answer)
    return bytes(data), expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--vectors", type=Path, required=True)
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    lines = args.vectors.read_text().splitlines()
    data, expected = encode(lines)
    proc = subprocess.run([HERE / "target/debug/demotion_vectors"], input=data,
                          capture_output=True, check=False, env={**os.environ, "PATH": ""})
    if proc.returncode != 0:
        raise SystemExit(f"Makoto checker exited with {proc.returncode}: {proc.stderr.decode()[-2000:]}")
    observed = proc.stdout.decode().splitlines()
    if len(observed) != len(expected):
        raise SystemExit(f"{len(observed)} answers for {len(expected)} cases")
    demoting = idle = 0
    for number, (want, got, line) in enumerate(zip(expected, observed, lines, strict=True)):
        if want != got:
            raise SystemExit(f"case {number}: {line}\n  Rust:   {want}\n  Makoto: {got}")
        demoting += want != "0"
        n = int(line.split()[1])
        idle += any(int(r.split(":")[2]) > (n - 1) // 3 for r in line.split(" -> ")[0].split()[5:])
    print(f"{len(expected)} Rust demotion cases matched: {demoting} with a nonempty demoted set, "
          f"{idle} containing a header that names more than f skipped leaders")


if __name__ == "__main__":
    main()
