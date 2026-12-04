"""Compare original canonical Rust TimeoutCert frames with checked Makoto verification."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def compare(binary, corpus):
    inputs = bytearray()
    answers = []
    for path in sorted(corpus.glob("*.nrt")):
        seats, mode, case = path.stem.split("-", 2)
        keys = (corpus / f"{seats}.roster").read_bytes()
        frame = path.read_bytes()

        def add(data, expected):
            inputs.extend(struct.pack("<HH",len(keys),len(data)))
            inputs.extend(keys)
            inputs.extend(data)
            answers.append((path.name, expected))

        add(frame, ("none","0","40")[int(mode)] if case=="valid" else "invalid")
        if case=="valid":
            add(frame[:-1], "invalid")
            damaged = bytearray(frame)
            damaged[8] ^= 1
            add(damaged, "invalid")
    assert len(answers)==132
    proc = subprocess.run([binary], input=inputs, capture_output=True, check=True,
                          env={**os.environ, "PATH": ""})
    observed = proc.stdout.decode().splitlines()
    for (name, expected), actual in zip(answers, observed, strict=True):
        if actual != expected:
            raise ValueError(f"{name}: expected {expected}, got {actual}")
    print(f"{len(answers)} original and damaged Rust TimeoutCert cases matched across 4, 7, 10 and 31 seats")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu",type=Path,required=True)
    parser.add_argument("--rust-reference",type=Path,required=True)
    args=parser.parse_args()
    subprocess.run([args.kamotsu.resolve(),"--package",HERE,"build"],check=True)
    with tempfile.TemporaryDirectory() as temp:
        corpus=Path(temp)
        subprocess.run([args.rust_reference.resolve(),corpus],check=True)
        compare(HERE/"target/debug/timeout_certificates",corpus)


if __name__=="__main__":
    main()
