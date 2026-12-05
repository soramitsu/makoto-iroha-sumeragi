"""Compare block-sync batch decisions on canonical Rust TimeoutCert and QC frames."""
import argparse
from pathlib import Path
import struct
import subprocess


def compare(worker, corpus):
    batches = total = accepted = 0
    for n in (4, 7, 10, 31):
        verdicts = {}
        for line in (corpus / f"{n}.decisions").read_text().splitlines():
            kind, filename, extent, verdict = line.split()
            verdicts[int(kind), filename, extent] = bool(int(verdict))

        def row(kind, filename, extent="full"):
            data = (corpus / filename).read_bytes()
            if extent == "truncated":
                data = data[:-1]
            return (struct.pack("<BH", kind, len(data)) + data, verdicts[kind, filename, extent])

        prepare = row(0, f"{n}-prepare.qc")
        commit = row(1, f"{n}-commit.qc")
        frames = [prepare, commit, row(1, f"{n}-prepare.qc"), row(3, f"{n}-prepare.qc")]
        valid = [prepare, commit]
        for f in sorted(corpus.glob(f"{n}-*.nrt")):
            item = row(2, f.name)
            frames.append(item)
            if item[1]:
                valid.append(item)
                frames.append(row(2, f.name, "truncated"))
        # Include the all-valid fast path for three timeout shapes in one mixed batch.
        groups = [[], valid] + [frames[i:i+8] for i in range(0, len(frames), 8)]
        packet = bytearray([n])
        packet.extend((corpus / f"{n}.roster").read_bytes())
        packet.extend((corpus / f"{n}.pops").read_bytes())
        expected = []
        for group in groups:
            packet.append(len(group))
            for data, _ in group:
                packet.extend(data)
            combined = len(group) >= 2 and all(ok for _, ok in group)
            expected.append(("1" if combined else "0") +
                            "".join("1" if ok else "0" for _, ok in group))
            batches += 1
            total += len(group)
            accepted += sum(ok for _, ok in group)
        actual = subprocess.check_output([worker], input=packet).decode().splitlines()
        if actual != expected:
            raise ValueError(f"{n} seats: {actual} vs {expected}")
    print(f"{batches} mixed batches, {total} ordered decisions ({accepted} accept, {total-accepted} reject) matched")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--makoto", type=Path, required=True)
    p.add_argument("--corpus", type=Path, required=True, help="directory emitted by timeout_reference.rs")
    args = p.parse_args()
    compare(args.makoto.resolve(), args.corpus)
