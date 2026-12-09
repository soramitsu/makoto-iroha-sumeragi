"""Replay stock Rust pacemaker vectors (spec §9) in the checked Makoto build and require
identical output for every case, accepted configurations and every rejection alike.

The vectors come from `crates/iroha_sumeragi/examples/makoto_pacemaker_vectors.rs`, which
calls the stock `iroha_sumeragi::pacemaker` functions and `Pacemaker` methods.
"""
import argparse
from collections import Counter
import os
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent

OPS = {
    "view_timeout": 1, "level_cap": 2, "ceil_log2": 3, "t_req_nominal": 4,
    "effective_t_max": 5, "validate_local": 6, "validate_chain": 7,
    "propose_allowance": 8, "anchor": 9, "ewma": 10, "exec_retry_delay": 11,
    "retransmit_spacing": 12, "minimum_transport_frame_bytes": 13,
    "pm_new": 20, "pm_set_t_max_eff": 21, "pm_level": 22, "pm_timeout_at": 23,
    "pm_view_timeout": 24, "pm_view_deadline": 25, "pm_t_retx": 26, "pm_stage1": 27,
    "pm_stage2": 28, "pm_pace": 29, "pm_propose_time": 30, "pm_exec_budget": 31,
    "pm_record_commit_latency": 32, "pm_record_qc_latency": 33, "pm_record_exec": 34,
    "pm_on_commit": 35,
}
REJECTIONS = (
    "ZeroInterval", "RebroadcastTooLong", "SyncBatchZero", "SyncBatchTooLarge",
    "FetchRetryTooLong", "SyncMaxBytesTooSmall", "TMaxBelowRequirement",
    "BlockTimeAbovePayloadRetry", "PayloadRetryIntervalZero", "MaxBlockBytesAboveTransport",
)


def encode(lines):
    data = bytearray()
    expected = []
    for line in lines:
        call, answer = line.split(" = ", 1)
        name, *args = call.split()
        data += struct.pack("<BB", OPS[name], len(args))
        data += b"".join(struct.pack("<Q", int(a)) for a in args)
        expected.append((name, answer))
    return bytes(data), expected


def compare(binary, vectors):
    lines = vectors.read_text().splitlines()
    data, expected = encode(lines)
    proc = subprocess.run([binary], input=data, capture_output=True, check=False,
                          env={**os.environ, "PATH": ""})
    if proc.returncode != 0:
        raise SystemExit(f"Makoto checker exited with {proc.returncode}: {proc.stderr.decode()[-2000:]}")
    observed = proc.stdout.decode().splitlines()
    if len(observed) != len(expected):
        raise SystemExit(f"{len(observed)} answers for {len(expected)} cases")
    kinds = Counter()
    for number, ((name, want), got, line) in enumerate(zip(expected, observed, lines, strict=True)):
        if want != got:
            raise SystemExit(f"case {number}: {line}\n  Rust:   {want}\n  Makoto: {got}")
        verdict = "rejected" if want.startswith(REJECTIONS) else "accepted"
        kinds[(name.startswith("validate_"), verdict)] += 1
    configs = kinds[(True, "accepted")] + kinds[(True, "rejected")]
    print(f"{len(expected)} Rust pacemaker cases matched byte for byte: "
          f"{configs} configuration checks ({kinds[(True, 'accepted')]} accepted, "
          f"{kinds[(True, 'rejected')]} rejected) and {kinds[(False, 'accepted')]} timer values")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--vectors", type=Path, required=True,
                        help="output of `makoto_pacemaker_vectors <seed> <cases>`")
    args = parser.parse_args()
    subprocess.run([args.kamotsu.resolve(), "--package", HERE, "build"], check=True)
    compare(HERE / "target/debug/pacemaker_vectors", args.vectors)


if __name__ == "__main__":
    main()
