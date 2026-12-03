"""Replay Iroha's Lean Sumeragi quorum vectors through an ordinary Makoto importer."""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path


HERE = Path(__file__).resolve().parent
LIBRARY = HERE.parent


def vector(index: int, case: dict, signer_set: dict) -> str:
    n = len(case["permutation"])
    members = sorted(signer_set["members"])
    if len(set(members)) != len(members) or any(i < 0 or i >= n for i in members):
        raise ValueError(f"invalid signer set at vector {index}")
    # Rust's lean_conformance turns the member set into a bitmap and sorts TC entries.
    bitmap = bytearray((n + 7) // 8)
    for seat in members:
        bitmap[seat // 8] |= 1 << (seat % 8)
    # Two-byte synthetic keys distinguish all Core seats, already in canonical order.
    keys = n.to_bytes(4, "big") + b"".join(b"\x00\x02" + i.to_bytes(2, "big") for i in range(n))
    count = len(members)
    accepts = json.dumps(signer_set["accepts"])
    return f"""
fn vector_{index}() -> bool {{
    let keys: [u8; {len(keys)}] = {list(keys)};
    let bitmap: [u8; {len(bitmap)}] = {list(bitmap)};
    let signers: [u32; {count}] = {members};
    let present = [false; {count}];
    let views = [0u64; {count}];
    compare({n}, {int(case['height'])}, {int(case['f'])}, {int(case['q'])},
        &keys, &bitmap, &signers, &present, &views, {accepts})
}}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iroha-root", type=Path, required=True)
    parser.add_argument("--kamotsu", type=Path, default=LIBRARY.parents[1] / "target/debug/kamotsu")
    parser.add_argument("--backend", choices=("both", "interpreter", "native"), default="both")
    args = parser.parse_args()
    kamotsu = args.kamotsu.resolve()
    fixture = json.loads((args.iroha_root / "formal/lean/sumeragi_vectors.json").read_text())
    if fixture["schema"] != "sumeragi.lean.conformance.v1" or not fixture["cases"]:
        raise ValueError("expected a nonempty Sumeragi Lean conformance corpus")
    sources = [(HERE / "driver.mkt").read_text()]
    calls = []
    for case in fixture["cases"]:
        if not case["signers"]:
            raise ValueError("missing signer cases")
        for signer_set in case["signers"]:
            index = len(calls)
            sources.append(vector(index, case, signer_set))
            # Exit zero only if every decision agrees. Values through 255 identify
            # the one-based failing vector in the current corpus.
            calls.append(f"    if !vector_{index}() {{ return {min(index + 1, 255)}; }}")
    sources.append("fn main() -> u8 {\n" + "\n".join(calls) + "\n    0\n}\n")
    with tempfile.TemporaryDirectory(prefix="makoto-sumeragi-") as work:
        package = Path(work).resolve()
        path = json.dumps(os.path.relpath(LIBRARY, package))
        (package / "Kamotsu.toml").write_text(
            '[package]\nname = "quorum_vectors"\nversion = "0.1.0"\nedition = "2027"\n'
            '[toolchain]\nmakoto = "0.1.0"\n'
            f'[dependencies]\niroha_sumeragi = {{ path = {path} }}\n'
        )
        (package / "src").mkdir()
        (package / "src/main.mkt").write_text("\n".join(sources))
        summary = f"{len(fixture['cases'])} cases, {len(calls)} signer sets, {3 * len(calls)} shape decisions"
        if args.backend in ("both", "interpreter"):
            subprocess.run([kamotsu, "run"], cwd=package, check=True)
            print(f"Interpreter matched Lean on {summary}.", flush=True)
        if args.backend in ("both", "native"):
            subprocess.run([kamotsu, "build"], cwd=package, check=True)
            subprocess.run([package / "target/debug/quorum_vectors"], cwd=package, check=True)
            print(f"Checked native output matched Lean on {summary}.")


if __name__ == "__main__":
    main()
