"""Exercise phase and view binding with PrepareQCs created by the stock Rust implementation."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

from check_certificates import array

HERE = Path(__file__).resolve().parent


def example(seats, directory):
    wire = (directory / f"prepare-{seats}.nrt").read_bytes()
    keys = (directory / f"roster-{seats}.bin").read_bytes()
    proofs = (directory / f"pops-{seats}.bin").read_bytes()
    return f"""
fn committee_{seats}() -> u8 {{
    let frame = {array(wire)};
    let mut keys = {array(keys)};
    let mut proofs = {array(proofs)};
    let mut ctx = Context {{ instance: [1u8;32], epoch: 3, epoch_context: [2u8;32], height: 67 }};
    let block = [3u8;32];
    let execution = [4u8;32];
    let view = u64::MAX - 3;
    let mut cert = match qc_wire::decode_frame(&frame, frame.len()) {{ Some(v) => v, None => {{return 1;}} }};
    let cached = match qc_wire::prepare_roster(ctx, &keys, keys.len(), &proofs, proofs.len()) {{
        Some(v) => v, None => {{return 11;}},
    }};
    if !qc_wire::roster_matches(&cached, ctx, &keys, keys.len()) {{return 12;}}
    if !qc_wire::verify_prepare_admitted(&cert, ctx, view, &cached, &block, &execution) {{return 13;}}
    ctx.instance[0] ^= 1;
    if qc_wire::roster_matches(&cached, ctx, &keys, keys.len()) {{return 23;}}
    ctx.instance[0] ^= 1;
    ctx.epoch_context[0] ^= 1;
    if qc_wire::roster_matches(&cached, ctx, &keys, keys.len()) {{return 24;}}
    ctx.epoch_context[0] ^= 1;
    ctx.height += 1;
    if !qc_wire::roster_matches(&cached, ctx, &keys, keys.len()) {{return 25;}}
    if qc_wire::verify_prepare_admitted(&cert, ctx, view, &cached, &block, &execution) {{return 26;}}
    ctx.height -= 1;
    if qc_wire::verify_commit_admitted(&cert, ctx, &cached, &block, &execution) {{return 14;}}
    if qc_wire::verify_prepare_admitted(&cert, ctx, view - 1, &cached, &block, &execution) {{return 15;}}
    keys[6] ^= 1;
    if qc_wire::roster_matches(&cached, ctx, &keys, keys.len()) {{return 16;}}
    keys[6] ^= 1;
    if qc_wire::roster_matches(&cached, ctx, &keys, keys.len() - 1) {{return 17;}}
    proofs[0] ^= 1;
    let refused = qc_wire::prepare_roster(ctx, &keys, keys.len(), &proofs, proofs.len());
    if refused != None {{return 18;}}
    proofs[0] ^= 1;
    if !qc_wire::verify_prepare(&cert, ctx, view, &keys, keys.len(), &block, &execution) {{return 2;}}
    if qc_wire::verify_commit(&cert, ctx, &keys, keys.len(), &block, &execution) {{return 3;}}
    if qc_wire::verify_prepare(&cert, ctx, view - 1, &keys, keys.len(), &block, &execution) {{return 4;}}
    if qc_wire::verify_prepare(&cert, ctx, view, &keys, keys.len(), &execution, &block) {{return 5;}}
    ctx.epoch += 1;
    if qc_wire::roster_matches(&cached, ctx, &keys, keys.len()) {{return 19;}}
    if qc_wire::verify_prepare_admitted(&cert, ctx, view, &cached, &block, &execution) {{return 20;}}
    if qc_wire::verify_prepare(&cert, ctx, view, &keys, keys.len(), &block, &execution) {{return 6;}}
    ctx.epoch -= 1;
    cert.subject.kind = VoteKind::Commit;
    if qc_wire::verify_commit(&cert, ctx, &keys, keys.len(), &block, &execution) {{return 7;}}
    cert.subject.kind = VoteKind::Prepare;
    cert.subject.view -= 1;
    if qc_wire::verify_prepare(&cert, ctx, view - 1, &keys, keys.len(), &block, &execution) {{return 8;}}
    cert.subject.view += 1;
    cert.bitmap[0] |= 1;
    if qc_wire::verify_prepare_admitted(&cert, ctx, view, &cached, &block, &execution) {{return 21;}}
    if qc_wire::verify_prepare(&cert, ctx, view, &keys, keys.len(), &block, &execution) {{return 9;}}
    cert.bitmap[0] ^= 1;
    cert.signature[1] ^= 1;
    if qc_wire::verify_prepare_admitted(&cert, ctx, view, &cached, &block, &execution) {{return 22;}}
    if qc_wire::verify_prepare(&cert, ctx, view, &keys, keys.len(), &block, &execution) {{return 10;}}
    0
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", type=Path, required=True)
    parser.add_argument("--rust-reference", type=Path, required=True)
    args = parser.parse_args()
    rosters = (4, 7, 10, 31)
    with tempfile.TemporaryDirectory(prefix="makoto-prepare-qc-") as temp:
        work = Path(temp)
        subprocess.run([args.rust_reference.resolve(), "--prepare-vectors", work], check=True)
        (work / "src").mkdir()
        dependency = json.dumps(os.path.relpath(HERE.parent, work.resolve()))
        (work / "Kamotsu.toml").write_text(
            '[package]\nname = "prepare_qc"\nversion = "0.1.0"\nedition = "2027"\n'
            '[toolchain]\nmakoto = "0.1.0"\n[dependencies]\n'
            f'iroha_sumeragi = {{ path = {dependency} }}\n'
        )
        source = "use sumeragi::Context;\nuse sumeragi::VoteKind;\n"
        source += "".join(example(seats, work) for seats in rosters)
        source += "fn main() -> u8 {\n"
        for seats in rosters:
            source += f"let r{seats} = committee_{seats}(); if r{seats} != 0 {{ return r{seats}; }}\n"
        (work / "src/main.mkt").write_text(source + "0\n}\n")
        subprocess.run([args.kamotsu.resolve(), "--package", work, "build"], check=True)
        subprocess.run([work / "target/debug/prepare_qc"], env={**os.environ, "PATH": ""}, check=True)
    print("Verified Rust PrepareQC for 4, 7, 10 and 31 seats using compressed and PoP-admitted rosters, including phase, view, committee and signer refusals.")


if __name__ == "__main__":
    main()
