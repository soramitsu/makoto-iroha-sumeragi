#!/usr/bin/env python3
"""Replay two original Rust CommitQCs and signed availability tables in native Makoto."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent


def array(data):
    return "[" + ", ".join(f"{x}u8" for x in data) + "]"


def octets(row, key):
    return array(bytes.fromhex(row[key]))


def field(data, at):
    length = 0
    for shift in range(0, 64, 7):
        byte = data[at]
        at += 1
        length |= (byte & 127) << shift
        if byte < 128 and at + length <= len(data):
            return data[at:at + length], at + length
    raise ValueError("malformed pinned compact field")


def fields(data):
    at = 0
    while at < len(data):
        member, at = field(data, at)
        yield member


def check_source(root, row):
    path = root / "fixtures/core/first_release_history" / f"block-{row['height']}.wire"
    block = path.read_bytes()
    if hashlib.sha256(block).hexdigest() != row["wire_sha256"]:
        raise ValueError(f"unexpected source hash in {path}")
    _, _, _, option = fields(block[41:])
    if option[0] != 1:
        raise ValueError("fixture has no certificate")
    record, = fields(option[1:])
    _, qc, _, table = fields(record)
    if qc[8:].hex() != row["qc"] or table[56:].hex() != row["table"]:
        raise ValueError("fixture evidence differs")


def fixture(row):
    # Constants in history_vectors.json include the independently replayed Rust vote digest.
    return f"""
fn block_{row["height"]}(keys: &[u8], key_bytes: usize, proofs: &[u8], proof_bytes: usize) -> u8 {{
    let mut wire = {octets(row, "qc")};
    let mut table = {octets(row, "table")};
    let expected = Context {{
        instance: {octets(row, "instance")}, epoch: {row["epoch"]},
        epoch_context: {octets(row, "epoch_context")}, height: {row["height"]},
    }};
    let core_hash = {octets(row, "core_hash")};
    let execution = {octets(row, "execution_result")};
    let content = {octets(row, "availability_digest")};
    let digest = {octets(row, "vote_digest")};
    let original = match qc_wire::decode_frame(&wire, wire.len()) {{
        Some(v) => v,
        None => {{ return 1; }}
    }};
    let body = qc_wire::decode(&wire, 40, wire.len());
    if body != Some(original) || qc_wire::vote_digest(&original) != digest {{ return 2; }}
    let authentic = qc_wire::verify_commit(&original, expected, &keys, key_bytes, &core_hash, &execution);
    if !authentic {{ return 3; }}
    let cached = match qc_wire::prepare_roster(expected, &keys, key_bytes, &proofs, proof_bytes) {{
        Some(v) => v, None => {{ return 23; }},
    }};
    if !qc_wire::roster_matches(&cached, expected, &keys, key_bytes) {{return 24;}}
    if !qc_wire::verify_commit_admitted(&original, expected, &cached, &core_hash, &execution) {{return 25;}}
    let mut changed = original;
    changed.signature[93] ^= 1;
    if qc_wire::verify_commit_admitted(&changed, expected, &cached, &core_hash, &execution) {{return 26;}}
    if qc_wire::verify_commit(&changed, expected, &keys, key_bytes, &core_hash, &execution) {{ return 4; }}
    changed = original;
    changed.subject.view ^= 1;
    if qc_wire::verify_commit(&changed, expected, &keys, key_bytes, &core_hash, &execution) {{ return 5; }}
    changed = original;
    // A different three-of-four quorum passes the structural bitmap count.
    changed.bitmap[0] = if original.bitmap[0] == 7 {{ 11 }} else {{ 7 }};
    if qc_wire::verify_commit_admitted(&changed, expected, &cached, &core_hash, &execution) {{return 27;}}
    if qc_wire::verify_commit(&changed, expected, &keys, key_bytes, &core_hash, &execution) {{ return 6; }}
    changed = original;
    changed.subject.kind = VoteKind::Prepare;
    if qc_wire::verify_commit(&changed, expected, &keys, key_bytes, &core_hash, &execution) {{ return 7; }}
    changed = original;
    changed.execution_result[0] ^= 1;
    if qc_wire::verify_commit(&changed, expected, &keys, key_bytes, &core_hash, &execution) {{ return 8; }}
    wire[39] = 0;
    if qc_wire::decode_frame(&wire, wire.len()) != None {{ return 9; }}
    // Restore the compact flag, then change the nested hash width and vote variant.
    wire[39] = 2;
    wire[46] ^= 1;
    if qc_wire::decode(&wire, 40, wire.len()) != None {{ return 10; }}
    wire[46] ^= 1;
    wire[41] = 2;
    if qc_wire::decode(&wire, 40, wire.len()) != None {{ return 11; }}
    let layout = DaLayout {{ chunk_size: 262144, data_shards: 4, parity_shards: 2,
                            max_payload: 16777216, max_chunks: 1024 }};
    let m = match da_manifest::verify(expected, {row["origin_view"]}, {row["proposer"]}, &core_hash,
        &content, {row["payload_len"]}, layout, &keys, key_bytes, &table, 0, table.len()) {{
        Some(v) => v,
        None => {{ return 12; }}
    }};
    let key = match qc_wire::roster_key(&cached, {row["proposer"]}) {{
        Some(v) => v, None => {{ return 28; }}
    }};
    let mut signature = [0u8; 96];
    let mut j: usize = 0;
    while j < 96 decreases 96 - j {{
        signature[j] = table[4 + 32 * m.chunks + j];
        j += 1;
    }}
    let manifest = da_manifest::manifest_digest(expected, {row["origin_view"]}, &core_hash, &content);
    if !bls_min_pk::verify_aggregate(&key, 48, &manifest, &signature) {{ return 29; }}
    let size: usize = 2 * (({row["payload_len"]} + 7) / 8);
    if m.chunks != 6 || m.encoded_bytes != 6 * size {{ return 13; }}
    let mut i: usize = 0;
    while i < m.chunks
        invariant i <= m.chunks
        decreases m.chunks - i
    {{
        let mut hash = [0u8; 32];
        let mut j: usize = 0;
        while j < 32
            invariant j <= 32
            decreases 32 - j
        {{
            hash[j] = table[4 + 32 * i + j];
            j += 1;
        }}
        if da_manifest::row_length(&m, i) != Some(size)
            || da_manifest::row_hash(&m, i) != Some(hash) {{ return 14; }}
        j = 0;
        while j < 96 decreases 96 - j {{
            signature[j] = table[4 + 32 * m.chunks + 96 * (1 + i) + j];
            j += 1;
        }}
        let share = da_manifest::row_digest(expected, {row["origin_view"]}, &core_hash, &content, i as u32, size as u32, &hash);
        if !bls_min_pk::verify_aggregate(&key, 48, &share, &signature) {{ return 30; }}
        let other = da_manifest::row_digest(expected, {row["origin_view"]}, &core_hash, &content, i as u32 + 1, size as u32, &hash);
        if bls_min_pk::verify_aggregate(&key, 48, &other, &signature) {{ return 31; }}
        i += 1;
    }}
    if da_manifest::row_hash(&m, m.chunks) != None {{ return 15; }}
    // The table hash excludes signatures. Corrupt the manifest and last row separately.
    let positions: [usize; 5] = [3, 4, 196, table.len() - 1, 292];
    i = 0;
    while i < positions.len()
        invariant i <= positions.len()
        decreases positions.len() - i
    {{
        let pos = positions[i];
        table[pos] ^= 1;
        let invalid = da_manifest::verify(expected, {row["origin_view"]}, {row["proposer"]}, &core_hash,
            &content, {row["payload_len"]}, layout, &keys, key_bytes, &table, 0, table.len());
        if invalid != None {{ return 16; }}
        table[pos] ^= 1;
        i += 1;
    }}
    0
}}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kamotsu", required=True, type=Path)
    parser.add_argument("--iroha-root", type=Path, help="also check the original pinned block wires")
    parser.add_argument("--rust-reference", type=Path, help="also verify both QCs and PoPs with certificate_reference.rs")
    args = parser.parse_args()
    rows = json.loads((HERE / "history_vectors.json").read_text())
    public = [tuple(bytes.fromhex(s) for s in line.split()) for line in (HERE / "history_roster.txt").read_text().splitlines()]
    keys = len(public).to_bytes(4, "big") + b"".join(len(k).to_bytes(2, "big") + k for k, _ in public)
    proofs = b"".join(p for _, p in public)
    with tempfile.TemporaryDirectory(prefix="makoto-sumeragi-certs-") as tmp:
        package = Path(tmp)
        (package / "src").mkdir()
        if args.iroha_root:
            for row in rows:
                check_source(args.iroha_root, row)
        if args.rust_reference:
            paths = []
            for row in rows:
                path = package / f"qc-{row['height']}.norito"
                path.write_bytes(bytes.fromhex(row["qc"]))
                paths.append(path)
            rust = subprocess.check_output(
                [args.rust_reference.resolve(), HERE / "history_roster.txt", *paths], text=True
            ).splitlines()
            if rust != [f"{row['height']} {row['vote_digest']}" for row in rows]:
                raise ValueError("Rust vote digests differ")
        relative = json.dumps(os.path.relpath(HERE.parent, package.resolve()))
        (package / "Kamotsu.toml").write_text(
            '[package]\nname = "check_commit_qc"\nversion = "0.1.0"\nedition = "2027"\n'
            '[toolchain]\nmakoto = "0.1.0"\n[dependencies]\n'
            f'iroha_sumeragi = {{ path = {relative} }}\n'
        )
        prefix = "use sumeragi::Context;\nuse sumeragi::VoteKind;\nuse da_manifest::DaLayout;\n"
        # Check the exact used prefixes of caller-owned buffers with extra storage.
        source = prefix + "\n".join(fixture(row) for row in rows)
        source += f"""
fn main() -> u8 {{
    let keys = {array(keys + bytes(3))};
    let mut pops = {array(proofs + bytes(3))};
    let expected = Context {{ instance: [0u8; 32], epoch: 0, epoch_context: [0u8; 32], height: 2 }};
    let admitted = qc_wire::admit_roster(expected, &keys, {len(keys)}, &pops, {len(proofs)});
    if !admitted {{ return 21; }}
    pops[96] ^= 1;
    if qc_wire::admit_roster(expected, &keys, {len(keys)}, &pops, {len(proofs)}) {{ return 22; }}
    pops[96] ^= 1;
"""
        for row in rows:
            h = row["height"]
            source += f"    let r{h} = block_{h}(&keys, {len(keys)}, &pops, {len(proofs)}); if r{h} != 0 {{ return r{h}; }}\n"
        (package / "src/main.mkt").write_text(source + "    0\n}\n")
        subprocess.run([args.kamotsu.resolve(), "build"], cwd=package, check=True)
        subprocess.run([package / "target/debug/check_commit_qc"], check=True)
    print("Verified four proofs of possession, two CommitQCs, two signed manifests and twelve signed row commitments.")


if __name__ == "__main__":
    main()
