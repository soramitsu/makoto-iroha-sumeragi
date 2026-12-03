# Sumeragi committee and certificate structure

Import the local `iroha_sumeragi` package and call its `sumeragi` module.
This ports structural checks from Iroha's sans-IO core. A successful shape
check means the projected fields are eligible for further verification.
Treat every certificate as unauthenticated until its exact subject and
signatures have been verified against the independently authenticated
committee of its height.

## Preparing the expected context

Supply the instance digest, epoch number, epoch context digest and height
from the authenticated schedule. The caller selects the corresponding
canonical roster from that same schedule. The returned `Authority` retains
the expected context and seat count. Keep the original keys for verification.

| Function | Rule |
| --- | --- |
| `global_authority` | Use for the global chain. Requires a canonical roster of 4, 7, …, 31 distinct 48-byte public keys. |
| `core_authority` | Generic Core model, including the sizes exercised in Lean. Requires 1–1,024 distinct keys of 1–128 bytes each. |
| `global_size`, `seats` | Check global eligibility by size, or read the count from an accepted roster. |
| `fault_threshold`, `quorum` | Compute floor((n − 1) / 3) and n − f. Both arithmetic helpers return zero on zero input. Every roster requires positive n. |

Both constructors consume the already ordered list in
`crates/iroha_sumeragi/src/preimage.rs::put_keys`. Supply a big-endian
32-bit count followed by each big-endian 16-bit length and the exact raw
key bytes. The list excludes the enclosing digest domain tag. Keys increase
strictly by length and then unsigned lexicographic order. Rust
`Committee::new` sorts its input when constructing a committee. Here the
caller supplies that canonical order so seat indices have a fixed meaning.
These bytes are an existing preimage component. Full Norito message decoding
belongs at the wire boundary.

## Checking projections

- `exact_signers` requires exactly ceil(n / 8) bytes, zero spare bits and
  exactly n − f set bits. `signer_bit` reads canonical seat i from the low
  bit first, as in Rust `types::Bitmap`.
- `qc_shape` checks the scheduled context, the bitmap and the 96-byte
  aggregate width for Prepare or Commit. The caller supplies the expected
  height that Rust uses to select its verifier. Preserve kind, block hash,
  execution result and original signature bytes for subsequent verification.
- `timeout_shape` takes equally sized columns for signer indices, high-view
  presence and reported views. Only present rows contribute a view. This
  keeps an absent report distinct from view zero and permits the entire
  unsigned 64-bit view range. Indices must be strictly increasing, in range
  and exactly one quorum in count. Every reported view is bounded by the
  timeout view. The supplied Prepare QC must match the maximum reported
  view, share the expected context and pass the same QC shape checks. If
  every report is absent, pass `None` and empty high-QC byte slices.

These checks implement the structural portion of
`crates/iroha_sumeragi/src/crypto.rs::Verifier` and sections 1 and 3.4 of
`specs/sumeragi.md`. Key admission, proofs of possession, signed preimages,
aggregate verification, durable voting, availability, state transitions and
finality remain separate work. The library performs no signing or I/O.

## Replaying the checks

From the package directory, run the local cases and the corpus consumed
by Iroha's `crates/iroha_sumeragi/tests/lean_conformance.rs`.

```sh
kamotsu test --native
python3 conformance/compare.py --kamotsu "$(command -v kamotsu)" --iroha-root /path/to/iroha
```

The comparison reads `formal/lean/sumeragi_vectors.json`, builds a temporary
consumer with an ordinary path dependency and checks f, q, and each signer
set as Prepare, Commit and Timeout. It uses synthetic canonical keys, inert
aggregate bytes and absent high views. The local tests cover nonempty high
views, malformed certificates and the global policy. On hosts outside the
native build target use `test` and `--backend interpreter`. Source refinement,
release proofs and whole-peer qualification remain open.

## Use with Kamotsu

This [Makoto](https://github.com/soramitsu/makoto) source library uses the package name `iroha_sumeragi`. With a matching Kamotsu toolchain on your path, run these commands from a directory for sibling checkouts.

```sh
git clone https://github.com/soramitsu/makoto-iroha-sumeragi.git iroha_sumeragi
kamotsu --package iroha_sumeragi check
kamotsu --package iroha_sumeragi test
```

A sibling application can import the package from its `Kamotsu.toml`.

```toml
[dependencies]
iroha_sumeragi = { path = "../iroha_sumeragi" }
```

## License

[Apache License 2.0](LICENSE).
