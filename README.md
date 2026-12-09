# Sumeragi certificates and signed availability

This Kamotsu package verifies Iroha's canonical global CommitQC, the original
proposer signature on an availability manifest, and each original row signature.
It also exposes the structural quorum and timeout predicates from the Sumeragi
sans-I/O core. Supply independently authenticated committee and layout material
for the certificate's height.

The public `da_manifest::geometry` function validates the signed layout at its maximum and derives the exact row geometry for the requested payload.

## Forming a certificate from individual votes

Supply a PoP-admitted epoch roster and the phase, context, view, block hash and execution result from local validation to `qc_wire::start_votes`. For each received canonical `iroha_sumeragi::Vote`, call `decode_vote_frame` and `insert_vote`. A seat counts once after the original signature verifies under its own key. Refused votes leave the pool unchanged. Once q(n) seats are present, publish the lowest q(n) verified seats with `form_votes` and `encode_frame`. The signing validator is responsible for persisting its reservations, signatures and locks before releasing any individual vote.

The offline comparison calls Rust's stock `Verifier::verify_vote`, `form_qc` and `verify_qc` for Prepare and Commit with 4, 10 and 31 seats. It checks individual intake decisions, insufficient quorums and the complete emitted Norito frame.

```sh
python3 conformance/votes/compare.py --kamotsu "$KAMOTSU" --iroha "$IROHA" --core "$IROHA_CORE_RLIB"
```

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

## Reusing a PoP-admitted epoch roster

`qc_wire::prepare_roster` checks the canonical key order and each Iroha proof of possession, then records the decoded G1 points and the exact original key prefix in a private-field `AdmittedRoster`. Use `roster_matches` to tie the other consumers of those raw keys to the same instance, epoch number and epoch context. Each `verify_commit_admitted` or `verify_prepare_admitted` call checks the expected height and subject, exact quorum bitmap and the canonical aggregate signature. Prepare certificates also bind the selected view. Rebuild the in-memory roster from authenticated evidence at each epoch change or checkpoint load.

## Verifying a CommitQC

1. Authenticate the global committee and its height range against the genesis
   trust anchor or a verified schedule handoff. Provide the canonical key list
   described above. Call `qc_wire::admit_roster` with the corresponding
   96-byte proofs of possession in seat order before retaining that roster.
   It verifies each proof with Iroha's key-bound BLS-normal PoP transcript.
2. Call `qc_wire::decode_frame` for a complete compact Norito root frame of
   `iroha_sumeragi::Qc`. For the nested QC inside a declared compact
   `SyncEntry`, use `qc_wire::decode(data, start, end)`. Both enforce the
   exact nine-field encoding, bounded bitmap and signature width.
3. Call `qc_wire::verify_commit` with the original admitted keys, selected
   context, consensus header hash and expected execution result. It checks
   the Commit kind, instance, epoch number and context, height, subject,
   exact quorum and bitmap. It hashes the 165-byte vote preimage with SHA-256
   and verifies the IETF BLS12-381 min-pk POP aggregate under the selected
   keys. Matching the subject binds the certificate to these supplied
   identities. Execution, block body validation and authorization of a
   successor schedule have separate checks.

## Verifying availability

`da_manifest::verify` consumes the canonical inner table from a decoded
`AvailabilityFrame`, the checked consensus header fields, the scheduled
Reed-Solomon-16 layout and the admitted roster. The caller also enforces the
height range and block byte limit. The verifier checks layout caps, derives
the exact row geometry, hashes the ordered commitment table and authenticates
the original proposer's manifest and each row signature. The row transcript
binds the row index, exact length and original commitment.

A returned `Manifest` owns its verified commitments. Use `row_length` and
`row_hash` to authenticate received or reconstructed row bytes. Row bodies,
codeword reconstruction, execution and persistence belong to the consuming
peer.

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
`specs/sumeragi.md`. The projection functions perform structural checks only. Use the CommitQC and
availability verifiers above when admitting original evidence. Timeout
aggregate authentication, durable voting and state transitions remain open. The library performs no signing or I/O.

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

Replay the captured CommitQCs and signed row tables with the checked native
target on arm64 macOS. The public vectors come from the three-block Iroha
`fixtures/core/first_release_history` capture. The public keys and PoPs come
from the deterministic four-validator test genesis. The optional checkout
argument verifies both original block digests and the extracted frames.

```sh
python3 conformance/check_certificates.py --kamotsu "$(command -v kamotsu)" --iroha-root /path/to/iroha
```

The driver rejects mutated signatures, signer bitmaps, QCs with a changed
view, result or kind, malformed frames and damaged row commitments. To
compare the vote digest and aggregate against Rust directly, build
`conformance/certificate_reference.rs` as a binary with path dependencies on
the checkout's `iroha_crypto` (BLS enabled), `iroha_sumeragi` and `norito`.
Pass its binary path with `--rust-reference`.

### Prepare certificates

`qc_wire::verify_prepare` takes the expected view, height context, block and execution result. It verifies the exact quorum under the independently authenticated PoP-admitted roster and the Prepare signing domain. The nonvoting observer requires `verify_commit` when advancing its finality journal.

Run `python3 conformance/check_prepare.py --kamotsu "$KAMOTSU" --rust-reference "$REFERENCE"` to generate fresh Rust certificates and test 4-, 7-, 10- and 31-seat committees. The cases bind the vote phase, expected view, epoch, block, result, exact signer set and signature.

### Timeout certificates

`qc_wire::verify_timeout_frame` verifies a complete Rust compact TimeoutCert at a selected Global height and view. It checks the ordered exact quorum, each signer's reported high view, the grouped timeout aggregate and the greatest carried PrepareQC. A successful return gives the byte range of that PrepareQC in the original frame, or an explicit absent result. A timeout is evidence of a view change. Only the CommitQC path advances the observer's certified height.

The Rust source `conformance/timeout_reference.rs` forms valid aggregates and runs every certificate through the stock Sumeragi verifier. Build it with Iroha's `iroha_core`, `iroha_crypto`, `iroha_sumeragi` and `norito`. Run `python3 conformance/timeouts/compare.py --kamotsu "$KAMOTSU" --rust-reference "$TIMEOUT_REFERENCE"`. The comparison covers 132 decisions, including the difference between an absent high view and view zero.

### Round reducer traces

`round_core` holds the signing rules of one height as a pure reducer over verified inputs. The caller verifies certificates, executes bodies, runs the timers and computes the resume view at a restart. When a step returns `persist`, the caller signs and sends the vote only after `record` is durable. A TC of view u64::MAX is refused whole, because no view follows it. `conformance/round_core/reference.rs` is the Rust example `makoto_round_core_traces`: it runs simulator scenarios with stock `Core`s behind a recording host and writes, for each handled event of each honest replica, the core's safety state before and after, its persisted records and every signature it produced. Build it with `--features sim` and run `makoto_round_core_traces DIR SEEDS`, then `python3 conformance/round_core/compare.py --kamotsu "$KAMOTSU" --traces DIR`.

The comparison derives reducer calls from each event and requires the same signatures, the same safety fields in every persisted record (height, Prepare reservation, lock, timeout view and hq, TC view) and the same height, view, lock and TC view after each event. Probes on a copy of the round check that the reducer refuses every stale, duplicate and conflicting proposal the core refused. `--flip N` alters one Rust signature and must fail. Not compared: record bytes beyond those fields (certificates, signatures, proposal reservation, parent CommitQC), certificate verification, eligibility and execution, which the caller owns.

## Use with Kamotsu

This [Makoto](https://github.com/soramitsu/makoto) source library uses the package name `iroha_sumeragi`. With a matching Kamotsu toolchain on your path, run these commands from a directory for sibling checkouts.

```sh
git clone https://github.com/soramitsu/makoto-arrayvec.git arrayvec
git clone https://github.com/soramitsu/makoto-blake2.git blake2
git clone https://github.com/soramitsu/makoto-blst.git blst
git clone https://github.com/soramitsu/makoto-iroha-crypto.git iroha_crypto
git clone https://github.com/soramitsu/makoto-iroha-primitives.git iroha_primitives
git clone https://github.com/soramitsu/makoto-num-bigint.git num_bigint
git clone https://github.com/soramitsu/makoto-norito.git norito
git clone https://github.com/soramitsu/makoto-sha2.git sha2
git clone https://github.com/soramitsu/makoto-simdutf8.git simdutf8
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

### Round machine and custody rules

`round_machine` is the event-driven round of one validator (sumeragi.md §6, §7.4, §9). Inputs are a peer's frames, timer expiry, execution and authoring answers, and signatures. Each input returns `Effects` that the caller executes in order. A `Persist` is made durable first. The caller then signs the single `sign` request and answers with `on_signed`. Only after that are the sends transmitted. The machine signs, stores and sends nothing itself. Every Prepare, Commit and timeout decision goes through `round_core`. `round_crypto` holds the scheme-dependent preimages, digests and aggregates: BLS for peers, and the stock simulator's forgeable scheme for replays only. `round_guard` holds the rules a signer's custody applies independently of the machine. A record may replace the durable one only if it keeps every reservation of the height. A request is signed only if the durable record reserves exactly its value and its preimage is canonical.

`conformance/round_machine` replays traces of stock Rust cores from the example `makoto_round_driver_traces` (Rust branch `round-core-traces`, a831850849). The scenarios are a view-1 and a view-3 decision, a lock carried across view changes, defective justifications, replayed old TCs, crashes inside a view change, and a happy path. The replay requires identical record bytes, signatures, consensus frames and recipients, safety state, tick timeouts, commits and leaders. It applies `round_guard` to every record and request, and to mutations of each, which must be refused. Run `makoto_round_driver_traces DIR 1 SEED`, then `python3 conformance/round_machine/compare.py --kamotsu "$KAMOTSU" --traces DIR [--traces DIR2 …] --self-test`.

[Apache License 2.0](LICENSE).

## Recovering a persisted initial Commit lock

`qc_wire::recover_initial_lock` accepts the current stock SafetyRecordEnvelope at Global height two and view zero. It checks the protocol identities, checksum, scheduled key and epoch, successful local Prepare signature, and the exact PrepareQC retained in the lock. This recovery path requires that seat in the PrepareQC and empty parent, proposal, timeout and high-TC entries. A lock containing the local seat either includes a set-A member or supplies the set-B vote that raises the recovered stage. The caller authenticates the active store, committed genesis tip, durable body and worker-owned execution before signing a Commit. The wire encoder and individual verifier allow direct comparison with the vote emitted by Rust on restart.
