# Sumeragi reducer traces

`traces/<scenario>.raw.gz` are recorded from the Rust core `crates/iroha_sumeragi` (feature
`sim`) at Iroha commit `89227f74182d469837296ccf2ff4a7c2b44abbef` by `recorder/`, a private
Cargo project that wraps the simulator's host and logs every `Core::new`/`Core::handle` input
and every returned action. Rebuild and re-record (outside this repository, with a by-path
dependency on that commit's `crates/iroha_sumeragi`):

```
cargo build --offline     # or recorder/link.sh with rustc against an existing release build
target/debug/sumeragi_recorder <out-dir> [scenario...]
```

`Cargo.lock` predates the recorder's direct `norito` and `iroha_allocation` dependencies (sync
entry charges; the bench mode's budgets); the traces of this revision were linked with
`recorder/link.sh`.

`sumeragi_recorder --bench <scenario> <passes>` runs one scenario in the simulator, then replays
the captured replicas' start inputs and events `passes` times through fresh cores with a no-op
signature provider (the simulator's hash, every signature accepted, zero signatures) and prints
`cpu_ns elapsed_ns actions_per_pass recorded_actions`; only the replay passes are timed.
`bench.py reducer` alternates it with the Makoto replay of the same trace (`bench/`), and
`bench.py bls` alternates the formation reference with the Makoto formation driver.

| Scenario | Seed | n | Run (ms) | Conditions |
|---|---|---|---|---|
| normal-4, normal-7, normal-31 | 1, 2, 3 | 4, 7, 31 | 5000, 5000, 3500 | no faults |
| silent-leader-4, silent-leader-7 | 4, 5 | 4, 7 | 9000 | leader of height 1 view 0 crashed at 0 ms |
| lossy-4 | 6 | 4 | 8000 | 8% loss, 10% reorder (+150 ms), 2% duplicates, delay up to 120 ms, healed at 6000 ms |
| lossy-7 | 7 | 7 | 8000 | 5% loss, 3% tail loss, 5% reorder, healed at 6000 ms |
| restart-4 | 8 | 4 | 9000 | leader of height 3 crashed at 2500 ms, restarted at 4000 ms (record height = tip: R3) |
| restart-resume-4 | 14 | 4 | 9000 | the next replica after that leader crashed at 3180 ms after its Prepare, restarted at 4000 ms (record height = tip + 1: R4) |
| locked-4, locked-7 | 9, 10 | 4, 7 | 14000 | every Commit vote dropped from 1500 to 8000 ms: locks, timeouts carrying PrepareQCs, TC-justified re-proposals, locks raised to higher views, growing view timeouts |
| slow-clock-4, slow-clock-7 | 11, 12 | 4, 7 | 9000 | silent first leader; the next replica's clock runs 25% slow, so it joins the view change from f + 1 timeouts |
| sparse-4, idle-4 | 15, 16 | 4 | 9000, 6000 | transactions every 1.5–3 s (empty builds, `PayloadReady`); no workload |
| churn-4 | 17 | 4 | 12000 | crash churn (15% per point) right after proposal, vote and timeout records and after durability; restarts sync from peers |
| iokill-4-M-K | 50 | 4 | 8000 | machine M dies right after its K-th write became durable (0-21, 1-2, 2-14: admission recovery of a recorded proposal) |
| signing-failed-4, publication-4 | 18, 19 | 4 | 4000, 7000 | a scripted `SigningFailed` and `PublicationRecoveryRequired` delivered to one replica's driver queue |
| divergent-4 | 20 | 4 | 12000 | a nondeterministic executor at machine 2 while Commit votes are lost (F21): mismatch, `ApplyDiverged`, halt, serve-only |
| corrupt-record-4, delete-record-4 | 21, 22 | 4 | 7000, 9000 | machine 1's record corrupted (R1) or deleted (R2) while it is down |
| truncate-1-4, truncate-3-4 | 23, 25 | 4 | 9000 | machine 2's block store loses its last 1 or 3 blocks while it is down (R5/R6, then sync) |
| reject-4, exec-fail-4, abort-4 | 26, 27, 28 | 4 | 10000, 8000, 16000 | executors reject transaction payloads for 3 s (Invalid); 30% of executions fail (Failed); slow transaction blocks with aborted discarded work (Cancelled) |
| equivocate-4, equivocate-7, invalid-4 | 33, 36, 37 | 4, 7, 4 | 8000 | machine 1 is Byzantine: twin proposals (F5) or proposals with signed defects |
| locked-lossy-4, locked-lossy-7 | 44, 47 | 4, 7 | 14000 | Commit votes lost 1.5–8 s while Prepare votes are reordered and delayed: replicas lock PrepareQCs of one view with different signer sets |
| byz-*-4, byz-*-7 | 60 + name length | 4, 7 | 9000 | machine 1 runs one simulator strategy: over-aggregate, short-qcs, tc-min-hq, replay-old-pqc, flood, forge-commit-qc, forge-votes, cpu-flood, stale-parent, race-proposals, rewrite-result, withhold-votes, hidden-pqc, forge-bodies, tamper-relay (payload chunks that fail reconstruction: `ManifestRejected`), forge-sync |
| control-4 | 70 | 4 | 6000 | the recorder's driver answers every `DriveApplicationControl` with `ApplicationControlBuilt` (a zeroed parent result at heights 1 mod 4, empty bytes at 2 mod 4); 10% reorder, 5% duplicates |
| delete-record-down-4 | 71 | 4 | 9000 | machine 3 down from 1000 ms; machine 1's record deleted while down (R2): only 2f echoes can arrive |
| byz-forge-echoes-4 | 72 | 4 | 9000 | machine 1 runs ForgeEchoes (F24) while machine 2 restarts without its record (R2) |
| split-pqc-7 | 73 | 7 | 12000 | the proxy tail of height 1 view 0 down from 0 ms, Commit votes lost until 6000 ms, 40% reorder: stage-2 PrepareQCs with different signer sets |
| forged-tc-4 | 74 | 4 | 9000 | silent first leader; every TC without a PrepareQC that reaches machine 0 (bare or in a `Status`) has a flipped aggregate-signature byte, and no timeout vote reaches machine 0 |
| byz-forge-echoes-down-4 | 75 | 4 | 9000 | as byz-forge-echoes-4 with machine 3 down from 1000 ms: genuine echoes alone never reach 2f + 1 |
| slow-apply-4, slow-apply-7 | 76, 79 | 4, 7 | 9000 | the leader of height 2 view 0 applies every block `a_max` (1000 ms) after its block-store write: it waits for the next configuration (`awaiting`) while the others go on |
| tamper-payloads-4 | 80 | 4 | 9000 | 15% of proposal payloads stripped and 15% corrupted in flight until 6000 ms |

Liveness and progress oracles are off (`Checks { liveness: false, progress: 0 }`); every run
ends `run ok`.

## Lines

The first line is `# scenario <name> n <n> run ok`. Each replica's lines follow `R <replica>`:

- `S <words>` — `Core::new` input; `C` — crash (the next `S` restarts the replica);
- `E <now> <kind> <words>` — one `Core::handle` event;
- `A <code> <words>` — the actions returned by the preceding `S` or `E`, in order;
- `W <ms>` — `next_wakeup()` after it.

Hashes are written `h<64 hex>`; `compare.py` maps them to order-preserving integers per
scenario (the zero hash is `0`), so the reducer's hash-ordered iteration matches Rust's
`BTreeMap` order. Keys are committee seats (`999` for a key outside the committee). The
Rust core computes hashes; the reducer receives every block, payload and control-witness
identity as input.

## Words

Format v2: words marked `[ok]` are signature verdicts written only in `E` lines (`1` valid,
`0` invalid). The recorder computes each with the simulator's crypto and the same `Verifier`
call the core makes, under the recorded instance, epoch and committee: a qc's `verify_qc`, a
tc's `verify_tc_with_verified_high_qc`, a vote's `verify_vote`, a timeout's
`verify_timeout_signature`, and an echo's epoch equality plus its signature over
`echo_preimage(nonce, height)`. A proposal's `sig_seat` is the committee seat whose key
verifies `verify_proposal_signature` (`999` if none). The reducer receives signature validity
as input, as it receives hashes; in actions, certificates the core builds carry no verdict.

- qc: `0` | `1 commit height view bh res signer_bitmap [ok]`
- tc: `0` | `1 height view k [signer hq_some hq]*k qc [ok]`
- header fields: `height view proposer parent parent_res payload len cw avail nskip skip* epoch`; header: `bh` + fields
- proposal: `height view bh [att_digest] tc qc header [sig_seat]` (both bracketed words only in `E` lines)
- status: `height view qc(committed) qc(high) tc (0 | 1 hash) want_proposal (0 | 1 nonce) (0 | 1 echo_nonce echo_key [ok])`
- manifest: `hash structure_valid header`
- message: `0` proposal, `1` vote `commit height view bh res signer [ok]`, `2` qc, `3` timeout `height view qc signer [ok]`,
  `4` tc, `5` status, `6` sync request, `7` sync response, `8` payload request `height bh`, `9` manifest,
  `10` application control `height parent parent_res len bytes`, `11` chunk `height bh index`; a sync request is `6 from_height max_count max_bytes`, a
  sync response `7 count [manifest qc charge]*count`, where `charge` is the entry's buffer charge as Rust's
  private `entry_bytes` computes it (its canonical Norito length plus the fixed native and donor allowances)
- record: `height qc (0 | 1 view bh tc) sig (0 | 1 view bh res) sig (0 | 1 view qc) qc(lock) tc(high_tc)`

`S`: `now n member member_index retired genesis window nonce epoch first last`, local
parameters `t_base t_max start_cap decay_after rebroadcast keepalive build_timeout fetch_retry
sync_batch sync_retry sync_max_bytes max_observers`, chain parameters `block_time
payload_retry e_max a_max max_block_bytes`, tip `height bh res (0 | 1 header) qc`,
`nconfigs [height ready]*`, permutation (`n` seats), `nrecent [height nskip skip*]*`, record
state `0` absent | `1` record | `2` corrupt.

`E` kinds: `0` tick, `1` message `from message`, `2` payload built `req (0 | 1 hash len)`, `3` payload
ready `req`, `4` control witness built `req height view parent parent_res cw`, `5` application
control built `height parent parent_res len bytes`, `6` executed `bh req (0 res admission_matches | 1 invalid | 2 failed | 3 cancelled)`,
`7` body `header`, `8` authored `req header`, `9` admission recovered `req some`, `10` signing
failed `kind height view`, `11` manifest rejected, `12` block applied `height bh header
config(0 continuation ready | 1 pending | 2 boundary)`, `13` publication recovery `height`,
`14` apply diverged `height`.

`A` codes: `0` persist `record`, `1` store `bh`, `2` send `to message`, `3` broadcast `nkeys keys
message`, `4` build control witness `req height view parent parent_res`, `5` drive application
control `height parent parent_res`, `6` receive application control `from height parent parent_res
len bytes`, `7` build payload `req height
view max_bytes budget`, `8` author `req header_fields payload`, `9` recover admission `req bh`, `10`
acquire `height bh manifest`, `11` receive chunk `from height bh index`, `12` disseminate `nkeys
keys bh`, `13` execute `bh req certified`, `14` discard `height n keep*`, `15` commit `bh qc`, `16`
fetch `height bh npeers peers`, `17` serve payload `to height bh`, `18` serve blocks, `19`
rejected `height view bh`, `20` evidence `kind`, `21` local fault `sub ...`, `22` halt `code
height`. The reducer adds `99 reason detail` for an input or path outside its scope or a
violated persist-before-send check; Rust never emits it, so it always fails the comparison.

## Replay protocol

`src/main.mkt` reads little-endian `u64` records `[kind, len, word*len]` (kind `1` = `S`, `2` =
`E`) and prints, per record, `A <code> <words>` lines, `X` when the reducer refused the input,
and `W <next wakeup>`.
