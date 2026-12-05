# Sumeragi reducer traces

`traces/<scenario>.raw.gz` are recorded from the Rust core `crates/iroha_sumeragi` (feature
`sim`) at Iroha commit `89227f74182d469837296ccf2ff4a7c2b44abbef` by `recorder/`, a private
Cargo project that wraps the simulator's host and logs every `Core::new`/`Core::handle` input
and every returned action. Rebuild and re-record (outside this repository, with a by-path
dependency on that commit's `crates/iroha_sumeragi`):

```
cargo build --offline --locked
target/debug/sumeragi_recorder <out-dir> [scenario...]
```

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

- qc: `0` | `1 commit height view bh res signer_bitmap`
- tc: `0` | `1 height view k [signer hq_some hq]*k qc`
- header fields: `height view proposer parent parent_res payload len cw avail nskip skip* epoch`; header: `bh` + fields
- proposal: `height view bh [att_digest, E lines only] tc qc header`
- status: `height view qc(committed) qc(high) tc (0 | 1 hash) want_proposal (0 | 1 nonce) (0 | 1 echo_nonce echo_key)`
- manifest: `hash structure_valid header`
- message: `0` proposal, `1` vote `commit height view bh res signer`, `2` qc, `3` timeout `height view qc signer`,
  `4` tc, `5` status, `6` sync request, `7` sync response, `8` payload request `height bh`, `9` manifest,
  `10` application control, `11` chunk `height bh index`
- record: `height qc (0 | 1 view bh tc) sig (0 | 1 view bh res) sig (0 | 1 view qc) qc(lock) tc(high_tc)`

`S`: `now n member member_index retired genesis window nonce epoch first last`, local
parameters `t_base t_max start_cap decay_after rebroadcast keepalive build_timeout fetch_retry
sync_batch sync_retry sync_max_bytes max_observers`, chain parameters `block_time
payload_retry e_max a_max max_block_bytes`, tip `height bh res (0 | 1 header) qc`,
`nconfigs [height ready]*`, permutation (`n` seats), `nrecent [height nskip skip*]*`, record
state `0` absent | `1` record | `2` corrupt.

`E` kinds: `0` tick, `1` message `from message`, `2` payload built `req (0 | 1 hash len)`, `3` payload
ready `req`, `4` control witness built `req height view parent parent_res cw`, `5` application
control built, `6` executed `bh req (0 res admission_matches | 1 invalid | 2 failed | 3 cancelled)`,
`7` body `header`, `8` authored `req header`, `9` admission recovered `req some`, `10` signing
failed `kind height view`, `11` manifest rejected, `12` block applied `height bh header
config(0 continuation ready | 1 pending | 2 boundary)`, `13` publication recovery `height`,
`14` apply diverged `height`.

`A` codes: `0` persist `record`, `1` store `bh`, `2` send `to message`, `3` broadcast `nkeys keys
message`, `4` build control witness `req height view parent parent_res`, `5` drive application
control `height parent parent_res`, `6` receive application control, `7` build payload `req height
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
