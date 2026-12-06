//! Forms PrepareQCs, CommitQCs and TimeoutCerts from real BLS votes with the Rust core's own
//! `iroha_sumeragi::crypto::{form_qc, form_tc}` and Iroha's production consensus aggregation
//! (`iroha_crypto::bls::consensus::aggregate`, which the node's `BlsCrypto::aggregate` calls).
//! Writes the votes as the Makoto formation driver's input records (`corpus.bin`) and Rust's
//! canonical certificate frames (`expected.txt`). `--bench <rounds>` times the same work
//! (verify every arriving vote, form, verify the formed certificate) and prints medians.
//! A second set (`flood.bin`, `flood-expected.txt`) crowds each certificate's valid votes with
//! arrivals that verification refuses; each of its expected lines ends with the number of
//! arrivals Rust counted.
//!
//! A third set (`interleaved.bin`, `interleaved-expected.txt`) streams the votes of several pools
//! of one height (Prepare and Commit, two views, competing values) in one interleaved arrival
//! order, with refused, repeated and equivocating votes, through a model of the core's intake:
//! `machine/votes.rs` `on_vote` step 3 (a seat whose pooled vote signs the same value is dropped
//! unverified; a vote that fails `consensus::verify` is dropped; a valid vote of a seat pooled with
//! another value is equivocation evidence and is not pooled), `pool_insert`'s insertion and
//! `try_form_qc` (the first q matching votes in signer order, `form_qc`, at most one certificate
//! per pool), and a formed CommitQC ends the height (`commit_height`), so the stream's later
//! arrivals are not examined. Each expected line is `F <arrival> <pool> <frame bytes>` for a
//! formed certificate, `E <arrival> <pool> <seat> <pooled value> <new value>` for each
//! equivocation passed to `Core::report` (before its deduplication and caps), then
//! `P <pool> <pooled seats as bits>` for every pool and `.`. `--bench-intake <rounds>` times that
//! intake over the QC cases of the first two sets and the interleaved set.
use iroha_crypto::{
    Algorithm, BlsNormalPopVerifiedKey, KeyPair, bls::consensus, bls_normal_pop_prove,
};
use iroha_sumeragi::{
    crypto::{AggregationError, Crypto, form_qc, form_tc},
    message::{Qc, TimeoutVote, Vote, VoteKind},
    types::{AggregateSignature, EpochId, Hash32, PublicKey, Signature},
};
use std::{env, fs, io::Write as _, path::Path, time::Instant};

/// The production aggregation behind a `Crypto`; formation calls nothing else.
struct Bls;

impl Crypto for Bls {
    fn hash_chunks(&self, _chunks: &[&[u8]]) -> Hash32 {
        unreachable!("formation does not hash")
    }
    fn verify(&self, _pk: &PublicKey, _msg: &[u8], _sig: &Signature) -> bool {
        unreachable!("formation does not verify")
    }
    fn aggregate(&self, sigs: &[Signature]) -> Result<AggregateSignature, AggregationError> {
        consensus::aggregate(sigs.iter().map(|sig| &sig.0))
            .map(AggregateSignature)
            .map_err(|_| AggregationError::Refused)
    }
    fn verify_aggregate(&self, _: &[&PublicKey], _: &[u8], _: &AggregateSignature) -> bool {
        unreachable!("formation does not verify")
    }
    fn verify_aggregate_multi(
        &self,
        _: &[(Vec<&PublicKey>, Vec<u8>)],
        _: &AggregateSignature,
    ) -> bool {
        unreachable!("formation does not verify")
    }
}

struct Committee {
    pairs: Vec<KeyPair>,
    keys: Vec<[u8; 48]>,
    admitted: Vec<BlsNormalPopVerifiedKey>,
}

fn committee(n: usize) -> Committee {
    let mut pairs = (0..n)
        .map(|i| KeyPair::from_seed(vec![0x73, n as u8, i as u8], Algorithm::BlsNormal))
        .collect::<Vec<_>>();
    pairs.sort_by(|a, b| a.public_key().to_bytes().1.cmp(b.public_key().to_bytes().1));
    let keys = pairs
        .iter()
        .map(|p| <[u8; 48]>::try_from(p.public_key().to_bytes().1).unwrap())
        .collect();
    let admitted = pairs
        .iter()
        .map(|p| {
            let pop = bls_normal_pop_prove(p.private_key()).unwrap();
            BlsNormalPopVerifiedKey::new(p.public_key(), &pop).unwrap()
        })
        .collect();
    Committee {
        pairs,
        keys,
        admitted,
    }
}

const INSTANCE: Hash32 = Hash32([0x11; 32]);
const EPOCH: EpochId = EpochId {
    epoch: 5,
    context: Hash32([0x22; 32]),
};
const HEIGHT: u64 = 9;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = (self.next() % (i as u64 + 1)) as usize;
            items.swap(i, j);
        }
    }
}

fn digest_of(preimage: &[u8]) -> consensus::ConsensusDigest {
    consensus::ConsensusDigest::from_preimage(preimage).expect("allowlisted preimage")
}

fn vote(c: &Committee, kind: VoteKind, view: u64, bh: u8, res: u8, signer: usize) -> Vote {
    let mut v = Vote {
        kind,
        instance: INSTANCE,
        epoch: EPOCH,
        height: HEIGHT,
        view,
        block_hash: Hash32([bh; 32]),
        result: Hash32([res; 32]),
        signer: signer as u32,
        sig: Signature([0; 96]),
    };
    v.sig = Signature(consensus::sign_preimage(c.pairs[signer].private_key(), &v.preimage()).unwrap());
    v
}

fn timeout(c: &Committee, view: u64, high: Option<Qc>, signer: usize) -> TimeoutVote {
    let mut t = TimeoutVote {
        instance: INSTANCE,
        epoch: EPOCH,
        height: HEIGHT,
        view,
        high_pqc: high,
        signer: signer as u32,
        sig: Signature([0; 96]),
    };
    t.sig = Signature(consensus::sign_preimage(c.pairs[signer].private_key(), &t.preimage()).unwrap());
    t
}

/// A wrong but well-formed signature (another signer's) or a flipped byte.
fn corrupt(sig: &mut Signature, other: &Signature, how: u64) {
    if how % 2 == 0 {
        *sig = *other;
    } else {
        sig.0[95] ^= 1;
    }
}

enum Case {
    Qc {
        n: usize,
        arrivals: Vec<Vote>,
    },
    Tc {
        n: usize,
        view: u64,
        arrivals: Vec<TimeoutVote>,
    },
}

fn words(bytes: &[u8]) -> Vec<u64> {
    bytes
        .chunks(8)
        .map(|chunk| {
            let mut w = [0u8; 8];
            w[..chunk.len()].copy_from_slice(chunk);
            u64::from_le_bytes(w)
        })
        .collect()
}

fn header(out: &mut Vec<u64>, case: u64, c: &Committee, view: u64) {
    out.push(case);
    out.push(c.keys.len() as u64);
    out.push(EPOCH.epoch);
    out.push(HEIGHT);
    out.push(view);
    out.extend(words(&INSTANCE.0));
    out.extend(words(&EPOCH.context.0));
    for key in &c.keys {
        out.extend(words(key));
    }
}

fn qc_words(out: &mut Vec<u64>, qc: &Qc) {
    out.push(u64::from(qc.kind == VoteKind::Commit));
    out.push(qc.view);
    out.extend(words(&qc.block_hash.0));
    out.extend(words(&qc.result.0));
    let bitmap = qc.signers.as_bytes();
    out.push(bitmap.len() as u64);
    let mut b = [0u8; 8];
    b[..bitmap.len()].copy_from_slice(bitmap);
    out.push(u64::from_le_bytes(b));
    out.extend(words(&qc.agg_sig.0));
}

fn encode(case: &Case, committees: &[(usize, Committee)]) -> Vec<u64> {
    let c = |n: usize| &committees.iter().find(|(m, _)| *m == n).unwrap().1;
    let mut out = Vec::new();
    match case {
        Case::Qc { n, arrivals } => {
            header(&mut out, 1, c(*n), arrivals[0].view);
            out.push(u64::from(arrivals[0].kind == VoteKind::Commit));
            out.extend(words(&arrivals[0].block_hash.0));
            out.extend(words(&arrivals[0].result.0));
            out.push(arrivals.len() as u64);
            for v in arrivals {
                out.push(u64::from(v.signer));
                out.extend(words(&v.sig.0));
            }
        }
        Case::Tc { n, view, arrivals } => {
            header(&mut out, 2, c(*n), *view);
            out.push(arrivals.len() as u64);
            for t in arrivals {
                out.push(u64::from(t.signer));
                out.extend(words(&t.sig.0));
                match &t.high_pqc {
                    Some(qc) => {
                        out.push(1);
                        qc_words(&mut out, qc);
                    }
                    None => out.push(0),
                }
            }
        }
    }
    out
}

/// The core's intake (verify each vote under its signer's key) then formation from the first
/// q valid votes, as `try_form_qc` does when the pool reaches q.
fn rust_qc(c: &Committee, n: usize, arrivals: &[Vote]) -> Option<Qc> {
    let q = n - (n - 1) / 3;
    let valid: Vec<&Vote> = arrivals
        .iter()
        .filter(|v| {
            consensus::verify(&c.admitted[v.signer as usize], &digest_of(&v.preimage()), &v.sig.0)
        })
        .take(q)
        .collect();
    (valid.len() == q).then(|| form_qc(&Bls, n, &valid).expect("formation"))
}

/// Intake then `form_tc` over every valid timeout (it picks the q highest `hq`).
fn rust_tc(c: &Committee, n: usize, arrivals: &[TimeoutVote]) -> Option<iroha_sumeragi::message::TimeoutCert> {
    let q = n - (n - 1) / 3;
    let valid: Vec<&TimeoutVote> = arrivals
        .iter()
        .filter(|t| {
            consensus::verify(&c.admitted[t.signer as usize], &digest_of(&t.preimage()), &t.sig.0)
        })
        .collect();
    (valid.len() >= q).then(|| form_tc(&Bls, n, &valid).expect("formation"))
}

fn verify_qc(c: &Committee, qc: &Qc) -> bool {
    let keys: Vec<&BlsNormalPopVerifiedKey> = (0..c.keys.len())
        .filter(|i| qc.signers.as_bytes()[i / 8] & (1 << (i % 8)) != 0)
        .map(|i| &c.admitted[i])
        .collect();
    consensus::verify_fast_aggregate(&keys, &digest_of(&qc.preimage()), &qc.agg_sig.0)
}

fn verify_tc(c: &Committee, tc: &iroha_sumeragi::message::TimeoutCert) -> bool {
    let mut groups: Vec<(Vec<&BlsNormalPopVerifiedKey>, consensus::ConsensusDigest)> = Vec::new();
    for entry in &tc.entries {
        let t = TimeoutVote {
            instance: tc.instance,
            epoch: tc.epoch,
            height: tc.height,
            view: tc.view,
            high_pqc: entry.hq.map(|hq| Qc {
                view: hq,
                ..tc.high_pqc.clone().unwrap()
            }),
            signer: entry.signer,
            sig: Signature([0; 96]),
        };
        let d = digest_of(&t.preimage());
        match groups.iter_mut().find(|(_, g)| *g == d) {
            Some((keys, _)) => keys.push(&c.admitted[entry.signer as usize]),
            None => groups.push((vec![&c.admitted[entry.signer as usize]], d)),
        }
    }
    let high = tc.high_pqc.as_ref().is_none_or(|qc| verify_qc(c, qc));
    high && consensus::verify_aggregate_multi_iter(
        groups.iter().map(|(keys, d)| (keys.iter().copied(), *d)),
        &tc.agg_sig.0,
    )
}

fn cases(committees: &[(usize, Committee)]) -> Vec<Case> {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut out = Vec::new();
    for (n, c) in committees {
        let n = *n;
        for round in 0..4u64 {
            let kind = if round % 2 == 0 { VoteKind::Prepare } else { VoteKind::Commit };
            let view = 3 + round;
            let mut arrivals: Vec<Vote> = (0..n).map(|i| vote(c, kind, view, 0x30 + round as u8, 0x40, i)).collect();
            rng.shuffle(&mut arrivals);
            if round >= 2 {
                // Corrupt one early arrival (another vote's signature or a flipped byte).
                let other = arrivals[1].sig;
                corrupt(&mut arrivals[0].sig, &other, round);
            }
            out.push(Case::Qc { n, arrivals });
        }
        // PrepareQCs of views 1 and 2 for timeouts to carry.
        let pqc = |view: u64, rng: &mut Rng| {
            let mut votes: Vec<Vote> = (0..n).map(|i| vote(c, VoteKind::Prepare, view, 0x50 + view as u8, 0x60, i)).collect();
            rng.shuffle(&mut votes);
            rust_qc(c, n, &votes).unwrap()
        };
        let p1 = pqc(1, &mut rng);
        let p2 = pqc(2, &mut rng);
        for round in 0..4u64 {
            let view = 4;
            let mut arrivals: Vec<TimeoutVote> = (0..n)
                .map(|i| {
                    let high = match (round, rng.next() % 3) {
                        (0, _) => None,
                        (_, 0) => None,
                        (_, 1) => Some(p1.clone()),
                        _ => Some(p2.clone()),
                    };
                    timeout(c, view, high, i)
                })
                .collect();
            rng.shuffle(&mut arrivals);
            if round == 3 {
                let other = arrivals[1].sig;
                corrupt(&mut arrivals[0].sig, &other, 1);
            }
            out.push(Case::Tc { n, view, arrivals });
        }
    }
    out
}

/// The valid arrivals with 32 refused ones: 16 before any valid vote and 16 after the first
/// `before` valid votes, so more arrivals are decided ahead of the votes that complete the
/// certificate than one intake batch of the Makoto library holds (32). A refused arrival is
/// the vote of a seat that has no counted vote yet, carrying the next such seat's signature
/// (well formed; around the whole rotation the signatures sum to the valid ones' sum) or,
/// every fifth time, its own signature with a flipped byte.
fn crowd<T: Clone>(valid: &[T], before: usize, sig: fn(&mut T) -> &mut Signature) -> Vec<T> {
    let refused = |k: usize, among: &[T]| {
        let mut next = among[(k + 1) % among.len()].clone();
        let other = *sig(&mut next);
        let mut arrival = among[k % among.len()].clone();
        corrupt(sig(&mut arrival), &other, u64::from(k % 5 == 4));
        arrival
    };
    let mut arrivals: Vec<T> = (0..16).map(|k| refused(k, valid)).collect();
    arrivals.extend_from_slice(&valid[..before]);
    arrivals.extend((0..16).map(|k| refused(k, &valid[before..])));
    arrivals.extend_from_slice(&valid[before..]);
    arrivals
}

fn flood_cases(committees: &[(usize, Committee)]) -> Vec<Case> {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut out = Vec::new();
    for (n, c) in committees {
        let n = *n;
        let q = n - (n - 1) / 3;
        for round in 0..2u64 {
            let kind = if round == 0 { VoteKind::Prepare } else { VoteKind::Commit };
            let mut valid: Vec<Vote> = (0..n).map(|i| vote(c, kind, 7 + round, 0x70 + round as u8, 0x41, i)).collect();
            rng.shuffle(&mut valid);
            out.push(Case::Qc { n, arrivals: crowd(&valid, q - 1, |v| &mut v.sig) });
        }
        let mut votes: Vec<Vote> = (0..n).map(|i| vote(c, VoteKind::Prepare, 2, 0x52, 0x60, i)).collect();
        rng.shuffle(&mut votes);
        let carried = rust_qc(c, n, &votes).unwrap();
        for round in 0..2u64 {
            let view = 6;
            let mut valid: Vec<TimeoutVote> = (0..n)
                .map(|i| {
                    let high = (round == 1 && rng.next() % 2 == 0).then(|| carried.clone());
                    timeout(c, view, high, i)
                })
                .collect();
            rng.shuffle(&mut valid);
            out.push(Case::Tc { n, view, arrivals: crowd(&valid, n / 2, |t| &mut t.sig) });
        }
    }
    out
}

/// The arrivals Rust's intake counts: the valid ones, for a QC up to the quorum.
fn counted(c: &Committee, n: usize, case: &Case) -> usize {
    let q = n - (n - 1) / 3;
    match case {
        Case::Qc { arrivals, .. } => arrivals
            .iter()
            .filter(|v| consensus::verify(&c.admitted[v.signer as usize], &digest_of(&v.preimage()), &v.sig.0))
            .take(q)
            .count(),
        Case::Tc { arrivals, .. } => arrivals
            .iter()
            .filter(|t| consensus::verify(&c.admitted[t.signer as usize], &digest_of(&t.preimage()), &t.sig.0))
            .count(),
    }
}

/// Write the cases as driver records and Rust's frames; with `counts`, each expected line
/// ends with `| <arrivals counted>`.
fn write_set(dir: &Path, records: &str, frames: &str, all: &[Case], committees: &[(usize, Committee)], counts: bool) {
    let c = |n: usize| &committees.iter().find(|(m, _)| *m == n).unwrap().1;
    let mut corpus = Vec::new();
    let mut expected = String::new();
    for case in all {
        let w = encode(case, committees);
        corpus.extend_from_slice(&3u64.to_le_bytes());
        corpus.extend_from_slice(&(w.len() as u64).to_le_bytes());
        for x in &w {
            corpus.extend_from_slice(&x.to_le_bytes());
        }
        let (n, frame) = match case {
            Case::Qc { n, arrivals } => {
                let qc = rust_qc(c(*n), *n, arrivals).unwrap();
                assert!(verify_qc(c(*n), &qc));
                (*n, norito::encode_canonical(&qc).unwrap())
            }
            Case::Tc { n, arrivals, .. } => {
                let tc = rust_tc(c(*n), *n, arrivals).unwrap();
                assert!(verify_tc(c(*n), &tc));
                (*n, norito::encode_canonical(&tc).unwrap())
            }
        };
        let tag = if matches!(case, Case::Qc { .. }) { "QC" } else { "TC" };
        let text: Vec<String> = frame.iter().map(u8::to_string).collect();
        expected.push_str(&format!("{tag} {}", text.join(" ")));
        if counts {
            expected.push_str(&format!(" | {}", counted(c(n), n, case)));
        }
        expected.push('\n');
    }
    fs::write(dir.join(records), corpus).unwrap();
    fs::write(dir.join(frames), expected).unwrap();
}

/// One interleaved case: pools `(kind, view)`, signed values `(block hash, result)`, and arrivals
/// `(pool, value, seat, signature)`.
struct Stream {
    n: usize,
    pools: Vec<(VoteKind, u64)>,
    values: Vec<(Hash32, Hash32)>,
    arrivals: Vec<(usize, usize, usize, Signature)>,
}

fn stream_vote(s: &Stream, a: &(usize, usize, usize, Signature)) -> Vote {
    let (kind, view) = s.pools[a.0];
    let (bh, res) = s.values[a.1];
    Vote {
        kind,
        instance: INSTANCE,
        epoch: EPOCH,
        height: HEIGHT,
        view,
        block_hash: bh,
        result: res,
        signer: a.2 as u32,
        sig: a.3,
    }
}

/// The core's intake (see the module documentation) over one stream: the events in arrival order
/// and every pool's pooled seats. Without `describe` (timing) an event is only its letter, so no
/// frame is rendered as text.
fn intake_model(c: &Committee, s: &Stream, describe: bool) -> (Vec<String>, Vec<u64>) {
    let n = s.n;
    let q = n - (n - 1) / 3;
    let mut slots: Vec<Vec<Option<(usize, Vote)>>> = vec![vec![None; n]; s.pools.len()];
    let mut formed = vec![false; s.pools.len()];
    let mut events = Vec::new();
    for (k, a) in s.arrivals.iter().enumerate() {
        let (pool, value, seat) = (a.0, a.1, a.2);
        if seat >= n {
            continue;
        }
        let held = slots[pool][seat].as_ref().map(|(v, _)| *v);
        if held == Some(value) {
            continue;
        }
        let x = stream_vote(s, a);
        if !consensus::verify(&c.admitted[seat], &digest_of(&x.preimage()), &x.sig.0) {
            continue;
        }
        if let Some(old) = held {
            events.push(if describe { format!("E {k} {pool} {seat} {old} {value}") } else { "E".to_string() });
            continue;
        }
        slots[pool][seat] = Some((value, x));
        if formed[pool] {
            continue;
        }
        let mut matching: Vec<&Vote> = slots[pool].iter().flatten().filter(|(v, _)| *v == value).map(|(_, x)| x).collect();
        if matching.len() >= q {
            matching.truncate(q);
            let qc = form_qc(&Bls, n, &matching).expect("formation");
            let frame = norito::encode_canonical(&qc).unwrap();
            if describe {
                let text: Vec<String> = frame.iter().map(u8::to_string).collect();
                events.push(format!("F {k} {pool} {}", text.join(" ")));
            } else {
                assert!(!frame.is_empty());
                events.push("F".to_string());
            }
            formed[pool] = true;
            if s.pools[pool].0 == VoteKind::Commit {
                break;
            }
        }
    }
    let pooled = slots
        .iter()
        .map(|seats| seats.iter().enumerate().filter(|(_, x)| x.is_some()).map(|(i, _)| 1u64 << i).sum())
        .collect();
    (events, pooled)
}

/// Streams for each committee: Prepare votes of view 5 for two competing values, Commit votes of
/// view 5, and Prepare votes of view 6 that stay one short of a quorum, shuffled together with
/// refused arrivals (another seat's signature, a flipped byte), repeats of pooled votes, a repeat
/// carrying a damaged signature, equivocations (a seat's vote for the other value, valid and
/// refused), a vote whose earlier copy was refused, and a seat outside the committee.
fn streams(committees: &[(usize, Committee)]) -> Vec<(usize, Stream)> {
    let mut rng = Rng(0x5851_f42d_4c95_7f2d);
    let mut out = Vec::new();
    for (n, c) in committees {
        let n = *n;
        let q = n - (n - 1) / 3;
        let f = (n - 1) / 3;
        for round in 0..3u64 {
            let pools = vec![(VoteKind::Prepare, 5), (VoteKind::Commit, 5), (VoteKind::Prepare, 6)];
            let values = vec![
                (Hash32([0x81 + round as u8; 32]), Hash32([0x91; 32])),
                (Hash32([0x82 + round as u8; 32]), Hash32([0x92; 32])),
                (Hash32([0x83; 32]), Hash32([0x93; 32])),
            ];
            let sign = |pool: usize, value: usize, seat: usize| -> Signature {
                let s = Stream { n, pools: pools.clone(), values: values.clone(), arrivals: Vec::new() };
                let mut v = stream_vote(&s, &(pool, value, seat, Signature([0; 96])));
                v.sig = Signature(consensus::sign_preimage(c.pairs[seat].private_key(), &v.preimage()).unwrap());
                v.sig
            };
            let mut arrivals: Vec<(usize, usize, usize, Signature)> = Vec::new();
            // Pool 0: the last f / 2 seats vote value 1, the others value 0; up to f seats also
            // send the other value.
            for seat in 0..n {
                let value = usize::from(seat >= n - f / 2);
                arrivals.push((0, value, seat, sign(0, value, seat)));
                if seat % 3 == round as usize % 3 && seat < f.max(1) + round as usize {
                    arrivals.push((0, 1 - value, seat, sign(0, 1 - value, seat)));
                }
            }
            // Pool 1: every seat's Commit vote for value 0.
            for seat in 0..n {
                arrivals.push((1, 0, seat, sign(1, 0, seat)));
            }
            // Pool 2: q - 1 valid votes for value 2.
            for seat in 0..q - 1 {
                arrivals.push((2, 2, seat, sign(2, 2, seat)));
            }
            let valid = arrivals.clone();
            // Refused arrivals: another seat's signature, a flipped byte.
            for k in 0..n / 2 + 2 {
                let a = valid[(k * 7 + round as usize) % valid.len()];
                let b = valid[(k * 7 + round as usize + 1) % valid.len()];
                let mut bad = a;
                if k % 2 == 0 {
                    bad.3 = b.3;
                } else {
                    bad.3 .0[95] ^= 1;
                }
                if bad.3 != a.3 {
                    arrivals.push(bad);
                }
            }
            // Repeats of valid votes, one with a damaged signature (dropped unverified once pooled).
            for k in 0..3 {
                arrivals.push(valid[(k * 5 + 2) % valid.len()]);
            }
            let mut damaged = valid[1];
            damaged.3 .0[40] ^= 4;
            arrivals.push(damaged);
            // A seat outside the committee.
            arrivals.push((1, 0, n, valid[0].3));
            // The Commit votes arrive in the last third (rounds 0 and 1) or the second half (round
            // 2), so the Prepare pools are mostly decided before the CommitQC ends the height, and
            // in some streams it still cuts them short.
            let (mut commits, mut rest): (Vec<_>, Vec<_>) = arrivals.into_iter().partition(|a| a.0 == 1 && a.2 < n);
            rng.shuffle(&mut rest);
            let cut = if round < 2 { 2 * rest.len() / 3 } else { rest.len() / 2 };
            let mut late = rest.split_off(cut);
            late.append(&mut commits);
            rng.shuffle(&mut late);
            rest.append(&mut late);
            let arrivals = rest;
            out.push((n, Stream { n, pools, values, arrivals }));
        }
    }
    out
}

fn stream_words(s: &Stream, c: &Committee) -> Vec<u64> {
    let mut out = Vec::new();
    header(&mut out, 4, c, 0);
    out.push(s.pools.len() as u64);
    for (kind, view) in &s.pools {
        out.push(u64::from(*kind == VoteKind::Commit));
        out.push(*view);
    }
    out.push(s.values.len() as u64);
    for (bh, res) in &s.values {
        out.extend(words(&bh.0));
        out.extend(words(&res.0));
    }
    out.push(s.arrivals.len() as u64);
    for (pool, value, seat, sig) in &s.arrivals {
        out.push(*pool as u64);
        out.push(*value as u64);
        out.push(*seat as u64);
        out.extend(words(&sig.0));
    }
    out
}

fn write_streams(dir: &Path, all: &[(usize, Stream)], committees: &[(usize, Committee)]) {
    let c = |n: usize| &committees.iter().find(|(m, _)| *m == n).unwrap().1;
    let mut corpus = Vec::new();
    let mut expected = String::new();
    for (n, s) in all {
        let w = stream_words(s, c(*n));
        corpus.extend_from_slice(&3u64.to_le_bytes());
        corpus.extend_from_slice(&(w.len() as u64).to_le_bytes());
        for x in &w {
            corpus.extend_from_slice(&x.to_le_bytes());
        }
        let (events, pooled) = intake_model(c(*n), s, true);
        for e in events {
            expected.push_str(&e);
            expected.push('\n');
        }
        for (pool, bits) in pooled.iter().enumerate() {
            expected.push_str(&format!("P {pool} {bits}\n"));
        }
        expected.push_str(".\n");
    }
    fs::write(dir.join("interleaved.bin"), corpus).unwrap();
    fs::write(dir.join("interleaved-expected.txt"), expected).unwrap();
}

/// The QC cases of a formation set as single-pool streams, arrivals in their recorded order.
fn qc_streams(all: &[Case]) -> Vec<(usize, Stream)> {
    all.iter()
        .filter_map(|case| match case {
            Case::Qc { n, arrivals } => Some((
                *n,
                Stream {
                    n: *n,
                    pools: vec![(arrivals[0].kind, arrivals[0].view)],
                    values: vec![(arrivals[0].block_hash, arrivals[0].result)],
                    arrivals: arrivals.iter().map(|v| (0, 0, v.signer as usize, v.sig)).collect(),
                },
            )),
            Case::Tc { .. } => None,
        })
        .collect()
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let committees: Vec<(usize, Committee)> = [4usize, 7, 31].iter().map(|n| (*n, committee(*n))).collect();
    let all = cases(&committees);
    let c = |n: usize| &committees.iter().find(|(m, _)| *m == n).unwrap().1;
    if args.first().map(String::as_str) == Some("--bench-intake") {
        let rounds: usize = args.get(1).and_then(|r| r.parse().ok()).unwrap_or(10);
        let mut work = qc_streams(&all);
        work.extend(qc_streams(&flood_cases(&committees)));
        work.extend(streams(&committees));
        // One sample = every stream once through the intake model.
        for _ in 0..rounds {
            let t0 = Instant::now();
            let cpu0 = cpu_ns();
            let mut formed = 0usize;
            for (n, s) in &work {
                formed += intake_model(c(*n), s, false).0.iter().filter(|e| e.starts_with('F')).count();
            }
            assert!(formed > 0);
            println!("{} {}", t0.elapsed().as_nanos(), cpu_ns() - cpu0);
        }
        return;
    }
    if args.first().map(String::as_str) == Some("--bench") {
        let rounds: usize = args.get(1).and_then(|r| r.parse().ok()).unwrap_or(10);
        // One sample = every case once: verify arrivals, form, verify the formed certificate.
        let mut samples = Vec::new();
        for _ in 0..rounds {
            let t0 = Instant::now();
            let cpu0 = cpu_ns();
            for case in &all {
                let ok = match case {
                    Case::Qc { n, arrivals } => rust_qc(c(*n), *n, arrivals).is_some_and(|qc| verify_qc(c(*n), &qc)),
                    Case::Tc { n, arrivals, .. } => rust_tc(c(*n), *n, arrivals).is_some_and(|tc| verify_tc(c(*n), &tc)),
                };
                assert!(ok);
            }
            samples.push((t0.elapsed().as_nanos(), cpu_ns() - cpu0));
        }
        for (elapsed, cpu) in samples {
            println!("{elapsed} {cpu}");
        }
        return;
    }
    let dir = Path::new(args.first().expect("output directory"));
    fs::create_dir_all(dir).unwrap();
    let flood = flood_cases(&committees);
    write_set(dir, "corpus.bin", "expected.txt", &all, &committees, false);
    write_set(dir, "flood.bin", "flood-expected.txt", &flood, &committees, true);
    write_streams(dir, &streams(&committees), &committees);
    std::io::stdout().flush().unwrap();
    eprintln!(
        "{} cases, {} crowded with refused arrivals, {} interleaved streams",
        all.len(),
        flood.len(),
        3 * committees.len()
    );
}

/// Process CPU time (user + system) in nanoseconds.
fn cpu_ns() -> u128 {
    let mut usage = std::mem::MaybeUninit::<libc_rusage>::uninit();
    // SAFETY: getrusage writes a complete rusage for RUSAGE_SELF.
    unsafe { getrusage(0, usage.as_mut_ptr()) };
    // SAFETY: initialized by the call above.
    let usage = unsafe { usage.assume_init() };
    let tv = |t: [i64; 2]| t[0] as u128 * 1_000_000_000 + (t[1] & 0xffff_ffff) as u128 * 1_000;
    tv(usage.utime) + tv(usage.stime)
}

#[repr(C)]
struct libc_rusage {
    utime: [i64; 2],
    stime: [i64; 2],
    rest: [i64; 14],
}

unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut libc_rusage) -> i32;
}
