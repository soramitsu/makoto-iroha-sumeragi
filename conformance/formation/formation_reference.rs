//! Forms PrepareQCs, CommitQCs and TimeoutCerts from real BLS votes with the Rust core's own
//! `iroha_sumeragi::crypto::{form_qc, form_tc}` and Iroha's production consensus aggregation
//! (`iroha_crypto::bls::consensus::aggregate`, which the node's `BlsCrypto::aggregate` calls).
//! Writes the votes as the Makoto formation driver's input records (`corpus.bin`) and Rust's
//! canonical certificate frames (`expected.txt`). `--bench <rounds>` times the same work
//! (verify every arriving vote, form, verify the formed certificate) and prints medians.
//! A second set (`flood.bin`, `flood-expected.txt`) crowds each certificate's valid votes with
//! arrivals that verification refuses; each of its expected lines ends with the number of
//! arrivals Rust counted.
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

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let committees: Vec<(usize, Committee)> = [4usize, 7, 31].iter().map(|n| (*n, committee(*n))).collect();
    let all = cases(&committees);
    let c = |n: usize| &committees.iter().find(|(m, _)| *m == n).unwrap().1;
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
    std::io::stdout().flush().unwrap();
    eprintln!("{} cases, {} crowded with refused arrivals", all.len(), flood.len());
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
