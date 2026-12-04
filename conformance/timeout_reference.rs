//! Generate and verify original Rust timeout certificates, including the selected high PrepareQC.
use iroha_core::sumeragi::crypto::{BlsCrypto, core_key};
use iroha_crypto::{Algorithm, KeyPair, bls::consensus, bls_normal_pop_prove};
use iroha_sumeragi::{
    crypto::Verifier,
    message::{Qc, TcEntry, TimeoutCert, VoteKind},
    preimage::tmo_preimage,
    types::{AggregateSignature, Bitmap, Committee, EpochId, Hash32},
};
use std::{env, fs, path::Path};

fn main() {
    let destination = env::args().nth(1).expect("destination");
    let out = Path::new(&destination);
    for n in [4usize, 7, 10, 31] {
        let mut keys = (0..n)
            .map(|i| {
                let key = KeyPair::from_seed(vec![0x63, n as u8, i as u8], Algorithm::BlsNormal);
                let pop = bls_normal_pop_prove(key.private_key()).unwrap();
                (key, pop)
            })
            .collect::<Vec<_>>();
        keys.sort_by_key(|(key, _)| core_key(key.public_key()).unwrap());
        let crypto = BlsCrypto::new();
        let committee = Committee::new(
            crypto
                .admit_committee(
                    keys.iter()
                        .map(|(key, pop)| (key.public_key(), pop.as_slice())),
                )
                .unwrap(),
        )
        .unwrap();
        let q = committee.q();
        let mut roster = (n as u32).to_be_bytes().to_vec();
        for (key, _) in &keys {
            roster.extend_from_slice(&48u16.to_be_bytes());
            roster.extend_from_slice(key.public_key().to_bytes().1);
        }
        fs::write(out.join(format!("{n}.roster")), roster).unwrap();
        let instance = Hash32([1; 32]);
        let epoch = EpochId {
            epoch: 5,
            context: Hash32([2; 32]),
        };
        let height = 67;
        let view = 42;
        let verifier = Verifier::new(&crypto, &instance, &epoch, &committee);
        for mode in 0..3 {
            let hq = |index: usize| match mode {
                0 => None,
                1 => Some(0),
                _ if index % 3 == 0 => None,
                _ if index % 3 == 1 => Some(2),
                _ => Some(40),
            };
            let high = (0..q).filter_map(hq).max().map(|high_view| {
                let mut qc = Qc {
                    kind: VoteKind::Prepare,
                    instance,
                    epoch,
                    height,
                    view: high_view,
                    block_hash: Hash32([3; 32]),
                    result: Hash32([4; 32]),
                    signers: Bitmap::from_indices(n, (0..q).map(|i| i as u32)).unwrap(),
                    agg_sig: AggregateSignature([0; 96]),
                };
                let message = qc.preimage();
                qc.agg_sig = AggregateSignature(
                    consensus::aggregate(keys[..q].iter().map(|(key, _)| {
                        consensus::sign_preimage(key.private_key(), &message).unwrap()
                    }))
                    .unwrap(),
                );
                qc
            });
            let entries = (0..q)
                .map(|i| TcEntry {
                    signer: i as u32,
                    hq: hq(i),
                })
                .collect::<Vec<_>>();
            let agg = consensus::aggregate(entries.iter().map(|e| {
                consensus::sign_preimage(
                    keys[e.signer as usize].0.private_key(),
                    &tmo_preimage(&instance, &epoch, height, view, e.hq),
                )
                .unwrap()
            }))
            .unwrap();
            let tc = TimeoutCert {
                instance,
                epoch,
                height,
                view,
                entries,
                agg_sig: AggregateSignature(agg),
                high_pqc: high,
            };
            assert!(verifier.verify_tc(&tc).is_ok());
            let mut cases = vec![("valid", tc.clone())];
            let mut changed = tc.clone();
            changed.agg_sig.0[95] ^= 1;
            cases.push(("signature", changed));
            let mut changed = tc.clone();
            changed.entries.swap(0, 1);
            cases.push(("order", changed));
            let mut changed = tc.clone();
            changed.entries.pop();
            cases.push(("quorum", changed));
            let mut changed = tc.clone();
            changed.entries[0].hq = Some(view + 1);
            cases.push(("above", changed));
            let mut changed = tc.clone();
            changed.entries[1].signer = changed.entries[0].signer;
            cases.push(("repeat", changed));
            let mut changed = tc.clone();
            changed.view += 1;
            cases.push(("view", changed));
            if tc.high_pqc.is_some() {
                let mut changed = tc.clone();
                changed.high_pqc = None;
                cases.push(("missing-high", changed));
                let mut changed = tc.clone();
                changed.high_pqc.as_mut().unwrap().agg_sig.0[4] ^= 1;
                cases.push(("high-signature", changed));
                let mut changed = tc.clone();
                changed.high_pqc.as_mut().unwrap().kind = VoteKind::Commit;
                cases.push(("high-kind", changed));
            }
            for (case, certificate) in cases {
                let ok = verifier.verify_tc(&certificate).is_ok();
                assert_eq!(ok, case == "valid");
                let frame = norito::encode_canonical(&certificate).unwrap();
                assert_eq!(
                    norito::decode_canonical::<TimeoutCert>(&frame).unwrap(),
                    certificate
                );
                fs::write(out.join(format!("{n}-{mode}-{case}.nrt")), frame).unwrap();
            }
        }
    }
}
