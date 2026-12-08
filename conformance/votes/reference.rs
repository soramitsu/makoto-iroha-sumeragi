//! Public deterministic fixtures from the stock vote verifier and exact-quorum builder.
use iroha_core::sumeragi::crypto::{BlsCrypto, core_key};
use iroha_crypto::{Algorithm, KeyPair, bls::consensus, bls_normal_pop_prove};
use iroha_sumeragi::{
    crypto::{Verifier, form_qc},
    message::{Vote, VoteKind},
    types::{Committee, EpochId, Hash32, Signature},
};
use std::{env, fs, path::Path};

fn item(stream: &mut Vec<u8>, bytes: &[u8]) {
    stream.extend(u16::try_from(bytes.len()).unwrap().to_le_bytes());
    stream.extend(bytes);
}

fn main() {
    let destination = env::args().nth(1).expect("output directory");
    for n in [4usize, 10, 31] {
        let mut keys = (0..n)
            .map(|i| {
                let pair = KeyPair::from_seed(vec![0x76, n as u8, i as u8], Algorithm::BlsNormal);
                let pop = bls_normal_pop_prove(pair.private_key()).unwrap();
                (pair, pop)
            })
            .collect::<Vec<_>>();
        keys.sort_by_key(|(pair, _)| core_key(pair.public_key()).unwrap());
        let crypto = BlsCrypto::new();
        let committee = Committee::new(
            crypto
                .admit_committee(
                    keys.iter()
                        .map(|(pair, pop)| (pair.public_key(), pop.as_slice())),
                )
                .unwrap(),
        )
        .unwrap();
        let mut roster = (n as u32).to_be_bytes().to_vec();
        let mut proofs = Vec::new();
        for (pair, pop) in &keys {
            roster.extend(48u16.to_be_bytes());
            roster.extend(pair.public_key().to_bytes().1);
            proofs.extend(pop);
        }
        let instance = Hash32([1; 32]);
        let epoch = EpochId {
            epoch: 5,
            context: Hash32([2; 32]),
        };
        let check = Verifier::new(&crypto, &instance, &epoch, &committee);
        for kind in [VoteKind::Prepare, VoteKind::Commit] {
            let height = 67;
            let view = u64::MAX - 3;
            let block_hash = Hash32([3; 32]);
            let result = Hash32([4; 32]);
            let sign = |mut vote: Vote, seat: usize| {
                vote.sig = Signature(
                    consensus::sign_preimage(keys[seat].0.private_key(), &vote.preimage()).unwrap(),
                );
                vote
            };
            let votes = (0..n)
                .map(|i| {
                    sign(
                        Vote {
                            kind,
                            instance,
                            epoch,
                            height,
                            view,
                            block_hash,
                            result,
                            signer: i as u32,
                            sig: Signature([0; 96]),
                        },
                        i,
                    )
                })
                .collect::<Vec<_>>();
            let exact = votes.iter().rev().take(committee.q()).collect::<Vec<_>>();
            let qc = form_qc(&crypto, n, &exact).unwrap();
            assert!(check.verify_qc(&qc).is_ok());
            assert!(form_qc(&crypto, n, &exact[1..]).is_err());
            let mut extra = exact.clone();
            extra.push(&votes[0]);
            assert!(form_qc(&crypto, n, &extra).is_err());
            let mut duplicate = exact.clone();
            duplicate[1] = duplicate[0];
            assert!(form_qc(&crypto, n, &duplicate).is_err());
            let first = *exact[0];
            let i = first.signer as usize;
            let other_kind = match kind {
                VoteKind::Prepare => VoteKind::Commit,
                VoteKind::Commit => VoteKind::Prepare,
            };
            let other_view = sign(
                Vote {
                    view: view - 1,
                    ..first
                },
                i,
            );
            let other_block = sign(
                Vote {
                    block_hash: Hash32([5; 32]),
                    ..first
                },
                i,
            );
            let other_result = sign(
                Vote {
                    result: Hash32([6; 32]),
                    ..first
                },
                i,
            );
            let other_kind = sign(
                Vote {
                    kind: other_kind,
                    ..first
                },
                i,
            );
            let other_height = sign(
                Vote {
                    height: height + 1,
                    ..first
                },
                i,
            );
            let other_epoch = sign(
                Vote {
                    epoch: EpochId { epoch: 6, ..epoch },
                    ..first
                },
                i,
            );
            for other in [
                &other_view,
                &other_kind,
                &other_block,
                &other_result,
                &other_height,
                &other_epoch,
            ] {
                let mut mixed = exact.clone();
                mixed[0] = other;
                assert!(form_qc(&crypto, n, &mixed).is_err());
            }
            let reassigned = Vote { signer: 0, ..first };
            let out_of_range = Vote {
                signer: n as u32,
                ..first
            };
            let mut sequence = vec![
                other_view,
                other_kind,
                other_height,
                other_epoch,
                other_block,
                other_result,
                reassigned,
                out_of_range,
                first,
                first,
            ];
            sequence.extend(exact.iter().skip(1).map(|v| **v));
            sequence.push(votes[0]);
            let mut accepted = Vec::new();
            let mut stream = Vec::new();
            item(&mut stream, &roster);
            item(&mut stream, &proofs);
            stream.push(u8::from(kind == VoteKind::Commit));
            stream.push(sequence.len().try_into().unwrap());
            for vote in &sequence {
                let admitted = check.verify_vote(vote).is_ok()
                    && vote.kind == kind
                    && vote.height == height
                    && vote.view == view
                    && vote.value() == (block_hash, result)
                    && !accepted
                        .iter()
                        .any(|prev: &&Vote| prev.signer == vote.signer);
                if admitted {
                    accepted.push(vote);
                }
                stream.push(u8::from(admitted));
                item(&mut stream, &norito::encode_canonical(vote).unwrap());
            }
            assert_eq!(&accepted[..committee.q()], exact.as_slice());
            assert_eq!(accepted.len(), committee.q() + 1);
            // Core::try_form_qc selects the lowest q eligible seats when a retry has extra shares.
            accepted.sort_by_key(|v| v.signer);
            let retry = form_qc(&crypto, n, &accepted[..committee.q()]).unwrap();
            assert!(check.verify_qc(&retry).is_ok());
            item(&mut stream, &norito::encode_canonical(&qc).unwrap());
            item(&mut stream, &norito::encode_canonical(&retry).unwrap());
            let label = if kind == VoteKind::Prepare {
                "prepare"
            } else {
                "commit"
            };
            fs::write(
                Path::new(&destination).join(format!("{n}-{label}.bin")),
                stream,
            )
            .unwrap();
        }
    }
}
