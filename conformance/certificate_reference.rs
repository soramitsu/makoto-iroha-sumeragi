//! Verify the two pinned history CommitQCs using Iroha's production public APIs.
use iroha_crypto::{Algorithm, BlsNormalPopVerifiedKey, PublicKey, bls::consensus};
use iroha_sumeragi::message::{Qc, VoteKind};
use std::{env, fs};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("fixture hex"))
        .collect()
}

fn main() {
    let mut args = env::args().skip(1);
    let roster = fs::read_to_string(args.next().expect("public roster")).unwrap();
    let keys = roster
        .lines()
        .map(|row| {
            let (key, proof) = row.split_once(' ').unwrap();
            let public = PublicKey::from_bytes(Algorithm::BlsNormal, &unhex(key)).unwrap();
            BlsNormalPopVerifiedKey::new(&public, &unhex(proof)).unwrap()
        })
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), 4);
    for path in args {
        let frame = fs::read(path).unwrap();
        let qc: Qc = norito::decode_canonical(&frame).unwrap();
        assert_eq!(frame, norito::encode_canonical(&qc).unwrap());
        assert_eq!(qc.kind, VoteKind::Commit);
        assert!(qc.signers.is_well_formed(4));
        let signers = keys
            .iter()
            .enumerate()
            .filter(|(i, _)| qc.signers.as_bytes()[0] & (1 << i) != 0)
            .map(|(_, k)| k)
            .collect::<Vec<_>>();
        assert_eq!(signers.len(), 3);
        let digest = consensus::ConsensusDigest::from_preimage(&qc.preimage()).unwrap();
        assert!(consensus::verify_fast_aggregate(
            &signers,
            &digest,
            &qc.agg_sig.0
        ));
        println!(
            "{} {}",
            qc.height,
            digest
                .as_bytes()
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
        );
    }
}
