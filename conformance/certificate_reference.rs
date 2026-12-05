//! Verify the two pinned history CommitQCs using Iroha's production public APIs.
use iroha_crypto::{
    Algorithm, BlsNormalPopVerifiedKey, KeyPair, PublicKey, bls::consensus, bls_normal_pop_prove,
};
use iroha_sumeragi::message::{Qc, VoteKind};
use iroha_sumeragi::types::{AggregateSignature, Bitmap, EpochId, Hash32};
use std::{env, fs, path::Path};

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("fixture hex"))
        .collect()
}

// All inputs here are deterministic public test vectors.
fn prepare_vectors(directory: &Path) {
    for seats in [4usize, 7, 10, 31] {
        let mut keys = (0..seats)
            .map(|i| KeyPair::from_seed(vec![0x61, seats as u8, i as u8], Algorithm::BlsNormal))
            .collect::<Vec<_>>();
        keys.sort_by(|a, b| a.public_key().to_bytes().1.cmp(b.public_key().to_bytes().1));
        let mut roster = (seats as u32).to_be_bytes().to_vec();
        let mut proofs = Vec::new();
        let verified = keys
            .iter()
            .map(|pair| {
                let bytes = pair.public_key().to_bytes().1;
                roster.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
                roster.extend_from_slice(bytes);
                let pop = bls_normal_pop_prove(pair.private_key()).unwrap();
                proofs.extend_from_slice(&pop);
                BlsNormalPopVerifiedKey::new(pair.public_key(), &pop).unwrap()
            })
            .collect::<Vec<_>>();
        fs::write(directory.join(format!("roster-{seats}.bin")), roster).unwrap();
        fs::write(directory.join(format!("pops-{seats}.bin")), proofs).unwrap();
        let quorum = seats - (seats - 1) / 3;
        let signers = (seats - quorum)..seats;
        let mut qc = Qc {
            kind: VoteKind::Prepare,
            instance: Hash32([1; 32]),
            epoch: EpochId {
                epoch: 3,
                context: Hash32([2; 32]),
            },
            height: 67,
            view: u64::MAX - 3,
            block_hash: Hash32([3; 32]),
            result: Hash32([4; 32]),
            signers: Bitmap::from_indices(seats, signers.clone().map(|i| i as u32)).unwrap(),
            agg_sig: AggregateSignature([0; 96]),
        };
        let preimage = qc.preimage();
        let shares = signers
            .clone()
            .map(|i| consensus::sign_preimage(keys[i].private_key(), &preimage).unwrap());
        qc.agg_sig = AggregateSignature(consensus::aggregate(shares).unwrap());
        let digest = consensus::ConsensusDigest::from_preimage(&preimage).unwrap();
        let selected = signers.map(|i| &verified[i]).collect::<Vec<_>>();
        assert!(consensus::verify_fast_aggregate(
            &selected,
            &digest,
            &qc.agg_sig.0
        ));
        fs::write(
            directory.join(format!("prepare-{seats}.nrt")),
            norito::encode_canonical(&qc).unwrap(),
        )
        .unwrap();
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let first = args.next().expect("public roster or --prepare-vectors");
    if first == "--prepare-vectors" {
        prepare_vectors(Path::new(&args.next().expect("output directory")));
        return;
    }
    let roster = fs::read_to_string(first).unwrap();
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
