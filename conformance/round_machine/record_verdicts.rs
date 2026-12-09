//! Rust's verdicts on BLS safety records whose retained Prepare or proposal signature does or
//! does not verify: `SafetyRecord::decode` (R1) and `prepare_signature_verifies` /
//! `proposal_signature_verifies` (R4). Writes `record_verdicts.txt`, which `compare.py` replays.
//!
//! The cryptography is the trace generator's `bls` module, copied verbatim from
//! `examples/makoto_round_driver_traces.rs` (Rust branch `round-core-traces` at 98db677833):
//! iroha_core's `BlsCrypto::new()` and `KeyPairSigner` over the same `iroha_crypto` calls.
//!
//! Usage: copy this file to `crates/iroha_sumeragi/examples/makoto_record_verdicts.rs` of that
//! Rust tree, then
//! `cargo run --frozen -p iroha_sumeragi --features sim --example makoto_record_verdicts >
//! record_verdicts.txt`.

mod bls {
    //! Production consensus cryptography for the simulated world.
    //!
    //! [`BlsScheme`] mirrors `iroha_core::sumeragi::crypto` (`BlsCrypto`, `KeyPairSigner`,
    //! `core_key`) call for call over the same `iroha_crypto` functions; `iroha_core` itself is
    //! not a dependency of this crate. The correspondence:
    //! - `hash_chunks`: `iroha_crypto::Hash::new_from_chunks` (`BlsCrypto::hash_chunks`).
    //! - `verify`: an admitted key through `bls::consensus::verify` over
    //!   `ConsensusDigest::from_preimage`, any other through `bls::consensus::verify_public_key`
    //!   (`BlsCrypto::verify`, `verify_individual`).
    //! - `aggregate`: `bls::consensus::aggregate`, a refusal as `AggregationError::Refused`
    //!   (`aggregate_signatures`).
    //! - `verify_aggregate`, `verify_aggregate_multi`: fail closed unless every key is admitted
    //!   (and every group's preimage is allowlisted), then
    //!   `bls::consensus::verify_fast_aggregate_iter` and `verify_aggregate_multi_iter`: the path
    //!   of a `BlsCrypto::new()` node crypto, which holds no request-funded aggregate scratch
    //!   (`AggregateInput::prepare`, `AggregateGroups::prepare`).
    //! - Keys: the raw 48-byte payload of a BLS-normal `KeyPair::from_seed` key (`core_key`),
    //!   admitted once with its proof of possession through
    //!   `BlsNormalPopVerifiedKey::from_owned_uncached` (`BlsCrypto::admit`). The production
    //!   height schedule admits every committee key before its configuration reaches a core;
    //!   here every key is admitted when the world derives it.
    //! - Signing: `bls::consensus::sign_preimage`, a refusal as `SigningError::Refused`
    //!   (`KeyPairSigner::sign`).
    //!
    //! The node's crypto is shared by its cores behind an `RwLock`; the simulated world is single
    //! threaded, so a `RefCell` holds the admitted keys here. Nothing else differs.

    use std::{cell::RefCell, collections::BTreeMap};

    use iroha_crypto::{
        Algorithm, BlsNormalPopVerifiedKey, Hash, KeyPair, PrivateKey, bls::consensus,
        bls::consensus::ConsensusDigest, bls_normal_pop_prove,
    };
    use iroha_sumeragi::{
        crypto::{AggregationError, Crypto, SigningError},
        sim::crypto::Scheme,
        types::{AggregateSignature, Hash32, PublicKey, Signature},
    };

    /// One derived key: its secret key, proof of possession and admitted credential.
    struct Entry {
        private: PrivateKey,
        pop: Vec<u8>,
        admitted: BlsNormalPopVerifiedKey,
    }

    /// Production BLS-normal consensus cryptography with every key the world derived.
    #[derive(Default)]
    pub struct BlsScheme {
        keys: RefCell<BTreeMap<PublicKey, Entry>>,
    }

    impl BlsScheme {
        /// The proof of possession of a derived key.
        pub fn pop(&self, key: &PublicKey) -> Option<Vec<u8>> {
            self.keys.borrow().get(key).map(|entry| entry.pop.clone())
        }
    }

    impl Crypto for BlsScheme {
        fn hash_chunks(&self, chunks: &[&[u8]]) -> Hash32 {
            Hash32(Hash::new_from_chunks(chunks).into())
        }

        fn verify(&self, pk: &PublicKey, msg: &[u8], sig: &Signature) -> bool {
            let keys = self.keys.borrow();
            match keys.get(pk) {
                Some(entry) => ConsensusDigest::from_preimage(msg)
                    .is_some_and(|digest| consensus::verify(&entry.admitted, &digest, &sig.0)),
                None => {
                    let Some(digest) = ConsensusDigest::from_preimage(msg) else {
                        return false;
                    };
                    let Ok(key) = <&[u8; 48]>::try_from(pk.as_bytes()) else {
                        return false;
                    };
                    consensus::verify_public_key(key, &digest, &sig.0)
                }
            }
        }

        fn aggregate(&self, sigs: &[Signature]) -> Result<AggregateSignature, AggregationError> {
            consensus::aggregate(sigs.iter().map(|sig| &sig.0))
                .map(AggregateSignature)
                .map_err(|_| AggregationError::Refused)
        }

        fn verify_aggregate(
            &self,
            pks: &[&PublicKey],
            msg: &[u8],
            agg: &AggregateSignature,
        ) -> bool {
            let Some(digest) = ConsensusDigest::from_preimage(msg) else {
                return false;
            };
            let keys = self.keys.borrow();
            let lookup = |key: &PublicKey| keys.get(key).map(|entry| &entry.admitted);
            if pks.iter().any(|key| lookup(key).is_none()) {
                return false;
            }
            consensus::verify_fast_aggregate_iter(
                pks.iter().filter_map(|key| lookup(key)),
                &digest,
                &agg.0,
            )
        }

        fn verify_aggregate_multi(
            &self,
            groups: &[(Vec<&PublicKey>, Vec<u8>)],
            agg: &AggregateSignature,
        ) -> bool {
            let keys = self.keys.borrow();
            let lookup = |key: &PublicKey| keys.get(key).map(|entry| &entry.admitted);
            if groups.iter().any(|(keys, message)| {
                ConsensusDigest::from_preimage(message).is_none()
                    || keys.iter().any(|key| lookup(key).is_none())
            }) {
                return false;
            }
            consensus::verify_aggregate_multi_iter(
                groups.iter().filter_map(|(keys, message)| {
                    ConsensusDigest::from_preimage(message)
                        .map(|digest| (keys.iter().filter_map(move |key| lookup(key)), digest))
                }),
                &agg.0,
            )
        }
    }

    impl Scheme for BlsScheme {
        fn derive(&self, seed: &[u8; 32]) -> PublicKey {
            let pair = KeyPair::from_seed(seed.to_vec(), Algorithm::BlsNormal);
            let (algorithm, payload) = pair
                .public_key()
                .try_to_bytes()
                .expect("a derived key encodes");
            assert_eq!(algorithm, Algorithm::BlsNormal, "a BLS-normal key");
            let key = PublicKey::new(payload.to_vec()).expect("a 48-byte consensus key");
            let mut keys = self.keys.borrow_mut();
            if !keys.contains_key(&key) {
                let pop = bls_normal_pop_prove(pair.private_key()).expect("a BLS-normal PoP");
                let admitted =
                    BlsNormalPopVerifiedKey::from_owned_uncached(pair.public_key().clone(), &pop)
                        .unwrap_or_else(|_| panic!("the proof of possession admits its key"));
                keys.insert(
                    key.clone(),
                    Entry {
                        private: pair.private_key().clone(),
                        pop,
                        admitted,
                    },
                );
            }
            key
        }

        fn sign(&self, key: &PublicKey, preimage: &[u8]) -> Result<Signature, SigningError> {
            let keys = self.keys.borrow();
            let entry = keys.get(key).ok_or(SigningError::Refused)?;
            consensus::sign_preimage(&entry.private, preimage)
                .map(Signature)
                .map_err(|_| SigningError::Refused)
        }
    }
}

use bls::BlsScheme;
use iroha_sumeragi::{
    message::VoteKind,
    preimage::{att_digest, prop_preimage, vote_preimage},
    safety::{RecordedProposal, RecordedVote, SafetyRecord},
    sim::crypto::Scheme,
    types::{EpochId, Hash32, Signature},
};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    let scheme = BlsScheme::default();
    // Seats are the keys in ascending byte order, as a committee roster lists them.
    let mut keys: Vec<_> = (0u8..4).map(|s| scheme.derive(&[s + 1; 32])).collect();
    keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    let instance = Hash32([0x11; 32]);
    let epoch = EpochId {
        epoch: 1,
        context: Hash32([0x22; 32]),
    };
    let (own, height, view) = (1usize, 2u64, 0u64);
    let block = Hash32([0x33; 32]);
    let result = Hash32([0x44; 32]);
    let pre = |v: u64| {
        vote_preimage(
            VoteKind::Prepare,
            &instance,
            &epoch,
            height,
            v,
            &block,
            &result,
        )
    };
    let good = scheme.sign(&keys[own], &pre(view)).expect("own signature");
    let other_view = scheme.sign(&keys[own], &pre(view + 1)).expect("other view");
    let other_key = scheme.sign(&keys[2], &pre(view)).expect("other key");
    let mut flipped = good.0;
    flipped[95] ^= 1;
    let mut all_keys = Vec::new();
    let mut all_pops = Vec::new();
    for key in &keys {
        all_keys.extend_from_slice(key.as_bytes());
        all_pops.extend_from_slice(&scheme.pop(key).expect("pop"));
    }
    println!(
        "# Rust's restart verdicts on BLS safety records: `SafetyRecord::decode` (R1) and the retained"
    );
    println!(
        "# signature checks of `record_matches_tip` (R4). Written by `record_verdicts.rs` (a Rust"
    );
    println!(
        "# example over iroha_sumeragi at 98db677833 with the trace generator's production BLS)."
    );
    println!("# One record per line, seat `own` at `height` with nothing else retained:");
    println!(
        "# valid, other_view (signs view 1), other_key (seat 2's signature), bit_flip (last bit),"
    );
    println!("# then a retained proposal signature, valid and over another block hash.");
    println!("# Keys: BLS-normal from the seeds [s + 1; 32], s = 0..4, in ascending byte order.");
    println!("instance {}", hex(&instance.0));
    println!("epoch {} {}", epoch.epoch, hex(&epoch.context.0));
    println!("own {own} height {height} view {view}");
    println!("block {} result {}", hex(&block.0), hex(&result.0));
    println!("keys {}", hex(&all_keys));
    println!("pops {}", hex(&all_pops));
    let cases: [(&str, Signature); 4] = [
        ("valid", good),
        ("other_view", other_view),
        ("other_key", other_key),
        ("bit_flip", Signature(flipped)),
    ];
    for (name, sig) in cases {
        let mut record = SafetyRecord::fresh(instance, epoch, keys[own].clone(), height, None);
        record.prepare = Some(RecordedVote {
            view,
            block_hash: block,
            result,
        });
        record.prepare_signature = Some(sig);
        let bytes = record.encode(&scheme).expect("encodes");
        let r1 = SafetyRecord::decode(&scheme, &bytes);
        let r4 = record.prepare_signature_verifies(&scheme);
        println!(
            "record {name} decode={} prepare_signature_verifies={r4} {}",
            match &r1 {
                Ok(_) => "ok".to_owned(),
                Err(e) => format!("{e:?}"),
            },
            hex(&bytes)
        );
    }
    // The retained proposal signature (checked before the Prepare one was).
    let attach = att_digest(&scheme, None, None);
    let other_block = Hash32([0x55; 32]);
    let proposal = |b: &Hash32| prop_preimage(&instance, &epoch, height, view, b, &attach);
    let signed = scheme
        .sign(&keys[own], &proposal(&block))
        .expect("proposal");
    let wrong = scheme
        .sign(&keys[own], &proposal(&other_block))
        .expect("other block");
    for (name, sig) in [("proposal_valid", signed), ("proposal_other_block", wrong)] {
        let mut record = SafetyRecord::fresh(instance, epoch, keys[own].clone(), height, None);
        record.proposal = Some(RecordedProposal {
            view,
            block_hash: block,
            justify: None,
        });
        record.proposal_signature = Some(sig);
        let bytes = record.encode(&scheme).expect("encodes");
        let r1 = SafetyRecord::decode(&scheme, &bytes);
        println!(
            "record {name} decode={} proposal_signature_verifies={} {}",
            match &r1 {
                Ok(_) => "ok".to_owned(),
                Err(e) => format!("{e:?}"),
            },
            record.proposal_signature_verifies(&scheme),
            hex(&bytes)
        );
    }
}
