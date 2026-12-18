#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! The Apothem V1 skip gates (`verify/header.rs:266`, `:280`): on chain 51 the checkpoint signer-set
//! compare and the M1/M2 double validation are off, and on every other chain they are on.
//!
//! The negative vectors of those two rules (`v1/negative.jsonl`) call `verify_checkpoint_list` and
//! `check_double_validation` directly, so they say nothing about whether the rule as deployed runs.
//! These tests drive `HeaderVerifier::verify` on an Apothem checkpoint twice: on the chain spec the
//! vector carries (51) and on the same spec with `chain_id = 50`. The same header is accepted on 51
//! and refused on 50, so inverting either gate fails here.

#[path = "../../../conformance/negative-gen/src/vector.rs"]
#[allow(dead_code)]
mod vector;

use alloy_primitives::{Address, Bytes};
use vector::Vector;
use xone_chainspec::{ChainSpec, Network};
use xone_consensus::v1::checkpoint::{addresses, masternodes_of};
use xone_consensus::v1::double_validation::m2_tokens;
use xone_consensus::v1::m2::build_validators;
use xone_consensus::verify::{Context, HeaderError, HeaderVerifier, V1Context};
use xone_primitives::{ecrecover, Header};

/// Chain 50, the mainnet table: the same spec as Apothem with only the chain id changed, so the
/// gates are the only thing that differs between the two runs.
fn mainnet_spec(apothem: &ChainSpec) -> ChainSpec {
    let mut spec = apothem.clone();
    spec.chain_id = 50;
    spec
}

fn header_of(b: &Bytes) -> Header {
    alloy_rlp::decode_exact(b).unwrap()
}

fn context_of(v: &Vector, checkpoint_signers: Vec<Address>) -> V1Context {
    let c = &v.context;
    V1Context {
        masternodes: c.masternodes.clone(),
        parent_masternodes: c.parent_masternodes.clone(),
        signers: c.signers.clone(),
        checkpoint: c.checkpoint.as_ref().map(header_of),
        checkpoint_signers,
    }
}

fn run(spec: &ChainSpec, v: &Vector, h: &Header, ctx: V1Context) -> Result<(), HeaderError> {
    HeaderVerifier::new(spec).verify(
        h,
        &header_of(&v.parent),
        v.context.now,
        &Context::V1(Box::new(ctx)),
    )
}

/// The V1 checkpoints of the Apothem corpus, whose signer list is in `extraData`.
fn checkpoints() -> Vec<Vector> {
    vector::load_file(&vector::vectors_dir().join("valid/apothem.jsonl"))
        .into_iter()
        .filter(|v| v.context.consensus == "v1" && v.number % 900 == 0)
        .collect()
}

/// `checkSignersOnCheckpoint` (`consensus/XDPoS/xdpos.go:1014-1062`) runs under `full_verify`,
/// which chain 51 turns off: on 51 a context list that disagrees with the header is ignored, and on
/// 50 the same list is `InvalidCheckpointSigners`.
#[test]
fn the_checkpoint_signer_set_is_compared_on_every_chain_but_apothem() {
    let apothem = Network::Apothem.spec();
    let mainnet = mainnet_spec(&apothem);
    let cps = checkpoints();
    assert!(cps.len() >= 20, "{}", cps.len());
    for v in &cps {
        let h = header_of(&v.header);
        let listed = addresses(&h.extra_data[32..h.extra_data.len() - 65]);
        assert!(
            listed.len() >= 2,
            "{}: a checkpoint with a signer list",
            v.id
        );

        // The archive's own list: accepted on both chains.
        assert_eq!(
            run(&apothem, v, &h, context_of(v, listed.clone())),
            Ok(()),
            "{} on 51",
            v.id
        );
        assert_eq!(
            run(&mainnet, v, &h, context_of(v, listed.clone())),
            Ok(()),
            "{} on 50",
            v.id
        );

        // A list the snapshot does not have: ignored on 51, refused on 50.
        let dropped = listed[1..].to_vec();
        assert_eq!(
            run(&apothem, v, &h, context_of(v, dropped.clone())),
            Ok(()),
            "{} on 51: the chain-51 gate must skip the compare",
            v.id
        );
        assert_eq!(
            run(&mainnet, v, &h, context_of(v, dropped)),
            Err(HeaderError::InvalidCheckpointSigners),
            "{} on 50",
            v.id
        );
    }
    println!(
        "checkpoint signer set: {} Apothem checkpoints, compared on 50 and skipped on 51",
        cps.len()
    );
}

/// `verifySeal`'s double validation (`xdpos.go:1347-1363`) runs under the same `full_verify`. The
/// M2 list of a checkpoint is not sealed (geth `HashNoValidator`), so rotating its tokens gives a
/// block whose creator is assigned another masternode: accepted on 51, `FailedDoubleValidation` on
/// 50.
#[test]
fn the_m1_m2_pair_is_checked_on_every_chain_but_apothem() {
    let apothem = Network::Apothem.spec();
    let mainnet = mainnet_spec(&apothem);
    let cps = checkpoints();
    assert!(cps.len() >= 20, "{}", cps.len());
    for v in &cps {
        let h = header_of(&v.header);
        let listed = addresses(&h.extra_data[32..h.extra_data.len() - 65]);
        let m = i64::try_from(masternodes_of(&h.extra_data).unwrap().len()).unwrap();
        assert!(m > 1);
        // Every masternode's M2 moves one place, the creator's included.
        let moved: Vec<i64> = m2_tokens(&h.validators)
            .iter()
            .map(|t| (t + 1) % m)
            .collect();
        let mut other = h.clone();
        other.validators = build_validators(&moved).into();
        assert_ne!(other.validators, h.validators, "{}", v.id);
        // The M2 list is not in the V1 seal hash, so the creator is still the block's signer.
        assert_eq!(other.v1_signer(), h.v1_signer(), "{}", v.id);

        assert_eq!(
            run(&apothem, v, &other, context_of(v, listed.clone())),
            Ok(()),
            "{} on 51: the chain-51 gate must skip the pair",
            v.id
        );
        // The creator and the recovered M2 of the rotated header, which is the pair geth refuses.
        let creator = other.v1_signer().unwrap();
        let validator = ecrecover(&other.seal_hash(), &other.validator).unwrap();
        assert_eq!(
            run(&mainnet, v, &other, context_of(v, listed)),
            Err(HeaderError::FailedDoubleValidation { creator, validator }),
            "{} on 50",
            v.id
        );
    }
    println!(
        "double validation: {} Apothem checkpoints, a rotated M2 list refused on 50 and ignored on 51",
        cps.len()
    );
}
