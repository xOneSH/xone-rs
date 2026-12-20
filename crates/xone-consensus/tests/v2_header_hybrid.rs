#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! Devnet only: the V2 header verifier with the hybrid ECDSA + ML-DSA-65 QC and seal. Real
//! ordinary V2 headers of the corpus get a QC and a seal re-made by four stand-in masternodes, on
//! the vector's chain spec with `pq_devnet` set. The key maps are read with
//! `v2::hybrid::registry_keys` from a registry state written with `pq_registry::writes`: the vote
//! keys of the parent's epoch and the seal keys of the header's epoch. V-B7 is in
//! `v2_header_hybrid_cap.rs`, its own process, since it sets the process-wide PQ limits.

mod hybrid_common;
#[allow(dead_code)]
#[path = "../../../conformance/negative-gen/src/vector.rs"]
mod vector;

use hybrid_common::{all, devnet, header_of, maps, set, vectors, Case, Sig};
use xone_chainspec::{ChainSpec, Network};
use xone_consensus::v2::hybrid::{seal_signer, HYBRID_SIG};
use xone_consensus::verify::{Context, HeaderError, HeaderVerifier, V2Context};
use xone_evm::fees::block_author;

/// (a) and (d): a hybrid QC of the parent's epoch and a hybrid seal of the header's epoch pass, each
/// against its own map; QC votes under the header-epoch keys, or a seal under the parent-epoch
/// key, are refused.
#[test]
fn a_hybrid_qc_and_seal_pass_each_against_its_own_epoch_keys() {
    let s = set();
    for v in vectors() {
        let spec = devnet(&v);
        let c = Case::new(v);
        let (vote, seal) = maps(&spec, &s);
        assert_ne!(vote, seal);
        let ctx = || c.ctx(&s, Some(vote.clone()), Some(seal.clone()));
        let good = c.make(
            &spec,
            &all(&s.old, Sig::Hybrid),
            &s.new,
            Sig::Hybrid,
            |_| {},
        );
        assert_eq!(good.validator.len(), HYBRID_SIG);
        assert_eq!(c.verify(&spec, &good, ctx()), Ok(()), "{}", c.v.id);
        // block execution, RPC and re-execution name the same author from the hybrid seal
        let proposer =
            seal_signer(&spec, &seal, &spec.v2_sig_hash(&good), &good.validator).unwrap();
        assert_eq!(block_author(&spec, &good), Ok(proposer), "{}", c.v.id);

        // QC votes with the header-epoch keys: refused against the parent-epoch vote map
        let h = c.make(
            &spec,
            &all(&s.new, Sig::Hybrid),
            &s.new,
            Sig::Hybrid,
            |_| {},
        );
        assert!(
            matches!(
                c.verify(&spec, &h, ctx()),
                Err(HeaderError::QcPqSignature(_))
            ),
            "{}",
            c.v.id
        );
        // a seal with the parent-epoch key: refused against the header-epoch seal map
        let h = c.make(
            &spec,
            &all(&s.old, Sig::Hybrid),
            &s.old,
            Sig::Hybrid,
            |_| {},
        );
        assert!(
            matches!(
                c.verify(&spec, &h, ctx()),
                Err(HeaderError::SealPqSignature(_))
            ),
            "{}",
            c.v.id
        );
    }
}

/// (b) V-B2 at header level: a QC in which a keyed masternode signed ECDSA-only, and a header that
/// a keyed proposer sealed ECDSA-only, are refused.
#[test]
fn v_b2_an_ecdsa_only_vote_or_seal_of_a_keyed_masternode_is_refused() {
    let s = set();
    for v in vectors() {
        let spec = devnet(&v);
        let c = Case::new(v);
        let (vote, seal) = maps(&spec, &s);
        let ctx = || c.ctx(&s, Some(vote.clone()), Some(seal.clone()));
        let mut voters = all(&s.old, Sig::Hybrid);
        voters[2].1 = Sig::Classical;
        let h = c.make(&spec, &voters, &s.new, Sig::Hybrid, |_| {});
        assert_eq!(
            c.verify(&spec, &h, ctx()),
            Err(HeaderError::QcPqSignature(s.old[2].who)),
            "{}",
            c.v.id
        );
        let h = c.make(
            &spec,
            &all(&s.old, Sig::Hybrid),
            &s.new,
            Sig::Classical,
            |_| {},
        );
        assert_eq!(
            c.verify(&spec, &h, ctx()),
            Err(HeaderError::SealPqSignature(h.coinbase)),
            "{}",
            c.v.id
        );
    }
}

fn before_consensus(spec: &ChainSpec) -> ChainSpec {
    let mut early = spec.clone();
    early.pq_consensus_block = xone_chainspec::ForkBlock::At(u64::MAX / 2);
    early
}

fn parent_gap(spec: &ChainSpec, switch: u64) -> u64 {
    xone_consensus::v2::gap_snapshot::gap_number(switch, spec.xdpos.epoch, spec.xdpos.gap).unwrap()
}

/// The QC gap is the parent's epoch. The seal gap is the header's own epoch, which at a
/// switch is the new one. A legacy `pqDevnet` chain refuses only a gap above the V2 switch.
fn qc_and_seal_gaps(
    spec: &ChainSpec,
    h: &xone_primitives::Header,
    parent_switch: u64,
) -> (u64, u64) {
    let v2 = spec.xdpos.v2.as_ref().unwrap();
    let extra = h.extra_fields_v2().unwrap();
    let (is_switch, _) = xone_consensus::v2::epoch_switch::is_epoch_switch(
        v2,
        spec.xdpos.epoch,
        h.number,
        Some(&extra),
    )
    .unwrap();
    let seal_switch = if is_switch { h.number } else { parent_switch };
    (
        parent_gap(spec, parent_switch),
        parent_gap(spec, seal_switch),
    )
}

fn is_missing(err: &Result<(), HeaderError>, gap: u64) -> bool {
    matches!(
        err,
        Err(HeaderError::SwitchDerivation(xone_consensus::v2::Error::Missing { number, .. }))
            if *number == gap
    )
}

/// (e) With no key maps, an epoch before `pqConsensusBlock` still verifies as on a spec without
/// the flag. At or after that row the same header is refused (`Missing`).
#[test]
fn without_key_maps_a_pq_devnet_spec_verifies_as_today() {
    let mut checked = 0;
    let mut refused = 0;
    for net in ["apothem", "net2040"] {
        for v in vector::load_file(&vector::vectors_dir().join(format!("valid/{net}.jsonl"))) {
            if v.context.consensus != "v2" || !v.class.starts_with("v2") {
                continue;
            }
            let (h, parent) = (header_of(&v.header), header_of(&v.parent));
            let c = &v.context;
            let ctx = V2Context {
                masternodes: c.masternodes.clone(),
                penalties: c.penalties.clone(),
                next_validators: Vec::new(),
                parent_masternodes: (!c.parent_masternodes.is_empty())
                    .then(|| c.parent_masternodes.clone()),
                parent_epoch_switch: c.parent_epoch_switch.unwrap(),
                pq_keys: Default::default(),
            };
            let run = |spec: &ChainSpec| {
                HeaderVerifier::new(spec).verify(&h, &parent, c.now, &Context::V2(ctx.clone()))
            };
            let spec = devnet(&v);
            let sw = c.parent_epoch_switch.unwrap();
            let (qc_gap, seal_gap) = qc_and_seal_gaps(&spec, &h, sw);
            let plain = vector::spec_of(&v);
            assert_eq!(run(&before_consensus(&spec)), run(&plain), "{}", v.id);
            let got = run(&spec);
            if xone_consensus::v2::hybrid::keys_required(&spec, qc_gap) {
                assert!(is_missing(&got, qc_gap), "{}: {got:?}", v.id);
                refused += 1;
            } else if xone_consensus::v2::hybrid::keys_required(&spec, seal_gap) {
                assert!(is_missing(&got, seal_gap), "{}: {got:?}", v.id);
                refused += 1;
            } else {
                assert_eq!(got, run(&plain), "{}", v.id);
            }
            checked += 1;
        }
    }
    assert!(checked >= 20, "{checked}");
    assert!(refused >= 1, "no hybrid epoch in the corpus");

    let s = set();
    for v in vectors() {
        let spec = devnet(&v);
        let c = Case::new(v);
        let sw = c.v.context.parent_epoch_switch.unwrap();
        let h = c.make(
            &spec,
            &all(&s.old, Sig::Classical),
            &s.old,
            Sig::Classical,
            |_| {},
        );
        let ctx = c.ctx(&s, None, None);
        assert_eq!(
            c.verify(&before_consensus(&spec), &h, ctx.clone()),
            Ok(()),
            "{}",
            c.v.id
        );
        assert_eq!(
            c.verify(&vector::spec_of(&c.v), &h, ctx.clone()),
            Ok(()),
            "{}",
            c.v.id
        );
        let (qc_gap, seal_gap) = qc_and_seal_gaps(&spec, &h, sw);
        let got = c.verify(&spec, &h, ctx);
        if xone_consensus::v2::hybrid::keys_required(&spec, qc_gap) {
            assert!(is_missing(&got, qc_gap), "{}: {got:?}", c.v.id);
        } else if xone_consensus::v2::hybrid::keys_required(&spec, seal_gap) {
            assert!(is_missing(&got, seal_gap), "{}: {got:?}", c.v.id);
        } else {
            assert_eq!(got, Ok(()), "{}", c.v.id);
        }
    }
}

/// After `pqStrictBlock`, a classical seal is refused when the epoch has no seal keys.
/// The QC is hybrid against the loaded vote map, so the refusal is the seal.
#[test]
fn a_classical_seal_is_refused_when_the_strict_epoch_has_no_seal_keys() {
    let s = set();
    let v = vectors().remove(0);
    let mut spec = devnet(&v);
    spec.pq_strict_block = xone_chainspec::ForkBlock::At(0);
    let c = Case::new(v);
    let (qc_gap, seal_gap) =
        qc_and_seal_gaps(&spec, &c.header, c.v.context.parent_epoch_switch.unwrap());
    let gap = if xone_consensus::v2::hybrid::keys_required(&spec, qc_gap) {
        qc_gap
    } else {
        seal_gap
    };
    assert!(
        xone_consensus::v2::hybrid::keys_required(&spec, gap),
        "{qc_gap} {seal_gap}"
    );
    assert!(spec.is_pq_strict_switch(0));
    let (vote, _) = maps(&spec, &s);
    let h = c.make(
        &spec,
        &all(&s.old, Sig::Hybrid),
        &s.new,
        Sig::Classical,
        |_| {},
    );
    let err = c.verify(&spec, &h, c.ctx(&s, Some(vote), None));
    assert!(is_missing(&err, gap), "{err:?}");
}

/// (f) The same hybrid header, with the key maps given, is refused on the spec without
/// `pq_devnet` and on every named network.
#[test]
fn a_hybrid_header_is_refused_without_pq_devnet_and_on_every_named_network() {
    let s = set();
    let v = vectors().remove(0);
    let on = devnet(&v);
    let c = Case::new(v);
    let (vote, seal) = maps(&on, &s);
    let ctx = || c.ctx(&s, Some(vote.clone()), Some(seal.clone()));
    let h = c.make(&on, &all(&s.old, Sig::Hybrid), &s.new, Sig::Hybrid, |_| {});
    assert_eq!(c.verify(&on, &h, ctx()), Ok(()));

    let off = vector::spec_of(&c.v);
    assert!(!off.pq_devnet());
    // without `pq_devnet` the author of a hybrid seal is not recovered, as today
    assert!(block_author(&off, &h).is_err());
    assert_eq!(
        c.verify(&off, &h, ctx()),
        Err(HeaderError::ValidatorSignatureLength(HYBRID_SIG))
    );
    // with a classical seal the hybrid QC is refused by today's check
    let h_qc = c.make(
        &on,
        &all(&s.old, Sig::Hybrid),
        &s.new,
        Sig::Classical,
        |_| {},
    );
    assert_eq!(
        c.verify(&off, &h_qc, ctx()),
        Err(HeaderError::QcSignatureUnrecoverable)
    );
    // QNet (5051) is the one named network with the PQ rows; the others never take a hybrid header
    for n in Network::ALL.into_iter().filter(|n| *n != Network::Qnet) {
        let spec = n.spec();
        assert!(!spec.pq_devnet(), "{n:?}");
        assert!(c.verify(&spec, &h, ctx()).is_err(), "{n:?}");
        assert!(c.verify(&spec, &h_qc, ctx()).is_err(), "{n:?}");
    }
}
