#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! The V2 header verifier against the corpus blocks: QC signatures of real headers, the per-round
//! `minePeriod` spacing, and `Validators` and `Penalties` computed from the gap snapshot
//! instead of read from the context (no tolerant mode).

#[path = "../../../conformance/negative-gen/src/vector.rs"]
mod vector;

use alloy_primitives::{Address, Bytes, B256, U256};
use serde::Deserialize;
use vector::Vector;
use xone_chainspec::{ForkBlock, V2Config};
use xone_consensus::v1::checkpoint::addresses;
use xone_consensus::v2::{
    cert,
    epoch_switch::{self, SwitchQuery},
    gap_snapshot, Error,
};
use xone_consensus::verify::{Context, HeaderError, HeaderVerifier, V2Context};
use xone_primitives::Header;
use xone_state::{Account, StateRead};

fn header_of(b: &Bytes) -> Header {
    alloy_rlp::decode_exact(b).unwrap()
}

fn v2_vectors(classes: &[&str]) -> Vec<Vector> {
    let mut all = vec![];
    for net in ["apothem", "net2040"] {
        all.extend(vector::load_file(
            &vector::vectors_dir().join(format!("valid/{net}.jsonl")),
        ));
    }
    all.into_iter()
        .filter(|v| classes.contains(&v.class.as_str()))
        .collect()
}

fn ctx_of(v: &Vector) -> V2Context {
    let c = &v.context;
    V2Context {
        masternodes: c.masternodes.clone(),
        penalties: c.penalties.clone(),
        next_validators: Vec::new(),
        parent_masternodes: (!c.parent_masternodes.is_empty())
            .then(|| c.parent_masternodes.clone()),
        parent_epoch_switch: c.parent_epoch_switch.unwrap(),
    }
}

// ---------------------------------------------------------------- QC of real headers

/// (masternodes that signed the QC of `h`, its QC, threshold) for a V2 block whose parent is a V2 block.
fn qc_of(v: &Vector) -> Option<(Vec<Address>, xone_primitives::QuorumCert, f64)> {
    let (h, parent) = (header_of(&v.header), header_of(&v.parent));
    let spec = vector::spec_of(v);
    let v2 = spec.xdpos.v2.as_ref()?;
    if h.number <= v2.switch_block + 1 || parent.number <= v2.switch_block {
        return None;
    }
    let qc = h.extra_fields_v2().ok()?.quorum_cert;
    let thr = v2
        .config_at_round(qc.proposed_block_info.round)?
        .cert_threshold;
    Some((v.context.parent_masternodes.clone(), qc, thr))
}

#[test]
fn real_qcs_pass_and_their_mutations_fail_for_the_rule_that_applies() {
    let (mut positives, mut mutated) = (0, 0);
    for v in v2_vectors(&["v2", "v2_epoch", "sign"]) {
        let Some((mn, qc, thr)) = qc_of(&v) else {
            continue;
        };
        if qc.proposed_block_info.round == 0 {
            continue;
        }
        cert::verify_qc(&qc, &mn, thr).unwrap_or_else(|e| panic!("{}: {e}", v.id));
        positives += 1;
        if positives % 5 != 0 {
            continue;
        }
        mutated += 1;
        let need = cert::min_signers(mn.len(), thr).unwrap();
        // one signature short
        let mut short = qc.clone();
        short.signatures.truncate(need - 1);
        assert!(
            matches!(
                cert::verify_qc(&short, &mn, thr),
                Err(Error::BelowThreshold { .. })
            ),
            "{}",
            v.id
        );
        // one signature short, padded with repeats of the signatures it has
        let mut padded = short.clone();
        padded.signatures.extend(short.signatures.clone());
        assert!(
            matches!(
                cert::verify_qc(&padded, &mn, thr),
                Err(Error::BelowThreshold { .. })
            ),
            "{}",
            v.id
        );
        // one signer, many copies (F-2026-19525 in its simplest form)
        let mut one = qc.clone();
        one.signatures = vec![qc.signatures[0].clone(); mn.len() + 3];
        assert!(
            matches!(
                cert::verify_qc(&one, &mn, thr),
                Err(Error::BelowThreshold { .. })
            ),
            "{}",
            v.id
        );
        // the full QC with every signature twice still passes: repeats do not count, and do not hurt
        let mut twice = qc.clone();
        twice.signatures.extend(qc.signatures.clone());
        cert::verify_qc(&twice, &mn, thr).unwrap();
        // a signer outside the epoch's list
        let signer = xone_primitives::ecrecover(&cert::qc_digest(&qc), &qc.signatures[0]).unwrap();
        let without: Vec<Address> = mn.iter().filter(|a| **a != signer).copied().collect();
        assert!(
            matches!(
                cert::verify_qc(&qc, &without, thr),
                Err(Error::SignerNotMasternode(_))
            ),
            "{}",
            v.id
        );
    }
    assert!(positives >= 100, "{positives}");
    println!(
        "QC positives from the header corpus: {positives}; {mutated} of them with 5 mutations each"
    );
}

// ---------------------------------------------------------------- minePeriod

fn spaced_vectors() -> Vec<Vector> {
    v2_vectors(&["v2", "v2_epoch", "sign"])
        .into_iter()
        .filter(|v| {
            let spec = vector::spec_of(v);
            header_of(&v.parent).number > spec.xdpos.v2.as_ref().unwrap().switch_block
        })
        .collect()
}

fn run(v: &Vector, spec: &xone_chainspec::ChainSpec, h: &Header) -> Result<(), HeaderError> {
    HeaderVerifier::new(spec).verify(
        h,
        &header_of(&v.parent),
        v.context.now,
        &Context::V2(ctx_of(v)),
    )
}

#[test]
fn a_v2_block_closer_to_its_parent_than_the_min_period_of_its_round_is_rejected() {
    let vs = spaced_vectors();
    assert!(vs.len() >= 100);
    for v in &vs {
        let spec = vector::spec_of(v);
        let (h, parent) = (header_of(&v.header), header_of(&v.parent));
        let round = h.extra_fields_v2().unwrap().round;
        let period = spec
            .xdpos
            .v2
            .as_ref()
            .unwrap()
            .config_at_round(round)
            .unwrap()
            .mine_period;
        let mut early = h.clone();
        early.timestamp = parent.timestamp + period - 1;
        assert!(
            matches!(
                run(v, &spec, &early),
                Err(HeaderError::InvalidTimestamp { .. })
            ),
            "{}: {:?}",
            v.id,
            run(v, &spec, &early)
        );
        // exactly the period passes this check (the seal then no longer matches: another error)
        early.timestamp = parent.timestamp + period;
        assert!(
            !matches!(
                run(v, &spec, &early),
                Err(HeaderError::InvalidTimestamp { .. })
            ),
            "{}",
            v.id
        );
    }
}

/// Exact validation (R3.3): a context without the parent's masternodes, when the parent is not the V1 switch
/// block, is a typed `MissingMasternodes`, never an empty list (geth `verifyQC` fails on a missing
/// `getEpochSwitchInfo`, `engine_v2/utils.go`). The same blocks pass with the list.
#[test]
fn a_missing_parent_masternode_list_is_a_typed_error_not_an_empty_list() {
    let vs = spaced_vectors();
    assert!(vs.len() >= 100);
    for v in &vs {
        let spec = vector::spec_of(v);
        let (h, parent) = (header_of(&v.header), header_of(&v.parent));
        let verifier = HeaderVerifier::new(&spec);
        let ctx = ctx_of(v);
        assert!(ctx.parent_masternodes.is_some(), "{}", v.id);
        assert_eq!(
            verifier.verify(&h, &parent, v.context.now, &Context::V2(ctx.clone())),
            Ok(()),
            "{}",
            v.id
        );
        let missing = V2Context {
            parent_masternodes: None,
            ..ctx
        };
        assert_eq!(
            verifier.verify(&h, &parent, v.context.now, &Context::V2(missing)),
            Err(HeaderError::MissingMasternodes),
            "{}",
            v.id
        );
    }
}

#[test]
fn the_min_period_is_the_one_of_the_round_of_the_block() {
    for v in spaced_vectors().iter().take(40) {
        let mut spec = vector::spec_of(v);
        let h = header_of(&v.header);
        let round = h.extra_fields_v2().unwrap().round;
        let gap = h.timestamp - header_of(&v.parent).timestamp;
        let v2 = spec.xdpos.v2.as_mut().unwrap();
        // a config that starts at this round and asks for more than the block has
        v2.configs.insert(
            round,
            V2Config {
                mine_period: gap + 1,
                cert_threshold: 0.667,
                max_masternodes: 108,
                ..V2Config::default()
            },
        );
        let got = run(v, &spec, &h);
        assert!(
            matches!(got, Err(HeaderError::InvalidTimestamp { period, .. }) if period == gap + 1),
            "{}: {got:?}",
            v.id
        );
        // one that starts the round after does not apply to this block
        let v2 = spec.xdpos.v2.as_mut().unwrap();
        let cfg = v2.configs.remove(&round).unwrap();
        v2.configs.insert(round + 1, cfg);
        assert_eq!(run(v, &spec, &h), Ok(()), "{}", v.id);
    }
}

// ---------------------------------------------------------------- Validators and Penalties computed at a switch

struct Words(std::collections::BTreeMap<B256, U256>);
impl StateRead for Words {
    fn account(&self, _: Address) -> Option<Account> {
        None
    }
    fn storage(&self, _: Address, slot: B256) -> U256 {
        self.0.get(&slot).copied().unwrap_or_default()
    }
}

#[derive(Deserialize)]
struct GapOut {
    switches: Vec<Rec>,
    bootstrap: Boot,
}
#[derive(Deserialize)]
struct Rec {
    number: u64,
    gap: u64,
    words: Vec<(B256, B256)>,
}
#[derive(Deserialize)]
struct Boot {
    switch_extra: Bytes,
}

fn gap_file(net: &str) -> GapOut {
    let p = format!(
        "{}/../../conformance/vectors/v2/gap-{net}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// The derive function of a vector: pool from the gap block words, penalties of the header (the
/// archive sample has no epoch window for these blocks; the penalty engine has its own vectors).
fn derive_for<'a>(
    spec: &'a xone_chainspec::ChainSpec,
    g: &'a GapOut,
    number: u64,
    header_penalties: Vec<Address>,
    edit: impl Fn(&mut Vec<(B256, B256)>) + 'a,
) -> impl Fn(&SwitchQuery) -> Result<epoch_switch::Expected, Error> + 'a {
    move |q: &SwitchQuery| {
        let v2 = spec.xdpos.v2.as_ref().unwrap();
        let rec = g
            .switches
            .iter()
            .find(|r| r.number == number)
            .ok_or(Error::Missing {
                what: "gap vector",
                number,
            })?;
        let pool = if gap_snapshot::uses_v1_list(number, spec.xdpos.epoch, v2.switch_block)? {
            gap_snapshot::bootstrap(&g.bootstrap.switch_extra, v2.switch_block)?
        } else {
            let mut words = rec.words.clone();
            edit(&mut words);
            let state = Words(
                words
                    .iter()
                    .map(|(k, v)| (*k, U256::from_be_bytes(v.0)))
                    .collect(),
            );
            gap_snapshot::build(&state, rec.gap)?
        };
        epoch_switch::lists(spec, q, &pool, |_| Ok(header_penalties.clone()))
    }
}

fn switch_vectors() -> Vec<Vector> {
    v2_vectors(&["v2_epoch"])
}

#[test]
fn a_switch_header_is_accepted_when_its_lists_are_computed_from_the_gap_snapshot() {
    let (mut n, mut ordered) = (0, 0);
    for net in ["apothem", "net2040"] {
        let g = gap_file(net);
        for v in switch_vectors().iter().filter(|v| v.network == net) {
            let (h, parent) = (header_of(&v.header), header_of(&v.parent));
            let spec = vector::spec_of(v);
            let derive = derive_for(&spec, &g, v.number, v.context.penalties.clone(), |_| {});
            let verifier = HeaderVerifier::new(&spec);
            verifier
                .verify_derived(&h, &parent, v.context.now, &ctx_of(v), &derive)
                .unwrap_or_else(|e| panic!("{}: {e}", v.id));
            n += 1;
            // and with the validator order enforced, which only passes if the derived order is the header's
            let mut ordered_spec = spec.clone();
            ordered_spec.validator_order = ForkBlock::At(0);
            let derive = derive_for(
                &ordered_spec,
                &g,
                v.number,
                v.context.penalties.clone(),
                |_| {},
            );
            HeaderVerifier::new(&ordered_spec)
                .verify_derived(&h, &parent, v.context.now, &ctx_of(v), &derive)
                .unwrap_or_else(|e| panic!("{} ordered: {e}", v.id));
            ordered += 1;
        }
    }
    assert!(n >= 25, "{n}");
    println!("switch headers accepted with derived lists: {n} ({ordered} with the order enforced)");
}

#[test]
fn a_wrong_derived_list_rejects_the_switch_block() {
    let mut checked = 0;
    for net in ["apothem", "net2040"] {
        let g = gap_file(net);
        for v in switch_vectors().iter().filter(|v| v.network == net) {
            let spec = vector::spec_of(v);
            let v2 = spec.xdpos.v2.as_ref().unwrap();
            if gap_snapshot::uses_v1_list(v.number, spec.xdpos.epoch, v2.switch_block).unwrap() {
                continue;
            }
            let (h, parent) = (header_of(&v.header), header_of(&v.parent));
            let verifier = HeaderVerifier::new(&spec);
            // a masternode of the header whose candidate slot is emptied before the gap block
            let victim = h.validators[..20].to_vec();
            let drop_victim = move |w: &mut Vec<(B256, B256)>| {
                for (_, val) in w.iter_mut() {
                    if val.0[12..] == victim[..] && val.0[..12] == [0; 12] {
                        *val = B256::ZERO;
                        return;
                    }
                }
            };
            let derive = derive_for(
                &spec,
                &g,
                v.number,
                v.context.penalties.clone(),
                drop_victim,
            );
            let got = verifier.verify_derived(&h, &parent, v.context.now, &ctx_of(v), &derive);
            assert_eq!(got, Err(HeaderError::ValidatorsNotLegit), "{}", v.id);
            // missing gap state is an error, never an empty or a trusted list
            let missing = |_: &SwitchQuery| {
                Err(Error::Missing {
                    what: "0x88 candidates",
                    number: 0,
                })
            };
            let got = verifier.verify_derived(&h, &parent, v.context.now, &ctx_of(v), &missing);
            assert!(
                matches!(
                    got,
                    Err(HeaderError::SwitchDerivation(Error::Missing { .. }))
                ),
                "{}: {got:?}",
                v.id
            );
            // a penalty list that is not the header's
            let extra_pen = |q: &SwitchQuery| {
                let mut e =
                    derive_for(&spec, &g, v.number, v.context.penalties.clone(), |_| {})(q)?;
                e.penalties.push(Address::repeat_byte(7));
                Ok(e)
            };
            let got = verifier.verify_derived(&h, &parent, v.context.now, &ctx_of(v), &extra_pen);
            assert_eq!(got, Err(HeaderError::PenaltiesNotLegit), "{}", v.id);
            // the order of the validators, once enforced
            let mut ordered = spec.clone();
            ordered.validator_order = ForkBlock::At(0);
            let reversed = |q: &SwitchQuery| {
                let mut e =
                    derive_for(&ordered, &g, v.number, v.context.penalties.clone(), |_| {})(q)?;
                e.validators.reverse();
                Ok(e)
            };
            if h.validators.len() > 20 {
                let got = HeaderVerifier::new(&ordered).verify_derived(
                    &h,
                    &parent,
                    v.context.now,
                    &ctx_of(v),
                    &reversed,
                );
                assert_eq!(got, Err(HeaderError::ValidatorsOrder), "{}", v.id);
            }
            checked += 1;
        }
    }
    assert!(checked >= 20, "{checked}");
}

// ---------------------------------------------------------------- the penalties compare

/// geth `extractAddressFromBytes` (`consensus/XDPoS/xdpos.go:2720`) reads whole 20-byte addresses
/// and drops a trailing partial one, and the switch header's `Penalties` compare keeps that
/// leniency (`v1/checkpoint.rs` `addresses`, `chunks_exact`): 5 trailing bytes do not change the
/// list, a whole extra address that is not in it is `PenaltiesNotLegit`. The header is re-sealed by
/// a local key with its lists replaced, so the seal never decides which case fails.
#[test]
fn a_trailing_partial_address_is_dropped_before_the_penalties_compare() {
    let key = k256::ecdsa::SigningKey::from_slice(
        &alloy_primitives::keccak256(b"penalties-trailing")[..],
    )
    .unwrap();
    let me = address_of(&key);
    let mut checked = 0;
    for v in switch_vectors() {
        let (h, parent) = (header_of(&v.header), header_of(&v.parent));
        if h.penalties.is_empty() {
            continue;
        }
        let spec = vector::spec_of(&v);
        let mut ctx = ctx_of(&v);
        // The one masternode, so the leader of the round is this key and only the list under test
        // decides the outcome.
        ctx.masternodes = vec![me];
        ctx.penalties = addresses(&h.penalties);
        let seal = |h: &mut Header| {
            h.coinbase = me;
            h.validators = Bytes::from(me.0.to_vec());
            h.validator = sign_with(&key, &spec.v2_sig_hash(h));
        };
        let run_with = |h: &Header| {
            HeaderVerifier::new(&spec).verify(h, &parent, v.context.now, &Context::V2(ctx.clone()))
        };

        let mut base = h.clone();
        seal(&mut base);
        assert_eq!(run_with(&base), Ok(()), "{}", v.id);

        let mut partial = base.clone();
        partial.penalties = Bytes::from([partial.penalties.to_vec(), vec![0xab; 5]].concat());
        seal(&mut partial);
        assert_eq!(
            run_with(&partial),
            Ok(()),
            "{}: a trailing partial address must be dropped",
            v.id
        );

        let mut whole = base.clone();
        whole.penalties = Bytes::from(
            [
                whole.penalties.to_vec(),
                Address::repeat_byte(0xee).0.to_vec(),
            ]
            .concat(),
        );
        seal(&mut whole);
        assert_eq!(
            run_with(&whole),
            Err(HeaderError::PenaltiesNotLegit),
            "{}",
            v.id
        );
        checked += 1;
    }
    assert!(checked >= 5, "{checked}");
    println!(
        "penalties compare: {checked} switch headers, a partial address dropped, a whole one not"
    );
}

/// F-2026-19601, geth xdc.24 `balSealBlock`: the real net2040 headers above Amsterdam carry
/// `BlockAccessListHash` and were sealed without it. They verify with the setting unset and before its
/// block, and the seal of each is refused from the block on (the digest then binds the field, so the
/// signature recovers another key).
#[test]
fn audit_f19601_a_header_sealed_without_the_bal_hash_is_refused_from_bal_seal_block() {
    let mut n = 0;
    for v in spaced_vectors() {
        let h = header_of(&v.header);
        if h.block_access_list_hash.is_none() {
            continue;
        }
        let spec = vector::spec_of(&v);
        assert!(run(&v, &spec, &h).is_ok(), "{}: unset", v.id);
        let set = |at: u64| {
            let mut s = spec.clone();
            s.xdpos.v2.as_mut().unwrap().bal_seal_block = Some(at);
            s
        };
        assert!(run(&v, &set(h.number + 1), &h).is_ok(), "{}: before", v.id);
        assert!(run(&v, &set(h.number), &h).is_err(), "{}: at", v.id);
        assert!(run(&v, &set(0), &h).is_err(), "{}: from 0", v.id);
        n += 1;
    }
    assert!(n >= 1, "no net2040 header with a block access list hash");
    println!("bal seal block: {n} headers");
}

#[test]
fn epoch_switch_lists_only_skips_penalties_on_switch_block_plus_one() {
    let spec = xone_chainspec::apothem();
    let v2 = spec.xdpos.v2.as_ref().unwrap();
    let pool = vec![
        Address::repeat_byte(1),
        Address::repeat_byte(2),
        Address::repeat_byte(3),
    ];
    let snap = gap_snapshot::SnapshotV2 {
        number: v2.switch_block,
        candidates: pool.clone(),
    };
    let pen = pool[0];
    let query_at = |number: u64| SwitchQuery {
        number,
        parent: B256::ZERO,
        round: v2.switch_block + 1,
        parent_round: 0,
        parent_masternodes: vec![],
    };
    let first = epoch_switch::lists(&spec, &query_at(v2.switch_block + 1), &snap, |_| {
        Ok(vec![pen])
    })
    .unwrap();
    assert!(first.penalties.is_empty());
    assert!(first.validators.contains(&pen));

    for other in [
        v2.switch_block - 1,
        v2.switch_block,
        v2.switch_block + spec.xdpos.epoch + 1,
    ] {
        let res = epoch_switch::lists(&spec, &query_at(other), &snap, |_| Ok(vec![pen])).unwrap();
        assert_eq!(res.penalties, vec![pen], "number={other}");
        assert!(!res.validators.contains(&pen), "number={other}");
    }
}

#[test]
fn v2_header_boundary_checks_kill_remaining_mutants() {
    let vs = spaced_vectors();
    let v = &vs[0];
    let spec = vector::spec_of(v);
    let (h, parent) = (header_of(&v.header), header_of(&v.parent));
    let verifier = HeaderVerifier::new(&spec);
    let ctx = Context::V2(ctx_of(v));

    // exact now boundary passes (`h.timestamp > now` vs `>=`)
    assert_eq!(verifier.verify(&h, &parent, h.timestamp, &ctx), Ok(()));
    assert!(matches!(
        verifier.verify(&h, &parent, h.timestamp - 1, &ctx),
        Err(HeaderError::FutureBlock { .. })
    ));

    // gas_used == gas_limit passes the gas check (`>` vs `>=`)
    let mut full_gas = h.clone();
    full_gas.gas_used = full_gas.gas_limit;
    assert!(!matches!(
        verifier.verify(&full_gas, &parent, v.context.now, &ctx),
        Err(HeaderError::GasUsedExceedsLimit { .. })
    ));

    // parent_link arithmetic: h.number = 4 requires parent.number = 3 (`h.number - 1` vs `h.number / 1`)
    // a valid pre-Merge London header, so only the parent link is under test.
    let p3 = Header {
        number: 3,
        gas_limit: 30_000_000,
        gas_used: 15_000_000,
        base_fee: Some(U256::from(1_000_000_000u64)),
        ..Header::default()
    };
    let mut c4 = Header {
        number: 4,
        parent_hash: p3.hash(),
        ethereum_layout: true,
        difficulty: U256::from(1),
        gas_limit: 30_000_000,
        base_fee: p3.base_fee,
        timestamp: 1,
        ..Header::default()
    };
    c4.difficulty = xone_consensus::verify::calc_difficulty(
        &xone_chainspec::EthereumNetwork::Sepolia.spec().unwrap(),
        &c4,
        &p3,
    );
    let eth_spec = xone_chainspec::EthereumNetwork::Sepolia.spec().unwrap();
    assert_eq!(
        HeaderVerifier::new(&eth_spec).verify(&c4, &p3, u64::MAX, &ctx),
        Ok(())
    );
    let p4 = Header {
        number: 4,
        ..Header::default()
    };
    let c4_bad = Header {
        parent_hash: p4.hash(),
        ..c4
    };
    assert!(matches!(
        HeaderVerifier::new(&eth_spec).verify(&c4_bad, &p4, u64::MAX, &ctx),
        Err(HeaderError::UnknownAncestor(3))
    ));

    // epoch switch header must carry zero nonce (`!=` vs `==`)
    let ev = v2_vectors(&["v2_epoch"])
        .into_iter()
        .find(|ev| {
            header_of(&ev.parent).number
                > vector::spec_of(ev).xdpos.v2.as_ref().unwrap().switch_block
        })
        .unwrap();
    let espec = vector::spec_of(&ev);
    let (mut eh, ep) = (header_of(&ev.header), header_of(&ev.parent));
    eh.nonce = xone_primitives::BlockNonce(alloy_primitives::B64::repeat_byte(0xff));
    assert_eq!(
        HeaderVerifier::new(&espec).verify(&eh, &ep, ev.context.now, &Context::V2(ctx_of(&ev))),
        Err(HeaderError::InvalidCheckpointVote)
    );
}

// ---------------------------------------------------------------- the gas-limit floor

/// The floor of 5000 gas (`params.MinGasLimit`, the second half of geth `VerifyGaslimit`,
/// `consensus/misc/gaslimit.go:26-37`) on the XDC path: `verify_v2` is where it runs for an
/// XDPoS-sealed header. A header at 4999 is `GasLimitTooLow` while the bound still allows the move.
/// The parent is set to the floor for the case, because the bound (`|parent - have| < parent /
/// 1024`) refuses a 420,000,000 parent's 4999 first, as geth's order does.
#[test]
fn the_v2_gas_limit_floor_of_5000_is_enforced_on_the_xdc_path() {
    let v = spaced_vectors().into_iter().next().expect("a V2 vector");
    let spec = vector::spec_of(&v);
    let (h, parent) = (header_of(&v.header), header_of(&v.parent));
    let ctx = Context::V2(ctx_of(&v));
    let verifier = HeaderVerifier::new(&spec);
    let at = |limit: u64, have: u64| {
        let mut p = parent.clone();
        p.gas_limit = limit;
        let mut h = h.clone();
        h.parent_hash = p.hash();
        h.gas_limit = have;
        (h, p)
    };

    // |5002 - 4999| = 3 < 5002 / 1024 = 4: only the floor can refuse this one.
    let (low, p) = at(5002, 4999);
    assert_eq!(
        verifier.verify(&low, &p, v.context.now, &ctx),
        Err(HeaderError::GasLimitTooLow(4999)),
        "{}",
        v.id
    );
    // 5000 is the floor: it passes this check and fails on the QC, whose parent is no longer the
    // sealed one.
    let (at_floor, p) = at(5002, 5000);
    let got = verifier.verify(&at_floor, &p, v.context.now, &ctx);
    assert!(
        !matches!(got, Err(HeaderError::GasLimitTooLow(_))),
        "{}: {got:?}",
        v.id
    );
    // Past the bound the bound answers first, which is geth's order of the two checks.
    let (bound, p) = at(5003, 4999);
    assert_eq!(
        verifier.verify(&bound, &p, v.context.now, &ctx),
        Err(HeaderError::InvalidGasLimit {
            have: 4999,
            parent: 5003
        }),
        "{}",
        v.id
    );
}

// ---------------------------------------------------------------- signer and coinbase

/// A recoverable signature `r || s || v` of `digest` by a local test key (not a validator key).
fn sign_with(key: &k256::ecdsa::SigningKey, digest: &B256) -> Bytes {
    let (sig, id) = key.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut b = sig.to_bytes().to_vec();
    b.push(id.to_byte());
    b.into()
}

fn address_of(key: &k256::ecdsa::SigningKey) -> Address {
    let point = key.verifying_key().to_encoded_point(false);
    Address::from_slice(&alloy_primitives::keccak256(&point.as_bytes()[1..])[12..])
}

/// t74u: a snap-synced node must refuse a block from a signer outside the epoch's masternodes and a
/// block whose coinbase is not its signer. On real Apothem and net2040 V2 headers: the header passes
/// as recorded; with the coinbase changed and the seal kept, it is refused; re-sealed by a key that is
/// not a masternode, it is refused with `ValidatorNotWithinMasternodes`; re-sealed by a key that is in
/// the list while the coinbase names another masternode, it is refused with
/// `CoinbaseAndValidatorMismatch`.
#[test]
fn a_v2_block_from_a_non_masternode_or_with_a_wrong_coinbase_is_refused() {
    let outsider =
        k256::ecdsa::SigningKey::from_slice(&alloy_primitives::keccak256(b"t74u-outsider")[..])
            .unwrap();
    let insider =
        k256::ecdsa::SigningKey::from_slice(&alloy_primitives::keccak256(b"t74u-insider")[..])
            .unwrap();
    let (outsider_addr, insider_addr) = (address_of(&outsider), address_of(&insider));
    let mut per_net = std::collections::BTreeMap::<String, usize>::new();
    for v in spaced_vectors() {
        let Some(signer) = v.oracle.signer else {
            continue;
        };
        if per_net.get(&v.network).copied().unwrap_or(0) >= 25 {
            continue;
        }
        let spec = vector::spec_of(&v);
        let h = header_of(&v.header);
        if !h.validators.is_empty() {
            continue;
        }
        assert_eq!(h.coinbase, signer, "{}", v.id);
        run(&v, &spec, &h).unwrap_or_else(|e| panic!("{}: recorded header refused: {e}", v.id));
        *per_net.entry(v.network.clone()).or_default() += 1;

        // 1. another masternode as coinbase, the recorded seal kept
        let other = *v
            .context
            .masternodes
            .iter()
            .find(|a| **a != signer)
            .unwrap();
        let mut wrong = h.clone();
        wrong.coinbase = other;
        let r = run(&v, &spec, &wrong);
        assert!(
            matches!(
                r,
                Err(HeaderError::ValidatorNotWithinMasternodes(_)
                    | HeaderError::CoinbaseAndValidatorMismatch { .. })
            ),
            "{}: wrong coinbase {r:?}",
            v.id
        );

        // 2. sealed by a key outside the masternodes (coinbase is that key)
        let mut foreign = h.clone();
        foreign.coinbase = outsider_addr;
        foreign.validator = sign_with(&outsider, &spec.v2_sig_hash(&foreign));
        let r = run(&v, &spec, &foreign);
        assert!(
            matches!(r, Err(HeaderError::ValidatorNotWithinMasternodes(a)) if a == outsider_addr),
            "{}: non-masternode signer {r:?}",
            v.id
        );

        // 3. sealed by a key in the list, coinbase still the recorded masternode
        let mut ctx = ctx_of(&v);
        ctx.masternodes.push(insider_addr);
        let mut swapped = h.clone();
        swapped.validator = sign_with(&insider, &spec.v2_sig_hash(&swapped));
        let r = HeaderVerifier::new(&spec).verify(
            &swapped,
            &header_of(&v.parent),
            v.context.now,
            &Context::V2(ctx),
        );
        assert!(
            matches!(
                r,
                Err(HeaderError::CoinbaseAndValidatorMismatch { coinbase, validator })
                    if coinbase == signer && validator == insider_addr
            ),
            "{}: coinbase not the signer {r:?}",
            v.id
        );
    }
    for net in ["apothem", "net2040"] {
        assert!(
            per_net.get(net).copied().unwrap_or(0) >= 5,
            "{net}: {per_net:?}"
        );
    }
    println!("signer/coinbase negatives on real V2 headers: {per_net:?}");
}

// ---------------------------------------------------------------- unsealed fields

/// A pre-Amsterdam XDC V2 header must not carry post-merge optional fields.
/// Appending `withdrawals_hash` still RLP-decodes and changes the hash, but
/// `HeaderVerifier::verify` refuses it as unsealed.
#[test]
fn a_valid_v2_header_with_an_appended_withdrawals_hash_is_refused_as_unsealed_fields() {
    let v = spaced_vectors().into_iter().next().expect("a vector");
    let spec = vector::spec_of(&v);
    let h = header_of(&v.header);
    assert!(h.withdrawals_hash.is_none());
    run(&v, &spec, &h).unwrap();

    let mut mutated = h.clone();
    mutated.withdrawals_hash = Some(B256::repeat_byte(0x56));
    let decoded: Header = alloy_rlp::decode_exact(alloy_rlp::encode(&mutated)).unwrap();
    assert_ne!(decoded.hash(), h.hash());
    assert!(
        matches!(run(&v, &spec, &decoded), Err(HeaderError::UnsealedFields)),
        "appended withdrawals_hash: {:?}",
        run(&v, &spec, &decoded)
    );
}

// ---------------------------------------------------------------- seal malleability

/// the `(r, N-s, v^1)` twin of a V2 seal recovers the same signer and gives another
/// block hash. geth `verifyMsgSignature` refuses it (`hasLowS`); so must the header verifier.
#[test]
fn a_high_s_twin_of_a_v2_seal_is_refused() {
    let mut checked = 0;
    for v in spaced_vectors().into_iter().take(10) {
        let spec = vector::spec_of(&v);
        let h = header_of(&v.header);
        run(&v, &spec, &h).unwrap_or_else(|e| panic!("{}: recorded header refused: {e}", v.id));

        let sig = k256::ecdsa::Signature::from_slice(&h.validator[..64]).unwrap();
        let (r, s) = sig.split_scalars();
        let high = k256::ecdsa::Signature::from_scalars(r.to_bytes(), (-s).to_bytes()).unwrap();
        let mut twin = h.clone();
        let mut seal = high.to_bytes().to_vec();
        seal.push(h.validator[64] ^ 1);
        twin.validator = seal.into();
        assert_eq!(
            twin.v2_signer().unwrap(),
            h.v2_signer().unwrap(),
            "{}",
            v.id
        );
        assert_ne!(twin.hash(), h.hash());
        let r = run(&v, &spec, &twin);
        assert!(
            matches!(r, Err(HeaderError::ValidatorSignatureHighS)),
            "{}: high-S twin {r:?}",
            v.id
        );
        checked += 1;
    }
    assert!(checked >= 5);
}

// ---------------------------------------------------------------- QC binds the parent

/// a V2 header whose QC names the grandparent instead of the parent is refused with
/// `QcEpochInfo`, as the pinned geth `VerifyBlockInfo` refuses it against the resolved parent. This
/// is stricter than canonical single-header import (`verifyQC` with `parents = nil`), a deliberate
/// deviation recorded on `verify_qc`. Covered within an epoch and across an epoch boundary (the
/// header or its parent is an epoch-switch block, so the grandparent is in the previous epoch).
#[test]
fn a_qc_for_the_grandparent_is_refused() {
    let (mut same, mut boundary) = (0, 0);
    for v in spaced_vectors() {
        let spec = vector::spec_of(&v);
        let (h, parent) = (header_of(&v.header), header_of(&v.parent));
        let at_boundary = v.class == "v2_epoch" || ctx_of(&v).parent_epoch_switch == parent.number;
        if (at_boundary && boundary >= 10) || (!at_boundary && same >= 10) {
            continue;
        }
        run(&v, &spec, &h).unwrap_or_else(|e| panic!("{}: recorded header refused: {e}", v.id));
        let mut extra = h.extra_fields_v2().unwrap();
        let info = &mut extra.quorum_cert.proposed_block_info;
        info.hash = parent.parent_hash;
        info.number = parent.number - 1;
        info.round -= 1;
        let mut skip = h.clone();
        skip.extra_data = extra.encode_extra().into();
        let r = run(&v, &spec, &skip);
        assert!(
            matches!(r, Err(HeaderError::QcEpochInfo)),
            "{}: QC for the grandparent {r:?}",
            v.id
        );
        if at_boundary {
            boundary += 1;
        } else {
            same += 1;
        }
    }
    assert!(
        same >= 5 && boundary >= 1,
        "same epoch {same}, boundary {boundary}"
    );
}

// ---------------------------------------------------------------- empty masternode list

/// a V2 header verified against an empty masternode list for its epoch is a typed
/// error, never accepted and never a panic. On an ordinary block the guard gives
/// `EmptyMasternodes`. At an epoch switch the header's non-empty `Validators` no longer match the
/// empty list, so the switch is refused one check earlier with `ValidatorsNotLegit`.
#[test]
fn an_empty_masternode_list_is_refused_with_a_typed_error() {
    let (mut ordinary, mut switch) = (0, 0);
    for v in spaced_vectors() {
        let spec = vector::spec_of(&v);
        let (h, parent) = (header_of(&v.header), header_of(&v.parent));
        let at_switch = !h.validators.is_empty();
        if (at_switch && switch >= 5) || (!at_switch && ordinary >= 5) {
            continue;
        }
        run(&v, &spec, &h).unwrap_or_else(|e| panic!("{}: recorded header refused: {e}", v.id));
        let ctx = V2Context {
            masternodes: Vec::new(),
            ..ctx_of(&v)
        };
        let r = HeaderVerifier::new(&spec).verify(&h, &parent, v.context.now, &Context::V2(ctx));
        let want = if at_switch {
            switch += 1;
            HeaderError::ValidatorsNotLegit
        } else {
            ordinary += 1;
            HeaderError::EmptyMasternodes
        };
        assert_eq!(r, Err(want), "{}", v.id);
    }
    assert!(ordinary >= 5 && switch >= 1, "{ordinary} {switch}");
}

// ---------------------------------------------------------------- QC block info

fn test_key(tag: &[u8]) -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_slice(&alloy_primitives::keccak256(tag)[..]).unwrap()
}

/// `h` with its QC edited by `edit` and re-signed by `key` alone, then sealed by `key` under `spec`
/// with `key` as coinbase. With `key` the only masternode of the parent and of the block, every
/// check passes unless the edit breaks one.
fn remake(
    spec: &xone_chainspec::ChainSpec,
    h: &Header,
    key: &k256::ecdsa::SigningKey,
    edit: impl FnOnce(&mut xone_primitives::ExtraFieldsV2),
) -> Header {
    let mut extra = h.extra_fields_v2().unwrap();
    edit(&mut extra);
    let qc = &mut extra.quorum_cert;
    qc.signatures = vec![sign_with(key, &cert::qc_digest(qc))];
    let mut out = h.clone();
    out.extra_data = extra.encode_extra().into();
    out.coinbase = address_of(key);
    out.validator = sign_with(key, &spec.v2_sig_hash(&out));
    out
}

/// On ordinary V2 headers whose QC and seal are re-made by a stand-in key (the only masternode),
/// the twin with the true block info passes and the QC edited by `edit` (signatures valid over the
/// edited block info) is refused with `want(parent)`.
fn qc_edit_is_refused(
    edit: impl Fn(&Header, &mut xone_primitives::BlockInfo),
    want: impl Fn(&Header) -> HeaderError,
) {
    let key = test_key(b"hunt-qc-block-info");
    let me = address_of(&key);
    let mut checked = 0;
    for v in spaced_vectors()
        .into_iter()
        .filter(|v| v.class == "v2")
        .take(10)
    {
        let spec = vector::spec_of(&v);
        let (h, parent) = (header_of(&v.header), header_of(&v.parent));
        let ctx = V2Context {
            masternodes: vec![me],
            parent_masternodes: Some(vec![me]),
            ..ctx_of(&v)
        };
        let verify = |h: &Header| {
            HeaderVerifier::new(&spec).verify(h, &parent, v.context.now, &Context::V2(ctx.clone()))
        };
        assert_eq!(verify(&remake(&spec, &h, &key, |_| {})), Ok(()), "{}", v.id);
        let bad = remake(&spec, &h, &key, |e| {
            edit(&parent, &mut e.quorum_cert.proposed_block_info);
        });
        assert_eq!(verify(&bad), Err(want(&parent)), "{}", v.id);
        checked += 1;
    }
    assert!(checked >= 5, "{checked}");
}

// (block number): a QC that names the parent hash with the number of the
/// grandparent is `QcBlockNumber`.
#[test]
fn a_qc_whose_number_is_not_the_parent_is_refused() {
    qc_edit_is_refused(
        |p, info| info.number = p.number - 1,
        |p| HeaderError::QcBlockNumber {
            want: p.number,
            got: p.number - 1,
        },
    );
}

// (switch round): the first V2 block's QC names the V2 switch block, whose round is 0
/// by rule. A QC for it with round 1 is `QcSwitchRound(1)`; round 0 passes. The switch block's
/// `extraData` is rewritten to list the stand-in key as its only masternode, so the QC signature is
/// valid and only the round is wrong.
#[test]
fn a_qc_for_the_switch_block_with_a_non_zero_round_is_refused() {
    let key = test_key(b"hunt-313-switch");
    let me = address_of(&key);
    let mut checked = 0;
    for v in v2_vectors(&["v2_switch"]) {
        let spec = vector::spec_of(&v);
        let switch_block = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let (h, mut parent) = (header_of(&v.header), header_of(&v.parent));
        if parent.number != switch_block {
            continue;
        }
        // V1 checkpoint extra: vanity, the masternodes, the seal
        let x = &parent.extra_data;
        parent.extra_data = [&x[..32], me.as_slice(), &x[x.len() - 65..]]
            .concat()
            .into();
        let mut h = h.clone();
        h.parent_hash = parent.hash();
        h.validators = me.to_vec().into();
        h.penalties = Bytes::new();
        let ctx = V2Context {
            masternodes: vec![me],
            penalties: Vec::new(),
            parent_masternodes: None,
            ..ctx_of(&v)
        };
        let verify = |round: u64, qc_round: u64| {
            let h = remake(&spec, &h, &key, |e| {
                e.round = round;
                e.quorum_cert.proposed_block_info.hash = parent.hash();
                e.quorum_cert.proposed_block_info.round = qc_round;
            });
            HeaderVerifier::new(&spec).verify(&h, &parent, v.context.now, &Context::V2(ctx.clone()))
        };
        assert_eq!(verify(2, 0), Ok(()), "{}", v.id);
        assert_eq!(verify(2, 1), Err(HeaderError::QcSwitchRound(1)), "{}", v.id);
        checked += 1;
    }
    assert!(checked >= 1, "{checked}");
}

// ---------------------------------------------------------------- subnet gap-plus-one lists

/// the subnet gap-plus-one rules. A real ordinary V2 header is verified as a subnet
/// header with `gap` set so that it is (or is one block after) the gap-plus-one block of its epoch;
/// its QC gap number follows `gap`, and QC and seal are re-made by a stand-in key, the only
/// masternode. On the gap-plus-one block `NextValidators` and `Penalties` must equal the context's
/// as sets; on any other block both must be empty. An empty masternode list is `EmptyMasternodes`.
#[test]
fn subnet_gap_plus_one_lists_are_checked() {
    let key = test_key(b"hunt-312-subnet");
    let me = address_of(&key);
    let list = |a: &[Address]| -> Bytes { a.iter().flat_map(|a| a.to_vec()).collect() };
    let (n1, n2, n3, p) = (
        Address::repeat_byte(1),
        Address::repeat_byte(2),
        Address::repeat_byte(3),
        Address::repeat_byte(9),
    );
    let mut checked = 0;
    for v in spaced_vectors()
        .into_iter()
        .filter(|v| v.class == "v2")
        .take(5)
    {
        let mut spec = vector::spec_of(&v);
        let epoch = spec.xdpos.epoch;
        let (h, parent) = (header_of(&v.header), header_of(&v.parent));
        let pos = h.number % epoch;
        if pos < 3 {
            continue;
        }
        spec.xdpos.subnet = true;
        let ctx = V2Context {
            masternodes: vec![me],
            penalties: vec![p],
            next_validators: vec![n1, n2, n3],
            parent_masternodes: Some(vec![me]),
            ..ctx_of(&v)
        };
        let base = ctx.parent_epoch_switch - ctx.parent_epoch_switch % epoch;
        let verify_in = |ctx: &V2Context, gap: u64, next: &[Address], penalties: &[Address]| {
            let mut spec = spec.clone();
            spec.xdpos.gap = gap;
            let mut h = h.clone();
            h.next_validators = list(next);
            h.penalties = list(penalties);
            let h = remake(&spec, &h, &key, |e| e.quorum_cert.gap_number = base - gap);
            HeaderVerifier::new(&spec).verify(&h, &parent, v.context.now, &Context::V2(ctx.clone()))
        };
        let verify = |gap: u64, next: &[Address], penalties: &[Address]| {
            verify_in(&ctx, gap, next, penalties)
        };

        // `pos == epoch - gap + 1`: the gap-plus-one block
        let gap = epoch + 1 - pos;
        assert_eq!(verify(gap, &[n3, n1, n2], &[p]), Ok(()), "{}", v.id);
        assert_eq!(
            verify(gap, &[n1, n2, p], &[p]),
            Err(HeaderError::NextEpochValidatorsNotLegit),
            "{}",
            v.id
        );
        assert_eq!(
            verify(gap, &[n1, n2, n3], &[p, n1]),
            Err(HeaderError::PenaltiesNotLegit),
            "{}",
            v.id
        );

        // one block after the gap-plus-one block
        assert_eq!(verify(gap + 1, &[], &[]), Ok(()), "{}", v.id);
        assert_eq!(
            verify(gap + 1, &[n1, n2, n3], &[]),
            Err(HeaderError::InvalidFieldInNonGapPlusOne),
            "{}",
            v.id
        );
        assert_eq!(
            verify(gap + 1, &[], &[p]),
            Err(HeaderError::InvalidFieldInNonGapPlusOne),
            "{}",
            v.id
        );

        // the subnet `EmptyMasternodes` guard: same valid header, empty list for its epoch
        let empty = V2Context {
            masternodes: Vec::new(),
            ..ctx.clone()
        };
        assert_eq!(
            verify_in(&empty, gap + 1, &[], &[]),
            Err(HeaderError::EmptyMasternodes),
            "{}",
            v.id
        );
        checked += 1;
    }
    assert!(checked >= 3, "{checked}");
}

/// a QC that names the parent hash and number with a round other than the round in
/// the parent's extra is `QcRound`. (`round - 1` keeps the header round above the QC round, so the
/// `RoundInvalid` check before it does not fire.)
#[test]
fn a_qc_whose_round_is_not_the_parent_round_is_refused() {
    qc_edit_is_refused(
        |_, info| info.round -= 1,
        |p| {
            let want = p.extra_fields_v2().unwrap().round;
            HeaderError::QcRound {
                want,
                got: want - 1,
            }
        },
    );
}
