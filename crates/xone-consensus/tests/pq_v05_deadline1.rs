#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! v0.5 Deadline 1 at the epoch switch: after `deadline1Block` (and only then) masternodes
//! without a valid PQ vote key are left out of the next set.

use std::collections::BTreeMap;

use alloy_primitives::{Address, Bytes, B256};
use xone_chainspec::ChainSpec;
use xone_consensus::v2::{
    epoch_switch::{self, SwitchQuery},
    gap_snapshot::SnapshotV2,
};

const ML_DSA_65_PK: usize = 1_952;

fn addr(n: u8) -> Address {
    Address::repeat_byte(n)
}

fn pool() -> Vec<Address> {
    (1..=4).map(addr).collect()
}

fn keys(registered: &[u8]) -> BTreeMap<Address, Bytes> {
    registered
        .iter()
        .map(|&n| (addr(n), Bytes::from(vec![n; ML_DSA_65_PK])))
        .collect()
}

fn setup(deadline: u64) -> (ChainSpec, SwitchQuery) {
    let mut spec = xone_chainspec::apothem();
    spec.pq_v05_deadline1_block = deadline;
    let v2 = spec.xdpos.v2.clone().unwrap();
    let base = (v2.switch_block / spec.xdpos.epoch + 10) * spec.xdpos.epoch;
    let q = SwitchQuery {
        number: base + 3,
        parent: B256::ZERO,
        round: v2.switch_block + 1,
        parent_round: 0,
        parent_masternodes: pool(),
    };
    (spec, q)
}

fn set(
    spec: &ChainSpec,
    q: &SwitchQuery,
    k: Option<&BTreeMap<Address, Bytes>>,
) -> Result<Vec<Address>, xone_consensus::v2::Error> {
    let snap = SnapshotV2 {
        number: q.number - spec.xdpos.gap,
        candidates: pool(),
    };
    epoch_switch::lists(spec, q, &snap, k, |_| Ok(vec![])).map(|e| e.validators)
}

#[test]
fn deadline_zero_changes_nothing() {
    let (spec, q) = setup(0);
    let k = keys(&[1]);
    assert_eq!(set(&spec, &q, Some(&k)).unwrap(), pool());
    assert_eq!(set(&spec, &q, None).unwrap(), pool());
}

#[test]
fn before_and_at_the_deadline_nothing_changes_after_it_unregistered_leave() {
    let (_, q0) = setup(0);
    let n = q0.number;
    let k = keys(&[1, 3]);
    for deadline in [n, n + 1] {
        let (spec, q) = setup(deadline);
        assert_eq!(
            set(&spec, &q, Some(&k)).unwrap(),
            pool(),
            "deadline {deadline}"
        );
        assert_eq!(set(&spec, &q, None).unwrap(), pool(), "deadline {deadline}");
    }
    let (spec, q) = setup(n - 1);
    assert_eq!(set(&spec, &q, Some(&k)).unwrap(), vec![addr(1), addr(3)]);
}

#[test]
fn after_the_deadline_missing_keys_are_an_error_and_an_empty_result_keeps_the_set() {
    let (_, q0) = setup(0);
    let (spec, q) = setup(q0.number - 1);
    assert!(set(&spec, &q, None).is_err());
    let none = keys(&[]);
    assert_eq!(set(&spec, &q, Some(&none)).unwrap(), pool());
    // a revoked key (empty) does not count as a valid key
    let mut revoked = keys(&[1, 2]);
    revoked.insert(addr(2), Bytes::new());
    assert_eq!(set(&spec, &q, Some(&revoked)).unwrap(), vec![addr(1)]);
}

#[test]
fn built_in_networks_have_no_deadline() {
    for net in xone_chainspec::Network::ALL {
        if net == xone_chainspec::Network::Qnet {
            // QNet is the v0.5 chain: its genesis registry slot 0 carries deadline1Block 720,
            // read in a pq-devnet build only
            let want = if cfg!(feature = "pq-devnet") { 720 } else { 0 };
            assert_eq!(net.spec().pq_v05_deadline1_block, want, "{net:?}");
            continue;
        }
        assert_eq!(net.spec().pq_v05_deadline1_block, 0, "{net:?}");
    }
}

#[test]
fn hunt_h35_deadline1_unkeyed_top_candidate_seat_is_filled_by_a_keyed_standby() {
    let (_, q0) = setup(0);
    let (spec, mut q) = setup(q0.number - 1);
    let max = usize::try_from(
        spec.xdpos
            .v2
            .as_ref()
            .unwrap()
            .config_at_round(q.round)
            .unwrap()
            .max_masternodes,
    )
    .unwrap();
    let n = u8::try_from(max + 2).unwrap();
    let big: Vec<Address> = (1..=n).map(addr).collect();
    q.parent_masternodes = big[..max].to_vec();
    // Every candidate has a valid key except the top-ranked addr(1).
    let k: BTreeMap<Address, Bytes> = (2..=n)
        .map(|i| (addr(i), Bytes::from(vec![i; ML_DSA_65_PK])))
        .collect();
    let snap = SnapshotV2 {
        number: q.number - spec.xdpos.gap,
        candidates: big,
    };
    let got = epoch_switch::lists(&spec, &q, &snap, Some(&k), |_| Ok(vec![]))
        .unwrap()
        .validators;
    assert_eq!(
        got.len(),
        max,
        "Deadline 1 must exclude unkeyed candidates from the pool before cutting to {max}"
    );
    assert!(
        !got.contains(&addr(1)),
        "unkeyed top candidate must be excluded"
    );
    assert!(
        got.contains(&addr(u8::try_from(max + 1).unwrap())),
        "keyed standby at rank max+1 must fill the vacated seat"
    );
}
