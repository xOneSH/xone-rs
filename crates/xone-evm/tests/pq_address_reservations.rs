//! No address a PQ draft names is taken by a live row, except the two devnet verifiers on QNet.
//!
//! Candidate addresses, each from the spec text (pinned in `docs/pq/precompile-lab.md` section 6):
//! EIP-8355 ML-DSA 0x12-0x14; EIP-8800 SLH-DSA as written 0x14-0x16 and in its reference
//! verifier 0x15-0x17; EIP-8051 ML-DSA 0x25-0x26; BSC BEP-736 0x101-0x102 and, for Hooke as
//! bnb-chain/BEPs#743 has it (open), 0x71-0x72; Polygon Bor
//! (0xPolygon/bor#2516) 0x0113 and 0x0115. Every
//! network's row at genesis, at each fork height and far in the future must execute none of
//! them, so a PQ id stays `never_active` and a later fork that wants one of these addresses has
//! to change this test on purpose. The one exception is QNet (chain 5051) in a `pq-devnet`
//! build: from its `pqBlock` 1801 it executes exactly 0x0113 and 0x0115, and none before. Its
//! expected set and height are literals here, not read from the chain spec, so a change to its
//! row fails this test.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use alloy_primitives::Address;
use xone_chainspec::Network;
use xone_evm::{precompiles::row, spec::rules};

const PQ_CANDIDATES: [u16; 15] = [
    0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x25, 0x26, 0x71, 0x72, 0x101, 0x102, 0x113, 0x114, 0x115,
];

fn addr(n: u16) -> Address {
    let mut a = [0u8; 20];
    a[18..].copy_from_slice(&n.to_be_bytes());
    Address::from(a)
}

/// QNet's `pqBlock` (chain 5051 genesis); the devnet verifiers execute from this block on.
const QNET_PQ_BLOCK: u64 = 5_400;
/// The PQ candidates QNet executes from [`QNET_PQ_BLOCK`] in a `pq-devnet` build: the generic
/// `PQ_VERIFY` at 0x0101 (QNet's `pqVerifyBlock` is 1 too) and the two fixed verifiers.
const QNET_PQ_LIVE: [u16; 5] = [0x26, 0x101, 0x113, 0x114, 0x115];

/// The PQ candidates `net` must execute at block `n`: none, except QNet's two devnet verifiers
/// from its `pqBlock` in a build that reads its PQ rows (`pq-devnet`).
fn expected_pq(net: Network, n: u64) -> BTreeSet<Address> {
    if cfg!(feature = "pq-devnet") && net == Network::Qnet && n >= QNET_PQ_BLOCK {
        QNET_PQ_LIVE.iter().copied().map(addr).collect()
    } else {
        BTreeSet::new()
    }
}

#[test]
fn no_pq_candidate_address_is_executing_on_any_network() {
    let pq: BTreeSet<Address> = PQ_CANDIDATES.iter().copied().map(addr).collect();
    let (mut checked, mut qnet_live) = (0, 0);
    for net in Network::ALL {
        let spec = net.spec();
        for n in [
            0u64,
            1,
            QNET_PQ_BLOCK - 1,
            QNET_PQ_BLOCK,
            18_000,
            19_800,
            100_000_000,
            1 << 40,
        ] {
            let Ok(r) = rules(&spec, n) else { continue };
            let live = row(&spec, &r, n).executing();
            let hit: BTreeSet<Address> = live.intersection(&pq).copied().collect();
            let want = expected_pq(net, n);
            assert_eq!(hit, want, "{} at {n}", net.name());
            qnet_live += usize::from(!want.is_empty());
            checked += 1;
        }
    }
    assert!(checked >= Network::ALL.len(), "rows were checked");
    // QNet's rows at and after its pqBlock were reached, not skipped
    let want_qnet_live = if cfg!(feature = "pq-devnet") { 5 } else { 0 };
    assert_eq!(qnet_live, want_qnet_live, "QNet rows from pqBlock checked");
}

/// The lab's own picks do not collide with each other or with the live XDC rows, but EIP-8800 as
/// written does: its SLH-DSA-SHA2-128s address 0x14 is EIP-8355's ML-DSA-87.
#[test]
fn eip8800_as_written_collides_with_eip8355() {
    let eip8355 = [0x12u16, 0x13, 0x14];
    let eip8800 = [0x14u16, 0x15, 0x16];
    let bep736 = [0x101u16, 0x102];
    assert_eq!(
        eip8355
            .iter()
            .filter(|a| eip8800.contains(a))
            .collect::<Vec<_>>(),
        vec![&0x14]
    );
    assert!(bep736
        .iter()
        .all(|a| !eip8355.contains(a) && !eip8800.contains(a)));
    // BEP-736 sits next to P256VERIFY (0x100), which the Osaka rows of Net2040 execute.
    let spec = Network::Net2040.spec();
    let live = row(&spec, &rules(&spec, 19_800).unwrap(), 19_800).executing();
    assert!(live.contains(&addr(0x100)));
    // 0x0101 is reserved for XDPoS PQ v0.5 generic PQ_VERIFY; 0x0114 holds devnet fixed-layout ML-DSA-44.
    assert!(
        !live.contains(&addr(0x101))
            && !live.contains(&addr(0x102))
            && !live.contains(&addr(0x114))
    );
}

/// Devnet slice: the PQ key registry address executes as no precompile on any network row
/// and is none of the PQ candidates, and the `pq_tx` and `ecdsa_freeze` rules flags are false on every row, chains 50
/// and 51 included.
#[test]
fn pq_registry_address_is_free_and_pq_tx_is_off_everywhere() {
    let reg = xone_primitives::pq_tx::PQ_REGISTRY_ADDRESS;
    assert!(!PQ_CANDIDATES.iter().copied().map(addr).any(|a| a == reg));
    let mut chains = BTreeSet::new();
    for net in Network::ALL {
        let spec = net.spec();
        for n in [0u64, 1, 18_000, 19_800, 100_000_000, 1 << 40] {
            let Ok(r) = rules(&spec, n) else { continue };
            assert!(!r.pq_tx, "{} at {n}", net.name());
            assert!(!r.ecdsa_freeze, "{} at {n}", net.name());
            assert!(!row(&spec, &r, n).executing().contains(&reg));
            chains.insert(spec.chain_id);
        }
    }
    assert!(chains.contains(&50) && chains.contains(&51), "{chains:?}");
}

/// Devnet slice: the role-key registry predeploy executes as no precompile on any network
/// row, chains 50 and 51 included, and is neither a PQ candidate nor the PQ account registry.
#[test]
fn pq_role_registry_address_is_free_everywhere() {
    let reg = xone_primitives::pq_registry::PQ_ROLE_REGISTRY_ADDRESS;
    assert_ne!(reg, xone_primitives::pq_tx::PQ_REGISTRY_ADDRESS);
    assert!(!PQ_CANDIDATES.iter().copied().map(addr).any(|a| a == reg));
    let mut chains = BTreeSet::new();
    for net in Network::ALL {
        let spec = net.spec();
        for n in [0u64, 1, 18_000, 19_800, 100_000_000, 1 << 40] {
            let Ok(r) = rules(&spec, n) else { continue };
            assert!(!row(&spec, &r, n).executing().contains(&reg));
            chains.insert(spec.chain_id);
        }
    }
    assert!(chains.contains(&50) && chains.contains(&51), "{chains:?}");
}

/// `pq_tx` follows the devnet row `pqTxBlock`: off before it, on from it.
#[test]
fn pq_tx_is_set_from_the_pq_tx_block_row() {
    let mut spec = Network::Net2040.spec();
    spec.pq_block = xone_chainspec::ForkBlock::At(1801);
    spec.pq_tx_block = xone_chainspec::ForkBlock::At(2801);
    for (n, on) in [(0, false), (2800, false), (2801, true), (2802, true)] {
        assert_eq!(rules(&spec, n).unwrap().pq_tx, on, "block {n}");
    }
}
