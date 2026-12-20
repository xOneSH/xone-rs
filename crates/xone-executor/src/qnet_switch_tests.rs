//! QNet (5051) changes its V2 config at round 50,000. These tests run the checkpoint reward of the
//! block executor (`pay_checkpoint_reward`) on the chain 5051 spec with that schedule, at an epoch switch of round
//! 50,400 (config 50000: 63.42 XDC per masternode, proportional to its sign count) and of round
//! 49,500 (config 0: every reward 0), with the same chain and the same sign transactions.
#![allow(clippy::unwrap_used)] // test code: a panic is the failure report

use std::collections::BTreeMap;

use super::*;
use xone_consensus::chain::{HeaderView, SignTx};
use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
use xone_state::system_contracts::minted_record_0x9a as minted;

/// Epoch switches at 1,800 and 2,700; the switch being paid is 3,600, so the rewarded window is
/// 1,801..=2,699 and the masternodes are those of the switch at 1,800.
const FIRST: u64 = 1_800;
const SECOND: u64 = 2_700;
const NUMBER: u64 = 3_600;

fn mn(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn blk_hash(n: u64) -> B256 {
    keccak256(n.to_be_bytes())
}

/// Sign counts over the 15th blocks of the window: a(1) and a(2) all of them, a(3) every other one,
/// a(4) one.
fn signs(slot: usize) -> Vec<Address> {
    let mut v = vec![mn(1), mn(2)];
    if slot.is_multiple_of(2) {
        v.push(mn(3));
    }
    if slot == 0 {
        v.push(mn(4));
    }
    v
}

struct Chain {
    headers: BTreeMap<B256, HeaderView>,
    bodies: BTreeMap<u64, Vec<SignTx>>,
    /// 0x88 `validatorsState[m].owner` slots: every masternode owns itself, as in a devnet genesis.
    owners: BTreeMap<B256, U256>,
}

impl Chain {
    fn new() -> Self {
        let mut headers = BTreeMap::new();
        for n in FIRST - 1..NUMBER {
            let hash = blk_hash(n);
            headers.insert(
                hash,
                HeaderView {
                    number: n,
                    hash,
                    parent_hash: blk_hash(n - 1),
                    miner: mn(1),
                    epoch_switch: n == FIRST || n == SECOND,
                },
            );
        }
        let mut bodies = BTreeMap::new();
        let slots = (FIRST + 1..SECOND).filter(|n| n % 15 == 0);
        for (i, k) in slots.enumerate() {
            let txs = signs(i)
                .into_iter()
                .map(|sender| SignTx {
                    sender,
                    signed: blk_hash(k),
                    ok: true,
                })
                .collect();
            bodies.insert(k + 1, txs);
        }
        let owners = (1..=4)
            .map(|i| {
                let word = U256::from_be_slice(mn(i).as_slice());
                let mut key = [0u8; 64];
                key[..32].copy_from_slice(&word.to_be_bytes::<32>());
                key[32..].copy_from_slice(&U256::from(1).to_be_bytes::<32>());
                (keccak256(key), word)
            })
            .collect();
        Self {
            headers,
            bodies,
            owners,
        }
    }
}

impl StateRead for Chain {
    fn account(&self, _: Address) -> Option<xone_state::Account> {
        None
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        if a != xone_state::system_contracts::validator_0x88::ADDRESS {
            return U256::ZERO;
        }
        self.owners.get(&k).copied().unwrap_or(U256::ZERO)
    }
    fn root_with(&self, _: &xone_state::StateDiff) -> Result<B256, xone_state::Missing> {
        Ok(B256::ZERO)
    }
}

impl BlockReader for Chain {
    fn header(&self, hash: B256, _: u64) -> Option<HeaderView> {
        self.headers.get(&hash).copied()
    }
    fn sign_txs(&self, _: B256, n: u64) -> Option<Vec<SignTx>> {
        Some(self.bodies.get(&n).cloned().unwrap_or_else(Vec::new))
    }
}

impl Env for Chain {
    fn hash_of(&self, n: u64) -> Option<B256> {
        Some(blk_hash(n))
    }
    fn masternodes_at(&self, at: u64) -> Option<Vec<Address>> {
        (at == FIRST).then(|| (1..=4).map(mn).collect())
    }
    fn wide_balances(&self) -> Vec<(Address, xone_primitives::WideBalance)> {
        vec![]
    }
    fn code(&self, _: B256) -> Option<Bytes> {
        None
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        Some(Vec::new())
    }
    fn burn(&self, _: u64) -> Option<U256> {
        Some(U256::ZERO)
    }
}

/// The epoch switch `NUMBER` at `round`, whose QC certifies its parent at `round - 1`.
fn switch_header(round: u64) -> (Header, Header) {
    let parent = Header {
        number: NUMBER - 1,
        parent_hash: blk_hash(NUMBER - 2),
        ..Header::default()
    };
    let header = Header {
        number: NUMBER,
        parent_hash: blk_hash(NUMBER - 1),
        extra_data: ExtraFieldsV2 {
            round,
            quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: blk_hash(NUMBER - 1),
                    round: round - 1,
                    number: NUMBER - 1,
                },
                signatures: vec![],
                gap_number: 0,
            },
        }
        .encode_extra()
        .into(),
        ..Header::default()
    };
    (parent, header)
}

/// The built-in chain 5051 spec with the previous QNet V2 schedule: epoch 900, gap 450, switch at
/// block 900, and the config of round 50,000 (63.42 XDC per masternode, penalties on).
fn qnet_previous_schedule() -> xone_chainspec::ChainSpec {
    let mut spec = xone_chainspec::qnet();
    spec.xdpos.epoch = 900;
    spec.xdpos.gap = 450;
    spec.xdpos.reward_checkpoint = 900;
    let v2 = spec.xdpos.v2.as_mut().unwrap();
    v2.switch_block = 900;
    // the fixture is the previous schedule, without the canonical tiered config at round 1800
    v2.configs.remove(&1800);
    let base = v2.configs[&0].clone();
    v2.configs.insert(
        50_000,
        xone_chainspec::V2Config {
            max_protector_nodes: 324,
            max_observer_nodes: 2000,
            masternode_reward: 63.42,
            protector_reward: 50.27,
            observer_reward: 25.13,
            minimum_miner_block_per_epoch: 5,
            limit_penalty_epoch: 5,
            minimum_signing_tx: 30,
            ..base
        },
    );
    spec
}

/// Pays the switch at `round`; returns the balance of each masternode and of the foundation wallet,
/// and the MintedRecord total of the epoch.
fn pay(round: u64) -> (Vec<U256>, U256, U256) {
    let spec = qnet_previous_schedule();
    let env = Chain::new();
    let (parent, header) = switch_header(round);
    let mut db = Overlay::new(&env, &env);
    let rec = pay_checkpoint_reward(&spec, &parent, &env, &env, &header, &mut db, true).unwrap();
    assert!(
        rec.is_some(),
        "round {round}: the epoch switch was not paid"
    );
    let bal = |a| {
        db.account(a)
            .map_or(U256::ZERO, |x| x.balance.to_u256().unwrap())
    };
    let epoch = 1 + round / 900;
    (
        (1..=4).map(|i| bal(mn(i))).collect(),
        bal(spec.xdpos.foundation_wallet),
        db.slot(minted::ADDRESS, minted::post_minted(epoch)),
    )
}

#[test]
fn qnet_round_50400_pays_the_round_50000_masternode_reward() {
    // floor(63.42 * 1e18) through a 64-bit mantissa, as geth's big.Float computes it
    let reward = U256::from(63_420_000_000_000_001_704u128);
    assert_eq!(xone_consensus::reward::tier_reward(63.42).unwrap(), reward);
    let slots = (FIRST + 1..SECOND).filter(|n| n % 15 == 0).count();
    let slots = u64::try_from(slots).unwrap();
    assert_eq!(slots, 59);
    let pct = |v: U256, p: u64| v * U256::from(p) / U256::from(100u64);
    let paid: Vec<U256> = [slots, slots, slots.div_ceil(2), 1]
        .iter()
        .map(|&s| reward * U256::from(s) / U256::from(slots))
        .collect();
    let (nodes, foundation, minted_total) = pay(50_400);
    for (i, (got, want)) in nodes.iter().zip(&paid).enumerate() {
        assert_eq!(*got, pct(*want, 90), "masternode {}", i + 1);
    }
    let fee: U256 = paid.iter().map(|&p| pct(p, 10)).sum();
    assert_eq!(foundation, fee);
    assert_eq!(
        minted_total,
        nodes.iter().copied().sum::<U256>() + foundation
    );
    // the masternode that signed one slot of 59 is paid, not dropped
    assert!(nodes[3] > U256::ZERO);
}

#[test]
fn qnet_round_49500_pays_nothing() {
    let (nodes, foundation, minted_total) = pay(49_500);
    assert!(nodes.iter().all(U256::is_zero), "{nodes:?}");
    assert_eq!(foundation, U256::ZERO);
    assert_eq!(minted_total, U256::ZERO);
}
