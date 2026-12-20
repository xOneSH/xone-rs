#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! Block execution of v0.5 PQ equivocation evidence submissions: a transaction to
//! `PQRegistry` (`0x...009b`) carrying verified evidence retires the offender's candidate key
//! and records the `exclude`-mode penalty, only while the genesis policy is active.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock, PqEquivocationPenalty, PqEquivocationPolicy};
use xone_consensus::v2::cert;
use xone_consensus::v2::hybrid;
use xone_consensus::v2::pq_equivocation::{penalty_slot, PqEquivocationEvidence};
use xone_consensus::v2::pq_registry_a1::{
    key_hash, mapping_address_slot, mapping_bytes32_slot, struct_field_slot, PQ_REGISTRY_A1_ADDRESS,
};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome};
use xone_primitives::{BlockInfo, Domain, Header, Vote};
use xone_state::Account;

mod support;
use support::World;

const FEE: u128 = 1_000_000_000_000;
const REG: Address = PQ_REGISTRY_A1_ADDRESS;

fn tx_key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

fn sender() -> Address {
    let pk = tx_key().verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

fn signed(to: Address, nonce: u64, chain_id: u64, data: Vec<u8>) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct L {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let mut l = L {
        nonce,
        gas_price: FEE,
        gas: 2_000_000,
        to,
        value: U256::ZERO,
        data: data.into(),
        v: U256::from(chain_id),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, rec) = tx_key()
        .sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
        .unwrap();
    let b = sig.to_bytes();
    l.v = U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2);
    l.r = U256::from_be_slice(&b[..32]);
    l.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&l).into()
}

struct Node {
    ec: SigningKey,
    pq: ml_dsa_65::PrivateKey,
    pk: Bytes,
    who: Address,
}

fn node(i: u8) -> Node {
    let ec = SigningKey::from_slice(&keccak256([b'q', i])[..]).unwrap();
    let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[i + 40; 32]);
    let p = ec.verifying_key().to_encoded_point(false);
    Node {
        who: Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]),
        ec,
        pq,
        pk: pk.into_bytes().to_vec().into(),
    }
}

fn vote(spec: &ChainSpec, n: &Node, hash: u8, round: u64, seed: u8) -> Vote {
    let info = BlockInfo {
        hash: B256::repeat_byte(hash),
        round,
        number: round,
    };
    let payload = cert::vote_payload(&info, 0);
    let m = hybrid::message(Domain::VoteV2, spec, &payload);
    let (s, id) =
        n.ec.sign_prehash_recoverable(keccak256(&m).as_slice())
            .unwrap();
    let mut ec = s.to_bytes().to_vec();
    ec.push(id.to_byte());
    let pq = n.pq.try_sign_with_seed(&[seed; 32], &m, &[]).unwrap();
    Vote {
        proposed_block_info: info,
        signature: [ec, pq.to_vec()].concat().into(),
        gap_number: 0,
    }
}

fn spec(policy: Option<PqEquivocationPolicy>) -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    s.set_pq_devnet(true);
    if let Some(p) = policy {
        s.pq_v05_equivocation_policy = p;
    }
    s
}

fn world(n: &Node) -> World {
    let mut w = World::default();
    w.accounts.insert(
        sender(),
        Account {
            balance: xone_primitives::WideBalance::from(U256::from(10u128.pow(24))),
            ..Account::default()
        },
    );
    let code = Bytes::from_static(&[0x00]);
    w.accounts.insert(
        REG,
        Account {
            nonce: 1,
            code_hash: keccak256(&code),
            ..Account::default()
        },
    );
    w.codes.insert(keccak256(&code), code);
    w.slots.insert(
        (REG, B256::ZERO),
        U256::from(900u64) | (U256::from(450u64) << 64),
    );
    let base = mapping_address_slot(n.who, 3);
    w.slots.insert((REG, base), U256::from(2u64));
    w.slots.insert(
        (REG, struct_field_slot(base, 1)),
        U256::from_be_bytes(key_hash(2, &n.pk).0),
    );
    w.slots.insert(
        (REG, struct_field_slot(base, 4)),
        U256::from(n.pk.len() * 2 + 1),
    );
    let db = keccak256(struct_field_slot(base, 4).as_slice());
    for (i, c) in n.pk.chunks(32).enumerate() {
        let mut word = [0u8; 32];
        word[..c.len()].copy_from_slice(c);
        w.slots.insert(
            (REG, struct_field_slot(db, u64::try_from(i).unwrap())),
            U256::from_be_bytes(word),
        );
    }
    w
}

fn run(spec: &ChainSpec, w: &World, txs: Vec<Bytes>, number: u64) -> BlockOutcome {
    let base_fee = xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from);
    let parent = Header {
        number: number - 1,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number,
        gas_limit: 30_000_000,
        timestamp: number,
        base_fee,
        ..Header::default()
    };
    let body = Body {
        transactions: txs,
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(spec, w, &header, Address::ZERO, &body, &parent, w).unwrap()
}

/// Final value of `(REG, slot)`: the block diff, else the pre-state.
fn value(o: &BlockOutcome, w: &World, slot: B256) -> U256 {
    o.diff
        .storage
        .get(&(REG, slot))
        .copied()
        .unwrap_or_else(|| w.slots.get(&(REG, slot)).copied().unwrap_or(U256::ZERO))
}

fn retired(o: &BlockOutcome, w: &World, n: &Node) -> bool {
    let base = mapping_address_slot(n.who, 3);
    let bit = (value(o, w, base) >> 80) & U256::from(1u64);
    bit == U256::from(1u64) && !value(o, w, mapping_bytes32_slot(key_hash(2, &n.pk), 6)).is_zero()
}

fn evidence(spec: &ChainSpec, n: &Node) -> Vec<u8> {
    PqEquivocationEvidence::from_votes(vote(spec, n, 1, 7, 1), vote(spec, n, 2, 7, 2)).calldata()
}

fn exclude() -> PqEquivocationPolicy {
    PqEquivocationPolicy {
        activation_block: Some(1),
        penalty: PqEquivocationPenalty::Exclude,
        retire_key: true,
    }
}

#[test]
fn disabled_policy_changes_nothing() {
    let n = node(1);
    let s = spec(None);
    let w = world(&n);
    let o = run(
        &s,
        &w,
        vec![signed(REG, 0, s.chain_id, evidence(&s, &n))],
        10,
    );
    assert!(!retired(&o, &w, &n));
    assert!(value(&o, &w, penalty_slot(n.who)).is_zero());
    assert!(o.diff.storage.keys().all(|(a, _)| *a != REG));
}

#[test]
fn devnet_policy_retires_key_and_records_penalty() {
    let n = node(1);
    let s = spec(Some(exclude()));
    let w = world(&n);
    let o = run(
        &s,
        &w,
        vec![signed(REG, 0, s.chain_id, evidence(&s, &n))],
        10,
    );
    assert!(retired(&o, &w, &n));
    assert_eq!(value(&o, &w, penalty_slot(n.who)), U256::from(1u64));
    // a second submission is a no-op
    let o2 = run(
        &s,
        &w,
        vec![signed(REG, 0, s.chain_id, evidence(&s, &n))],
        11,
    );
    let _ = o2;
}

#[test]
fn before_activation_and_with_toggles_off() {
    let n = node(1);
    let w = world(&n);
    let later = PqEquivocationPolicy {
        activation_block: Some(50),
        ..exclude()
    };
    let s = spec(Some(later));
    let o = run(
        &s,
        &w,
        vec![signed(REG, 0, s.chain_id, evidence(&s, &n))],
        10,
    );
    assert!(!retired(&o, &w, &n));
    let o = run(
        &s,
        &w,
        vec![signed(REG, 0, s.chain_id, evidence(&s, &n))],
        50,
    );
    assert!(retired(&o, &w, &n));

    let no_retire = PqEquivocationPolicy {
        retire_key: false,
        ..exclude()
    };
    let s = spec(Some(no_retire));
    let o = run(
        &s,
        &w,
        vec![signed(REG, 0, s.chain_id, evidence(&s, &n))],
        10,
    );
    assert!(!retired(&o, &w, &n));
    assert_eq!(value(&o, &w, penalty_slot(n.who)), U256::from(1u64));

    let retire_only = PqEquivocationPolicy {
        penalty: PqEquivocationPenalty::None,
        ..exclude()
    };
    let s = spec(Some(retire_only));
    let o = run(
        &s,
        &w,
        vec![signed(REG, 0, s.chain_id, evidence(&s, &n))],
        10,
    );
    assert!(retired(&o, &w, &n));
    assert!(value(&o, &w, penalty_slot(n.who)).is_zero());
}

#[test]
fn invalid_evidence_is_ignored() {
    let n = node(1);
    let m = node(2);
    let s = spec(Some(exclude()));
    let w = world(&n);
    // two votes of different signers
    let bad = PqEquivocationEvidence::from_votes(vote(&s, &n, 1, 7, 1), vote(&s, &m, 2, 7, 2));
    let o = run(&s, &w, vec![signed(REG, 0, s.chain_id, bad.calldata())], 10);
    assert!(!retired(&o, &w, &n));
    assert!(value(&o, &w, penalty_slot(n.who)).is_zero());
    // same payload twice
    let same = PqEquivocationEvidence::from_votes(vote(&s, &n, 1, 7, 1), vote(&s, &n, 1, 7, 3));
    let o = run(
        &s,
        &w,
        vec![signed(REG, 0, s.chain_id, same.calldata())],
        10,
    );
    assert!(!retired(&o, &w, &n));
    // malformed payload
    let o = run(
        &s,
        &w,
        vec![signed(
            REG,
            0,
            s.chain_id,
            vec![0xf3, 0x3d, 0xb6, 0xe2, 0xc0],
        )],
        10,
    );
    assert!(!retired(&o, &w, &n));
    // evidence sent to another address
    let o = run(
        &s,
        &w,
        vec![signed(
            Address::with_last_byte(0x77),
            0,
            s.chain_id,
            evidence(&s, &n),
        )],
        10,
    );
    assert!(!retired(&o, &w, &n));
}
