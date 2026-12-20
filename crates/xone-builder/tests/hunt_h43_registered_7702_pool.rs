#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! H43 (pool side): from `pqTxBlock` the block skips an EIP-7702 authorization whose authority is a
//! PQ-registered (hybrid) account, so it delegates nothing. Such an authorization reserves nothing in
//! the pool either (`check_authorities`), while an unregistered authority is reserved as before.
mod common;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use common::account;
use std::sync::Arc;
use xone_builder::txpool::{special::Authority, Config, Error, Pool, PoolTx};
use xone_chainspec::{ForkBlock, Network};
use xone_executor::tx::{Auth, Tx};
use xone_state::testkit::MemState;

const HEAD: u64 = 85_000_000;
const PRICE: u128 = 625_000_000_000;
const NOW: u64 = 1_700_000_000;
const GAS_LIMIT: u64 = 50_000_000;

fn key(i: u8) -> k256::ecdsa::SigningKey {
    k256::ecdsa::SigningKey::from_slice(&[i; 32]).unwrap()
}

fn addr(k: &k256::ecdsa::SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

/// An authorization signed by `k`: keccak(0x05 || rlp([chain_id, address, nonce])).
fn auth(k: &k256::ecdsa::SigningKey, chain_id: u64, nonce: u64) -> Auth {
    use alloy_rlp::Encodable;
    let target = Address::repeat_byte(0xdd);
    let mut payload = Vec::new();
    U256::from(chain_id).encode(&mut payload);
    target.encode(&mut payload);
    nonce.encode(&mut payload);
    let mut msg = vec![0x05];
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut msg);
    msg.extend_from_slice(&payload);
    let (sig, rec) = k
        .sign_prehash_recoverable(keccak256(&msg).as_slice())
        .unwrap();
    let sig = sig.normalize_s().map_or((sig, rec), |s| {
        (s, k256::ecdsa::RecoveryId::new(!rec.is_y_odd(), false))
    });
    let (r, s) = (sig.0.r().to_bytes(), sig.0.s().to_bytes());
    Auth {
        chain_id: U256::from(chain_id),
        address: target,
        nonce,
        y: u8::from(sig.1.is_y_odd()),
        r: U256::from_be_slice(&r),
        s: U256::from_be_slice(&s),
    }
}

fn tx(from: Address, nonce: u64, ty: u8, to: Option<Address>, auths: Vec<Auth>) -> Arc<PoolTx> {
    let mut h = [0u8; 32];
    h[..20].copy_from_slice(from.as_slice());
    h[20..28].copy_from_slice(&nonce.to_be_bytes());
    h[31] = ty;
    Arc::new(PoolTx {
        hash: B256::from(h),
        size: 200,
        tx: Tx {
            ty,
            chain_id: Some(51),
            nonce,
            gas_price: U256::from(PRICE),
            priority_fee: Some(U256::from(PRICE)),
            gas: 200_000,
            to,
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            from,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: auths,
            authorities: vec![],
            frame: None,
        },
        pq: None,
    })
}

fn rich(addrs: &[Address]) -> MemState {
    let mut s = MemState::default();
    for a in addrs {
        s.accounts
            .insert(*a, account(0, U256::from(10u64).pow(U256::from(24)), &[]));
    }
    s
}

/// `a` registered: its entry word at 0x5050, slot `keccak256(pad32(a) || pad32(0))`.
fn registered(s: MemState, a: Address) -> MemState {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    let mut reg = [0u8; 20];
    reg[18..].copy_from_slice(&[0x50, 0x50]);
    s.with_slot(Address::from(reg), keccak256(b), U256::from(0x0201))
}

/// An Apothem-based XDC pool in Bogota (`bogotaTime` 0, Prague from 0) with `pqTxBlock` at `pq_tx_block`.
fn pool(pq_tx_block: ForkBlock) -> Pool {
    let mut spec = Network::Apothem.spec();
    spec.prague = ForkBlock::At(0);
    spec.pq_tx_block = pq_tx_block;
    spec.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
        "bogotaTime".to_string(),
        0u64.into(),
    )]));
    let mut p = Pool::new(
        spec,
        &Config::default(),
        Authority::candidates([]),
        HEAD,
        GAS_LIMIT,
    )
    .unwrap();
    p.start_at(NOW, None).unwrap();
    p
}

fn one(p: &mut Pool, s: &MemState, t: &Arc<PoolTx>) -> Result<(), Error> {
    p.add_batch(s, NOW, std::slice::from_ref(t)).remove(0)
}

/// Put two transactions of `authority` in the pool, then offer a set-code tx from `sender` that
/// names `authority`.
/// Make `a` a 0x88 candidate (`validatorsState[a].owner`, slot `keccak256(pad32(a) || pad32(1))`),
/// which keeps its classical sign transactions to 0x89.
fn candidate(s: MemState, a: Address) -> MemState {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[63] = 1;
    let mut v = [0u8; 20];
    v[19] = 0x88;
    s.with_slot(Address::from(v), keccak256(b), U256::from(0xee))
}

fn signers() -> Address {
    let mut a = [0u8; 20];
    a[19] = 0x89;
    Address::from(a)
}

fn offer(
    p: &mut Pool,
    s: &MemState,
    authority: Address,
    sender: Address,
    k: &k256::ecdsa::SigningKey,
) -> Result<(), Error> {
    p.set_authority(Authority::candidates([authority]));
    let to = signers();
    assert_eq!(one(p, s, &tx(authority, 0, 2, Some(to), vec![])), Ok(()));
    assert_eq!(one(p, s, &tx(authority, 1, 2, Some(to), vec![])), Ok(()));
    one(
        p,
        s,
        &tx(
            sender,
            0,
            4,
            Some(Address::repeat_byte(2)),
            vec![auth(k, 51, 0)],
        ),
    )
}

#[test]
fn h43_a_registered_authority_is_not_reserved_by_a_secp256k1_authorization() {
    let k = key(9);
    let authority = addr(&k);
    let sender = Address::repeat_byte(1);
    let s = candidate(registered(rich(&[sender, authority]), authority), authority);
    let mut p = pool(ForkBlock::At(HEAD + 1));
    p.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
    let r = offer(&mut p, &s, authority, sender, &k);
    assert_eq!(
        r,
        Ok(()),
        "H43: a registered authority reserves nothing, the block skips its secp256k1 authorization"
    );
}

#[test]
fn h43_an_unregistered_authority_is_still_reserved() {
    let k = key(9);
    let authority = addr(&k);
    let sender = Address::repeat_byte(1);
    let s = candidate(rich(&[sender, authority]), authority);
    let mut p = pool(ForkBlock::At(HEAD + 1));
    p.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
    assert_eq!(
        offer(&mut p, &s, authority, sender, &k),
        Err(Error::AuthorityReserved)
    );
}

#[test]
fn h43_before_pq_tx_block_a_registered_authority_is_still_reserved() {
    let k = key(9);
    let authority = addr(&k);
    let sender = Address::repeat_byte(1);
    let s = candidate(registered(rich(&[sender, authority]), authority), authority);
    let mut p = pool(ForkBlock::At(HEAD + 2));
    p.reset(&s, NOW, HEAD, GAS_LIMIT).unwrap();
    assert_eq!(
        offer(&mut p, &s, authority, sender, &k),
        Err(Error::AuthorityReserved)
    );
}
