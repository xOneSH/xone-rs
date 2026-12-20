#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: the vectors are trusted inputs and a panic is the failure signal"
)]
//! EIP-7702 pool rules: the set-code checks of geth `ValidateTransaction` and the
//! authority reservation of `validateAuth` / `checkDelegationLimit`, under Ethereum rules and on an
//! XDC devnet in Bogota.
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

fn pool(ethereum: bool) -> Pool {
    let mut spec = Network::Apothem.spec();
    if ethereum {
        spec = spec.with_ethereum_rules();
        spec.prague = ForkBlock::At(0);
    }
    Pool::new(
        spec,
        &Config::default(),
        Authority::candidates([]),
        HEAD,
        50_000_000,
    )
    .unwrap()
}

fn one(p: &mut Pool, s: &MemState, t: &Arc<PoolTx>) -> Result<(), Error> {
    p.add_batch(s, NOW, std::slice::from_ref(t)).remove(0)
}

#[test]
fn set_code_txs_need_an_auth_list_and_a_target() {
    let (k, sender) = (key(7), Address::repeat_byte(1));
    let s = rich(&[sender]);
    let mut p = pool(true);
    let to = Some(Address::repeat_byte(2));
    assert_eq!(
        one(&mut p, &s, &tx(sender, 0, 4, to, vec![])),
        Err(Error::EmptyAuthList)
    );
    assert_eq!(
        one(&mut p, &s, &tx(sender, 0, 4, None, vec![auth(&k, 51, 0)])),
        Err(Error::SetCodeTxCreate)
    );
    assert_eq!(
        one(&mut p, &s, &tx(sender, 0, 4, to, vec![auth(&k, 51, 0)])),
        Ok(())
    );
    // the XDC pool still admits no set-code tx at all
    let mut xdc = pool(false);
    assert!(matches!(
        one(&mut xdc, &s, &tx(sender, 0, 4, to, vec![auth(&k, 51, 0)])),
        Err(Error::TypeNotSupported(_))
    ));
}

#[test]
fn authorities_are_recovered_and_reserved() {
    let k = key(9);
    let authority = addr(&k);
    let sender = Address::repeat_byte(1);
    let t = tx(
        sender,
        0,
        4,
        Some(Address::repeat_byte(2)),
        vec![auth(&k, 51, 0)],
    );
    assert_eq!(t.authorities(), vec![authority]);
    let s = rich(&[sender, authority]);
    let to = Address::repeat_byte(3);

    // an authority with two txs in the pool cannot be authorized by another tx
    let mut p = pool(true);
    assert_eq!(
        one(&mut p, &s, &tx(authority, 0, 2, Some(to), vec![])),
        Ok(())
    );
    assert_eq!(
        one(&mut p, &s, &tx(authority, 1, 2, Some(to), vec![])),
        Ok(())
    );
    assert_eq!(one(&mut p, &s, &t), Err(Error::AuthorityReserved));

    // with one tx it can; after that the authority counts as delegated: one in-flight tx, no gaps
    let mut p = pool(true);
    assert_eq!(
        one(&mut p, &s, &tx(authority, 0, 2, Some(to), vec![])),
        Ok(())
    );
    assert_eq!(one(&mut p, &s, &t), Ok(()));
    assert_eq!(
        one(&mut p, &s, &tx(authority, 1, 2, Some(to), vec![])),
        Err(Error::InflightTxLimitReached)
    );
    let mut p = pool(true);
    assert_eq!(one(&mut p, &s, &t), Ok(()));
    assert_eq!(
        one(&mut p, &s, &tx(authority, 1, 2, Some(to), vec![])),
        Err(Error::OutOfOrderTxFromDelegated)
    );
}

/// Hoodi, Sepolia and mainnet schedule Cancun and Prague by timestamp, not block number: the pool
/// gates type-3 and type-4 txs at the head time it was given (`set_head_info`), and under
/// Ethereum rules prices with the head's EIP-1559 base fee, not the XDC tier.
#[test]
fn time_forked_chains_gate_set_code_txs_at_the_head_time() {
    let spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    let prague = spec
        .time_fork("prague")
        .expect("hoodi schedules prague by time");
    let (k, sender) = (key(7), Address::repeat_byte(1));
    let s = rich(&[sender]);
    let hoodi_tx = |nonce: u64| {
        let mut t = (*tx(
            sender,
            nonce,
            4,
            Some(Address::repeat_byte(2)),
            vec![auth(&k, 560_048, 0)],
        ))
        .clone();
        t.tx.chain_id = Some(560_048);
        Arc::new(t)
    };
    let mut p = Pool::new(
        spec,
        &Config::default(),
        Authority::candidates([]),
        1_000,
        36_000_000,
    )
    .unwrap();
    // before Prague by time: refused as an unsupported type
    p.set_head_info(prague - 1, Some(7));
    p.reset(&s, NOW, 1_000, 36_000_000).unwrap();
    assert!(matches!(
        one(&mut p, &s, &hoodi_tx(0)),
        Err(Error::TypeNotSupported(_))
    ));
    // at the Prague timestamp the same tx is admitted
    p.set_head_info(prague, Some(7));
    p.reset(&s, NOW, 1_001, 36_000_000).unwrap();
    assert_eq!(one(&mut p, &s, &hoodi_tx(0)), Ok(()));
}

/// a pool on a head that has not moved since start (a node started on an imported chain,
/// as Hive runs it) gates the time forks at the head time it starts at, with no reset between.
#[test]
fn the_head_time_applies_before_the_first_reset() {
    let spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    let prague = spec.time_fork("prague").unwrap();
    let (k, sender) = (key(7), Address::repeat_byte(1));
    let s = rich(&[sender]);
    let mut t = (*tx(
        sender,
        0,
        4,
        Some(Address::repeat_byte(2)),
        vec![auth(&k, 560_048, 0)],
    ))
    .clone();
    t.tx.chain_id = Some(560_048);
    let t = Arc::new(t);
    let mut p = Pool::new(
        spec,
        &Config::default(),
        Authority::candidates([]),
        1_000,
        36_000_000,
    )
    .unwrap();
    assert!(
        matches!(one(&mut p, &s, &t), Err(Error::TypeNotSupported(_))),
        "time 0"
    );
    p.start_at(prague, Some(7)).unwrap();
    assert_eq!(one(&mut p, &s, &t), Ok(()));
}

/// An Apothem-based XDC pool (no Ethereum rules) with Prague at `prague` and, if `bogota`, a custom
/// genesis `bogotaTime` of 0.
fn xdc_pool(prague: ForkBlock, bogota: bool) -> Pool {
    let mut spec = Network::Apothem.spec();
    spec.prague = prague;
    if bogota {
        spec.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
            "bogotaTime".to_string(),
            0u64.into(),
        )]));
    }
    assert!(!spec.ethereum_rules);
    Pool::new(
        spec,
        &Config::default(),
        Authority::candidates([]),
        HEAD,
        50_000_000,
    )
    .unwrap()
}

/// An Apothem-based XDC pool (no Ethereum rules) with Prague from 0, a custom genesis
/// `bogotaTime` of `bogota_time`, and its head at `head_time`.
fn xdc_pool_at(bogota_time: u64, head_time: u64) -> Pool {
    let mut spec = Network::Apothem.spec();
    spec.prague = ForkBlock::At(0);
    spec.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
        "bogotaTime".to_string(),
        bogota_time.into(),
    )]));
    assert!(!spec.ethereum_rules);
    let mut p = Pool::new(
        spec,
        &Config::default(),
        Authority::candidates([]),
        HEAD,
        50_000_000,
    )
    .unwrap();
    p.start_at(head_time, None).unwrap();
    p
}

/// The Bogota boundary of set-code admission on an XDC devnet, to the second: a pool whose head
/// time is `bogotaTime` takes a set-code tx, and a pool whose head is one second before
/// `bogotaTime` refuses it as an unsupported type.
#[test]
fn an_xdc_devnet_takes_set_code_txs_from_the_bogota_second_of_its_head() {
    let (k, sender) = (key(7), Address::repeat_byte(1));
    let s = rich(&[sender]);
    let t = tx(
        sender,
        0,
        4,
        Some(Address::repeat_byte(2)),
        vec![auth(&k, 51, 0)],
    );
    let mut at = xdc_pool_at(NOW, NOW);
    assert_eq!(one(&mut at, &s, &t), Ok(()), "bogotaTime = head time");
    let mut before = xdc_pool_at(NOW + 1, NOW);
    assert!(
        matches!(one(&mut before, &s, &t), Err(Error::TypeNotSupported(_))),
        "bogotaTime = head time + 1"
    );
}

/// An XDC devnet in Bogota (custom genesis `bogotaTime`) takes a set-code tx from Prague, for
/// the EIP-7702 same-address migration. Without Bogota, or before Prague, it is refused. No built-in
/// XDC network sets `bogotaTime`. The pool reads its head: Prague at the head admits, Prague at the
/// next block does not yet.
#[test]
fn an_xdc_devnet_in_bogota_takes_set_code_txs_from_prague() {
    let (k, sender) = (key(7), Address::repeat_byte(1));
    let s = rich(&[sender]);
    let t = tx(
        sender,
        0,
        4,
        Some(Address::repeat_byte(2)),
        vec![auth(&k, 51, 0)],
    );
    for net in Network::ALL {
        assert!(!net.spec().is_bogota_at(0, u64::MAX), "{net:?}");
    }
    for (prague, bogota) in [
        (ForkBlock::Never, true),
        (ForkBlock::At(0), false),
        (ForkBlock::At(HEAD + 1), true),
        (ForkBlock::At(HEAD + 2), true),
    ] {
        let mut p = xdc_pool(prague, bogota);
        assert!(
            matches!(one(&mut p, &s, &t), Err(Error::TypeNotSupported(_))),
            "{prague:?} bogota {bogota}"
        );
    }
    for prague in [ForkBlock::At(0), ForkBlock::At(HEAD)] {
        let mut p = xdc_pool(prague, true);
        assert_eq!(one(&mut p, &s, &t), Ok(()), "{prague:?}");
    }
}

/// On an XDC devnet in Bogota, as under Ethereum rules, an account that a pending set-code tx names
/// as an authority counts as delegated while it still has no code: one in-flight tx, and none out
/// of order (`hasAuth` in `checkDelegationLimit`).
#[test]
fn an_xdc_devnet_in_bogota_limits_a_pending_authority() {
    let k = key(9);
    let authority = addr(&k);
    let sender = Address::repeat_byte(1);
    let t = tx(
        sender,
        0,
        4,
        Some(Address::repeat_byte(2)),
        vec![auth(&k, 51, 0)],
    );
    let s = rich(&[sender, authority]);
    let to = Address::repeat_byte(3);

    let mut p = xdc_pool(ForkBlock::At(0), true);
    assert_eq!(
        one(&mut p, &s, &tx(authority, 0, 2, Some(to), vec![])),
        Ok(())
    );
    assert_eq!(one(&mut p, &s, &t), Ok(()));
    assert_eq!(
        one(&mut p, &s, &tx(authority, 1, 2, Some(to), vec![])),
        Err(Error::InflightTxLimitReached)
    );
    let mut p = xdc_pool(ForkBlock::At(0), true);
    assert_eq!(one(&mut p, &s, &t), Ok(()));
    assert_eq!(
        one(&mut p, &s, &tx(authority, 1, 2, Some(to), vec![])),
        Err(Error::OutOfOrderTxFromDelegated)
    );
    // without the pending set-code tx the same account is not limited
    let mut p = xdc_pool(ForkBlock::At(0), true);
    assert_eq!(
        one(&mut p, &s, &tx(authority, 0, 2, Some(to), vec![])),
        Ok(())
    );
    assert_eq!(
        one(&mut p, &s, &tx(authority, 1, 2, Some(to), vec![])),
        Ok(())
    );
}
