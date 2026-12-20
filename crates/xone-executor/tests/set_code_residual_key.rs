#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! Residual authority of the secp256k1 key after an EIP-7702 delegation, pinned as current
//! behaviour under Ethereum rules (mainnet spec at Prague). This records what the client does
//! today; it is not a decision on EIP-7851 or any other way to retire the old key.
//!
//! An EOA delegates to a plain contract through a type-4 transaction. After that its original key
//! still sends type 0 and type 2 transactions (EIP-3607 exempts a delegation designator, EIP-7702),
//! signs a new authorization that moves the delegation to another contract, and signs one that
//! clears it (target address zero). A control account whose code is not a designator is refused
//! as a sender, so the passes come from the designator exemption and not from a missing check.
//!
//! Every transaction is signed with `k256`, decoded by `xone_executor::tx::decode` (which recovers
//! the sender) and run on revm; with `evm2-backend` the same input also runs on evm2 and must give
//! the same result and state, or the same kind of refusal.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, Header};
use k256::ecdsa::SigningKey;
use std::{collections::BTreeMap, convert::Infallible};
use xone_evm::{
    api::{AccountView, Auth, ExecResult, State, StateDiff, TxInput},
    spec::XdcBlock,
};
use xone_executor::tx::{decode, recover_authority, Tx};

const CHAIN: u64 = 1;
const PRAGUE: u64 = 22_500_000;
const PRAGUE_TIME: u64 = 1_746_612_400;
/// Two plain contracts (a single STOP) the EOA delegates to.
const FIRST: Address = Address::repeat_byte(0xc1);
const SECOND: Address = Address::repeat_byte(0xc2);
const PAYEE: Address = Address::repeat_byte(0xee);

fn key(i: u8) -> SigningKey {
    SigningKey::from_slice(&[i; 32]).unwrap()
}

fn addr(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn designator(to: Address) -> Bytes {
    [&[0xef, 0x01, 0x00][..], to.as_slice()].concat().into()
}

fn list(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

/// `(y, r, s)` of `k` over `hash`, with a low `s`.
fn sign(k: &SigningKey, hash: B256) -> (u8, U256, U256) {
    let (sig, id) = k.sign_prehash_recoverable(hash.as_slice()).unwrap();
    let (sig, id) = sig.normalize_s().map_or((sig, id), |s| {
        (s, k256::ecdsa::RecoveryId::new(!id.is_y_odd(), false))
    });
    let b = sig.to_bytes();
    (
        u8::from(id.is_y_odd()),
        U256::from_be_slice(&b[..32]),
        U256::from_be_slice(&b[32..]),
    )
}

/// An EIP-7702 authorization by `k`: keccak(0x05 || rlp([chain_id, address, nonce])).
fn authorization(k: &SigningKey, address: Address, nonce: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    CHAIN.encode(&mut payload);
    address.encode(&mut payload);
    nonce.encode(&mut payload);
    let mut msg = vec![0x05];
    msg.extend(list(payload.clone()));
    let (y, r, s) = sign(k, keccak256(&msg));
    y.encode(&mut payload);
    r.encode(&mut payload);
    s.encode(&mut payload);
    list(payload)
}

/// A signed EIP-155 legacy transfer of `value` to `to`.
fn legacy(k: &SigningKey, nonce: u64, to: Address, value: u64) -> Vec<u8> {
    let fields = |p: &mut Vec<u8>| {
        nonce.encode(p);
        10u64.encode(p);
        21_000u64.encode(p);
        to.encode(p);
        U256::from(value).encode(p);
        Bytes::new().encode(p);
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    CHAIN.encode(&mut unsigned);
    0u8.encode(&mut unsigned);
    0u8.encode(&mut unsigned);
    let (y, r, s) = sign(k, keccak256(list(unsigned)));
    let mut signed = Vec::new();
    fields(&mut signed);
    (CHAIN * 2 + 35 + u64::from(y)).encode(&mut signed);
    r.encode(&mut signed);
    s.encode(&mut signed);
    list(signed)
}

/// A signed type-2 transfer, or a type-4 call when `auths` is not empty.
fn typed(k: &SigningKey, nonce: u64, to: Address, value: u64, auths: &[Vec<u8>]) -> Vec<u8> {
    let ty: u8 = if auths.is_empty() { 2 } else { 4 };
    let fields = |p: &mut Vec<u8>| {
        CHAIN.encode(p);
        nonce.encode(p);
        1u64.encode(p);
        10u64.encode(p);
        100_000u64.encode(p);
        TxKind::Call(to).encode(p);
        U256::from(value).encode(p);
        Bytes::new().encode(p);
        p.push(alloy_rlp::EMPTY_LIST_CODE);
        if ty == 4 {
            p.extend(list(auths.concat()));
        }
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    let mut pre = vec![ty];
    pre.extend(list(unsigned));
    let (y, r, s) = sign(k, keccak256(&pre));
    let mut signed = Vec::new();
    fields(&mut signed);
    y.encode(&mut signed);
    r.encode(&mut signed);
    s.encode(&mut signed);
    let mut raw = vec![ty];
    raw.extend(list(signed));
    raw
}

#[derive(Default, Clone)]
struct World(BTreeMap<Address, (U256, u64, Bytes)>);

impl State for &World {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.0.get(&a).map(|(balance, nonce, code)| AccountView {
            balance: *balance,
            nonce: *nonce,
            code_hash: keccak256(code),
            code: Some(code.clone()),
        }))
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self
            .0
            .values()
            .find(|(_, _, c)| keccak256(c) == h)
            .map_or_else(Bytes::new, |(_, _, c)| c.clone()))
    }
    fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
        Ok(U256::ZERO)
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

impl World {
    fn code(&self, a: Address) -> Bytes {
        self.0
            .get(&a)
            .map_or_else(Bytes::new, |(_, _, c)| c.clone())
    }
    fn nonce(&self, a: Address) -> u64 {
        self.0.get(&a).map_or(0, |(_, n, _)| *n)
    }
    fn apply(&mut self, diff: &StateDiff) {
        for (a, d) in diff {
            if d.deleted {
                self.0.remove(a);
                continue;
            }
            let code = self.code_after(*a, d);
            self.0.insert(*a, (d.balance, d.nonce, code));
        }
    }
    /// The code of `a` after `d`: the code the diff carries; else the empty code when the diff
    /// gives the empty code hash (evm2 reports a cleared delegation that way); else the code it had.
    fn code_after(&self, a: Address, d: &xone_evm::api::AccountDiff) -> Bytes {
        match &d.code {
            Some(c) => c.clone(),
            None if d.code_hash == keccak256([]) => Bytes::new(),
            None => self.code(a),
        }
    }
}

/// The decoded transaction as the EVM takes it, with its authorities recovered.
fn input(raw: &[u8]) -> TxInput {
    let mut t: Tx = decode(raw, CHAIN).expect("decodes");
    t.recover_authorities();
    TxInput {
        ty: t.ty,
        caller: t.from,
        to: t.to,
        value: t.value,
        data: t.data.clone(),
        nonce: t.nonce,
        gas_limit: t.gas,
        gas_price: t.gas_price_u128(),
        priority_fee: t.priority_fee_u128(),
        chain_id: t.chain_id,
        authorizations: t
            .authorizations
            .iter()
            .zip(&t.authorities)
            .map(|(a, who)| Auth {
                chain_id: a.chain_id,
                address: a.address,
                nonce: a.nonce,
                authority: *who,
            })
            .collect(),
        ..Default::default()
    }
}

/// An EIP-3607 refusal, in the words of either engine.
fn sender_code(err: &str) -> bool {
    err.contains("senders with deployed code") || err.contains("caller has code")
}

/// Runs `raw` on revm (and on evm2 with `evm2-backend`, which must agree) and applies the result.
fn run(w: &mut World, raw: &[u8]) -> Result<ExecResult, String> {
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let block = XdcBlock {
        number: PRAGUE,
        timestamp: PRAGUE_TIME,
        gas_limit: 30_000_000,
        difficulty: U256::ZERO,
        prevrandao: Some(B256::ZERO),
        excess_blob_gas: Some(0),
        base_fee: Some(7),
        beneficiary: Address::repeat_byte(0xfe),
        ..Default::default()
    };
    let tx = input(raw);
    let rules = || xone_evm::spec::rules_at(&spec, PRAGUE, PRAGUE_TIME, U256::ZERO).unwrap();
    let on_revm = xone_evm::api::run_tx(&*w, &spec, rules(), &block, None, vec![], &tx);
    #[cfg(feature = "evm2-backend")]
    {
        let on_evm2 = xone_evm::api::run_tx_routed(
            xone_evm::api::Engine::Evm2,
            &*w,
            &spec,
            rules(),
            &block,
            None,
            vec![],
            &tx,
        );
        assert_eq!(on_evm2.fallback, None);
        // each engine's diff read as the code, balance and nonce it leaves, so a cleared
        // delegation (revm: empty code bytes, evm2: only the empty code hash) compares equal
        let seen = |d: &StateDiff| -> Vec<_> {
            d.iter()
                .map(|(a, x)| {
                    let code = w.code_after(*a, x);
                    assert_eq!(keccak256(&code), x.code_hash, "{a}: code and hash agree");
                    (*a, x.deleted, x.balance, x.nonce, code, x.slots.clone())
                })
                .collect()
        };
        match (&on_revm, &on_evm2.result) {
            (Ok((a, da)), Ok((b, db))) => {
                assert_eq!(format!("{a:?}"), format!("{b:?}"));
                assert_eq!(seen(da), seen(db));
            }
            (Err(a), Err(b)) => assert_eq!(
                sender_code(&format!("{a:?}")),
                sender_code(&format!("{b:?}")),
                "both engines refuse for the same reason: {a:?} / {b:?}"
            ),
            (a, b) => panic!("the engines disagree: revm {a:?}, evm2 {b:?}"),
        }
    }
    let (r, diff) = on_revm.map_err(|e| format!("{e:?}"))?;
    w.apply(&diff);
    Ok(r)
}

#[test]
fn the_old_key_keeps_its_authority_after_a_delegation() {
    let (owner, sponsor) = (key(0x31), key(0x32));
    let eoa = addr(&owner);
    let funds = U256::from(10u128.pow(18));
    let mut w = World::default();
    w.0.insert(eoa, (funds, 0, Bytes::new()));
    w.0.insert(addr(&sponsor), (funds, 0, Bytes::new()));
    for c in [FIRST, SECOND] {
        w.0.insert(c, (U256::ZERO, 1, Bytes::from_static(&[0x00])));
    }

    // 1. a sponsor's type-4 transaction carries the owner's authorization: the EOA delegates
    let auth = authorization(&owner, FIRST, 0);
    let r = run(&mut w, &typed(&sponsor, 0, PAYEE, 0, &[auth])).unwrap();
    assert!(r.success);
    assert_eq!(w.code(eoa), designator(FIRST), "delegated to FIRST");
    assert_eq!(
        w.nonce(eoa),
        1,
        "the authorization bumps the authority nonce"
    );

    // 2. the old key still sends a legacy transfer from the delegated EOA
    let r = run(&mut w, &legacy(&owner, 1, PAYEE, 5)).expect("type 0 from a delegated EOA");
    assert!(r.success);
    assert_eq!(w.0[&PAYEE].0, U256::from(5));
    // 3. and a type-2 transfer
    let r = run(&mut w, &typed(&owner, 2, PAYEE, 7, &[])).expect("type 2 from a delegated EOA");
    assert!(r.success);
    assert_eq!(w.0[&PAYEE].0, U256::from(12));
    assert_eq!(w.nonce(eoa), 3);
    assert_eq!(
        w.code(eoa),
        designator(FIRST),
        "sending leaves the delegation"
    );

    // 4. the old key signs a new authorization that moves the delegation (sponsor-sent)
    let auth = authorization(&owner, SECOND, 3);
    let r = run(&mut w, &typed(&sponsor, 1, PAYEE, 0, &[auth])).unwrap();
    assert!(r.success);
    assert_eq!(w.code(eoa), designator(SECOND), "re-delegated to SECOND");
    assert_eq!(w.nonce(eoa), 4);

    // 5. and one that clears it, in a type-4 transaction the EOA sends itself (the authorization
    // nonce is the transaction nonce plus one, because the sender nonce moves first)
    let auth = authorization(&owner, Address::ZERO, 5);
    let r = run(&mut w, &typed(&owner, 4, PAYEE, 0, &[auth])).unwrap();
    assert!(r.success);
    assert!(w.code(eoa).is_empty(), "delegation cleared");
    assert_eq!(w.nonce(eoa), 6);
}

/// The control: a sender whose code is not a delegation designator is refused (EIP-3607), so the
/// sends above pass only because the designator is exempt.
#[test]
fn a_sender_with_other_code_is_refused() {
    let k = key(0x33);
    let mut w = World::default();
    let funds = U256::from(10u128.pow(18));
    w.0.insert(addr(&k), (funds, 0, Bytes::from_static(&[0x00])));
    for raw in [legacy(&k, 0, PAYEE, 5), typed(&k, 0, PAYEE, 5, &[])] {
        let err = run(&mut w, &raw).expect_err("a sender with code is refused");
        assert!(sender_code(&err), "refused as a sender with code: {err}");
    }
    // the same key with a designator in place of that code sends
    w.0.insert(addr(&k), (funds, 0, designator(FIRST)));
    assert!(run(&mut w, &legacy(&k, 0, PAYEE, 5)).unwrap().success);
}

/// The authorizations above recover to the owner, so the delegation steps are signed by the old
/// key and not credited to the sponsor.
#[test]
fn the_authorizations_recover_to_the_old_key() {
    let owner = key(0x31);
    let t = decode(
        &typed(&key(0x32), 0, PAYEE, 0, &[authorization(&owner, FIRST, 0)]),
        CHAIN,
    )
    .unwrap();
    assert_eq!(recover_authority(&t.authorizations[0]), Some(addr(&owner)));
}
