#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! The XDC devnet row `setSelfDelegateBlock` at block level (EIP-7851, EIP master `3e077bf4`):
//! a delegated account that runs `SETSELFDELEGATE` holds `0xef0101 || delegate` and has retired
//! its ECDSA key. From the row its key is refused on the routes that skip the EVM (the 0x89 sign
//! route and the 0x91 to 0x94 XDCx routes), as EIP-3607 refuses it on the EVM route, and an
//! EIP-7702 authorization it signs is skipped; a transaction to it runs its delegate's code.
//! Signed transactions, decoded and executed by `execute_unsealed` (the block loop that
//! production, import and replay share), on revm and (with `evm2-backend`) on evm2.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_evm::special::SpecialError;
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

/// First block of the row.
const ROW: u64 = 5;
/// The delegate of the account: `SETSELFDELEGATE(NEXT)`.
const LIB: Address = Address::repeat_byte(0x1b);
/// The delegate `LIB` names.
const NEXT: Address = Address::repeat_byte(0x5c);
/// `SSTORE(0, 7)`.
const STORE: Address = Address::repeat_byte(0x57);
const SIGN: Address = Address::with_last_byte(0x89);
/// Every route that skips the EVM.
const ROUTES: [Address; 5] = [
    SIGN,
    Address::with_last_byte(0x91),
    Address::with_last_byte(0x92),
    Address::with_last_byte(0x93),
    Address::with_last_byte(0x94),
];

/// The devnet spec with EIP-1559 and Prague from 0, both special routes on, and the row at [`ROW`].
fn spec() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s.effective.tip_signing = ForkBlock::At(0);
    s.effective.tip_xdcx = ForkBlock::At(0);
    s.effective.tip_xdcx_receiver_disable = ForkBlock::Never;
    s.set_self_delegate = ForkBlock::At(ROW);
    s
}

fn key(i: u8) -> SigningKey {
    SigningKey::from_slice(&[i; 32]).unwrap()
}

fn addr(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn list(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    RlpHeader {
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
fn authorization(k: &SigningKey, chain: u64, address: Address, nonce: u64) -> Vec<u8> {
    let mut payload = Vec::new();
    chain.encode(&mut payload);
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

/// A signed type-2 call of `to` with nonce `nonce`, or a type-4 one when `auths` is not empty.
fn call(k: &SigningKey, chain: u64, nonce: u64, to: Address, auths: &[Vec<u8>]) -> Vec<u8> {
    let ty: u8 = if auths.is_empty() { 2 } else { 4 };
    let fields = |p: &mut Vec<u8>| {
        chain.encode(p);
        nonce.encode(p);
        1u64.encode(p);
        1_000_000_000_000u64.encode(p);
        200_000u64.encode(p);
        TxKind::Call(to).encode(p);
        U256::ZERO.encode(p);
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

/// What the sender's account holds before the block.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Held {
    Plain,
    /// An EIP-7702 delegation to `d`.
    Delegated(Address),
    /// An EIP-7851 delegation to `d`: a retired key.
    Retired(Address),
}

fn indicator(version: u8, d: Address) -> Vec<u8> {
    let mut c = vec![0xef, 0x01, version];
    c.extend(d.0);
    c
}

fn code_account(w: &mut World, code: Vec<u8>, balance: u128) -> Account {
    let hash = keccak256(&code);
    w.codes.insert(hash, code.into());
    Account {
        balance: WideBalance::from(U256::from(balance)),
        code_hash: hash,
        ..Account::default()
    }
}

/// `key(1)` holds `held`; `key(2)` is a plain funded account.
fn world(held: Held) -> World {
    let mut w = World::default();
    let mut lib = vec![0x73];
    lib.extend(NEXT.0);
    lib.push(0xa7);
    let lib = code_account(&mut w, lib, 0);
    w.accounts.insert(LIB, lib);
    let store = code_account(&mut w, vec![0x60, 7, 0x60, 0, 0x55, 0x00], 0);
    w.accounts.insert(STORE, store);
    let balance = 10u128.pow(24);
    let sender = match held {
        Held::Plain => Account {
            balance: WideBalance::from(U256::from(balance)),
            ..Account::default()
        },
        Held::Delegated(d) => code_account(&mut w, indicator(0, d), balance),
        Held::Retired(d) => code_account(&mut w, indicator(1, d), balance),
    };
    w.accounts.insert(addr(&key(1)), sender);
    w.accounts.insert(
        addr(&key(2)),
        Account {
            balance: WideBalance::from(U256::from(balance)),
            ..Account::default()
        },
    );
    w
}

/// Executes the block `number` of `txs` on `held`, as the producer (`execute_unsealed`) does.
fn run(number: u64, held: Held, txs: Vec<Vec<u8>>) -> Result<BlockOutcome, ExecError> {
    let spec = spec();
    let w = world(held);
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
        base_fee: xone_evm::basefee::base_fee_for_block(&spec, number).map(U256::from),
        ..Header::default()
    };
    let body = Body {
        transactions: txs.into_iter().map(Into::into).collect(),
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(&spec, &w, &header, Address::ZERO, &body, &parent, &w)
}

/// The refusal of transaction `index` for the retired `key(1)`.
fn refused(r: &Result<BlockOutcome, ExecError>, index: usize) -> bool {
    match r {
        Err(ExecError::Special {
            index: i,
            error: SpecialError::SenderKeyRetired(a),
        }) => {
            assert_eq!((*i, *a), (index, addr(&key(1))));
            true
        }
        Err(e) => panic!("transaction {index}: {e}"),
        Ok(_) => false,
    }
}

fn engines() -> Vec<xone_evm::api::Engine> {
    let mut e = vec![xone_evm::api::Engine::Revm];
    if cfg!(feature = "evm2-backend") {
        e.push(xone_evm::api::Engine::Evm2);
    }
    e
}

fn code_hash(o: &BlockOutcome, a: Address) -> Option<B256> {
    o.diff
        .accounts
        .get(&a)
        .and_then(|a| a.as_ref())
        .map(|a| a.code_hash)
}

#[test]
fn a_retired_key_is_refused_on_every_route_from_the_row() {
    let k = key(1);
    let chain = spec().chain_id;
    let held = [Held::Plain, Held::Delegated(LIB), Held::Retired(LIB)];
    for e in engines() {
        xone_executor::set_exec_backend(e).unwrap();
        for n in [ROW - 1, ROW, ROW + 1] {
            let on = n >= ROW;
            for to in ROUTES {
                for h in held {
                    let r = run(n, h, vec![call(&k, chain, 0, to, &[])]);
                    let want = on && matches!(h, Held::Retired(_));
                    assert_eq!(refused(&r, 0), want, "{e} block {n} to {to} {h:?}");
                    if !want {
                        assert!(r.unwrap().receipts[0].success, "{e} {n} {to} {h:?}");
                    }
                }
            }
            // the EVM route: EIP-3607 refuses `0xef0101`, which is no EIP-7702 delegation
            for h in held {
                let r = run(n, h, vec![call(&k, chain, 0, STORE, &[])]);
                assert_eq!(
                    r.is_err(),
                    matches!(h, Held::Retired(_)),
                    "{e} block {n} {h:?}"
                );
            }
        }
    }
    xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
}

/// A delegated account retires its key in transaction 0 (a call of itself runs
/// `SETSELFDELEGATE` in its delegate's code); from the row its next transaction is refused on
/// every route in the same block, the EVM one too. Before the row 0xA7 is undefined: the call
/// fails and the account keeps its delegation and its key.
#[test]
fn a_key_retired_earlier_in_the_block_is_refused_by_the_next_transaction() {
    let k = key(1);
    let me = addr(&k);
    let chain = spec().chain_id;
    for e in engines() {
        xone_executor::set_exec_backend(e).unwrap();
        for n in [ROW - 1, ROW, ROW + 1] {
            let on = n >= ROW;
            let held = Held::Delegated(LIB);
            let alone = run(n, held, vec![call(&k, chain, 0, me, &[])]).unwrap();
            assert_eq!(alone.receipts[0].success, on, "{e} block {n}");
            let want = if on {
                indicator(1, NEXT)
            } else {
                indicator(0, LIB)
            };
            assert_eq!(
                code_hash(&alone, me),
                Some(keccak256(want)),
                "{e} block {n}"
            );
            for to in ROUTES {
                let r = run(
                    n,
                    held,
                    vec![call(&k, chain, 0, me, &[]), call(&k, chain, 1, to, &[])],
                );
                assert_eq!(refused(&r, 1), on, "{e} block {n} to {to}");
            }
            let evm = run(
                n,
                held,
                vec![call(&k, chain, 0, me, &[]), call(&k, chain, 1, STORE, &[])],
            );
            assert_eq!(evm.is_err(), on, "{e} block {n} EVM route");
        }
    }
    xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
}

/// An EIP-7702 authorization signed by a retired key is skipped (its account holds code that is
/// no delegation): the account keeps `0xef0101`, the transaction carrying it succeeds. A
/// delegated key's authorization still moves its delegation.
#[test]
fn an_authorization_from_a_retired_key_is_skipped() {
    let (k, payer) = (key(1), key(2));
    let me = addr(&k);
    let chain = spec().chain_id;
    for e in engines() {
        xone_executor::set_exec_backend(e).unwrap();
        for (held, after) in [
            (Held::Retired(LIB), indicator(1, LIB)),
            (Held::Delegated(LIB), indicator(0, STORE)),
        ] {
            let auth = authorization(&k, chain, STORE, 0);
            let o = run(ROW, held, vec![call(&payer, chain, 0, NEXT, &[auth])]).unwrap();
            assert!(o.receipts[0].success, "{e} {held:?}");
            let code = code_hash(&o, me).unwrap_or_else(|| keccak256(indicator(1, LIB)));
            assert_eq!(code, keccak256(after), "{e} {held:?}");
        }
    }
    xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
}

/// A transaction to a retired account runs its delegate's code (evm2 hands it to revm).
#[test]
fn a_transaction_to_a_retired_account_runs_its_delegate() {
    let me = addr(&key(1));
    let chain = spec().chain_id;
    for e in engines() {
        xone_executor::set_exec_backend(e).unwrap();
        for held in [Held::Delegated(STORE), Held::Retired(STORE)] {
            let o = run(ROW, held, vec![call(&key(2), chain, 0, me, &[])]).unwrap();
            assert!(o.receipts[0].success, "{e} {held:?}");
            assert_eq!(
                o.diff.storage.get(&(me, B256::ZERO)),
                Some(&U256::from(7)),
                "{e} {held:?}"
            );
        }
    }
    xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
}
