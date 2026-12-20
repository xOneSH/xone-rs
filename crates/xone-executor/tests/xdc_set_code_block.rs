#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! EIP-7702 set-code transactions at block level on an XDC devnet (no Ethereum rules). The block
//! gate for a type 4 transaction is Prague alone (`signer_admits`); Bogota
//! (`bogotaTime`) only widens the pool, where an XDC devnet in Bogota admits type 4. A block
//! of an XDC devnet in Bogota that holds a type 4 transaction runs it: the authorization installs
//! `0xef0100 || delegate` and the next transaction runs the delegate's code. Before Prague the block
//! is refused, with or without Bogota. Signed transactions, decoded and executed by
//! `execute_unsealed` (the block loop that production, import and replay share), on revm and (with
//! `evm2-backend`) on evm2. Bogota turns on the EIP-8141 proof frames, which evm2 does not
//! carry: each transaction of a block in Bogota falls back to revm, which the evm2 pass checks
//! through the evm2 counters.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use k256::ecdsa::SigningKey;
use std::sync::{Mutex, PoisonError};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_evm::api::Engine;
use xone_executor::{execute_unsealed, tx::TxError, BlockOutcome, ExecError};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

/// `SSTORE(0, 7)`: the delegate of the account.
const STORE: Address = Address::repeat_byte(0x57);
/// A plain account that the first transaction calls.
const SINK: Address = Address::repeat_byte(0x5c);

/// The devnet spec with EIP-1559 from 0, Prague from `prague` and, when `bogota`, a `bogotaTime` of 0.
fn spec(prague: ForkBlock, bogota: bool) -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    s.prague = prague;
    assert!(!s.ethereum_rules);
    if bogota {
        s.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
            "bogotaTime".to_string(),
            0u64.into(),
        )]));
        assert!(s.is_bogota_at(0, u64::MAX));
    } else {
        assert!(!s.is_bogota_at(0, u64::MAX));
    }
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

fn funded() -> Account {
    Account {
        balance: WideBalance::from(U256::from(10u128.pow(24))),
        ..Account::default()
    }
}

/// `key(1)` is the authority, `key(2)` pays; `STORE` holds the delegate code.
fn world() -> World {
    let mut w = World::default();
    let code = vec![0x60, 7, 0x60, 0, 0x55, 0x00];
    let hash = keccak256(&code);
    w.codes.insert(hash, code.into());
    w.accounts.insert(
        STORE,
        Account {
            code_hash: hash,
            ..Account::default()
        },
    );
    w.accounts.insert(addr(&key(1)), funded());
    w.accounts.insert(addr(&key(2)), funded());
    w
}

/// Executes block `number` of `txs` under `spec`, as the producer (`execute_unsealed`) does.
fn run(spec: &ChainSpec, number: u64, txs: Vec<Vec<u8>>) -> Result<BlockOutcome, ExecError> {
    let w = world();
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
        base_fee: xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from),
        ..Header::default()
    };
    let body = Body {
        transactions: txs.into_iter().map(Into::into).collect(),
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(spec, &w, &header, Address::ZERO, &body, &parent, &w)
}

fn engines() -> Vec<Engine> {
    let mut e = vec![Engine::Revm];
    if cfg!(feature = "evm2-backend") {
        e.push(Engine::Evm2);
    }
    e
}

/// The engine switch is process-wide and the tests of this file run in parallel threads: each test
/// holds this lock for all its engine passes.
static ENGINE: Mutex<()> = Mutex::new(());

/// What the evm2 pass must show. Bogota turns on the EIP-8141 proof frames (`proofFramesTime`),
/// which evm2 does not carry: each transaction of a block in Bogota falls back to revm with this
/// reason before evm2 runs it.
const PROOF_FRAMES: &str = "a transaction under proofFramesTime";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Evm2 {
    /// evm2 runs the transactions: its counter moves and nothing falls back to revm.
    Runs,
    /// A block in Bogota: evm2 runs nothing, and every transaction falls back with
    /// [`PROOF_FRAMES`] only.
    FallsBack,
}

/// Runs `f` once on each built engine, one test at a time. The evm2 pass checks the evm2 counters,
/// which move only while evm2 is selected, against `want`; no transaction may diverge.
fn on_each_engine(want: Evm2, mut f: impl FnMut(Engine)) {
    let _one_at_a_time = ENGINE.lock().unwrap_or_else(PoisonError::into_inner);
    let seen = || {
        let c = xone_executor::evm2_counts();
        let frames = c.revm.get(PROOF_FRAMES).copied().unwrap_or(0);
        let other = c.revm.values().sum::<u64>() - frames;
        (c.evm2, frames, other, c.diverged.len())
    };
    for e in engines() {
        xone_executor::set_exec_backend(e).unwrap();
        let before = seen();
        f(e);
        if e == Engine::Evm2 {
            let now = seen();
            let revm = xone_executor::evm2_counts().revm;
            assert_eq!(now.2, before.2, "another fallback to revm: {revm:?}");
            assert_eq!(now.3, before.3, "a transaction of the evm2 pass diverged");
            match want {
                Evm2::Runs => {
                    assert!(now.0 > before.0, "the evm2 pass ran nothing on evm2");
                    assert_eq!(now.1, before.1, "the evm2 pass fell back: {revm:?}");
                }
                Evm2::FallsBack => {
                    assert_eq!(now.0, before.0, "evm2 ran a tx of a block in Bogota");
                    assert!(now.1 > before.1, "the evm2 pass did not reach evm2");
                }
            }
        }
    }
    xone_executor::set_exec_backend(Engine::Revm).unwrap();
}

/// `0xef0100 || d`, the EIP-7702 delegation indicator.
fn indicator(d: Address) -> Vec<u8> {
    let mut c = vec![0xef, 0x01, 0x00];
    c.extend(d.0);
    c
}

fn is_type_refusal(r: &Result<BlockOutcome, ExecError>, index: usize) -> bool {
    matches!(
        r,
        Err(ExecError::Tx { index: i, error: TxError::Type(4) }) if *i == index
    )
}

/// A block of an XDC devnet in Bogota that holds a set-code transaction runs it: the authority
/// ends with the delegation, its nonce is bumped, and a call to it in the same block runs the
/// delegate's code (slot 0 of the authority holds 7).
#[test]
fn a_set_code_tx_runs_in_a_block_of_an_xdc_devnet_in_bogota() {
    let spec = spec(ForkBlock::At(0), true);
    let (authority, payer) = (key(1), key(2));
    let me = addr(&authority);
    on_each_engine(Evm2::FallsBack, |e| {
        let auth = authorization(&authority, spec.chain_id, STORE, 0);
        let txs = vec![
            call(&payer, spec.chain_id, 0, SINK, &[auth]),
            call(&payer, spec.chain_id, 1, me, &[]),
        ];
        let o = run(&spec, 1, txs).unwrap();
        assert!(o.receipts.iter().all(|r| r.success), "{e}");
        let acct = o.diff.accounts.get(&me).and_then(|a| a.as_ref()).unwrap();
        assert_eq!(acct.code_hash, keccak256(indicator(STORE)), "{e}");
        assert_eq!(acct.nonce, 1, "{e}");
        assert_eq!(
            o.diff.storage.get(&(me, B256::ZERO)),
            Some(&U256::from(7)),
            "{e}"
        );
    });
}

/// The block gate for type 4 on an XDC chain is Prague alone: before Prague the block is refused
/// (index 0, type 4), from Prague it runs, and `bogotaTime` changes neither side.
#[test]
fn the_block_gate_for_a_set_code_tx_on_an_xdc_devnet_is_prague_not_bogota() {
    const PRAGUE: u64 = 5;
    let (authority, payer) = (key(1), key(2));
    for bogota in [false, true] {
        let want = if bogota { Evm2::FallsBack } else { Evm2::Runs };
        on_each_engine(want, |e| {
            let spec = spec(ForkBlock::At(PRAGUE), bogota);
            let tx = || {
                let auth = authorization(&authority, spec.chain_id, STORE, 0);
                call(&payer, spec.chain_id, 0, SINK, &[auth])
            };
            for n in [PRAGUE - 1, PRAGUE, PRAGUE + 1] {
                let r = run(&spec, n, vec![tx()]);
                assert_eq!(
                    is_type_refusal(&r, 0),
                    n < PRAGUE,
                    "{e} bogota {bogota} block {n}"
                );
                if n >= PRAGUE {
                    assert!(r.unwrap().receipts[0].success, "{e} bogota {bogota} {n}");
                }
            }
            let never = self::spec(ForkBlock::Never, bogota);
            let r = run(&never, 1, vec![tx()]);
            assert!(is_type_refusal(&r, 0), "{e} bogota {bogota}: Prague never");
        });
    }
}

/// The call path (eth_call, eth_estimateGas) of an XDC devnet in Bogota runs the authorizations of
/// the message: the call of the authority runs the delegate's `SSTORE`, so the message uses the 25,000
/// gas of the authorization and the 20,000 of the new slot on top of 21,000; without the list the
/// authority has no code and the call uses 21,000.
#[test]
fn a_call_on_an_xdc_devnet_in_bogota_runs_its_authorizations() {
    // A call message runs on revm whichever engine runs block transactions; revm is pinned and the
    // lock held so that this test does not race the engine passes of the block tests.
    let _one_at_a_time = ENGINE.lock().unwrap_or_else(PoisonError::into_inner);
    xone_executor::set_exec_backend(Engine::Revm).unwrap();
    let spec = spec(ForkBlock::At(0), true);
    let (authority, payer) = (key(1), key(2));
    let me = addr(&authority);
    let mut payload = Vec::new();
    spec.chain_id.encode(&mut payload);
    STORE.encode(&mut payload);
    0u64.encode(&mut payload);
    let mut m = vec![0x05];
    m.extend(list(payload));
    let (y, r, s) = sign(&authority, keccak256(&m));
    let auth = xone_executor::tx::Auth {
        chain_id: U256::from(spec.chain_id),
        address: STORE,
        nonce: 0,
        y,
        r,
        s,
    };
    let header = Header {
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 1,
        base_fee: xone_evm::basefee::base_fee_for_block(&spec, 1).map(U256::from),
        ..Header::default()
    };
    let w = world();
    let used = |auths: Vec<xone_executor::tx::Auth>| {
        let msg = xone_executor::call::CallMsg {
            from: addr(&payer),
            to: Some(me),
            gas: 200_000,
            authorizations: auths,
            ..Default::default()
        };
        let r = xone_executor::call::call(&spec, &w, &header, &w, &msg).unwrap();
        assert!(
            matches!(r.status, xone_executor::call::CallStatus::Success),
            "{:?}",
            r.status
        );
        r.max_used
    };
    assert_eq!(used(vec![]), 21_000);
    assert!(used(vec![auth]) >= 21_000 + 25_000 + 20_000);
}
