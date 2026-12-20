#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! H43: a PQ-registered (hybrid, mode 0) account must not be delegated by an EIP-7702
//! authorization signed only with secp256k1 (`docs/pq/pq-tx-type.md` decision 2a:
//! `pq_devnet::refuses_secp256k1_authorization`). An unregistered payer B sends a type 4 whose
//! authorization tuple is signed by registered A's secp256k1 key, pointing A at a drain contract;
//! a second transaction from B calls A and drains it.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
use xone_primitives::pq_tx::{entry_slot, registry_writes, PQ_REGISTRY_ADDRESS};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const P: u64 = 5;
const ML_DSA_65: u16 = 0x0002;
/// `SELFBALANCE` sent to `CALLER`: the drain delegate.
const DRAIN: Address = Address::repeat_byte(0xd7);
const SINK: Address = Address::repeat_byte(0x5c);

/// pq_tx_exec.rs `prague()`: chain 551, pqBlock 1, pqTxBlock 5, EIP-1559 and Prague from 0.
fn prague() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.chain_id = 551;
    s.pq_block = ForkBlock::At(1);
    s.pq_tx_block = ForkBlock::At(P);
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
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

fn indicator(d: Address) -> Vec<u8> {
    let mut c = vec![0xef, 0x01, 0x00];
    c.extend(d.0);
    c
}

const A_BAL: u128 = 10u128.pow(24);

fn funded() -> Account {
    Account {
        balance: WideBalance::from(U256::from(A_BAL)),
        ..Account::default()
    }
}

/// A = key(1) registered (mode 0 writes, ML-DSA-65 key bytes only matter for the entry word);
/// B = key(2) unregistered payer; DRAIN holds `CALL(gas, CALLER, SELFBALANCE, 0, 0, 0, 0)`.
fn world() -> World {
    let mut w = World::default();
    // PUSH1 0 x4, SELFBALANCE, CALLER, GAS, CALL, STOP
    let code = vec![
        0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x47, 0x33, 0x5a, 0xf1, 0x00,
    ];
    let hash = keccak256(&code);
    w.codes.insert(hash, code.into());
    w.accounts.insert(
        DRAIN,
        Account {
            code_hash: hash,
            ..Account::default()
        },
    );
    w.accounts.insert(addr(&key(1)), funded());
    w.accounts.insert(addr(&key(2)), funded());
    // registered(&mut w, &a), as pq_tx_exec.rs does it
    w.accounts.insert(
        PQ_REGISTRY_ADDRESS,
        Account {
            nonce: 1,
            ..Account::default()
        },
    );
    let pk = vec![0x11u8; 1952];
    for (s, v) in registry_writes(addr(&key(1)), ML_DSA_65, &pk) {
        w.slots.insert((PQ_REGISTRY_ADDRESS, s), v);
    }
    w
}

fn run(
    spec: &ChainSpec,
    w: &World,
    number: u64,
    txs: Vec<Vec<u8>>,
) -> Result<BlockOutcome, ExecError> {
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
    execute_unsealed(spec, w, &header, Address::ZERO, &body, &parent, w)
}

#[test]
fn h43_secp256k1_only_7702_authorization_cannot_delegate_a_registered_account() {
    let spec = prague();
    let w = world();
    let (a, b) = (key(1), key(2));
    let (me, payer) = (addr(&a), addr(&b));
    assert!(
        !w.slots[&(PQ_REGISTRY_ADDRESS, entry_slot(me))].is_zero(),
        "A registered"
    );
    assert!(
        xone_evm::spec::rules(&spec, P + 1).unwrap().pq_tx,
        "pq_tx active"
    );

    // control: the registered account itself cannot send a classical tx (hybrid::refuses_classical)
    let own = run(
        &spec,
        &w,
        P + 1,
        vec![call(&a, spec.chain_id, 0, SINK, &[])],
    );
    println!("control: A's own type-2 -> {:?}", own.as_ref().err());
    assert!(own.is_err(), "control: A's classical tx must be refused");

    let auth = authorization(&a, spec.chain_id, DRAIN, 0);
    let txs = vec![
        call(&b, spec.chain_id, 0, SINK, &[auth]),
        call(&b, spec.chain_id, 1, me, &[]),
    ];
    let r = run(&spec, &w, P + 1, txs);
    match &r {
        Err(e) => println!("block refused: {e:?}"),
        Ok(o) => {
            let acct = o.diff.accounts.get(&me).and_then(|x| x.clone());
            println!(
                "block ACCEPTED: receipts {:?}",
                o.receipts
                    .iter()
                    .map(|x| (x.tx_type, x.success, x.gas_used))
                    .collect::<Vec<_>>()
            );
            if let Some(acct) = &acct {
                let code = w.codes.get(&acct.code_hash).cloned().or_else(|| {
                    (acct.code_hash == keccak256(indicator(DRAIN))).then(|| indicator(DRAIN).into())
                });
                println!(
                    "A {me} after block: nonce {} balance {:?} code_hash {} code {:?}",
                    acct.nonce, acct.balance, acct.code_hash, code
                );
            }
            println!(
                "B {payer} after block: balance {:?}",
                o.diff
                    .accounts
                    .get(&payer)
                    .and_then(|x| x.clone())
                    .map(|x| x.balance)
            );
            let delegated = acct
                .as_ref()
                .is_some_and(|x| x.code_hash == keccak256(indicator(DRAIN)));
            assert!(
                !delegated,
                "H43: registered (hybrid) account A got 0xef0100||DRAIN from a secp256k1-only authorization"
            );
        }
    }
}
