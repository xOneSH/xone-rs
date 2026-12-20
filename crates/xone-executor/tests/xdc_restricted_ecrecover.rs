#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! EIP-8151 restricted ECRECOVER at block level on an XDC devnet row (`restrictedEcrecoverBlock`):
//! a permit contract accepts a call only when `ecrecover` returns its owner. An owner whose
//! account holds code that is not an EIP-7702 delegation (a retired ECDSA key) passes before the
//! row and fails from it; a plain or delegated owner passes on both sides. Signed transactions,
//! decoded and executed by `execute_unsealed`, on revm and (with `evm2-backend`) on evm2.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Encodable, Header as RlpHeader};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

/// First block of the row.
const ROW: u64 = 5;
const PERMIT: Address = Address::repeat_byte(0xc1);
const LIB: Address = Address::repeat_byte(0x5c);

/// The devnet spec with EIP-1559 and Prague from 0 and the row at [`ROW`].
fn spec() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s.restricted_ecrecover = ForkBlock::At(ROW);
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

/// The permit's calldata: the ECRECOVER input `hash || v || r || s` signed by the owner.
fn permit_input(owner: &SigningKey) -> Vec<u8> {
    let hash = keccak256(b"permit");
    let (y, r, s) = sign(owner, hash);
    let mut input = hash.to_vec();
    input.extend(U256::from(27 + u64::from(y)).to_be_bytes::<32>());
    input.extend(r.to_be_bytes::<32>());
    input.extend(s.to_be_bytes::<32>());
    input
}

/// STATICCALL ECRECOVER with the calldata; slot 0 = 1 when it returned `owner`, else REVERT.
fn permit_code(owner: Address) -> Vec<u8> {
    let mut c = vec![0x60, 0x80, 0x60, 0, 0x60, 0, 0x37]; // CALLDATACOPY(0, 0, 128)
    c.extend([
        0x60, 0x20, 0x60, 0x80, 0x60, 0x80, 0x60, 0, 0x60, 0x01, 0x5a, 0xfa, 0x50,
    ]);
    c.extend([0x60, 0x80, 0x51, 0x73]); // MLOAD(0x80), PUSH20 owner
    c.extend(owner.0);
    c.push(0x14); // EQ
    let dest = u8::try_from(c.len() + 7).unwrap();
    c.extend([0x60, dest, 0x57, 0x60, 0, 0x80, 0xfd]); // JUMPI, else REVERT(0, 0)
    c.extend([0x5b, 0x60, 1, 0x60, 0, 0x55, 0x00]); // SSTORE(0, 1)
    c
}

/// A signed type-2 call of `to` with `data`.
fn call(k: &SigningKey, chain: u64, to: Address, data: Vec<u8>) -> Vec<u8> {
    let fields = |p: &mut Vec<u8>| {
        chain.encode(p);
        0u64.encode(p);
        1u64.encode(p);
        1_000_000_000_000u64.encode(p);
        200_000u64.encode(p);
        TxKind::Call(to).encode(p);
        U256::ZERO.encode(p);
        Bytes::from(data.clone()).encode(p);
        p.push(alloy_rlp::EMPTY_LIST_CODE);
    };
    let mut unsigned = Vec::new();
    fields(&mut unsigned);
    let mut pre = vec![2];
    pre.extend(list(unsigned));
    let (y, r, s) = sign(k, keccak256(&pre));
    let mut signed = Vec::new();
    fields(&mut signed);
    y.encode(&mut signed);
    r.encode(&mut signed);
    s.encode(&mut signed);
    let mut raw = vec![2];
    raw.extend(list(signed));
    raw
}

/// What the owner's account holds.
#[derive(Clone, Copy, Debug)]
enum Owner {
    Plain,
    Delegated,
    Retired,
}

fn code_account(w: &mut World, code: Vec<u8>, balance: u64) -> Account {
    let hash = keccak256(&code);
    w.codes.insert(hash, code.into());
    Account {
        nonce: 1,
        balance: WideBalance::from(U256::from(balance)),
        code_hash: hash,
        ..Account::default()
    }
}

/// Runs the permit call by a separate sender at block `number`; the receipt status and the diff.
fn run(number: u64, held: Owner) -> BlockOutcome {
    let spec = spec();
    let (sender, owner) = (key(7), key(9));
    let mut w = World::default();
    w.accounts.insert(
        addr(&sender),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(24))),
            ..Account::default()
        },
    );
    let permit = code_account(&mut w, permit_code(addr(&owner)), 0);
    w.accounts.insert(PERMIT, permit);
    let owner_account = match held {
        Owner::Plain => Account {
            nonce: 1,
            balance: WideBalance::from(U256::from(1)),
            ..Account::default()
        },
        Owner::Delegated => {
            let mut d = vec![0xef, 0x01, 0x00];
            d.extend(LIB.0);
            code_account(&mut w, d, 1)
        }
        Owner::Retired => code_account(&mut w, vec![0x00], 1),
    };
    w.accounts.insert(addr(&owner), owner_account);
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
        transactions: vec![call(&sender, spec.chain_id, PERMIT, permit_input(&owner)).into()],
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(&spec, &w, &header, Address::ZERO, &body, &parent, &w).unwrap()
}

/// Whether the permit accepted: receipt status 1 and slot 0 set.
fn accepted(o: &BlockOutcome) -> bool {
    let ok = o.receipts[0].success;
    let slot = o.diff.storage.get(&(PERMIT, B256::ZERO)).copied();
    assert_eq!(ok, slot == Some(U256::from(1)), "{:?}", o.receipts[0]);
    ok
}

#[test]
fn a_retired_owner_passes_a_permit_before_the_row_and_fails_from_it() {
    let mut engines = vec![xone_evm::api::Engine::Revm];
    if cfg!(feature = "evm2-backend") {
        engines.push(xone_evm::api::Engine::Evm2);
    }
    for e in engines {
        xone_executor::set_exec_backend(e).unwrap();
        for n in [ROW - 1, ROW, ROW + 1] {
            let on = n >= ROW;
            assert!(accepted(&run(n, Owner::Plain)), "{e} block {n} plain");
            assert!(
                accepted(&run(n, Owner::Delegated)),
                "{e} block {n} delegated"
            );
            assert_eq!(
                accepted(&run(n, Owner::Retired)),
                !on,
                "{e} block {n} retired"
            );
        }
    }
    xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
}
