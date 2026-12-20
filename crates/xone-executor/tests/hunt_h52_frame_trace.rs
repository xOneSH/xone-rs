#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! hunt_h52: a traced block with a frame transaction (fixture copied from xdc_frame_fee.rs).
//! The fee of an EIP-8141 frame transaction (type 6) on an XDC chain whose custom genesis sets
//! `bogotaTime`, under each `xdcFrameFeeRule`. The payer is charged the same under both rules. With
//! `"coinbase"` (the XDC default) the whole fee goes to the coinbase owner, as XDC pays the fee of
//! every other transaction from `TIPTRC21Fee`; with `"burn"` (Ethereum's rule) the base fee is burned
//! and only the priority fee goes to the coinbase. Executed by `execute_unsealed`, the block loop that
//! production, import and replay share.

use alloy_primitives::{keccak256, Address, Bytes, U256};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_evm::frame::{Frame, FrameTx, Mode, Profile, APPROVE_SCOPE};
use xone_evm::frame_claim::SECP256K1_VERIFIER;
use xone_executor::{
    execute_unsealed,
    trace::{TraceKind, TxTrace},
    trace_unsealed,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

/// The block's coinbase (the masternode) and the owner 0x88 records for it.
const AUTHOR: Address = Address::repeat_byte(0xcb);
const OWNER: Address = Address::repeat_byte(0x0e);
const TARGET: Address = Address::repeat_byte(0x77);
const TIP: u64 = 1_000_000_000;

/// The devnet spec with EIP-1559 and Prague from 0, Bogota from time 0 (as `bogotaTime: 0` in a
/// custom genesis), and the frame fee rule `burn`.
fn spec(burn: bool) -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
        "bogotaTime".to_string(),
        serde_json::Value::from(0u64),
    )]));
    s.frame_fee_burn = burn;
    s
}

fn key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

fn address_of(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn frame(mode: Mode, flags: u8, to: Option<Address>, gas: u64, data: Vec<u8>) -> Frame {
    Frame {
        mode,
        flags,
        to,
        execution_gas: gas,
        state_gas: 0,
        value: U256::ZERO,
        data: Bytes::from(data),
    }
}

/// `[secp256k1 proof by the sender, VERIFY by default code, DEFAULT to TARGET]` on `chain`, the
/// proof signed over the final signature hash; a total `max_fee` of 0.1 XDC and a 1 gwei tip.
fn tx(chain: u64) -> (Bytes, Address) {
    let k = key();
    let sender = address_of(&k);
    let mut proof = sender.into_word().to_vec();
    proof.extend_from_slice(&[0; 32 + 65]);
    let mut t = FrameTx {
        chain_id: chain,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 0,
        sender,
        frames: vec![
            frame(Mode::Proof, 0, Some(SECP256K1_VERIFIER), 80_000, proof),
            frame(Mode::Verify, APPROVE_SCOPE, None, 50_000, vec![]),
            frame(Mode::Default, 0, Some(TARGET), 30_000, vec![]),
        ],
        max_fee: Bytes::from(
            U256::from(10u64)
                .pow(U256::from(17))
                .to_be_bytes_trimmed_vec(),
        ),
        max_priority_fee: Bytes::from(U256::from(TIP).to_be_bytes_trimmed_vec()),
        blob_hashes: vec![],
    };
    let h = t.signature_hash();
    let (sig, id) = k.sign_prehash_recoverable(h.as_slice()).unwrap();
    let mut d = t.frames[0].data[..64].to_vec();
    d.push(id.to_byte());
    d.extend_from_slice(&sig.to_bytes());
    t.frames[0].data = Bytes::from(d);
    assert_eq!(t.signature_hash(), h);
    (Bytes::from(t.encode()), sender)
}

/// The sender funded, and 0x88 naming [`OWNER`] the owner of [`AUTHOR`]
/// (`validatorsState[candidate].owner`, slot `keccak(candidate . 1)`).
fn world(sender: Address) -> World {
    let mut w = World::default();
    w.accounts.insert(
        sender,
        Account {
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(21))),
            ..Account::default()
        },
    );
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(AUTHOR.into_word().as_slice());
    k[63] = 1;
    w.slots.insert(
        (Address::with_last_byte(0x88), keccak256(k)),
        U256::from_be_slice(OWNER.into_word().as_slice()),
    );
    w
}

const A: Address = Address::repeat_byte(0x11);
const B: Address = Address::repeat_byte(0x22);

fn lkey() -> SigningKey {
    SigningKey::from_slice(&[1u8; 32]).unwrap()
}

fn legacy(to: Address, nonce: u64, chain_id: u64, gas_price: u128) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sign {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        chain_id: u64,
        r: u8,
        s: u8,
    }
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sent {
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
    let hash = keccak256(alloy_rlp::encode(&Sign {
        nonce,
        gas_price,
        gas: 100_000,
        to,
        value: U256::ZERO,
        data: Bytes::new(),
        chain_id,
        r: 0,
        s: 0,
    }));
    let (sig, rec) = lkey().sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    Bytes::from(alloy_rlp::encode(&Sent {
        nonce,
        gas_price,
        gas: 100_000,
        to,
        value: U256::ZERO,
        data: Bytes::new(),
        v: U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2),
        r: U256::from_be_slice(&b[..32]),
        s: U256::from_be_slice(&b[32..]),
    }))
}

#[test]
fn hunt_h52_traced_block_with_a_frame_tx_keeps_one_trace_per_tx() {
    let spec = spec(false);
    let (frame_raw, sender) = tx(spec.chain_id);
    let mut w = world(sender);
    w.accounts.insert(
        address_of(&lkey()),
        Account {
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(21))),
            ..Account::default()
        },
    );
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let base_fee = xone_evm::basefee::base_fee_for_block(&spec, 1).unwrap();
    let header = Header {
        parent_hash: parent.hash(),
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 2,
        coinbase: AUTHOR,
        base_fee: Some(U256::from(base_fee)),
        ..Header::default()
    };
    let gp = u128::from(base_fee + TIP);
    let body = Body {
        transactions: vec![
            legacy(A, 0, spec.chain_id, gp),
            frame_raw,
            legacy(B, 1, spec.chain_id, gp),
        ],
        uncles: vec![],
        withdrawals: None,
    };
    // the block itself runs: three receipts, the middle one a type-6 frame tx
    let out = execute_unsealed(&spec, &w, &header, AUTHOR, &body, &parent, &w).expect("block runs");
    let types: Vec<_> = out
        .receipts
        .iter()
        .map(|r| (r.tx_type, r.success))
        .collect();
    println!("H52 executed receipts (type, success): {types:?}");
    assert_eq!(out.receipts.len(), 3);
    let traces = trace_unsealed(
        &spec,
        &w,
        &header,
        AUTHOR,
        &body,
        &parent,
        &w,
        TraceKind::Call {
            only_top_call: true,
            with_log: false,
        },
    )
    .expect("traced run");
    let tos: Vec<_> = traces
        .iter()
        .map(|t| match t {
            TxTrace::Call(f) => format!("{:?}", f.to),
            _ => "non-call".to_string(),
        })
        .collect();
    println!("H52 block txs: [legacy->A {A}, frame(sender {sender}), legacy->B {B}]");
    println!("H52 traces returned: {} -> to = {tos:?}", traces.len());
    assert_eq!(traces.len(), 3, "one trace per transaction; got {tos:?}");
    let TxTrace::Call(last) = &traces[2] else {
        panic!("not a call trace")
    };
    assert_eq!(last.to, Some(B), "result[2] must be tx 2's trace");
}
