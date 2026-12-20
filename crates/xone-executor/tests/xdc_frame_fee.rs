#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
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
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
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

fn run(burn: bool) -> (BlockOutcome, World, Address, u64) {
    let (out, w, sender, base_fee) = execute(burn, None);
    let out = out.expect("the XDC block with a frame transaction runs");
    (out, w, sender, base_fee)
}

/// The block of [`run`], with `full` (if given) already holding the largest legal balance,
/// 2^264 - 1.
fn execute(
    burn: bool,
    full: Option<Address>,
) -> (Result<BlockOutcome, ExecError>, World, Address, u64) {
    let spec = spec(burn);
    let (raw, sender) = tx(spec.chain_id);
    let mut w = world(sender);
    if let Some(a) = full {
        w.accounts.insert(
            a,
            Account {
                balance: WideBalance::from_be_bytes(&[0xff; 33]),
                ..Account::default()
            },
        );
    }
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 2,
        coinbase: AUTHOR,
        base_fee: xone_evm::basefee::base_fee_for_block(&spec, 1).map(U256::from),
        ..Header::default()
    };
    let base_fee = xone_evm::basefee::base_fee_for_block(&spec, 1).unwrap();
    let body = Body {
        transactions: vec![raw],
        uncles: vec![],
        withdrawals: None,
    };
    let out = execute_unsealed(&spec, &w, &header, AUTHOR, &body, &parent, &w);
    (out, w, sender, base_fee)
}

/// A fee credit that would take the account it lands on above the largest legal balance fails the
/// block, as the fee credit of every other transaction does: the owner under the XDC rule, the
/// coinbase under the Ethereum rule. The credit is not dropped.
#[test]
fn a_frame_fee_credit_above_the_balance_bound_fails_the_block() {
    for (burn, credited) in [(false, OWNER), (true, AUTHOR)] {
        let Err(e) = execute(burn, Some(credited)).0 else {
            panic!("burn {burn}: the block ran with a credit above the bound");
        };
        assert!(
            e.to_string()
                .contains("balance credit above the legal bound"),
            "burn {burn}: {e}"
        );
        // the same block with the other account full runs: only the credited account matters
        let other = if credited == OWNER { AUTHOR } else { OWNER };
        assert!(execute(burn, Some(other)).0.is_ok(), "burn {burn}");
    }
}

/// The block of [`run`] (XDC rule) with [`TARGET`] running `CALL(gas, sender, max_cost)`: it holds
/// `max_cost`, the gas limit of the frames times the base fee and tip, and sends it back to the
/// sender, which starts with `start`.
fn execute_refund(start: WideBalance) -> Result<BlockOutcome, ExecError> {
    let spec = spec(false);
    let (raw, sender) = tx(spec.chain_id);
    let base_fee = xone_evm::basefee::base_fee_for_block(&spec, 1).unwrap();
    let max_cost = U256::from(160_000u64) * U256::from(base_fee + TIP);
    // PUSH1 0 (x4), PUSH32 max_cost, PUSH20 sender, GAS, CALL, STOP
    let mut code = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x7f];
    code.extend_from_slice(&max_cost.to_be_bytes::<32>());
    code.push(0x73);
    code.extend_from_slice(sender.as_slice());
    code.extend_from_slice(&[0x5a, 0xf1, 0x00]);
    let mut w = world(sender);
    let h = keccak256(&code);
    w.codes.insert(h, Bytes::from(code));
    w.accounts.insert(
        TARGET,
        Account {
            balance: WideBalance::from(max_cost),
            code_hash: h,
            ..Account::default()
        },
    );
    w.accounts.insert(
        sender,
        Account {
            balance: start,
            ..Account::default()
        },
    );
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 2,
        coinbase: AUTHOR,
        base_fee: Some(U256::from(base_fee)),
        ..Header::default()
    };
    let body = Body {
        transactions: vec![raw],
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(&spec, &w, &header, AUTHOR, &body, &parent, &w)
}

/// The refund of the unused gas to the payer fails the block when it would take the payer above
/// the largest legal balance, as the handler fails such a refund. The sender starts at the bound,
/// pays `max_cost`, gets `max_cost` back from [`TARGET`], and the refund is the credit above the
/// bound. One `max_fee` lower, the same block runs.
#[test]
fn a_frame_payer_refund_above_the_balance_bound_fails_the_block() {
    let full = WideBalance::from_be_bytes(&[0xff; 33]);
    let Err(e) = execute_refund(full.clone()) else {
        panic!("the block ran with a payer refund above the bound");
    };
    assert!(
        e.to_string()
            .contains("balance credit above the legal bound"),
        "{e}"
    );
    let lower = full
        .checked_sub(U256::from(10u64).pow(U256::from(17)))
        .unwrap();
    let out = execute_refund(lower).expect("the block one max_fee lower runs");
    assert!(out.receipts[0].success, "{:?}", out.receipts);
}

/// The balance of `a` after the block (before it when the block did not touch it).
fn balance(out: &BlockOutcome, w: &World, a: Address) -> U256 {
    let acc = match out.diff.accounts.get(&a) {
        Some(x) => x.clone(),
        None => w.accounts.get(&a).cloned(),
    };
    acc.map_or(U256::ZERO, |x| x.balance.to_u256().unwrap())
}

#[test]
fn a_frame_tx_pays_its_whole_fee_to_the_coinbase_owner_under_the_xdc_rule() {
    let (out, w, sender, base_fee) = run(false);
    assert_eq!(out.receipts.len(), 1);
    assert!(out.receipts[0].success, "{:?}", out.receipts);
    assert_eq!(out.receipts[0].tx_type, 6);
    let used = U256::from(out.receipts[0].gas_used);
    let paid = balance(&out, &w, sender);
    let charged = U256::from(10u64).pow(U256::from(21)) - paid;
    assert_eq!(charged, used * U256::from(base_fee + TIP));
    // nothing burned: the owner gets all of it, the coinbase itself nothing
    assert_eq!(balance(&out, &w, OWNER), charged);
    assert_eq!(balance(&out, &w, AUTHOR), U256::ZERO);
}

#[test]
fn a_frame_tx_burns_the_base_fee_under_the_ethereum_rule() {
    let (out, w, sender, base_fee) = run(true);
    assert!(out.receipts[0].success, "{:?}", out.receipts);
    let used = U256::from(out.receipts[0].gas_used);
    let charged = U256::from(10u64).pow(U256::from(21)) - balance(&out, &w, sender);
    assert_eq!(charged, used * U256::from(base_fee + TIP));
    // the coinbase gets the priority fee, the base fee is burned, the owner gets nothing
    assert_eq!(balance(&out, &w, AUTHOR), used * U256::from(TIP));
    assert_eq!(balance(&out, &w, OWNER), U256::ZERO);
}

/// The two rules give two state roots for the same block (the credit lands on different
/// accounts), and each rule gives one root however often the block runs.
#[test]
fn the_fee_rule_is_consensus_and_each_rule_is_deterministic() {
    let (a, ..) = run(false);
    let (b, ..) = run(true);
    assert_ne!(a.state_root, b.state_root);
    assert_eq!(a.receipt_root, b.receipt_root);
    assert_eq!(run(false).0.state_root, a.state_root);
    assert_eq!(run(true).0.state_root, b.state_root);
}

/// The rule never reaches a chain without `bogotaTime`: the same block on the devnet spec without
/// Bogota refuses the frame transaction.
#[test]
fn without_bogota_time_the_xdc_block_refuses_the_frame_tx() {
    let mut s = spec(false);
    s.eip7910 = None;
    let (raw, sender) = tx(s.chain_id);
    let w = world(sender);
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 2,
        base_fee: xone_evm::basefee::base_fee_for_block(&s, 1).map(U256::from),
        ..Header::default()
    };
    let body = Body {
        transactions: vec![raw],
        uncles: vec![],
        withdrawals: None,
    };
    assert!(execute_unsealed(&s, &w, &header, AUTHOR, &body, &parent, &w).is_err());
}
