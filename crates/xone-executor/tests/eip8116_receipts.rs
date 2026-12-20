#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // integration test: a panic is the failure report
//! EIP-8116 stores each transaction's own gas in the receipt field that the receipts root hashes.
//! A block with two transfers and then a frame transaction checks the serial writes. The frame
//! and the second transfer are past index 0, where a transaction's own gas and the running sum
//! are the same number. A plain block on the speculative path, and an Amsterdam block on the
//! access-list path, check the other two: those paths do not take a frame transaction. Each run
//! is at `eip8116Time - 1`, `eip8116Time` and `eip8116Time + 1`. With the evm2 backend built, the
//! same blocks run again on that engine.

mod support;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use support::World;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_evm::frame::{Frame, FrameTx, Mode, Profile, APPROVE_SCOPE};
use xone_evm::frame_claim::SECP256K1_VERIFIER;
use xone_evm::special::Receipt;
use xone_executor::{
    bal_parallel_blocks, execute_prefix, execute_simulated, execute_unsealed, offer_hint,
    set_parallel_execution, speculative_parallel_blocks, tx::Tx, BlockOutcome, SimFlags,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

const WHEN: u64 = 1_000;
const TIP: u64 = 1_000_000_000;
const AUTHOR: Address = Address::repeat_byte(0xcb);
const TARGET: Address = Address::repeat_byte(0x77);

fn key(byte: u8) -> SigningKey {
    SigningKey::from_slice(&[byte; 32]).unwrap()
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

fn frame_tx(chain: u64) -> (Bytes, Address) {
    let k = key(7);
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
    (Bytes::from(t.encode()), sender)
}

/// A signed legacy transfer. `to` is not the sender.
fn transfer(k: &SigningKey, chain: u64, nonce: u64, to: Address, gas_price: u128) -> Bytes {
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
        gas_price,
        gas: 21_000,
        to,
        value: U256::from(1u64),
        data: Bytes::new(),
        v: U256::from(chain),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, rec) = k
        .sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
        .unwrap();
    let b = sig.to_bytes();
    l.v = U256::from(u64::from(rec.to_byte()) + 35 + chain * 2);
    l.r = U256::from_be_slice(&b[..32]);
    l.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&l).into()
}

fn fund(w: &mut World, who: Address) {
    w.accounts.insert(
        who,
        Account {
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(21))),
            ..Account::default()
        },
    );
}

/// Stored receipt gas is the transaction's own gas exactly when `on` is set, and the running
/// sum otherwise. Two receipts with different gas make the two shapes unequal.
fn expect_gas(receipts: &[Receipt], on: bool) {
    assert!(receipts.len() >= 2, "{}", receipts.len());
    let stored: Vec<u64> = receipts.iter().map(|r| r.cumulative_gas_used).collect();
    let own: Vec<u64> = receipts.iter().map(|r| r.gas_used).collect();
    assert!(own.iter().all(|g| *g > 0), "{own:?}");
    if on {
        assert_eq!(stored, own, "per-transaction gas");
        let sum = own.iter().fold(0u64, |s, g| s.saturating_add(*g));
        assert_ne!(
            stored[1], sum,
            "a running sum would not equal the second gas"
        );
    } else {
        let mut sum = 0u64;
        for (i, g) in own.iter().enumerate() {
            sum = sum.saturating_add(*g);
            assert_eq!(stored[i], sum, "running sum at {i}");
        }
    }
}

fn xdc_with_row() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.ethereum_rules = true;
    s.eip1559 = ForkBlock::At(0);
    s.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
        "bogotaTime".to_string(),
        serde_json::Value::from(0u64),
    )]));
    s.eip8116_time = Some(WHEN);
    s
}

fn serial_frame(time: u64) -> BlockOutcome {
    let spec = xdc_with_row();
    let (frame, frame_sender) = frame_tx(spec.chain_id);
    let payer = key(9);
    let payer_addr = address_of(&payer);
    let mut w = World::default();
    fund(&mut w, frame_sender);
    fund(&mut w, payer_addr);
    let mut slot = [0u8; 64];
    slot[..32].copy_from_slice(AUTHOR.into_word().as_slice());
    slot[63] = 1;
    w.slots.insert(
        (Address::with_last_byte(0x88), keccak256(slot)),
        U256::from_be_slice(Address::repeat_byte(0x0e).into_word().as_slice()),
    );
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        timestamp: time.saturating_sub(1),
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number: 1,
        gas_limit: 30_000_000,
        timestamp: time,
        coinbase: AUTHOR,
        base_fee: xone_evm::basefee::base_fee_for_block(&spec, 1).map(U256::from),
        ..Header::default()
    };
    let price = xone_evm::basefee::base_fee_for_block(&spec, 1).unwrap_or(1);
    let gas_price = u128::from(price) + u128::from(TIP);
    let body = Body {
        transactions: vec![
            transfer(&payer, spec.chain_id, 0, Address::repeat_byte(1), gas_price),
            transfer(&payer, spec.chain_id, 1, Address::repeat_byte(2), gas_price),
            frame,
        ],
        uncles: vec![],
        withdrawals: None,
    };
    set_parallel_execution(false);
    execute_unsealed(&spec, &w, &header, AUTHOR, &body, &parent, &w)
        .unwrap_or_else(|e| panic!("serial frame block at {time}: {e}"))
}

fn hoodi_row() -> (ChainSpec, Header, Header) {
    let mut spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
    spec.eip8116_time = Some(WHEN);
    let parent = Header {
        number: 9,
        timestamp: WHEN - 12,
        gas_limit: 30_000_000,
        base_fee: Some(U256::from(1_000_000_000u64)),
        layout: xone_primitives::HeaderLayout::Ethereum,
        excess_blob_gas: Some(0),
        blob_gas_used: Some(0),
        ..Header::default()
    };
    let header = Header {
        number: 10,
        timestamp: WHEN,
        parent_hash: parent.hash(),
        coinbase: AUTHOR,
        parent_beacon_root: Some(B256::ZERO),
        ..parent.clone()
    };
    (spec, parent, header)
}

fn parallel_plain(time: u64) -> BlockOutcome {
    let (spec, mut parent, mut header) = hoodi_row();
    parent.timestamp = time.saturating_sub(12);
    header.timestamp = time;
    header.parent_hash = parent.hash();
    assert_eq!(spec.is_eip8116_at(time), time >= WHEN);
    assert!(!spec.is_amsterdam_at(header.number, header.timestamp));
    let mut w = World {
        parallel_view: true,
        ..World::default()
    };
    let mut txs = vec![];
    for byte in [3u8, 4] {
        let k = key(byte);
        fund(&mut w, address_of(&k));
        txs.push(transfer(
            &k,
            spec.chain_id,
            0,
            Address::repeat_byte(0x20 + byte),
            2_000_000_000,
        ));
    }
    let body = Body {
        transactions: txs,
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    let before = speculative_parallel_blocks();
    set_parallel_execution(true);
    let out = execute_prefix(&spec, &w, &header, &body, 2, &parent, &w)
        .unwrap_or_else(|e| panic!("parallel block at {time}: {e}"));
    set_parallel_execution(false);
    assert_eq!(
        speculative_parallel_blocks() - before,
        1,
        "the speculative path did not build the receipts"
    );
    out
}

/// Caller-seeded hash chain, heavy enough that the access-list path keeps the block.
const HASH: &[u8] = &[
    0x33, 0x60, 0x00, 0x52, 0x61, 0x08, 0x00, 0x5b, 0x60, 0x20, 0x60, 0x00, 0x20, 0x60, 0x00, 0x52,
    0x60, 0x01, 0x90, 0x03, 0x80, 0x60, 0x07, 0x57, 0x00,
];

fn bal_plain(time: u64) -> BlockOutcome {
    let mut spec = xone_chainspec::EthereumNetwork::Sepolia.spec().unwrap();
    spec.amsterdam = ForkBlock::At(0);
    // A real Sepolia timestamp, so the header shape matches a chain that already has Cancun.
    // The row is placed so this block is at eip8116Time - 1, eip8116Time or eip8116Time + 1.
    let at = 1_677_557_088 + 86_400;
    let row = at + WHEN - time;
    spec.eip8116_time = Some(row);
    let called = Address::repeat_byte(0xc8);
    let mut w = World {
        parallel_view: true,
        ..World::default()
    };
    let code = Bytes::from_static(HASH);
    let hash = keccak256(&code);
    w.codes.insert(hash, code);
    w.accounts.insert(
        called,
        Account {
            nonce: 1,
            code_hash: hash,
            ..Account::default()
        },
    );
    let n = 2;
    let txs: Vec<Tx> = (0..n)
        .map(|i| {
            let from = Address::from_word(B256::from(U256::from(0x1000 + i)));
            fund(&mut w, from);
            Tx {
                ty: 2,
                chain_id: Some(spec.chain_id),
                nonce: 0,
                gas_price: U256::from(2_000_000_000u64),
                priority_fee: Some(U256::from(1u64)),
                gas: 300_000,
                to: Some(called),
                value: U256::ZERO,
                data: Bytes::new(),
                access_list: vec![],
                from,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            }
        })
        .collect();
    let parent = Header {
        number: 6_000_000,
        timestamp: at - 12,
        gas_limit: 30_000_000,
        gas_used: 15_000_000,
        base_fee: Some(U256::from(1_000_000_000u64)),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let mut header = Header {
        number: parent.number + 1,
        parent_hash: parent.hash(),
        timestamp: at,
        gas_limit: 30_000_000,
        base_fee: parent.base_fee,
        coinbase: AUTHOR,
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let body = Body {
        transactions: txs.iter().map(Tx::unsigned_raw).collect(),
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    let senders: Vec<Address> = txs.iter().map(|t| t.from).collect();
    set_parallel_execution(false);
    let serial = execute_simulated(
        &spec,
        &w,
        &header,
        AUTHOR,
        &body,
        &senders,
        &parent,
        &w,
        SimFlags::default(),
    )
    .unwrap_or_else(|e| panic!("bal serial at {time}: {e}"));
    assert!(
        serial.receipts.iter().all(|r| r.success),
        "a transaction failed: {:?}",
        serial.receipts
    );
    assert!(
        serial.bal.is_some(),
        "no access list, gas {}",
        serial.gas_used
    );
    header.block_access_list_hash = serial.bal_hash;
    header.gas_used = serial.gas_used;
    let before = bal_parallel_blocks();
    set_parallel_execution(true);
    assert!(offer_hint(&header, serial.bal.as_deref().unwrap()));
    let out = execute_simulated(
        &spec,
        &w,
        &header,
        AUTHOR,
        &body,
        &senders,
        &parent,
        &w,
        SimFlags::default(),
    )
    .unwrap_or_else(|e| panic!("bal path at {time}: {e}"));
    set_parallel_execution(false);
    assert_eq!(
        bal_parallel_blocks() - before,
        1,
        "the access-list path did not build the receipts"
    );
    out
}

fn every_path() {
    for (time, on) in [(WHEN - 1, false), (WHEN, true), (WHEN + 1, true)] {
        let serial = serial_frame(time);
        let frame_at = serial
            .receipts
            .iter()
            .position(|r| r.frame.is_some())
            .expect("the block has a frame transaction");
        assert!(
            frame_at > 0,
            "the frame receipt is at index 0, where its own gas equals the running sum"
        );
        assert!(
            serial.receipts.iter().skip(1).any(|r| r.frame.is_none()),
            "no plain transaction sits past index 0"
        );
        let frame = &serial.receipts[frame_at];
        let through: u64 = serial.receipts[..=frame_at]
            .iter()
            .map(|r| r.gas_used)
            .sum();
        if on {
            assert_eq!(
                frame.cumulative_gas_used, frame.gas_used,
                "the frame receipt at {time} stored the running sum {through}"
            );
        } else {
            assert_eq!(frame.cumulative_gas_used, through);
        }
        expect_gas(&serial.receipts, on);
        expect_gas(&parallel_plain(time).receipts, on);
        expect_gas(&bal_plain(time).receipts, on);
    }
}

#[test]
fn eip8116_stores_per_tx_gas_on_the_serial_parallel_and_bal_paths() {
    // The frame transaction still runs on revm. The transfers select evm2, so a build with that
    // backend proves the same receipt field on both engines. This pass is first: a broken frame
    // receipt fails while evm2 is the selected engine.
    #[cfg(feature = "evm2-backend")]
    {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                let _ = xone_executor::set_exec_backend(xone_evm::api::Engine::Revm);
            }
        }
        let _restore = Restore;
        xone_executor::set_exec_backend(xone_evm::api::Engine::Evm2).unwrap();
        let before = xone_executor::evm2_counts();
        every_path();
        let after = xone_executor::evm2_counts();
        assert!(after.evm2 > before.evm2, "evm2 ran no transaction\n{after}");
    }
    every_path();
}
