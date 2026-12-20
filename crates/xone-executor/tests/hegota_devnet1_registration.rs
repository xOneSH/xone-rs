#![allow(clippy::unwrap_used, clippy::expect_used)]
//! EIP-8483 devnet-1 (sys-asm#62 `bc5fa024`, EIPs#12927 `93d91e25`) through the executor.
//! The registration contracts and the leanXMSS verifier are installed only in this lab state.
//! Their addresses are not constants of the node: the verifier address is the placeholder baked
//! into the contract bytecode, and the registration code sits at the provisional predeploys the
//! Bogota system calls already use. Chain 84831. Not chain 50, 51 or 5051.

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const VALIDATOR: &str = "0x0000A087E18201ADFAB5F03B33CB571F7E158344";
const BUILDER: &str = "0x00001D225E8C1148B8F9C412A514727F9808EE20";
/// Placeholder CREATE2 address inside the pinned runtime (salt 42). Lab only.
const VERIFIER: &str = "0x55A0529f56631235589839885Be55f8a40f704f8";
const FEE: u128 = 500_000_000_000_000;
const CHAIN: u64 = 84_831;

fn code(name: &str) -> Vec<u8> {
    let text = match name {
        "validator" => include_str!("data/eip8483/validator.hex"),
        "builder" => include_str!("data/eip8483/builder.hex"),
        "verifier" => include_str!("data/eip8483/verifier.hex"),
        _ => unreachable!(),
    };
    hex::decode(text.trim()).unwrap()
}

fn spec() -> xone_chainspec::ChainSpec {
    xone_chainspec::ChainSpec::from_genesis_json(include_str!(
        "../../../conformance/hegota-devnet-0/genesis/devnet1-lab.json"
    ))
    .unwrap()
}

fn install(w: &mut World, at: Address, code: Vec<u8>) {
    let c = Bytes::from(code);
    let h = keccak256(&c);
    w.codes.insert(h, c);
    w.accounts.insert(
        at,
        Account {
            nonce: 1,
            code_hash: h,
            ..Account::default()
        },
    );
}

fn key() -> SigningKey {
    SigningKey::from_slice(&[0x44; 32]).unwrap()
}

fn sender() -> Address {
    let pk = key().verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

fn signed(to: Address, data: Vec<u8>, value: U256, gas: u64) -> Bytes {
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
    let data = Bytes::from(data);
    let hash = keccak256(alloy_rlp::encode(&Sign {
        nonce: 0,
        gas_price: 1,
        gas,
        to,
        value,
        data: data.clone(),
        chain_id: CHAIN,
        r: 0,
        s: 0,
    }));
    let (sig, rec) = key().sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    Bytes::from(alloy_rlp::encode(&Sent {
        nonce: 0,
        gas_price: 1,
        gas,
        to,
        value,
        data,
        v: U256::from(u64::from(rec.to_byte()) + 35 + CHAIN * 2),
        r: U256::from_be_slice(&b[..32]),
        s: U256::from_be_slice(&b[32..]),
    }))
}

fn world(with_verifier: bool) -> World {
    let mut w = World::default();
    for a in [
        "0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02",
        "0x0000F90827F1C53a10cb7A02335B175320002935",
        "0x00000961Ef480Eb55e80D19ad83579A64c007002",
        "0x0000BBdDc7CE488642fb579F8B00f3a590007251",
        "0x0000BFF46984E3725691fa540a8c7589300D8282",
        "0x000064D678505AD48F8CCB093BC65613800E8282",
    ] {
        install(&mut w, a.parse().unwrap(), vec![0x00]);
    }
    install(&mut w, VALIDATOR.parse().unwrap(), code("validator"));
    install(&mut w, BUILDER.parse().unwrap(), code("builder"));
    if with_verifier {
        install(&mut w, VERIFIER.parse().unwrap(), code("verifier"));
    }
    w.accounts.insert(
        sender(),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(18))),
            ..Account::default()
        },
    );
    w
}

fn header(parent: &Header, gas_limit: u64) -> Header {
    Header {
        number: parent.number + 1,
        parent_hash: parent.hash(),
        timestamp: parent.timestamp + 12,
        gas_limit,
        base_fee: Some(U256::from(1u64)),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_root: Some(B256::ZERO),
        coinbase: Address::repeat_byte(0xcb),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    }
}

fn parent() -> Header {
    Header {
        number: 0,
        timestamp: 1,
        gas_limit: 30_000_000,
        base_fee: Some(U256::from(1u64)),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    }
}

fn run(w: &World, txs: Vec<Bytes>, gas_limit: u64) -> Result<BlockOutcome, ExecError> {
    let parent = parent();
    let header = header(&parent, gas_limit);
    let body = Body {
        transactions: txs,
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    execute_unsealed(&spec(), w, &header, header.coinbase, &body, &parent, w)
}

fn registration() -> Vec<u8> {
    hex::decode(
        include_str!("../../../labs/pq/eip8483-reg/tests/fixtures/devnet1_validator.hex").trim(),
    )
    .unwrap()
}

fn request(out: &BlockOutcome, ty: u8) -> Vec<u8> {
    let Some(list) = out.requests.as_deref() else {
        return Vec::new();
    };
    list.iter()
        .find(|r| r.first() == Some(&ty))
        .map_or_else(Vec::new, |r| r[1..].to_vec())
}

#[test]
fn lab_genesis_is_ethereum_rules_and_has_no_reward_gap() {
    let spec = spec();
    assert_eq!(spec.chain_id, CHAIN);
    assert!(spec.chain_id != 50 && spec.chain_id != 51 && spec.chain_id != 5051);
    assert!(spec.ethereum_rules);
    assert!(spec.is_bogota_at(1, 12));
    assert!(xone_chainspec::reward_schedule_gaps(&spec).is_empty());
    let runtime = code("validator");
    assert!(
        runtime
            .windows(20)
            .any(|w| w == hex::decode(&VERIFIER[2..]).unwrap()),
        "the runtime carries the lab verifier address"
    );
    assert_eq!(runtime.len(), 562);
    assert_eq!(code("builder").len(), 496);
    assert_eq!(code("verifier").len(), 781);
}

#[test]
fn a_valid_proof_registers_and_a_changed_byte_or_a_missing_verifier_reverts() {
    let data = registration();
    assert_eq!(data.len(), 2_394);
    let tx = signed(
        VALIDATOR.parse().unwrap(),
        data.clone(),
        U256::from(FEE),
        8_000_000,
    );
    let out = run(&world(true), vec![tx], 30_000_000).expect("block");
    let receipt = &out.receipts[0];
    assert!(receipt.success, "registration gas {}", receipt.gas_used);
    let lens: Vec<_> = receipt.logs.iter().map(|l| l.data.data.len()).collect();
    assert!(
        lens.contains(&150),
        "registration logs {lens:?} gas {}",
        receipt.gas_used
    );
    // Measured 16 Dec 2026 by this test (debug executor, not a release binary).
    assert_eq!(receipt.gas_used, 638_354);
    eprintln!("DEVNET1_REG_GAS {}", receipt.gas_used);

    let mut flipped = data.clone();
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let tx = signed(
        VALIDATOR.parse().unwrap(),
        flipped,
        U256::from(FEE),
        8_000_000,
    );
    let out = run(&world(true), vec![tx], 30_000_000).expect("block");
    assert!(!out.receipts[0].success, "one changed byte must revert");

    let tx = signed(VALIDATOR.parse().unwrap(), data, U256::from(FEE), 8_000_000);
    let out = run(&world(false), vec![tx], 30_000_000).expect("block");
    assert!(
        !out.receipts[0].success,
        "a missing verifier must revert the registration"
    );
}

#[test]
fn a_builder_proof_registers_and_a_changed_byte_or_a_missing_verifier_reverts() {
    let data = hex::decode(
        include_str!("../../../labs/pq/eip8483-reg/tests/fixtures/devnet1_builder.hex").trim(),
    )
    .unwrap();
    assert_eq!(data.len(), 2_352);

    let mut changed = data.clone();
    *changed.last_mut().unwrap() ^= 1;
    for (calldata, with_verifier, expected) in [
        (data.clone(), true, true),
        (changed, true, false),
        (data, false, false),
    ] {
        let tx = signed(
            BUILDER.parse().unwrap(),
            calldata,
            U256::from(FEE),
            8_000_000,
        );
        let out = run(&world(with_verifier), vec![tx], 30_000_000).expect("block");
        let receipt = &out.receipts[0];
        assert_eq!(
            receipt.success, expected,
            "verifier installed: {with_verifier}"
        );
        if expected {
            assert!(receipt.logs.iter().any(|log| log.data.data.len() == 108));
        }
    }
}

#[test]
fn a_consolidation_passes_with_no_verifier() {
    let mut data = vec![0xb1; 48];
    data.extend_from_slice(&[0; 32]);
    data.extend_from_slice(&[0xc3; 48]);
    assert_eq!(data.len(), 128);
    let tx = signed(VALIDATOR.parse().unwrap(), data, U256::from(FEE), 1_000_000);
    let out = run(&world(false), vec![tx], 30_000_000).expect("block");
    let receipt = &out.receipts[0];
    assert!(receipt.success, "consolidation gas {}", receipt.gas_used);
    let lens: Vec<_> = receipt.logs.iter().map(|l| l.data.data.len()).collect();
    assert!(
        lens.contains(&150),
        "consolidation logs {lens:?} gas {}",
        receipt.gas_used
    );
    // Measured 16 Dec 2026 by this test. No verifier is installed.
    assert_eq!(receipt.gas_used, 686_848);
    eprintln!("DEVNET1_CONSOLIDATION_GAS {}", receipt.gas_used);
}

fn slot(n: u64) -> B256 {
    B256::from(U256::from(n).to_be_bytes::<32>())
}

/// The contract returns at most 1,024 records. 1,025 queued records drain 1,024 and leave one.
#[test]
fn a_backlog_above_1024_dequeues_1024_records() {
    let mut w = world(true);
    let validator: Address = VALIDATOR.parse().unwrap();
    let builder: Address = BUILDER.parse().unwrap();
    // slot 3 is the queue tail. Head (slot 2) stays zero.
    w.slots.insert((validator, slot(3)), U256::from(1_025u64));
    w.slots.insert((builder, slot(3)), U256::from(1_025u64));
    let out = run(&w, vec![], 30_000_000).expect("dequeue");
    assert_eq!(request(&out, 5).len(), 1_024 * 150);
    assert_eq!(request(&out, 6).len(), 1_024 * 108);
    assert_eq!(out.gas_used, 0, "the system call pays no block gas");
    eprintln!("DEVNET1_DEQUEUE_GAS {}", out.gas_used);
}
