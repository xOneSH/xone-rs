#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Hegota devnet-0 case H0-8483-BAL-01 at block level (EIP-8483 at `c589aaac`, "Block access list
//! size"). The two Bogota registration system calls of a block drain a full validator backlog
//! (5,125 items: the contract and 4 + 5 x 1,024 keys) and a full builder backlog (4,101 items:
//! the contract and 4 + 4 x 1,024 keys). The calls pay no block gas, so only the EIP-7928 cap
//! `bal_items <= gas_limit / ITEM_COST` decides the block. Each registration contract is a stand-in
//! that reads as many distinct slots as a full dequeue reads: the cap counts items, not the queue
//! layout.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
use xone_primitives::Header;
use xone_state::Account;

mod support;
use support::World;

/// EIP-8483 validator and builder PQ registration contracts (provisional predeploys).
const VALIDATOR_PQ: &str = "0x0000A087e18201ADFAb5f03b33Cb571F7E158344";
const BUILDER_PQ: &str = "0x00001D225E8C1148B8f9C412A514727f9808ee20";
/// Keys a full dequeue reads: 4 queue slots and 5 (validator) or 4 (builder) slots per request.
const VALIDATOR_KEYS: u16 = 4 + 5 * 1024;
const BUILDER_KEYS: u16 = 4 + 4 * 1024;
/// EIP-7928 `ITEM_COST`.
const ITEM_COST: u64 = 2000;
/// The lowest block gas limit in `tests/bogota/eip8483_pq_material_registration` of
/// `tests-hegota-devnet@v0.1.0`: the `below_cap` case of `bal_dequeues_at_item_cap.json`.
const LOWEST_FIXTURE_GAS_LIMIT: u64 = 141_999;

fn spec() -> xone_chainspec::ChainSpec {
    let json = format!(
        r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
        "osakaTime":0,"amsterdamTime":0,"bogotaTime":0}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{}","coinbase":"0x{}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        "0".repeat(64),
        "0".repeat(40),
    );
    xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap()
}

/// `SLOAD` of slots `n - 1` down to 0, then `STOP`.
fn reads(n: u16) -> Vec<u8> {
    let [hi, lo] = n.to_be_bytes();
    vec![
        0x61, hi, lo, 0x5b, 0x80, 0x15, 0x60, 0x13, 0x57, 0x60, 0x01, 0x90, 0x03, 0x80, 0x54, 0x50,
        0x60, 0x03, 0x56, 0x5b, 0x00,
    ]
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

/// An empty Bogota block at `gas_limit` whose registration calls drain both backlogs.
fn run(gas_limit: u64) -> Result<BlockOutcome, ExecError> {
    let mut w = World::default();
    // the other system contracts the block calls (EIP-4788, EIP-2935, EIP-7002, EIP-7251, EIP-8282)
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
    install(&mut w, VALIDATOR_PQ.parse().unwrap(), reads(VALIDATOR_KEYS));
    install(&mut w, BUILDER_PQ.parse().unwrap(), reads(BUILDER_KEYS));
    let parent = Header {
        number: 0,
        timestamp: 1,
        gas_limit,
        base_fee: Some(U256::from(7u64)),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let header = Header {
        number: 1,
        parent_hash: parent.hash(),
        timestamp: 12,
        gas_limit,
        base_fee: Some(U256::from(7u64)),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_root: Some(B256::ZERO),
        coinbase: Address::repeat_byte(0xcb),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let body = Body {
        transactions: vec![],
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    execute_unsealed(&spec(), &w, &header, header.coinbase, &body, &parent, &w)
}

/// Items of each listed account: the address and its keys (changed and read).
fn items_by_account(out: &BlockOutcome) -> Vec<(Address, u64)> {
    let len = |v: &serde_json::Value| u64::try_from(v.as_array().map_or(0, Vec::len)).unwrap();
    out.bal_json()
        .expect("a Bogota block keeps a list")
        .as_array()
        .unwrap()
        .iter()
        .map(|a| {
            (
                a["address"].as_str().unwrap().parse().unwrap(),
                1 + len(&a["storageChanges"]) + len(&a["storageReads"]),
            )
        })
        .collect()
}

fn items_of(out: &BlockOutcome, a: &str) -> u64 {
    let a: Address = a.parse().unwrap();
    items_by_account(out)
        .into_iter()
        .find_map(|(x, n)| (x == a).then_some(n))
        .unwrap_or(0)
}

/// H0-8483-BAL-01: the dequeue adds 9,226 items and no block gas. The block is accepted exactly
/// when all its items fit `gas_limit / ITEM_COST` and refused with `AccessListTooLarge` one gas
/// below that. At the lowest gas limit of the fixtures (141,999, cap 70) it is refused.
#[test]
fn h0_8483_bal_01_block_drains_both_backlogs_against_the_item_cap() {
    let out = run(60_000_000).expect("a full dequeue fits at 60,000,000");
    assert_eq!(items_of(&out, VALIDATOR_PQ), 5_125);
    assert_eq!(items_of(&out, BUILDER_PQ), 4_101);
    assert_eq!(out.gas_used, 0, "system calls use no block gas");
    let total: u64 = items_by_account(&out).iter().map(|(_, n)| n).sum();
    let other = total - 9_226;
    assert!(
        other < 32,
        "the other system contracts add a few items: {other}"
    );

    let edge = total * ITEM_COST;
    assert!(run(edge).is_ok(), "accepted at gas limit {edge}");
    match run(edge - 1) {
        Err(ExecError::AccessListTooLarge { items, limit }) => {
            assert_eq!((items, limit), (total, total - 1));
        }
        other => panic!("gas limit {}: {other:?}", edge - 1),
    }
    // below 18,452,000 the dequeue alone is over the cap
    assert!(matches!(
        run(9_226 * ITEM_COST - 1),
        Err(ExecError::AccessListTooLarge { .. })
    ));
    // the verdict at the lowest gas limit of the fixtures: refused, the cap is 70 items
    match run(LOWEST_FIXTURE_GAS_LIMIT) {
        Err(ExecError::AccessListTooLarge { items, limit }) => {
            assert_eq!((items, limit), (total, 70));
        }
        other => panic!("gas limit {LOWEST_FIXTURE_GAS_LIMIT}: {other:?}"),
    }
}

fn hex_code(name: &str) -> Vec<u8> {
    let text = match name {
        "validator" => include_str!("data/eip8483/validator.hex"),
        "builder" => include_str!("data/eip8483/builder.hex"),
        _ => unreachable!(),
    };
    alloy_primitives::hex::decode(text.trim()).unwrap()
}

/// `PUSH1 n; MUL; PUSH1 4; ADD` is the queue stride in the devnet-1 runtime (4 is the queue offset).
fn slots_per_item(code: &[u8]) -> u16 {
    let mut pc = 0;
    let mut found = None;
    while pc < code.len() {
        let op = code[pc];
        if (0x60..=0x7f).contains(&op) {
            let n = usize::from(op - 0x5f);
            if n == 1
                && code.get(pc + 2) == Some(&0x02)
                && code.get(pc + 3..pc + 6) == Some(&[0x60, 0x04, 0x01])
            {
                let s = u16::from(code[pc + 1]);
                assert_eq!(found.unwrap_or(s), s);
                found = Some(s);
            }
            pc += 1 + n;
        } else {
            pc += 1;
        }
    }
    found.expect("stride")
}

/// Devnet-1 case of the full dequeue. The stand-in reads as many slots as the devnet-1 runtime's stride
/// says a full drain reads: three fixed keys (inhibitor, head, tail; slot 1 is unused) plus
/// `slots * 1,024`. The devnet-0 case above is unchanged.
#[test]
fn devnet1_full_dequeue_reads_the_stride_from_the_bytecode() {
    let v_slots = slots_per_item(&hex_code("validator"));
    let b_slots = slots_per_item(&hex_code("builder"));
    assert_eq!((v_slots, b_slots), (5, 4));
    const FIXED: u16 = 3;
    let v_keys = FIXED + v_slots * 1024;
    let b_keys = FIXED + b_slots * 1024;
    assert_eq!((v_keys, b_keys), (3 + 5 * 1024, 3 + 4 * 1024));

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
    install(&mut w, VALIDATOR_PQ.parse().unwrap(), reads(v_keys));
    install(&mut w, BUILDER_PQ.parse().unwrap(), reads(b_keys));
    let gas_limit = 60_000_000;
    let parent = Header {
        number: 0,
        timestamp: 1,
        gas_limit,
        base_fee: Some(U256::from(7u64)),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let header = Header {
        number: 1,
        parent_hash: parent.hash(),
        timestamp: 12,
        gas_limit,
        base_fee: Some(U256::from(7u64)),
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        parent_beacon_root: Some(B256::ZERO),
        coinbase: Address::repeat_byte(0xcb),
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: Some(alloy_trie::EMPTY_ROOT_HASH),
        ..Header::default()
    };
    let body = Body {
        transactions: vec![],
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    let out = execute_unsealed(&spec(), &w, &header, header.coinbase, &body, &parent, &w)
        .expect("devnet-1 full dequeue fits at 60,000,000");
    assert_eq!(items_of(&out, VALIDATOR_PQ), u64::from(v_keys) + 1);
    assert_eq!(items_of(&out, BUILDER_PQ), u64::from(b_keys) + 1);
    assert_eq!(out.gas_used, 0, "system calls use no block gas");
}
