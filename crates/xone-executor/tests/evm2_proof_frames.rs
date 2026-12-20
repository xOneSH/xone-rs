#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! `--exec.backend evm2` under `proofFramesTime`: the EIP-8141 claim-only verifier addresses
//! (ethereum/EIPs `7188434ff8a816c192663fb8b150ae344ad52fa3`) are a revm handler rule that evm2
//! does not have, so every transaction of such a block runs on revm and the block equals revm's.
//! Without the flag the same transaction still runs on evm2. The engine is process-wide, so this
//! file holds one test.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_consensus::verify::Body;
use xone_evm::api::Engine;
use xone_evm::frame_claim::SECP256K1_VERIFIER;
use xone_executor::{
    evm2_counts, execute_simulated, set_exec_backend, tx::Tx, BlockOutcome, SimFlags,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const GAS: u64 = 60_000;

fn spec(proof: bool) -> xone_chainspec::ChainSpec {
    let json = format!(
        r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
        "osakaTime":0,"amsterdamTime":0,"bogotaTime":0{}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{}","coinbase":"0x{}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        if proof { r#","proofFramesTime":0"# } else { "" },
        "0".repeat(64),
        "0".repeat(40),
    );
    xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap()
}

/// One block with a plain EIP-1559 call to the secp256k1 verifier address, on `engine`.
fn run(proof: bool, engine: Engine) -> BlockOutcome {
    let spec = spec(proof);
    let from = Address::repeat_byte(0x5e);
    let mut w = World::default();
    w.accounts.insert(
        from,
        Account {
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(18))),
            ..Account::default()
        },
    );
    // the system contracts the block calls (EIP-4788, EIP-2935, EIP-7002, EIP-7251, EIP-8282):
    // STOP is enough here
    let stop = Bytes::from_static(&[0x00]);
    let h = keccak256(&stop);
    w.codes.insert(h, stop);
    for a in [
        "0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02",
        "0x0000F90827F1C53a10cb7A02335B175320002935",
        "0x00000961Ef480Eb55e80D19ad83579A64c007002",
        "0x0000BBdDc7CE488642fb579F8B00f3a590007251",
        "0x0000BFF46984E3725691fa540a8c7589300D8282",
        "0x000064D678505AD48F8CCB093BC65613800E8282",
        // EIP-8483 validator and builder PQ registration (provisional predeploys)
        "0x0000A087e18201ADFAb5f03b33Cb571F7E158344",
        "0x00001D225E8C1148B8f9C412A514727f9808ee20",
    ] {
        w.accounts.insert(
            a.parse().unwrap(),
            Account {
                nonce: 1,
                code_hash: h,
                ..Account::default()
            },
        );
    }
    let t = Tx {
        ty: 2,
        chain_id: Some(spec.chain_id),
        nonce: 0,
        gas_price: U256::from(1_000u64),
        priority_fee: Some(U256::from(1)),
        gas: GAS,
        to: Some(SECP256K1_VERIFIER),
        value: U256::ZERO,
        data: Bytes::new(),
        access_list: vec![],
        from,
        blob_fee_cap: None,
        blob_hashes: vec![],
        authorizations: vec![],
        authorities: vec![],
        frame: None,
    };
    let parent = Header {
        number: 0,
        timestamp: 1,
        gas_limit: 30_000_000,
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
        gas_limit: 30_000_000,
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
        transactions: vec![t.unsigned_raw()],
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    set_exec_backend(engine).unwrap();
    let out = execute_simulated(
        &spec,
        &w,
        &header,
        header.coinbase,
        &body,
        &[from],
        &parent,
        &w,
        SimFlags::default(),
    );
    set_exec_backend(Engine::Revm).unwrap();
    out.expect("block runs")
}

#[test]
fn evm2_hands_every_bogota_transaction_to_revm() {
    let revm = run(true, Engine::Revm);
    // a call to a claim-only address halts and uses all its gas
    assert!(!revm.receipts[0].success);
    assert_eq!(revm.receipts[0].gas_used, GAS);

    let before = evm2_counts();
    let evm2 = run(true, Engine::Evm2);
    let after = evm2_counts();
    assert_eq!(after.evm2, before.evm2, "evm2 ran it: {after}");
    let why = "a transaction under proofFramesTime";
    assert_eq!(
        after.revm.get(why).copied().unwrap_or(0),
        before.revm.get(why).copied().unwrap_or(0) + 1,
        "{after}"
    );
    assert_eq!(evm2.diff, revm.diff);
    assert_eq!(evm2.receipt_encodings, revm.receipt_encodings);
    assert_eq!(evm2.gas_used, revm.gas_used);
}
