#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The EIP-7928 block access list of a block holding an EIP-8141 proof-profile transaction
//! (ethereum/EIPs `7188434ff8a816c192663fb8b150ae344ad52fa3`, "Protocol Verifiers"): native
//! evaluation reads no state and does not list the protocol verifier; a contract verifier is
//! listed, with the precompiles it actually calls, although its proof frame keeps no journal.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use xone_consensus::verify::Body;
use xone_evm::frame::{Frame, FrameTx, Mode, Profile};
use xone_evm::frame_claim::{P256_VERIFIER, SECP256K1_VERIFIER};
use xone_executor::{execute_simulated, BlockOutcome, SimFlags};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const VERIFIER: Address = Address::repeat_byte(0x99);
const SHA256: Address = Address::with_last_byte(2);
const RIPEMD160: Address = Address::with_last_byte(3);
const TARGET: Address = Address::repeat_byte(0x77);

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

/// A proof frame to `verifier` claiming `key` over the signature hash (zero `msg`), with a
/// 65-byte proof the caller fills in.
fn proof(verifier: Address, key: B256) -> Frame {
    let mut d = key.to_vec();
    d.extend_from_slice(&[0; 32 + 65]);
    frame(Mode::Proof, 0, Some(verifier), 80_000, d)
}

/// `STATICCALL(gas, to, 0, 0, 0, 0)`, then REVERT unless it succeeded.
fn staticcall_to(to: u8) -> Vec<u8> {
    vec![
        0x60, 0x00, 0x80, 0x80, 0x80, 0x60, to, 0x5a, 0xfa, 0x60, 0x10, 0x57, 0x60, 0x00, 0x80,
        0xfd, 0x5b, 0x00,
    ]
}

/// `[secp256k1 proof by the sender, extra..., VERIFY by default code, DEFAULT to TARGET]`,
/// the sender's proof signed over the final signature hash.
fn tx(extra: Vec<Frame>) -> (Bytes, Address) {
    let k = key();
    let sender = address_of(&k);
    let mut frames = vec![proof(SECP256K1_VERIFIER, sender.into_word())];
    frames.extend(extra);
    frames.push(frame(Mode::Verify, 3, None, 50_000, vec![]));
    frames.push(frame(Mode::Default, 0, Some(TARGET), 30_000, vec![]));
    let mut t = FrameTx {
        chain_id: 1,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 0,
        sender,
        frames,
        max_fee: Bytes::from(
            U256::from(10u64)
                .pow(U256::from(16))
                .to_be_bytes_trimmed_vec(),
        ),
        max_priority_fee: Bytes::new(),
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

fn run(raw: Bytes, sender: Address, verifier_code: Option<Vec<u8>>) -> BlockOutcome {
    let spec = spec();
    let mut w = World::default();
    w.accounts.insert(
        sender,
        Account {
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(18))),
            ..Account::default()
        },
    );
    // the system contracts the block calls (EIP-4788, EIP-2935, EIP-7002, EIP-7251, EIP-8282, EIP-8483):
    // STOP is enough here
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
        install(&mut w, a.parse().unwrap(), vec![0x00]);
    }
    if let Some(c) = verifier_code {
        install(&mut w, VERIFIER, c);
    }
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
        transactions: vec![raw],
        uncles: vec![],
        withdrawals: Some(vec![]),
    };
    execute_simulated(
        &spec,
        &w,
        &header,
        header.coinbase,
        &body,
        &[sender],
        &parent,
        &w,
        SimFlags::default(),
    )
    .expect("block runs")
}

/// The addresses the block's access list names.
fn listed(out: &BlockOutcome) -> Vec<Address> {
    out.bal_json()
        .expect("an Amsterdam list")
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["address"].as_str().unwrap().parse().unwrap())
        .collect()
}

#[test]
fn a_protocol_verifier_evaluated_natively_is_not_in_the_access_list() {
    let (raw, sender) = tx(vec![]);
    let out = run(raw, sender, None);
    assert!(out.receipts[0].success, "{:?}", out.receipts);
    let got = listed(&out);
    assert!(got.contains(&sender), "{got:?}");
    assert!(got.contains(&TARGET), "{got:?}");
    assert!(!got.contains(&SECP256K1_VERIFIER), "{got:?}");
    assert!(!got.contains(&P256_VERIFIER), "{got:?}");
}

#[test]
fn a_contract_verifier_and_the_precompile_it_calls_are_in_the_access_list() {
    let (raw, sender) = tx(vec![proof(VERIFIER, B256::repeat_byte(3))]);
    let out = run(raw, sender, Some(staticcall_to(2)));
    assert!(out.receipts[0].success, "{:?}", out.receipts);
    let got = listed(&out);
    assert!(got.contains(&VERIFIER), "{got:?}");
    assert!(got.contains(&SHA256), "{got:?}");
    // a precompile the verifier does not call stays out, as does the protocol verifier
    assert!(!got.contains(&RIPEMD160), "{got:?}");
    assert!(!got.contains(&SECP256K1_VERIFIER), "{got:?}");
}
