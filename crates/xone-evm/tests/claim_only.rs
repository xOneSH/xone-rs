#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! EIP-8141 at ethereum/EIPs `7188434ff8a816c192663fb8b150ae344ad52fa3`: under
//! `proofFramesTime` the protocol verifier addresses are claim-only. A message call to one halts
//! in the called context (the callee consumes the forwarded gas, the value transfer is rolled
//! back, the caller sees 0), a transaction sent to one fails using all its gas, and a delegation
//! to one resolves to empty code. With `bogotaTime` alone they are ordinary empty accounts.
//! A delegation stored AT a verifier is not followed, by a call or by a transaction sent to it.

use alloy_primitives::{Address, Bytes, B256, U256};
use revm::{
    context::TxEnv,
    context_interface::{result::ExecutionResult, JournalTr},
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use xone_chainspec::ChainSpec;
use xone_evm::{
    frame_claim::{LEANSPHINCS_VERIFIER, P256_VERIFIER, SECP256K1_VERIFIER},
    handler::{build_evm, XdcHandler},
    spec::XdcBlock,
};

const SENDER: Address = Address::repeat_byte(0x11);
const CALLER: Address = Address::repeat_byte(0x22);
const DELEGATOR: Address = Address::repeat_byte(0x33);
const DELEGATE: Address = Address::repeat_byte(0x66);
const HOLDER: Address = Address::repeat_byte(0x55);

fn spec(proof: bool) -> ChainSpec {
    let json = format!(
        r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"bogotaTime":0{}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{}","coinbase":"0x{}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        if proof { r#","proofFramesTime":0"# } else { "" },
        "0".repeat(64),
        "0".repeat(40),
    );
    ChainSpec::from_genesis_json(&json).unwrap()
}

/// `SSTORE(0, CALL(10000, to, value, 0, 0, 0, 0))`; with `value` 0 the result is popped instead,
/// so that the gas of two runs differs only by the call.
fn caller_code(to: Address, value: u8) -> Vec<u8> {
    let mut c = vec![0x60, 0x00, 0x80, 0x80, 0x80, 0x60, value, 0x73];
    c.extend_from_slice(to.as_slice());
    c.extend_from_slice(&[0x61, 0x27, 0x10, 0xf1]);
    if value == 0 {
        c.extend_from_slice(&[0x50, 0x00]);
    } else {
        c.extend_from_slice(&[0x60, 0x00, 0x55, 0x00]);
    }
    c
}

fn code(c: Vec<u8>, balance: u64) -> AccountInfo {
    let c = Bytecode::new_raw(Bytes::from(c));
    AccountInfo {
        balance: U256::from(balance),
        code_hash: c.hash_slow(),
        code: Some(c),
        ..Default::default()
    }
}

struct Out {
    result: ExecutionResult,
    slot0: U256,
    balance_of: Box<dyn Fn(Address) -> U256>,
    slot0_of: Box<dyn Fn(Address) -> U256>,
    /// Whether the run loaded the account at all (an access, so an EIP-7928 block access list entry).
    loaded: Box<dyn Fn(Address) -> bool>,
}

/// A legacy transaction from [`SENDER`] to `to`, with [`CALLER`] calling `callee` with `value`.
fn exec(proof: bool, to: Address, callee: Address, value: u8) -> Out {
    exec_with(proof, &[], to, callee, value)
}

/// [`exec`] with the accounts of `extra` in the state as well.
fn exec_with(
    proof: bool,
    extra: &[(Address, AccountInfo)],
    to: Address,
    callee: Address,
    value: u8,
) -> Out {
    let mut db = CacheDB::new(EmptyDB::default());
    for (a, info) in extra {
        db.insert_account_info(*a, info.clone());
    }
    db.insert_account_info(
        SENDER,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(18)),
            ..Default::default()
        },
    );
    db.insert_account_info(CALLER, code(caller_code(callee, value), 1_000));
    let mut d = vec![0xef, 0x01, 0x00];
    d.extend_from_slice(SECP256K1_VERIFIER.as_slice());
    let dc = Bytecode::new_raw(Bytes::from(d));
    db.insert_account_info(
        DELEGATOR,
        AccountInfo {
            code_hash: dc.hash_slow(),
            code: Some(dc),
            ..Default::default()
        },
    );
    let block = XdcBlock {
        number: 1,
        timestamp: 12,
        gas_limit: 30_000_000,
        base_fee: Some(7),
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };
    let mut evm = build_evm(db, &spec(proof), &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: SENDER,
        kind: TxKind::Call(to),
        gas_limit: 200_000,
        gas_price: 7,
        chain_id: Some(1),
        ..Default::default()
    };
    let result = XdcHandler::default().run(&mut evm).unwrap();
    let state = evm.ctx.journaled_state.finalize();
    let slot0 = state
        .get(&CALLER)
        .and_then(|a| a.storage.get(&U256::ZERO))
        .map_or(U256::ZERO, |s| s.present_value);
    let storage = state.clone();
    let seen = state.clone();
    Out {
        result,
        slot0,
        balance_of: Box::new(move |a| state.get(&a).map_or(U256::ZERO, |x| x.info.balance)),
        loaded: Box::new(move |a| seen.contains_key(&a)),
        slot0_of: Box::new(move |a| {
            storage
                .get(&a)
                .and_then(|x| x.storage.get(&U256::ZERO))
                .map_or(U256::ZERO, |v| v.present_value)
        }),
    }
}

#[test]
fn a_call_to_a_claim_only_address_halts_in_the_callee_and_consumes_the_forwarded_gas() {
    let empty = Address::repeat_byte(0x44);
    for v in [SECP256K1_VERIFIER, LEANSPHINCS_VERIFIER] {
        let on = exec(true, CALLER, v, 1);
        assert!(on.result.is_success(), "the caller continues");
        assert_eq!(on.slot0, U256::ZERO, "CALL pushes 0");
        assert_eq!(
            (on.balance_of)(v),
            U256::ZERO,
            "the value transfer is rolled back"
        );
        assert_eq!((on.balance_of)(CALLER), U256::from(1_000));
        // an empty account in its place: the same call costs 10,000 less
        let base = exec(true, CALLER, empty, 0).result.tx_gas_used();
        let zero = exec(true, CALLER, v, 0).result.tx_gas_used();
        assert_eq!(zero - base, 10_000, "{v}");
    }
}

#[test]
fn the_removed_p256_verifier_address_is_an_ordinary_account() {
    // hegota-devnet-0 removed `0x81a2`
    let off = exec(true, CALLER, P256_VERIFIER, 1);
    assert!(off.result.is_success());
    assert_eq!(off.slot0, U256::from(1));
    assert_eq!((off.balance_of)(P256_VERIFIER), U256::from(1));
}

#[test]
fn a_transaction_sent_to_a_claim_only_address_uses_all_its_gas() {
    let on = exec(true, SECP256K1_VERIFIER, CALLER, 0);
    assert!(!on.result.is_success());
    assert_eq!(on.result.tx_gas_used(), 200_000);
    assert!(exec(true, P256_VERIFIER, CALLER, 0).result.is_success());
}

#[test]
fn a_delegation_to_a_claim_only_address_runs_empty_code() {
    let on = exec(true, CALLER, DELEGATOR, 1);
    assert!(on.result.is_success());
    assert_eq!(
        on.slot0,
        U256::from(1),
        "the call to the delegating account succeeds"
    );
    assert_eq!((on.balance_of)(DELEGATOR), U256::from(1));
}

/// The delegation `0xef0100 || DELEGATE` held by a protocol verifier and by an ordinary account
/// ([`HOLDER`]), with the delegate's code a bare STOP.
fn delegations() -> Vec<(Address, AccountInfo)> {
    let mut d = vec![0xef, 0x01, 0x00];
    d.extend_from_slice(DELEGATE.as_slice());
    vec![
        (DELEGATE, code(vec![0x00], 0)),
        (SECP256K1_VERIFIER, code(d.clone(), 0)),
        (HOLDER, code(d, 0)),
    ]
}

/// EELS `resolve_delegated_code_address` (hegota-devnet-0): a delegation stored at a protocol
/// verifier is not followed by CALL. The verifier still halts as a claim-only address, its delegate
/// is not charged, and the same delegation at an ordinary account is followed.
#[test]
fn a_delegation_stored_at_a_verifier_is_not_followed_by_a_call() {
    let held = delegations();
    let on = exec_with(true, &held, CALLER, SECP256K1_VERIFIER, 1);
    assert!(on.result.is_success(), "the caller continues");
    assert_eq!(
        on.slot0,
        U256::ZERO,
        "CALL pushes 0: the delegate's STOP did not run"
    );
    assert_eq!((on.balance_of)(SECP256K1_VERIFIER), U256::ZERO);
    let gas = |extra: &[(Address, AccountInfo)]| {
        exec_with(true, extra, CALLER, SECP256K1_VERIFIER, 0)
            .result
            .tx_gas_used()
    };
    assert_eq!(gas(&held), gas(&[]), "the delegate is not charged");

    let ordinary = exec_with(true, &held, CALLER, HOLDER, 1);
    assert!(ordinary.result.is_success());
    assert_eq!(
        ordinary.slot0,
        U256::from(1),
        "an ordinary delegation is followed"
    );
    assert_eq!((ordinary.balance_of)(HOLDER), U256::from(1));
}

/// The same for a transaction sent to the verifier: it fails using all its gas, where the
/// delegation at an ordinary account runs the delegate's code.
#[test]
fn a_delegation_stored_at_a_verifier_is_not_followed_by_a_transaction() {
    let held = delegations();
    let on = exec_with(true, &held, SECP256K1_VERIFIER, CALLER, 0);
    assert!(!on.result.is_success());
    assert_eq!(on.result.tx_gas_used(), 200_000);
    assert!(exec_with(true, &held, HOLDER, CALLER, 0)
        .result
        .is_success());
}

/// A delegate whose code is `SSTORE(0, 1)`, held as an EIP-7702 (`0xef0100`) or EIP-7851
/// (`0xef0101`) indicator by a protocol verifier and by an ordinary account ([`HOLDER`]).
fn writing_delegations(indicator: u8) -> Vec<(Address, AccountInfo)> {
    let mut d = vec![0xef, 0x01, indicator];
    d.extend_from_slice(DELEGATE.as_slice());
    // revm parses 0xef0100 as an EIP-7702 delegation; 0xef0101 is stored as raw legacy bytes
    let held = |d: Vec<u8>| {
        let c = if indicator == 0 {
            Bytecode::new_raw(Bytes::from(d))
        } else {
            Bytecode::new_legacy(Bytes::from(d))
        };
        AccountInfo {
            code_hash: c.hash_slow(),
            code: Some(c),
            ..Default::default()
        }
    };
    vec![
        (DELEGATE, code(vec![0x60, 0x01, 0x60, 0x00, 0x55, 0x00], 0)),
        (SECP256K1_VERIFIER, held(d.clone())),
        (HOLDER, held(d)),
    ]
}

/// A transaction sent straight to a protocol verifier that holds a delegation does not follow it,
/// for either indicator: the delegate is never loaded (no access, so no block access list entry)
/// and its `SSTORE` leaves no write at the verifier. The claim-only halt alone already stops the
/// write; only the handler's guard keeps the delegate unloaded. The same delegation at an ordinary
/// account loads the delegate and writes its slot.
#[test]
fn a_transaction_to_a_verifier_does_not_run_its_delegate() {
    for indicator in [0x00, 0x01] {
        let held = writing_delegations(indicator);
        let on = exec_with(true, &held, SECP256K1_VERIFIER, CALLER, 0);
        assert!(!on.result.is_success(), "0xef01{indicator:02x}");
        assert_eq!(on.result.tx_gas_used(), 200_000, "0xef01{indicator:02x}");
        assert_eq!(
            (on.slot0_of)(SECP256K1_VERIFIER),
            U256::ZERO,
            "0xef01{indicator:02x}: the delegate's SSTORE did not run"
        );
        assert!(
            !(on.loaded)(DELEGATE),
            "0xef01{indicator:02x}: the delegate is not loaded"
        );
        let ordinary = exec_with(true, &held, HOLDER, CALLER, 0);
        assert!(ordinary.result.is_success(), "0xef01{indicator:02x}");
        assert_eq!(
            (ordinary.slot0_of)(HOLDER),
            U256::from(1),
            "0xef01{indicator:02x}: an ordinary delegation runs the delegate"
        );
        assert!((ordinary.loaded)(DELEGATE), "0xef01{indicator:02x}");
    }
}
