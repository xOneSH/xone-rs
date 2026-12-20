#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! Regression tests for `eth_estimateGas` under Amsterdam / EIP-8037 contract creation
//! (`CREATE`): when the caller's `nonce == 0` address already holds a contract, `tx_env` must
//! still pass the caller's effective nonce so `create_init_frame` checks the actual deployment
//! target and charges EIP-8037 `create_state_gas`.

use std::sync::atomic::AtomicBool;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_executor::{
    call::{
        call_cancellable, estimate_gas, estimate_gas_exact, AccountOverride, CallMsg, CallStatus,
        Overrides,
    },
    execute_unsealed, BlockOutcome, ExecError,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const FEE: u128 = 1_000_000_000_000;

fn xdc_amsterdam() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.chain_id = 5051;
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s.osaka = ForkBlock::At(0);
    s.amsterdam = ForkBlock::At(0);
    s
}

fn sender_of(seed: u8) -> (SigningKey, Address) {
    let ec = SigningKey::from_slice(&[seed; 32]).unwrap();
    let p = ec.verifying_key().to_encoded_point(false);
    let from = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    (ec, from)
}

fn signed_legacy(
    ec: &SigningKey,
    chain_id: u64,
    nonce: u64,
    gas: u64,
    to: Option<Address>,
    value: U256,
    data: &[u8],
) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct L {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Bytes,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let to_bytes = match to {
        Some(a) => Bytes::copy_from_slice(a.as_slice()),
        None => Bytes::new(),
    };
    let mut l = L {
        nonce,
        gas_price: FEE,
        gas,
        to: to_bytes,
        value,
        data: Bytes::copy_from_slice(data),
        v: U256::from(chain_id),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, rec) = ec
        .sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
        .unwrap();
    let b = sig.to_bytes();
    l.v = U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2);
    l.r = U256::from_be_slice(&b[..32]);
    l.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&l).into()
}

/// Initcode that optionally runs `prefix` opcodes and then deploys `runtime` bytes.
fn deploy_initcode(prefix: &[u8], runtime: &[u8]) -> Bytes {
    let len = u16::try_from(runtime.len()).unwrap();
    // prefix + PUSH2 len + DUP1 + PUSH1 offset + PUSH1 0 + CODECOPY + PUSH1 0 + RETURN (12 bytes)
    // the 12-byte deploy prologue ends with RETURN; the runtime starts right after it
    let offset = u8::try_from(prefix.len() + 12).unwrap();
    let mut out = Vec::with_capacity(prefix.len() + 11 + runtime.len());
    out.extend_from_slice(prefix);
    out.push(0x61); // PUSH2
    out.extend_from_slice(&len.to_be_bytes());
    out.push(0x80); // DUP1
    out.push(0x60); // PUSH1 offset
    out.push(offset);
    out.push(0x60); // PUSH1 0
    out.push(0x00);
    out.push(0x39); // CODECOPY
    out.push(0x60); // PUSH1 0
    out.push(0x00);
    out.push(0xf3); // RETURN
    out.extend_from_slice(runtime);
    out.into()
}

fn header_at(spec: &ChainSpec, number: u64) -> (Header, Header) {
    let base_fee = xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from);
    let parent = Header {
        number: number - 1,
        gas_limit: 60_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number,
        gas_limit: 60_000_000,
        timestamp: number,
        base_fee,
        ..Header::default()
    };
    (parent, header)
}

fn exec_single(spec: &ChainSpec, w: &World, tx: Bytes) -> Result<BlockOutcome, ExecError> {
    let (parent, header) = header_at(spec, 5);
    let body = Body {
        transactions: vec![tx],
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(spec, w, &header, Address::ZERO, &body, &parent, w)
}

/// Deployer at `nonce = 4` whose `nonce = 0` address already holds a contract:
/// `estimate_gas` must include EIP-8037 `create_state_gas` (183,600) so executing the
/// `CREATE` tx with `gas_limit = estimated` succeeds with zero buffer.
#[test]
fn amsterdam_create_estimate_succeeds_when_nonce_zero_contract_already_exists() {
    let spec = xdc_amsterdam();
    let (ec, from) = sender_of(71);
    let (_, fresh) = sender_of(72);

    let runtime: Vec<u8> = (0..256)
        .map(|i| if i % 2 == 0 { 0x5b } else { 0x00 })
        .collect();
    let initcode = deploy_initcode(&[], &runtime);

    let mut w = World::default();
    let rich = WideBalance::from(U256::from(10u128.pow(24)));
    w.accounts.insert(
        from,
        Account {
            nonce: 4,
            balance: rich.clone(),
            ..Account::default()
        },
    );
    w.accounts.insert(
        fresh,
        Account {
            nonce: 0,
            balance: rich,
            ..Account::default()
        },
    );
    // Simulate a prior contract deployed by `from` at nonce 0.
    let existing = from.create(0);
    let prior_code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xf3]);
    let prior_hash = keccak256(&prior_code);
    w.codes.insert(prior_hash, prior_code);
    w.accounts.insert(
        existing,
        Account {
            nonce: 1,
            code_hash: prior_hash,
            ..Account::default()
        },
    );

    let (_, header) = header_at(&spec, 5);
    let never = AtomicBool::new(false);
    let msg_from = CallMsg {
        from,
        to: None,
        data: initcode.clone(),
        ..CallMsg::default()
    };
    let msg_fresh = CallMsg {
        from: fresh,
        to: None,
        data: initcode.clone(),
        ..CallMsg::default()
    };

    let exact_from = estimate_gas_exact(&spec, &w, &header, &w, &msg_from, 0, &never).unwrap();
    let exact_fresh = estimate_gas_exact(&spec, &w, &header, &w, &msg_fresh, 0, &never).unwrap();
    assert_eq!(
        exact_from, exact_fresh,
        "CREATE estimate for existing deployer with nonce-0 contract must match fresh deployer"
    );

    let est = estimate_gas(&spec, &w, &header, &w, &msg_from, 0, &never).unwrap();
    assert!(est >= exact_from);

    // Executing with gas = estimate_gas (no buffer) must succeed and deploy the contract.
    let tx_ok = signed_legacy(&ec, spec.chain_id, 4, est, None, U256::ZERO, &initcode);
    let out = exec_single(&spec, &w, tx_ok).unwrap();
    assert!(
        out.receipts[0].success,
        "CREATE tx at estimated gas {est} reverted (exact={exact_from}, used={})",
        out.receipts[0].gas_used
    );
    let deployed = from.create(4);
    let deployed_acc = out
        .diff
        .accounts
        .get(&deployed)
        .and_then(|a| a.as_ref())
        .expect("deployed contract account must be created");
    let expected_hash = keccak256(&runtime);
    assert_eq!(deployed_acc.code_hash, expected_hash);
    assert_eq!(
        out.codes.get(&expected_hash).map(Bytes::as_ref),
        Some(runtime.as_slice())
    );

    // Control: 1 gas below exact estimate must fail (OOG).
    let tx_short = signed_legacy(
        &ec,
        spec.chain_id,
        4,
        exact_from - 1,
        None,
        U256::ZERO,
        &initcode,
    );
    let short_out = exec_single(&spec, &w, tx_short).unwrap();
    assert!(
        !short_out.receipts[0].success,
        "expected OOG at exact_from - 1"
    );
}

/// Constructor that allocates a new storage slot (EIP-8037 SSTORE state gas) and deploys runtime
/// bytecode must succeed when executed at `estimate_gas`.
#[test]
fn amsterdam_create_with_sstore_executes_at_estimated_gas() {
    let spec = xdc_amsterdam();
    let (ec, from) = sender_of(73);

    // PUSH1 0x42 PUSH1 0x00 SSTORE
    let prefix = [0x60, 0x42, 0x60, 0x00, 0x55];
    let runtime = vec![0x60u8; 64];
    let initcode = deploy_initcode(&prefix, &runtime);

    let mut w = World::default();
    w.accounts.insert(
        from,
        Account {
            nonce: 3,
            balance: WideBalance::from(U256::from(10u128.pow(24))),
            ..Account::default()
        },
    );
    let existing = from.create(0);
    let prior_code = Bytes::from_static(&[0x00]);
    let prior_hash = keccak256(&prior_code);
    w.codes.insert(prior_hash, prior_code);
    w.accounts.insert(
        existing,
        Account {
            nonce: 1,
            code_hash: prior_hash,
            ..Account::default()
        },
    );

    let (_, header) = header_at(&spec, 5);
    let never = AtomicBool::new(false);
    let msg = CallMsg {
        from,
        to: None,
        data: initcode.clone(),
        ..CallMsg::default()
    };
    let est = estimate_gas(&spec, &w, &header, &w, &msg, 0, &never).unwrap();

    let tx = signed_legacy(&ec, spec.chain_id, 3, est, None, U256::ZERO, &initcode);
    let out = exec_single(&spec, &w, tx).unwrap();
    assert!(
        out.receipts[0].success,
        "CREATE+SSTORE tx at estimated gas {est} failed"
    );
    let deployed = from.create(3);
    assert_eq!(
        out.diff.storage.get(&(deployed, B256::ZERO)),
        Some(&U256::from(0x42u64))
    );
}

/// State override on `from.nonce` is honored for CREATE target lookup, and an overridden
/// `u64::MAX` nonce on a CALL still succeeds under `disable_nonce_check`.
#[test]
fn amsterdam_create_estimate_respects_nonce_state_override() {
    let spec = xdc_amsterdam();
    let (_, from) = sender_of(74);
    let (_, fresh) = sender_of(75);
    let initcode = deploy_initcode(&[], &[0x60, 0x01, 0x00]);

    let mut w = World::default();
    let rich = WideBalance::from(U256::from(10u128.pow(24)));
    w.accounts.insert(
        from,
        Account {
            nonce: 0,
            balance: rich.clone(),
            ..Account::default()
        },
    );
    w.accounts.insert(
        fresh,
        Account {
            nonce: 0,
            balance: rich,
            ..Account::default()
        },
    );
    // Nonce-0 target is occupied, nonce-5 target is empty.
    let occ = from.create(0);
    let code = Bytes::from_static(&[0x00]);
    let hash = keccak256(&code);
    w.codes.insert(hash, code);
    w.accounts.insert(
        occ,
        Account {
            nonce: 1,
            code_hash: hash,
            ..Account::default()
        },
    );

    let (_, header) = header_at(&spec, 5);
    let never = AtomicBool::new(false);
    let mut overrides = Overrides::default();
    overrides.accounts.insert(
        from,
        AccountOverride {
            nonce: Some(5),
            ..AccountOverride::default()
        },
    );
    let msg_overridden = CallMsg {
        from,
        to: None,
        data: initcode.clone(),
        overrides,
        ..CallMsg::default()
    };
    let msg_fresh = CallMsg {
        from: fresh,
        to: None,
        data: initcode,
        ..CallMsg::default()
    };
    let exact_over =
        estimate_gas_exact(&spec, &w, &header, &w, &msg_overridden, 0, &never).unwrap();
    let exact_fresh = estimate_gas_exact(&spec, &w, &header, &w, &msg_fresh, 0, &never).unwrap();
    assert_eq!(exact_over, exact_fresh);

    // Overridden u64::MAX nonce on a CALL must not fail with NonceOverflowInTransaction.
    let mut max_over = Overrides::default();
    max_over.accounts.insert(
        from,
        AccountOverride {
            nonce: Some(u64::MAX),
            ..AccountOverride::default()
        },
    );
    let call_msg = CallMsg {
        from,
        to: Some(from),
        gas: 50_000,
        overrides: max_over,
        ..CallMsg::default()
    };
    let res = call_cancellable(&spec, &w, &header, &w, &call_msg, &never).unwrap();
    assert_eq!(res.status, CallStatus::Success);
}

/// Zero regressions on Amsterdam EIP-2780 / EIP-7976 / EIP-8037 / EIP-8038 transfer and calldata
/// floor estimates.
#[test]
fn amsterdam_transfer_and_calldata_floor_estimates_unchanged() {
    let spec = xdc_amsterdam();
    let (ec, from) = sender_of(76);
    let new_eoa = Address::with_last_byte(0x99);

    let mut w = World::default();
    w.accounts.insert(
        from,
        Account {
            nonce: 0,
            balance: WideBalance::from(U256::from(10u128.pow(24))),
            ..Account::default()
        },
    );
    let (_, header) = header_at(&spec, 5);
    let never = AtomicBool::new(false);

    // 0-value self-transfer: 12,000
    let self_0 = CallMsg {
        from,
        to: Some(from),
        ..CallMsg::default()
    };
    assert_eq!(
        estimate_gas(&spec, &w, &header, &w, &self_0, 0, &never).unwrap(),
        12_000
    );

    // 0-value new EOA: 15,000
    let eoa_0 = CallMsg {
        from,
        to: Some(new_eoa),
        ..CallMsg::default()
    };
    assert_eq!(
        estimate_gas(&spec, &w, &header, &w, &eoa_0, 0, &never).unwrap(),
        15_000
    );

    // 1-wei new EOA: 204,600 exact (includes 183,600 EIP-8037 new-account state gas)
    let eoa_1 = CallMsg {
        from,
        to: Some(new_eoa),
        value: U256::from(1u64),
        ..CallMsg::default()
    };
    assert_eq!(
        estimate_gas_exact(&spec, &w, &header, &w, &eoa_1, 0, &never).unwrap(),
        204_600
    );
    let est_eoa_1 = estimate_gas(&spec, &w, &header, &w, &eoa_1, 0, &never).unwrap();
    let tx_eoa_1 = signed_legacy(
        &ec,
        spec.chain_id,
        0,
        est_eoa_1,
        Some(new_eoa),
        U256::from(1u64),
        &[],
    );
    let out_eoa_1 = exec_single(&spec, &w, tx_eoa_1).unwrap();
    assert!(out_eoa_1.receipts[0].success);

    // EIP-7976 64/64 calldata floor: 1,000 zero bytes vs 1,000 non-zero bytes both 79,000 exact
    let zeros = CallMsg {
        from,
        to: Some(new_eoa),
        data: vec![0x00u8; 1_000].into(),
        ..CallMsg::default()
    };
    let nonzeros = CallMsg {
        from,
        to: Some(new_eoa),
        data: vec![0xffu8; 1_000].into(),
        ..CallMsg::default()
    };
    assert_eq!(
        estimate_gas_exact(&spec, &w, &header, &w, &zeros, 0, &never).unwrap(),
        79_000
    );
    assert_eq!(
        estimate_gas_exact(&spec, &w, &header, &w, &nonzeros, 0, &never).unwrap(),
        79_000
    );
}
