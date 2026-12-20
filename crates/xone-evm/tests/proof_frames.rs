#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! EIP-8141 proof frames at ethereum/EIPs `7188434ff8a816c192663fb8b150ae344ad52fa3`, run by
//! `frame_exec::run` on a chain with `bogotaTime` and `proofFramesTime`: the protocol and
//! contract verifiers, the pure context, the claim the default VERIFY code tests, the full
//! execution charge, and the claim-only verifier addresses.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use revm::context_interface::JournalTr as _;
use revm::{
    database::{CacheDB, EmptyDB},
    state::{AccountInfo, Bytecode},
};
use secp256k1::{ecdsa::RecoverableSignature, Message, PublicKey, SecretKey};
use xone_chainspec::ChainSpec;
use xone_evm::{
    frame::{validate, Frame, FrameError, FrameTx, Mode, Profile},
    frame_claim::{LEANSPHINCS_VERIFIER, P256_VERIFIER, SECP256K1_VERIFIER},
    frame_exec::{run, FrameRun, RunError, FAILURE, SUCCESS},
    handler::build_evm,
    spec::XdcBlock,
};

const PROOF_GAS: u64 = 80_000;

fn spec_with(proof: bool) -> ChainSpec {
    let json = format!(
        r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,"osakaTime":0,"amsterdamTime":0,"bogotaTime":0{}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{}","coinbase":"0x{}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        if proof { r#","proofFramesTime":0"# } else { "" },
        "0".repeat(64),
        "0".repeat(40),
    );
    ChainSpec::from_genesis_json(&json).unwrap()
}

struct Key {
    sk: SecretKey,
    address: Address,
}

fn key(b: u8) -> Key {
    let sk = SecretKey::from_secret_bytes([b; 32]).unwrap();
    let pk = PublicKey::from_secret_key(&sk).serialize_uncompressed();
    Key {
        sk,
        address: Address::from_slice(&keccak256(&pk[1..])[12..]),
    }
}

/// `v || r || s` over `msg`, low `s` (libsecp256k1 signs low `s`).
fn sign(k: &Key, msg: B256) -> [u8; 65] {
    let (id, rs) = RecoverableSignature::sign_ecdsa_recoverable(Message::from_digest(msg.0), &k.sk)
        .serialize_compact();
    let mut out = [0u8; 65];
    out[0] = u8::from(id);
    out[1..].copy_from_slice(&rs);
    out
}

fn pad(a: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    w
}

fn frame(mode: Mode, flags: u8, to: Option<Address>, gas: u64, data: Vec<u8>) -> Frame {
    Frame {
        mode,
        flags,
        to: Some(to).flatten(),
        execution_gas: gas,
        state_gas: 0,
        value: U256::ZERO,
        data: Bytes::from(data),
    }
}

/// A proof frame to `verifier` claiming `key` over the signature hash (zero `msg`), with a
/// placeholder 65-byte proof that [`sign_claims`] fills in.
fn proof(verifier: Address, key: [u8; 32], gas: u64) -> Frame {
    let mut d = key.to_vec();
    d.extend_from_slice(&[0; 32]);
    d.extend_from_slice(&[0; 65]);
    frame(Mode::Proof, 0, Some(verifier), gas, d)
}

fn tx(sender: Address, frames: Vec<Frame>) -> FrameTx {
    FrameTx {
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
    }
}

/// Sign the signature hash into proof frame `i` with `k`. The hash elides each proof to its
/// length, so it does not change when the proof is filled in.
fn sign_claim(t: &mut FrameTx, i: usize, k: &Key) {
    let h = t.signature_hash();
    let mut d = t.frames[i].data.to_vec();
    d.truncate(64);
    d.extend_from_slice(&sign(k, h));
    t.frames[i].data = Bytes::from(d);
    assert_eq!(t.signature_hash(), h);
}

/// The VERIFY frame approving execution and payment for the sender through the default code.
fn verify() -> Frame {
    frame(Mode::Verify, 3, None, 50_000, vec![])
}

fn code(c: &[u8]) -> AccountInfo {
    let c = Bytecode::new_raw(Bytes::copy_from_slice(c));
    AccountInfo {
        code_hash: c.hash_slow(),
        code: Some(c),
        ..Default::default()
    }
}

fn exec(t: &FrameTx, accounts: &[(Address, AccountInfo)]) -> Result<FrameRun, FrameError> {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        t.sender,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(18)),
            ..Default::default()
        },
    );
    for (a, info) in accounts {
        db.insert_account_info(*a, info.clone());
    }
    let block = XdcBlock {
        number: 1,
        timestamp: 12,
        gas_limit: 30_000_000,
        base_fee: Some(7),
        ..Default::default()
    };
    let mut evm = build_evm(db, &spec_with(true), &block, None).unwrap();
    let checked = validate(t)?;
    match run(&mut evm, t, &checked) {
        Ok(r) => Ok(r),
        Err(RunError::Invalid(e)) => Err(e),
        Err(RunError::Evm(e)) => panic!("evm error: {e:?}"),
    }
}

/// `[secp256k1 proof by the sender, extra..., VERIFY by default code, DEFAULT to 0x77]`.
fn basic(extra: Vec<Frame>) -> (FrameTx, Key) {
    let k = key(7);
    let mut frames = vec![proof(SECP256K1_VERIFIER, pad(k.address), PROOF_GAS)];
    frames.extend(extra);
    frames.push(verify());
    frames.push(frame(
        Mode::Default,
        0,
        Some(Address::repeat_byte(0x77)),
        30_000,
        vec![],
    ));
    let mut t = tx(k.address, frames);
    sign_claim(&mut t, 0, &k);
    (t, k)
}

fn claim_fails(r: Result<FrameRun, FrameError>) {
    match r {
        Err(FrameError::Execution(m)) => assert_eq!(m, "proof frame claim does not hold"),
        other => panic!("expected an invalid claim, got {other:?}"),
    }
}

#[test]
fn a_secp256k1_proof_lets_the_default_code_approve_and_is_charged_its_full_limit() {
    let (t, k) = basic(vec![]);
    let r = exec(&t, &[]).expect("valid");
    assert_eq!(r.payer, k.address);
    assert_eq!(r.receipts.len(), 3);
    assert_eq!(r.receipts[0].status, SUCCESS);
    assert_eq!(r.receipts[0].gas_used.execution, PROOF_GAS);
    assert_eq!(r.receipts[0].gas_used.state, 0);
    assert_eq!(r.receipts[1].status, SUCCESS);
    assert_eq!(r.receipts[2].status, SUCCESS);
}

#[test]
fn a_bad_signature_invalidates_the_transaction() {
    let (mut t, _) = basic(vec![]);
    sign_claim(&mut t, 0, &key(8));
    claim_fails(exec(&t, &[]));
}

#[test]
fn the_default_code_needs_the_senders_claim_and_empty_data() {
    // a valid claim, but by another signer: the VERIFY frame refuses
    let other = key(8);
    let k = key(7);
    let mut t = tx(
        k.address,
        vec![
            proof(SECP256K1_VERIFIER, pad(other.address), PROOF_GAS),
            verify(),
        ],
    );
    sign_claim(&mut t, 0, &other);
    match exec(&t, &[]) {
        Err(FrameError::Execution(m)) => assert_eq!(m, "VERIFY frame failed"),
        other => panic!("{other:?}"),
    }
    // the sender's claim, but the VERIFY frame carries data
    let (mut t, _) = basic(vec![]);
    t.frames[1].data = Bytes::from_static(&[1]);
    let k = key(7);
    sign_claim(&mut t, 0, &k);
    match exec(&t, &[]) {
        Err(FrameError::Execution(m)) => assert_eq!(m, "VERIFY frame failed"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_protocol_verifier_needs_its_gas_after_the_warm_entry_access() {
    for (gas, ok) in [(3_099, false), (3_100, true)] {
        let k = key(7);
        let mut t = tx(
            k.address,
            vec![proof(SECP256K1_VERIFIER, pad(k.address), gas), verify()],
        );
        sign_claim(&mut t, 0, &k);
        let r = exec(&t, &[]);
        if ok {
            assert_eq!(r.expect("enough gas").receipts[0].gas_used.execution, gas);
        } else {
            claim_fails(r);
        }
    }
}

#[test]
fn a_p256_claim_that_does_not_verify_and_the_leansphincs_address_are_refused() {
    let (t, _) = basic(vec![proof(
        P256_VERIFIER,
        pad(Address::repeat_byte(5)),
        PROOF_GAS,
    )]);
    claim_fails(exec(&t, &[]));
    // hegota-devnet-0 evaluates leanSPHINCS natively: a proof that does not verify is a claim
    // that does not hold, as for any other protocol verifier
    let (t, _) = basic(vec![proof(LEANSPHINCS_VERIFIER, [5; 32], PROOF_GAS)]);
    claim_fails(exec(&t, &[]));
}

/// A contract verifier at 0x99 with `c`, after the sender's secp256k1 proof frame.
fn with_verifier(c: &[u8]) -> Result<FrameRun, FrameError> {
    let v = Address::repeat_byte(0x99);
    let (t, _) = basic(vec![proof(v, [3; 32], PROOF_GAS)]);
    exec(&t, &[(v, code(c))])
}

#[test]
fn a_contract_verifier_holds_when_its_call_succeeds_whatever_it_returns() {
    // STOP
    assert!(with_verifier(&[0x00]).is_ok());
    // RETURN(0, 32) of zeros
    assert!(with_verifier(&[0x60, 0x20, 0x60, 0x00, 0xf3]).is_ok());
    // CALLDATALOAD(0) == key word 0x0303..03, else REVERT; CALLVALUE allowed
    let mut c = vec![0x34, 0x50, 0x60, 0x00, 0x35, 0x7f];
    c.extend_from_slice(&[3; 32]);
    c.extend_from_slice(&[0x14, 0x60, 0x2e, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x00]);
    assert_eq!(c[0x2e], 0x5b);
    assert!(with_verifier(&c).is_ok());
    // REVERT
    claim_fails(with_verifier(&[0x60, 0x00, 0x80, 0xfd]));
}

#[test]
fn the_pure_context_halts_on_state_and_context_reads() {
    // ADDRESS, CALLER, SLOAD(0), TIMESTAMP, SELFBALANCE, TLOAD(0)
    for c in [
        vec![0x30, 0x00],
        vec![0x33, 0x00],
        vec![0x60, 0x00, 0x54, 0x00],
        vec![0x42, 0x00],
        vec![0x47, 0x00],
        vec![0x60, 0x00, 0x5c, 0x00],
    ] {
        claim_fails(with_verifier(&c));
    }
}

/// `STATICCALL(gas, to, 0, 0, 0, 0)`, then REVERT unless it succeeded.
fn staticcall_to(to: u8) -> Vec<u8> {
    vec![
        0x60, 0x00, 0x80, 0x80, 0x80, 0x60, to, 0x5a, 0xfa, 0x60, 0x10, 0x57, 0x60, 0x00, 0x80,
        0xfd, 0x5b, 0x00,
    ]
}

#[test]
fn the_pure_context_staticcalls_only_stateless_precompiles() {
    assert_eq!(staticcall_to(2)[0x10], 0x5b);
    // SHA256 (0x02) runs
    assert!(with_verifier(&staticcall_to(2)).is_ok());
    // ECRECOVER reads state under EIP-8151; an ordinary account is not a precompile
    claim_fails(with_verifier(&staticcall_to(1)));
    claim_fails(with_verifier(&staticcall_to(0x55)));
    // CALL halts outright
    claim_fails(with_verifier(&[
        0x60, 0x00, 0x80, 0x80, 0x80, 0x80, 0x60, 0x02, 0x5a, 0xf1, 0x00,
    ]));
}

#[test]
fn an_account_without_code_a_delegation_or_a_precompile_is_not_a_verifier() {
    claim_fails(with_verifier(&[]));
    let mut d = vec![0xef, 0x01, 0x00];
    d.extend_from_slice(&[0x42; 20]);
    let v = Address::repeat_byte(0x99);
    let (t, _) = basic(vec![proof(v, [3; 32], PROOF_GAS)]);
    let info = AccountInfo {
        code: Some(Bytecode::new_raw(Bytes::from(d.clone()))),
        code_hash: keccak256(&d),
        ..Default::default()
    };
    claim_fails(exec(&t, &[(v, info)]));
    let (t, _) = basic(vec![proof(Address::with_last_byte(2), [3; 32], PROOF_GAS)]);
    claim_fails(exec(&t, &[]));
}

#[test]
fn a_contract_verifier_is_charged_cold_and_warms_nothing_for_later_frames() {
    let v = Address::repeat_byte(0x99);
    // the verifier has 2,999 gas: below the cold entry access
    let (t, _) = basic(vec![proof(v, [3; 32], 2_999)]);
    claim_fails(exec(&t, &[(v, code(&[0x00]))]));
    // a later DEFAULT frame to the verifier still pays the cold access
    let (mut t, k) = basic(vec![proof(v, [3; 32], PROOF_GAS)]);
    let last = t.frames.len() - 1;
    t.frames[last].to = Some(v);
    sign_claim(&mut t, 0, &k);
    let r = exec(&t, &[(v, code(&[0x00]))]).expect("valid");
    assert_eq!(r.receipts[last].gas_used.execution, 3_000);
}

#[test]
fn only_a_proof_frame_can_invoke_a_protocol_verifier() {
    let (mut t, k) = basic(vec![]);
    let last = t.frames.len() - 1;
    t.frames[last].to = Some(SECP256K1_VERIFIER);
    sign_claim(&mut t, 0, &k);
    let r = exec(&t, &[]).expect("valid: a failed DEFAULT frame does not invalidate");
    assert_eq!(r.receipts[last].status, FAILURE);
    assert_eq!(r.receipts[last].gas_used.execution, 30_000);
}

/// Code that runs `body`, which leaves one word, and reverts unless the word is `want`.
fn expect_word(body: &[u8], want: U256) -> Vec<u8> {
    let mut c = body.to_vec();
    c.push(0x7f);
    c.extend_from_slice(&want.to_be_bytes::<32>());
    c.push(0x14);
    let dest = u8::try_from(c.len() + 7).unwrap();
    c.extend_from_slice(&[0x60, dest, 0x57, 0x60, 0x00, 0x80, 0xfd, 0x5b, 0x00]);
    assert_eq!(c[usize::from(dest)], 0x5b);
    c
}

fn push20(a: Address) -> Vec<u8> {
    let mut c = vec![0x73];
    c.extend_from_slice(a.as_slice());
    c
}

/// `HASCLAIM(verifier, key, TXPARAM(8))`, the operands pushed in reverse.
fn hasclaim(verifier: Address, key: Address) -> Vec<u8> {
    let mut c = vec![0x60, 0x08, 0xb0];
    c.extend(push20(key));
    c.extend(push20(verifier));
    c.push(0xb4);
    c
}

/// `[sender's secp256k1 proof, (extra proof,) VERIFY, one DEFAULT frame per code]`; each code
/// account is at `0xc0 + i`. Returns the run and the sender.
fn run_codes(extra: Option<Frame>, codes: &[Vec<u8>]) -> (Result<FrameRun, FrameError>, Address) {
    let k = key(7);
    let mut frames = vec![proof(SECP256K1_VERIFIER, pad(k.address), PROOF_GAS)];
    frames.extend(extra);
    frames.push(verify());
    let mut accounts = vec![];
    for (i, c) in codes.iter().enumerate() {
        let a = Address::with_last_byte(0xc0 + u8::try_from(i).unwrap());
        frames.push(frame(Mode::Default, 0, Some(a), 100_000, vec![1, 2, 3]));
        accounts.push((a, code(c)));
    }
    let mut t = tx(k.address, frames);
    sign_claim(&mut t, 0, &k);
    (exec(&t, &accounts), k.address)
}

fn statuses(r: &FrameRun, from: usize) -> Vec<u8> {
    r.receipts[from..].iter().map(|x| x.status).collect()
}

#[test]
fn hasclaim_answers_from_the_proven_claims() {
    let k = key(7);
    let other = Address::repeat_byte(0x55);
    let (r, _) = run_codes(
        None,
        &[
            expect_word(&hasclaim(SECP256K1_VERIFIER, k.address), U256::from(1)),
            expect_word(&hasclaim(SECP256K1_VERIFIER, other), U256::ZERO),
            expect_word(&hasclaim(P256_VERIFIER, k.address), U256::ZERO),
            // a zero msg operand is the digest zero, not the signature hash
            expect_word(
                &[
                    &[0x60, 0x00][..],
                    &push20(k.address),
                    &push20(SECP256K1_VERIFIER),
                    &[0xb4],
                ]
                .concat(),
                U256::ZERO,
            ),
            // GAS, then PUSH1 DUP1 DUP1 HASCLAIM POP GAS: 3 + 3 + 3 + 3 + 2 + 2, HASCLAIM 3
            expect_word(
                &[0x5a, 0x60, 0x00, 0x80, 0x80, 0xb4, 0x50, 0x5a, 0x90, 0x03],
                U256::from(16),
            ),
        ],
    );
    let r = r.expect("valid");
    assert_eq!(statuses(&r, 2), vec![SUCCESS; 5]);
}

#[test]
fn proof_profile_txparam_framedata_frameparam_and_0xb5() {
    let (r, _) = run_codes(
        None,
        &[
            // TXPARAM: 0x0B state_gas_left (0 here); the EIP-8250 keyed-nonce entries 0x0C, 0x0D
            // and 0x0F are not hegota-devnet-0 TXPARAMs and halt
            expect_word(&[0x60, 0x0b, 0xb0], U256::ZERO),
            vec![0x60, 0x0c, 0xb0, 0x00],
            vec![0x60, 0x0d, 0xb0, 0x00],
            vec![0x60, 0x0f, 0xb0, 0x00],
            expect_word(
                &[0x60, 0x02, 0xb0],
                U256::from_be_slice(&pad(key(7).address)),
            ),
            // 0x10 is not a TXPARAM either
            vec![0x60, 0x10, 0xb0, 0x00],
            // FRAMEPARAM mode of frame 0 (PROOF) is 3, of frame 1 (VERIFY) 1
            expect_word(&[0x60, 0x02, 0x60, 0x00, 0xb3], U256::from(3)),
            expect_word(&[0x60, 0x02, 0x60, 0x01, 0xb3], U256::from(1)),
            // FRAMEPARAM data length of the proof frame is readable
            expect_word(&[0x60, 0x04, 0x60, 0x00, 0xb3], U256::from(129)),
            // FRAMEDATALOAD of the proof frame halts; of this frame (index 2 + 9) it reads
            vec![0x60, 0x00, 0x60, 0x00, 0xb1, 0x00],
            expect_word(
                &[0x60, 0x0b, 0x60, 0x00, 0xb1],
                U256::from_be_slice(&[1, 2, 3]) << 232,
            ),
            // a zero-length FRAMEDATACOPY of the proof frame halts too
            vec![0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xb2, 0x00],
            // 0xB5 is undefined
            vec![0x60, 0x00, 0x80, 0x80, 0x80, 0xb5, 0x00],
        ],
    );
    let r = r.expect("valid: failed DEFAULT frames do not invalidate");
    let s = statuses(&r, 2);
    let want = [1, 0, 0, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0];
    assert_eq!(s, want.to_vec());
}

/// SELFDESTRUCT of a contract that was not created in the transaction (EIP-6780) moves its
/// balance and keeps its code and nonce, inside a frame as in a plain transaction.
#[test]
fn selfdestruct_in_a_frame_keeps_a_preexisting_contract() {
    let k = key(7);
    let (c, to) = (Address::repeat_byte(0xc1), Address::repeat_byte(0xd1));
    let mut c_code = vec![0x73];
    c_code.extend_from_slice(to.as_slice());
    c_code.extend_from_slice(&[0xff, 0x00]);
    let mut ci = code(&c_code);
    ci.balance = U256::from(1);
    ci.nonce = 1;
    let ti = AccountInfo {
        balance: U256::from(1),
        ..Default::default()
    };
    let mut ver = verify();
    ver.execution_gas = 100_000;
    ver.state_gas = 400_000;
    let frames = vec![
        proof(SECP256K1_VERIFIER, pad(k.address), 3_100),
        ver,
        Frame {
            state_gas: 0x061a_15b0,
            ..frame(Mode::Sender, 0, Some(c), 0x00fd_b610, vec![])
        },
    ];
    let mut t = tx(k.address, frames);
    sign_claim(&mut t, 0, &k);
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        k.address,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(18)),
            ..Default::default()
        },
    );
    db.insert_account_info(c, ci);
    db.insert_account_info(to, ti);
    let block = XdcBlock {
        number: 1,
        timestamp: 12,
        gas_limit: 30_000_000,
        base_fee: Some(7),
        ..Default::default()
    };
    let mut evm = build_evm(db, &spec_with(true), &block, None).unwrap();
    let checked = validate(&t).unwrap();
    let r = match run(&mut evm, &t, &checked) {
        Ok(r) => r,
        Err(_) => panic!("frame transaction rejected"),
    };
    assert_eq!(r.receipts[2].status, SUCCESS);
    assert_eq!(
        r.receipts[2].gas_used.execution, 0x2afb,
        "{:?}",
        r.receipts[2]
    );
    assert_eq!(r.receipts[2].logs.len(), 1, "the EIP-7708 transfer log");
    let st = evm.ctx.journaled_state.finalize();
    let a = st.get(&c).expect("the contract stays in the state");
    assert_eq!(a.info.balance, U256::ZERO);
    assert_eq!(a.info.nonce, 1);
    assert!(!a.info.is_empty_code_hash(), "its code stays");
    assert!(!a.is_selfdestructed());
    assert_eq!(st.get(&to).unwrap().info.balance, U256::from(2));
}

/// Runs a proof by the sender, VERIFY by the default code and a SENDER frame to `to(sender)` with
/// `data`, as hegota-devnet-0 does. Returns the run and the code hash of the sender and of that
/// target afterwards.
fn run_sender_frame(to: impl FnOnce(Address) -> Address, data: Vec<u8>) -> (FrameRun, B256, B256) {
    let k = key(7);
    let to = to(k.address);
    let sender_frame = Frame {
        state_gas: 2 * xone_evm::frame::gas::AUTH_BASE,
        ..frame(Mode::Sender, 0, Some(to), 100_000, data)
    };
    let frames = vec![
        proof(SECP256K1_VERIFIER, pad(k.address), PROOF_GAS),
        verify(),
        sender_frame,
    ];
    let mut t = FrameTx {
        profile: Profile::Hegota0,
        ..tx(k.address, frames)
    };
    sign_claim(&mut t, 0, &k);
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        k.address,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(18)),
            ..Default::default()
        },
    );
    let block = XdcBlock {
        number: 1,
        timestamp: 12,
        gas_limit: 30_000_000,
        base_fee: Some(7),
        ..Default::default()
    };
    let mut evm = build_evm(db, &spec_with(false), &block, None).unwrap();
    let checked = validate(&t).unwrap();
    let r = match run(&mut evm, &t, &checked) {
        Ok(r) => r,
        Err(_) => panic!("frame transaction rejected"),
    };
    let st = evm.ctx.journaled_state.finalize();
    let code_hash = |a: Address| {
        st.get(&a)
            .map_or(revm::primitives::KECCAK_EMPTY, |x| x.info.code_hash)
    };
    (r, code_hash(k.address), code_hash(to))
}

fn set_delegate_data(delegate: Address) -> Vec<u8> {
    let mut d = xone_evm::frame::SET_DELEGATE_SELECTOR.to_vec();
    d.extend_from_slice(delegate.as_slice());
    d
}

/// The set-delegate operation of the default code (hegota-devnet-0): a SENDER frame to the sender
/// itself, with the selector and a delegate as data, leaves the sender with `0xef0101 || delegate`.
/// A zero delegate fails the frame and writes nothing, and the same data sent to another account is
/// an ordinary call that writes no delegation.
#[test]
fn the_default_code_sets_the_senders_delegation_and_refuses_a_zero_delegate() {
    let empty = revm::primitives::KECCAK_EMPTY;
    let delegate = Address::repeat_byte(0xd5);
    let written = keccak256([&[0xef, 0x01, 0x01][..], delegate.as_slice()].concat());

    let (r, sender, _) = run_sender_frame(|s| s, set_delegate_data(delegate));
    assert_eq!(r.receipts[2].status, SUCCESS);
    assert_eq!(sender, written);

    let (r, sender, _) = run_sender_frame(|s| s, set_delegate_data(Address::ZERO));
    assert_eq!(r.receipts[2].status, FAILURE);
    assert_eq!(sender, empty);

    let other = Address::repeat_byte(0x55);
    let (_, sender, target) = run_sender_frame(|_| other, set_delegate_data(delegate));
    assert_eq!((sender, target), (empty, empty));
}

/// The 160-bit profile: TXPARAM(8) is removed and halts, a zero-msg claim is proven by the
/// first 32 bytes of the 40-byte SHAKE256 signing digest, and Hegota0 still serves TXPARAM(8).
#[test]
fn lean160_removes_txparam_8_and_signs_with_the_shake256_digest() {
    let k = key(7);
    let txparam8 = vec![0x60, 0x08, 0xb0, 0x00];
    let build = |profile: Profile, codes: &[Vec<u8>]| {
        let mut frames = vec![proof(SECP256K1_VERIFIER, pad(k.address), PROOF_GAS)];
        frames.push(verify());
        let mut accounts = vec![];
        for (i, c) in codes.iter().enumerate() {
            let a = Address::with_last_byte(0xc0 + u8::try_from(i).unwrap());
            frames.push(frame(Mode::Default, 0, Some(a), 100_000, vec![1, 2, 3]));
            accounts.push((a, code(c)));
        }
        let mut t = tx(k.address, frames);
        t.profile = profile;
        sign_claim(&mut t, 0, &k);
        (t, accounts)
    };
    // HASCLAIM with the digest pushed as a constant, since TXPARAM(8) is gone
    let claim_for = |digest: B256| {
        let mut claim = vec![0x7f];
        claim.extend_from_slice(&digest.0);
        claim.extend(push20(k.address));
        claim.extend(push20(SECP256K1_VERIFIER));
        claim.push(0xb4);
        expect_word(&claim, U256::from(1))
    };
    let (probe, _) = build(Profile::Hegota0Lean160, &[]);
    let codes = vec![txparam8.clone(), claim_for(probe.signature_hash())];
    let (t, _) = build(Profile::Hegota0Lean160, &codes);
    let codes = vec![txparam8.clone(), claim_for(t.signature_hash())];
    let (t, accounts) = build(Profile::Hegota0Lean160, &codes);
    assert_ne!(
        t.signature_hash(),
        keccak256(t.signing_preimage()),
        "the 160-bit profile signs with SHAKE256"
    );
    assert_eq!(
        t.signature_hash(),
        B256::from_slice(&t.signature_hash_40()[..32])
    );
    let r = exec(&t, &accounts).expect("valid");
    // frames: proof, VERIFY, TXPARAM(8) (halts), HASCLAIM
    assert_ne!(r.receipts[2].status, SUCCESS, "TXPARAM(8) is removed");
    assert_eq!(
        r.receipts[3].status, SUCCESS,
        "the claim over the digest holds"
    );

    let word0 = |t: &FrameTx| {
        expect_word(
            &[0x60, 0x08, 0xb0],
            U256::from_be_bytes(t.signature_hash().0),
        )
    };
    let (probe0, _) = build(Profile::Hegota0, &[]);
    let (t0, _) = build(Profile::Hegota0, &[word0(&probe0)]);
    let (t0, accounts0) = build(Profile::Hegota0, &[word0(&t0)]);
    assert_eq!(t0.signature_hash(), keccak256(t0.signing_preimage()));
    let r = exec(&t0, &accounts0).expect("valid");
    assert_eq!(
        r.receipts[2].status, SUCCESS,
        "Hegota0 still serves TXPARAM(8)"
    );
}

/// The public mempool's direct evaluation on the 160-bit profile: a zero-msg leanSPHINCS claim
/// is checked against the full 40-byte SHAKE256 signing digest, not its first 32 bytes followed
/// by eight zero bytes. On Hegota0 the same 40-byte-message proof is not the verifier's input.
#[test]
fn lean160_direct_proof_evaluation_uses_the_40_byte_shake256_digest() {
    let unhex = |h: &str| -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    };
    let rows: Vec<Vec<&str>> = include_str!("../testdata/lean_sphincs_160_vectors.tsv")
        .lines()
        .map(|l| l.split('\t').collect())
        .collect();
    let r = rows.iter().find(|r| r[1] == "1").unwrap();
    let (pk, m, sig) = (unhex(r[2]), unhex(r[3]), unhex(r[4]));
    assert!(m[32..].iter().any(|b| *b != 0));
    let key = keccak256(&pk);
    let mut data = key.to_vec();
    data.extend_from_slice(&[0; 32]);
    data.extend_from_slice(&pk);
    data.extend_from_slice(&sig);
    let mut d40 = [0u8; 40];
    d40.copy_from_slice(&m);
    let h32 = B256::from_slice(&m[..32]);
    let holds = |profile: Profile| {
        xone_evm::frame_proof::protocol_proof_holds(
            profile,
            LEANSPHINCS_VERIFIER,
            &data,
            80_000,
            h32,
            d40,
        )
    };
    assert_eq!(holds(Profile::Hegota0Lean160), Some(true));
    // the resolved message must be the digest's first 32 bytes for the 40-byte digest to apply
    assert_eq!(
        xone_evm::frame_proof::protocol_proof_holds(
            Profile::Hegota0Lean160,
            LEANSPHINCS_VERIFIER,
            &data,
            80_000,
            B256::repeat_byte(0x5a),
            d40,
        ),
        Some(false)
    );
    assert_eq!(holds(Profile::Hegota0), Some(false));
}
