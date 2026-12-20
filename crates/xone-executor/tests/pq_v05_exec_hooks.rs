#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! Block-execution hooks of the v0.5 devnet migration stages: the gap-block `PQKeysRoot`
//! commitment (slots 7 and 8 of `0x…009b`) and the post-transaction Exit Path 2 dispatch to
//! `0x88`. Both stay complete no-ops while the stage rows are `Never`.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::v2::pq_keys_root::{pq_keys_root, ActiveKeyLeaf};
use xone_consensus::v2::pq_registry_a1::{
    mapping_address_slot, mapping_u64_slot, struct_field_slot, PQ_REGISTRY_A1_ADDRESS,
};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome};
use xone_primitives::{Header, WideBalance};
use xone_state::system_contracts::validator_0x88;
use xone_state::Account;
use xone_state::StateRead;

mod support;
use support::World;

const FEE: u128 = 1_000_000_000_000;
const REG: Address = PQ_REGISTRY_A1_ADDRESS;
const V88: Address = validator_0x88::ADDRESS;
const CAND: Address = Address::with_last_byte(0xC1);
const OWNER: Address = Address::with_last_byte(0xB1);
const SWEEP: Address = Address::with_last_byte(0xAA);
const PK: &[u8] = b"candidate-public-key-bytes";

fn key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

fn sender() -> Address {
    let pk = key().verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

fn signed(to: Address, nonce: u64, chain_id: u64) -> Bytes {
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
        gas_price: FEE,
        gas: 500_000,
        to,
        value: U256::ZERO,
        data: Bytes::new(),
        v: U256::from(chain_id),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, rec) = key()
        .sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
        .unwrap();
    let b = sig.to_bytes();
    l.v = U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2);
    l.r = U256::from_be_slice(&b[..32]);
    l.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&l).into()
}

fn spec(stages: Option<(u64, u64, u64)>) -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    if let Some((a, b, c)) = stages {
        s.pq_v05_stage1_block = ForkBlock::At(a);
        s.pq_v05_stage2_block = ForkBlock::At(b);
        s.pq_v05_stage3_block = ForkBlock::At(c);
    }
    s
}

fn put_code(w: &mut World, a: Address, code: &[u8]) {
    let code = Bytes::copy_from_slice(code);
    w.accounts.insert(
        a,
        Account {
            nonce: 1,
            code_hash: keccak256(&code),
            ..Account::default()
        },
    );
    w.codes.insert(keccak256(&code), code);
}

fn slot(n: u64) -> B256 {
    B256::from(U256::from(n))
}

/// World with the registry config (epoch 60, gap 30), one `0x88` candidate with an active
/// ML-DSA-65 key, an emitter that logs `ExitPath2Requested`, and a recorder at `0x88` that
/// stores `msg.sender` in slot 0 and the calldata selector in slot 1.
fn world() -> World {
    let mut w = World::default();
    w.accounts.insert(
        sender(),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(24))),
            ..Account::default()
        },
    );
    // slot 0: epochLen 60 | gapLen 30 << 64
    let cfg = U256::from(60u64) | (U256::from(30u64) << 64);
    w.slots.insert((REG, slot(0)), cfg);
    // 0x88 candidates: length 1 at slot 8, element 0 at keccak(8)
    w.slots.insert((V88, slot(8)), U256::from(1u64));
    let e0 = U256::from_be_bytes(keccak256(slot(8)).0);
    w.slots
        .insert((V88, B256::from(e0)), CAND.into_word().into());
    // registry slot 3 record: active header (scheme 2, activation epoch 0), key hash, short key
    let base = mapping_address_slot(CAND, 3);
    w.slots.insert((REG, base), U256::from(2u64));
    w.slots
        .insert((REG, struct_field_slot(base, 1)), U256::from(0x1234u64));
    let mut short = [0u8; 32];
    short[..PK.len()].copy_from_slice(PK);
    short[31] = u8::try_from(PK.len()).unwrap() << 1;
    w.slots.insert(
        (REG, struct_field_slot(base, 4)),
        U256::from_be_bytes(short),
    );
    // recorder at 0x88: CALLER PUSH1 0 SSTORE PUSH1 0 CALLDATALOAD PUSH1 1 SSTORE STOP
    put_code(
        &mut w,
        V88,
        &[
            0x33, 0x60, 0x00, 0x55, 0x60, 0x00, 0x35, 0x60, 0x01, 0x55, 0x00,
        ],
    );
    put_code(&mut w, REG, &emitter_code());
    w
}

fn word(v: u64) -> [u8; 32] {
    U256::from(v).to_be_bytes::<32>()
}

/// Runtime that emits `ExitPath2Requested(candidate, legacyOwner, action=0 resign, sweepTo, 0, 0, 0)`.
fn emitter_code() -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&word(0));
    data.extend_from_slice(&SWEEP.into_word().0);
    for _ in 0..3 {
        data.extend_from_slice(&word(0));
    }
    let topic0 =
        keccak256("ExitPath2Requested(address,address,uint8,address,uint64,uint64,uint64)");
    let mut code = Vec::new();
    // copy data into memory at 0 via PUSH32 chunks
    for (i, chunk) in data.chunks(32).enumerate() {
        code.push(0x7f);
        code.extend_from_slice(chunk);
        code.push(0x60);
        code.push(u8::try_from(i * 32).unwrap());
        code.push(0x52);
    }
    for t in [CAND.into_word().0, OWNER.into_word().0, topic0.0] {
        code.push(0x7f);
        code.extend_from_slice(&t);
    }
    code.push(0x60);
    code.push(u8::try_from(data.len()).unwrap());
    code.push(0x60);
    code.push(0x00);
    code.push(0xa3); // LOG3
    code.push(0x00);
    code
}

fn run(spec: &ChainSpec, w: &World, txs: Vec<Bytes>, number: u64) -> BlockOutcome {
    let base_fee = xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from);
    let parent = Header {
        number: number - 1,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number,
        gas_limit: 30_000_000,
        timestamp: number,
        base_fee,
        ..Header::default()
    };
    let body = Body {
        transactions: txs,
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(spec, w, &header, Address::ZERO, &body, &parent, w).unwrap()
}

fn stored(o: &BlockOutcome, a: Address, k: B256) -> Option<U256> {
    o.diff.storage.get(&(a, k)).copied()
}

fn expected_root() -> B256 {
    pq_keys_root(&[ActiveKeyLeaf {
        candidate: CAND,
        scheme_id: 2,
        active_pk: PK.to_vec(),
    }])
    .unwrap()
}

#[test]
fn gap_commit_is_a_noop_on_default_chains() {
    let s = spec(None);
    assert_eq!(s.pq_v05_stage1_block, ForkBlock::Never);
    let o = run(&s, &world(), vec![], 30);
    assert!(o.diff.storage.keys().all(|(a, _)| *a != REG));
}

#[test]
fn gap_commit_writes_slots_7_and_8_from_stage_1() {
    let s = spec(Some((1, 100, 200)));
    let o = run(&s, &world(), vec![], 30);
    let root_slot = mapping_u64_slot(1, 7);
    assert_eq!(
        stored(&o, REG, root_slot),
        Some(U256::from_be_bytes(expected_root().0))
    );
    assert_eq!(stored(&o, REG, slot(8)), Some(U256::from(1u64)));
    // not a gap block: nothing committed
    let o = run(&s, &world(), vec![], 31);
    assert!(o.diff.storage.keys().all(|(a, _)| *a != REG));
}

#[test]
fn exit_dispatch_runs_only_in_stage_3() {
    let w = world();
    let call = |s: &ChainSpec, n: u64| run(s, &w, vec![signed(REG, 0, s.chain_id)], n);
    // default chain: no dispatch
    let o = call(&spec(None), 10);
    assert_eq!(o.receipts[0].logs.len(), 1);
    assert_eq!(stored(&o, V88, slot(0)), None);
    // stage 1 and stage 2: no dispatch
    let o = call(&spec(Some((1, 5, 200))), 10);
    assert_eq!(stored(&o, V88, slot(0)), None);
    // stage 3: the 0x88 call ran with msg.sender = legacy owner and selector resign(address)
    let o = call(&spec(Some((1, 5, 9))), 10);
    assert_eq!(o.receipts[0].logs.len(), 1);
    assert_eq!(stored(&o, V88, slot(0)), Some(OWNER.into_word().into()));
    let sel = keccak256("resign(address)");
    let mut want = [0u8; 32];
    want[..4].copy_from_slice(&sel[..4]);
    assert_eq!(stored(&o, V88, slot(1)), Some(U256::from_be_bytes(want)));
}

#[test]
fn exit_dispatch_still_runs_in_stage_4() {
    let w = world();
    let mut s = spec(Some((1, 5, 9)));
    s.pq_v05_stage4_block = ForkBlock::At(10);
    assert_eq!(
        s.pq_migration_stage(10),
        xone_chainspec::PqMigrationStage::Stage4PurePq
    );
    let o = run(&s, &w, vec![signed(REG, 0, s.chain_id)], 10);
    assert_eq!(o.receipts[0].logs.len(), 1);
    assert_eq!(stored(&o, V88, slot(0)), Some(OWNER.into_word().into()));
    let sel = keccak256("resign(address)");
    let mut want = [0u8; 32];
    want[..4].copy_from_slice(&sel[..4]);
    assert_eq!(stored(&o, V88, slot(1)), Some(U256::from_be_bytes(want)));
    // the gap-block commitment keeps running in Stage 4
    let mut s4 = spec(Some((1, 2, 3)));
    s4.pq_v05_stage4_block = ForkBlock::At(4);
    let o = run(&s4, &world(), vec![], 30);
    assert_eq!(stored(&o, REG, slot(8)), Some(U256::from(1u64)));
}

// ---- Exit Path 2 withdraw sweep to `sweepTo` ----

/// 10,000,000 XDC in wei: the `0x88` candidate stake.
const STAKE: u128 = 10_000_000 * 1_000_000_000_000_000_000;
const PRE_OWNER: u128 = 777;
const PRE_SWEEP: u128 = 5;

/// Runtime that emits `ExitPath2Requested(candidate, legacyOwner, action, sweepTo, 7, 0, 0)`.
fn emitter_for(candidate: Address, owner: Address, action: u64, sweep_to: Address) -> Vec<u8> {
    let mut data = Vec::new();
    data.extend_from_slice(&word(action));
    data.extend_from_slice(&sweep_to.into_word().0);
    data.extend_from_slice(&word(7));
    data.extend_from_slice(&word(0));
    data.extend_from_slice(&word(0));
    let topic0 =
        keccak256("ExitPath2Requested(address,address,uint8,address,uint64,uint64,uint64)");
    let mut code = Vec::new();
    for (i, chunk) in data.chunks(32).enumerate() {
        code.push(0x7f);
        code.extend_from_slice(chunk);
        code.push(0x60);
        code.push(u8::try_from(i * 32).unwrap());
        code.push(0x52);
    }
    for t in [candidate.into_word().0, owner.into_word().0, topic0.0] {
        code.push(0x7f);
        code.extend_from_slice(&t);
    }
    code.push(0x60);
    code.push(u8::try_from(data.len()).unwrap());
    code.push(0x60);
    code.push(0x00);
    code.push(0xa3); // LOG3
    code.push(0x00);
    code
}

/// `0x88` stand-in for `withdraw`: sends its whole balance to `CALLER`, then `STOP`.
fn paying_validator_code() -> Vec<u8> {
    // retLen, retOff, argsLen, argsOff = 0; value = SELFBALANCE; to = CALLER; gas = GAS
    let mut code = vec![
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0x47, 0x33, 0x5a,
    ];
    code.extend_from_slice(&[0xf1, 0x50, 0x00]); // CALL POP STOP
    code
}

/// `0x88` stand-in that sends its balance to `CALLER` and then reverts.
fn paying_then_reverting_validator_code() -> Vec<u8> {
    let mut code = paying_validator_code();
    code.pop();
    code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]); // PUSH1 0 PUSH1 0 REVERT
    code
}

fn fund(w: &mut World, a: Address, wei: u128) {
    let acc = w.accounts.entry(a).or_default();
    acc.balance = WideBalance::from(U256::from(wei));
}

/// Exit world: the registry emits one `ExitPath2Requested` for (`candidate`, `owner`), `0x88`
/// pays `CALLER` its stake, the owner holds `PRE_OWNER`, `SWEEP` holds `PRE_SWEEP`.
fn exit_world(candidate: Address, owner: Address, action: u64, sweep_to: Address) -> World {
    let mut w = world();
    put_code(
        &mut w,
        REG,
        &emitter_for(candidate, owner, action, sweep_to),
    );
    put_code(&mut w, V88, &paying_validator_code());
    fund(&mut w, V88, STAKE);
    fund(&mut w, owner, PRE_OWNER);
    fund(&mut w, SWEEP, PRE_SWEEP);
    w
}

fn balance(w: &World, o: &BlockOutcome, a: Address) -> U256 {
    match o.diff.accounts.get(&a) {
        Some(Some(acc)) => acc.balance.low(),
        Some(None) => U256::ZERO,
        None => w.account(a).map_or(U256::ZERO, |x| x.balance.low()),
    }
}

fn stage3() -> ChainSpec {
    spec(Some((1, 5, 9)))
}

fn exit_tx(s: &ChainSpec, w: &World) -> BlockOutcome {
    run(s, w, vec![signed(REG, 0, s.chain_id)], 10)
}

#[test]
fn exit_withdraw_sweeps_the_stake_delta_and_keeps_the_owner_balance() {
    let w = exit_world(CAND, OWNER, 1, SWEEP);
    let o = exit_tx(&stage3(), &w);
    assert!(o.receipts[0].success);
    assert_eq!(o.receipts[0].logs.len(), 1);
    assert_eq!(balance(&w, &o, OWNER), U256::from(PRE_OWNER));
    assert_eq!(
        balance(&w, &o, SWEEP),
        U256::from(PRE_SWEEP) + U256::from(STAKE)
    );
    assert_eq!(balance(&w, &o, V88), U256::ZERO);
    // deterministic: the same block gives the same state root
    let again = exit_tx(&stage3(), &w);
    assert_eq!(o.state_root, again.state_root);
}

#[test]
fn exit_withdraw_self_sweep_is_a_noop() {
    let w = exit_world(CAND, OWNER, 1, OWNER);
    let o = exit_tx(&stage3(), &w);
    assert_eq!(
        balance(&w, &o, OWNER),
        U256::from(PRE_OWNER) + U256::from(STAKE)
    );
    assert_eq!(balance(&w, &o, SWEEP), U256::from(PRE_SWEEP));
}

#[test]
fn exit_withdraw_with_zero_delta_moves_nothing() {
    let mut w = exit_world(CAND, OWNER, 1, SWEEP);
    fund(&mut w, V88, 0);
    let o = exit_tx(&stage3(), &w);
    assert_eq!(balance(&w, &o, OWNER), U256::from(PRE_OWNER));
    assert_eq!(balance(&w, &o, SWEEP), U256::from(PRE_SWEEP));
}

#[test]
fn exit_withdraw_that_reverts_sweeps_nothing() {
    let mut w = exit_world(CAND, OWNER, 1, SWEEP);
    put_code(&mut w, V88, &paying_then_reverting_validator_code());
    fund(&mut w, V88, STAKE); // put_code resets the account, so fund it again
    let o = exit_tx(&stage3(), &w);
    assert!(o.receipts[0].success);
    assert_eq!(balance(&w, &o, OWNER), U256::from(PRE_OWNER));
    assert_eq!(balance(&w, &o, SWEEP), U256::from(PRE_SWEEP));
    assert_eq!(balance(&w, &o, V88), U256::from(STAKE));
}

#[test]
fn exit_resign_never_sweeps() {
    let w = exit_world(CAND, OWNER, 0, SWEEP);
    let o = exit_tx(&stage3(), &w);
    // the stand-in still pays the caller, but a resign call is not a withdraw
    assert_eq!(
        balance(&w, &o, OWNER),
        U256::from(PRE_OWNER) + U256::from(STAKE)
    );
    assert_eq!(balance(&w, &o, SWEEP), U256::from(PRE_SWEEP));
}

#[test]
fn exit_withdraw_does_not_sweep_before_stage_3() {
    let w = exit_world(CAND, OWNER, 1, SWEEP);
    let o = exit_tx(&spec(Some((1, 5, 200))), &w);
    assert_eq!(balance(&w, &o, OWNER), U256::from(PRE_OWNER));
    assert_eq!(balance(&w, &o, SWEEP), U256::from(PRE_SWEEP));
    assert_eq!(balance(&w, &o, V88), U256::from(STAKE));
}
