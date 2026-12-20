#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! Block execution of type `0x50` from `pqTxBlock` (devnet spec, `pqTxBlock` at 5, real
//! ML-DSA-65 signatures). Before the row the block is invalid; from it a mode 0 registration
//! writes the 0x5050 registry and pays for its storage, a mode 1 transaction verifies against the
//! registered key, and the registered account's classical transactions are refused from the next
//! block (a 0x88 candidate's 0x89 sign transactions excepted). The parity test switches the
//! process-wide engine.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_executor::tx::TxError;
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
use xone_primitives::pq_tx::{
    entry_slot, key_slot, owner_slot, registry_writes, PqTx, MODE_HYBRID, MODE_REGISTER,
    PQ_REGISTRY_ADDRESS, PQ_TX_TYPE,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const P: u64 = 5;
/// `registration` of the chain PQ policy row of [`policy`]: the block from which its account list applies.
const R: u64 = 1800;
const ML_DSA_65: u16 = 0x0002;
/// The measured verify base gas of the SLH-DSA-SHAKE rows of `pq_scheme::SCHEMES`, written out.
const GAS_SHAKE_128S: u64 = 159_000;
const GAS_SHAKE_192S: u64 = 227_000;
const GAS_SHAKE_256S: u64 = 331_000;
const GAS_SHAKE_256F: u64 = 649_000;
const FEE: u128 = 1_000_000_000_000;
const TO: Address = Address::with_last_byte(0x99);

struct Key {
    ec: SigningKey,
    sk: ml_dsa_65::PrivateKey,
    pk: Vec<u8>,
    from: Address,
}

fn key(i: u8) -> Key {
    let ec = SigningKey::from_slice(&[i; 32]).unwrap();
    let p = ec.verifying_key().to_encoded_point(false);
    let from = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i; 32]);
    Key {
        ec,
        sk,
        pk: pk.into_bytes().to_vec(),
        from,
    }
}

fn spec() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    // chain 5551 keeps 68 gas per calldata byte at every height; any other id has it before Prague
    s.chain_id = 551;
    s.pq_block = ForkBlock::At(1);
    s.pq_tx_block = ForkBlock::At(P);
    s.eip1559 = ForkBlock::At(0);
    s
}

/// The devnet spec with Prague from block 0: 16 gas per calldata byte, the EIP-7623 floor, and
/// EIP-7702 delegation designators.
fn prague() -> ChainSpec {
    let mut s = spec();
    s.prague = ForkBlock::At(0);
    s
}

/// The devnet spec with Amsterdam from block 0, as QNet (chain 5051) has from block 1,750:
/// EIP-8037 state gas and EIP-8038 access prices.
fn amsterdam() -> ChainSpec {
    let mut s = prague();
    s.amsterdam = ForkBlock::At(0);
    s
}

fn unsigned(k: &Key, nonce: u64, mode: u8, to: Address, gas: u64) -> PqTx {
    PqTx {
        chain_id: spec().chain_id,
        nonce,
        max_priority_fee: U256::from(1),
        max_fee: U256::from(FEE),
        gas,
        to: TxKind::Call(to),
        value: U256::from(5),
        data: Bytes::new(),
        access_list: vec![],
        mode,
        pq_alg: ML_DSA_65,
        pq_public_key: if mode == MODE_REGISTER {
            k.pk.clone().into()
        } else {
            Bytes::new()
        },
        auth: Bytes::new(),
    }
}

/// The signed bytes as `pq-tx-type.md` section 2 lays them out, built here byte by byte:
/// `"xone-hybrid-v1" || 0x0001 || 0x0002 || 13 || "xone/tx-typed" || preimage`, then the 20-byte
/// sender when `sender` is given. The secp256k1 part signs keccak256 of the bytes without the
/// sender (the sender is what it recovers); the ML-DSA-65 part signs the bytes with it.
fn literal_m(t: &PqTx, sender: Option<Address>) -> Vec<u8> {
    let mut m = b"xone-hybrid-v1".to_vec();
    m.extend_from_slice(&[0x00, 0x01, 0x00, 0x02, 13]);
    m.extend_from_slice(b"xone/tx-typed");
    m.extend_from_slice(&t.preimage());
    if let Some(s) = sender {
        m.extend_from_slice(s.as_slice());
    }
    m
}

/// `r || s || v` of `ec` over `keccak256(M_c)`, then the ML-DSA-65 signature of `sk` over `pq_m`.
fn auth(ec: &SigningKey, t: &PqTx, sk: &ml_dsa_65::PrivateKey, pq_m: &[u8]) -> Bytes {
    let (sig, id) = ec
        .sign_prehash_recoverable(keccak256(literal_m(t, None)).as_slice())
        .unwrap();
    let mut auth = sig.to_bytes().to_vec();
    auth.push(id.to_byte());
    auth.extend_from_slice(&sk.try_sign_with_seed(&[9; 32], pq_m, &[]).unwrap());
    auth.into()
}

/// Both parts signed by `k`, the ML-DSA-65 part over `M'` bound to `k`'s address.
fn sign(k: &Key, mut t: PqTx) -> PqTx {
    t.auth = auth(&k.ec, &t, &k.sk, &literal_m(&t, Some(k.from)));
    t
}

fn pq(k: &Key, nonce: u64, mode: u8, to: Address, gas: u64) -> Bytes {
    sign(k, unsigned(k, nonce, mode, to, gas)).encode().into()
}

/// A signed EIP-155 legacy transaction.
fn legacy(k: &Key, nonce: u64, to: Address, gas: u64) -> Bytes {
    legacy_data(k, nonce, to, gas, &[])
}

/// A signed EIP-155 legacy sign transaction (zero value) to `to` with calldata `data`.
fn legacy_with(k: &Key, nonce: u64, to: Address, data: &[u8]) -> Bytes {
    legacy_data(k, nonce, to, 200_000, data)
}

fn legacy_data(k: &Key, nonce: u64, to: Address, gas: u64, data: &[u8]) -> Bytes {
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
    let id = spec().chain_id;
    let mut l = L {
        nonce,
        gas_price: FEE,
        gas,
        to,
        value: U256::ZERO,
        data: Bytes::copy_from_slice(data),
        v: U256::from(id),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, rec) =
        k.ec.sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
            .unwrap();
    let b = sig.to_bytes();
    l.v = U256::from(u64::from(rec.to_byte()) + 35 + id * 2);
    l.r = U256::from_be_slice(&b[..32]);
    l.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&l).into()
}

fn world(funded: &[&Key]) -> World {
    let mut w = World::default();
    for k in funded {
        w.accounts.insert(
            k.from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(24))),
                ..Account::default()
            },
        );
    }
    w
}

/// `k` registered in the parent state, as a mode 0 leaves it.
fn registered(w: &mut World, k: &Key) {
    registered_with(w, k, ML_DSA_65, &k.pk);
}

/// `k` registered with the key `pk` of scheme `alg`.
fn registered_with(w: &mut World, k: &Key, alg: u16, pk: &[u8]) {
    w.accounts.insert(
        PQ_REGISTRY_ADDRESS,
        Account {
            nonce: 1,
            ..Account::default()
        },
    );
    for (s, v) in registry_writes(k.from, alg, pk) {
        w.slots.insert((PQ_REGISTRY_ADDRESS, s), v);
    }
}

fn run(w: &World, txs: Vec<Bytes>, number: u64) -> Result<BlockOutcome, ExecError> {
    run_on(&spec(), w, txs, number)
}

fn run_on(
    spec: &ChainSpec,
    w: &World,
    txs: Vec<Bytes>,
    number: u64,
) -> Result<BlockOutcome, ExecError> {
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
    execute_unsealed(spec, w, &header, Address::ZERO, &body, &parent, w)
}

/// The ML-DSA-65 verify price over the bytes the PQ part signs: 16,000 + 6 per 32-byte word.
fn verify_gas(t: &PqTx, sender: Address) -> u64 {
    16_000 + 6 * u64::try_from(literal_m(t, Some(sender)).len().div_ceil(32)).unwrap()
}

/// The non-zero calldata byte price at `P`: 68 on this spec, 16 on [`prague`].
fn byte_gas(spec: &ChainSpec, want: u64) -> u64 {
    let g = xone_evm::spec::rules(spec, P)
        .unwrap()
        .non_zero_calldata_gas;
    assert_eq!(g, want);
    g
}

/// 21,000 + the auth and key bytes + the ML-DSA-65 verify + 63 new registry words at 22,100.
fn mode0_gas(k: &Key) -> u64 {
    let t = sign(k, unsigned(k, 0, MODE_REGISTER, TO, 0));
    21_000 + byte_gas(&spec(), 68) * (65 + 3_309 + 1_952) + verify_gas(&t, k.from) + 63 * 22_100
}

/// 21,000 + the auth bytes + the verify + 62 registry words read (entry and 61 key words) at 2,100.
fn mode1_gas(k: &Key, nonce: u64) -> u64 {
    let t = sign(k, unsigned(k, nonce, MODE_HYBRID, TO, 0));
    21_000 + byte_gas(&spec(), 68) * (65 + 3_309) + verify_gas(&t, k.from) + 62 * 2_100
}

fn is_type(r: &Result<BlockOutcome, ExecError>, ty: u8) -> bool {
    matches!(r, Err(ExecError::Tx { error: TxError::Type(t), .. }) if *t == ty)
}

/// Before `pqTxBlock` a valid registration makes the block invalid; at and after it the block
/// executes: one type 0x50 receipt, the registry account installed with nonce 1 and the 63 words
/// written, the storage priced in the gas.
#[test]
fn a_registration_is_invalid_before_pq_tx_block_and_executes_from_it() {
    let k = key(1);
    let w = world(&[&k]);
    let gas = mode0_gas(&k);
    let tx = pq(&k, 0, MODE_REGISTER, TO, 2_000_000);
    assert!(is_type(&run(&w, vec![tx.clone()], P - 1), PQ_TX_TYPE));
    for n in [P, P + 1] {
        let out = run(&w, vec![tx.clone()], n).unwrap();
        let r = &out.receipts[0];
        assert_eq!((r.tx_type, r.success, r.gas_used), (PQ_TX_TYPE, true, gas));
        assert_eq!(out.gas_used, gas);
        let reg = out.diff.accounts[&PQ_REGISTRY_ADDRESS].as_ref().unwrap();
        assert_eq!(reg.nonce, 1);
        let words: Vec<_> = registry_writes(k.from, ML_DSA_65, &k.pk);
        assert_eq!(words.len(), 63);
        for (s, v) in &words {
            assert_eq!(out.diff.storage[&(PQ_REGISTRY_ADDRESS, *s)], *v);
        }
        assert_eq!(
            Address::from_word(B256::from(
                out.diff.storage[&(PQ_REGISTRY_ADDRESS, owner_slot(&k.pk))]
            )),
            k.from
        );
        assert_eq!(
            out.diff.accounts[&TO].as_ref().unwrap().balance,
            WideBalance::from(U256::from(5))
        );
    }
    // one gas short of the PQ intrinsic gas: invalid, not a failed transaction
    let short = pq(&k, 0, MODE_REGISTER, TO, gas - 1);
    assert!(run(&w, vec![short], P).is_err());
}

/// A checked chain PQ policy row for chain 551 whose account list is `ids`.
fn policy(ids: &[u16]) -> xone_chainspec::PqPolicy {
    let row = serde_json::json!({
        "version": 1,
        "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
        "accounts": { "schemes": ids, "mode": "hybrid" },
        "minCategory": 3,
        "activation": { "registration": R, "hybrid": 3600 }
    });
    let ctx = xone_chainspec::PolicyContext {
        chain_id: 551,
        epoch: 900,
        v2_switch: Some(900),
    };
    xone_chainspec::PqPolicy::from_value(&row, ctx).unwrap()
}

/// The devnet spec with the chain PQ policy of [`policy`], on V1 rules with an epoch and a reward period of 1,000: none of the
/// blocks the tests run (from `P` to `R + 1`) is a checkpoint block, and a V2 block would need the header of
/// its parent for the epoch switch. The policy row is checked against its own context (epoch 900), not this one.
fn policy_spec(ids: &[u16]) -> ChainSpec {
    let mut s = spec();
    s.xdpos.epoch = 1_000;
    s.xdpos.reward_checkpoint = 1_000;
    s.xdpos.v2 = None;
    s.pq_policy = Some(policy(ids));
    s
}

/// The chain PQ policy names the account schemes in block execution: a valid ML-DSA-65
/// registration makes the block invalid on a chain whose list holds ML-DSA-87 only, and executes
/// once ML-DSA-65 is in the list. A mode 1 from an account registered under ML-DSA-65 is refused
/// the same way.
#[test]
fn a_0x50_outside_the_chain_policy_makes_the_block_invalid() {
    let k = key(21);
    let mut s = policy_spec(&[3]);
    let w = world(&[&k]);
    let reg = pq(&k, 0, MODE_REGISTER, TO, 2_000_000);
    let e = run_on(&s, &w, vec![reg.clone()], R).unwrap_err();
    assert!(e.to_string().contains("chain PQ policy"), "{e}");
    let mut hw = world(&[&k]);
    registered(&mut hw, &k);
    let send = pq(&k, 0, MODE_HYBRID, TO, 2_000_000);
    let e = run_on(&s, &hw, vec![send.clone()], R).unwrap_err();
    assert!(e.to_string().contains("chain PQ policy"), "{e}");
    s.pq_policy = Some(policy(&[2, 3]));
    let out = run_on(&s, &w, vec![reg], R).unwrap();
    assert_eq!(
        (out.receipts[0].tx_type, out.receipts[0].success),
        (PQ_TX_TYPE, true)
    );
    let out = run_on(&s, &hw, vec![send], R).unwrap();
    assert!(out.receipts[0].success);
}

/// The account list applies from `registration` and not from `pqTxBlock`: a
/// registration outside the list executes at every block from `pqTxBlock` to `R - 1`, and makes the
/// block invalid at `R` and `R + 1`. The datadir records the row from `R` as well.
#[test]
fn the_chain_policy_account_list_applies_from_its_registration_height() {
    let k = key(22);
    let mut s = policy_spec(&[3]);
    let w = world(&[&k]);
    let reg = pq(&k, 0, MODE_REGISTER, TO, 2_000_000);
    for n in [P, P + 1, R - 2, R - 1] {
        let out = run_on(&s, &w, vec![reg.clone()], n).unwrap();
        assert!(out.receipts[0].success, "block {n}");
    }
    for n in [R, R + 1] {
        let e = run_on(&s, &w, vec![reg.clone()], n).unwrap_err();
        assert!(e.to_string().contains("chain PQ policy"), "block {n}: {e}");
    }
    // a list that holds the scheme refuses nothing at any of those heights
    s.pq_policy = Some(policy(&[2, 3]));
    for n in [R - 1, R, R + 1] {
        assert!(run_on(&s, &w, vec![reg.clone()], n).unwrap().receipts[0].success);
    }
}

/// The 65-byte secp256k1 part of `t.auth`: `r || s || v` over keccak256 of `M_c`.
fn ecdsa_part(k: &Key, t: &PqTx) -> Vec<u8> {
    let (sig, id) =
        k.ec.sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
            .unwrap();
    let mut a = sig.to_bytes().to_vec();
    a.push(id.to_byte());
    a
}

/// `set_exec_backend` and `evm2_counts` are process-wide and the tests of this file run in parallel:
/// a test that selects an engine holds this lock from its first selection to its last counter read.
static EXEC_BACKEND_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The engine lock with revm selected; revm is selected again before the lock is released, also when
/// the test panics.
struct EngineLock {
    _lock: std::sync::MutexGuard<'static, ()>,
}

impl EngineLock {
    fn take() -> Self {
        let lock = EXEC_BACKEND_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
        Self { _lock: lock }
    }
}

impl Drop for EngineLock {
    fn drop(&mut self) {
        let _ = xone_executor::set_exec_backend(xone_evm::api::Engine::Revm);
    }
}

/// The type 0x50 transactions that ran on revm while evm2 was selected.
fn pq_on_revm_under_evm2() -> u64 {
    let c = xone_executor::evm2_counts();
    c.revm
        .get("a PQ transaction (type 0x50)")
        .copied()
        .unwrap_or(0)
}

/// `run` on revm, and on evm2 when it is built: both give the same block. (A type 0x50 runs on revm
/// under both, a named fallback; the check is that selecting evm2 changes nothing, and the fallback
/// count proves that evm2 was selected.)
fn run_both(w: &World, txs: Vec<Bytes>, number: u64) -> BlockOutcome {
    let pq_txs = txs
        .iter()
        .filter(|t| t.first() == Some(&PQ_TX_TYPE))
        .count();
    let pq_txs = u64::try_from(pq_txs).unwrap();
    let engine = EngineLock::take();
    let on_revm = run(w, txs.clone(), number).unwrap();
    if cfg!(feature = "evm2-backend") {
        let before = pq_on_revm_under_evm2();
        xone_executor::set_exec_backend(xone_evm::api::Engine::Evm2).unwrap();
        let on_evm2 = run(w, txs, number);
        xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
        let after = pq_on_revm_under_evm2();
        drop(engine);
        let on_evm2 = on_evm2.unwrap();
        assert!(
            after >= before + pq_txs,
            "{before} -> {after}, {pq_txs} type 0x50"
        );
        assert_eq!(on_evm2.state_root, on_revm.state_root);
        assert_eq!(on_evm2.receipt_root, on_revm.receipt_root);
        assert_eq!(on_evm2.gas_used, on_revm.gas_used);
        assert_eq!(on_evm2.diff, on_revm.diff);
    }
    on_revm
}

/// A mode 0 registration of the scheme `alg` (key `pk`, a signature of `sig_len` bytes, a
/// verify of `base` + 6 per word of `M'`), with the PQ part made by `sign` over `M'`. It is invalid
/// before `pqTxBlock`; from it the block executes with the documented gas (the 65 + `sig_len` auth
/// bytes, the key, the verify, the registry words written) and the registry words; one changed byte of
/// the signature makes the block invalid again; revm and evm2 agree.
fn a_registration_executes(
    k: &Key,
    (alg, pk): (u16, &[u8]),
    (sig_len, base): (usize, u64),
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) {
    let mut t = unsigned(k, 0, MODE_REGISTER, TO, 6_000_000);
    t.pq_alg = alg;
    t.pq_public_key = pk.to_vec().into();
    let mut a = ecdsa_part(k, &t);
    a.extend_from_slice(&sign(&t.pq_message(k.from)));
    assert_eq!(a.len(), 65 + sig_len);
    t.auth = a.into();
    let words = registry_writes(k.from, alg, pk);
    let verify = base + 6 * u64::try_from(t.pq_message(k.from).len().div_ceil(32)).unwrap();
    let gas = 21_000
        + byte_gas(&spec(), 68) * u64::try_from(65 + sig_len + pk.len()).unwrap()
        + verify
        + 22_100 * u64::try_from(words.len()).unwrap();
    let w = world(&[k]);
    assert!(is_type(
        &run(&w, vec![t.encode().into()], P - 1),
        PQ_TX_TYPE
    ));
    let out = run_both(&w, vec![t.encode().into()], P);
    let r = &out.receipts[0];
    assert_eq!(
        (r.tx_type, r.success, r.gas_used),
        (PQ_TX_TYPE, true, gas),
        "{alg:#06x}"
    );
    for (s, v) in &words {
        assert_eq!(out.diff.storage[&(PQ_REGISTRY_ADDRESS, *s)], *v);
    }
    let mut bad = t.clone();
    let mut a = bad.auth.to_vec();
    a[100] ^= 1;
    bad.auth = a.into();
    assert!(run(&w, vec![bad.encode().into()], P).is_err(), "{alg:#06x}");
}

/// An ML-DSA-87 (`0x0003`) registration, which the devnet verify refused before the scheme table:
/// 4,627-byte signature, 2,592-byte key, 24,000 + 6 per word verify. This spec has `pqTxBlock` and no
/// `pqFixedVerifyBlock`, so the price is the placeholder; the measured 30,000 is in
/// [`the_verify_price_of_ml_dsa_87_and_44_moves_at_the_fixed_verify_block`].
#[test]
fn an_ml_dsa_87_registration_executes_from_pq_tx_block() {
    let k = key(7);
    let (pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&[7; 32]);
    let pk = pk.into_bytes().to_vec();
    a_registration_executes(&k, (0x0003, &pk), (4_627, 24_000), &|m| {
        sk.try_sign_with_seed(&[9; 32], m, &[]).unwrap().to_vec()
    });
}

/// An SLH-DSA-SHAKE-128f (`0x0011`) registration, a FIPS 205 set that has no precompile: signed by
/// slh-dsa (RustCrypto), verified by fips205 in the executor. 17,088-byte signature, 32-byte key,
/// 170,000 + 6 per word verify.
#[test]
fn an_slh_dsa_shake_128f_registration_executes_from_pq_tx_block() {
    let k = key(12);
    let sk = slh_dsa::SigningKey::<slh_dsa::Shake128f>::slh_keygen_internal(
        &[1; 16], &[2; 16], &[3; 16],
    );
    let vk: &slh_dsa::VerifyingKey<slh_dsa::Shake128f> = sk.as_ref();
    let pk = vk.to_vec();
    assert_eq!(pk.len(), 32);
    a_registration_executes(&k, (0x0011, &pk), (17_088, 170_000), &|m| {
        sk.try_sign_with_context(m, &[], None).unwrap().to_vec()
    });
}

/// One qualified SLH-DSA set end to end (signed by slh-dsa, RustCrypto; verified by fips205 in the
/// executor): the mode 0 registration of [`a_registration_executes`], then, from the registered
/// state, a mode 1 transfer with the exact gas (the 65 + `sig_len` auth bytes, the verify, and the
/// entry and key words read at 2,100), refused with one changed signature byte and under another
/// message, with revm and evm2 in agreement. `base` is the row's verify gas, a literal here so a
/// change to `pq_scheme::SCHEMES` fails the test.
fn an_slh_dsa_set_executes<S: slh_dsa::ParameterSet>(
    seed: u8,
    alg: u16,
    (pk_len, sig_len, base): (usize, usize, u64),
) {
    let n = pk_len / 2;
    let sk =
        slh_dsa::SigningKey::<S>::slh_keygen_internal(&vec![seed; n], &vec![2; n], &vec![3; n]);
    let vk: &slh_dsa::VerifyingKey<S> = sk.as_ref();
    let pk = vk.to_vec();
    assert_eq!(pk.len(), pk_len);
    let sign = |m: &[u8]| sk.try_sign_with_context(m, &[], None).unwrap().to_vec();
    a_registration_executes(&key(seed), (alg, &pk), (sig_len, base), &sign);

    let k = key(seed.wrapping_add(100));
    let mut t = unsigned(&k, 0, MODE_HYBRID, TO, 6_000_000);
    t.pq_alg = alg;
    let mut a = ecdsa_part(&k, &t);
    a.extend_from_slice(&sign(&t.pq_message(k.from)));
    assert_eq!(a.len(), 65 + sig_len);
    t.auth = a.into();
    let mut w = world(&[&k]);
    registered_with(&mut w, &k, alg, &pk);
    // the owner word is not read
    let words = u64::try_from(registry_writes(k.from, alg, &pk).len() - 1).unwrap();
    let verify = base + 6 * u64::try_from(t.pq_message(k.from).len().div_ceil(32)).unwrap();
    let sig_bytes = u64::try_from(65 + sig_len).unwrap();
    let gas = 21_000 + byte_gas(&spec(), 68) * sig_bytes + verify + 2_100 * words;
    let out = run_both(&w, vec![t.encode().into()], P);
    let r = &out.receipts[0];
    assert_eq!(
        (r.tx_type, r.success, r.gas_used),
        (PQ_TX_TYPE, true, gas),
        "{alg:#06x} mode 1"
    );
    let mut bad = t.clone();
    let mut a = bad.auth.to_vec();
    a[65 + sig_len / 2] ^= 1;
    bad.auth = a.into();
    assert!(run(&w, vec![bad.encode().into()], P).is_err(), "{alg:#06x}");
    let mut other = t.clone();
    other.value = U256::from(6);
    let mut a = ecdsa_part(&k, &other);
    a.extend_from_slice(&t.auth[65..]);
    other.auth = a.into();
    assert!(
        run(&w, vec![other.encode().into()], P).is_err(),
        "{alg:#06x}"
    );
}

/// SLH-DSA-SHA2-128s (`0x0004`): 32-byte key, 7,856-byte signature, 60,000 + 6 per word.
#[test]
fn an_slh_dsa_sha2_128s_account_registers_and_sends() {
    an_slh_dsa_set_executes::<slh_dsa::Sha2_128s>(21, 0x0004, (32, 7_856, 60_000));
}

/// SLH-DSA-SHAKE-128s (`0x0010`): 32-byte key, 7,856-byte signature, measured verify gas.
#[test]
fn an_slh_dsa_shake_128s_account_registers_and_sends() {
    an_slh_dsa_set_executes::<slh_dsa::Shake128s>(22, 0x0010, (32, 7_856, GAS_SHAKE_128S));
}

/// SLH-DSA-SHAKE-192s (`0x0012`): 48-byte key, 16,224-byte signature, measured verify gas.
#[test]
fn an_slh_dsa_shake_192s_account_registers_and_sends() {
    an_slh_dsa_set_executes::<slh_dsa::Shake192s>(23, 0x0012, (48, 16_224, GAS_SHAKE_192S));
}

/// SLH-DSA-SHAKE-256s (`0x0014`): 64-byte key, 29,792-byte signature, measured verify gas.
#[test]
fn an_slh_dsa_shake_256s_account_registers_and_sends() {
    an_slh_dsa_set_executes::<slh_dsa::Shake256s>(24, 0x0014, (64, 29_792, GAS_SHAKE_256S));
}

/// SLH-DSA-SHAKE-256f (`0x0015`): 64-byte key, 49,856-byte signature, measured verify gas.
#[test]
fn an_slh_dsa_shake_256f_account_registers_and_sends() {
    an_slh_dsa_set_executes::<slh_dsa::Shake256f>(25, 0x0015, (64, 49_856, GAS_SHAKE_256F));
}

/// `hash_to_point` of Falcon (round 3): SHAKE256 over `salt || msg`, 16-bit big-endian chunks below
/// 5q kept mod q. Written here again, apart from the verifier under test.
fn falcon_point(salt: &[u8], msg: &[u8], n: usize) -> Vec<i64> {
    use sha3::digest::{ExtendableOutput, Update, XofReader};
    let mut x = sha3::Shake256::default();
    x.update(salt);
    x.update(msg);
    let mut r = x.finalize_xof();
    let mut c = Vec::new();
    while c.len() < n {
        let mut b = [0u8; 2];
        r.read(&mut b);
        let t = i64::from(u16::from_be_bytes(b));
        if t < 5 * 12_289 {
            c.push(t % 12_289);
        }
    }
    c
}

/// A Falcon-1024 key and padded signature over `msg` that satisfy the public verification equation,
/// made with no Falcon signer (none is in the tree): `s2 = 1`, a short `s1` of the test's choice and
/// the key `h = c - s1 mod q`, so `c - s2 * h = s1` and the norm is `|s1|^2 + 1` (about 3.5 million,
/// under the bound of 70,265,242). The key has no trapdoor; the transaction path only sees the equation.
fn falcon_1024_pair(msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let salt = [0x5a; 40];
    let c = falcon_point(&salt, msg, 1_024);
    let mut bits = Vec::new();
    for (i, ci) in c.iter().enumerate() {
        let s1 = i64::try_from(i * 37 % 201).unwrap() - 100;
        let h = (ci - s1).rem_euclid(12_289);
        bits.extend((0..14).rev().map(|b| (h >> b) & 1 == 1));
    }
    let mut pk = vec![0x0a];
    pk.extend(
        bits.chunks(8)
            .map(|ch| ch.iter().fold(0u8, |a, &b| (a << 1) | u8::from(b)) << (8 - ch.len())),
    );
    // s2 = 1, 0, 0, ...: each coefficient is a sign bit, its 7 low bits, a unary part (none below
    // 128) and a stop bit, so 1 is 0 0000001 1 and 0 is 0 0000000 1; then zero padding to 1,239 bytes
    let mut s2: Vec<bool> = Vec::new();
    for i in 0..1_024 {
        s2.extend([
            false,
            false,
            false,
            false,
            false,
            false,
            false,
            i == 0,
            true,
        ]);
    }
    let mut sig = vec![0x2a];
    sig.extend_from_slice(&salt);
    sig.extend(
        s2.chunks(8)
            .map(|ch| ch.iter().fold(0u8, |a, &b| (a << 1) | u8::from(b)) << (8 - ch.len())),
    );
    sig.resize(1_280, 0);
    (pk, sig)
}

/// A Falcon-1024 (`0x000a`) mode 1 transaction from a registered key: invalid before `pqTxBlock`;
/// from it the block executes with the documented gas (65 + 1,280 auth bytes, a 64,000 + 6 per word
/// verify, the registry words read) and one changed signature byte makes the block invalid. The key
/// is registered in the parent state, as a mode 0 leaves it, because the key is made from `M'`.
#[test]
fn a_falcon_1024_transaction_executes_from_pq_tx_block() {
    const FALCON_1024: u16 = 0x000a;
    let k = key(11);
    let mut t = unsigned(&k, 0, MODE_HYBRID, TO, 1_000_000);
    t.pq_alg = FALCON_1024;
    let (pk, sig) = falcon_1024_pair(&t.pq_message(k.from));
    assert_eq!((pk.len(), sig.len()), (1_793, 1_280));
    let mut a = ecdsa_part(&k, &t);
    a.extend_from_slice(&sig);
    t.auth = a.into();
    let mut w = world(&[&k]);
    registered_with(&mut w, &k, FALCON_1024, &pk);
    // entry word and 57 key words are read (the owner word is not): 58 at 2,100
    let words = registry_writes(k.from, FALCON_1024, &pk).len() - 1;
    assert_eq!(words, 58);
    let verify = 64_000 + 6 * u64::try_from(t.pq_message(k.from).len().div_ceil(32)).unwrap();
    let gas = 21_000 + byte_gas(&spec(), 68) * (65 + 1_280) + verify + 2_100 * 58;
    assert!(is_type(
        &run(&w, vec![t.encode().into()], P - 1),
        PQ_TX_TYPE
    ));
    let out = run_both(&w, vec![t.encode().into()], P);
    let r = &out.receipts[0];
    assert_eq!((r.tx_type, r.success, r.gas_used), (PQ_TX_TYPE, true, gas));
    for at in [70, 1_000] {
        let mut bad = t.clone();
        let mut a = bad.auth.to_vec();
        a[at] ^= 1;
        bad.auth = a.into();
        assert!(run(&w, vec![bad.encode().into()], P).is_err(), "byte {at}");
    }
    // the same key and Falcon signature under another message (a new value, the classical part
    // signed again) do not verify
    let mut other = t.clone();
    other.value = U256::from(6);
    let mut a = ecdsa_part(&k, &other);
    a.extend_from_slice(&sig);
    other.auth = a.into();
    assert!(run(&w, vec![other.encode().into()], P).is_err());
}

/// A registered account: mode 1 executes against the registered key and a classical transaction
/// is refused. F4: its classical block-signing transaction to 0x89 (no gas, a nonce bump) is
/// refused too unless the account is a candidate in the 0x88 contract, so a forged secp256k1 key
/// cannot burn a hybrid account's nonces with free sign transactions.
#[test]
fn a_registered_account_sends_mode_1_and_its_sign_transactions_only_as_a_candidate() {
    let k = key(2);
    let mut w = world(&[&k]);
    registered(&mut w, &k);
    let out = run(&w, vec![pq(&k, 0, MODE_HYBRID, TO, 500_000)], P).unwrap();
    let r = &out.receipts[0];
    assert_eq!(
        (r.tx_type, r.success, r.gas_used),
        (PQ_TX_TYPE, true, mode1_gas(&k, 0))
    );
    assert!(is_type(&run(&w, vec![legacy(&k, 0, TO, 21_000)], P), 0));
    let sign = legacy(&k, 0, xone_evm::route::BLOCK_SIGNERS, 21_000);
    assert!(is_type(&run(&w, vec![sign.clone()], P), 0));
    // `validatorsState[k].owner` at 0x88, slot keccak256(pad32(k) || pad32(1)): a candidate
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(k.from.as_slice());
    b[63] = 1;
    let v88 = Address::from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
    ]);
    w.slots.insert((v88, keccak256(b)), U256::from(0xee));
    let out = run(&w, vec![sign], P).unwrap();
    assert!(out.receipts[0].success);
    assert_eq!(out.receipts[0].gas_used, 0);
    assert_eq!(out.diff.accounts[&k.from].as_ref().unwrap().nonce, 1);
    // a candidate's other classical transactions stay refused
    assert!(is_type(&run(&w, vec![legacy(&k, 0, TO, 21_000)], P), 0));
    // its hybrid sign transaction: `a_candidate_signs_with_a_hybrid_0x89_transaction`
    // a mode 1 signed with another ML-DSA-65 key: the block is invalid
    let other = key(3);
    let mut forged = unsigned(&k, 0, MODE_HYBRID, TO, 500_000);
    forged.auth = auth(&k.ec, &forged, &other.sk, &literal_m(&forged, Some(k.from)));
    assert!(matches!(
        run(&w, vec![forged.encode().into()], P),
        Err(ExecError::Execution { index: 0, .. })
    ));
}

/// `validatorsState[a].owner` at 0x88, slot keccak256(pad32(a) || pad32(1)): `a` is a candidate.
fn candidate(w: &mut World, a: Address) {
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(a.as_slice());
    b[63] = 1;
    w.slots.insert(
        (Address::with_last_byte(0x88), keccak256(b)),
        U256::from(0xee),
    );
}

/// 68 bytes of `sign(uint256,bytes32)`: block 1 and the hash `0x11..11`.
fn sign_data() -> Bytes {
    let mut d = vec![0xe3, 0x41, 0xea, 0xa4];
    d.extend([0u8; 31]);
    d.push(1);
    d.extend([0x11; 32]);
    d.into()
}

/// A type 0x50 sign transaction from `k` in `mode`, both parts signed by `k`.
fn pq_sign(k: &Key, nonce: u64, mode: u8) -> Bytes {
    let mut t = unsigned(k, nonce, mode, xone_evm::route::BLOCK_SIGNERS, 500_000);
    t.data = sign_data();
    sign(k, t).encode().into()
}

/// The owner's 10 Dec 2026 decision: a masternode that registered signs blocks with a mode 1
/// `0x50` to 0x89. The rule this client builds: the classical sign effect (no EVM, no gas, no fee,
/// the value not moved, the nonce up by one, one log of 0x89) and a type 0x50 receipt, after both
/// signatures verify against the registered key; the reward count sees it as it sees a classical
/// sign transaction. Mode 0 to 0x89, a forged PQ part, an unregistered or non-candidate sender
/// and a wrong nonce make the block invalid. A masternode's own registration (mode 0) is taken.
#[test]
fn a_candidate_signs_with_a_hybrid_0x89_transaction() {
    let k = key(20);
    let mut w = world(&[&k]);
    candidate(&mut w, k.from);
    // mode 0 from a masternode is not refused; to 0x89 it is (no registry write on that route)
    let out = run(&w, vec![pq(&k, 0, MODE_REGISTER, TO, 2_000_000)], P).unwrap();
    assert!(out.receipts[0].success);
    assert!(matches!(
        run(&w, vec![pq_sign(&k, 0, MODE_REGISTER)], P),
        Err(ExecError::Execution { index: 0, reason }) if reason.contains("only mode 1")
    ));
    // a candidate that has not registered has no mode 1
    assert!(matches!(
        run(&w, vec![pq_sign(&k, 0, MODE_HYBRID)], P),
        Err(ExecError::Execution { index: 0, .. })
    ));
    registered(&mut w, &k);
    let hybrid = run(&w, vec![pq_sign(&k, 0, MODE_HYBRID)], P).unwrap();
    let r = &hybrid.receipts[0];
    assert_eq!((r.tx_type, r.success, r.gas_used), (PQ_TX_TYPE, true, 0));
    assert_eq!(r.logs.len(), 1);
    assert_eq!(r.logs[0].address, xone_evm::route::BLOCK_SIGNERS);
    assert!(r.logs[0].data.topics().is_empty() && r.logs[0].data.data.is_empty());
    assert_eq!(hybrid.gas_used, 0);
    let acct = hybrid.diff.accounts[&k.from].as_ref().unwrap();
    assert_eq!(acct.nonce, 1);
    assert_eq!(acct.balance, WideBalance::from(U256::from(10u128.pow(24))));
    assert!(!hybrid
        .diff
        .storage
        .keys()
        .any(|(a, _)| *a == PQ_REGISTRY_ADDRESS));
    // counted as the candidate's classical sign transaction of the same block hash is
    let classical = legacy_with(&k, 0, xone_evm::route::BLOCK_SIGNERS, &sign_data());
    let classical = run(&w, vec![classical], P).unwrap();
    assert_eq!(hybrid.signs, classical.signs);
    assert_eq!(hybrid.signs.len(), 1);
    assert_eq!(hybrid.signs[0].sender, k.from);
    assert_eq!(hybrid.signs[0].signed, B256::repeat_byte(0x11));
    // the next nonce only
    assert!(matches!(
        run(&w, vec![pq_sign(&k, 1, MODE_HYBRID)], P),
        Err(ExecError::Special { index: 0, .. })
    ));
    // a forged PQ part (another ML-DSA-65 key) fails closed
    let mut forged = unsigned(&k, 0, MODE_HYBRID, xone_evm::route::BLOCK_SIGNERS, 500_000);
    forged.data = sign_data();
    forged.auth = auth(
        &k.ec,
        &forged,
        &key(21).sk,
        &literal_m(&forged, Some(k.from)),
    );
    assert!(matches!(
        run(&w, vec![forged.encode().into()], P),
        Err(ExecError::Execution { index: 0, .. })
    ));
    // a registered account that is no 0x88 candidate has no sign route
    let o = key(22);
    let mut n = world(&[&o]);
    registered(&mut n, &o);
    assert!(is_type(
        &run(&n, vec![pq_sign(&o, 0, MODE_HYBRID)], P),
        PQ_TX_TYPE
    ));
}

/// Within one block: a registration does not refuse the sender's classical transaction later in
/// the same block (the rule starts from the next block); a second account registering the same key
/// sees the first registration and makes the block invalid; mode 1 right after mode 0 verifies.
#[test]
fn registry_reads_see_earlier_transactions_of_the_block() {
    let (a, b) = (key(4), key(5));
    let w = world(&[&a, &b]);
    let out = run(
        &w,
        vec![
            pq(&a, 0, MODE_REGISTER, TO, 2_000_000),
            legacy(&a, 1, TO, 21_000),
            pq(&a, 2, MODE_HYBRID, TO, 500_000),
        ],
        P,
    )
    .unwrap();
    assert!(out.receipts.iter().all(|r| r.success));
    assert_eq!(out.receipts[2].gas_used, mode1_gas(&a, 2));
    // `b` signs a registration of `a`'s key with its own secp256k1 key and `a`'s ML-DSA secret key
    let mut t = unsigned(&b, 0, MODE_REGISTER, TO, 2_000_000);
    t.pq_public_key = a.pk.clone().into();
    t.auth = auth(&b.ec, &t, &a.sk, &literal_m(&t, Some(b.from)));
    let r = run(
        &w,
        vec![pq(&a, 0, MODE_REGISTER, TO, 2_000_000), t.encode().into()],
        P,
    );
    assert!(
        matches!(r, Err(ExecError::Execution { index: 1, .. })),
        "{r:?}"
    );
    // alone, `b`'s registration of that key is valid
    assert!(run(&w, vec![t.encode().into()], P).is_ok());
}

/// F1: bob copies alice's ML-DSA-65 signature out of her pending registration, signs the
/// secp256k1 part himself and sends it from his account at the same nonce. The copy is invalid
/// whichever bytes alice signed, bound to her address or not, and her own registration then goes
/// through with the owner word naming her. Before the sender was bound, the unbound copy was
/// valid and took her key.
#[test]
fn a_copied_pq_signature_does_not_register_the_key_for_another_sender() {
    let (alice, bob) = (key(20), key(21));
    let w = world(&[&alice, &bob]);
    let t = unsigned(&alice, 0, MODE_REGISTER, TO, 2_000_000);
    for bound in [true, false] {
        let alice_m = literal_m(&t, bound.then_some(alice.from));
        let mut copy = t.clone();
        copy.auth = auth(&bob.ec, &t, &alice.sk, &alice_m);
        assert_eq!(copy.sender().unwrap(), bob.from);
        let r = run(&w, vec![copy.encode().into()], P);
        assert!(
            matches!(r, Err(ExecError::Execution { index: 0, .. })),
            "bob registered alice's key (alice signed the sender: {bound}): {:?}",
            r.map(|o| o.gas_used)
        );
    }
    let out = run(&w, vec![pq(&alice, 0, MODE_REGISTER, TO, 2_000_000)], P).unwrap();
    assert!(out.receipts[0].success);
    // the owner word of alice's key at 0x5050: keccak256(keccak256(key) || 2)
    let registry = Address::from_slice(&[
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x50,
    ]);
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(keccak256(&alice.pk).as_slice());
    b[63] = 2;
    assert_eq!(
        out.diff.storage[&(registry, keccak256(b))],
        U256::from_be_slice(alice.from.as_slice())
    );
}

/// A registration whose call reverts still registers (the registration is the authentication,
/// not the call), and pays the same intrinsic gas.
#[test]
fn a_reverted_registration_still_registers() {
    let k = key(6);
    let mut w = world(&[&k]);
    let revert = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xfd]);
    let h = keccak256(&revert);
    w.codes.insert(h, revert);
    w.accounts.insert(
        TO,
        Account {
            code_hash: h,
            ..Account::default()
        },
    );
    let out = run(&w, vec![pq(&k, 0, MODE_REGISTER, TO, 2_000_000)], P).unwrap();
    assert!(!out.receipts[0].success);
    assert!(out.receipts[0].gas_used > mode0_gas(&k));
    assert!(!out.diff.storage[&(PQ_REGISTRY_ADDRESS, entry_slot(k.from))].is_zero());
}

/// Decision 3c in the block: a registration from an EIP-7702-delegated sender is invalid.
#[test]
fn a_delegated_sender_cannot_register() {
    let k = key(7);
    let mut w = world(&[&k]);
    let mut code = vec![0xef, 0x01, 0x00];
    code.extend_from_slice(TO.as_slice());
    let h = keccak256(&code);
    w.codes.insert(h, code.into());
    w.accounts.get_mut(&k.from).unwrap().code_hash = h;
    let r = run(&w, vec![pq(&k, 0, MODE_REGISTER, TO, 2_000_000)], P);
    assert!(
        matches!(r, Err(ExecError::Execution { index: 0, .. })),
        "{r:?}"
    );
}

/// revm and evm2 give the same block: the 0x50 runs on revm under both (a named fallback, no
/// divergence), the classical transfer next to it on the selected engine.
#[test]
fn a_pq_block_is_the_same_on_revm_and_evm2() {
    let (a, c) = (key(8), key(9));
    let w = world(&[&a, &c]);
    // a legacy transfer is 21,000 before Amsterdam and 15,000 from it (EIP-2780)
    let txs = vec![
        legacy(&c, 0, TO, 30_000),
        pq(&a, 0, MODE_REGISTER, TO, 10_000_000),
        pq(&a, 1, MODE_HYBRID, TO, 500_000),
        legacy(&c, 1, TO, 30_000),
    ];
    for spec in [spec(), amsterdam()] {
        let _engine = EngineLock::take();
        let on_revm = run_on(&spec, &w, txs.clone(), P).unwrap();
        if cfg!(feature = "evm2-backend") {
            let before = xone_executor::evm2_counts();
            xone_executor::set_exec_backend(xone_evm::api::Engine::Evm2).unwrap();
            let on_evm2 = run_on(&spec, &w, txs.clone(), P);
            xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
            let on_evm2 = on_evm2.unwrap();
            let after = xone_executor::evm2_counts();
            assert_eq!(on_evm2.state_root, on_revm.state_root);
            assert_eq!(on_evm2.receipt_root, on_revm.receipt_root);
            assert_eq!(on_evm2.gas_used, on_revm.gas_used);
            assert_eq!(on_evm2.gas_dims, on_revm.gas_dims);
            assert_eq!(on_evm2.diff, on_revm.diff);
            assert_eq!(on_evm2.receipt_encodings, on_revm.receipt_encodings);
            let why = "a PQ transaction (type 0x50)";
            let n = |c: &xone_executor::Evm2Counts| c.revm.get(why).copied().unwrap_or(0);
            assert!(n(&after) >= n(&before) + 2, "{after}");
            assert!(after.evm2 > before.evm2, "{after}");
            assert_eq!(after.diverged.len(), before.diverged.len(), "{after}");
        }
        assert!(on_revm.receipts.iter().all(|r| r.success));
        // from Amsterdam the 63 new registry words are in the block's state dimension
        if spec.amsterdam == ForkBlock::At(0) {
            let (_, state) = on_revm.gas_dims.unwrap();
            assert!(state >= 63 * 97_920, "{state}");
        }
    }
}

/// The prices as numbers, so a price changed in the code cannot move the expectation with it: a
/// bare transfer costs 1,791,858 (mode 0) and 396,650 (mode 1) gas at 68 gas per byte, and
/// 1,514,906 and 221,202 at 16 (from Prague). Everything else in the sum is the 21,000 base, the
/// auth and key bytes, the verify price over `M'` with the 20-byte sender (16,390 in mode 0 and
/// 16,018 in mode 1) and 22,100 per registry word written or 2,100 per word read.
#[test]
fn a_bare_transfer_costs_the_documented_gas_in_both_modes() {
    let k = key(10);
    for (spec, byte, mode0, mode1) in [
        (spec(), 68, 1_791_858, 396_650),
        (prague(), 16, 1_514_906, 221_202),
    ] {
        byte_gas(&spec, byte);
        let w0 = world(&[&k]);
        let out = run_on(&spec, &w0, vec![pq(&k, 0, MODE_REGISTER, TO, 2_000_000)], P).unwrap();
        assert_eq!(
            out.receipts[0].gas_used, mode0,
            "mode 0 at {byte} gas per byte"
        );
        assert_eq!(out.gas_used, mode0);

        let mut w1 = world(&[&k]);
        registered(&mut w1, &k);
        let out = run_on(&spec, &w1, vec![pq(&k, 0, MODE_HYBRID, TO, 500_000)], P).unwrap();
        assert_eq!(
            out.receipts[0].gas_used, mode1,
            "mode 1 at {byte} gas per byte"
        );
        assert_eq!(out.gas_used, mode1);
    }
}

/// A registry word that already holds a value costs 5,000 to write, not 22,100: two key words
/// left in the registry make a registration 2 * 17,100 cheaper.
#[test]
fn a_registry_word_already_set_is_priced_as_a_reset() {
    let k = key(11);
    let mut w = world(&[&k]);
    for i in [0, 7] {
        w.slots.insert(
            (PQ_REGISTRY_ADDRESS, key_slot(k.from, i)),
            U256::from(0xdead_u64),
        );
    }
    let out = run(&w, vec![pq(&k, 0, MODE_REGISTER, TO, 2_000_000)], P).unwrap();
    assert_eq!(out.receipts[0].gas_used, 1_791_858 - 2 * (22_100 - 5_000));
    assert_eq!(out.receipts[0].gas_used, 1_757_658);
    // the words are overwritten with the key
    let want = registry_writes(k.from, ML_DSA_65, &k.pk);
    for (s, v) in want {
        assert_eq!(out.diff.storage[&(PQ_REGISTRY_ADDRESS, s)], v);
    }
}

/// From Prague the EIP-7623 floor (21,000 + 40 per non-zero data byte) can exceed the intrinsic
/// gas (16 per byte) of a call that executes nothing, and the signature and registry gas is part
/// of the floor too: with 100 data bytes the transaction is charged the floor, 21,000 + 4,000 + its
/// 16 * 3,374 auth bytes + verify + 62 registry reads, not the lower sum of intrinsic gas.
#[test]
fn the_calldata_floor_includes_the_pq_gas() {
    let k = key(12);
    let spec = prague();
    let mut w = world(&[&k]);
    registered(&mut w, &k);
    let mut t = unsigned(&k, 0, MODE_HYBRID, TO, 500_000);
    t.data = vec![0xaa; 100].into();
    let t = sign(&k, t);
    let pq_gas = 16 * 3_374 + verify_gas(&t, k.from) + 62 * 2_100;
    let intrinsic = 21_000 + 16 * 100 + pq_gas;
    let floor = 21_000 + 40 * 100 + pq_gas;
    assert!(floor > intrinsic);
    let out = run_on(&spec, &w, vec![t.encode().into()], P).unwrap();
    assert!(out.receipts[0].success);
    assert_eq!(out.receipts[0].gas_used, floor);
    // and a gas limit between the two is refused: the floor must fit in it
    let mut t = unsigned(&k, 0, MODE_HYBRID, TO, intrinsic + 1_000);
    t.data = vec![0xaa; 100].into();
    let r = run_on(&spec, &w, vec![sign(&k, t).encode().into()], P);
    assert!(r.is_err(), "{:?}", r.map(|o| o.gas_used));
}

/// Decision 3c in the block, where nothing else stops it: from Prague an EIP-7702-delegated
/// account may send transactions, but not register a PQ key (mode 0), and mode 1 stays open to it.
#[test]
fn a_delegated_sender_cannot_register_from_prague() {
    let k = key(13);
    let spec = prague();
    let mut w = world(&[&k]);
    let mut code = vec![0xef, 0x01, 0x00];
    code.extend_from_slice(TO.as_slice());
    let h = keccak256(&code);
    w.codes.insert(h, code.into());
    w.accounts.get_mut(&k.from).unwrap().code_hash = h;
    let r = run_on(&spec, &w, vec![pq(&k, 0, MODE_REGISTER, TO, 2_000_000)], P);
    assert!(
        matches!(&r, Err(ExecError::Execution { index: 0, reason }) if reason.contains("EIP-7702 delegation")),
        "{:?}",
        r.map(|o| o.gas_used)
    );
    // a delegated account that is already registered still sends mode 1
    registered(&mut w, &k);
    let out = run_on(&spec, &w, vec![pq(&k, 0, MODE_HYBRID, TO, 500_000)], P).unwrap();
    assert!(out.receipts[0].success);
}

/// `--exec.parallel` gives a block with a `0x50` the serial result: the speculative path checks
/// no PQ part, charges no PQ gas and writes no registry, so such a block must not take it.
/// The switch is process-wide; the other tests here have no parallel view, so none can take
/// the speculative path while it is on.
#[test]
fn a_block_with_a_pq_tx_gives_the_same_result_under_parallel_execution() {
    let (a, c) = (key(14), key(15));
    let mut w = world(&[&a, &c]);
    w.parallel_view = true;
    // distinct senders and recipients, so the block is eligible for speculation otherwise
    let txs = vec![
        pq(&a, 0, MODE_REGISTER, TO, 2_000_000),
        legacy(&c, 0, Address::with_last_byte(0x98), 21_000),
    ];
    xone_executor::set_parallel_execution(false);
    let serial = run(&w, txs.clone(), P).unwrap();
    let before = xone_executor::speculative_parallel_blocks();
    xone_executor::set_parallel_execution(true);
    let on = run(&w, txs.clone(), P);
    xone_executor::set_parallel_execution(false);
    let after = xone_executor::speculative_parallel_blocks();
    let on = on.unwrap();
    assert_eq!(on.receipts[0].gas_used, 1_791_858);
    assert_eq!(on.gas_used, serial.gas_used);
    assert_eq!(on.diff, serial.diff);
    assert_eq!(on.receipt_encodings, serial.receipt_encodings);
    assert!(on
        .diff
        .storage
        .contains_key(&(PQ_REGISTRY_ADDRESS, entry_slot(a.from))));
    assert_eq!(after, before, "the block ran serially");
    // the same block without the 0x50 does take the speculative path (the switch works here)
    let plain = vec![
        legacy(&a, 0, TO, 21_000),
        legacy(&c, 0, Address::with_last_byte(0x98), 21_000),
    ];
    xone_executor::set_parallel_execution(true);
    let before = xone_executor::speculative_parallel_blocks();
    let r = run(&w, plain, P);
    let after = xone_executor::speculative_parallel_blocks();
    xone_executor::set_parallel_execution(false);
    r.unwrap();
    assert_eq!(after, before + 1, "a classical block speculates");
}

/// `eth_estimateGas` and `eth_call` of a call message priced as a `0x50` (`CallMsg::pq`, from the
/// call object's `mode` and `pqAlg`): the exact search finds the gas the block charges the same
/// bare transfer in both modes, at both calldata prices and from Amsterdam (where the registry
/// words are state gas), and a block charges a signed `0x50` with that limit the same; a message
/// one gas short is refused as too low (from Amsterdam, out of gas creating `TO`); a plain
/// message is charged as a transfer; before the row the message is refused.
#[test]
fn a_call_message_as_a_0x50_is_charged_what_the_block_charges() {
    use std::sync::atomic::AtomicBool;
    use xone_executor::call::{call, estimate_gas_exact, CallError, CallMsg, CallStatus, PqCall};
    let k = key(10);
    let never = AtomicBool::new(false);
    // from Amsterdam creating `TO` adds 183,600 state gas to each message
    for (spec, mode0, mode1, plain) in [
        (spec(), 1_791_858, 396_650, 21_000),
        (prague(), 1_514_906, 221_202, 21_000),
        (amsterdam(), 7_237_466, 404_802, 204_600),
    ] {
        let at = |number: u64| Header {
            number,
            gas_limit: 30_000_000,
            timestamp: number,
            base_fee: xone_evm::basefee::base_fee_for_block(&spec, number).map(U256::from),
            ..Header::default()
        };
        let msg = |mode: Option<u8>, gas: u64| CallMsg {
            from: k.from,
            to: Some(TO),
            gas,
            max_fee: Some(U256::from(FEE)),
            max_priority_fee: Some(U256::from(1)),
            value: U256::from(5),
            pq: mode.map(|mode| PqCall {
                mode,
                pq_alg: ML_DSA_65,
            }),
            ..CallMsg::default()
        };
        let w0 = world(&[&k]);
        let mut w1 = world(&[&k]);
        registered(&mut w1, &k);
        for (w, mode, want) in [(&w0, MODE_REGISTER, mode0), (&w1, MODE_HYBRID, mode1)] {
            let got = estimate_gas_exact(&spec, w, &at(P), w, &msg(Some(mode), 0), 0, &never);
            assert_eq!(got.unwrap(), want, "mode {mode}");
            assert_eq!(
                call(&spec, w, &at(P), w, &msg(Some(mode), want))
                    .unwrap()
                    .gas_used,
                want
            );
            // one gas short: below the intrinsic gas, or (from Amsterdam, where creating `TO` is
            // state gas drawn while executing) out of gas
            let short = call(&spec, w, &at(P), w, &msg(Some(mode), want - 1));
            assert!(
                matches!(&short, Err(CallError::GasTooLow(_)))
                    || matches!(&short, Ok(r) if r.status == CallStatus::Halt("out of gas".into())),
                "mode {mode}: {short:?}"
            );
            // the block charges a signed `0x50` with the estimate as its gas limit the same
            let out = run_on(&spec, w, vec![pq(&k, 0, mode, TO, want)], P).unwrap();
            assert_eq!(out.receipts[0].gas_used, want, "mode {mode} in a block");
        }
        let got = estimate_gas_exact(&spec, &w1, &at(P), &w1, &msg(None, 0), 0, &never);
        assert_eq!(got.unwrap(), plain);
        let early = call(&spec, &w1, &at(P - 1), &w1, &msg(Some(MODE_HYBRID), mode1));
        assert!(
            matches!(&early, Err(CallError::Invalid(e)) if e.contains("type 0x50 is not active")),
            "{early:?}"
        );
    }
}

/// `w` with [`TO`] already funded, so no transaction here creates it and the state dimension of a
/// registration is the registry's alone.
fn with_to(mut w: World) -> World {
    w.accounts.insert(
        TO,
        Account {
            balance: WideBalance::from(U256::from(1)),
            ..Account::default()
        },
    );
    w
}

/// As numbers. From Amsterdam each new registry word is priced as a contract storage word
/// on the same block: 12,100 regular (EIP-8038) plus 97,920 state gas (EIP-8037), in place of the
/// flat 22,100. A registration is 1,514,906 - 63 * 10,000 = 884,906 regular and
/// 63 * 97,920 = 6,168,960 state, 7,053,866 in the receipt; the block's gas used is the larger
/// dimension. Mode 1 reads only, so it costs the same 221,202 on both sides of the fork.
#[test]
fn from_amsterdam_registry_words_pay_regular_and_state_gas() {
    let k = key(30);
    let w = with_to(world(&[&k]));
    for (spec, mode0, dims) in [
        (prague(), 1_514_906, None),
        (amsterdam(), 7_053_866, Some((884_906, 6_168_960))),
    ] {
        let out = run_on(&spec, &w, vec![pq(&k, 0, MODE_REGISTER, TO, 10_000_000)], P).unwrap();
        assert!(out.receipts[0].success);
        assert_eq!(out.receipts[0].gas_used, mode0);
        assert_eq!(out.gas_dims, dims);
        assert_eq!(out.gas_used, dims.map_or(mode0, |(r, s)| r.max(s)));
        let mut w1 = with_to(world(&[&k]));
        registered(&mut w1, &k);
        let out = run_on(&spec, &w1, vec![pq(&k, 0, MODE_HYBRID, TO, 500_000)], P).unwrap();
        assert_eq!(out.receipts[0].gas_used, 221_202);
        assert_eq!(out.gas_dims, dims.map(|_| (221_202, 0)));
    }
}

/// From Amsterdam the gas limit must cover the state gas too: 7,053,866 executes, one less is
/// an invalid block (not a failed transaction), and so is the 2,000,000 that covers a
/// registration before the fork, or a limit that covers only the old flat 1,514,906.
#[test]
fn from_amsterdam_a_registration_short_of_its_state_gas_is_invalid() {
    let k = key(31);
    let w = with_to(world(&[&k]));
    let reg = |gas| vec![pq(&k, 0, MODE_REGISTER, TO, gas)];
    assert!(run_on(&prague(), &w, reg(2_000_000), P).is_ok());
    let out = run_on(&amsterdam(), &w, reg(7_053_866), P).unwrap();
    assert_eq!(out.receipts[0].gas_used, 7_053_866);
    for gas in [7_053_865, 2_000_000, 1_514_906] {
        let r = run_on(&amsterdam(), &w, reg(gas), P);
        assert!(
            matches!(&r, Err(ExecError::Execution { index: 0, .. })),
            "{gas}: {:?}",
            r.map(|o| o.gas_used)
        );
    }
}

/// From Amsterdam a word that already holds a value is a reset: 12,100 regular like a set, and no
/// state gas. Two such words take 2 * 97,920 off the state dimension and nothing off the regular.
#[test]
fn from_amsterdam_a_registry_word_already_set_pays_no_state_gas() {
    let k = key(32);
    let mut w = with_to(world(&[&k]));
    for i in [0, 7] {
        w.slots.insert(
            (PQ_REGISTRY_ADDRESS, key_slot(k.from, i)),
            U256::from(0xdead_u64),
        );
    }
    let out = run_on(
        &amsterdam(),
        &w,
        vec![pq(&k, 0, MODE_REGISTER, TO, 10_000_000)],
        P,
    )
    .unwrap();
    assert_eq!(out.receipts[0].gas_used, 7_053_866 - 2 * 97_920);
    assert_eq!(out.gas_dims, Some((884_906, 5_973_120)));
}

/// `pqFixedVerifyBlock` of [`fixed_spec`]: three blocks after `pqTxBlock`.
const F: u64 = P + 3;

/// The devnet spec with the measured verify price from block [`F`].
fn fixed_spec() -> ChainSpec {
    let mut s = spec();
    s.pq_fixed_verify_block = ForkBlock::At(F);
    s
}

/// A signed mode 0 registration of the scheme `alg` (key `pk`) by `k` with gas limit `gas`.
fn registration(
    k: &Key,
    (alg, pk): (u16, &[u8]),
    gas: u64,
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> PqTx {
    let mut t = unsigned(k, 0, MODE_REGISTER, TO, gas);
    t.pq_alg = alg;
    t.pq_public_key = pk.to_vec().into();
    let mut a = ecdsa_part(k, &t);
    a.extend_from_slice(&sign(&t.pq_message(k.from)));
    t.auth = a.into();
    t
}

/// The gas a registration takes with verify base gas `base`: 21,000, the auth and key bytes at 68, the
/// verify (`base` + 6 per word of `M'`) and the registry words written at 22,100.
fn registration_gas(t: &PqTx, k: &Key, (alg, pk): (u16, &[u8]), base: u64) -> u64 {
    let words = u64::try_from(registry_writes(k.from, alg, pk).len()).unwrap();
    let verify = base + 6 * u64::try_from(t.pq_message(k.from).len().div_ceil(32)).unwrap();
    21_000
        + byte_gas(&spec(), 68) * u64::try_from(t.auth.len() + pk.len()).unwrap()
        + verify
        + 22_100 * words
}

/// The gas of a registration of `alg` at the block `n` of `s`, or the block's refusal.
fn registration_gas_used(
    s: &ChainSpec,
    k: &Key,
    key: (u16, &[u8]),
    (n, limit): (u64, u64),
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Result<u64, ExecError> {
    let t = registration(k, key, limit, sign);
    run_on(s, &world(&[k]), vec![t.encode().into()], n).map(|o| o.receipts[0].gas_used)
}

/// The verify base gas of `alg` is `old` before the row `pqFixedVerifyBlock` and `new` from it: the
/// intrinsic gas of a registration is the old figure at [`P`] and [`F`] - 1, the new one at [`F`], [`F`] + 1
/// and later; a limit of exactly the old figure executes before [`F`] and is invalid from it. Without the
/// row, every block charges the old figure (the numbers of a chain made before the row existed).
fn the_verify_price_moves_at_the_fixed_verify_block(
    k: &Key,
    key: (u16, &[u8]),
    (old, new): (u64, u64),
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) {
    let t = registration(k, key, 6_000_000, sign);
    let (g_old, g_new) = (
        registration_gas(&t, k, key, old),
        registration_gas(&t, k, key, new),
    );
    assert_eq!(g_new - g_old, new - old);
    let used = |s: &ChainSpec, n, limit| registration_gas_used(s, k, key, (n, limit), sign);
    for (n, want) in [
        (P, g_old),
        (F - 2, g_old),
        (F - 1, g_old),
        (F, g_new),
        (F + 1, g_new),
        (F + 500, g_new),
    ] {
        assert_eq!(
            used(&fixed_spec(), n, 6_000_000).unwrap(),
            want,
            "block {n}"
        );
    }
    for n in [P, F - 1, F, F + 1, F + 500] {
        assert_eq!(
            used(&spec(), n, 6_000_000).unwrap(),
            g_old,
            "no row, block {n}"
        );
    }
    assert_eq!(used(&fixed_spec(), F - 1, g_old).unwrap(), g_old);
    assert!(
        used(&fixed_spec(), F, g_old).is_err(),
        "old limit at the row"
    );
    assert!(used(&fixed_spec(), F, g_new - 1).is_err());
    assert_eq!(used(&fixed_spec(), F, g_new).unwrap(), g_new);
    assert_eq!(used(&fixed_spec(), F + 1, g_new).unwrap(), g_new);
}

#[test]
fn the_verify_price_of_ml_dsa_87_and_44_moves_at_the_fixed_verify_block() {
    let k = key(7);
    let (pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&[7; 32]);
    let pk = pk.into_bytes().to_vec();
    the_verify_price_moves_at_the_fixed_verify_block(&k, (0x0003, &pk), (24_000, 30_000), &|m| {
        sk.try_sign_with_seed(&[9; 32], m, &[]).unwrap().to_vec()
    });
    let (pk, sk) = fips204::ml_dsa_44::KG::keygen_from_seed(&[8; 32]);
    let pk = pk.into_bytes().to_vec();
    the_verify_price_moves_at_the_fixed_verify_block(&k, (0x0008, &pk), (12_000, 13_000), &|m| {
        sk.try_sign_with_seed(&[9; 32], m, &[]).unwrap().to_vec()
    });
}

/// A chain with `pqTxBlock` and no `pqFixedVerifyBlock` (devnets 5056 and 5059 at the time of the row)
/// charges ML-DSA-87 24,000 and ML-DSA-44 12,000, the numbers before the measured ones, at any height.
#[test]
fn a_chain_with_pq_tx_block_and_no_fixed_verify_row_keeps_the_placeholder_prices() {
    let k = key(7);
    let (pk87, sk87) = fips204::ml_dsa_87::KG::keygen_from_seed(&[7; 32]);
    let pk87 = pk87.into_bytes().to_vec();
    let (pk44, sk44) = fips204::ml_dsa_44::KG::keygen_from_seed(&[8; 32]);
    let pk44 = pk44.into_bytes().to_vec();
    let s87: &dyn Fn(&[u8]) -> Vec<u8> =
        &|m| sk87.try_sign_with_seed(&[9; 32], m, &[]).unwrap().to_vec();
    let s44: &dyn Fn(&[u8]) -> Vec<u8> =
        &|m| sk44.try_sign_with_seed(&[9; 32], m, &[]).unwrap().to_vec();
    // the gas of a registration, written out: 21,000 + 68 per auth and key byte + the verify + 22,100
    // per registry word; 87: 65 + 4,627 + 2,592 bytes, 83 words; 44: 65 + 2,420 + 1,312 bytes, 43 words
    for (key, sign, bytes, words, base) in [
        ((0x0003, &pk87), s87, 7_284u64, 83u64, 24_000u64),
        ((0x0008, &pk44), s44, 3_797, 43, 12_000),
    ] {
        let t = registration(&k, (key.0, key.1), 6_000_000, sign);
        let verify = base + 6 * u64::try_from(t.pq_message(k.from).len().div_ceil(32)).unwrap();
        let want = 21_000 + 68 * bytes + verify + 22_100 * words;
        assert_eq!(
            u64::try_from(registry_writes(k.from, key.0, key.1).len()).unwrap(),
            words
        );
        for n in [P, P + 1, F, F + 1, F + 500] {
            let got = registration_gas_used(&spec(), &k, (key.0, key.1), (n, 6_000_000), sign);
            assert_eq!(got.unwrap(), want, "{:#06x} at {n}", key.0);
        }
    }
}

/// ML-DSA-65 is not moved by the row: the same gas at [`F`] - 1, [`F`] and [`F`] + 1.
#[test]
fn ml_dsa_65_costs_the_same_at_the_fixed_verify_block() {
    let k = key(1);
    let gas = mode0_gas(&k);
    let w = world(&[&k]);
    for n in [F - 1, F, F + 1] {
        let tx = pq(&k, 0, MODE_REGISTER, TO, 2_000_000);
        let out = run_on(&fixed_spec(), &w, vec![tx], n).unwrap();
        assert_eq!(out.receipts[0].gas_used, gas, "block {n}");
    }
}

/// the least gas a mode 0 registration with 4,096 non-zero calldata bytes needs in
/// an Amsterdam block (EIP-8037: registry words are intrinsic state gas, the EIP-7623 floor binds
/// the regular part only). The pool asks for the same (`pq_tx_pool.rs`
/// `MODE0_CALLDATA_GAS_AMSTERDAM`).
#[test]
fn mode0_with_calldata_least_gas_in_an_amsterdam_block() {
    const LEAST: u64 = 7_120_170;
    let k = key(11);
    let mut w = world(&[&k]);
    w.accounts.insert(
        TO,
        Account {
            balance: WideBalance::from(U256::from(1u64)),
            ..Account::default()
        },
    );
    let sp = amsterdam();
    let mk = |gas: u64| -> Bytes {
        let mut t = unsigned(&k, 0, MODE_REGISTER, TO, gas);
        t.data = Bytes::from(vec![0xffu8; 4096]);
        sign(&k, t).encode().into()
    };
    let at = run_on(&sp, &w, vec![mk(LEAST)], P).unwrap();
    assert!(at.receipts[0].success);
    assert!(run_on(&sp, &w, vec![mk(LEAST - 1)], P).is_err());
}

#[test]
fn a_0x50_to_randomize_makes_the_block_invalid() {
    let k = key(62);
    let w = world(&[&k]);
    assert!(run(&w, vec![pq(&k, 0, MODE_REGISTER, TO, 2_000_000)], P).is_ok());
    let r = run(
        &w,
        vec![pq(
            &k,
            0,
            MODE_REGISTER,
            xone_evm::route::RANDOMIZE,
            2_000_000,
        )],
        P,
    );
    assert!(is_type(&r, PQ_TX_TYPE), "{:?}", r.map(|o| o.receipts));
}
