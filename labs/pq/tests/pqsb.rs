#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! PQSB lab (`docs/pq/pqsb-introspection.md`).
//!
//! Part 1, `src/introspection.rs`: the paper's Construction 1 (section 3.2) with an h-of-N base
//! scheme. Correctness, the signer's k/p cost and the forger's p^k rate are measured, not assumed.
//!
//! Part 2, `src/evm_wots.rs`: the EVM needs no puzzle because contract code can hash its calldata.
//! A W-OTS one-time-key vault runs under XDC mainnet EVM rules (`xone_chainspec::mainnet()`, block
//! 99,000,000) in an in-memory database. Nothing is deployed and no PQ id is used.
//!
//! Measurements: `cargo test -p pq-lab --release --test pqsb -- --include-ignored --nocapture`.

#[allow(dead_code)]
#[path = "../src/introspection.rs"]
mod introspection;

#[allow(dead_code)]
#[path = "../src/evm_wots.rs"]
mod evm_wots;

use std::time::Instant;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use evm_wots::{digest, payload, Wots, CALLDATA_LEN, SIG_LEN};
use introspection::{keygen, sign, verify, Params};
use revm::{
    context::TxEnv,
    context_interface::JournalTr,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
};
use xone_evm::{
    handler::{build_evm, XdcHandler},
    spec::XdcBlock,
};

fn counter_rng(tag: u8) -> impl FnMut() -> [u8; 32] {
    let mut c = 0u64;
    move || {
        c += 1;
        let mut b = [tag; 40];
        b[32..].copy_from_slice(&c.to_be_bytes());
        keccak256(b).0
    }
}

// ------------------------------------------------------------------ part 1: Construction 1

const TOY: Params = Params {
    k: 2,
    n: 32,
    h: 8,
    bits: 4,
    m: 256,
};

#[test]
fn construction1_signs_verifies_and_binds_the_message() {
    let (sk, pk) = keygen(&TOY, [1; 32]);
    let (sig, st) = sign(&TOY, &sk, b"pay 1 XDC to A", counter_rng(9));
    assert!(verify(&TOY, &pk, b"pay 1 XDC to A", &sig));
    assert_eq!(sig.encoded_len(), TOY.sig_len());
    assert!(st.trials >= TOY.k as u64);
    // a different message with the same openings passes only if every puzzle passes again
    let passes = (0..64u32)
        .filter(|i| verify(&TOY, &pk, format!("pay 1 XDC to B{i}").as_bytes(), &sig))
        .count();
    assert!(passes < 8, "{passes} of 64 at p^k = 1/256");
    // tampering with an opening or a selection breaks the base check
    let mut bad = sig.clone();
    bad.slots[0].open[0][0] ^= 1;
    assert!(!verify(&TOY, &pk, b"pay 1 XDC to A", &bad));
    let mut bad = sig.clone();
    bad.slots[1].sel.swap(0, 1);
    assert!(!verify(&TOY, &pk, b"pay 1 XDC to A", &bad));
    let (_, other) = keygen(&TOY, [2; 32]);
    assert!(!verify(&TOY, &other, b"pay 1 XDC to A", &sig));
}

#[test]
fn construction1_forger_rate_matches_p_to_the_k() {
    // Remark 1: the forger keeps the released openings and can only change (M, nonce).
    let (sk, pk) = keygen(&TOY, [3; 32]);
    let (sig, _) = sign(&TOY, &sk, b"m", counter_rng(1));
    let tries = 65_536u32;
    let mut rng = counter_rng(2);
    let mut hits = 0u32;
    for i in 0..tries {
        let mut forged = sig.clone();
        forged.nonce = rng();
        if verify(&TOY, &pk, &i.to_be_bytes(), &forged) {
            hits += 1;
        }
    }
    let expect = f64::from(tries) / 256.0;
    println!("forger: {hits} of {tries} tries passed (p^k = 2^-8 gives {expect:.0})");
    assert!(
        (f64::from(hits) - expect).abs() < 6.0 * expect.sqrt(),
        "{hits}"
    );
}

#[test]
#[ignore = "measurement, run with --release"]
fn construction1_measure_sign_cost() {
    for p in [
        Params {
            k: 4,
            n: 32,
            h: 8,
            bits: 8,
            m: 4096,
        },
        Params {
            k: 8,
            n: 32,
            h: 8,
            bits: 16,
            m: 1 << 20,
        },
        Params {
            k: 6,
            n: 32,
            h: 8,
            bits: 20,
            m: 1 << 24,
        },
    ] {
        let (sk, pk) = keygen(&p, [5; 32]);
        let runs = 5u64;
        let (mut trials, mut rounds) = (0u64, 0u64);
        let t = Instant::now();
        for r in 0..runs {
            let msg = r.to_be_bytes();
            let (sig, st) = sign(&p, &sk, &msg, counter_rng(r as u8));
            assert!(verify(&p, &pk, &msg, &sig));
            trials += st.trials;
            rounds += st.rounds;
        }
        let sign_ms = t.elapsed().as_secs_f64() * 1e3 / runs as f64;
        let (sig, _) = sign(&p, &sk, b"v", counter_rng(77));
        let t = Instant::now();
        for _ in 0..1000 {
            assert!(verify(&p, &pk, b"v", &sig));
        }
        let verify_us = t.elapsed().as_secs_f64() * 1e3;
        println!(
            "construction1 k={} bits={} puzzle=2^-{}: trials/sign {:.0} (k/p {:.0}), rounds/sign {:.2}, sign {:.1} ms, verify {:.1} us, sig {} B, pk {} B, runs {}",
            p.k,
            p.bits,
            p.puzzle_bits(),
            trials as f64 / runs as f64,
            p.expected_trials(),
            rounds as f64 / runs as f64,
            sign_ms,
            verify_us,
            sig.encoded_len(),
            p.pk_len(),
            runs
        );
    }
}

// ------------------------------------------------------------------ part 2: EVM vaults

const CHAIN_ID: u64 = 50;
const BLOCK: u64 = 99_000_000; // XDC mainnet rules after the Cancun row (98,802,000)
const VAULT: Address = Address::with_last_byte(0xc1);
const RELAYER: Address = Address::with_last_byte(0xa1);
const TO: Address = Address::with_last_byte(0xb2);
const GAS: u64 = 1_000_000;

struct Run {
    ok: bool,
    gas: u64,
    slot0: U256,
    to_balance: U256,
    exec_us: f64,
}

fn run(code: &[u8], slot0: B256, calldata: Vec<u8>) -> Run {
    run_on(&xone_chainspec::mainnet(), code, slot0, calldata)
}

fn run_on(spec: &xone_chainspec::ChainSpec, code: &[u8], slot0: B256, calldata: Vec<u8>) -> Run {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        RELAYER,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let code = Bytecode::new_raw(Bytes::copy_from_slice(code));
    db.insert_account_info(
        VAULT,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(20)),
            code_hash: code.hash_slow(),
            code: Some(code),
            ..Default::default()
        },
    );
    db.insert_account_storage(VAULT, U256::ZERO, slot0.into())
        .unwrap();
    // the recipient exists, so the CALL pays no new-account charge
    db.insert_account_info(
        TO,
        AccountInfo {
            balance: U256::from(1),
            ..Default::default()
        },
    );
    let block = XdcBlock {
        number: BLOCK,
        gas_limit: 50_000_000,
        difficulty: U256::from(1),
        base_fee: Some(12_500_000_000),
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };
    let mut evm = build_evm(db, spec, &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: RELAYER,
        kind: TxKind::Call(VAULT),
        data: calldata.into(),
        gas_limit: GAS,
        gas_price: 12_500_000_000,
        chain_id: Some(CHAIN_ID),
        ..Default::default()
    };
    let t = Instant::now();
    let res = XdcHandler::default().run(&mut evm).unwrap();
    let exec_us = t.elapsed().as_secs_f64() * 1e6;
    let state = evm.ctx.journaled_state.finalize();
    let slot0 = state
        .get(&VAULT)
        .and_then(|a| a.storage.get(&U256::ZERO))
        .map_or(U256::from_be_bytes(slot0.0), |s| s.present_value);
    let to_balance = state.get(&TO).map_or(U256::from(1), |a| a.info.balance);
    Run {
        ok: res.is_success(),
        gas: res.tx_gas_used(),
        slot0,
        to_balance,
        exec_us,
    }
}

fn wots_calldata(key: &Wots, next: B256, value: U256) -> Vec<u8> {
    let p = payload(next, TO, value);
    let sig = key.sign_digest(&digest(CHAIN_ID, VAULT, &p));
    [sig.as_slice(), &p].concat()
}

#[test]
fn wots_native_round_trip_and_checksum() {
    let k = Wots::from_seed(&[7; 32]);
    let d = keccak256(b"x");
    let sig = k.sign_digest(&d);
    assert_eq!(sig.len(), SIG_LEN);
    assert_eq!(evm_wots::implied_root(&d, &sig), Some(k.root));
    assert_ne!(evm_wots::implied_root(&keccak256(b"y"), &sig), Some(k.root));
    // checksum: the digit sum of the 64 message digits plus the checksum value is fixed
    let ds = evm_wots::digits(&d);
    let csum: usize = ds[..64].iter().map(|a| 15 - a).sum();
    assert_eq!(ds[64] * 256 + ds[65] * 16 + ds[66], csum);
}

#[test]
fn wots_vault_spends_rotates_and_refuses_replay_and_tampering() {
    let code = evm_wots::wots_vault_code();
    let k0 = Wots::from_seed(&[10; 32]);
    let k1 = Wots::from_seed(&[11; 32]);
    let k2 = Wots::from_seed(&[12; 32]);
    let value = U256::from(10u64).pow(U256::from(18));

    let cd = wots_calldata(&k0, k1.root, value);
    assert_eq!(cd.len(), CALLDATA_LEN);
    let r = run(&code, k0.root, cd.clone());
    assert!(r.ok, "spend 1");
    assert_eq!(
        r.slot0,
        U256::from_be_bytes(k1.root.0),
        "rotated to the next key"
    );
    assert_eq!(r.to_balance, value + U256::from(1));

    // replay against the rotated vault: slot 0 now holds k1's root
    assert!(!run(&code, k1.root, cd.clone()).ok, "replay");
    // second spend with the next key
    assert!(
        run(&code, k1.root, wots_calldata(&k1, k2.root, value)).ok,
        "spend 2"
    );
    // tampered value, recipient, signature word, length
    let mut bad = cd.clone();
    bad[CALLDATA_LEN - 1] ^= 1;
    assert!(!run(&code, k0.root, bad).ok, "value");
    let mut bad = cd.clone();
    bad[SIG_LEN + 63] ^= 1;
    assert!(!run(&code, k0.root, bad).ok, "recipient");
    let mut bad = cd.clone();
    bad[5] ^= 1;
    assert!(!run(&code, k0.root, bad).ok, "signature");
    assert!(
        !run(&code, k0.root, cd[..CALLDATA_LEN - 1].to_vec()).ok,
        "length"
    );
    // a signature for another chain id does not verify here
    let p = payload(k1.root, TO, value);
    let sig = k0.sign_digest(&digest(51, VAULT, &p));
    assert!(
        !run(&code, k0.root, [sig.as_slice(), &p].concat()).ok,
        "chain id"
    );
}

#[test]
fn ecdsa_reference_vault_spends() {
    use k256::ecdsa::SigningKey;
    let code = evm_wots::ecdsa_vault_code();
    let sk = SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
    let owner = addr(&sk);
    let next = addr(&SigningKey::from_bytes(&[4u8; 32].into()).unwrap());
    let value = U256::from(10u64).pow(U256::from(18));
    let cd = ecdsa_calldata(&sk, next, value);
    let r = run(&code, owner.into_word(), cd.clone());
    assert!(r.ok);
    assert_eq!(r.slot0, U256::from_be_bytes(next.into_word().0));
    let mut bad = cd;
    bad[191] ^= 1;
    assert!(!run(&code, owner.into_word(), bad).ok);
}

fn addr(sk: &k256::ecdsa::SigningKey) -> Address {
    let pt = sk.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pt.as_bytes()[1..])[12..])
}

fn ecdsa_calldata(sk: &k256::ecdsa::SigningKey, next: Address, value: U256) -> Vec<u8> {
    let p = payload(next.into_word(), TO, value);
    let d = digest(CHAIN_ID, VAULT, &p);
    let (sig, id) = sk.sign_prehash_recoverable(d.as_slice()).unwrap();
    let mut cd = vec![0u8; 96];
    cd[31] = 27 + id.to_byte();
    cd[32..96].copy_from_slice(&sig.to_bytes());
    cd.extend_from_slice(&p);
    cd
}

/// Calldata gas under the row's rule: 4 per zero byte, 68 (pre-EIP-2028, XDC before Prague) or 16.
fn calldata_gas(spec: &xone_chainspec::ChainSpec, cd: &[u8]) -> u64 {
    let nz = if spec.is_pre_eip2028_calldata(BLOCK) {
        68
    } else {
        16
    };
    cd.iter().map(|&b| if b == 0 { 4 } else { nz }).sum()
}

#[test]
#[ignore = "measurement, run with --release"]
fn evm_measure_gas_sizes_and_time() {
    let value = U256::from(10u64).pow(U256::from(18));
    let wcode = evm_wots::wots_vault_code();
    let ecode = evm_wots::ecdsa_vault_code();
    let n = 200u32;
    let main = xone_chainspec::mainnet();
    // Lab only, in memory: the same spec with the Prague row at 0, to see the EIP-2028 calldata price.
    let mut prague = xone_chainspec::mainnet();
    prague.prague = xone_chainspec::ForkBlock::At(0);
    assert!(main.is_pre_eip2028_calldata(BLOCK) && !prague.is_pre_eip2028_calldata(BLOCK));
    for (row, spec) in [
        ("XDC mainnet rules", &main),
        ("same + Prague row (lab spec)", &prague),
    ] {
        let (mut wgas, mut wcd, mut wus, mut sign_us, mut kg_us) =
            (Vec::new(), 0u64, 0f64, 0f64, 0f64);
        for i in 0..n {
            let t = Instant::now();
            let k = Wots::from_seed(&keccak256(i.to_be_bytes()).0);
            let next = Wots::from_seed(&keccak256((i + n).to_be_bytes()).0).root;
            kg_us += t.elapsed().as_secs_f64() * 1e6;
            let p = payload(next, TO, value);
            let t = Instant::now();
            let sig = k.sign_digest(&digest(CHAIN_ID, VAULT, &p));
            sign_us += t.elapsed().as_secs_f64() * 1e6;
            let cd = [sig.as_slice(), &p].concat();
            wcd += calldata_gas(spec, &cd);
            let r = run_on(spec, &wcode, k.root, cd);
            assert!(r.ok);
            wgas.push(r.gas);
            wus += r.exec_us;
        }
        let (mut egas, mut ecd, mut eus) = (Vec::new(), 0u64, 0f64);
        for i in 0..n {
            let sk =
                k256::ecdsa::SigningKey::from_bytes(&keccak256(i.to_be_bytes()).0.into()).unwrap();
            let cd = ecdsa_calldata(&sk, Address::with_last_byte(9), value);
            ecd += calldata_gas(spec, &cd);
            let r = run_on(spec, &ecode, addr(&sk).into_word(), cd);
            assert!(r.ok);
            egas.push(r.gas);
            eus += r.exec_us;
        }
        let stats = |v: &mut Vec<u64>| {
            v.sort_unstable();
            (
                v[0],
                v[v.len() / 2],
                v[v.len() - 1],
                v.iter().sum::<u64>() as f64 / v.len() as f64,
            )
        };
        let (wmin, wmed, wmax, wavg) = stats(&mut wgas);
        let (emin, emed, emax, eavg) = stats(&mut egas);
        let nf = f64::from(n);
        println!("[{row}, block {BLOCK}] {n} spends each, distinct keys");
        println!(
            "  wots vault: tx gas min {wmin} median {wmed} max {wmax} mean {wavg:.0}; calldata gas mean {:.0}; calldata {CALLDATA_LEN} B (sig {SIG_LEN} B); state 32 B; code {} B",
            wcd as f64 / nf,
            wcode.len()
        );
        println!(
            "    native keygen of 2 keys {:.1} us, sign {:.1} us, EVM tx run {:.1} us (means)",
            kg_us / nf,
            sign_us / nf,
            wus / nf
        );
        println!(
            "  ecdsa vault: tx gas min {emin} median {emed} max {emax} mean {eavg:.0}; calldata gas mean {:.0}; calldata {} B; code {} B; EVM tx run {:.1} us",
            ecd as f64 / nf,
            96 + evm_wots::PAYLOAD_LEN,
            ecode.len(),
            eus / nf
        );
    }
}
