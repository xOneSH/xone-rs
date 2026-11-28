//! `--precompiles <n>`: time per call of the lab PQ precompiles (#2979) against ECRECOVER, on the
//! inputs a contract would pass. One JSON line per case: median and p99 ns over `n` calls, the EIP
//! gas, and the gas rate (Mgas/s) that gas buys at the measured median. ECRECOVER at 3000 gas is the
//! reference rate the EIP gas tables are sized against.

use std::hint::black_box;
use std::time::Instant;

use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use ml_dsa::{KeyInit, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Signer};

use crate::precompile::{self as pc, MlDsaPc, Xof};

fn time(n: usize, mut f: impl FnMut()) -> (u64, u64) {
    for _ in 0..n.min(20) {
        f();
    }
    let mut v: Vec<u64> = (0..n)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_nanos() as u64
        })
        .collect();
    v.sort_unstable();
    (v[v.len() / 2], v[(v.len() * 99 / 100).min(v.len() - 1)])
}

fn line(name: &str, case: &str, input: usize, gas: u64, (p50, p99): (u64, u64)) {
    let rate = gas as f64 / p50 as f64 * 1e3; // gas per ns * 1e3 = Mgas/s
    println!(
        "{{\"precompile\":\"{name}\",\"case\":\"{case}\",\"input_bytes\":{input},\"gas\":{gas},\"p50_ns\":{p50},\"p99_ns\":{p99},\"mgas_per_s\":{rate:.1}}}"
    );
}

fn mldsa<P: MlDsaParams>(pc: MlDsaPc, n: usize) {
    let sk = ml_dsa::SigningKey::<P>::new_from_slice(&[9u8; 32]).unwrap();
    let msg = [0x5au8; 32];
    let sig = sk.sign(&msg).encode(); // deterministic FIPS 204, empty context
    let pk = ml_dsa::Keypair::verifying_key(&sk).encode();
    let input = [pk.as_slice(), sig.as_slice(), &msg].concat();
    assert_eq!(pc.run(&input), pc::ONE);
    let mut bad = input.clone();
    bad[pc.pk_len] ^= 1; // c~ bit: well-formed, does not verify
    assert_eq!(pc.run(&bad), [0; 32]);
    line(
        pc.name,
        "valid",
        input.len(),
        pc.gas(input.len()),
        time(n, || {
            black_box(pc.run(black_box(&input)));
        }),
    );
    line(
        pc.name,
        "invalid",
        bad.len(),
        pc.gas(bad.len()),
        time(n, || {
            black_box(pc.run(black_box(&bad)));
        }),
    );
}

pub fn bench(n: usize) {
    // ECRECOVER reference (3000 gas), on the k256 version the workspace ships.
    let sk = SigningKey::from_bytes(&[7u8; 32].into()).unwrap();
    let h = [0x11u8; 32];
    let (sig, id): (Signature, RecoveryId) = sk.sign_prehash_recoverable(&h).unwrap();
    line(
        "ECRECOVER (k256)",
        "valid",
        128,
        3000,
        time(n, || {
            black_box(VerifyingKey::recover_from_prehash(black_box(&h), &sig, id).unwrap());
        }),
    );

    // libsecp256k1, the backend of the shipping EVM's 0x01 (crates/xone-evm, #2598).
    {
        use secp256k1::ecdsa::{RecoverableSignature, RecoveryId as Rid};
        use secp256k1::{Message, Secp256k1, SecretKey};
        let ctx = Secp256k1::new();
        let sk = SecretKey::from_byte_array(&[7u8; 32]).unwrap();
        let m = Message::from_digest(h);
        let rs = ctx.sign_ecdsa_recoverable(&m, &sk);
        let (rid, bytes) = rs.serialize_compact();
        line(
            "ECRECOVER (libsecp256k1)",
            "valid",
            128,
            3000,
            time(n, || {
                let s = RecoverableSignature::from_compact(
                    &bytes,
                    Rid::try_from(i32::from(rid)).unwrap(),
                )
                .unwrap();
                black_box(ctx.recover_ecdsa(black_box(&m), &s).unwrap());
            }),
        );
    }

    mldsa::<MlDsa44>(pc::MLDSA44, n);
    mldsa::<MlDsa65>(pc::MLDSA65, n);
    mldsa::<MlDsa87>(pc::MLDSA87, n);

    // Falcon-512: first NIST and ETHFALCON KAT, reshaped into the EIP-8052 split calls.
    for (file, xof, name) in [
        (
            "falcon512-KAT.rsp",
            Xof::Shake256,
            "FALCON_HASH_TO_POINT_SHAKE256",
        ),
        (
            "ethfalcon512-KAT.rsp",
            Xof::KeccakPrng,
            "FALCON_HASH_TO_POINT_KECCAKPRNG",
        ),
    ] {
        let (pk, sig, msg) = first_kat(file);
        // H2P precompile shape: 32-byte message. Time it on a 32-byte message with this signature.
        let mut h2p = vec![0x11u8; 32];
        h2p.extend_from_slice(&sig);
        assert!(pc::h2p_precompile(xof, &h2p).is_some());
        line(
            name,
            "valid",
            h2p.len(),
            pc::H2P_GAS,
            time(n, || {
                black_box(pc::h2p_precompile(xof, black_box(&h2p)));
            }),
        );
        // CORE on the KAT's own challenge, so the call is a real valid verify.
        let c = pc::pack14(&pc::hash_to_point(xof, &sig[..40], &msg));
        let input = [&sig[..], &pk[1..], &c].concat();
        assert_eq!(pc::core_precompile(&input), Some(pc::ONE.to_vec()));
        let tag = if xof == Xof::Shake256 {
            "FALCON_CORE (NIST KAT)"
        } else {
            "FALCON_CORE (ETHFALCON KAT)"
        };
        line(
            tag,
            "valid",
            input.len(),
            pc::CORE_GAS,
            time(n, || {
                black_box(pc::core_precompile(black_box(&input)));
            }),
        );
        let total = time(n, || {
            black_box(pc::h2p_precompile(xof, black_box(&h2p)));
            black_box(pc::core_precompile(black_box(&input)));
        });
        line(
            &format!("{name} + FALCON_CORE"),
            "valid",
            h2p.len() + input.len(),
            pc::H2P_GAS + pc::CORE_GAS,
            total,
        );
    }
}

/// (pk with header, 666-byte EIP signature, message) of KAT count 0.
fn first_kat(file: &str) -> (Vec<u8>, [u8; pc::SIG_LEN], Vec<u8>) {
    let text =
        std::fs::read_to_string(format!("{}/testdata/{file}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let get = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k))
            .unwrap()
            .trim()
            .to_string()
    };
    let mlen: usize = get("mlen = ").parse().unwrap();
    let pk = alloy_primitives::hex::decode(get("pk = ")).unwrap();
    let sm = alloy_primitives::hex::decode(get("sm = ")).unwrap();
    let mut sig = [0u8; pc::SIG_LEN];
    sig[..40].copy_from_slice(&sm[2..42]);
    let s2 = &sm[42 + mlen + 1..];
    sig[40..40 + s2.len()].copy_from_slice(s2);
    (pk, sig, sm[42..42 + mlen].to_vec())
}
