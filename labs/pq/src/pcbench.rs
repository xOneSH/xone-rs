//! `--precompiles <n>`: time per call of the lab PQ precompiles against ECRECOVER, on the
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

fn mldsa<P: MlDsaParams>(pc: MlDsaPc, n: usize, ec: &dyn Fn()) {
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
    paired(pc.name, n, || pc.run(black_box(&input)) == pc::ONE, ec);
}

/// SLH-DSA-SHA2-128s through the lab row that the 0x0115 devnet precompile mirrors (same verify call,
/// same 32-byte message). Gas is the devnet placeholder `60,000 + 6 * 1 word`. The key and message
/// are fixed benchmark inputs; the signature is made once, outside the timing loop.
fn slhdsa(n: usize) {
    use fips205::slh_dsa_sha2_128s as slh;
    use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
    let pc = pc::BEP736_SLHDSA128S;
    let (pk, sk) = slh::KG::keygen_from_seed(&[3u8; 16], &[4u8; 16], &[5u8; 16]);
    let msg = [0x5au8; 32];
    let sig = sk.try_sign(&msg, &[], false).unwrap();
    let input = [pk.into_bytes().as_slice(), &msg, &sig].concat();
    assert_eq!(pc.run(&input), pc::ONE);
    let mut bad = input.clone();
    bad[pc.pk_len + 32] ^= 1; // first signature byte: well-formed, does not verify
    assert_eq!(pc.run(&bad), [0; 32]);
    let gas = pc.gas + 6;
    for (case, v) in [("valid", &input), ("invalid", &bad)] {
        line(
            "SLHDSASHA2128SVERIFY",
            case,
            v.len(),
            gas,
            time(n, || {
                black_box(pc.run(black_box(v)));
            }),
        );
    }
}

/// One FIPS 205 set through `fips205` with the call of the devnet verifier (`slh` in
/// `xone_evm::precompiles`: `PublicKey::try_from_bytes`, then `verify` in pure mode with an empty
/// context) on a 32-byte message. Gas is the row's `verify_gas(32)` in `pq_scheme::SCHEMES`. The key
/// and signature are made once, outside the timing loop; "invalid" flips the first signature byte.
macro_rules! slh_set {
    ($n:expr, $ec:expr, $m:ident, $row:ident, $label:literal) => {{
        use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
        use fips205::$m as slh;
        let (pk, sk) = slh::KG::keygen_from_seed(&[3u8; slh::N], &[4u8; slh::N], &[5u8; slh::N]);
        let pk = pk.into_bytes();
        let msg = [0x5au8; 32];
        let sig = sk.try_sign(&msg, &[], false).unwrap();
        let mut bad = sig;
        bad[0] ^= 1;
        let run = |s: &[u8; slh::SIG_LEN]| {
            slh::PublicKey::try_from_bytes(black_box(pk))
                .is_ok_and(|k| k.verify(black_box(&msg), black_box(s), &[]))
        };
        assert!(run(&sig) && !run(&bad), "{}", $label);
        let gas = xone_primitives::pq_scheme::$row.verify_gas(32).unwrap();
        for (case, s) in [("valid", &sig), ("invalid", &bad)] {
            line(
                $label,
                case,
                slh::PK_LEN + slh::SIG_LEN + 32,
                gas,
                time($n, || {
                    black_box(run(s));
                }),
            );
        }
        paired($label, $n, || black_box(run(&sig)), $ec);
    }};
}

/// The verify time of `label` over the ECRECOVER time, measured back to back: each of `n` rounds
/// times one verify, then eight ECRECOVER calls, and takes the ratio. Load that changes between
/// rounds of a shared host cancels out of the median ratio. Prints that median and the gas it gives
/// at the ECRECOVER rate (3,000 gas).
fn paired(label: &str, n: usize, mut verify: impl FnMut() -> bool, ec: &dyn Fn()) {
    let mut v: Vec<f64> = (0..n)
        .map(|_| {
            let t = Instant::now();
            black_box(verify());
            let a = t.elapsed().as_nanos() as f64;
            let t = Instant::now();
            for _ in 0..8 {
                ec();
            }
            a / (t.elapsed().as_nanos() as f64 / 8.0)
        })
        .collect();
    v.sort_by(f64::total_cmp);
    let r = v[v.len() / 2];
    println!(
        "{{\"precompile\":\"{label}\",\"case\":\"paired\",\"rounds\":{n},\"ratio_p50\":{r:.2},\"gas_at_ecrecover_rate\":{:.0}}}",
        r * 3000.0
    );
}

/// The five qualified SLH-DSA sets: SHA2-128s (`0x0004`) and SHAKE-128s, -192s, -256s and -256f
/// (`0x0010`, `0x0012`, `0x0014`, `0x0015`), the verify gas inputs of `docs/pq/scheme-registry.md`.
fn slh_sets(n: usize, ec: &dyn Fn()) {
    slh_set!(
        n,
        ec,
        slh_dsa_sha2_128s,
        SLH_DSA_SHA2_128S,
        "SLH-DSA-SHA2-128s verify"
    );
    slh_set!(
        n,
        ec,
        slh_dsa_shake_128s,
        SLH_DSA_SHAKE_128S,
        "SLH-DSA-SHAKE-128s verify"
    );
    slh_set!(
        n,
        ec,
        slh_dsa_shake_192s,
        SLH_DSA_SHAKE_192S,
        "SLH-DSA-SHAKE-192s verify"
    );
    slh_set!(
        n,
        ec,
        slh_dsa_shake_256s,
        SLH_DSA_SHAKE_256S,
        "SLH-DSA-SHAKE-256s verify"
    );
    slh_set!(
        n,
        ec,
        slh_dsa_shake_256f,
        SLH_DSA_SHAKE_256F,
        "SLH-DSA-SHAKE-256f verify"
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

    // libsecp256k1, the backend of the shipping EVM's 0x01 (crates/xone-evm).
    use secp256k1::ecdsa::{RecoverableSignature, RecoveryId as Rid};
    use secp256k1::{Message, SecretKey};
    let sk = SecretKey::from_secret_bytes([7u8; 32]).unwrap();
    let m = Message::from_digest(h);
    let rs = RecoverableSignature::sign_ecdsa_recoverable(m, &sk);
    let (rid, bytes) = rs.serialize_compact();
    let libsecp = || {
        let s = RecoverableSignature::from_compact(
            &bytes,
            Rid::try_from(i32::from(u8::from(rid))).unwrap(),
        )
        .unwrap();
        black_box(s.recover_ecdsa(black_box(m)).unwrap());
    };
    line(
        "ECRECOVER (libsecp256k1)",
        "valid",
        128,
        3000,
        time(n, libsecp),
    );

    mldsa::<MlDsa44>(pc::MLDSA44, n, &libsecp);
    mldsa::<MlDsa65>(pc::MLDSA65, n, &libsecp);
    mldsa::<MlDsa87>(pc::MLDSA87, n, &libsecp);
    slhdsa(n);
    slh_sets(n, &libsecp);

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
