//! Lab PQ key tool: generate, info, sign, verify for the stateless reserved ids, writing the
//! `xone-pq-2` keystore (`docs/pq/keystore.md`) that `xone_signer::pq_keystore` reads. Research
//! only: it lives in the lab crate, `bin/xone` does not depend on it (`tests/no_ship.rs`), and
//! the derivation rule below is PROPOSED, the owner has not confirmed it (`docs/pq/key-tooling.md`).
//!
//! ```text
//! PQKEY_PASSWORD=... pqkey root     --out ROOT
//! PQKEY_PASSWORD=... pqkey generate --root ROOT --alg 2 [--index 0] --out KEYFILE
//!     (--alg: the id of a storable scheme in hex, without 0x: 2 3 8 for ML-DSA, 4 and b..15
//!     for SLH-DSA; "10" is 0x10 SLH-DSA-SHAKE-128s, not decimal 10, which is Falcon 0x0a, refused)
//! PQKEY_PASSWORD=... pqkey info     --key KEYFILE
//! PQKEY_PASSWORD=... pqkey sign     --key KEYFILE --domain personal-message --msg-hex HEX
//! pqkey verify --key KEYFILE --domain personal-message --msg-hex HEX --sig HEX
//! PQKEY_PASSWORD=... pqkey sign-chain --key KEYFILE --kind tx-0x50|account --msg-hex HEX
//! ```
//!
//! `sign-chain` is lab and devnet only: pure mode with an EMPTY FIPS context, the rule the devnet
//! precompiles use (`docs/pq/key-tooling.md` section 3.1). It prints only the signature hex.

use std::io::Write as _;

use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use sha3::digest::{ExtendableOutput as _, Update as _, XofReader as _};
use sha3::{CShake256, CShake256Core};
use xone_primitives::Domain;
use xone_signer::keystore_dir::Kdf;
use xone_signer::pq_keystore::{decrypt_checked, encrypt, PairCheck};
use xone_signer::secret::Password;
use zeroize::Zeroizing;

/// Proposed derivation rule: `KMAC256(K = root, X = id (u16 BE) || index (u32 BE), L = 512,
/// S = "xone-pq-key-v1")`, the KMAC key-derivation function of SP 800-108r1 section 4.4 with
/// KMAC256 of SP 800-185. The scheme id is in the input, so one root never gives the same bytes
/// to two schemes.
///
/// Root source: the root is an independent 32-byte secret from an approved RBG, such as the output
/// of `pqkey root`. It is never a secp256k1 private key, a BIP-32 node key or a chain code, because
/// a curve break lets an attacker compute such a key from public data and every derived PQ key
/// would fall with it (SP 800-57 Pt 1 Rev 5 section 5.2: a single key shall be used for only one
/// purpose). A root derived from BIP-39 entropy or seed through KDF steps only is allowed in
/// principle but is not specified here: it needs its own KDF step and vectors. A 64-byte BIP-39
/// seed is not a direct root.
///
/// No public value (address, curve
/// public key) is an input, so nothing public reveals a PQ key. The output does not reveal the
/// root. Only the first `n` bytes of the output are used (`n` <= 64). The output is a seed, so it
/// is cleared on drop (FIPS 204 s.3.6.3).
///
/// KMAC256 is built by hand on `sha3::CShake256`: `cSHAKE256(bytepad(encode_string(K), 136) || X
/// || right_encode(L), L, "KMAC", S)`. `kmac256_matches_the_nist_sample` checks it.
pub fn derive(root: &[u8; 32], id: u16, index: u32) -> Zeroizing<[u8; 64]> {
    let mut x = [0u8; 6];
    x[..2].copy_from_slice(&id.to_be_bytes());
    x[2..].copy_from_slice(&index.to_be_bytes());
    kmac256(root, &x, b"xone-pq-key-v1")
}

/// SP 800-185 `left_encode` / `right_encode` of a length, computed (not hard-coded).
fn int_bytes(x: usize) -> Vec<u8> {
    let b = x.to_be_bytes();
    b[b.iter().position(|&v| v != 0).unwrap_or(b.len() - 1)..].to_vec()
}

fn left_encode(x: usize) -> Vec<u8> {
    let b = int_bytes(x);
    [&[b.len() as u8][..], &b].concat()
}

fn right_encode(x: usize) -> Vec<u8> {
    let b = int_bytes(x);
    [&b[..], &[b.len() as u8]].concat()
}

/// KMAC256 of SP 800-185 section 4.3 for a key of any length and an output of `N` bytes
/// (`L = 8 N` bits). `left_encode(8 |K|)` and `right_encode(L)` are computed.
fn kmac256_n<const N: usize>(key: &[u8], data: &[u8], custom: &[u8]) -> Zeroizing<[u8; N]> {
    let mut h = CShake256::from_core(CShake256Core::new_with_function_name(b"KMAC", custom));
    // bytepad(encode_string(K), 136): left_encode(136) || left_encode(8 |K|) || K || zeros
    let head = [left_encode(136), left_encode(8 * key.len())].concat();
    let n = (head.len() + key.len()).div_ceil(136) * 136; // one allocation: no unzeroed copy on growth
    let mut pad = Zeroizing::new(Vec::with_capacity(n));
    pad.extend_from_slice(&head);
    pad.extend_from_slice(key);
    pad.resize(n, 0);
    h.update(&pad);
    h.update(data);
    h.update(&right_encode(8 * N));
    let mut out = Zeroizing::new([0u8; N]);
    h.finalize_xof().read(&mut *out);
    out
}

/// The 512-bit form used by `derive` (a 32-byte root).
fn kmac256(key: &[u8; 32], data: &[u8], custom: &[u8]) -> Zeroizing<[u8; 64]> {
    kmac256_n(key, data, custom)
}

/// Lab rule, not a production wallet rule: a 32-byte pqkey root from the 64-byte BIP-39 seed,
/// `KMAC256(K = seed, X = empty, L = 256, S = "xone-pq-root-from-bip39-v1")`. The seed is taken
/// as given (the caller runs PBKDF2 of BIP-39). The root is not a curve key and not a BIP-32 key.
pub fn root_from_bip39_seed(seed: &[u8; 64]) -> Zeroizing<[u8; 32]> {
    kmac256_n(seed, b"", b"xone-pq-root-from-bip39-v1")
}

/// Runs `$ml` with `$p` the `fips204` module of an ML-DSA id (2, 3, 8), `$slh` with `$p` the
/// `fips205` module of an SLH-DSA id (4, 11 to 21), and `$none` for every other id: one table of
/// the storable ids of `pq_keystore::sizes`.
macro_rules! by_id {
    ($id:expr, $p:ident, $ml:expr, $slh:expr, $none:expr) => {
        match $id {
            0x0002 => {
                #[allow(
                    unused_imports,
                    reason = "the ML-DSA arm of keypair uses the seed only"
                )]
                use fips204::ml_dsa_65 as $p;
                $ml
            }
            0x0003 => {
                #[allow(
                    unused_imports,
                    reason = "the ML-DSA arm of keypair uses the seed only"
                )]
                use fips204::ml_dsa_87 as $p;
                $ml
            }
            0x0008 => {
                #[allow(
                    unused_imports,
                    reason = "the ML-DSA arm of keypair uses the seed only"
                )]
                use fips204::ml_dsa_44 as $p;
                $ml
            }
            0x0004 => {
                use fips205::slh_dsa_sha2_128s as $p;
                $slh
            }
            0x000b => {
                use fips205::slh_dsa_sha2_128f as $p;
                $slh
            }
            0x000c => {
                use fips205::slh_dsa_sha2_192s as $p;
                $slh
            }
            0x000d => {
                use fips205::slh_dsa_sha2_192f as $p;
                $slh
            }
            0x000e => {
                use fips205::slh_dsa_sha2_256s as $p;
                $slh
            }
            0x000f => {
                use fips205::slh_dsa_sha2_256f as $p;
                $slh
            }
            0x0010 => {
                use fips205::slh_dsa_shake_128s as $p;
                $slh
            }
            0x0011 => {
                use fips205::slh_dsa_shake_128f as $p;
                $slh
            }
            0x0012 => {
                use fips205::slh_dsa_shake_192s as $p;
                $slh
            }
            0x0013 => {
                use fips205::slh_dsa_shake_192f as $p;
                $slh
            }
            0x0014 => {
                use fips205::slh_dsa_shake_256s as $p;
                $slh
            }
            0x0015 => {
                use fips205::slh_dsa_shake_256f as $p;
                $slh
            }
            _ => $none,
        }
    };
}

/// The derived bytes of `id`: the 512-bit output of [`derive`] for the ML-DSA ids and for
/// SLH-DSA-SHA2-128s (`0x0004`, unchanged), and a 768-bit output (`L = 768`, same KMAC input) for
/// the other SLH-DSA sets, whose `SK.seed || SK.prf || PK.seed` is up to 3 x 32 = 96 bytes.
fn derived(root: &[u8; 32], id: u16, index: u32) -> Zeroizing<Vec<u8>> {
    if matches!(id, 0x000b..=0x0015) {
        let mut x = [0u8; 6];
        x[..2].copy_from_slice(&id.to_be_bytes());
        x[2..].copy_from_slice(&index.to_be_bytes());
        Zeroizing::new(kmac256_n::<96>(root, &x, b"xone-pq-key-v1").to_vec())
    } else {
        Zeroizing::new(derive(root, id, index).to_vec())
    }
}

/// The stored secret (the form of `pq_keystore::sizes`) and public key of `id` from `root`, or
/// `None` for an id this tool refuses (KEM, stateful and unknown ids). The secret is cleared on
/// drop; the public key is not secret. ML-DSA: the first 32 derived bytes are the seed. SLH-DSA:
/// the first 3n derived bytes are `SK.seed || SK.prf || PK.seed`, from which the 4n-byte key is
/// computed (FIPS 205 Algorithm 18).
pub fn keypair(root: &[u8; 32], id: u16, index: u32) -> Option<(Zeroizing<Vec<u8>>, Vec<u8>)> {
    let d = derived(root, id, index);
    let secret = by_id!(
        id,
        p,
        Zeroizing::new(d[..32].to_vec()),
        {
            let mut seeds = Zeroizing::new([[0u8; p::N]; 3]);
            for (i, s) in seeds.iter_mut().enumerate() {
                s.copy_from_slice(&d[p::N * i..p::N * (i + 1)]);
            }
            let [sk_seed, sk_prf, pk_seed] = &*seeds;
            let (_, sk) = p::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed);
            Zeroizing::new(Zeroizing::new(sk.into_bytes()).to_vec())
        },
        return None
    );
    let pk = Lab.public_key(id, &secret)?;
    Some((secret, pk))
}

/// Derives the public key from a stored secret: the pair check of the keystore reader. For
/// SLH-DSA the root is recomputed from `SK.seed`, `SK.prf` and `PK.seed` (FIPS 205 Algorithm 18),
/// so a key whose stored `PK.root` is not its own is refused.
struct Lab;
impl PairCheck for Lab {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        by_id!(
            id,
            p,
            Some(
                p::KG::keygen_from_seed(secret.try_into().ok()?)
                    .0
                    .into_bytes()
                    .to_vec()
            ),
            {
                let sk = Zeroizing::new(<[u8; p::SK_LEN]>::try_from(secret).ok()?);
                let mut seeds = Zeroizing::new([[0u8; p::N]; 3]);
                for (i, s) in seeds.iter_mut().enumerate() {
                    s.copy_from_slice(&sk[p::N * i..p::N * (i + 1)]);
                }
                let [sk_seed, sk_prf, pk_seed] = &*seeds;
                let pk = p::KG::keygen_from_seed(sk_seed, sk_prf, pk_seed)
                    .0
                    .into_bytes()
                    .to_vec();
                (sk[2 * p::N..] == pk[..]).then_some(pk)
            },
            None
        )
    }
}

/// Off-chain domains only: this tool never signs a chain message (tx, seal, vote ...).
fn domain(name: &str) -> Result<Domain, String> {
    match name {
        "personal-message" => Ok(Domain::PersonalMessage),
        "typed-data" => Ok(Domain::TypedData),
        _ => Err("--domain must be personal-message or typed-data".into()),
    }
}

/// Signs `msg` with the stored secret of `id`; the FIPS context string is the domain tag.
/// Refuses ids that do not sign (ML-KEM) and every id that is not stateless and reserved.
pub fn sign(id: u16, secret: &[u8], msg: &[u8], d: Domain) -> Result<Vec<u8>, String> {
    sign_with_context(id, secret, msg, d.tag().as_bytes())
}

/// Chain messages: pure mode, EMPTY context, the domain is inside `msg`. Same id rules as `sign`.
pub fn sign_chain(id: u16, secret: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    sign_with_context(id, secret, msg, &[])
}

/// The bytes the PQ part of a chain message signs: for `tx-0x50` the hybrid message `M'` over the
/// transaction preimage (classical id 1, secp256k1 with Keccak-256), for `account` the given
/// message `M` unchanged.
pub fn chain_message(kind: &str, pq_id: u16, msg: &[u8]) -> Result<Vec<u8>, String> {
    match kind {
        "tx-0x50" => Ok(xone_primitives::hybrid_message(
            Domain::TxTyped,
            xone_primitives::AlgorithmId::Secp256k1Keccak as u16,
            pq_id,
            msg,
        )),
        "account" => Ok(msg.to_vec()),
        _ => Err("--kind must be tx-0x50 or account".into()),
    }
}

/// Hedged signing (ML-DSA and SLH-DSA alike) with the stored secret of a storable id.
fn sign_with_context(id: u16, secret: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, String> {
    match id {
        0x0005 => return Err("id 0x0005 is a KEM and does not sign".into()),
        0x0006 => return Err("id 0x0006 is stateful and refused".into()),
        _ => {}
    }
    by_id!(
        id,
        p,
        p::KG::keygen_from_seed(secret.try_into().map_err(|_| "secret length")?)
            .1
            .try_sign(msg, ctx)
            .map(|s| s.to_vec())
            .map_err(|e| e.to_string()),
        {
            let sk =
                Zeroizing::new(<[u8; p::SK_LEN]>::try_from(secret).map_err(|_| "secret length")?);
            p::PrivateKey::try_from_bytes(*sk)
                .map_err(|e| e.to_string())?
                .try_sign(msg, ctx, true)
                .map(|s| s.to_vec())
                .map_err(|_| "signing failed".to_string())
        },
        Err(format!("id {id:#06x} is not a storable PQ id"))
    )
}

/// True only if `sig` verifies for `msg` under `pk` and the domain's context string.
pub fn verify(id: u16, pk: &[u8], msg: &[u8], sig: &[u8], d: Domain) -> bool {
    let ctx = d.tag().as_bytes();
    by_id!(
        id,
        p,
        {
            let (Ok(k), Ok(s)) = (pk.try_into(), sig.try_into()) else {
                return false;
            };
            p::PublicKey::try_from_bytes(k).is_ok_and(|k| k.verify(msg, &s, ctx))
        },
        {
            let (Ok(k), Ok(s)) = (pk.try_into(), sig.try_into()) else {
                return false;
            };
            p::PublicKey::try_from_bytes(k).is_ok_and(|k| k.verify(msg, &s, ctx))
        },
        false
    )
}

fn arg<'a>(a: &'a [String], name: &str) -> Result<&'a str, String> {
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1))
        .map(String::as_str)
        .ok_or_else(|| format!("missing {name}"))
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    alloy_primitives::hex::decode(s.trim()).map_err(|e| e.to_string())
}

fn password() -> Result<Password, String> {
    let p = std::env::var("PQKEY_PASSWORD").map_err(|_| "set PQKEY_PASSWORD")?;
    Ok(Password::new(p.into_bytes()))
}

/// The root and every copy of it (the file text, the decoded bytes) are cleared on drop.
fn read_root(path: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let s = Zeroizing::new(std::fs::read_to_string(path).map_err(|e| e.to_string())?);
    let mut root = Zeroizing::new([0u8; 32]);
    alloy_primitives::hex::decode_to_slice(s.trim(), root.as_mut_slice())
        .map_err(|_| "root file must hold 32 bytes of hex")?;
    Ok(root)
}

fn open(a: &[String]) -> Result<xone_signer::pq_keystore::PqSecret, String> {
    let f = std::fs::read(arg(a, "--key")?).map_err(|e| e.to_string())?;
    decrypt_checked(&f, &password()?, &Lab).map_err(|e| e.to_string())
}

/// Writes the keystore file (mode 0600, never over an existing file), reads it back and opens it
/// with the pair check. A file that does not open is deleted and the error returned, so the tool
/// never reports success for a key whose public key the secret does not derive.
fn write_checked(path: &str, file: &str, password: &Password) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new();
    f.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut f, 0o600);
    f.open(path)
        .and_then(|mut f| f.write_all(file.as_bytes()))
        .map_err(|e| e.to_string())?;
    let back = std::fs::read(path).map_err(|e| e.to_string())?;
    if let Err(e) = decrypt_checked(&back, password, &Lab) {
        let _ = std::fs::remove_file(path);
        return Err(format!("written key did not open, file removed: {e}"));
    }
    Ok(())
}

fn run(a: &[String]) -> Result<(), String> {
    match a.first().map(String::as_str) {
        Some("root") => {
            let mut r = Zeroizing::new([0u8; 32]);
            getrandom::fill(r.as_mut_slice()).map_err(|e| e.to_string())?;
            let h = Zeroizing::new(alloy_primitives::hex::encode(r.as_slice()));
            let mut f = std::fs::OpenOptions::new();
            f.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut f, 0o600);
            let mut f = f.open(arg(a, "--out")?).map_err(|e| e.to_string())?;
            f.write_all(h.as_bytes())
                .and_then(|()| f.write_all(b"\n"))
                .map_err(|e| e.to_string())
        }
        Some("generate") => {
            let id = u16::from_str_radix(arg(a, "--alg")?.trim_start_matches("0x"), 16)
                .map_err(|e| e.to_string())?;
            let index = arg(a, "--index").map_or(Ok(0), |s| s.parse().map_err(|_| "index"))?;
            let root = read_root(arg(a, "--root")?)?;
            let (sk, pk) = keypair(&root, id, index)
                .ok_or_else(|| format!("id {id:#06x} is refused (stateful or not storable)"))?;
            let file =
                encrypt(id, &sk, &pk, &password()?, Kdf::Light).map_err(|e| e.to_string())?;
            write_checked(arg(a, "--out")?, &file, &password()?)?;
            println!(
                "algorithm {id:#06x} public_key_bytes {} index {index}",
                pk.len()
            );
            Ok(())
        }
        Some("info") => {
            // the public key is in the file: no password is needed for it, but the MAC check is
            let s = open(a)?;
            println!(
                "algorithm {:#06x} secret_bytes {} public_key {}",
                s.algorithm,
                s.secret.len(),
                alloy_primitives::hex::encode(&s.public_key)
            );
            Ok(())
        }
        Some("sign") => {
            let s = open(a)?;
            let sig = sign(
                s.algorithm,
                &s.secret,
                &unhex(arg(a, "--msg-hex")?)?,
                domain(arg(a, "--domain")?)?,
            )?;
            println!("{}", alloy_primitives::hex::encode(sig));
            Ok(())
        }
        Some("sign-chain") => {
            if a.iter().any(|x| x == "--domain") {
                return Err("sign-chain takes no --domain: the context is empty".into());
            }
            let s = open(a)?;
            let m = chain_message(
                arg(a, "--kind")?,
                s.algorithm,
                &unhex(arg(a, "--msg-hex")?)?,
            )?;
            let sig = sign_chain(s.algorithm, &s.secret, &m)?;
            println!("{}", alloy_primitives::hex::encode(sig));
            Ok(())
        }
        Some("verify") => {
            let f = std::fs::read(arg(a, "--key")?).map_err(|e| e.to_string())?;
            // verify needs only the public part; read it without the password
            let v: serde_json::Value = serde_json::from_slice(&f).map_err(|e| e.to_string())?;
            let id = v["algorithm"]
                .as_u64()
                .and_then(|x| u16::try_from(x).ok())
                .ok_or("algorithm")?;
            let pk = unhex(v["public_key"].as_str().ok_or("public_key")?)?;
            let ok = verify(
                id,
                &pk,
                &unhex(arg(a, "--msg-hex")?)?,
                &unhex(arg(a, "--sig")?)?,
                domain(arg(a, "--domain")?)?,
            );
            println!("{}", if ok { "valid" } else { "invalid" });
            if ok {
                Ok(())
            } else {
                Err("signature does not verify".into())
            }
        }
        _ => Err(
            "usage: pqkey root|generate|info|sign|sign-chain|verify (see the file header)".into(),
        ),
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&a) {
        eprintln!("pqkey: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const ROOT: [u8; 32] = [0x42; 32];

    fn pw() -> Password {
        Password::new(b"pqkey test".to_vec())
    }

    /// SP 800-185 KMAC256 sample 4 (key 0x40..0x5f, data 00010203, S "My Tagged Application",
    /// 512 bits), from the NIST examples; also reproduced by pycryptodome.
    #[test]
    fn kmac256_matches_the_nist_sample() {
        let key: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
        let got = kmac256(&key, &[0, 1, 2, 3], b"My Tagged Application");
        assert_eq!(
            alloy_primitives::hex::encode(got),
            "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7\
             f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd"
        );
    }

    /// BIP-39 seed of the standard test mnemonic ("abandon" x11 "about", empty passphrase).
    const BIP39_SEED: &str = "5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc1\
        9a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4";

    fn seed() -> [u8; 64] {
        unhex(BIP39_SEED).unwrap().try_into().unwrap()
    }

    /// Pinned with Python pycryptodome (`labs/pq/xcheck/pq-kdf/check.py`).
    #[test]
    fn bip39_root_vector_is_fixed() {
        assert_eq!(
            alloy_primitives::hex::encode(&root_from_bip39_seed(&seed())[..]),
            "a39f145a38283b21ae30d7ddba29a55c01d38a333deed72a41b8f7ac04a426a8"
        );
    }

    /// The root is not the BIP-32 master key or chain code (HMAC-SHA512 "Bitcoin seed"), and a
    /// different label gives a different root. A 64-byte key also needs the computed encodings.
    #[test]
    fn bip39_root_differs_from_bip32_and_depends_on_the_label() {
        use hmac::{Hmac, Mac as _};
        let mut m = Hmac::<sha2::Sha512>::new_from_slice(b"Bitcoin seed").unwrap();
        hmac::Mac::update(&mut m, &seed());
        let i = m.finalize().into_bytes();
        let root = root_from_bip39_seed(&seed());
        assert_ne!(root[..], i[..32]);
        assert_ne!(root[..], i[32..]);
        let other: Zeroizing<[u8; 32]> = kmac256_n(&seed(), b"", b"xone-pq-root-from-bip39-v2");
        assert_ne!(root[..], other[..]);
    }

    #[test]
    fn length_encodings_are_computed() {
        assert_eq!(left_encode(256), [2, 1, 0]);
        assert_eq!(left_encode(512), [2, 2, 0]);
        assert_eq!(left_encode(0), [1, 0]);
        assert_eq!(right_encode(512), [2, 0, 2]);
        assert_eq!(right_encode(256), [1, 0, 2]);
    }

    /// Proposed-rule vectors (not a standard), computed independently with Python pycryptodome:
    /// `KMAC256.new(key=root, data=id.to_bytes(2, "big") + index.to_bytes(4, "big"), mac_len=64,
    /// custom=b"xone-pq-key-v1").hexdigest()`.
    #[test]
    fn derivation_vectors_are_fixed() {
        for (id, index, want) in [
            (
                2,
                0,
                "0c6c6206f2d980ac7d3a7c742975096336c70ee1d9986d7776e098c2d6c5772b\
                 4044440eb906bbd018dd4d19db475a11bf9ad67e1140139fa1f7003974b172ec",
            ),
            (
                3,
                0,
                "a26313782e6875b30ba60ec1aa5dde6b8426a09d4bd7c0038fad869bac22c53d\
                 359da306994bfcb1aa51c535bfca85f31db82ff53e565791ec7a14375872b381",
            ),
            (
                2,
                1,
                "142637dd7662d4a95afc26d6026bf782d4e306262f03eaea9303a03d07383cdb\
                 f1d64fa4483322cb006b2fee77b4213d9cd1342c245bf26118119173a031f52f",
            ),
            (
                4,
                0,
                "bec8bd4d2187cdc90605a09820ea466507670395b277fb7980858680a2815d68\
                 8dc6be4fd6f6345955dfee352288a43c93cdb81e932dcb0dc573641ea339796b",
            ),
        ] {
            let d = derive(&ROOT, id, index);
            assert_eq!(
                alloy_primitives::hex::encode(&d[..]),
                want,
                "id {id} index {index}"
            );
        }
    }

    /// The derived bytes of ids 8 and 0x0b to 0x15 at index 0: the 512-bit output of id 8 and the
    /// 768-bit output of the SLH-DSA sets other than 0x0004 (`derived`). Proposed-rule vectors (not a
    /// standard), computed independently with Python pycryptodome:
    /// `KMAC256.new(key=root, data=id.to_bytes(2, "big") + index.to_bytes(4, "big"), mac_len=64 or 96,
    /// custom=b"xone-pq-key-v1").hexdigest()`. A change of the label, of L or of the input layout
    /// fails here, before it can orphan a key that `docs/pq/key-tooling.md` says derives again.
    #[test]
    fn derivation_vectors_of_ids_8_and_11_to_21_are_fixed() {
        for (id, want) in [
            (
                0x0008,
                "d32cf88cc8131658207d846237335c8474ad89e5e2225bd477c5625cfa819058\
                 8ea1b869e3d67df98d7c050b82b1ff8693b3d30da12ef861d6efc78c892ae7dc",
            ),
            (
                0x000b,
                "a6e73e0b3c732528e4ba570a491cf2a93db55da108f8921815f72d5beeadbce7\
                 eaa00c4b691ff0a5550aed88a6f36d5f575ae53b67b5324047541f32f1d27edf\
                 5139b5235d95e65365549db3e25217122135a0932d4273ddb8830d1ac55ce8f8",
            ),
            (
                0x000c,
                "8112391602f0b542ae64f56c494d07ced00bf8e83ae46f479418ca30cc81d41f\
                 f280454f9e82e7af1d572b1bf1302ac379daea952fe8d21b339ee7eaa1faf1ac\
                 7945221949d9383e89191e7227395803e7ce1d0d4eb99eee6fe3f13e68c1666f",
            ),
            (
                0x000d,
                "1ae14369e5191a6072c019d8bab09d8ecd792e27729ba98c86728a79bf22d123\
                 c124e974766964becb5b483bbe1af946a07680a14133f2772afb4b1aa333732c\
                 f577d69e7d4216166c2f6562ec2bf02bb76d355e01fc5cac6133a0ae425cc7dc",
            ),
            (
                0x000e,
                "b0f0b7df7f838111990bf8e4cc90fd0c515c6ec48b25cf4e1052490ccf8898c4\
                 cc4f648a608a0b55fd59f6024d48d889092335e0744a171da30dba41f011e31e\
                 b681bcafd363215b51e668ffa67b0f3397329ca4df15f429b1c7ff27600937a3",
            ),
            (
                0x000f,
                "3c93cf08ecc52e7ab768ee6d24a41d4a943e775e2b6507fc6c2bcb583d08dad1\
                 2945d8394015a7956a7de5f33204eeb65e15e4197ecef1e00457d42f2e36b866\
                 64f08395ec793e9e9ad78f8c956ec764cf46939afe1947cbe40fdda637dbe6a3",
            ),
            (
                0x0010,
                "e79e79151f0d734a61aec0ae980a7d74383dfb5ed2bbccf41739c565a1a8cbda\
                 1b978576ca2ccc4c15bf0800e383e724f316621352c96a4f79bce36e2ed49450\
                 07e103d7a5e3142ab8ef46a3be87a5ab2804dca35f69bee6b6a84f75b2292d6c",
            ),
            (
                0x0011,
                "61b3db5ea172642e710d0563e94297ee833d1628564365cec8bcbac543ab2043\
                 e5151a0e3f3b0dcc9896ba21554d52074d71c989798b6242fd38b9782f6327b0\
                 73bb39b7ff82a458f9bd84b1ab8967d569248d5d0455d15510b489f98bf23b53",
            ),
            (
                0x0012,
                "8be8d355d455cf73a0dff132c4df2f4bbf12a61b23d3ebfe680f0c569f2bcc18\
                 c6b21b1b98982b5ff37919ed8ad56c0bca43dbfd1a7c1190080d252f919a7dd6\
                 fcf70a1f383a8f8b9589b19a22f9c4915ace30fad39303840967377064e04f84",
            ),
            (
                0x0013,
                "286968061d61d1532c59c03e9c2820853b3822a917e89cca42cef6d9cf8d2861\
                 b06029f45ef02b37ebf996622861788f443f478956b9cd0582b1552424a32ca0\
                 7f76ed6e47d5bc90e157941294e5284ae5ae8e9173cc42a459f80d366c2da714",
            ),
            (
                0x0014,
                "bfe0eb0816d27a817440d8146b5e93f2711e70d2d8785885b64663015a50828e\
                 4791c4b59f01027ab33cb0a20a3f9ef71d5cf4192302b24a339acd4eb73700cf\
                 aa8456ec92a42102deba6b48754469626453e5c303c5463c6aa1858eb5906ff4",
            ),
            (
                0x0015,
                "1bc73bbcad02188b646b2680d77aac2b835426aab3a0a055ab43507aa5dbdb40\
                 85137af5c14ac50175dcf2e154f64a9566ee96c2f57f5576e2dcb6ee0d9c5c35\
                 75b31a89dfb413efcfcf50aa3f08bf57890e025ddcc94e44fb6303655047e130",
            ),
        ] {
            assert_eq!(
                alloy_primitives::hex::encode(&derived(&ROOT, id, 0)[..]),
                want,
                "id {id:#06x}"
            );
        }
    }

    /// The lab's primary ML-DSA crate wipes its signing key on drop: this does not compile
    /// without its `zeroize` feature (`docs/pq/implementations.md` section 6, row R1).
    #[test]
    fn the_primary_ml_dsa_signing_key_is_zeroize_on_drop() {
        fn zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        zeroize_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
    }

    /// One secret, two schemes (and two indexes): unrelated secrets and public keys.
    #[test]
    fn one_root_two_schemes_give_unrelated_keys() {
        let (s2, p2) = keypair(&ROOT, 0x0002, 0).unwrap();
        let (s3, p3) = keypair(&ROOT, 0x0003, 0).unwrap();
        let (s2b, p2b) = keypair(&ROOT, 0x0002, 1).unwrap();
        assert_ne!(s2, s3);
        assert_ne!(p2[..32], p3[..32]);
        assert_ne!((&s2, &p2), (&s2b, &p2b));
        assert_eq!(keypair(&ROOT, 0x0002, 0).unwrap(), (s2.clone(), p2));
        // the derived bytes do not contain the root
        assert!(!s2.windows(32).any(|w| w == ROOT));
        // a different root changes everything
        assert_ne!(keypair(&[0x43; 32], 0x0002, 0).unwrap().0, s2);
    }

    /// The read-back after a write refuses and deletes a file whose public key the secret does
    /// not derive, and keeps a good one.
    #[test]
    fn write_checked_deletes_a_file_with_a_wrong_public_key() {
        let dir = std::env::temp_dir().join(format!("pqkey-wc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (sk, pk) = keypair(&ROOT, 0x0002, 0).unwrap();
        let mut bad_pk = pk.clone();
        bad_pk[0] ^= 1;
        let good = dir.join("good.json");
        let bad = dir.join("bad.json");
        let f = encrypt(0x0002, &sk, &pk, &pw(), Kdf::Light).unwrap();
        write_checked(good.to_str().unwrap(), &f, &pw()).unwrap();
        let f = encrypt(0x0002, &sk, &bad_pk, &pw(), Kdf::Light).unwrap();
        let e = write_checked(bad.to_str().unwrap(), &f, &pw()).unwrap_err();
        assert!(e.contains("key pair mismatch"), "{e}");
        assert!(good.exists() && !bad.exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mldsa65_round_trips_and_the_shipping_reader_opens_the_file() {
        let (sk, pk) = keypair(&ROOT, 0x0002, 0).unwrap();
        let file = encrypt(0x0002, &sk, &pk, &pw(), Kdf::Light).unwrap();
        // the reader from the shipping crate, with the pair check
        let s = decrypt_checked(file.as_bytes(), &pw(), &Lab).unwrap();
        assert_eq!((s.algorithm, s.secret.as_slice()), (0x0002, sk.as_slice()));
        for d in [Domain::PersonalMessage, Domain::TypedData] {
            let sig = sign(s.algorithm, &s.secret, b"hello", d).unwrap();
            assert!(verify(0x0002, &s.public_key, b"hello", &sig, d));
            assert!(!verify(0x0002, &s.public_key, b"hellp", &sig, d));
        }
        // the domain is the context: a signature for one domain is not valid for the other
        let sig = sign(0x0002, &sk, b"hello", Domain::PersonalMessage).unwrap();
        assert!(!verify(0x0002, &pk, b"hello", &sig, Domain::TypedData));
        // ML-DSA-87 too
        let (sk, pk) = keypair(&ROOT, 0x0003, 0).unwrap();
        let sig = sign(0x0003, &sk, b"m", Domain::TypedData).unwrap();
        assert!(verify(0x0003, &pk, b"m", &sig, Domain::TypedData));
    }

    /// The signing-variant rule (docs/pq/algorithm-ids.md): `sign` is hedged, so two signatures
    /// of one message under one key differ, and both verify (a verifier accepts either variant).
    #[test]
    fn signing_is_hedged_for_the_mldsa_ids() {
        for id in [0x0002, 0x0003] {
            let (sk, pk) = keypair(&ROOT, id, 0).unwrap();
            let d = Domain::PersonalMessage;
            let (a, b) = (
                sign(id, &sk, b"m", d).unwrap(),
                sign(id, &sk, b"m", d).unwrap(),
            );
            assert_ne!(a, b, "{id:#06x}: signing is deterministic");
            assert!(verify(id, &pk, b"m", &a, d) && verify(id, &pk, b"m", &b, d));
        }
    }

    #[test]
    fn chain_signing_refuses_kem_stateful_and_unknown() {
        for id in [0x0005u16, 0x0006, 0x0001, 0x00ff] {
            assert!(sign_chain(id, &[0; 32], b"m").is_err(), "{id:#06x}");
        }
        assert!(chain_message("tx-0x99", 2, b"m").is_err());
        assert_eq!(chain_message("account", 2, b"m").unwrap(), b"m");
    }

    #[test]
    fn kem_stateful_and_unknown_ids_are_refused() {
        for id in [0x0000, 0x0001, 0x0005, 0x0006, 0xf000] {
            assert!(keypair(&ROOT, id, 0).is_none(), "{id:#06x}");
            assert!(sign(id, &[0; 32], b"m", Domain::TypedData).is_err());
            assert!(!verify(id, &[0; 32], b"m", &[0; 64], Domain::TypedData));
        }
        // the keystore refuses to store leanXMSS even if the tool were asked
        assert!(encrypt(0x0006, &[1; 32], &[2; 32], &pw(), Kdf::Light).is_err());
        // chain domains are not offered
        assert!(domain("vote-v2").is_err());
    }

    #[test]
    fn generate_refuses_ml_kem_without_creating_a_keystore() {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "pqkey-test-{}",
            alloy_primitives::hex::encode(nonce)
        ));
        std::fs::create_dir(&dir).unwrap();
        let root = dir.join("root");
        let output = dir.join("key.json");
        std::fs::write(&root, alloy_primitives::hex::encode(ROOT)).unwrap();
        let args = [
            "generate",
            "--root",
            root.to_str().unwrap(),
            "--alg",
            "5",
            "--out",
            output.to_str().unwrap(),
        ]
        .map(str::to_owned);

        let result = run(&args);
        let exists = output.exists();
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(
            result.unwrap_err(),
            "id 0x0005 is refused (stateful or not storable)"
        );
        assert!(!exists);
    }

    /// Compile-time check: each secret the tool holds is in a type that clears it on drop.
    fn zeroizing<T: zeroize::Zeroize>(_: &Zeroizing<T>) {}

    /// The secret return types are `Zeroizing` (FIPS 204 s.3.6.3): the derived seed, the root
    /// read from its file and the stored secret of a key pair. The public key stays a plain `Vec`.
    #[test]
    fn secret_values_are_zeroizing() {
        zeroizing::<[u8; 64]>(&derive(&ROOT, 0x0002, 0));
        let (sk, pk): (Zeroizing<Vec<u8>>, Vec<u8>) = keypair(&ROOT, 0x0002, 0).unwrap();
        zeroizing::<Vec<u8>>(&sk);
        assert_eq!(pk.len(), 1_952);

        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "pqkey-root-test-{}",
            alloy_primitives::hex::encode(nonce)
        ));
        std::fs::create_dir(&dir).unwrap();
        let good = dir.join("root");
        let short = dir.join("short");
        std::fs::write(&good, format!("{}\n", alloy_primitives::hex::encode(ROOT))).unwrap();
        std::fs::write(&short, alloy_primitives::hex::encode([0x42; 31])).unwrap();
        let root = read_root(good.to_str().unwrap());
        let bad = read_root(short.to_str().unwrap());
        std::fs::remove_dir_all(dir).unwrap();
        let root = root.unwrap();
        zeroizing::<[u8; 32]>(&root);
        assert_eq!(*root, ROOT);
        assert_eq!(bad.unwrap_err(), "root file must hold 32 bytes of hex");
    }

    /// Every storable id (ML-DSA-44, -65, -87 and the twelve SLH-DSA sets): the key pair has the
    /// keystore's lengths, the file opens with the pair check, a chain signature verifies under
    /// the empty context and the scheme's own verifier, and one changed byte does not. fips205 is
    /// built at opt-level 3 in the dev profile (root `Cargo.toml`), so the twelve sets sign quickly.
    #[test]
    fn every_storable_id_generates_opens_and_signs() {
        use xone_signer::pq_keystore::{sizes, STORABLE};
        for id in STORABLE {
            let (sk, pk) = keypair(&ROOT, id, 0).unwrap();
            assert_eq!(sizes(id), Some((sk.len(), pk.len())), "{id:#06x}");
            let f = encrypt(id, &sk, &pk, &pw(), Kdf::Light).unwrap();
            let s = decrypt_checked(f.as_bytes(), &pw(), &Lab).unwrap();
            assert_eq!((s.algorithm, &s.public_key), (id, &pk), "{id:#06x}");
            let sig = sign(id, &s.secret, b"m", Domain::TypedData).unwrap();
            assert_eq!(
                Some(sig.len()),
                xone_primitives::pq_sizes(id).map(|z| z.signature),
                "{id:#06x}"
            );
            assert!(verify(id, &pk, b"m", &sig, Domain::TypedData), "{id:#06x}");
            assert!(!verify(id, &pk, b"n", &sig, Domain::TypedData), "{id:#06x}");
            // a stored key whose last byte (PK.root for SLH-DSA, the public key for ML-DSA) is
            // changed is no key pair
            let mut bad = pk.clone();
            *bad.last_mut().unwrap() ^= 1;
            let f = encrypt(id, &sk, &bad, &pw(), Kdf::Light).unwrap();
            assert!(
                decrypt_checked(f.as_bytes(), &pw(), &Lab).is_err(),
                "{id:#06x}"
            );
            // a stored secret whose last byte is changed, with the right public key beside it: for
            // SLH-DSA that byte is the PK.root inside the secret, which only the embedded-root
            // comparison sees (the key derived from the three seeds is unchanged); for ML-DSA it is
            // the seed, so the derived key differs
            let mut bad_sk = sk.clone();
            *bad_sk.last_mut().unwrap() ^= 1;
            let f = encrypt(id, &bad_sk, &pk, &pw(), Kdf::Light).unwrap();
            assert!(
                decrypt_checked(f.as_bytes(), &pw(), &Lab).is_err(),
                "secret {id:#06x}"
            );
        }
        // the 768-bit rule of ids 11 to 21 leaves the 512-bit output of id 4 as it was (this asserts
        // id 4 only; `derivation_vectors_are_fixed` pins ids 2 and 3)
        assert_eq!(
            &derived(&ROOT, 0x0004, 0)[..],
            &derive(&ROOT, 0x0004, 0)[..]
        );
        assert_eq!(derived(&ROOT, 0x000e, 0).len(), 96);
        assert_ne!(
            &derived(&ROOT, 0x000e, 0)[..64],
            &derive(&ROOT, 0x000e, 0)[..]
        );
    }

    /// SLH-DSA signing is hedged (FIPS 205 Algorithm 22 with a fresh `opt_rand`), as `sign` says:
    /// two signatures by one key over one message differ, and both verify. Deterministic signing
    /// (`opt_rand = PK.seed`) would give the same bytes twice. SLH-DSA-SHA2-128f, the fastest set.
    #[test]
    fn slh_dsa_signing_is_hedged() {
        let id = 0x000b;
        let (sk, pk) = keypair(&ROOT, id, 0).unwrap();
        let a = sign(id, &sk, b"m", Domain::TypedData).unwrap();
        let b = sign(id, &sk, b"m", Domain::TypedData).unwrap();
        assert_ne!(a, b);
        assert!(verify(id, &pk, b"m", &a, Domain::TypedData));
        assert!(verify(id, &pk, b"m", &b, Domain::TypedData));
    }

    /// The same SLH-DSA path, slow unoptimised: `-- --ignored`.
    #[test]
    #[ignore = "SLH-DSA-SHA2-128s key generation takes about a minute in a debug build"]
    fn slh_dsa_round_trips() {
        let (sk, pk) = keypair(&ROOT, 0x0004, 0).unwrap();
        let sig = sign(0x0004, &sk, b"m", Domain::PersonalMessage).unwrap();
        assert!(verify(0x0004, &pk, b"m", &sig, Domain::PersonalMessage));
        // hedged: a second signature of the same message differs and verifies
        let again = sign(0x0004, &sk, b"m", Domain::PersonalMessage).unwrap();
        assert_ne!(sig, again, "SLH-DSA signing is deterministic");
        assert!(verify(0x0004, &pk, b"m", &again, Domain::PersonalMessage));
    }
}
