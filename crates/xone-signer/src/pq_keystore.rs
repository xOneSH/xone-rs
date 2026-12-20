//! PQ keystore groundwork: a keystore file for a labelled PQ secret (`docs/pq/keystore.md`). Nothing
//! in the node loads it: no PQ id is active (`never_active`), and no command writes one yet. It
//! exists so the format, the KDF and the backup path are fixed and tested before activation.
//!
//! The file is not a v3 keystore: `version` is the string `"xone-pq-2"`, so the v3 reader
//! refuses it, and the algorithm id and public key are bound into the MAC, so a relabelled file
//! fails to open. The writer makes one format: scrypt with a 64 B key, AES-256-CTR, a 256-bit MAC
//! key. The reader also opens `xone-pq-1`, the format GP5 `geth account pq-keygen` writes and
//! every QNet 5051 validator key was made in: scrypt with a 32 B key, AES-128-CTR, and
//! `keccak256(dk[16..32] || ciphertext || "xone-pq-1" || algorithm || public_key)` as the MAC.
//! That MAC does not bind the iv, so a pq-1 file is opened only through `decrypt_checked`, whose
//! pair check refuses a secret that does not derive the stored public key. `convert` rewrites a
//! pq-1 file as pq-2.

use alloy_primitives::{hex, keccak256, B256};
use ctr::cipher::{KeyIvInit, StreamCipher};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::keystore_dir::{random, uuid_v4, Kdf};
use crate::local_keystore::KeystoreError;
use crate::secret::Password;

/// The `version` field of a PQ keystore file the writer makes.
pub const PQ_KEYSTORE_VERSION: &str = "xone-pq-2";

/// The first format (AES-128-CTR, a 32 B scrypt key), as GP5 geth writes it. Read, never written.
pub const PQ_KEYSTORE_V1: &str = "xone-pq-1";
const DKLEN_V1: usize = 32;
const CIPHER_V1: &str = "aes-128-ctr";

/// scrypt `dklen`: the first half is the AES-256 key, the second half the MAC key.
const DKLEN: usize = 64;
const CIPHER: &str = "aes-256-ctr";

/// The lab-local keystore tag of the 144-bit leanXMSS profile (36-byte public key, 1,894-byte
/// signature). It is not a reserved id of the algorithm registry (`docs/pq/algorithm-ids.md`). Only a
/// `pq-profiles-lab` build stores it. `0x0006` is the older profile and is
/// never storable; `algorithm_name`, `sizes` and `xone_primitives::pq_sizes` do not know this id.
#[cfg(feature = "pq-profiles-lab")]
pub const LEAN_XMSS_144_ID: u16 = 0x0007;
#[cfg(feature = "pq-profiles-lab")]
const LEAN_XMSS_144_NAME: &str = "leanXMSS-Keccak256-144";
/// Stored secret of the lab row: the 32-byte seed, then the first and last leaf as big-endian `u32`.
#[cfg(feature = "pq-profiles-lab")]
pub const LEAN_XMSS_144_SECRET: usize = 40;

/// The lab-local keystore tag of the 160-bit leanXMSS profile (leanEthereum/leanVM#1182: 40-byte public key,
/// 2,264-byte signature). Like [`LEAN_XMSS_144_ID`] it is not a reserved id of the algorithm registry
/// (`docs/pq/algorithm-ids.md` lists 22 as unassigned). The stored secret has the 144-bit layout: the
/// 32-byte seed, then the first and last leaf as big-endian `u32`.
pub const LEAN_XMSS_160_ID: u16 = 0x0016;
const LEAN_XMSS_160_NAME: &str = "leanXMSS-Keccak256-160";
/// Stored secret length of leanXMSS-160 (`0x0016`): 32-byte seed + 4-byte first leaf + 4-byte last leaf.
pub const LEAN_XMSS_160_SECRET: usize = 40;

/// Falcon-512 (round 3), the scheme table's id. Only a `pq-profiles-lab` build stores it (the profile row's
/// `ecdsa+falcon512` pair): `algorithm_name` and `sizes` do not know it. The stored secret is the 32-byte
/// seed of `xone_pq_profile::keys::FalconKey::from_seed`.
#[cfg(feature = "pq-profiles-lab")]
pub const FALCON_512_ID: u16 = 0x0009;

/// Falcon-1024 (round 3), the scheme table's id. Only a `pq-profiles-lab` build stores it (the profile row's
/// `ecdsa+falcon1024` pair), as for [`FALCON_512_ID`]. The stored secret is the 32-byte seed of
/// `xone_pq_profile::keys::Falcon1024Key::from_seed`.
#[cfg(feature = "pq-profiles-lab")]
pub const FALCON_1024_ID: u16 = 0x000a;

/// What a file may carry: the reserved ids, and in a lab build the ids above.
fn stored_name(id: u16) -> Option<&'static str> {
    #[cfg(feature = "pq-profiles-lab")]
    if id == LEAN_XMSS_144_ID {
        return Some(LEAN_XMSS_144_NAME);
    }

    #[cfg(feature = "pq-profiles-lab")]
    if id == FALCON_512_ID {
        return Some("Falcon-512");
    }
    #[cfg(feature = "pq-profiles-lab")]
    if id == FALCON_1024_ID {
        return Some("Falcon-1024");
    }
    algorithm_name(id)
}

/// `(secret, public key)` lengths of a storable id; see [`stored_name`].
fn stored_sizes(id: u16) -> Option<(usize, usize)> {
    #[cfg(feature = "pq-profiles-lab")]
    if id == LEAN_XMSS_144_ID {
        return Some((LEAN_XMSS_144_SECRET, xone_pq_profile::LEAN_XMSS_SIZES.0));
    }

    #[cfg(feature = "pq-profiles-lab")]
    if id == FALCON_512_ID {
        return Some((32, xone_pq_profile::pair::FALCON512_PUB_KEY_SIZE));
    }
    #[cfg(feature = "pq-profiles-lab")]
    if id == FALCON_1024_ID {
        return Some((32, xone_pq_profile::pair::FALCON1024_PUB_KEY_SIZE));
    }
    sizes(id)
}

/// The names of the reserved signature ids this keystore can store.
pub fn algorithm_name(id: u16) -> Option<&'static str> {
    Some(match id {
        0x0002 => "ML-DSA-65",
        0x0003 => "ML-DSA-87",
        0x0004 => "SLH-DSA-SHA2-128s",
        0x0008 => "ML-DSA-44",
        0x000b => "SLH-DSA-SHA2-128f",
        0x000c => "SLH-DSA-SHA2-192s",
        0x000d => "SLH-DSA-SHA2-192f",
        0x000e => "SLH-DSA-SHA2-256s",
        0x000f => "SLH-DSA-SHA2-256f",
        0x0010 => "SLH-DSA-SHAKE-128s",
        0x0011 => "SLH-DSA-SHAKE-128f",
        0x0012 => "SLH-DSA-SHAKE-192s",
        0x0013 => "SLH-DSA-SHAKE-192f",
        0x0014 => "SLH-DSA-SHAKE-256s",
        0x0015 => "SLH-DSA-SHAKE-256f",
        LEAN_XMSS_160_ID => LEAN_XMSS_160_NAME,
        _ => return None,
    })
}

/// The stored secret length and the public key length of a reserved PQ id, in bytes: the seed
/// for ML-DSA (xi, 32 B, FIPS 204 Algorithm 6: ids 2, 3 and 8) and the full secret key for SLH-DSA
/// (FIPS 205 Table 2: SK.seed || SK.prf || PK.seed || PK.root, 4n = twice the public key: 64 B for
/// the 128 sets, 96 B for 192, 128 B for 256; ids 4 and 11 to 21). The public key length is
/// `xone_primitives::pq_sizes`; this table keeps only the secret length, which is also the gate
/// for what is storable (`pq_sizes` has rows for `0x0006`, `0x0009` and `0x000a`, the keystore has
/// none).
pub fn sizes(id: u16) -> Option<(usize, usize)> {
    let public_key = xone_primitives::pq_sizes(id)?.public_key;
    let secret = match id {
        0x0002 | 0x0003 | 0x0008 => 32,
        0x0004 | 0x000b..=0x0015 => 2 * public_key,
        LEAN_XMSS_160_ID => LEAN_XMSS_160_SECRET,
        _ => return None,
    };
    Some((secret, public_key))
}

/// Every id [`sizes`] stores, in order.
pub const STORABLE: [u16; 16] = [
    0x0002, 0x0003, 0x0004, 0x0008, 0x000b, 0x000c, 0x000d, 0x000e, 0x000f, 0x0010, 0x0011, 0x0012,
    0x0013, 0x0014, 0x0015, 0x0016,
];

/// Derives the public key of a stored secret. The shipping tree has no PQ crate yet, so the caller
/// supplies this (`labs/pq/tests/pq_keystore_pair.rs` uses `fips204` and `fips205`).
pub trait PairCheck {
    /// The public key of `secret` (in the stored form of `sizes(id)`) for `id`, or `None` when the
    /// secret does not derive a key.
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>>;
}

/// The pair check of a `pq-profiles-lab` build: rebuilds the key from the stored secret and returns
/// its public key. The lab-local tag `0x0007` (seed, first leaf, last leaf) rebuilds the pruned leanXMSS key, which
/// fails for an empty range; `0x0002` derives the ML-DSA-65 key from its seed, `0x0009` the Falcon-512 key
/// from its seed. Other ids: `None`.
#[cfg(feature = "pq-profiles-lab")]
pub struct ProfilePairCheck;

#[cfg(feature = "pq-profiles-lab")]
impl PairCheck for ProfilePairCheck {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        use xone_pq_profile::keys::{Falcon1024Key, FalconKey, LeanKey, MlDsaKey, PqSigningKey};
        match id {
            LEAN_XMSS_144_ID => {
                let (seed, range) = secret.split_at_checked(32)?;
                let seed: [u8; 32] = seed.try_into().ok()?;
                let lo = u32::from_be_bytes(range.get(..4)?.try_into().ok()?);
                let hi = u32::from_be_bytes(range.get(4..)?.try_into().ok()?);
                Some(LeanKey::pruned(&seed, lo, hi)?.public_key())
            }
            LEAN_XMSS_160_ID => {
                let (seed, range) = secret.split_at_checked(32)?;
                let seed: [u8; 32] = seed.try_into().ok()?;
                let lo = u32::from_be_bytes(range.get(..4)?.try_into().ok()?);
                let hi = u32::from_be_bytes(range.get(4..)?.try_into().ok()?);
                Some(xone_pq_profile::keys::LeanKey160::pruned(&seed, lo, hi)?.public_key())
            }
            0x0002 => Some(MlDsaKey::from_seed(secret.try_into().ok()?).public_key()),
            FALCON_512_ID => Some(FalconKey::from_seed(secret.try_into().ok()?).public_key()),
            FALCON_1024_ID => Some(Falcon1024Key::from_seed(secret.try_into().ok()?).public_key()),
            _ => None,
        }
    }
}

/// The pair check of a leanXMSS key whose tree cache (`LeanKey::cache`, public: the leaf range and one
/// level of the tree) is stored beside the keystore file, so a key over many leaves opens without hashing
/// every one-time key again. The cache must hash to `public_key`, and the stored seed and leaf range must
/// give that key's public parameter; the secret's leaf range must be the cache's. Other ids fall back to
/// [`ProfilePairCheck`]. `public_key` is the file's label ([`stored_public_key`]), bound into the pq-2 MAC.
#[cfg(feature = "pq-profiles-lab")]
pub struct CachedLeanPairCheck<'a> {
    pub public_key: &'a [u8],
    pub cache: &'a [u8],
}

#[cfg(feature = "pq-profiles-lab")]
impl PairCheck for CachedLeanPairCheck<'_> {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        use xone_pq_profile::keys::{LeanKey, PqSigningKey};
        if id != LEAN_XMSS_144_ID && id != LEAN_XMSS_160_ID {
            return ProfilePairCheck.public_key(id, secret);
        }
        let (seed, range) = secret.split_at_checked(32)?;
        let seed: [u8; 32] = seed.try_into().ok()?;
        let lo = u32::from_be_bytes(range.get(..4)?.try_into().ok()?);
        let hi = u32::from_be_bytes(range.get(4..)?.try_into().ok()?);
        let (range, pk) = if id == LEAN_XMSS_160_ID {
            let key =
                xone_pq_profile::keys::LeanKey160::from_cache(&seed, self.public_key, self.cache)?;
            (key.key_range(), key.public_key())
        } else {
            let key = LeanKey::from_cache(&seed, self.public_key, self.cache)?;
            (key.key_range(), key.public_key())
        };
        (range == (lo, hi)).then_some(pk)
    }
}

/// The public key a PQ keystore file is labelled with, read without the password. It is not
/// trusted on its own: [`decrypt_checked`] still checks the MAC (pq-2) and the pair.
pub fn stored_public_key(json: &[u8]) -> Result<Vec<u8>, KeystoreError> {
    let f: PqFile =
        serde_json::from_slice(json).map_err(|_| KeystoreError::Malformed("PQ keystore JSON"))?;
    hex::decode(f.public_key.trim_start_matches("0x"))
        .map_err(|_| KeystoreError::Malformed("public key hex"))
}

/// A decrypted PQ secret and its label.
pub struct PqSecret {
    pub algorithm: u16,
    pub public_key: Vec<u8>,
    pub secret: Zeroizing<Vec<u8>>,
}

#[derive(Deserialize)]
struct PqFile {
    version: String,
    algorithm: u16,
    algorithm_name: String,
    public_key: String,
    crypto: Crypto,
}

#[derive(Deserialize)]
struct Crypto {
    cipher: String,
    ciphertext: String,
    cipherparams: CipherParams,
    kdf: String,
    kdfparams: KdfParams,
    mac: String,
}

#[derive(Deserialize)]
struct CipherParams {
    iv: String,
}

#[derive(Deserialize)]
struct KdfParams {
    dklen: u64,
    n: u64,
    r: u32,
    p: u32,
    salt: String,
}

/// pq-2: `keccak256(mac_key || iv || ciphertext || version || algorithm (u16 BE) || public_key)`,
/// where `mac_key` is `dk[32..]`. pq-1 (`dk` of 32 B): the same without the iv, `mac_key` `dk[16..]`.
fn mac(dk: &[u8], iv: &[u8], ct: &[u8], algorithm: u16, public_key: &[u8]) -> B256 {
    let v1 = dk.len() == DKLEN_V1;
    let mut input = Zeroizing::new(Vec::new());
    input.extend_from_slice(&dk[dk.len() / 2..]);
    if !v1 {
        input.extend_from_slice(iv);
    }
    input.extend_from_slice(ct);
    input.extend_from_slice(
        if v1 {
            PQ_KEYSTORE_V1
        } else {
            PQ_KEYSTORE_VERSION
        }
        .as_bytes(),
    );
    input.extend_from_slice(&algorithm.to_be_bytes());
    input.extend_from_slice(public_key);
    keccak256(input.as_slice())
}

fn derive(
    password: &Password,
    salt: &[u8],
    log_n: u8,
    r: u32,
    p: u32,
    dklen: usize,
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let params = scrypt::Params::new(log_n, r, p, scrypt::Params::RECOMMENDED_LEN)
        .map_err(|_| KeystoreError::Malformed("scrypt parameters out of range"))?;
    let mut dk = Zeroizing::new(vec![0u8; dklen]);
    scrypt::scrypt(password.as_bytes(), salt, &params, dk.as_mut_slice())
        .map_err(|_| KeystoreError::Malformed("scrypt output length"))?;
    Ok(dk)
}

/// AES-CTR with the first half of `dk`: AES-256 for pq-2, AES-128 for pq-1 (`dk` of 32 B).
fn ctr(dk: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), KeystoreError> {
    let key = &dk[..dk.len() / 2];
    let bad = |_| KeystoreError::Malformed("iv length");
    if dk.len() == DKLEN_V1 {
        ctr::Ctr128BE::<aes::Aes128>::new_from_slices(key, iv)
            .map_err(bad)?
            .apply_keystream(data);
    } else {
        ctr::Ctr128BE::<aes::Aes256>::new_from_slices(key, iv)
            .map_err(bad)?
            .apply_keystream(data);
    }
    Ok(())
}

/// Encrypts `secret` of the reserved PQ scheme `algorithm` with its `public_key` as the label.
pub fn encrypt(
    algorithm: u16,
    secret: &[u8],
    public_key: &[u8],
    password: &Password,
    kdf: Kdf,
) -> Result<String, KeystoreError> {
    let name = stored_name(algorithm).ok_or(KeystoreError::Malformed("not a PQ algorithm id"))?;
    if stored_sizes(algorithm) != Some((secret.len(), public_key.len())) {
        return Err(KeystoreError::Malformed("PQ secret or public key length"));
    }
    let (log_n, r, p) = kdf.params();
    let salt: [u8; 32] = random()?;
    let iv: [u8; 16] = random()?;
    let dk = derive(password, &salt, log_n, r, p, DKLEN)?;
    let mut ct = secret.to_vec();
    ctr(dk.as_slice(), &iv, &mut ct)?;
    let mac = mac(&dk, &iv, &ct, algorithm, public_key);
    Ok(json!({
        "version": PQ_KEYSTORE_VERSION,
        "algorithm": algorithm,
        "algorithm_name": name,
        "public_key": hex::encode(public_key),
        "crypto": {
            "cipher": CIPHER,
            "ciphertext": hex::encode(&ct),
            "cipherparams": {"iv": hex::encode(iv)},
            "kdf": "scrypt",
            "kdfparams": {"dklen": DKLEN, "n": 1u64 << log_n, "p": p, "r": r, "salt": hex::encode(salt)},
            "mac": hex::encode(mac),
        },
        "id": uuid_v4()?,
    })
    .to_string())
}

fn unhex(s: &str, what: &'static str) -> Result<Vec<u8>, KeystoreError> {
    hex::decode(s).map_err(|_| KeystoreError::Malformed(what))
}

/// Opens a PQ keystore file and checks that the public key belongs to the secret: `check` derives
/// it from the secret on open (pairwise consistency; a file with a valid MAC and a wrong public key
/// is refused as `Malformed("key pair mismatch")`).
pub fn decrypt_checked(
    json: &[u8],
    password: &Password,
    check: &dyn PairCheck,
) -> Result<PqSecret, KeystoreError> {
    let s = decrypt(json, password)?;
    match check.public_key(s.algorithm, &s.secret) {
        Some(pk) if pk == s.public_key => Ok(s),
        _ => Err(KeystoreError::Malformed("key pair mismatch")),
    }
}

/// Rewrites a PQ keystore file (pq-1 or pq-2) as pq-2 under the same password: it is opened with
/// the pair check, then encrypted again with a new salt and iv.
pub fn convert(
    json: &[u8],
    password: &Password,
    check: &dyn PairCheck,
    kdf: Kdf,
) -> Result<String, KeystoreError> {
    let s = decrypt_checked(json, password, check)?;
    encrypt(s.algorithm, &s.secret, &s.public_key, password, kdf)
}

/// Opens a PQ keystore file. The MAC (which binds the iv, the ciphertext and the label) is checked
/// before any decryption. The lengths are exact for the id, but the public key is **not** checked
/// against the secret: `decrypt_checked` is the only public reader.
fn decrypt(json: &[u8], password: &Password) -> Result<PqSecret, KeystoreError> {
    if json.len() > 64 * 1024 {
        return Err(KeystoreError::ResourcePolicy("file too large"));
    }
    let f: PqFile = serde_json::from_slice(json)
        .map_err(|_| KeystoreError::Malformed("not a PQ keystore file"))?;
    let (cipher, dklen) = match f.version.as_str() {
        PQ_KEYSTORE_VERSION => (CIPHER, DKLEN),
        PQ_KEYSTORE_V1 => (CIPHER_V1, DKLEN_V1),
        _ => return Err(KeystoreError::Malformed("PQ keystore version")),
    };
    if stored_name(f.algorithm) != Some(f.algorithm_name.as_str()) {
        return Err(KeystoreError::Malformed("algorithm id and name disagree"));
    }
    let c = &f.crypto;
    if c.cipher != cipher {
        return Err(KeystoreError::UnsupportedCipher(c.cipher.clone()));
    }
    if c.kdf != "scrypt" {
        return Err(KeystoreError::UnsupportedKdf(
            c.kdf.chars().take(32).collect(),
        ));
    }
    let k = &c.kdfparams;
    // no weaker than the light v3 profile (N = 2^12), no costlier than the standard one
    // and the v3 reader's memory cap (128 * r * N) and p bound
    let mem =
        k.n.checked_mul(u64::from(k.r))
            .and_then(|x| x.checked_mul(128));
    if usize::try_from(k.dklen) != Ok(dklen)
        || !k.n.is_power_of_two()
        || !(1 << 12..=1 << 18).contains(&k.n)
        || k.r == 0
        || !(1..=64).contains(&k.p)
        || mem.is_none_or(|b| b > crate::local_keystore::MAX_SCRYPT_BYTES)
    {
        return Err(KeystoreError::ResourcePolicy("scrypt parameters"));
    }
    let log_n = u8::try_from(k.n.trailing_zeros()).map_err(|_| KeystoreError::Malformed("n"))?;
    let salt = unhex(&k.salt, "kdf salt")?;
    let iv = unhex(&c.cipherparams.iv, "iv")?;
    let ct = unhex(&c.ciphertext, "ciphertext")?;
    let want = unhex(&c.mac, "mac")?;
    let public_key = unhex(&f.public_key, "public key")?;
    if stored_sizes(f.algorithm) != Some((ct.len(), public_key.len())) {
        return Err(KeystoreError::Malformed("PQ secret or public key length"));
    }
    let dk = derive(password, &salt, log_n, k.r, k.p, dklen)?;
    let got = mac(&dk, &iv, &ct, f.algorithm, &public_key);
    if !crate::local_keystore::ct_eq(got.as_slice(), &want) {
        return Err(KeystoreError::WrongPassword);
    }
    let mut secret = Zeroizing::new(ct);
    ctr(dk.as_slice(), &iv, &mut secret)?;
    Ok(PqSecret {
        algorithm: f.algorithm,
        public_key,
        secret,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn pw() -> Password {
        Password::new(b"correct horse".to_vec())
    }

    fn file() -> String {
        encrypt(0x0002, &[0x5a; 32], &[0xc3; 1_952], &pw(), Kdf::Light).unwrap()
    }

    #[test]
    fn a_labelled_pq_secret_round_trips() {
        let s = decrypt(file().as_bytes(), &pw()).unwrap();
        assert_eq!(s.algorithm, 0x0002);
        assert_eq!(s.public_key, vec![0xc3; 1_952]);
        assert_eq!(s.secret.as_slice(), &[0x5a; 32]);
    }

    /// `xone-pq-2` is what the writer makes: AES-256-CTR, a 64 B scrypt key, the version in the MAC.
    #[test]
    fn the_writer_makes_xone_pq_2() {
        let v: serde_json::Value = serde_json::from_str(&file()).unwrap();
        assert_eq!(v["version"], "xone-pq-2");
        assert_eq!(v["crypto"]["cipher"], "aes-256-ctr");
        assert_eq!(v["crypto"]["kdfparams"]["dklen"], 64);
        // every storable id gets the same version: no per-id format
        for id in STORABLE {
            let (s, p) = sizes(id).unwrap();
            let f = encrypt(id, &vec![1; s], &vec![2; p], &pw(), Kdf::Light).unwrap();
            let v: serde_json::Value = serde_json::from_str(&f).unwrap();
            assert_eq!(v["version"], "xone-pq-2", "id {id:#06x}");
            assert_eq!(v["crypto"]["cipher"], "aes-256-ctr", "id {id:#06x}");
            assert_eq!(v["crypto"]["kdfparams"]["dklen"], 64, "id {id:#06x}");
            assert_eq!(decrypt(f.as_bytes(), &pw()).unwrap().algorithm, id);
        }
    }

    /// A pq-1 file as GP5 `geth account pq-keygen` writes it (`accounts/pqkeystore`): a 32 B scrypt
    /// key, AES-128-CTR, the MAC without the iv.
    fn file_v1(secret: &[u8], public_key: &[u8]) -> String {
        let (salt, iv) = ([3u8; 32], [4u8; 16]);
        let dk = derive(&pw(), &salt, 12, 8, 1, DKLEN_V1).unwrap();
        let mut ct = secret.to_vec();
        ctr(&dk, &iv, &mut ct).unwrap();
        json!({
            "version": "xone-pq-1", "algorithm": 2, "algorithm_name": "ML-DSA-65",
            "public_key": hex::encode(public_key),
            "crypto": {
                "cipher": "aes-128-ctr", "ciphertext": hex::encode(&ct),
                "cipherparams": {"iv": hex::encode(iv)}, "kdf": "scrypt",
                "kdfparams": {"dklen": 32, "n": 4096, "r": 8, "p": 1, "salt": hex::encode(salt)},
                "mac": hex::encode(mac(&dk, &iv, &ct, 2, public_key)),
            },
        })
        .to_string()
    }

    /// A pq-1 file opens (MAC checked), `convert` makes a pq-2 file of the same key, and a
    /// pq-2 file relabelled pq-1, or a pq-1 file with a changed field, does not open.
    #[test]
    fn a_xone_pq_1_file_opens_and_converts_to_pq_2() {
        let f1 = file_v1(&[0x5a; 32], &[0xc3; 1_952]);
        let s = decrypt_checked(f1.as_bytes(), &pw(), &AnyPair).unwrap();
        assert_eq!((s.algorithm, s.secret.as_slice()), (2, &[0x5a; 32][..]));
        assert!(matches!(
            decrypt(f1.as_bytes(), &Password::new(b"wrong".to_vec())),
            Err(KeystoreError::WrongPassword)
        ));
        let f2 = convert(f1.as_bytes(), &pw(), &AnyPair, Kdf::Light).unwrap();
        let v: serde_json::Value = serde_json::from_str(&f2).unwrap();
        assert_eq!(v["version"], "xone-pq-2");
        assert_eq!(v["crypto"]["cipher"], "aes-256-ctr");
        let s2 = decrypt_checked(f2.as_bytes(), &pw(), &AnyPair).unwrap();
        assert_eq!(
            (s2.secret.as_slice(), s2.public_key),
            (&[0x5a; 32][..], vec![0xc3; 1_952])
        );
        // a wrong pair is refused on convert too
        assert!(convert(f1.as_bytes(), &pw(), &FixedPair(None), Kdf::Light).is_err());
        // pq-2 relabelled: version, cipher or dklen alone, or all three, never open
        let new = file();
        let mut all: serde_json::Value = serde_json::from_str(&new).unwrap();
        all["version"] = "xone-pq-1".into();
        all["crypto"]["cipher"] = "aes-128-ctr".into();
        all["crypto"]["kdfparams"]["dklen"] = 32.into();
        for bad in [
            all.to_string(),
            new.replace("xone-pq-2", "xone-pq-1"),
            new.replace("aes-256-ctr", "aes-128-ctr"),
            new.replace("\"dklen\":64", "\"dklen\":32"),
        ] {
            assert!(decrypt(bad.as_bytes(), &pw()).is_err());
        }
        // pq-1 with a changed MAC-bound field
        for (a, b) in [
            ("\"algorithm\":2", "\"algorithm\":3"),
            ("c3c3", "c3c4"),
            ("xone-pq-1", "xone-pq-3"),
        ] {
            assert!(
                decrypt(f1.replacen(a, b, 1).as_bytes(), &pw()).is_err(),
                "{a}"
            );
        }
    }

    #[test]
    fn a_wrong_password_or_a_relabelled_file_does_not_open() {
        let f = file();
        assert!(matches!(
            decrypt(f.as_bytes(), &Password::new(b"wrong".to_vec())),
            Err(KeystoreError::WrongPassword)
        ));
        // relabel as ML-DSA-87 with a consistent name: the lengths no longer fit the id
        let relabel = f
            .replace("\"algorithm\":2", "\"algorithm\":3")
            .replace("ML-DSA-65", "ML-DSA-87");
        assert!(matches!(
            decrypt(relabel.as_bytes(), &pw()),
            Err(KeystoreError::Malformed("PQ secret or public key length"))
        ));
        // ids with equal lengths (0x0004 and 0x000b, 0x0010, 0x0011): a relabel with the right name
        // passes the length check and is refused by the MAC, which binds the id
        let slh = encrypt(0x0004, &[1; 64], &[2; 32], &pw(), Kdf::Light).unwrap();
        for (id, name) in [
            (0x000b, "SLH-DSA-SHA2-128f"),
            (0x0010, "SLH-DSA-SHAKE-128s"),
            (0x0011, "SLH-DSA-SHAKE-128f"),
        ] {
            let relabel = slh
                .replace("\"algorithm\":4", &format!("\"algorithm\":{id}"))
                .replace("SLH-DSA-SHA2-128s", name);
            assert!(
                matches!(
                    decrypt(relabel.as_bytes(), &pw()),
                    Err(KeystoreError::WrongPassword)
                ),
                "{id:#06x}"
            );
        }
        // the same for ML-DSA-65 -> ML-DSA-87 at the MAC level
        let (key, ct, pk) = ([7u8; 64], [1u8; 32], [2u8; 1_952]);
        let iv = [9u8; 16];
        assert_ne!(
            mac(&key, &iv, &ct, 0x0002, &pk),
            mac(&key, &iv, &ct, 0x0003, &pk)
        );
        let other_key = f.replacen("c3c3", "c3c4", 1);
        assert!(decrypt(other_key.as_bytes(), &pw()).is_err());
    }

    /// A PQ file is never usable as a secp256k1 key: the v3 reader refuses it, and a v3 file is
    /// not a PQ file.
    #[test]
    fn pq_and_v3_files_are_not_interchangeable() {
        assert!(crate::local_keystore::decrypt(file().as_bytes(), &pw()).is_err());
        let key = crate::secret::KeyBytes::from_slice(&[0x11; 32]).unwrap();
        let v3 = crate::keystore_dir::encrypt(&key, &pw(), Kdf::Light).unwrap();
        assert!(crate::local_keystore::decrypt(v3.as_bytes(), &pw()).is_ok());
        assert!(decrypt(v3.as_bytes(), &pw()).is_err());
    }

    /// 128 * r * N past the cap, or a huge p, is refused before scrypt allocates or runs.
    #[test]
    fn a_hostile_scrypt_r_or_p_is_refused_before_derivation() {
        let f = file();
        assert!(f.contains("\"r\":8") && f.contains("\"p\":6"), "{f}");
        for bad in [
            f.replace("\"r\":8", "\"r\":268435456"),
            f.replace("\"r\":8", "\"r\":0"),
            f.replace("\"p\":6", "\"p\":1048576"),
            f.replace("\"p\":6", "\"p\":0"),
        ] {
            assert!(matches!(
                decrypt(bad.as_bytes(), &pw()),
                Err(KeystoreError::ResourcePolicy(_))
            ));
        }
    }

    /// An (N, r, p) the policy refuses: r = 0, p = 0, p above 64, or 128 * r * N above the cap
    /// (r of 2^24 or more). Each also has r * p of 2^30 or more or a zero, so scrypt itself
    /// refuses it at once if the policy is gone; no case allocates the memory it asks for.
    fn hostile_scrypt() -> impl proptest::strategy::Strategy<Value = (u32, u32, u32)> {
        use proptest::prelude::*;
        let log_n = 12u32..=18;
        prop_oneof![
            (log_n.clone(), Just(0u32), any::<u32>()),
            (log_n.clone(), 1u32.., Just(0u32)),
            (log_n.clone(), 1u32.., 65u32..).prop_filter("r * p below 2^30", |(_, r, p)| {
                u64::from(*r) * u64::from(*p) >= 1 << 30
            }),
            (log_n, 1u32 << 24.., 1u32..=64).prop_filter("r * p below 2^30", |(_, r, p)| {
                u64::from(*r) * u64::from(*p) >= 1 << 30
            }),
        ]
    }

    proptest::proptest! {
        /// A file with any of those parameters is refused by the resource policy, before
        /// scrypt runs.
        #[test]
        fn prop_a_hostile_scrypt_r_or_p_is_refused((log_n, r, p) in hostile_scrypt()) {
            let mut v: serde_json::Value = serde_json::from_str(&file()).unwrap();
            let k = &mut v["crypto"]["kdfparams"];
            k["n"] = (1u64 << log_n).into();
            k["r"] = r.into();
            k["p"] = p.into();
            let bad = v.to_string();
            let got = decrypt(bad.as_bytes(), &pw());
            proptest::prop_assert!(
                matches!(got, Err(KeystoreError::ResourcePolicy(_))),
                "n 2^{} r {} p {}: {:?}",
                log_n,
                r,
                p,
                got.map(|_| ())
            );
        }
    }

    /// The file fields a reader uses: five hex strings and four numbers.
    const FIELDS: [&str; 9] = [
        "iv",
        "salt",
        "ciphertext",
        "mac",
        "public_key",
        "n",
        "r",
        "p",
        "algorithm",
    ];

    /// One changed hex digit, or one changed number, in field `FIELDS[which]`.
    fn tamper(file: &str, which: usize, at: usize) -> String {
        let mut v: serde_json::Value = serde_json::from_str(file).unwrap();
        let name = FIELDS[which];
        let slot = match name {
            "public_key" | "algorithm" => &mut v[name],
            "iv" => &mut v["crypto"]["cipherparams"]["iv"],
            "ciphertext" | "mac" => &mut v["crypto"][name],
            _ => &mut v["crypto"]["kdfparams"][name],
        };
        if let Some(h) = slot.as_str() {
            let mut b = h.as_bytes().to_vec();
            let i = at % b.len();
            b[i] = if b[i] == b'0' { b'1' } else { b'0' };
            *slot = String::from_utf8(b).unwrap().into();
        } else {
            let n = slot.as_u64().unwrap();
            *slot = if name == "n" { n * 2 } else { n + 1 }.into();
        }
        v.to_string()
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(12))]
        /// A random secret round-trips for each id; a file with any one of the nine fields
        /// changed does not open (a changed `iv` used to open with a wrong secret).
        #[test]
        fn prop_any_changed_field_is_refused(
            id in proptest::sample::select(STORABLE.to_vec()),
            seed in proptest::collection::vec(proptest::prelude::any::<u8>(), 128),
            pk_seed in proptest::collection::vec(proptest::prelude::any::<u8>(), 32),
            at in 0usize..4096,
        ) {
            let (sl, pl) = sizes(id).unwrap();
            let pk: Vec<u8> = pk_seed.iter().cycle().take(pl).copied().collect();
            let f = encrypt(id, &seed[..sl], &pk, &pw(), Kdf::Light).unwrap();
            let s = decrypt(f.as_bytes(), &pw()).unwrap();
            proptest::prop_assert_eq!(s.secret.as_slice(), &seed[..sl]);
            for (which, name) in FIELDS.iter().enumerate() {
                let bad = tamper(&f, which, at);
                proptest::prop_assert_ne!(&bad, &f);
                proptest::prop_assert!(
                    decrypt(bad.as_bytes(), &pw()).is_err(),
                    "id {:#06x} field {} opened",
                    id,
                    name
                );
            }
        }
    }

    /// Every u16: a name exists exactly where a size exists, a storable id is a reserved PQ id
    /// whose text starts with its name, the public key length is the registry's, and ML-KEM
    /// (0x0005) and leanXMSS (0x0006) are never storable.
    #[test]
    fn the_id_tables_agree_for_every_u16() {
        use xone_primitives::{pq_sizes, AlgorithmId};
        for id in 0..=u16::MAX {
            assert_eq!(
                algorithm_name(id).is_some(),
                sizes(id).is_some(),
                "{id:#06x}"
            );
            let Some(name) = algorithm_name(id) else {
                continue;
            };
            assert!(![0x0005, 0x0006].contains(&id), "{id:#06x}");
            let (_, text) = AlgorithmId::RESERVED_PQ
                .iter()
                .find(|(r, _)| *r == id)
                .unwrap();
            assert!(text.starts_with(name), "{id:#06x}: {text}");
            assert_eq!(sizes(id).unwrap().1, pq_sizes(id).unwrap().public_key);
        }
    }

    /// The expected lengths, written out apart from the code under test.
    fn expected(id: u16) -> Option<(usize, usize)> {
        match id {
            0x0002 => Some((32, 1_952)),
            0x0003 => Some((32, 2_592)),
            0x0004 => Some((64, 32)),
            0x0008 => Some((32, 1_312)),
            0x000b | 0x0010 | 0x0011 => Some((64, 32)),
            0x000c | 0x000d | 0x0012 | 0x0013 => Some((96, 48)),
            0x000e | 0x000f | 0x0014 | 0x0015 => Some((128, 64)),
            0x0016 => Some((40, 40)),
            _ => None,
        }
    }

    /// The table of `sizes` and `STORABLE` agree with the lengths written out above, and no other
    /// id stores (Falcon 0x0009 and 0x000a and the stateful 0x0006 included).
    #[test]
    fn the_storable_list_is_exactly_the_written_table() {
        let all: Vec<u16> = (0..=u16::MAX)
            .filter(|&id| expected(id).is_some())
            .collect();
        assert_eq!(all, STORABLE);
        for id in 0..=u16::MAX {
            assert_eq!(sizes(id), expected(id), "{id:#06x}");
        }
    }

    fn ids_and_lengths() -> impl proptest::strategy::Strategy<Value = (u16, usize, usize)> {
        use proptest::prelude::*;
        prop_oneof![
            // about half the cases carry a storable id with its exact lengths
            proptest::sample::select(STORABLE.to_vec()).prop_map(|id| {
                let (s, p) = expected(id).unwrap();
                (id, s, p)
            }),
            // a storable id with a secret or public key length that is often wrong
            (
                proptest::sample::select(STORABLE.to_vec()),
                prop_oneof![Just(32usize), Just(64), Just(96), Just(128), 0usize..5000],
                prop_oneof![
                    Just(32usize),
                    Just(48),
                    Just(64),
                    Just(1_312),
                    Just(1_952),
                    Just(2_592),
                    0usize..5000
                ],
            ),
            (any::<u16>(), 0usize..5000, 0usize..5000),
        ]
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]
        /// `encrypt` succeeds exactly for a storable id with both lengths exact, and then the
        /// file opens with the same bytes.
        #[test]
        fn prop_encrypt_accepts_exactly_the_table((id, sl, pl) in ids_and_lengths()) {
            let (secret, pk) = (vec![0x5a; sl], vec![0xc3; pl]);
            let got = encrypt(id, &secret, &pk, &pw(), Kdf::Light);
            proptest::prop_assert_eq!(got.is_ok(), expected(id) == Some((sl, pl)), "{:#06x} {} {}", id, sl, pl);
            if let Ok(f) = got {
                let s = decrypt_checked(f.as_bytes(), &pw(), &AnyPair).unwrap();
                proptest::prop_assert_eq!((s.algorithm, s.secret.as_slice(), s.public_key), (id, &secret[..], pk));
            }
        }
    }

    /// Accepts any pair: the in-module tests use fake bytes.
    struct AnyPair;
    impl PairCheck for AnyPair {
        fn public_key(&self, id: u16, _: &[u8]) -> Option<Vec<u8>> {
            Some(vec![0xc3; sizes(id)?.1])
        }
    }

    #[test]
    fn only_reserved_signature_ids_are_stored() {
        for id in [0x0000, 0x0001, 0x0006, 0xf000] {
            assert!(encrypt(id, &[1; 32], &[2; 32], &pw(), Kdf::Light).is_err());
        }
    }

    #[test]
    fn ml_kem_is_refused_on_write_and_read() {
        assert!(matches!(
            encrypt(0x0005, &[1; 64], &[2; 1_184], &pw(), Kdf::Light),
            Err(KeystoreError::Malformed("not a PQ algorithm id"))
        ));

        let mut old_file: serde_json::Value = serde_json::from_str(&file()).unwrap();
        old_file["algorithm"] = 0x0005.into();
        old_file["algorithm_name"] = "ML-KEM-768".into();
        let public_key = [2; 1_184];
        old_file["public_key"] = hex::encode(public_key).into();
        let crypto = &mut old_file["crypto"];
        let (log_n, r, p) = Kdf::Light.params();
        let salt = hex::decode(crypto["kdfparams"]["salt"].as_str().unwrap()).unwrap();
        let iv = hex::decode(crypto["cipherparams"]["iv"].as_str().unwrap()).unwrap();
        let dk = derive(&pw(), &salt, log_n, r, p, DKLEN).unwrap();
        let mut ciphertext = [1; 64];
        ctr(dk.as_slice(), &iv, &mut ciphertext).unwrap();
        crypto["ciphertext"] = hex::encode(ciphertext).into();
        crypto["mac"] = hex::encode(mac(&dk, &iv, &ciphertext, 0x0005, &public_key)).into();
        assert!(matches!(
            decrypt(old_file.to_string().as_bytes(), &pw()),
            Err(KeystoreError::Malformed("algorithm id and name disagree"))
        ));
    }

    /// One form per id and exact lengths, on write and on read: an expanded key, an empty or an
    /// overlong secret and a wrong public key length are refused for every id.
    #[test]
    fn secret_and_public_key_lengths_are_exact_per_id() {
        for id in STORABLE {
            let (sl, pl) = sizes(id).unwrap();
            assert!(encrypt(id, &vec![1; sl], &vec![2; pl], &pw(), Kdf::Light).is_ok());
            for (s, p) in [
                (0, pl),
                (sl - 1, pl),
                (sl + 1, pl),
                (4_896, pl),
                (2_400, pl),
                (sl, 0),
                (sl, pl - 1),
                (sl, pl + 1),
            ] {
                assert!(
                    matches!(
                        encrypt(id, &vec![1; s], &vec![2; p], &pw(), Kdf::Light),
                        Err(KeystoreError::Malformed("PQ secret or public key length"))
                    ),
                    "{id:#06x} {s} {p}"
                );
            }
        }
        // ML-DSA-87 sizes are not ML-DSA-65's, ML-DSA-44's are neither; an SLH-DSA set takes only its own
        assert!(encrypt(0x0003, &[1; 32], &[2; 1_952], &pw(), Kdf::Light).is_err());
        assert!(encrypt(0x0008, &[1; 32], &[2; 1_952], &pw(), Kdf::Light).is_err());
        assert!(encrypt(0x0002, &[1; 32], &[2; 1_312], &pw(), Kdf::Light).is_err());
        assert!(encrypt(0x000c, &[1; 64], &[2; 32], &pw(), Kdf::Light).is_err());
        assert!(encrypt(0x0014, &[1; 96], &[2; 48], &pw(), Kdf::Light).is_err());
    }

    /// A file from another writer with a secret or public key of the wrong length is refused on
    /// open, before scrypt runs (the length checks come first).
    #[test]
    fn a_file_with_a_wrong_length_secret_is_refused_on_open() {
        let f = file();
        // a 31 B ciphertext cannot be a 32 B seed (the MAC is not reached)
        let v: serde_json::Value = serde_json::from_str(&f).unwrap();
        let ct = v["crypto"]["ciphertext"].as_str().unwrap();
        let short = f.replace(ct, &ct[..62]);
        assert!(matches!(
            decrypt(short.as_bytes(), &pw()),
            Err(KeystoreError::Malformed("PQ secret or public key length"))
        ));
        let pk = v["public_key"].as_str().unwrap();
        let short_pk = f.replace(pk, &pk[..pk.len() - 2]);
        assert!(matches!(
            decrypt(short_pk.as_bytes(), &pw()),
            Err(KeystoreError::Malformed("PQ secret or public key length"))
        ));
    }

    struct FixedPair(Option<Vec<u8>>);
    impl PairCheck for FixedPair {
        fn public_key(&self, _id: u16, _secret: &[u8]) -> Option<Vec<u8>> {
            self.0.clone()
        }
    }

    /// The pair check runs after the MAC and compares the derived key with the file's.
    #[test]
    fn decrypt_checked_refuses_a_public_key_the_secret_does_not_derive() {
        let f = file();
        let ok = FixedPair(Some(vec![0xc3; 1_952]));
        assert_eq!(
            decrypt_checked(f.as_bytes(), &pw(), &ok)
                .unwrap()
                .secret
                .as_slice(),
            &[0x5a; 32]
        );
        for bad in [FixedPair(Some(vec![0xc4; 1_952])), FixedPair(None)] {
            assert!(matches!(
                decrypt_checked(f.as_bytes(), &pw(), &bad),
                Err(KeystoreError::Malformed("key pair mismatch"))
            ));
        }
        // a wrong password is still a wrong password, and the check is not asked
        assert!(matches!(
            decrypt_checked(f.as_bytes(), &Password::new(b"no".to_vec()), &ok),
            Err(KeystoreError::WrongPassword)
        ));
    }

    #[test]
    fn stateful_leanxmss_id_is_not_storable() {
        assert_eq!(algorithm_name(0x0006), None);
        assert!(encrypt(0x0006, &[1; 32], &[2; 32], &pw(), Kdf::Light).is_err());
        let named = file()
            .replace("\"algorithm\":2", "\"algorithm\":6")
            .replace("ML-DSA-65", "leanXMSS-Keccak256-2L16");
        assert!(matches!(
            decrypt(named.as_bytes(), &pw()),
            Err(KeystoreError::Malformed("algorithm id and name disagree"))
        ));
        let bare = file().replace("\"algorithm\":2", "\"algorithm\":6");
        assert!(decrypt(bare.as_bytes(), &pw()).is_err());
    }

    #[test]
    fn old_shake_name_on_id_4_is_refused() {
        let f = encrypt(0x0004, &[1; 64], &[2; 32], &pw(), Kdf::Light).unwrap();
        assert!(f.contains("SLH-DSA-SHA2-128s"), "{f}");
        let old = f.replace("SLH-DSA-SHA2-128s", "SLH-DSA-SHAKE-128s");
        assert!(matches!(
            decrypt(old.as_bytes(), &pw()),
            Err(KeystoreError::Malformed("algorithm id and name disagree"))
        ));
    }

    /// The lab row (id `0x0007`) and its pair check; the public tables do not know the id.
    #[cfg(feature = "pq-profiles-lab")]
    mod lab_row {
        use super::*;
        use xone_pq_profile::keys::{LeanKey, PqSigningKey};

        fn secret(seed: u8, lo: u32, hi: u32) -> Vec<u8> {
            let mut s = vec![seed; 32];
            s.extend_from_slice(&lo.to_be_bytes());
            s.extend_from_slice(&hi.to_be_bytes());
            s
        }

        fn pk(seed: u8, lo: u32, hi: u32) -> Vec<u8> {
            LeanKey::pruned(&[seed; 32], lo, hi).unwrap().public_key()
        }

        #[test]
        fn lab_row_round_trips_with_pair_check() {
            let (s, p) = (secret(0x50, 0, 63), pk(0x50, 0, 63));
            let f = encrypt(LEAN_XMSS_144_ID, &s, &p, &pw(), Kdf::Light).unwrap();
            assert!(
                f.contains("\"algorithm\":7") && f.contains(LEAN_XMSS_144_NAME),
                "{f}"
            );
            let got = decrypt_checked(f.as_bytes(), &pw(), &ProfilePairCheck).unwrap();
            assert_eq!(
                (got.algorithm, got.secret.as_slice(), got.public_key),
                (LEAN_XMSS_144_ID, &s[..], p)
            );
        }

        #[test]
        fn lab_row_refuses_a_key_the_secret_does_not_derive() {
            let f =
                |s: &[u8], p: &[u8]| encrypt(LEAN_XMSS_144_ID, s, p, &pw(), Kdf::Light).unwrap();
            // another seed's key, another range's key (a pruned key has another public parameter)
            for (s, p) in [
                (secret(0x50, 0, 63), pk(0x51, 0, 63)),
                (secret(0x50, 0, 63), pk(0x50, 0, 127)),
                (secret(0x50, 0, 127), pk(0x50, 0, 63)),
            ] {
                let r = decrypt_checked(f(&s, &p).as_bytes(), &pw(), &ProfilePairCheck);
                assert!(matches!(
                    r,
                    Err(KeystoreError::Malformed("key pair mismatch"))
                ));
            }
            // an empty range derives no key
            let r = decrypt_checked(
                f(&secret(0x50, 9, 3), &pk(0x50, 0, 63)).as_bytes(),
                &pw(),
                &ProfilePairCheck,
            );
            assert!(matches!(
                r,
                Err(KeystoreError::Malformed("key pair mismatch"))
            ));
        }

        /// The Falcon-512 lab row: stores a 32-byte seed and an 897-byte key, opens with the pair check,
        /// and refuses a file whose public key is another seed's; the public tables do not know it.
        #[test]
        fn falcon_row_round_trips_and_refuses_another_key() {
            use xone_pq_profile::keys::FalconKey;
            let (k, other) = (
                FalconKey::from_seed(&[0x60; 32]),
                FalconKey::from_seed(&[0x61; 32]),
            );
            let f = encrypt(
                FALCON_512_ID,
                &[0x60; 32],
                &k.public_key(),
                &pw(),
                Kdf::Light,
            )
            .unwrap();
            assert!(
                f.contains("\"algorithm\":9") && f.contains("Falcon-512"),
                "{f}"
            );
            let got = decrypt_checked(f.as_bytes(), &pw(), &ProfilePairCheck).unwrap();
            assert_eq!((got.algorithm, got.public_key.len()), (FALCON_512_ID, 897));
            let f = encrypt(
                FALCON_512_ID,
                &[0x60; 32],
                &other.public_key(),
                &pw(),
                Kdf::Light,
            )
            .unwrap();
            assert!(matches!(
                decrypt_checked(f.as_bytes(), &pw(), &ProfilePairCheck),
                Err(KeystoreError::Malformed("key pair mismatch"))
            ));
            assert!(encrypt(FALCON_512_ID, &[1; 31], &k.public_key(), &pw(), Kdf::Light).is_err());
            assert!(encrypt(FALCON_512_ID, &[1; 32], &[2; 1_952], &pw(), Kdf::Light).is_err());
            assert_eq!(
                (algorithm_name(FALCON_512_ID), sizes(FALCON_512_ID)),
                (None, None)
            );
        }

        /// The Falcon-1024 lab row (0x000a): a 32-byte seed and a 1,793-byte key, opened with the pair
        /// check; another seed's key and a Falcon-512 key are refused; the public tables do not know it.
        #[test]
        fn falcon1024_row_round_trips_and_refuses_another_key() {
            use xone_pq_profile::keys::{Falcon1024Key, FalconKey};
            let (k, other) = (
                Falcon1024Key::from_seed(&[0x60; 32]),
                Falcon1024Key::from_seed(&[0x61; 32]),
            );
            let f = encrypt(
                FALCON_1024_ID,
                &[0x60; 32],
                &k.public_key(),
                &pw(),
                Kdf::Light,
            )
            .unwrap();
            assert!(
                f.contains("\"algorithm\":10") && f.contains("Falcon-1024"),
                "{f}"
            );
            let got = decrypt_checked(f.as_bytes(), &pw(), &ProfilePairCheck).unwrap();
            assert_eq!(
                (got.algorithm, got.public_key.len()),
                (FALCON_1024_ID, 1_793)
            );
            let f = encrypt(
                FALCON_1024_ID,
                &[0x60; 32],
                &other.public_key(),
                &pw(),
                Kdf::Light,
            )
            .unwrap();
            assert!(matches!(
                decrypt_checked(f.as_bytes(), &pw(), &ProfilePairCheck),
                Err(KeystoreError::Malformed("key pair mismatch"))
            ));
            let k512 = FalconKey::from_seed(&[0x60; 32]);
            assert!(encrypt(
                FALCON_1024_ID,
                &[0x60; 32],
                &k512.public_key(),
                &pw(),
                Kdf::Light
            )
            .is_err());
            assert!(encrypt(FALCON_1024_ID, &[1; 31], &k.public_key(), &pw(), Kdf::Light).is_err());
            assert_eq!(
                (algorithm_name(FALCON_1024_ID), sizes(FALCON_1024_ID)),
                (None, None)
            );
        }

        #[test]
        fn lab_row_lengths_are_exact_and_other_rows_are_unchanged() {
            let (s, p) = (secret(0x50, 0, 63), pk(0x50, 0, 63));
            for (sl, pl) in [
                (32, 36),
                (39, 36),
                (41, 36),
                (40, 32),
                (40, 37),
                (40, 1_952),
            ] {
                let r = encrypt(
                    LEAN_XMSS_144_ID,
                    &vec![0x50; sl],
                    &vec![0xc3; pl],
                    &pw(),
                    Kdf::Light,
                );
                assert!(r.is_err(), "{sl} {pl}");
            }
            // the public tables and the old id are as before
            assert_eq!(
                (algorithm_name(LEAN_XMSS_144_ID), sizes(LEAN_XMSS_144_ID)),
                (None, None)
            );
            assert!(encrypt(0x0006, &[1; 32], &[2; 32], &pw(), Kdf::Light).is_err());
            assert!(encrypt(0x0006, &s, &p, &pw(), Kdf::Light).is_err());
            // the ML-DSA-65 row is the same row, now with a real pair check
            let k = xone_pq_profile::keys::MlDsaKey::from_seed(&[0x60; 32]);
            let f = encrypt(0x0002, &[0x60; 32], &k.public_key(), &pw(), Kdf::Light).unwrap();
            assert!(decrypt_checked(f.as_bytes(), &pw(), &ProfilePairCheck).is_ok());
            // a file relabelled 0x0007 -> 0x0006 does not open
            let f = encrypt(LEAN_XMSS_144_ID, &s, &p, &pw(), Kdf::Light).unwrap();
            assert!(decrypt(
                f.replace("\"algorithm\":7", "\"algorithm\":6").as_bytes(),
                &pw()
            )
            .is_err());
        }
    }
}
