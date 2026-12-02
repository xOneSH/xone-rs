//! PQ keystore groundwork: a keystore file for a labelled PQ secret (`docs/pq/keystore.md`). Nothing
//! in the node loads it: no PQ id is active (`never_active`), and no command writes one yet. It
//! exists so the format, the KDF and the backup path are fixed and tested before activation.
//!
//! The file is not a v3 keystore: `version` is the string `"xone-pq-1"`, so the v3 reader
//! refuses it, and the algorithm id and public key are bound into the MAC, so a relabelled file
//! fails to open. KDF and cipher are those of v3 (scrypt, AES-128-CTR), not weakened.

use alloy_primitives::{hex, keccak256, B256};
use ctr::cipher::{KeyIvInit, StreamCipher};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::keystore_dir::{random, uuid_v4, Kdf};
use crate::local_keystore::KeystoreError;
use crate::secret::Password;

/// The `version` field of a PQ keystore file.
pub const PQ_KEYSTORE_VERSION: &str = "xone-pq-1";

/// Largest secret this format holds (SLH-DSA-SHA2-256 secret keys are 128 B, ML-DSA expanded
/// secret keys 4,896 B, ML-KEM-768 decapsulation keys 2,400 B).
const MAX_SECRET: usize = 4_896;

/// The names of the reserved PQ ids (`docs/pq/algorithm-ids.md`). Only these can be stored.
pub fn algorithm_name(id: u16) -> Option<&'static str> {
    Some(match id {
        0x0002 => "ML-DSA-65",
        0x0003 => "ML-DSA-87",
        0x0004 => "SLH-DSA-SHA2-128s",
        0x0005 => "ML-KEM-768",
        _ => return None,
    })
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

/// `keccak256(dk[16..32] || ciphertext || version || algorithm (u16 BE) || public_key)`.
fn mac(dk_mac_half: &[u8], ct: &[u8], algorithm: u16, public_key: &[u8]) -> B256 {
    let mut input = Zeroizing::new(Vec::new());
    input.extend_from_slice(dk_mac_half);
    input.extend_from_slice(ct);
    input.extend_from_slice(PQ_KEYSTORE_VERSION.as_bytes());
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
) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let params = scrypt::Params::new(log_n, r, p)
        .map_err(|_| KeystoreError::Malformed("scrypt parameters out of range"))?;
    let mut dk = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password.as_bytes(), salt, &params, dk.as_mut_slice())
        .map_err(|_| KeystoreError::Malformed("scrypt output length"))?;
    Ok(dk)
}

fn ctr(dk: &[u8], iv: &[u8], data: &mut [u8]) -> Result<(), KeystoreError> {
    let mut c = ctr::Ctr128BE::<aes::Aes128>::new_from_slices(&dk[..16], iv)
        .map_err(|_| KeystoreError::Malformed("iv length"))?;
    c.apply_keystream(data);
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
    let name =
        algorithm_name(algorithm).ok_or(KeystoreError::Malformed("not a PQ algorithm id"))?;
    if secret.is_empty() || secret.len() > MAX_SECRET || public_key.is_empty() {
        return Err(KeystoreError::Malformed("PQ secret or public key length"));
    }
    let (log_n, r, p) = kdf.params();
    let salt: [u8; 32] = random()?;
    let iv: [u8; 16] = random()?;
    let dk = derive(password, &salt, log_n, r, p)?;
    let mut ct = secret.to_vec();
    ctr(dk.as_slice(), &iv, &mut ct)?;
    let mac = mac(&dk[16..32], &ct, algorithm, public_key);
    Ok(json!({
        "version": PQ_KEYSTORE_VERSION,
        "algorithm": algorithm,
        "algorithm_name": name,
        "public_key": hex::encode(public_key),
        "crypto": {
            "cipher": "aes-128-ctr",
            "ciphertext": hex::encode(&ct),
            "cipherparams": {"iv": hex::encode(iv)},
            "kdf": "scrypt",
            "kdfparams": {"dklen": 32, "n": 1u64 << log_n, "p": p, "r": r, "salt": hex::encode(salt)},
            "mac": hex::encode(mac),
        },
        "id": uuid_v4()?,
    })
    .to_string())
}

fn unhex(s: &str, what: &'static str) -> Result<Vec<u8>, KeystoreError> {
    hex::decode(s).map_err(|_| KeystoreError::Malformed(what))
}

/// Opens a PQ keystore file. The MAC (which binds the label) is checked before any decryption.
pub fn decrypt(json: &[u8], password: &Password) -> Result<PqSecret, KeystoreError> {
    if json.len() > 64 * 1024 {
        return Err(KeystoreError::ResourcePolicy("file too large"));
    }
    let f: PqFile = serde_json::from_slice(json)
        .map_err(|_| KeystoreError::Malformed("not a PQ keystore file"))?;
    if f.version != PQ_KEYSTORE_VERSION {
        return Err(KeystoreError::Malformed("PQ keystore version"));
    }
    if algorithm_name(f.algorithm) != Some(f.algorithm_name.as_str()) {
        return Err(KeystoreError::Malformed("algorithm id and name disagree"));
    }
    let c = &f.crypto;
    if c.cipher != "aes-128-ctr" {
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
    if k.dklen != 32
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
    if ct.is_empty() || ct.len() > MAX_SECRET {
        return Err(KeystoreError::Malformed("ciphertext length"));
    }
    let dk = derive(password, &salt, log_n, k.r, k.p)?;
    let got = mac(&dk[16..32], &ct, f.algorithm, &public_key);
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

    #[test]
    fn a_wrong_password_or_a_relabelled_file_does_not_open() {
        let f = file();
        assert!(matches!(
            decrypt(f.as_bytes(), &Password::new(b"wrong".to_vec())),
            Err(KeystoreError::WrongPassword)
        ));
        // relabel as ML-DSA-87 with a consistent name: the MAC binds the id
        let relabel = f
            .replace("\"algorithm\":2", "\"algorithm\":3")
            .replace("ML-DSA-65", "ML-DSA-87");
        assert!(matches!(
            decrypt(relabel.as_bytes(), &pw()),
            Err(KeystoreError::WrongPassword)
        ));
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

    #[test]
    fn only_reserved_pq_ids_are_stored() {
        for id in [0x0000, 0x0001, 0x0006, 0xf000] {
            assert!(encrypt(id, &[1; 32], &[2; 32], &pw(), Kdf::Light).is_err());
        }
        assert!(encrypt(0x0005, &[1; 2_400], &[2; 1_184], &pw(), Kdf::Light).is_ok());
    }
}
