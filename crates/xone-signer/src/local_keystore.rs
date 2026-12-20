//! Local backend: geth keystore v3 (`spec/keys/keystore-v3.md`) and the [`LocalSigner`].

use std::io;
use std::path::{Path, PathBuf};

use alloy_primitives::{hex, keccak256, Address, B256, B512};
use ctr::cipher::{KeyIvInit, StreamCipher};
use secp256k1::{ecdsa::RecoverableSignature, Message, PublicKey, SecretKey};
use serde::Deserialize;
use sha2::Sha256;
use thiserror::Error;
use xone_primitives::{AlgorithmId, CryptoError, Domain, Signature, Signer};
use zeroize::Zeroizing;

use crate::secret::{KeyBytes, Password};
use crate::secure_file::{read_secret_file, FileError};

const MAX_FILE: u64 = 64 * 1024;
/// scrypt memory is 128 * r * N bytes; refuse a file that asks for more than 1 GiB
/// (geth standard is 256 MiB). geth has no cap.
pub(crate) const MAX_SCRYPT_BYTES: u64 = 1 << 30;
const MAX_PBKDF2_C: u64 = 1 << 24;
/// geth writes 32-byte salts; the field is bounded before any derivation.
const MAX_SALT: usize = 64;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum KeystoreError {
    #[error("wrong password (MAC mismatch)")]
    WrongPassword,
    #[error("malformed keystore: {0}")]
    Malformed(&'static str),
    #[error("unsupported kdf {0:?}")]
    UnsupportedKdf(String),
    #[error("unsupported cipher {0:?}")]
    UnsupportedCipher(String),
    /// The file, or the KDF cost it asks for, is above this node's policy. Re-encrypt it offline with
    /// geth's standard or light parameters; the policy is never relaxed for one file.
    #[error("keystore above the resource policy: {0}")]
    ResourcePolicy(&'static str),
    #[error("{}: mode {mode:o} is wider than 0600", .path.display())]
    Permissions { path: PathBuf, mode: u32 },
    #[error("{}: i/o error: {kind}", .path.display())]
    Io { path: PathBuf, kind: io::ErrorKind },
    /// `xone account new|import`: the keystore directory already holds this address.
    #[error("account already exists: {0:#x}")]
    AccountExists(Address),
    /// `xone account update`: no file of the keystore directory has this address.
    #[error("no key for the given address: {0:#x}")]
    NoSuchAccount(Address),
    /// `xone account new|import|update`: the key file is in place and in use, but the fsync of its
    /// directory failed, so a power cut may still undo the change.
    #[error("{}: the key file is written and in use, but the directory sync failed ({kind}); a power cut may undo it", .path.display())]
    NotDurable { path: PathBuf, kind: io::ErrorKind },
}

impl From<FileError> for KeystoreError {
    fn from(e: FileError) -> Self {
        match e {
            FileError::Permissions { path, mode } => Self::Permissions { path, mode },
            FileError::Io { path, kind } => Self::Io { path, kind },
            FileError::Unusable { .. } => Self::Malformed("not a regular file, or too large"),
        }
    }
}

#[derive(Deserialize)]
struct KeystoreJson {
    #[serde(default)]
    address: String,
    #[serde(alias = "Crypto")]
    crypto: CryptoJson,
    version: u64,
}

#[derive(Deserialize)]
struct CryptoJson {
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
    dklen: Option<u64>,
    salt: Option<String>,
    n: Option<u64>,
    r: Option<u64>,
    p: Option<u64>,
    c: Option<u64>,
    prf: Option<String>,
}

/// The validator or node key behind [`xone_primitives::Signer`]. Prints its address only.
///
/// Signing runs on libsecp256k1 (constant-time scalar and point arithmetic, the same library as
/// the ecrecover path), not on the RustCrypto k256 0.13 stack. The key is overwritten on drop.
pub struct LocalSigner {
    key: SecretKey,
    address: Address,
}

impl Drop for LocalSigner {
    fn drop(&mut self) {
        self.key.non_secure_erase();
    }
}

impl std::fmt::Debug for LocalSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSigner")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

impl LocalSigner {
    pub(crate) fn from_key_bytes(k: &KeyBytes) -> Result<Self, KeystoreError> {
        let key = SecretKey::from_secret_bytes(*k.as_bytes()).map_err(|_| {
            KeystoreError::Malformed("private key is zero or not below the curve order")
        })?;
        let point = PublicKey::from_secret_key(&key).serialize_uncompressed();
        let address = Address::from_slice(&keccak256(&point[1..])[12..]);
        Ok(Self { key, address })
    }

    /// A fresh random key that lives in memory only (`xone --dev`). Nothing is written.
    pub fn generate() -> Result<Self, KeystoreError> {
        let mut key = KeyBytes::zeroed();
        loop {
            getrandom::fill(key.as_mut_bytes())
                .map_err(|_| KeystoreError::Malformed("no system randomness"))?;
            if let Ok(s) = Self::from_key_bytes(&key) {
                return Ok(s);
            }
        }
    }

    /// A key derived from a public test seed (`xone --dev --dev.seed`): the same seed gives
    /// the same key and address on every run. keccak256 of a domain tag, a counter and the seed;
    /// the counter moves on in the (practically impossible) case of an invalid scalar. A test key,
    /// never for value: anyone with the seed has the key.
    pub fn from_dev_seed(seed: &str) -> Result<Self, KeystoreError> {
        for i in 0u32..16 {
            let h = keccak256(
                [
                    b"xone-dev-validator\0".as_slice(),
                    &i.to_be_bytes(),
                    seed.as_bytes(),
                ]
                .concat(),
            );
            let k = KeyBytes::from_slice(h.as_slice())
                .ok_or(KeystoreError::Malformed("dev seed key"))?;
            if let Ok(s) = Self::from_key_bytes(&k) {
                return Ok(s);
            }
        }
        Err(KeystoreError::Malformed("dev seed gives no valid key"))
    }

    pub fn address(&self) -> Address {
        self.address
    }

    /// The 64-byte uncompressed public key without the 0x04 prefix (the devp2p node id form).
    pub fn public_key(&self) -> B512 {
        let point = PublicKey::from_secret_key(&self.key).serialize_uncompressed();
        B512::from_slice(&point[1..])
    }
}

impl Signer for LocalSigner {
    fn algorithm(&self) -> AlgorithmId {
        AlgorithmId::Secp256k1Keccak
    }

    /// RFC 6979 deterministic, low-S, `r || s || v` (the geth `crypto.Sign` layout), on libsecp256k1 as
    /// geth: byte for byte the k256 signer it replaced for every digest below the group order.
    fn sign(&self, domain: Domain, digest: &B256) -> Result<Signature, CryptoError> {
        tracing::trace!(?domain, %digest, "local sign");
        let sig =
            RecoverableSignature::sign_ecdsa_recoverable(Message::from_digest(digest.0), &self.key);
        let (id, rs) = sig.serialize_compact();
        let v = u8::from(id);
        let mut bytes = rs.to_vec();
        bytes.push(v);
        Ok(Signature {
            algorithm: self.algorithm(),
            bytes: bytes.into(),
        })
    }
}

/// First line of the file, trailing `\r` removed (geth `readPasswordFromFile`).
pub fn read_password_file(path: &Path) -> Result<Password, KeystoreError> {
    let raw = read_secret_file(path, MAX_FILE)?;
    let line = raw.split(|b| *b == b'\n').next().unwrap_or(&[]);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    Ok(Password::new(line.to_vec()))
}

/// Unlock a keystore file with a password file. Both files must be mode 0600 unless
/// narrower.
pub fn load(keystore: &Path, password_file: &Path) -> Result<LocalSigner, KeystoreError> {
    let password = read_password_file(password_file)?;
    let json = read_secret_file(keystore, MAX_FILE)?;
    let signer = decrypt(&json, &password)?;
    tracing::info!(address = %signer.address(), "keystore unlocked");
    Ok(signer)
}

/// Decrypt keystore v3 JSON. Pure: a failure returns an error and no signer, and every
/// intermediate secret is a zeroizing buffer, so there is no partial unlock state.
pub fn decrypt(json: &[u8], password: &Password) -> Result<LocalSigner, KeystoreError> {
    let r = decrypt_inner(json, password).map(|(_, s)| s);
    if let Err(e) = &r {
        tracing::debug!(error = %e, "keystore unlock failed");
    }
    r
}

fn hex_field(s: &str, what: &'static str) -> Result<Vec<u8>, KeystoreError> {
    hex::decode(s).map_err(|_| KeystoreError::Malformed(what))
}

/// Web3 Secret Storage MAC, `keccak256(dk[16..32] || ciphertext)`, with the input in a zeroizing
/// buffer: half of the derived key must not stay in freed heap memory.
pub(crate) fn keystore_mac(dk_mac_half: &[u8], ct: &[u8]) -> B256 {
    let mut input = Zeroizing::new(Vec::with_capacity(dk_mac_half.len() + ct.len()));
    input.extend_from_slice(dk_mac_half);
    input.extend_from_slice(ct);
    keccak256(input.as_slice())
}

/// The `address` field of a v3 file: 20 hex bytes behind an optional `0x`, `0X` or `xdc` prefix.
pub(crate) fn address_field(a: &str) -> Option<Address> {
    let a = ["0x", "0X", "xdc", "XDC", "Xdc"]
        .iter()
        .find_map(|p| a.strip_prefix(p))
        .unwrap_or(a);
    let b = hex::decode(a).ok()?;
    (b.len() == 20).then(|| Address::from_slice(&b))
}

/// A fixed-length byte string compared without an early exit on the first difference.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// [`decrypt`] that also hands back the key, for re-encryption (`xone account update`).
pub(crate) fn decrypt_key(
    json: &[u8],
    password: &Password,
) -> Result<(KeyBytes, LocalSigner), KeystoreError> {
    decrypt_inner(json, password)
}

fn decrypt_inner(
    json: &[u8],
    password: &Password,
) -> Result<(KeyBytes, LocalSigner), KeystoreError> {
    // `load` bounds the file; this is the same bound for callers that hand over bytes.
    if u64::try_from(json.len()).map_or(true, |n| n > MAX_FILE) {
        return Err(KeystoreError::ResourcePolicy("file too large"));
    }
    let ks: KeystoreJson =
        serde_json::from_slice(json).map_err(|_| KeystoreError::Malformed("not keystore json"))?;
    if ks.version != 3 {
        return Err(KeystoreError::Malformed("version is not 3"));
    }
    let c = &ks.crypto;
    if c.cipher != "aes-128-ctr" {
        return Err(KeystoreError::UnsupportedCipher(c.cipher.clone()));
    }
    let kp = &c.kdfparams;
    let salt = hex_field(kp.salt.as_deref().unwrap_or(""), "kdf salt")?;
    // every field is shaped before the KDF runs, so a hostile file costs no derivation
    let ct = hex_field(&c.ciphertext, "ciphertext")?;
    let iv = hex_field(&c.cipherparams.iv, "iv")?;
    let mac = hex_field(&c.mac, "mac")?;
    if salt.is_empty() || salt.len() > MAX_SALT {
        return Err(KeystoreError::Malformed("kdf salt length"));
    }
    if ct.len() != 32 {
        return Err(KeystoreError::Malformed("key is not 32 bytes"));
    }
    if iv.len() != 16 {
        return Err(KeystoreError::Malformed("iv length"));
    }
    if mac.len() != 32 {
        return Err(KeystoreError::Malformed("mac length"));
    }
    let dklen = kp.dklen.ok_or(KeystoreError::Malformed("dklen missing"))?;
    if !(32..=128).contains(&dklen) {
        return Err(KeystoreError::Malformed("dklen out of range"));
    }
    let dklen = usize::try_from(dklen).map_err(|_| KeystoreError::Malformed("dklen"))?;
    let need = |v: Option<u64>| v.ok_or(KeystoreError::Malformed("kdf parameter missing"));
    let mut dk = Zeroizing::new(vec![0u8; dklen]);
    match c.kdf.as_str() {
        "scrypt" => {
            let (n, r, p) = (need(kp.n)?, need(kp.r)?, need(kp.p)?);
            let bytes = n.checked_mul(r).and_then(|x| x.checked_mul(128));
            if !n.is_power_of_two() || n < 2 || r == 0 || p == 0 {
                return Err(KeystoreError::Malformed("scrypt parameters out of range"));
            }
            if p > 64 || bytes.is_none_or(|b| b > MAX_SCRYPT_BYTES) {
                return Err(KeystoreError::ResourcePolicy("scrypt cost"));
            }
            let conv = |v: u64| {
                u32::try_from(v).map_err(|_| KeystoreError::Malformed("scrypt parameters"))
            };
            let params = scrypt::Params::new(
                u8::try_from(n.trailing_zeros())
                    .map_err(|_| KeystoreError::Malformed("scrypt n"))?,
                conv(r)?,
                conv(p)?,
                scrypt::Params::RECOMMENDED_LEN,
            )
            .map_err(|_| KeystoreError::Malformed("scrypt parameters out of range"))?;
            scrypt::scrypt(password.as_bytes(), &salt, &params, &mut dk)
                .map_err(|_| KeystoreError::Malformed("scrypt output length"))?;
        }
        "pbkdf2" => {
            if kp.prf.as_deref() != Some("hmac-sha256") {
                return Err(KeystoreError::UnsupportedKdf(
                    "pbkdf2 with a prf other than hmac-sha256".into(),
                ));
            }
            let iters = need(kp.c)?;
            if iters == 0 {
                return Err(KeystoreError::Malformed("pbkdf2 c out of range"));
            }
            if iters > MAX_PBKDF2_C {
                return Err(KeystoreError::ResourcePolicy("pbkdf2 c"));
            }
            let iters = u32::try_from(iters).map_err(|_| KeystoreError::Malformed("pbkdf2 c"))?;
            pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iters, &mut dk);
        }
        other => {
            return Err(KeystoreError::UnsupportedKdf(
                other.chars().take(32).collect(),
            ))
        }
    }
    // MAC = keccak256(dk[16..32] || ciphertext), checked before any decryption.
    if !ct_eq(keystore_mac(&dk[16..32], &ct).as_slice(), &mac) {
        return Err(KeystoreError::WrongPassword);
    }
    let mut plain = Zeroizing::new(ct);
    let mut cipher = ctr::Ctr128BE::<aes::Aes128>::new_from_slices(&dk[..16], &iv)
        .map_err(|_| KeystoreError::Malformed("iv length"))?;
    cipher.apply_keystream(&mut plain);
    let key =
        KeyBytes::from_slice(&plain).ok_or(KeystoreError::Malformed("key is not 32 bytes"))?;
    let signer = LocalSigner::from_key_bytes(&key)?;
    if !ks.address.is_empty() {
        let want = address_field(&ks.address).ok_or(KeystoreError::Malformed("address field"))?;
        if want != signer.address {
            return Err(KeystoreError::Malformed(
                "address field does not match the key",
            ));
        }
    }
    Ok((key, signer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_shows_the_address_and_nothing_else() {
        let s = LocalSigner::from_key_bytes(&KeyBytes::from_slice(&[7u8; 32]).unwrap()).unwrap();
        let shown = format!("{s:?}");
        assert!(shown.starts_with("LocalSigner"), "{shown}");
        assert!(shown.contains(&format!("{:?}", s.address())), "{shown}");
    }

    /// The k256 0.13 `LocalSigner` this replaced: RFC 6979, low-S, `r || s || v`.
    fn k256_reference(key: &[u8; 32], digest: &B256) -> (Vec<u8>, Address, B512) {
        let sk = k256::ecdsa::SigningKey::from_slice(key).unwrap();
        let (sig, id) = sk.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let mut bytes = sig.to_bytes().to_vec();
        bytes.push(id.to_byte());
        let point = sk.verifying_key().to_encoded_point(false);
        let address = Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..]);
        (bytes, address, B512::from_slice(&point.as_bytes()[1..]))
    }

    #[test]
    fn signs_byte_for_byte_as_the_k256_signer() {
        // secp256k1 group order n; RFC 6979 bits2octets reduces a digest at or above it
        let half_n = hex!("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0");
        let n = hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        let n1 = hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142");
        // n - 1 is the largest valid key
        let n_minus_1 = hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140");
        let mut keys = vec![[1u8; 32], [7u8; 32], n_minus_1, [0x11; 32]];
        let mut digests = vec![
            B256::ZERO,
            B256::repeat_byte(0xff),
            B256::from(n),
            B256::from(n1),
        ];
        for i in 0u8..60 {
            keys.push(keccak256([b"key".as_slice(), &[i]].concat()).0);
            digests.push(keccak256([b"digest".as_slice(), &[i]].concat()));
        }
        let mut count = 0;
        for k in &keys {
            let s = LocalSigner::from_key_bytes(&KeyBytes::from_slice(k).unwrap()).unwrap();
            for d in &digests {
                let (want, address, public) = k256_reference(k, d);
                let got = s.sign(Domain::TxTyped, d).unwrap();
                assert_eq!(got.algorithm, AlgorithmId::Secp256k1Keccak);
                if d.0 < n {
                    assert_eq!(
                        got.bytes.as_ref(),
                        want.as_slice(),
                        "key {k:02x?} digest {d}"
                    );
                } else {
                    // A digest at or above n (about 2^-128 of Keccak outputs): libsecp256k1, like
                    // geth's crypto.Sign, seeds RFC 6979 with the raw digest where k256 reduces it
                    // first, so the nonce differs. Both are valid low-S signatures of that digest.
                    assert_ne!(got.bytes.as_ref(), want.as_slice());
                    assert!(got.bytes[32..64] <= half_n[..], "high s");
                }
                assert_eq!(s.address(), address);
                assert_eq!(s.public_key(), public);
                // and the node's ecrecover gives the signer back
                let sig: [u8; 65] = got.bytes.as_ref().try_into().unwrap();
                assert_eq!(xone_primitives::ecrecover(d, &sig).unwrap(), address);
                count += 1;
            }
        }
        assert_eq!(count, 64 * 64);
    }

    #[test]
    fn refuses_zero_and_out_of_range_keys_as_before() {
        let n = hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
        for k in [[0u8; 32], n, [0xff; 32]] {
            assert!(k256::ecdsa::SigningKey::from_slice(&k).is_err());
            let e = LocalSigner::from_key_bytes(&KeyBytes::from_slice(&k).unwrap()).unwrap_err();
            assert!(
                matches!(e, KeystoreError::Malformed(m) if m.contains("curve order")),
                "{e:?}"
            );
        }
    }
}
