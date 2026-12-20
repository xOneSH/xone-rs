//! Type `0x50` account keys of a PQ devnet (feature `pq-devnet`): `xone pq account-keygen` makes
//! an `xone-pq-2` key file of any storable account scheme (`xone_signer::pq_keystore::STORABLE`:
//! ML-DSA-44, -65, -87 and the twelve SLH-DSA sets), and `xone pq send` signs a type `0x50`
//! transaction with it. One table ([`by_id`]) maps each id to its library: `ml-dsa` for ML-DSA
//! (the crate the hybrid consensus keys sign with) and `fips205` for SLH-DSA (the crate the devnet
//! verifies with), so no PQ crate is added to the `-pq` build.
//!
//! Both parts are signed as `pq-tx-type.md` section 2 lays them out (`PqTx::hybrid_preimage`,
//! `PqTx::pq_message`), pure mode with an empty context, and checked before anything is sent: the
//! encoding decodes strictly, the secp256k1 part recovers the sender, and the devnet verifier the
//! node runs for type `0x50` accepts the PQ part.

use std::path::Path;

use alloy_primitives::{keccak256, Address, B256};
use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
use xone_primitives::pq_tx::PqTx;
use xone_primitives::Domain;
use xone_signer::keystore_dir::Kdf;
use xone_signer::pq_keystore::{self, PairCheck, PqSecret};
use zeroize::Zeroizing;

/// Runs `$ml` with `$m` the `ml-dsa` parameter set of an ML-DSA id (2, 3, 8), `$slh` with `$p`
/// the `fips205` module of an SLH-DSA id (4, 11 to 21), and `$none` for every other id.
macro_rules! by_id {
    ($id:expr, $m:ident, $p:ident, $ml:expr, $slh:expr, $none:expr) => {
        match $id {
            0x0002 => {
                type $m = ml_dsa::MlDsa65;
                $ml
            }
            0x0003 => {
                type $m = ml_dsa::MlDsa87;
                $ml
            }
            0x0008 => {
                type $m = ml_dsa::MlDsa44;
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

/// The account scheme id of `--scheme`: a number (decimal, or hex with `0x`) or a keystore name,
/// with case, `-` and `_` ignored (`mldsa44`, `ML-DSA-87`, `slh-dsa-shake-256f`). Only a storable id
/// is accepted.
pub fn scheme_id(s: &str) -> Result<u16, String> {
    let norm = |x: &str| {
        x.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase()
    };
    let is_account_scheme =
        |id: u16| pq_keystore::STORABLE.contains(&id) && id != pq_keystore::LEAN_XMSS_160_ID;
    let id = match s.strip_prefix("0x") {
        Some(h) => u16::from_str_radix(h, 16).ok(),
        None => s.parse::<u16>().ok().or_else(|| {
            pq_keystore::STORABLE
                .into_iter()
                .filter(|&id| is_account_scheme(id))
                .find(|&id| pq_keystore::algorithm_name(id).is_some_and(|n| norm(n) == norm(s)))
        }),
    };
    id.filter(|&id| is_account_scheme(id)).ok_or_else(|| {
        let names: Vec<String> = pq_keystore::STORABLE
            .iter()
            .map(|&id| {
                format!(
                    "{id:#06x} {}",
                    pq_keystore::algorithm_name(id).unwrap_or("?")
                )
            })
            .collect();
        format!(
            "--scheme {s}: not an account scheme the keystore stores ({})",
            names.join(", ")
        )
    })
}

/// `SK.seed`, `SK.prf` and `PK.seed` of an SLH-DSA set with `N`-byte seeds, the first `3 N` bytes
/// of `b`.
fn slh_seeds<const N: usize>(b: &[u8]) -> Option<Zeroizing<[[u8; N]; 3]>> {
    let mut s = Zeroizing::new([[0u8; N]; 3]);
    for (i, x) in s.iter_mut().enumerate() {
        x.copy_from_slice(b.get(N * i..N * (i + 1))?);
    }
    Some(s)
}

/// The pair check of an account key file: ML-DSA derives the key from the stored seed; SLH-DSA
/// recomputes `PK.root` from `SK.seed`, `SK.prf` and `PK.seed` (FIPS 205 Algorithm 18), so a key
/// whose stored `PK.root` is not its own is refused.
pub struct AccountPair;

impl PairCheck for AccountPair {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        by_id!(
            id,
            M,
            p,
            {
                let seed = Zeroizing::new(<[u8; 32]>::try_from(secret).ok()?);
                Some(
                    ml_dsa::SigningKey::<M>::from_seed((&*seed).into())
                        .expanded_key()
                        .verifying_key()
                        .encode()
                        .to_vec(),
                )
            },
            {
                let s = slh_seeds::<{ p::N }>(secret)?;
                let pk = p::KG::keygen_from_seed(&s[0], &s[1], &s[2])
                    .0
                    .into_bytes()
                    .to_vec();
                (secret.len() == p::SK_LEN && secret[2 * p::N..] == pk[..]).then_some(pk)
            },
            None
        )
    }
}

/// A new key of `id` from the operating-system random source: the stored secret (the form of
/// `pq_keystore::sizes`, cleared on drop) and the public key.
pub fn new_key(id: u16) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), String> {
    let mut seed = Zeroizing::new([0u8; 96]);
    getrandom::fill(seed.as_mut_slice()).map_err(|e| format!("no system randomness: {e}"))?;
    // an ML-DSA secret is its 32-byte seed: no parameter set is named, hence `_M`
    let secret = by_id!(
        id,
        _M,
        p,
        Zeroizing::new(seed[..32].to_vec()),
        {
            let s = slh_seeds::<{ p::N }>(seed.as_slice()).ok_or("seed length")?;
            let (_, sk) = p::KG::keygen_from_seed(&s[0], &s[1], &s[2]);
            Zeroizing::new(Zeroizing::new(sk.into_bytes()).to_vec())
        },
        return Err(format!("id {id:#06x} is not a storable account scheme"))
    );
    let pk = AccountPair
        .public_key(id, &secret)
        .ok_or("the new key does not pass its own pair check")?;
    Ok((secret, pk))
}

/// The PQ part of a chain message: `msg` signed by the stored `secret` of `id`, pure mode, empty
/// context. ML-DSA is deterministic, as the consensus role keys sign; SLH-DSA is hedged.
pub fn sign(id: u16, secret: &[u8], msg: &[u8]) -> Result<Vec<u8>, String> {
    by_id!(
        id,
        M,
        p,
        {
            let seed = Zeroizing::new(<[u8; 32]>::try_from(secret).map_err(|_| "secret length")?);
            ml_dsa::SigningKey::<M>::from_seed((&*seed).into())
                .expanded_key()
                .sign_deterministic(msg, &[])
                .map(|s| s.encode().to_vec())
                .map_err(|_| "ML-DSA signing failed".to_string())
        },
        {
            let sk =
                Zeroizing::new(<[u8; p::SK_LEN]>::try_from(secret).map_err(|_| "secret length")?);
            p::PrivateKey::try_from_bytes(*sk)
                .map_err(|e| e.to_string())?
                .try_sign(msg, &[], true)
                .map(|s| s.to_vec())
                .map_err(|e| e.to_string())
        },
        Err(format!("id {id:#06x} is not a storable account scheme"))
    )
}

/// Opens an account key file under the password of `password_file`, with the pair check. On unix
/// the file must not be readable or writable by group or others. Errors name the file, never the
/// key.
pub fn open(path: &Path, password_file: &Path) -> Result<PqSecret, String> {
    let shown = path.display();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(|e| format!("--key {shown}: {e}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "--key {shown}: mode {:o}, a PQ key file must be 0600",
                mode & 0o777
            ));
        }
    }
    let pw = xone_signer::local_keystore::read_password_file(password_file)
        .map_err(|e| format!("--password: {e}"))?;
    let json = std::fs::read(path).map_err(|e| format!("--key {shown}: {e}"))?;
    pq_keystore::decrypt_checked(&json, &pw, &AccountPair)
        .map_err(|e| format!("--key {shown}: {e}"))
}

/// `xone pq account-keygen`: a new key of `id` written to `out` (`xone-pq-2`, mode 0600, never over
/// an existing file) under the password of `password_file`, then read back with the pair check; a
/// file that does not open is removed. Returns the keccak256 and the length of the public key.
pub fn keygen_file(
    id: u16,
    password_file: &Path,
    out: &Path,
    light: bool,
) -> Result<(B256, usize), String> {
    let pw = xone_signer::local_keystore::read_password_file(password_file)
        .map_err(|e| format!("--password: {e}"))?;
    if out.symlink_metadata().is_ok() {
        return Err(format!(
            "--out {}: the file is already there",
            out.display()
        ));
    }
    let (secret, pk) = new_key(id)?;
    let kdf = if light { Kdf::Light } else { Kdf::Standard };
    let json = pq_keystore::encrypt(id, &secret, &pk, &pw, kdf).map_err(|e| e.to_string())?;
    crate::keystore::write_new_files(&[(out.to_path_buf(), json)])?;
    let back = std::fs::read(out).map_err(|e| format!("--out {}: {e}", out.display()))?;
    if let Err(e) = pq_keystore::decrypt_checked(&back, &pw, &AccountPair) {
        let _ = std::fs::remove_file(out);
        return Err(format!(
            "--out {}: the written key did not open, file removed: {e}",
            out.display()
        ));
    }
    Ok((keccak256(&pk), pk.len()))
}

/// `t` signed for `sender`: the secp256k1 part by `ecdsa` over `keccak256(M_c)`, the PQ part by
/// `key` over `M' = M_c || sender`; `t.auth` is replaced. Checked before it is returned: the
/// encoding decodes strictly, the secp256k1 part recovers `sender`, and the devnet verifier of the
/// scheme accepts the PQ part.
pub fn sign_tx(
    mut t: PqTx,
    ecdsa: &impl xone_primitives::Signer,
    sender: Address,
    key: &PqSecret,
) -> Result<PqTx, String> {
    if t.pq_alg != key.algorithm {
        return Err(format!(
            "the transaction names id {:#06x}, the key is {:#06x}",
            t.pq_alg, key.algorithm
        ));
    }
    let classical = ecdsa
        .sign(Domain::TxTyped, &keccak256(t.hybrid_preimage()))
        .map_err(|e| format!("secp256k1 part: {e}"))?;
    if classical.bytes.len() != xone_primitives::CLASSICAL_SIG {
        return Err("the secp256k1 part is not 65 bytes".into());
    }
    let m = t.pq_message(sender);
    let pq = sign(key.algorithm, &key.secret, &m)?;
    if !xone_evm::precompiles::pq_devnet_verify(key.algorithm, &key.public_key, &m, &pq) {
        return Err(format!(
            "the {:#06x} signature does not pass the devnet verifier",
            key.algorithm
        ));
    }
    t.auth = [classical.bytes.as_ref(), &pq].concat().into();
    let back = PqTx::decode(&t.encode()).map_err(|e| e.to_string())?;
    match back.sender() {
        Ok(a) if a == sender => Ok(t),
        Ok(a) => Err(format!("the secp256k1 part recovers {a}, not {sender}")),
        Err(e) => Err(e.to_string()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn scheme_names_and_numbers() {
        for (s, id) in [
            ("mldsa44", 0x0008),
            ("ML-DSA-87", 0x0003),
            ("ml_dsa_65", 0x0002),
            ("8", 0x0008),
            ("0x15", 0x0015),
            ("21", 0x0015),
            ("slh-dsa-sha2-128s", 0x0004),
            ("SLH-DSA-SHAKE-256f", 0x0015),
        ] {
            assert_eq!(scheme_id(s), Ok(id), "{s}");
        }
        // KEM, stateful, Falcon (not storable), unknown
        for s in ["5", "6", "9", "0xa", "0x16", "falcon512", "", "0x"] {
            assert!(scheme_id(s).is_err(), "{s}");
        }
    }

    /// Every storable id: a new key has the keystore's lengths and opens with the pair check; its
    /// signature over a message passes the devnet verifier the node runs, and not over another
    /// message; a key file with a changed public key is refused.
    #[test]
    fn every_storable_id_makes_a_key_the_devnet_verifier_accepts() {
        let pw = xone_signer::Password::new(b"pq account".to_vec());
        for id in pq_keystore::STORABLE
            .into_iter()
            .filter(|&id| id != pq_keystore::LEAN_XMSS_160_ID)
        {
            let (secret, pk) = new_key(id).unwrap();
            assert_eq!(
                pq_keystore::sizes(id),
                Some((secret.len(), pk.len())),
                "{id:#06x}"
            );
            let f = pq_keystore::encrypt(id, &secret, &pk, &pw, Kdf::Light).unwrap();
            let s = pq_keystore::decrypt_checked(f.as_bytes(), &pw, &AccountPair).unwrap();
            let sig = sign(id, &s.secret, b"m").unwrap();
            assert!(
                xone_evm::precompiles::pq_devnet_verify(id, &pk, b"m", &sig),
                "{id:#06x}"
            );
            assert!(
                !xone_evm::precompiles::pq_devnet_verify(id, &pk, b"n", &sig),
                "{id:#06x}"
            );
            let mut bad = pk.clone();
            *bad.last_mut().unwrap() ^= 1;
            let f = pq_keystore::encrypt(id, &secret, &bad, &pw, Kdf::Light).unwrap();
            assert!(
                pq_keystore::decrypt_checked(f.as_bytes(), &pw, &AccountPair).is_err(),
                "{id:#06x}"
            );
        }
        assert!(new_key(0x0005).is_err() && new_key(0x0009).is_err());
    }

    /// The pair check of an SLH-DSA key recomputes `PK.root` from the three seeds: a stored secret
    /// whose last `n` bytes (its `PK.root`) or whose `PK.seed` differ from the derived ones has no
    /// public key, and a key file that holds it is refused even with the right public key beside it.
    #[test]
    fn an_slh_dsa_key_with_a_foreign_pk_root_fails_the_pair_check() {
        let pw = xone_signer::Password::new(b"pq account".to_vec());
        for id in [0x0004u16, 0x000b] {
            let (secret, pk) = new_key(id).unwrap();
            assert_eq!(
                AccountPair.public_key(id, &secret),
                Some(pk.clone()),
                "{id:#06x}"
            );
            let n = pk.len() / 2;
            for at in [secret.len() - 1, secret.len() - n, 2 * n] {
                let mut bad = secret.to_vec();
                bad[at] ^= 1;
                assert_eq!(
                    AccountPair.public_key(id, &bad),
                    None,
                    "{id:#06x} byte {at}"
                );
                let f = pq_keystore::encrypt(id, &bad, &pk, &pw, Kdf::Light).unwrap();
                assert!(
                    pq_keystore::decrypt_checked(f.as_bytes(), &pw, &AccountPair).is_err(),
                    "{id:#06x} byte {at}"
                );
            }
        }
    }

    /// `open` refuses a key file that group or others can read or write, and names the mode and
    /// the 0600 rule; the owner's own modes (0600, 0400) open it.
    #[cfg(unix)]
    #[test]
    fn open_refuses_a_key_file_that_is_not_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let (pw, out) = (dir.path().join("password"), dir.path().join("account.json"));
        std::fs::write(&pw, b"pq account\n").unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        keygen_file(0x0008, &pw, &out, true).unwrap();
        let mode = |m: u32| std::fs::set_permissions(&out, std::fs::Permissions::from_mode(m));
        for m in [0o600, 0o400] {
            mode(m).unwrap();
            assert!(open(&out, &pw).is_ok(), "{m:o}");
        }
        for m in [0o644, 0o640, 0o604, 0o660, 0o666, 0o777] {
            mode(m).unwrap();
            let e = open(&out, &pw).err().unwrap();
            assert!(
                e.contains(&format!("mode {m:o}")) && e.contains("must be 0600"),
                "{m:o}: {e}"
            );
            assert!(e.contains("account.json"), "{e}");
        }
        mode(0o600).unwrap();
        assert!(open(&out, &pw).is_ok());
    }
}
