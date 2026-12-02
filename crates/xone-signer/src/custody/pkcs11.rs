//! PKCS#11 key backend (`pkcs11` feature): a secp256k1 key held by label in an HSM.
//!
//! `CKM_ECDSA` signs the 32-byte digest as is and returns raw `r || s`; the caller
//! ([`super::finish_signature`]) does low-S and `v`. The PIN comes from a 0600 file and is
//! held only in zeroizing memory; a lost session is logged back in once per failed request.
//! The module path must be absolute and writable only by root or this user.

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;

use alloy_primitives::{keccak256, Address, B256};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::RvError;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use xone_primitives::CryptoError;

use super::KeyBackend;

pub struct Pkcs11Key {
    // Keeps the module loaded for the life of the session.
    ctx: Pkcs11,
    slot: Slot,
    label: String,
    // Held (zeroized on drop by `secrecy`) so a lost session can be logged back in.
    pin: AuthPin,
    inner: Mutex<Open>,
    address: Address,
}

/// The logged-in session and the key handle found in it.
struct Open {
    session: Session,
    key: ObjectHandle,
}

/// Address of an uncompressed secp256k1 point as `CKA_EC_POINT` returns it: raw `04 || X || Y`
/// or wrapped in a DER OCTET STRING (`04 41 ...`).
pub fn address_from_ec_point(p: &[u8]) -> Result<Address, String> {
    let point = match p {
        [0x04, 0x41, rest @ ..] if rest.len() == 65 => rest,
        _ => p,
    };
    match point {
        [0x04, xy @ ..] if xy.len() == 64 => Ok(Address::from_slice(&keccak256(xy)[12..])),
        _ => Err("CKA_EC_POINT is not an uncompressed secp256k1 point".into()),
    }
}

/// Refuse a module path another user could have written: it must be absolute, a regular file
/// owned by root or `uid`, not group- or world-writable, in a directory with the same rules.
pub fn check_module_path(module: &Path, uid: u32) -> Result<(), String> {
    if !module.is_absolute() {
        return Err(format!(
            "{}: --pkcs11.module must be an absolute path",
            module.display()
        ));
    }
    let check = |p: &Path, what: &str| -> Result<std::fs::Metadata, String> {
        let md = std::fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if md.uid() != 0 && md.uid() != uid {
            return Err(format!(
                "{}: {what} is owned by uid {}, not root or this user",
                p.display(),
                md.uid()
            ));
        }
        let mode = md.permissions().mode() & 0o7777;
        if mode & 0o022 != 0 {
            return Err(format!(
                "{}: {what} mode {mode:o} is group- or world-writable",
                p.display()
            ));
        }
        Ok(md)
    };
    if !check(module, "PKCS#11 module")?.is_file() {
        return Err(format!("{}: not a regular file", module.display()));
    }
    if let Some(dir) = module.parent() {
        check(dir, "PKCS#11 module directory")?;
    }
    Ok(())
}

/// Errors after which a fresh session and login may succeed.
fn session_lost(e: &cryptoki::error::Error) -> bool {
    matches!(
        e,
        cryptoki::error::Error::Pkcs11(
            RvError::UserNotLoggedIn
                | RvError::SessionHandleInvalid
                | RvError::SessionClosed
                | RvError::DeviceRemoved
                | RvError::TokenNotPresent
                | RvError::KeyHandleInvalid,
            _
        )
    )
}

fn login(ctx: &Pkcs11, slot: Slot, label: &str, pin: &AuthPin) -> Result<Open, String> {
    let session = ctx
        .open_ro_session(slot)
        .map_err(|e| format!("open session: {e}"))?;
    match session.login(UserType::User, Some(pin)) {
        Ok(()) | Err(cryptoki::error::Error::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
        Err(e) => return Err(format!("login: {e}")),
    }
    let find = |class| {
        session
            .find_objects(&[
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::Class(class),
            ])
            .map_err(|e| format!("find: {e}"))
    };
    let privs = find(ObjectClass::PRIVATE_KEY)?;
    let key = match privs.as_slice() {
        [k] => *k,
        _ => return Err(format!("label {label} must name exactly one private key")),
    };
    Ok(Open { session, key })
}

impl Pkcs11Key {
    pub fn open(
        module: &Path,
        slot_id: u64,
        label: &str,
        pin_file: &Path,
        expected: Option<Address>,
    ) -> Result<Self, String> {
        let uid = super::current_uid().map_err(|e| format!("current user: {e}"))?;
        check_module_path(module, uid)?;
        let raw = crate::secure_file::read_secret_file(pin_file, None, 256)
            .map_err(|e| format!("PIN file: {e}"))?;
        // borrowed from the zeroizing buffer: no plain String copy of the PIN is made
        let pin_str = std::str::from_utf8(&raw).map_err(|_| "PIN file is not UTF-8")?;
        let pin = AuthPin::new(pin_str.trim().into());
        let ctx = Pkcs11::new(module).map_err(|e| format!("load module: {e}"))?;
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|e| format!("initialize: {e}"))?;
        let slot = Slot::try_from(slot_id).map_err(|e| format!("slot: {e}"))?;
        let open = login(&ctx, slot, label, &pin)?;
        let pubs = open
            .session
            .find_objects(&[
                Attribute::Label(label.as_bytes().to_vec()),
                Attribute::Class(ObjectClass::PUBLIC_KEY),
            ])
            .map_err(|e| format!("find: {e}"))?;
        let public = match pubs.as_slice() {
            [p] => *p,
            _ => return Err(format!("label {label} must name exactly one key pair")),
        };
        let attrs = open
            .session
            .get_attributes(public, &[AttributeType::EcPoint])
            .map_err(|e| format!("read public key: {e}"))?;
        let address = match attrs.first() {
            Some(Attribute::EcPoint(p)) => address_from_ec_point(p)?,
            _ => return Err("public key has no CKA_EC_POINT".into()),
        };
        if expected.is_some_and(|e| e != address) {
            return Err(format!("HSM key is {address}, not the configured address"));
        }
        Ok(Self {
            ctx,
            slot,
            label: label.to_owned(),
            pin,
            inner: Mutex::new(open),
            address,
        })
    }
}

impl KeyBackend for Pkcs11Key {
    fn address(&self) -> Address {
        self.address
    }

    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], CryptoError> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let out = match g.session.sign(&Mechanism::Ecdsa, g.key, digest.as_slice()) {
            Ok(out) => out,
            Err(e) if session_lost(&e) => {
                // Token reset or session dropped: open a new session, log in again, find the
                // key again, and retry once. The caller's address check still applies.
                tracing::warn!(label = %self.label, error = %e, "custody: HSM session lost; logging in again");
                let fresh = login(&self.ctx, self.slot, &self.label, &self.pin).map_err(|e| {
                    tracing::warn!(label = %self.label, error = %e, "custody: HSM re-login failed");
                    CryptoError::Sign
                })?;
                *g = fresh;
                g.session
                    .sign(&Mechanism::Ecdsa, g.key, digest.as_slice())
                    .map_err(|_| CryptoError::Sign)?
            }
            Err(_) => return Err(CryptoError::Sign),
        };
        out.try_into().map_err(|_| CryptoError::Sign)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod tests {
    use super::*;

    /// Fixed vector: secp256k1 generator G (private key 1) has the well-known address
    /// 0x7e5f4552091a69125d5dfcb7b8c2659029395bdf, raw and DER-wrapped.
    #[test]
    fn ec_point_to_address() {
        let g = alloy_primitives::hex::decode(
            "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798\
             483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
        )
        .unwrap();
        let want: Address = "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"
            .parse()
            .unwrap();
        assert_eq!(address_from_ec_point(&g).unwrap(), want);
        let wrapped = [&[0x04, 0x41][..], &g].concat();
        assert_eq!(address_from_ec_point(&wrapped).unwrap(), want);
        assert!(address_from_ec_point(&g[..64]).is_err());
    }

    #[test]
    fn module_path_must_be_absolute_and_not_writable_by_others() {
        use std::os::unix::fs::PermissionsExt;
        let uid = crate::custody::current_uid().unwrap();
        assert!(check_module_path(Path::new("lib.so"), uid)
            .unwrap_err()
            .contains("absolute"));
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let m = dir.path().join("lib.so");
        std::fs::write(&m, b"x").unwrap();
        std::fs::set_permissions(&m, std::fs::Permissions::from_mode(0o644)).unwrap();
        check_module_path(&m, uid).unwrap();
        std::fs::set_permissions(&m, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(check_module_path(&m, uid).unwrap_err().contains("writable"));
        std::fs::set_permissions(&m, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_module_path(&m, uid)
            .unwrap_err()
            .contains("directory"));
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        // another owner (uid that is neither root nor ours)
        if uid != 0 {
            assert!(check_module_path(&m, uid.wrapping_add(1).max(1))
                .unwrap_err()
                .contains("owned by"));
        }
        assert!(check_module_path(dir.path(), uid)
            .unwrap_err()
            .contains("regular file"));
    }
}
