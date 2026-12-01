//! PKCS#11 key backend (`pkcs11` feature): a secp256k1 key held by label in an HSM.
//!
//! `CKM_ECDSA` signs the 32-byte digest as is and returns raw `r || s`; the caller
//! ([`super::finish_signature`]) does low-S and `v`. The PIN comes from a 0600 file.

use std::path::Path;
use std::sync::Mutex;

use alloy_primitives::{keccak256, Address, B256};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use xone_primitives::CryptoError;

use super::KeyBackend;

pub struct Pkcs11Key {
    // Keeps the module loaded for the life of the session.
    _ctx: Pkcs11,
    session: Mutex<Session>,
    key: cryptoki::object::ObjectHandle,
    address: Address,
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

impl Pkcs11Key {
    pub fn open(
        module: &Path,
        slot_id: u64,
        label: &str,
        pin_file: &Path,
        expected: Option<Address>,
    ) -> Result<Self, String> {
        let pin = crate::secure_file::read_secret_file(pin_file, None, 256)
            .map_err(|e| format!("PIN file: {e}"))?;
        let pin = String::from_utf8(pin.to_vec()).map_err(|_| "PIN file is not UTF-8")?;
        let ctx = Pkcs11::new(module).map_err(|e| format!("load module: {e}"))?;
        ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .map_err(|e| format!("initialize: {e}"))?;
        let slot = Slot::try_from(slot_id).map_err(|e| format!("slot: {e}"))?;
        let session = ctx
            .open_ro_session(slot)
            .map_err(|e| format!("open session: {e}"))?;
        session
            .login(UserType::User, Some(&AuthPin::new(pin.trim().into())))
            .map_err(|e| format!("login: {e}"))?;
        let find = |class| {
            session
                .find_objects(&[
                    Attribute::Label(label.as_bytes().to_vec()),
                    Attribute::Class(class),
                ])
                .map_err(|e| format!("find: {e}"))
        };
        let (privs, pubs) = (
            find(ObjectClass::PRIVATE_KEY)?,
            find(ObjectClass::PUBLIC_KEY)?,
        );
        let (&key, &public) = match (privs.as_slice(), pubs.as_slice()) {
            ([k], [p]) => (k, p),
            _ => return Err(format!("label {label} must name exactly one key pair")),
        };
        let attrs = session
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
            _ctx: ctx,
            session: Mutex::new(session),
            key,
            address,
        })
    }
}

impl KeyBackend for Pkcs11Key {
    fn address(&self) -> Address {
        self.address
    }

    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], CryptoError> {
        let s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        let out = s
            .sign(&Mechanism::Ecdsa, self.key, digest.as_slice())
            .map_err(|_| CryptoError::Sign)?;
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
}
