use super::*;
use alloy_primitives::{hex, keccak256, B256};
use secp256k1::{Message, SecretKey, SECP256K1};
use std::{cell::RefCell, rc::Rc};
use xone_signer::ledger::{default_path, Ledger, LedgerError, Transport};

fn addr_of(k: &SecretKey) -> Address {
    let pk = k.public_key(SECP256K1).serialize_uncompressed();
    Address::from_slice(&keccak256(&pk[1..])[12..])
}

fn key() -> SecretKey {
    SecretKey::from_secret_bytes([0x46; 32]).unwrap()
}

/// A device that answers in the doc's response layouts. GET ADDRESS: `plen, pubkey, alen, hex
/// address, 9000`. SIGN: `v, r, s, 9000`, the signature of `sign_key` over the keccak of the
/// payload received; `v_base` is the legacy v offset (chain*2+35) or 0 for a typed payload.
struct Fake {
    sign_key: SecretKey,
    v_base: u8,
    payload: Rc<RefCell<Vec<u8>>>,
}

impl Transport for Fake {
    fn exchange(&mut self, apdu: &[u8]) -> Result<Vec<u8>, LedgerError> {
        let mut r = Vec::new();
        if apdu[1] == 0x02 {
            r.push(65);
            r.extend(key().public_key(SECP256K1).serialize_uncompressed());
            r.push(40);
            r.extend(hex::encode(addr_of(&key())).bytes());
        } else {
            let d = &apdu[5..];
            // the first chunk starts with the 21-byte path
            self.payload
                .borrow_mut()
                .extend(if apdu[2] == 0 { &d[21..] } else { d });
            let m = Message::from_digest(keccak256(&*self.payload.borrow()).0);
            let (id, rs) =
                RecoverableSignature::sign_ecdsa_recoverable(m, &self.sign_key).serialize_compact();
            r.push(self.v_base + i32::from(id) as u8);
            r.extend(rs);
        }
        r.extend([0x90, 0x00]);
        Ok(r)
    }
}

type Signed = (Result<(Vec<u8>, B256), String>, Vec<u8>);

fn sign(json: &str, v_base: u8, sign_key: SecretKey) -> Signed {
    let payload = Rc::new(RefCell::new(Vec::new()));
    let mut l = Ledger::new(Fake {
        sign_key,
        v_base,
        payload: payload.clone(),
    });
    let r = ledger_sign_with(&mut l, &default_path(0), json);
    let p = payload.borrow().clone();
    (r, p)
}

const LEGACY: &str = r#"{"from":"0x9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F","to":"0x3535353535353535353535353535353535353535","nonce":"0x9","gas":"0x5208","gasPrice":"0x4a817c800","value":"0xde0b6b3a7640000","data":"0x","chainId":"0x1"}"#;
const DYN: &str = r#"{"to":"0x3535353535353535353535353535353535353535","nonce":"1","gas":"21000","maxFeePerGas":"2","maxPriorityFeePerGas":"1","value":"0","chainId":"50"}"#;

#[test]
fn legacy_matches_the_eip155_example() {
    // EIP-155 "Example" (key 0x4646..46): the payload sent is its signing data, the signed
    // transaction is the EIP's own.
    let (r, payload) = sign(LEGACY, 37, key());
    assert_eq!(
        hex::encode(payload),
        "ec098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a764000080018080"
    );
    let (raw, hash) = r.unwrap();
    assert_eq!(
        hex::encode(&raw),
        "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
    );
    assert_eq!(hash, keccak256(&raw));
}

#[test]
fn legacy_v_on_chain_50_and_51() {
    for (chain, base) in [(50u64, 135u8), (51, 137)] {
        let j = LEGACY.replace(r#""chainId":"0x1""#, &format!(r#""chainId":"{chain}""#));
        let (raw, _) = sign(&j, base, key()).0.unwrap();
        let t = xone_executor::tx::decode(&raw, chain).unwrap();
        assert_eq!((t.from, t.chain_id), (addr_of(&key()), Some(chain)));
    }
    // a chain id with no one-byte v is refused, not guessed
    let j = LEGACY.replace(r#""chainId":"0x1""#, r#""chainId":"11155111""#);
    assert!(sign(&j, 0, key()).0.unwrap_err().contains("too large"));
}

#[test]
fn eip1559_payload_and_signed_transaction() {
    let (r, payload) = sign(DYN, 0, key());
    // 02 || rlp([chain 0x32, nonce 1, tip 1, fee 2, gas 0x5208, to, value 0, data, []])
    assert_eq!(
        hex::encode(payload),
        "02df320101028252089435353535353535353535353535353535353535358080c0"
    );
    let (raw, hash) = r.unwrap();
    assert_eq!(raw[0], 2);
    assert_eq!(hash, keccak256(&raw));
    let t = xone_executor::tx::decode(&raw, 50).unwrap();
    assert_eq!(
        (t.ty, t.from, t.priority_fee),
        (2, addr_of(&key()), Some(1))
    );
}

#[test]
fn a_signer_that_is_not_the_device_is_refused() {
    let other = SecretKey::from_secret_bytes([0x47; 32]).unwrap();
    let e = sign(LEGACY, 37, other).0.unwrap_err();
    assert!(e.contains("not the device address"), "{e}");
}

#[test]
fn from_must_be_the_device_address() {
    let j = LEGACY.replace(
        "9d8A62f656a8d1615C1294fd71e9CFb3E4855A4F",
        "0000000000000000000000000000000000000001",
    );
    assert!(sign(&j, 37, key()).0.unwrap_err().contains("from"));
}
