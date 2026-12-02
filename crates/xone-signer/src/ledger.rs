//! Ledger Ethereum-app account signing (feature `ledger`, off by default).
//!
//! APDU layout: Ledger `app-ethereum` doc/ethapp.adoc (LedgerHQ/app-ethereum, Apache-2.0,
//! AGPL-compatible). This module builds and parses APDUs only; a [`Transport`] carries them
//! (`ledger_hid`, std-only Linux hidraw, so the feature adds no USB or HID dependency).
//! `xone account ledger-address` reads an address; nothing in this build signs with a device,
//! and there is no `--signer.ledger` flag. It is meant for transactions and messages, never
//! blocks or votes; when a signing flag is added, it must be refused with `--mine`.
//! [`Ledger::sign_transaction_for`] checks that the signature recovers to the expected address.

use alloy_primitives::{keccak256, Address, B256};

const CLA: u8 = 0xE0;
const INS_GET_ADDRESS: u8 = 0x02;
const INS_SIGN_TX: u8 = 0x04;
/// Largest data field of one APDU chunk the Ethereum app accepts.
const CHUNK: usize = 150;
const HARDENED: u32 = 0x8000_0000;

/// Failure of a device exchange, with the cause an operator can act on.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LedgerError {
    #[error("ledger is locked: enter the PIN on the device")]
    Locked,
    #[error("ethereum app is not open on the ledger: open it and retry")]
    AppNotOpen,
    #[error("request rejected on the ledger")]
    UserRejected,
    #[error("ledger refused the data (enable blind signing or contract data in the app settings)")]
    InvalidData,
    #[error("ledger signature does not recover to the expected address")]
    WrongSigner,
    #[error("ledger status {0:#06x}")]
    Status(u16),
    #[error("short or malformed ledger response")]
    Malformed,
    #[error("chain id {0} too large for a one-byte legacy v: sign it as an EIP-1559 transaction")]
    ChainIdTooLarge(u64),
    #[error("bad derivation path: {0}")]
    Path(String),
    #[error("transport: {0}")]
    Transport(String),
}

/// One APDU round trip. Returns the full response: data then the two status bytes.
pub trait Transport {
    fn exchange(&mut self, apdu: &[u8]) -> Result<Vec<u8>, LedgerError>;
}

/// Map a status word to an error (`0x9000` is success).
pub fn map_status(sw: u16) -> Result<(), LedgerError> {
    match sw {
        0x9000 => Ok(()),
        0x6985 => Err(LedgerError::UserRejected),
        0x6982 | 0x5515 => Err(LedgerError::Locked),
        0x6511 | 0x6E00 | 0x6D00 => Err(LedgerError::AppNotOpen),
        0x6A80 => Err(LedgerError::InvalidData),
        other => Err(LedgerError::Status(other)),
    }
}

/// Split a response into data and check its status word.
fn data_of(resp: &[u8]) -> Result<&[u8], LedgerError> {
    let n = resp.len().checked_sub(2).ok_or(LedgerError::Malformed)?;
    map_status(u16::from_be_bytes([resp[n], resp[n + 1]]))?;
    Ok(&resp[..n])
}

/// Parse `m/44'/60'/0'/0/0` (`'` or `h` hardened).
pub fn parse_path(s: &str) -> Result<Vec<u32>, LedgerError> {
    let bad = || LedgerError::Path(s.to_owned());
    let rest = s.strip_prefix("m/").ok_or_else(bad)?;
    let out: Vec<u32> = rest
        .split('/')
        .map(|p| {
            let (n, h) = match p.strip_suffix(['\'', 'h']) {
                Some(n) => (n, HARDENED),
                None => (p, 0),
            };
            let n: u32 = n.parse().map_err(|_| bad())?;
            if n >= HARDENED {
                return Err(bad());
            }
            Ok(n | h)
        })
        .collect::<Result<_, _>>()?;
    if out.len() > 10 {
        return Err(bad());
    }
    Ok(out)
}

/// The default path `m/44'/60'/0'/0/index`.
pub fn default_path(index: u32) -> Vec<u32> {
    vec![HARDENED | 44, HARDENED | 60, HARDENED, 0, index]
}

fn path_bytes(path: &[u32]) -> Vec<u8> {
    let mut v = vec![u8::try_from(path.len()).unwrap_or(u8::MAX)];
    for p in path {
        v.extend_from_slice(&p.to_be_bytes());
    }
    v
}

fn apdu(ins: u8, p1: u8, data: &[u8]) -> Vec<u8> {
    let mut v = vec![
        CLA,
        ins,
        p1,
        0x00,
        u8::try_from(data.len()).unwrap_or(u8::MAX),
    ];
    v.extend_from_slice(data);
    v
}

/// GET ETH PUBLIC ADDRESS. `confirm` shows the address on the device first.
pub fn get_address_apdu(path: &[u32], confirm: bool) -> Vec<u8> {
    apdu(INS_GET_ADDRESS, u8::from(confirm), &path_bytes(path))
}

/// SIGN ETH TRANSACTION chunks: path plus payload split in 150-byte data fields, P1 `00` first
/// and `80` after. `payload` is the unsigned transaction: for legacy the EIP-155 signing RLP
/// `rlp([nonce, gasprice, gaslimit, to, value, data, chain_id, 0, 0])`, for EIP-1559
/// `0x02 || rlp([...])`.
pub fn sign_tx_apdus(path: &[u32], payload: &[u8]) -> Vec<Vec<u8>> {
    let mut data = path_bytes(path);
    data.extend_from_slice(payload);
    data.chunks(CHUNK)
        .enumerate()
        .map(|(i, c)| apdu(INS_SIGN_TX, if i == 0 { 0x00 } else { 0x80 }, c))
        .collect()
}

/// An r, s and recovery parity (0 or 1) signature.
#[derive(Debug, PartialEq, Eq)]
pub struct Signature {
    pub r: B256,
    pub s: B256,
    pub parity: u8,
}

pub struct Ledger<T: Transport> {
    transport: T,
}

impl<T: Transport> Ledger<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    /// Derive the account address at `path`.
    pub fn address(&mut self, path: &[u32], confirm: bool) -> Result<Address, LedgerError> {
        let resp = self.transport.exchange(&get_address_apdu(path, confirm))?;
        let d = data_of(&resp)?;
        let plen = usize::from(*d.first().ok_or(LedgerError::Malformed)?);
        let alen = usize::from(*d.get(1 + plen).ok_or(LedgerError::Malformed)?);
        let hex = d
            .get(2 + plen..2 + plen + alen)
            .ok_or(LedgerError::Malformed)?;
        let hex = std::str::from_utf8(hex).map_err(|_| LedgerError::Malformed)?;
        hex.parse().map_err(|_| LedgerError::Malformed)
    }

    /// Sign an unsigned transaction payload (see [`sign_tx_apdus`]). `legacy_chain_id` is the
    /// EIP-155 chain id for a legacy payload, `None` for a typed one.
    // A legacy v is one byte, so chain_id*2+35 must be <= 255 (chain id <= 110). A larger id is
    // refused rather than guessed: a wrong v would recover a different signer.
    pub fn sign_transaction(
        &mut self,
        path: &[u32],
        payload: &[u8],
        legacy_chain_id: Option<u64>,
    ) -> Result<Signature, LedgerError> {
        let base = match legacy_chain_id {
            Some(c) => Some(
                c.checked_mul(2)
                    .and_then(|v| v.checked_add(35))
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or(LedgerError::ChainIdTooLarge(c))?,
            ),
            None => None,
        };
        let mut last = Vec::new();
        for a in sign_tx_apdus(path, payload) {
            last = self.transport.exchange(&a)?;
            data_of(&last)?;
        }
        let d = data_of(&last)?;
        if d.len() != 65 {
            return Err(LedgerError::Malformed);
        }
        let parity = match base {
            Some(b) => d[0].checked_sub(b).filter(|p| *p <= 1),
            None => Some(d[0]).filter(|p| *p <= 1),
        }
        .ok_or(LedgerError::Malformed)?;
        Ok(Signature {
            r: B256::from_slice(&d[1..33]),
            s: B256::from_slice(&d[33..65]),
            parity,
        })
    }

    /// [`Self::sign_transaction`], then require the signature to recover, over
    /// `keccak256(payload)`, to `expected` (normally [`Self::address`] at the same `path`).
    pub fn sign_transaction_for(
        &mut self,
        path: &[u32],
        payload: &[u8],
        legacy_chain_id: Option<u64>,
        expected: Address,
    ) -> Result<Signature, LedgerError> {
        let sig = self.sign_transaction(path, payload, legacy_chain_id)?;
        let mut rsv = [0u8; 65];
        rsv[..32].copy_from_slice(sig.r.as_slice());
        rsv[32..64].copy_from_slice(sig.s.as_slice());
        rsv[64] = sig.parity;
        match xone_primitives::ecrecover(&keccak256(payload), &rsv) {
            Ok(a) if a == expected => Ok(sig),
            _ => Err(LedgerError::WrongSigner),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod tests {
    use super::*;

    struct Fake(Vec<Vec<u8>>);
    impl Transport for Fake {
        fn exchange(&mut self, _apdu: &[u8]) -> Result<Vec<u8>, LedgerError> {
            Ok(self.0.remove(0))
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn get_address_apdu_matches_the_doc_layout() {
        // CLA E0, INS 02, P1 00, P2 00, Lc 15, 5 path elements (m/44'/60'/0'/0/0).
        let want = "e002000015058000002c8000003c800000000000000000000000";
        assert_eq!(hex(&get_address_apdu(&default_path(0), false)), want);
        assert_eq!(get_address_apdu(&default_path(0), true)[2], 1);
        assert_eq!(parse_path("m/44'/60'/0'/0/0").unwrap(), default_path(0));
        assert!(parse_path("44/60").is_err());
    }

    #[test]
    fn sign_apdus_chunk_at_150_bytes() {
        let a = sign_tx_apdus(&default_path(1), &[7u8; 200]);
        assert_eq!(a.len(), 2);
        assert_eq!((a[0][1], a[0][2], a[0][4]), (0x04, 0x00, 150));
        assert_eq!((a[1][2], a[1][4]), (0x80, 21 + 200 - 150));
    }

    #[test]
    fn status_words_map_to_clear_errors() {
        assert_eq!(map_status(0x6985), Err(LedgerError::UserRejected));
        assert_eq!(map_status(0x5515), Err(LedgerError::Locked));
        assert_eq!(map_status(0x6982), Err(LedgerError::Locked));
        assert_eq!(map_status(0x6E00), Err(LedgerError::AppNotOpen));
        assert_eq!(map_status(0x6511), Err(LedgerError::AppNotOpen));
        assert_eq!(map_status(0x1234), Err(LedgerError::Status(0x1234)));
    }

    #[test]
    fn legacy_v_for_chain_51_and_large_chain() {
        let sig = |v: u8| {
            let mut r = vec![v];
            r.extend([1u8; 64]);
            r.extend([0x90, 0x00]);
            r
        };
        // chain 51: base 137, parity 0 and 1.
        let mut l = Ledger::new(Fake(vec![sig(137), sig(138), sig(140)]));
        assert_eq!(l.sign_transaction(&[], &[1], Some(51)).unwrap().parity, 0);
        assert_eq!(l.sign_transaction(&[], &[1], Some(51)).unwrap().parity, 1);
        // a v that is neither parity is refused, not truncated.
        assert_eq!(
            l.sign_transaction(&[], &[1], Some(51)),
            Err(LedgerError::Malformed)
        );
        // Sepolia: no one-byte v exists.
        let mut l = Ledger::new(Fake(vec![]));
        assert_eq!(
            l.sign_transaction(&[], &[1], Some(11_155_111)),
            Err(LedgerError::ChainIdTooLarge(11_155_111))
        );
    }

    #[test]
    fn address_and_signature_parse() {
        let addr = "dc1b0c27b3bd3b94f7c4d7d6d4d31e0bd6c8a1a3";
        let mut r = vec![65];
        r.extend([4u8; 65]);
        r.push(40);
        r.extend(addr.as_bytes());
        r.extend([0x90, 0x00]);
        let mut sig = vec![135 + 1]; // chain 50: v = 50*2+35 + parity 1
        sig.extend([1u8; 32]);
        sig.extend([2u8; 32]);
        sig.extend([0x90, 0x00]);
        let mut l = Ledger::new(Fake(vec![r, sig, vec![0x69, 0x85]]));
        assert_eq!(
            l.address(&default_path(0), false).unwrap(),
            addr.parse::<Address>().unwrap()
        );
        let s = l
            .sign_transaction(&default_path(0), &[1, 2, 3], Some(50))
            .unwrap();
        assert_eq!(s.parity, 1);
        assert_eq!(
            l.sign_transaction(&default_path(0), &[1], None),
            Err(LedgerError::UserRejected)
        );
    }

    #[test]
    fn sign_transaction_for_checks_the_recovered_address() {
        use xone_primitives::{Domain, Signer};
        let key = crate::LocalSigner::from_dev_seed("ledger-recover").unwrap();
        let payload = [0xc0u8, 1, 2, 3];
        let s = key.sign(Domain::TxTyped, &keccak256(payload)).unwrap();
        let reply = |b: &[u8]| {
            let mut r = vec![b[64]]; // typed: v is the parity
            r.extend_from_slice(&b[..64]);
            r.extend([0x90, 0x00]);
            r
        };
        let mut l = Ledger::new(Fake(vec![reply(&s.bytes), reply(&s.bytes)]));
        l.sign_transaction_for(&default_path(0), &payload, None, key.address())
            .unwrap();
        assert_eq!(
            l.sign_transaction_for(&default_path(0), &payload, None, Address::repeat_byte(1)),
            Err(LedgerError::WrongSigner)
        );
    }
}
