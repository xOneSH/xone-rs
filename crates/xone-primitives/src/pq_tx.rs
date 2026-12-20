//! PQ accounts: the reserved PQ transaction type, its size and gas arithmetic, and the devnet
//! slice: the type `0x50` codec, its signing preimage,
//! sender recovery from the secp256k1 part, the mode 0 (register) and mode 1 (hybrid)
//! transition, and the registry layout in plain storage of [`PQ_REGISTRY_ADDRESS`]. Modes 2, 3
//! and every other value are refused. This module links no PQ library: [`verify`] takes the
//! verifier and the activation predicate as arguments. The block decoder of `xone-executor`
//! refuses `0x50` as an unknown type; only its `pq-devnet` feature with the rules flag
//! `pq_tx`, which no chain spec row sets, reaches this code (`docs/pq/pq-tx-type.md`).

use alloy_primitives::{address, keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{RlpDecodable, RlpEncodable};

use crate::crypto::{AlgorithmId, CryptoError, Domain, PublicKey, Secp256k1Verifier};
use crate::crypto_hybrid::{
    hybrid_message, hybrid_signature_len, pq_sizes, verify_hybrid, HybridKey, HybridSignature,
    PqVerifier, CLASSICAL_SIG,
};
use crate::seal::{ecrecover, is_low_s};

/// The EIP-2718 type byte reserved for a PQ-authenticated transaction. Not `0x00..=0x04` (legacy
/// to EIP-7702) and not `0x05` (the EIP-7702 authorization magic). Provisional: the number is
/// assigned by the activation fork, and until then the decoder refuses it.
pub const PQ_TX_TYPE: u8 = 0x50;

/// RLP prefix bytes of a public-key byte string of length `key_len`.
///
/// This helper is for keys of two bytes or more, which includes every reserved account key
/// (32, 1,952 or 2,592 bytes). For those lengths it follows the Ethereum Yellow Paper,
/// appendix "Recursive Length Prefix", function `R_b`, and the same rule on the ethereum.org
/// RLP page: a string of fewer than 56 bytes is prefixed by one byte (`0x80 + len`); a longer
/// string is prefixed by the minimal big-endian length and by one byte (`0xb7 + len(len)`). A
/// 32-byte key takes a 1-byte prefix (`0xa0`).
///
/// The Yellow Paper's one-byte-below-128 case (a single byte less than 128 is its own
/// encoding, 0 prefix bytes) is not implemented. For `key_len == 1` this function returns 1,
/// the `0x80 + len` prefix, even when that one byte would have been a bare byte under `R_b`.
pub fn pubkey_rlp_prefix(key_len: usize) -> usize {
    if key_len < 56 {
        1
    } else {
        let mut n = key_len;
        let mut len_of_len = 0_usize;
        while n > 0 {
            len_of_len += 1;
            n >>= 8;
        }
        1 + len_of_len
    }
}

/// Gas per non-zero calldata byte (EIP-2028), the upper bound for signature and key bytes.
pub const GAS_PER_AUTH_BYTE: u64 = 16;

/// Whether `id` is a reserved, stateless signature scheme that may appear as a transaction
/// authority (`PqSchemeInfo::account`). Stateful ids such as `0x0006`
/// (`leanXMSS-Keccak256-2L16`) have sizes in [`pq_sizes`] for hybrid and QC arithmetic, but they
/// are not account schemes: a second signature at the same leaf, including replace-by-fee, breaks
/// the key.
fn is_account_signature_id(id: u16) -> bool {
    crate::pq_scheme::scheme(id).is_some_and(|s| s.account)
}

/// Bytes a PQ transaction carries for its authority, instead of today's `y r s` (about 67 B):
/// the hybrid signature (secp256k1 AND the PQ scheme `id`), plus the PQ public key on the first
/// transaction of the account (`first_use`), after which it is registered state. `None` for an
/// id that is not a reserved, stateless account signature scheme.
pub fn auth_bytes(id: u16, first_use: bool) -> Option<usize> {
    if !is_account_signature_id(id) {
        return None;
    }
    let sig = hybrid_signature_len(id)?;
    let key = if first_use {
        let pk = pq_sizes(id)?.public_key;
        pk + pubkey_rlp_prefix(pk)
    } else {
        0
    };
    Some(sig + key)
}

/// Upper bound of the calldata-style gas for [`auth_bytes`]: every byte priced as non-zero. The
/// verification gas is separate and comes from the cost lab; it is not chosen here.
pub fn auth_byte_gas(id: u16, first_use: bool) -> Option<u64> {
    auth_bytes(id, first_use)
        .and_then(|b| u64::try_from(b).ok())
        .map(|b| b * GAS_PER_AUTH_BYTE)
}

/// Devnet slice: the account that holds the PQ key registry in plain storage. Provisional, as
/// [`PQ_TX_TYPE`]: the final location (a system contract or an account field) is set by the
/// activation fork (`docs/plans/decisions/3851.md`). No precompile row executes it
/// (`crates/xone-evm/tests/pq_address_reservations.rs`).
pub const PQ_REGISTRY_ADDRESS: Address = address!("0000000000000000000000000000000000005050");

/// Mode 0: register a PQ key; the account goes `classical -> hybrid`.
pub const MODE_REGISTER: u8 = 0;
/// Mode 1: a transaction of a `hybrid` account.
pub const MODE_HYBRID: u8 = 1;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PqTxError {
    #[error("not a PQ transaction")]
    Type,
    #[error("pq transaction rlp: {0}")]
    Rlp(alloy_rlp::Error),
    #[error("pq transaction mode {0} is refused")]
    Mode(u8),
    #[error("pq algorithm {0:#06x} is not an account signature scheme")]
    Algorithm(u16),
    #[error("pq public key length")]
    KeyLength,
    #[error("pq auth length")]
    AuthLength,
    #[error("invalid pq transaction secp256k1 signature")]
    Signature,
    #[error("{0}")]
    Transition(&'static str),
    #[error("pq key is registered to another address")]
    KeyTaken,
    #[error("pq auth: {0}")]
    Verify(CryptoError),
}

/// An EIP-2930 access list item, same RLP.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct PqAccessItem {
    pub address: Address,
    pub keys: Vec<B256>,
}

/// `0x50 || rlp([chain_id, nonce, max_priority_fee, max_fee, gas, to, value, data, access_list,
/// mode, pq_alg, pq_public_key, auth])` (`pq-tx-type.md` section 2).
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct PqTx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee: U256,
    pub max_fee: U256,
    pub gas: u64,
    pub to: TxKind,
    pub value: U256,
    pub data: Bytes,
    pub access_list: Vec<PqAccessItem>,
    pub mode: u8,
    pub pq_alg: u16,
    pub pq_public_key: Bytes,
    pub auth: Bytes,
}

#[derive(RlpEncodable)]
struct Unsigned<'a> {
    chain_id: u64,
    nonce: u64,
    max_priority_fee: U256,
    max_fee: U256,
    gas: u64,
    to: TxKind,
    value: U256,
    data: &'a Bytes,
    access_list: &'a Vec<PqAccessItem>,
    mode: u8,
    pq_alg: u16,
    pq_public_key: &'a Bytes,
}

impl PqTx {
    /// Strict decode: the type byte, exact RLP with nothing after it, a mode of 0 or 1, an
    /// account signature id, the full key at its FIPS size in mode 0 and none in mode 1, and an
    /// `auth` of exactly one hybrid signature of `pq_alg`.
    pub fn decode(raw: &[u8]) -> Result<Self, PqTxError> {
        let Some((&PQ_TX_TYPE, body)) = raw.split_first() else {
            return Err(PqTxError::Type);
        };
        let t = alloy_rlp::decode_exact::<Self>(body).map_err(PqTxError::Rlp)?;
        if t.mode != MODE_REGISTER && t.mode != MODE_HYBRID {
            return Err(PqTxError::Mode(t.mode));
        }
        if !is_account_signature_id(t.pq_alg) {
            return Err(PqTxError::Algorithm(t.pq_alg));
        }
        let pk = pq_sizes(t.pq_alg).map_or(0, |s| s.public_key);
        let want_key = if t.mode == MODE_REGISTER { pk } else { 0 };
        if t.pq_public_key.len() != want_key {
            return Err(PqTxError::KeyLength);
        }
        if Some(t.auth.len()) != hybrid_signature_len(t.pq_alg) {
            return Err(PqTxError::AuthLength);
        }
        Ok(t)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![PQ_TX_TYPE];
        alloy_rlp::Encodable::encode(self, &mut out);
        out
    }

    /// `0x50 || rlp([chain_id … pq_public_key])`, everything except `auth`.
    pub fn preimage(&self) -> Vec<u8> {
        let mut out = vec![PQ_TX_TYPE];
        alloy_rlp::Encodable::encode(
            &Unsigned {
                chain_id: self.chain_id,
                nonce: self.nonce,
                max_priority_fee: self.max_priority_fee,
                max_fee: self.max_fee,
                gas: self.gas,
                to: self.to,
                value: self.value,
                data: &self.data,
                access_list: &self.access_list,
                mode: self.mode,
                pq_alg: self.pq_alg,
                pq_public_key: &self.pq_public_key,
            },
            &mut out,
        );
        out
    }

    /// The signing digest `keccak256(preimage)`.
    pub fn signing_hash(&self) -> B256 {
        keccak256(self.preimage())
    }

    /// `M_c`, whose keccak256 the secp256k1 part signs: [`hybrid_message`] over the preimage, with
    /// the domain [`Domain::TxTyped`] (the preimage starts with `0x50`, so it is no other typed
    /// transaction's). It holds no sender: the sender is what this part recovers.
    pub fn hybrid_preimage(&self) -> Vec<u8> {
        hybrid_message(
            Domain::TxTyped,
            AlgorithmId::Secp256k1Keccak.id(),
            self.pq_alg,
            &self.preimage(),
        )
    }

    /// `M'`, the bytes the PQ part signs: `M_c || sender` (20 bytes), which is [`hybrid_message`]
    /// over `preimage || sender`. Binding the sender stops anyone from copying the PQ signature
    /// of a pending registration under their own secp256k1 signature and taking the key.
    pub fn pq_message(&self, sender: Address) -> Vec<u8> {
        let mut m = self.hybrid_preimage();
        m.extend_from_slice(sender.as_slice());
        m
    }

    /// Modes 0 and 1: the address recovered from the secp256k1 part (low-S, `v` in {0, 1}).
    /// No PQ key is needed, so this runs before any state is read.
    pub fn sender(&self) -> Result<Address, PqTxError> {
        let classical = self
            .auth
            .get(..CLASSICAL_SIG)
            .ok_or(PqTxError::AuthLength)?;
        if !is_low_s(classical) {
            return Err(PqTxError::Signature);
        }
        ecrecover(&keccak256(self.hybrid_preimage()), classical).map_err(|_| PqTxError::Signature)
    }
}

/// A registered account (devnet slice: only `hybrid` exists).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistryEntry {
    pub pq_alg: u16,
    pub key: Bytes,
}

/// `keccak256(a || b)`, the mapping slot rule of the registries.
pub(crate) fn word(a: B256, b: U256) -> B256 {
    let mut m = [0u8; 64];
    m[..32].copy_from_slice(a.as_slice());
    m[32..].copy_from_slice(&b.to_be_bytes::<32>());
    keccak256(m)
}

/// Slot of `account`'s entry word: `(pq_alg << 8) | MODE_HYBRID`, zero while `classical`.
pub fn entry_slot(account: Address) -> B256 {
    word(account.into_word(), U256::ZERO)
}

/// Slot of the `i`-th 32-byte word of `account`'s key (the last word zero-padded on the right).
pub fn key_slot(account: Address, i: usize) -> B256 {
    let base = U256::from_be_bytes(word(account.into_word(), U256::from(1)).0);
    B256::from(base.wrapping_add(U256::from(i)))
}

/// Slot of the address a key is registered to (the one-key-one-address rule).
pub fn owner_slot(key: &[u8]) -> B256 {
    word(keccak256(key), U256::from(2))
}

/// The entry of `account`, read through `sload` from [`PQ_REGISTRY_ADDRESS`].
pub fn read_entry(account: Address, sload: impl Fn(B256) -> U256) -> Option<RegistryEntry> {
    let w = sload(entry_slot(account));
    if w.is_zero() {
        return None;
    }
    let pq_alg = u16::try_from(w >> 8).ok()?;
    let len = pq_sizes(pq_alg)?.public_key;
    let mut key = Vec::with_capacity(len.next_multiple_of(32));
    for i in 0..len.div_ceil(32) {
        key.extend_from_slice(&sload(key_slot(account, i)).to_be_bytes::<32>());
    }
    key.truncate(len);
    Some(RegistryEntry {
        pq_alg,
        key: key.into(),
    })
}

/// The slot writes to [`PQ_REGISTRY_ADDRESS`] that register `key` of `pq_alg` for `account`.
pub fn registry_writes(account: Address, pq_alg: u16, key: &[u8]) -> Vec<(B256, U256)> {
    let mut w = vec![
        (
            entry_slot(account),
            (U256::from(pq_alg) << 8) | U256::from(MODE_HYBRID),
        ),
        (owner_slot(key), U256::from_be_slice(account.as_slice())),
    ];
    for (i, chunk) in key.chunks(32).enumerate() {
        let mut b = [0u8; 32];
        b[..chunk.len()].copy_from_slice(chunk);
        w.push((key_slot(account, i), U256::from_be_bytes(b)));
    }
    w
}

/// The mode transition of `tx` from `sender`, whose registry entry is `current`, where
/// `key_owner` is the address the mode 0 key is registered to (zero if none). Mode 0 needs a
/// `classical` account and a free key and returns the writes that make it `hybrid`; mode 1 needs
/// a `hybrid` account with `pq_alg` equal to the registered one and writes nothing.
pub fn transition(
    tx: &PqTx,
    sender: Address,
    current: Option<&RegistryEntry>,
    key_owner: Address,
) -> Result<Vec<(B256, U256)>, PqTxError> {
    match (tx.mode, current) {
        (MODE_REGISTER, None) if key_owner.is_zero() => {
            Ok(registry_writes(sender, tx.pq_alg, &tx.pq_public_key))
        }
        (MODE_REGISTER, None) => Err(PqTxError::KeyTaken),
        (MODE_REGISTER, Some(_)) => Err(PqTxError::Transition("account is already registered")),
        (MODE_HYBRID, Some(e)) if e.pq_alg == tx.pq_alg => Ok(vec![]),
        (MODE_HYBRID, Some(_)) => Err(PqTxError::Transition("pq_alg is not the registered one")),
        (MODE_HYBRID, None) => Err(PqTxError::Transition("account is not hybrid")),
        (m, _) => Err(PqTxError::Mode(m)),
    }
}

/// Both parts of `tx.auth` against `sender` and the PQ key: the transaction's own key in mode 0,
/// the registered one in mode 1. `active` is the activation predicate (`never_active` outside
/// the devnet flag).
pub fn verify(
    tx: &PqTx,
    sender: Address,
    current: Option<&RegistryEntry>,
    pq: &dyn PqVerifier,
    active: &dyn Fn(u16) -> bool,
) -> Result<(), PqTxError> {
    let pq_key = match (tx.mode, current) {
        (MODE_REGISTER, _) => tx.pq_public_key.clone(),
        (_, Some(e)) => e.key.clone(),
        (_, None) => return Err(PqTxError::Transition("account is not hybrid")),
    };
    let key = HybridKey {
        classical: PublicKey {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: Bytes::copy_from_slice(sender.as_slice()),
        },
        pq_algorithm: tx.pq_alg,
        pq: pq_key,
    };
    let sig = HybridSignature::decode(tx.pq_alg, &tx.auth).map_err(PqTxError::Verify)?;
    verify_hybrid(
        &Secp256k1Verifier,
        &BoundTo { pq, sender },
        active,
        Domain::TxTyped,
        &tx.preimage(),
        &key,
        &sig,
    )
    .map_err(PqTxError::Verify)
}

/// `pq` over [`PqTx::pq_message`]: [`verify_hybrid`] hands it `M_c`, and this appends the sender.
struct BoundTo<'a> {
    pq: &'a dyn PqVerifier,
    sender: Address,
}

impl PqVerifier for BoundTo<'_> {
    fn algorithm(&self) -> u16 {
        self.pq.algorithm()
    }
    fn verify(&self, ctx: &[u8], msg: &[u8], key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let mut m = msg.to_vec();
        m.extend_from_slice(self.sender.as_slice());
        self.pq.verify(ctx, &m, key, sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reserved_type_avoids_every_assigned_byte() {
        // 0..=4 are tx types, 0x05 is the EIP-7702 authorization magic, EIP-2718 types are < 0x7f
        let assigned = [0x00_u8, 0x01, 0x02, 0x03, 0x04, 0x05];
        assert!(!assigned.contains(&PQ_TX_TYPE));
        assert!((0x06..0x7f).contains(&PQ_TX_TYPE));
    }

    /// The arithmetic in `docs/pq/pq-tx-type.md`.
    #[test]
    fn auth_bytes_and_gas_per_scheme() {
        assert_eq!(auth_bytes(0x0002, false), Some(3_374));
        assert_eq!(auth_bytes(0x0002, true), Some(5_329));
        assert_eq!(auth_bytes(0x0003, false), Some(4_692));
        assert_eq!(auth_bytes(0x0003, true), Some(7_287));
        assert_eq!(auth_bytes(0x0004, false), Some(7_921));
        assert_eq!(auth_bytes(0x0004, true), Some(7_954));
        // ML-DSA-44 and Falcon-512: 65 + signature, then + key + its RLP prefix (3 bytes)
        assert_eq!(auth_bytes(0x0008, false), Some(2_485));
        assert_eq!(auth_bytes(0x0008, true), Some(3_800));
        assert_eq!(auth_bytes(0x0009, false), Some(731));
        assert_eq!(auth_bytes(0x0009, true), Some(1_631));
        // Falcon-1024: 65 + 1,280, then + 1,793 + 3. SLH-DSA f and s sets: 65 + signature, then the
        // key and its RLP prefix (1 byte for 32 and 48, 2 bytes for 64)
        assert_eq!(auth_bytes(0x000a, false), Some(1_345));
        assert_eq!(auth_bytes(0x000a, true), Some(3_141));
        assert_eq!(auth_bytes(0x000b, false), Some(17_153));
        assert_eq!(auth_bytes(0x000b, true), Some(17_186));
        assert_eq!(auth_bytes(0x000c, false), Some(16_289));
        assert_eq!(auth_bytes(0x000c, true), Some(16_338));
        assert_eq!(auth_bytes(0x000e, false), Some(29_857));
        assert_eq!(auth_bytes(0x000e, true), Some(29_923));
        assert_eq!(auth_bytes(0x000f, false), Some(49_921));
        assert_eq!(auth_bytes(0x000f, true), Some(49_987));
        assert_eq!(auth_bytes(0x0015, false), Some(49_921));
        assert_eq!(auth_bytes(0x0010, true), Some(7_954));
        assert_eq!(auth_byte_gas(0x000f, true), Some(799_792));
        assert_eq!(auth_byte_gas(0x0002, false), Some(53_984));
        assert_eq!(auth_byte_gas(0x0002, true), Some(85_264));
        assert_eq!(auth_byte_gas(0x0004, true), Some(127_264));
        // ML-KEM-768 is key establishment; leanXMSS is stateful and not an account scheme
        assert_eq!(auth_bytes(0x0005, true), None);
        assert_eq!(auth_bytes(0x0001, false), None);
        assert_eq!(auth_bytes(0x0006, false), None);
        assert_eq!(auth_bytes(0x0006, true), None);
        assert_eq!(auth_byte_gas(0x0006, false), None);
        assert_eq!(auth_byte_gas(0x0006, true), None);
    }

    #[test]
    fn pubkey_rlp_prefix_follows_the_yellow_paper() {
        assert_eq!(pubkey_rlp_prefix(0), 1);
        assert_eq!(pubkey_rlp_prefix(32), 1);
        assert_eq!(pubkey_rlp_prefix(55), 1);
        assert_eq!(pubkey_rlp_prefix(64), 2);
        assert_eq!(pubkey_rlp_prefix(56), 2);
        assert_eq!(pubkey_rlp_prefix(1_952), 3);
        assert_eq!(pubkey_rlp_prefix(2_592), 3);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod slice {
    use std::collections::HashMap;

    use k256::ecdsa::SigningKey;

    use super::*;
    use crate::crypto_hybrid::never_active;

    const ALG: u16 = 0x0002;

    /// Test verifier: the "PQ signature" is `keccak256(key || msg)` zero-padded to the FIPS size.
    struct Fake;

    fn fake_sig(key: &[u8], msg: &[u8]) -> Vec<u8> {
        let mut s = keccak256([key, msg].concat()).to_vec();
        s.resize(pq_sizes(ALG).unwrap().signature, 0);
        s
    }

    impl PqVerifier for Fake {
        fn algorithm(&self) -> u16 {
            ALG
        }
        fn verify(
            &self,
            ctx: &[u8],
            msg: &[u8],
            key: &[u8],
            sig: &[u8],
        ) -> Result<(), CryptoError> {
            if ctx.is_empty() && sig == fake_sig(key, msg).as_slice() {
                Ok(())
            } else {
                Err(CryptoError::Mismatch)
            }
        }
    }

    fn ecdsa(n: u8) -> (SigningKey, Address) {
        let k = SigningKey::from_slice(&[n; 32]).unwrap();
        let p = k.verifying_key().to_encoded_point(false);
        let a = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
        (k, a)
    }

    fn pq_key(n: u8) -> Bytes {
        vec![n; pq_sizes(ALG).unwrap().public_key].into()
    }

    /// A signed tx of `mode`; `key` signs the PQ part (the registered key in mode 1).
    fn signed(sk: &SigningKey, mode: u8, nonce: u64, key: &Bytes) -> PqTx {
        let mut t = PqTx {
            chain_id: 551,
            nonce,
            max_priority_fee: U256::from(1),
            max_fee: U256::from(2),
            gas: 100_000,
            to: TxKind::Call(Address::with_last_byte(9)),
            value: U256::from(3),
            data: Bytes::from_static(b"hi"),
            access_list: vec![PqAccessItem {
                address: Address::with_last_byte(1),
                keys: vec![B256::with_last_byte(2)],
            }],
            mode,
            pq_alg: ALG,
            pq_public_key: if mode == MODE_REGISTER {
                key.clone()
            } else {
                Bytes::new()
            },
            auth: Bytes::new(),
        };
        let p = sk.verifying_key().to_encoded_point(false);
        let from = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
        let (sig, id) = sk
            .sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
            .unwrap();
        let mut auth = sig.to_bytes().to_vec();
        auth.push(id.to_byte());
        auth.extend(fake_sig(key, &t.pq_message(from)));
        t.auth = auth.into();
        t
    }

    #[test]
    fn round_trip_and_preimage_excludes_auth() {
        let (sk, from) = ecdsa(7);
        for t in [
            signed(&sk, MODE_REGISTER, 0, &pq_key(1)),
            signed(&sk, MODE_HYBRID, 1, &pq_key(1)),
        ] {
            let raw = t.encode();
            assert_eq!(raw[0], PQ_TX_TYPE);
            assert_eq!(PqTx::decode(&raw).unwrap(), t);
            assert_eq!(t.sender().unwrap(), from);
            let mut other = t.clone();
            other.auth = vec![0u8; t.auth.len()].into();
            assert_eq!(other.preimage(), t.preimage());
            assert_eq!(other.signing_hash(), keccak256(t.preimage()));
        }
    }

    #[test]
    fn negative_decode() {
        let (sk, _) = ecdsa(7);
        let good = signed(&sk, MODE_REGISTER, 0, &pq_key(1));
        let raw = good.encode();
        let mut trailing = raw.clone();
        trailing.push(0);
        assert!(matches!(PqTx::decode(&trailing), Err(PqTxError::Rlp(_))));
        let mut wrong_type = raw.clone();
        wrong_type[0] = 0x02;
        assert_eq!(PqTx::decode(&wrong_type), Err(PqTxError::Type));
        assert_eq!(PqTx::decode(&[]), Err(PqTxError::Type));
        assert!(matches!(
            PqTx::decode(&raw[..raw.len() - 1]),
            Err(PqTxError::Rlp(_))
        ));
        let bad = |f: &dyn Fn(&mut PqTx)| {
            let mut t = good.clone();
            f(&mut t);
            PqTx::decode(&t.encode())
        };
        // modes 2 (pq-only), 3 (rotate) and any other value are refused
        for m in [2u8, 3, 4, 0xff] {
            assert_eq!(bad(&|t| t.mode = m), Err(PqTxError::Mode(m)));
        }
        // ML-KEM, leanXMSS, secp256k1 and unassigned ids
        for a in [0x0001u16, 0x0005, 0x0006, 0x0007] {
            assert_eq!(bad(&|t| t.pq_alg = a), Err(PqTxError::Algorithm(a)));
        }
        assert_eq!(
            bad(&|t| t.pq_public_key = Bytes::from(vec![1u8; 1_951])),
            Err(PqTxError::KeyLength)
        );
        assert_eq!(bad(&|t| t.mode = MODE_HYBRID), Err(PqTxError::KeyLength));
        assert_eq!(
            bad(&|t| t.auth = Bytes::from(vec![1u8; 3_373])),
            Err(PqTxError::AuthLength)
        );
        // a high-S secp256k1 part recovers nobody
        let mut high = good.clone();
        let mut a = high.auth.to_vec();
        let s = crate::SECP256K1_N - U256::from_be_slice(&a[32..64]);
        a[32..64].copy_from_slice(&s.to_be_bytes::<32>());
        a[64] ^= 1;
        high.auth = a.into();
        assert_eq!(high.sender(), Err(PqTxError::Signature));
    }

    /// register -> hybrid, each invalid transition rejected.
    #[test]
    fn migration_vectors() {
        let (sk, from) = ecdsa(7);
        let (sk2, other) = ecdsa(8);
        let key = pq_key(1);
        let active = |_| true;
        let mut store: HashMap<B256, U256> = HashMap::new();
        let read = |st: &HashMap<B256, U256>, a| {
            read_entry(a, |s| st.get(&s).copied().unwrap_or(U256::ZERO))
        };
        let owner = |st: &HashMap<B256, U256>, k: &[u8]| {
            Address::from_word(B256::from(
                st.get(&owner_slot(k)).copied().unwrap_or(U256::ZERO),
            ))
        };

        // mode 1 from a classical account
        let early = signed(&sk, MODE_HYBRID, 0, &key);
        assert_eq!(
            transition(&early, from, None, Address::ZERO),
            Err(PqTxError::Transition("account is not hybrid"))
        );

        // mode 0 registers
        let reg = signed(&sk, MODE_REGISTER, 0, &key);
        verify(&reg, from, None, &Fake, &active).unwrap();
        assert!(matches!(
            verify(&reg, from, None, &Fake, &never_active),
            Err(PqTxError::Verify(CryptoError::Reserved(ALG)))
        ));
        let w = transition(&reg, from, None, owner(&store, &key)).unwrap();
        assert_eq!(w.len(), 2 + 61);
        store.extend(w);
        let entry = read(&store, from).unwrap();
        assert_eq!(
            entry,
            RegistryEntry {
                pq_alg: ALG,
                key: key.clone()
            }
        );

        // registering twice, or the same key from another account
        assert_eq!(
            transition(&reg, from, Some(&entry), owner(&store, &key)),
            Err(PqTxError::Transition("account is already registered"))
        );
        let steal = signed(&sk2, MODE_REGISTER, 0, &key);
        assert_eq!(
            transition(
                &steal,
                other,
                read(&store, other).as_ref(),
                owner(&store, &key)
            ),
            Err(PqTxError::KeyTaken)
        );
        // the PQ part of `reg` copied under another account's secp256k1 part: it signed `from`
        let mut copy = steal.clone();
        let mut a = copy.auth[..CLASSICAL_SIG].to_vec();
        a.extend_from_slice(&reg.auth[CLASSICAL_SIG..]);
        copy.auth = a.into();
        assert_eq!(copy.sender(), Ok(other));
        assert_eq!(
            verify(&copy, other, None, &Fake, &active),
            Err(PqTxError::Verify(CryptoError::Mismatch))
        );

        // mode 1 verifies against the registered key and writes nothing
        let next = signed(&sk, MODE_HYBRID, 1, &key);
        verify(&next, from, Some(&entry), &Fake, &active).unwrap();
        assert_eq!(
            transition(&next, from, Some(&entry), Address::ZERO),
            Ok(vec![])
        );
        // a PQ part by another key, or a pq_alg other than the registered one
        let forged = signed(&sk, MODE_HYBRID, 1, &pq_key(2));
        assert_eq!(
            verify(&forged, from, Some(&entry), &Fake, &active),
            Err(PqTxError::Verify(CryptoError::Mismatch))
        );
        let mut alg = next.clone();
        alg.pq_alg = 0x0003;
        assert_eq!(
            transition(&alg, from, Some(&entry), Address::ZERO),
            Err(PqTxError::Transition("pq_alg is not the registered one"))
        );
        // a secp256k1 part by another key does not match the registered sender
        let wrong_ecdsa = signed(&sk2, MODE_HYBRID, 1, &key);
        assert_eq!(
            verify(&wrong_ecdsa, from, Some(&entry), &Fake, &active),
            Err(PqTxError::Verify(CryptoError::Mismatch))
        );
        // mode 2 and 3 never reach a transition
        let mut m2 = next.clone();
        m2.mode = 2;
        assert_eq!(
            transition(&m2, from, Some(&entry), Address::ZERO),
            Err(PqTxError::Mode(2))
        );
    }

    #[test]
    fn registry_slots_are_distinct() {
        let a = Address::with_last_byte(1);
        let b = Address::with_last_byte(2);
        assert_ne!(entry_slot(a), entry_slot(b));
        assert_ne!(entry_slot(a), key_slot(a, 0));
        assert_ne!(key_slot(a, 0), key_slot(a, 1));
        assert_ne!(owner_slot(&[1]), entry_slot(a));
        assert_eq!(read_entry(a, |_| U256::ZERO), None);
    }
}

#[cfg(test)]
mod activation {
    use crate::crypto_hybrid::never_active;

    /// `docs/pq/apothem-activation.md`: the activation design sets no fork block, so no PQ id is
    /// active in this build on any network, including the reserved and lab ranges.
    #[test]
    fn apothem_activation_sets_no_fork_block() {
        assert!((0..=u16::MAX).all(|id| !never_active(id)));
    }
}
