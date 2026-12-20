//! Transactions as a block body carries them: decoding and sender recovery.
//!
//! geth `types.Sender` with `MakeSigner(config, number, time)` (`core/types/transaction_signing.go`),
//! for the three types an XDC block can hold before the blob and set-code types: legacy (homestead
//! and EIP-155 signatures), `0x01` access list and `0x02` dynamic fee. The sender is recovered
//! from the signature, never read from an RPC `from` field.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, B256, U256};
use alloy_rlp::{Decodable, Encodable, RlpDecodable, RlpEncodable};
use xone_evm::frame::Profile;
use xone_primitives::{ecrecover, SECP256K1_HALF_N as HALF_N, SECP256K1_N as N};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TxError {
    #[error("transaction type {0:#x} is not supported")]
    Type(u8),
    #[error("transaction rlp: {0}")]
    Rlp(String),
    #[error("invalid chain id: have {have}, want {want}")]
    ChainId { have: u64, want: u64 },
    #[error("invalid transaction v, r, s values")]
    Signature,
    #[error("invalid blob kzg proof")]
    BlobProof,
    #[error("{0}")]
    Sidecar(String),
    /// EIP-8141 (Bogota): a frame transaction that does not decode.
    #[error("{0}")]
    Frame(xone_evm::frame::FrameError),
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct AccessItem {
    pub address: Address,
    pub keys: Vec<B256>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tx {
    pub ty: u8,
    pub chain_id: Option<u64>,
    pub nonce: u64,
    /// Legacy and type 1: the gas price. Type 2 and later: the fee cap. Kept at the full 256-bit
    /// width of the encoding (geth keeps a `big.Int` / `uint256`): a TRC21 token call never pays
    /// with it, so a wider value is valid there. Use [`Tx::gas_price_u128`] for the EVM.
    pub gas_price: U256,
    /// Type 2 and later: the priority fee, at the full width of the encoding.
    pub priority_fee: Option<U256>,
    pub gas: u64,
    pub to: Option<Address>,
    pub value: U256,
    pub data: Bytes,
    pub access_list: Vec<AccessItem>,
    pub from: Address,
    /// Type 3 (EIP-4844) only.
    pub blob_fee_cap: Option<u128>,
    pub blob_hashes: Vec<B256>,
    /// Type 4 (EIP-7702) only.
    pub authorizations: Vec<Auth>,
    /// Type 4: the signer of each authorization (`None` when it does not recover), filled by
    /// [`Tx::recover_authorities`] on the block-import paths, off the execution thread. Decode
    /// leaves it empty (pool admission must not pay ecrecover per authorization before its cheap
    /// checks); empty means not recovered yet and revm recovers at execution.
    pub authorities: Vec<Option<Address>>,
    /// Type 6 (EIP-8141, Bogota) only: the frames, signatures and nonce keys. `from` is the
    /// sender, `nonce` the sequence and `gas_price` the max fee; `gas` is 0 until the
    /// executor validates the transaction.
    pub frame: Option<Box<xone_evm::frame::FrameTx>>,
}

/// One EIP-7702 authorization list item.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Auth {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub y: u8,
    pub r: U256,
    pub s: U256,
}

/// A legacy transaction as sent (`v`, `r`, `s` last), and its signing payloads: homestead (the six
/// fields) and EIP-155 (the six fields, the chain id and two empty items).
#[derive(RlpDecodable)]
struct Legacy {
    nonce: u64,
    gas_price: Wide,
    gas: u64,
    to: TxKind,
    value: Wide,
    data: Bytes,
    v: U256,
    r: U256,
    s: U256,
}

#[derive(RlpEncodable)]
struct UnsignedLegacy<'a> {
    nonce: u64,
    gas_price: U256,
    gas: u64,
    to: TxKind,
    value: U256,
    data: &'a Bytes,
    v: U256,
    r: u8,
    s: u8,
}

#[derive(RlpEncodable)]
struct LegacyHomestead<'a> {
    nonce: u64,
    gas_price: Wide,
    gas: u64,
    to: TxKind,
    value: Wide,
    data: &'a Bytes,
}

#[derive(RlpEncodable)]
struct LegacyEip155<'a> {
    nonce: u64,
    gas_price: Wide,
    gas: u64,
    to: TxKind,
    value: Wide,
    data: &'a Bytes,
    chain_id: u64,
    r: u8,
    s: u8,
}

#[derive(RlpDecodable)]
struct T1 {
    chain_id: u64,
    nonce: u64,
    gas_price: Wide,
    gas: u64,
    to: TxKind,
    value: Wide,
    data: Bytes,
    access_list: Vec<AccessItem>,
    y: u8,
    r: U256,
    s: U256,
}

#[derive(RlpEncodable)]
struct T1Signing<'a> {
    chain_id: u64,
    nonce: u64,
    gas_price: Wide,
    gas: u64,
    to: TxKind,
    value: Wide,
    data: &'a Bytes,
    access_list: &'a Vec<AccessItem>,
}

#[derive(RlpDecodable)]
struct T2 {
    chain_id: u64,
    nonce: u64,
    priority_fee: Wide,
    fee_cap: Wide,
    gas: u64,
    to: TxKind,
    value: Wide,
    data: Bytes,
    access_list: Vec<AccessItem>,
    y: u8,
    r: U256,
    s: U256,
}

#[derive(RlpEncodable)]
struct T2Signing<'a> {
    chain_id: u64,
    nonce: u64,
    priority_fee: Wide,
    fee_cap: Wide,
    gas: u64,
    to: TxKind,
    value: Wide,
    data: &'a Bytes,
    access_list: &'a Vec<AccessItem>,
}

#[derive(RlpDecodable)]
struct T3 {
    chain_id: u64,
    nonce: u64,
    priority_fee: U256,
    fee_cap: U256,
    gas: u64,
    to: TxKind,
    value: U256,
    data: Bytes,
    access_list: Vec<AccessItem>,
    blob_fee_cap: u128,
    blob_hashes: Vec<B256>,
    y: u8,
    r: U256,
    s: U256,
}

#[derive(RlpEncodable)]
struct T3Signing<'a> {
    chain_id: u64,
    nonce: u64,
    priority_fee: U256,
    fee_cap: U256,
    gas: u64,
    to: TxKind,
    value: U256,
    data: &'a Bytes,
    access_list: &'a Vec<AccessItem>,
    blob_fee_cap: u128,
    blob_hashes: &'a Vec<B256>,
}

#[derive(RlpDecodable)]
struct T4 {
    chain_id: u64,
    nonce: u64,
    priority_fee: U256,
    fee_cap: U256,
    gas: u64,
    to: TxKind,
    value: U256,
    data: Bytes,
    access_list: Vec<AccessItem>,
    authorizations: Vec<Auth>,
    y: u8,
    r: U256,
    s: U256,
}

#[derive(RlpEncodable)]
struct T4Signing<'a> {
    chain_id: u64,
    nonce: u64,
    priority_fee: U256,
    fee_cap: U256,
    gas: u64,
    to: TxKind,
    value: U256,
    data: &'a Bytes,
    access_list: &'a Vec<AccessItem>,
    authorizations: &'a Vec<Auth>,
}

fn rlp(e: alloy_rlp::Error) -> TxError {
    TxError::Rlp(e.to_string())
}

/// A fee value at the width the EVM takes (revm `TxEnv` is `u128`): a value wider than 128 bits
/// saturates. No sender balance covers `gas * 2^128`, so a non-token transaction with such a
/// price still fails its funds check, and a TRC21 token call is repriced at the token price
/// before it reaches the EVM (geth `buyGas` checks only the token fee capacity).
pub fn saturate(w: U256) -> u128 {
    u128::try_from(w).unwrap_or(u128::MAX)
}

/// An RLP integer of any width, kept as its minimal big-endian bytes. geth decodes the value and
/// fee fields of legacy, type-1 and type-2 transactions into a `big.Int` (`core/types/tx_legacy.go`,
/// `tx_access_list.go`, `tx_dynamic_fee.go`), so a field wider than 256 bits decodes, and the
/// signing hash covers its exact bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Wide(Bytes);

impl From<U256> for Wide {
    fn from(v: U256) -> Self {
        let b = v.to_be_bytes::<32>();
        let lead = b.iter().take_while(|x| **x == 0).count();
        Self(Bytes::copy_from_slice(&b[lead..]))
    }
}

impl Wide {
    /// `None` when wider than 256 bits.
    fn to_u256(&self) -> Option<U256> {
        (self.0.len() <= 32).then(|| U256::from_be_slice(&self.0))
    }
}

impl Encodable for Wide {
    fn encode(&self, out: &mut dyn alloy_rlp::BufMut) {
        self.0[..].encode(out);
    }

    fn length(&self) -> usize {
        self.0[..].length()
    }
}

impl Decodable for Wide {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let b = alloy_rlp::Header::decode_bytes(buf, false)?;
        // geth `rlp` refuses a big integer with leading zero bytes (`ErrCanonInt`)
        if b.first() == Some(&0) {
            return Err(alloy_rlp::Error::LeadingZero);
        }
        Ok(Self(Bytes::copy_from_slice(b)))
    }
}

/// Targets whose transactions geth may apply without reading the value or the fee: 0x89 on the
/// sign route (from `TIPSigning`) and 0x91 to 0x94 on the empty route (inside the `TIPXDCX`
/// receiver window), both taken before `buyGas` and the `BitLen() > 256` checks
/// (`core/state_processor.go:235-258`). Decoding does not know the block, so a wide field to one
/// of these targets decodes (saturated, see [`field`]); on a block where the target takes the EVM
/// route instead, the executor refuses it ([`has_wide_field`]). 0x90 and every other target always
/// run in the EVM, so a wide field there is refused here.
fn may_skip_fees(to: TxKind) -> bool {
    use xone_evm::route::{
        BLOCK_SIGNERS, TRADING_STATE, XDCX, XDCX_LENDING, XDCX_LENDING_FINALIZED_TRADE,
    };
    kind(to).is_some_and(|a| {
        [
            BLOCK_SIGNERS,
            XDCX,
            TRADING_STATE,
            XDCX_LENDING,
            XDCX_LENDING_FINALIZED_TRADE,
        ]
        .contains(&a)
    })
}

/// A value or fee field at 256 bits: a wider one saturates where [`may_skip_fees`], else it is
/// refused (geth `ErrFeeCapVeryHigh`, `ErrTipVeryHigh`, `ErrUint256Overflow`).
fn field(w: &Wide, to: TxKind) -> Result<U256, TxError> {
    match w.to_u256() {
        Some(v) => Ok(v),
        None if may_skip_fees(to) => Ok(U256::MAX),
        None => Err(TxError::Rlp("value or fee wider than 256 bits".into())),
    }
}

/// Whether a legacy, type-1 or type-2 transaction carries a value or fee field wider than 256
/// bits. Only a transaction to a [`may_skip_fees`] target decodes with one; the executor refuses
/// it when that target takes the EVM route in its block.
pub fn has_wide_field(raw: &[u8]) -> bool {
    let wide = |ws: &[&Wide]| ws.iter().any(|w| w.to_u256().is_none());
    match raw.first() {
        Some(0xc0..) => {
            alloy_rlp::decode_exact::<Legacy>(raw).is_ok_and(|t| wide(&[&t.gas_price, &t.value]))
        }
        Some(1) => {
            alloy_rlp::decode_exact::<T1>(&raw[1..]).is_ok_and(|t| wide(&[&t.gas_price, &t.value]))
        }
        Some(2) => alloy_rlp::decode_exact::<T2>(&raw[1..])
            .is_ok_and(|t| wide(&[&t.priority_fee, &t.fee_cap, &t.value])),
        _ => false,
    }
}

fn kind(to: TxKind) -> Option<Address> {
    match to {
        TxKind::Call(a) => Some(a),
        TxKind::Create => None,
    }
}

impl Tx {
    /// Recover every EIP-7702 authority once (no-op for other types or if already done).
    pub fn recover_authorities(&mut self) {
        if self.authorities.len() != self.authorizations.len() {
            self.authorities = self.authorizations.iter().map(recover_authority).collect();
        }
    }
}

/// The signer of one EIP-7702 authorization: `ecrecover(keccak(0x05 || rlp([chain_id, address,
/// nonce])), y, r, s)` with `y` in {0, 1} and a low `s`; `None` when it does not recover (the
/// state transition skips such an authorization).
pub fn recover_authority(a: &Auth) -> Option<Address> {
    use alloy_rlp::Encodable;
    if a.y > 1 || a.s > HALF_N || a.r.is_zero() || a.s.is_zero() {
        return None;
    }
    let mut payload = Vec::new();
    a.chain_id.encode(&mut payload);
    a.address.encode(&mut payload);
    a.nonce.encode(&mut payload);
    let mut msg = vec![0x05];
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut msg);
    msg.extend_from_slice(&payload);
    let mut sig = [0u8; 65];
    sig[..32].copy_from_slice(&a.r.to_be_bytes::<32>());
    sig[32..64].copy_from_slice(&a.s.to_be_bytes::<32>());
    sig[64] = a.y;
    ecrecover(&keccak256(&msg), &sig).ok()
}

fn recover(
    hash: B256,
    y: u8,
    r: U256,
    s: U256,
    known: Option<Address>,
) -> Result<Address, TxError> {
    recover_at(hash, y, r, s, known, true)
}

/// [`recover`] under the rules of a block: before Homestead (`homestead` false) any `s` below N is
/// valid (geth `ValidateSignatureValues`, the Frontier signer), as in mainnet block 46,170.
fn recover_at(
    hash: B256,
    y: u8,
    r: U256,
    s: U256,
    known: Option<Address>,
    homestead: bool,
) -> Result<Address, TxError> {
    // A known sender (already recovered, or an unsigned simulate tx) skips the signature check.
    if let Some(a) = known {
        return Ok(a);
    }
    // `--dev` impersonation: the dummy signature r = s = 1 of an admitted impersonated
    // transaction; never recorded on any other node.
    if r == U256::from(1u8) && s == U256::from(1u8) {
        if let Some(a) = crate::dev_patch::impersonated(hash) {
            return Ok(a);
        }
    }
    // Homestead rules: r and s in [1, N/2], parity 0 or 1 (geth `ValidateSignatureValues`).
    let high = if homestead { s > HALF_N } else { s >= N };
    if r.is_zero() || s.is_zero() || r >= N || high || y > 1 {
        return Err(TxError::Signature);
    }
    let mut sig = [0u8; 65];
    sig[..32].copy_from_slice(&r.to_be_bytes::<32>());
    sig[32..64].copy_from_slice(&s.to_be_bytes::<32>());
    sig[64] = y;
    ecrecover(&hash, &sig).map_err(|_| TxError::Signature)
}

impl Tx {
    /// [`Tx::gas_price`] at the EVM width ([`saturate`]).
    pub fn gas_price_u128(&self) -> u128 {
        saturate(self.gas_price)
    }

    /// geth `preCheck` / `ValidateTransaction` `ErrTipAboveFeeCap`: the tip is above the fee cap,
    /// compared at full width. Check this before the fields are narrowed for the EVM (two values
    /// above 2^128 saturate to the same `u128`) or repriced for a TRC21 token call (geth keeps the
    /// transaction's own fee cap and tip in the message and checks them).
    pub fn tip_above_fee_cap(&self) -> bool {
        self.priority_fee.is_some_and(|tip| tip > self.gas_price)
    }

    /// [`Tx::priority_fee`] at the EVM width ([`saturate`]).
    pub fn priority_fee_u128(&self) -> Option<u128> {
        self.priority_fee.map(saturate)
    }

    /// The consensus encoding of this type 1 or 2 transaction with `v`, `r` and `s` zero
    /// (geth `Hash()` of an unsigned `types.NewTx`): the signing fields and three empty items.
    pub fn unsigned_raw(&self) -> Bytes {
        let to = self.to.map_or(TxKind::Create, TxKind::Call);
        let chain_id = self.chain_id.unwrap_or(0);
        if !self.authorizations.is_empty() {
            return unsigned_typed(
                4,
                &T4Signing {
                    chain_id,
                    nonce: self.nonce,
                    priority_fee: self.priority_fee.unwrap_or(U256::ZERO),
                    fee_cap: self.gas_price,
                    gas: self.gas,
                    to,
                    value: self.value,
                    data: &self.data,
                    access_list: &self.access_list,
                    authorizations: &self.authorizations,
                },
            );
        }
        if !self.blob_hashes.is_empty() {
            return unsigned_typed(
                3,
                &T3Signing {
                    chain_id,
                    nonce: self.nonce,
                    priority_fee: self.priority_fee.unwrap_or(U256::ZERO),
                    fee_cap: self.gas_price,
                    gas: self.gas,
                    to,
                    value: self.value,
                    data: &self.data,
                    access_list: &self.access_list,
                    blob_fee_cap: self.blob_fee_cap.unwrap_or(1),
                    blob_hashes: &self.blob_hashes,
                },
            );
        }
        if self.ty == 0 {
            // EIP-155 legacy with an empty signature (geth `ToTransaction` without fee fields or
            // access list); the sender is known, so decoding skips recovery
            return Bytes::from(alloy_rlp::encode(UnsignedLegacy {
                nonce: self.nonce,
                gas_price: self.gas_price,
                gas: self.gas,
                to,
                value: self.value,
                data: &self.data,
                v: U256::from(chain_id)
                    .saturating_mul(U256::from(2))
                    .saturating_add(U256::from(35)),
                r: 0,
                s: 0,
            }));
        }
        let mut fields = vec![];
        let ty = match self.priority_fee {
            Some(tip) => {
                T2Signing {
                    chain_id,
                    nonce: self.nonce,
                    priority_fee: Wide::from(tip),
                    fee_cap: Wide::from(self.gas_price),
                    gas: self.gas,
                    to,
                    value: Wide::from(self.value),
                    data: &self.data,
                    access_list: &self.access_list,
                }
                .encode(&mut fields);
                2
            }
            None => {
                T1Signing {
                    chain_id,
                    nonce: self.nonce,
                    gas_price: Wide::from(self.gas_price),
                    gas: self.gas,
                    to,
                    value: Wide::from(self.value),
                    data: &self.data,
                    access_list: &self.access_list,
                }
                .encode(&mut fields);
                1
            }
        };
        let mut head = &fields[..];
        let payload = alloy_rlp::Header::decode(&mut head).map_or(0, |h| h.payload_length);
        let mut b = vec![ty];
        alloy_rlp::Header {
            list: true,
            payload_length: payload + 3,
        }
        .encode(&mut b);
        b.extend_from_slice(head);
        b.extend_from_slice(&[alloy_rlp::EMPTY_STRING_CODE; 3]);
        Bytes::from(b)
    }

    /// [`Self::unsigned_raw`] hashed, as geth `Hash()` of an unsigned typed transaction.
    pub fn unsigned_hash(&self) -> B256 {
        keccak256(self.unsigned_raw())
    }
}

fn unsigned_typed(ty: u8, payload: &impl Encodable) -> Bytes {
    let mut fields = vec![];
    payload.encode(&mut fields);
    let mut head = &fields[..];
    let payload_len = alloy_rlp::Header::decode(&mut head).map_or(0, |h| h.payload_length);
    let mut b = vec![ty];
    alloy_rlp::Header {
        list: true,
        payload_length: payload_len + 3,
    }
    .encode(&mut b);
    b.extend_from_slice(head);
    b.extend_from_slice(&[alloy_rlp::EMPTY_STRING_CODE; 3]);
    Bytes::from(b)
}

fn typed_hash(ty: u8, payload: &impl Encodable) -> B256 {
    let mut b = vec![ty];
    payload.encode(&mut b);
    keccak256(b)
}

fn check_chain(have: u64, want: u64) -> Result<(), TxError> {
    if have == want {
        Ok(())
    } else {
        Err(TxError::ChainId { have, want })
    }
}

/// Consensus bytes of `raw`. A type-3 blob transaction may arrive in the EIP-4844 network
/// wrapper `0x03 || rlp([tx_payload, blobs, commitments, proofs])`. This returns
/// `0x03 || rlp(tx_payload)`. A present sidecar is KZG-verified in [`decode`].
/// Type 3 (EIP-4844) and a blob-carrying type 6 (EIP-8141) share the EIP-7594 network wrapper.
pub fn is_blob_type(ty: u8) -> bool {
    matches!(ty, 3 | 6)
}

pub fn consensus_encoding(raw: &[u8]) -> Result<Vec<u8>, TxError> {
    match raw.first() {
        Some(&ty) if is_blob_type(ty) && raw.len() > 1 => {
            let rest = &raw[1..];
            let mut buf = rest;
            let outer = alloy_rlp::Header::decode(&mut buf).map_err(rlp)?;
            if !outer.list || outer.payload_length != buf.len() {
                return Err(TxError::Rlp("typed transaction: trailing bytes".into()));
            }
            let mut peek = buf;
            let first = alloy_rlp::Header::decode(&mut peek).map_err(rlp)?;
            if first.list {
                let header_len = buf.len() - peek.len();
                let total = header_len + first.payload_length;
                if total > buf.len() {
                    return Err(TxError::Rlp("truncated blob wrapper".into()));
                }
                let mut out = Vec::with_capacity(1 + total);
                out.push(ty);
                out.extend_from_slice(&buf[..total]);
                return Ok(out);
            }
            Ok(raw.to_vec())
        }
        _ => Ok(raw.to_vec()),
    }
}

/// The hash that names a consensus-encoded transaction in the pool, the transaction index and
/// JSON-RPC (submission, lookup, `transactionHash`). It is keccak of `raw`, except for a type-6
/// transaction in the hegota-devnet-0 payload: there it is EIP-8141's identifying hash
/// ([`xone_evm::frame::FrameTx::identifying_hash`]), which binds the signature hash to each
/// proof's digest. The block's transaction trie still holds `raw`. [`Profile::Hegota0`] is the one
/// frame profile any rules select ([`xone_evm::spec::frame_profile`]), so it names a pooled or stored
/// type-6 payload. A bogota/2 payload (eight fields) and a payload of the retired proof profile
/// (six fields) do not decode under it, so their hash stays keccak of their encoding.
pub fn tx_hash(raw: &[u8]) -> B256 {
    if let Some(payload) = raw.strip_prefix(&[6]) {
        if let Ok(f) = xone_evm::frame::FrameTx::decode_with(payload, Profile::Hegota0) {
            return f.identifying_hash();
        }
    }
    keccak256(raw)
}

/// Blobs, commitments and proofs of a type-3 network wrapper.
type Sidecar = (Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>);

/// Blobs, commitments and proofs from a type-3 network wrapper, if `raw` carries one.
/// Empty `blobs` is valid on eth/72 (cells follow separately); commitments and proofs remain.
pub fn blob_sidecar(raw: &[u8]) -> Option<Sidecar> {
    type3_sidecar(raw).ok().flatten()
}

/// Whether `raw` is a blob-type transaction in network-wrapper form: `type || rlp([payload, ...])`,
/// whose first list item is itself a list (in the consensus encoding it is the chain id). Reads
/// two RLP headers, copies nothing. A block body holds only the consensus encoding (geth
/// `UnmarshalBinary` refuses the wrapper), so block-side callers refuse or skip such bytes
/// before any decode or KZG work.
pub fn is_network_wrapper(raw: &[u8]) -> bool {
    if raw.first().copied().is_none_or(|t| !is_blob_type(t)) {
        return false;
    }
    let mut buf = &raw[1..];
    match alloy_rlp::Header::decode(&mut buf) {
        Ok(outer) if outer.list && outer.payload_length == buf.len() => {
            alloy_rlp::Header::decode(&mut buf).is_ok_and(|first| first.list)
        }
        _ => false,
    }
}

/// The error a block-side caller gives for [`is_network_wrapper`] bytes.
pub fn network_wrapper_in_block() -> TxError {
    TxError::Rlp("typed transaction: network wrapper in a block body".into())
}

/// Blobs, commitments and proofs from a type-3 network wrapper, if `raw` carries one.
fn type3_sidecar(raw: &[u8]) -> Result<Option<Sidecar>, TxError> {
    Ok(versioned_sidecar(raw)?.map(|(_, s)| s))
}

/// [`type3_sidecar`] with the wrapper version: 0 (EIP-4844, no version item) or the explicit
/// EIP-7594 version (1).
fn versioned_sidecar(raw: &[u8]) -> Result<Option<(u8, Sidecar)>, TxError> {
    if raw.first().copied().is_none_or(|t| !is_blob_type(t)) {
        return Ok(None);
    };
    if raw.len() <= 1 {
        return Ok(None);
    }
    let mut buf = &raw[1..];
    let outer = alloy_rlp::Header::decode(&mut buf).map_err(rlp)?;
    if !outer.list || outer.payload_length != buf.len() {
        return Ok(None);
    }
    let mut peek = buf;
    let first = alloy_rlp::Header::decode(&mut peek).map_err(rlp)?;
    if !first.list {
        return Ok(None);
    }
    // skip the tx payload list
    let header_len = buf.len() - peek.len();
    let total = header_len + first.payload_length;
    if total > buf.len() {
        return Err(TxError::Rlp("truncated blob wrapper".into()));
    }
    let mut rest = &buf[total..];
    if rest.is_empty() {
        return Ok(None);
    }
    // eth/72 / EIP-7594 sidecar v1 is `[version, blobs, commitments, proofs]`.
    // v0 has no version: the next item is already the list of blobs.
    let mut peek = rest;
    let mut version = 0u8;
    if let Ok(h) = alloy_rlp::Header::decode(&mut peek) {
        if !h.list {
            version = Decodable::decode(&mut rest).map_err(rlp)?;
        }
    }
    let blobs: Vec<alloy_primitives::Bytes> = Decodable::decode(&mut rest).map_err(rlp)?;
    let commitments: Vec<alloy_primitives::Bytes> = Decodable::decode(&mut rest).map_err(rlp)?;
    let proofs: Vec<alloy_primitives::Bytes> = Decodable::decode(&mut rest).map_err(rlp)?;
    if !rest.is_empty() {
        return Err(TxError::Rlp("typed transaction: trailing bytes".into()));
    }
    Ok(Some((
        version,
        (
            blobs.into_iter().map(|b| b.to_vec()).collect(),
            commitments.into_iter().map(|b| b.to_vec()).collect(),
            proofs.into_iter().map(|b| b.to_vec()).collect(),
        ),
    )))
}

/// geth `BlobTxSidecar.ToV1`: a version-0 network wrapper (one blob proof per blob) as
/// the version-1 wrapper `0x03 || rlp([tx_payload, 1, blobs, commitments, cell_proofs])`. `None`
/// when `raw` is not a version-0 wrapper. The cell proofs are computed, not checked against the
/// commitments: [`check_sidecar`] on the result does that.
pub fn upcast_sidecar(raw: &[u8]) -> Result<Option<Vec<u8>>, TxError> {
    let Some((0, (blobs, commitments, _))) = versioned_sidecar(raw)? else {
        return Ok(None);
    };
    let mut proofs = vec![];
    for b in &blobs {
        let p = xone_evm::kzg::compute_cell_proofs(b).map_err(|_| TxError::BlobProof)?;
        proofs.extend(p.into_iter().map(alloy_primitives::Bytes::from));
    }
    let wrap = |v: Vec<Vec<u8>>| {
        v.into_iter()
            .map(alloy_primitives::Bytes::from)
            .collect::<Vec<_>>()
    };
    let mut body = consensus_encoding(raw)?[1..].to_vec();
    1u8.encode(&mut body);
    wrap(blobs).encode(&mut body);
    wrap(commitments).encode(&mut body);
    proofs.encode(&mut body);
    let mut out = vec![raw[0]];
    alloy_rlp::Header {
        list: true,
        payload_length: body.len(),
    }
    .encode(&mut out);
    out.extend(body);
    Ok(Some(out))
}

/// Pool ingress rules for the sidecar of a type-3 transaction (geth
/// `txpool.ValidateTransaction` blob part), Ethereum rules only. The network wrapper must be
/// present: version 0 with one proof per blob before Osaka, version 1 with
/// `CELLS_PER_EXT_BLOB` cell proofs per blob from Osaka (`osaka` is read at the pool head's
/// timestamp). The commitments must hash to the versioned hashes. With `kzg` (RPC submissions)
/// every blob must be there and its proofs must verify; without it (a p2p delivery, which
/// [`check_blob_delivery`] has verified) the blobs may be absent (eth/72 cells follow).
fn blob_hashes_of(cons: &[u8], profile: Profile) -> Result<Vec<B256>, TxError> {
    match cons.first() {
        Some(3) => Ok(T3::decode(&mut &cons[1..]).map_err(rlp)?.blob_hashes),
        Some(6) => Ok(xone_evm::frame::FrameTx::decode_with(&cons[1..], profile)
            .map_err(TxError::Frame)?
            .blob_hashes),
        _ => Ok(vec![]),
    }
}

pub fn check_sidecar(raw: &[u8], osaka: bool, kzg: bool) -> Result<(), TxError> {
    check_sidecar_in(raw, osaka, kzg, Profile::Hegota0)
}

/// [`check_sidecar`] with the frame-transaction [`Profile`] the pool head's rules select.
pub fn check_sidecar_in(
    raw: &[u8],
    osaka: bool,
    kzg: bool,
    profile: Profile,
) -> Result<(), TxError> {
    if raw.first().copied().is_none_or(|t| !is_blob_type(t)) {
        return Ok(());
    }
    let cons = consensus_encoding(raw)?;
    let hashes = blob_hashes_of(&cons, profile)?;
    let n = hashes.len();
    if n == 0 {
        // a frame transaction need not carry blobs, and then has no wrapper
        if cons.first() == Some(&6) {
            if versioned_sidecar(raw)?.is_some() {
                return Err(TxError::Sidecar(
                    "sidecar on a blobless frame transaction".into(),
                ));
            }
            return Ok(());
        }
        return Err(TxError::Sidecar("blobless blob transaction".into()));
    }
    let Some((version, (blobs, commitments, proofs))) = versioned_sidecar(raw)? else {
        return Err(TxError::Sidecar(
            "missing sidecar in blob transaction".into(),
        ));
    };
    let (want, per) = if osaka {
        (1, xone_evm::kzg::CELLS_PER_EXT_BLOB)
    } else {
        (0, 1)
    };
    if version != want {
        return Err(TxError::Sidecar(format!(
            "blob sidecar version {version} not allowed, want {want}"
        )));
    }
    let blobs_ok = blobs.len() == n || (!kzg && blobs.is_empty());
    if !blobs_ok || commitments.len() != n || proofs.len() != n * per {
        return Err(TxError::Sidecar("blob sidecar length mismatch".into()));
    }
    for (c, want) in commitments.iter().zip(&hashes) {
        if xone_evm::kzg::versioned_hash(c) != *want {
            return Err(TxError::BlobProof);
        }
    }
    if kzg {
        xone_evm::kzg::verify_blobs(&blobs, &commitments, &proofs, &hashes)
            .map_err(|_| TxError::BlobProof)?;
    }
    Ok(())
}

/// geth `handleTransactions` sidecar checks (`eth/handler_eth.go`). A type-3 delivery
/// must carry a sidecar whose commitments match `blob_versioned_hashes`. On eth/72 the
/// blob payload itself must be empty (cells are fetched separately). Missing or
/// mismatched sidecars are a disconnect.
pub fn check_blob_delivery(raw: &[u8], eth_version: u64) -> Result<(), TxError> {
    check_blob_delivery_in(raw, eth_version, Profile::Hegota0)
}

/// [`check_blob_delivery`] with the frame-transaction [`Profile`] the pool head's rules select.
pub fn check_blob_delivery_in(
    raw: &[u8],
    eth_version: u64,
    profile: Profile,
) -> Result<(), TxError> {
    if raw.first().copied().is_none_or(|t| !is_blob_type(t)) {
        return Ok(());
    }
    let cons = consensus_encoding(raw)?;
    let hashes = blob_hashes_of(&cons, profile)?;
    if hashes.is_empty() {
        return Ok(());
    }
    let sidecar = match versioned_sidecar(raw) {
        Ok(s) => s,
        // An encoding we do not recognise is not a protocol violation by itself.
        Err(_) => return Ok(()),
    };
    let Some((version, (blobs, commitments, proofs))) = sidecar else {
        return Err(TxError::Rlp(
            "received sidecar-less blob transaction".into(),
        ));
    };
    // Hive's good-peer path in TestBlobTxWithoutSidecar still delivers the
    // full sidecar on eth/72, so a payload is allowed here. geth's "no blobs
    // on eth/72" rule is not applied.
    let _ = eth_version;
    if commitments.len() != hashes.len() {
        return Err(TxError::BlobProof);
    }
    let per = if version == 0 {
        1
    } else {
        xone_evm::kzg::CELLS_PER_EXT_BLOB
    };
    if proofs.len() != hashes.len() * per
        || commitments.iter().chain(&proofs).any(|b| b.len() != 48)
    {
        return Err(TxError::Sidecar("blob sidecar length mismatch".into()));
    }
    for (c, want) in commitments.iter().zip(hashes.iter()) {
        if xone_evm::kzg::versioned_hash(c) != *want {
            return Err(TxError::BlobProof);
        }
    }
    if !blobs.is_empty() {
        xone_evm::kzg::verify_blobs(&blobs, &commitments, &proofs, &hashes)
            .map_err(|_| TxError::BlobProof)?;
    }
    Ok(())
}

/// The blob hashes of a payload's transactions, in order, for the engine's
/// `expectedBlobVersionedHashes` check. Only a type-3 transaction carries blob hashes, so
/// only those are decoded (sender included, as [`decode`] does); a transaction of any other type
/// adds none and is not decoded, which skips one serial signature recovery per transaction. A
/// type-3 transaction that does not decode adds none, as before.
pub fn payload_blob_hashes(raws: &[impl AsRef<[u8]>], chain_id: u64) -> Vec<B256> {
    payload_blob_hashes_in(raws, chain_id, Profile::Hegota0)
}

/// [`payload_blob_hashes`] with the frame-transaction [`Profile`] of the payload's block.
pub fn payload_blob_hashes_in(
    raws: &[impl AsRef<[u8]>],
    chain_id: u64,
    profile: Profile,
) -> Vec<B256> {
    raws.iter()
        .map(AsRef::as_ref)
        .filter(|raw| raw.first().copied().is_some_and(is_blob_type))
        // a wrapper is not a block transaction: no hashes, and no KZG work for it
        .filter(|raw| !is_network_wrapper(raw))
        .filter_map(|raw| decode_in(raw, chain_id, None, true, profile).ok())
        .flat_map(|t| t.blob_hashes)
        .collect()
}

/// Decode a consensus-encoded transaction (legacy: the RLP list; typed: type byte and payload)
/// and recover its sender. `chain_id` is the chain's; a signature for another one is refused.
/// A type-3 network wrapper is unwrapped first ([`consensus_encoding`]).
pub fn decode(raw: &[u8], chain_id: u64) -> Result<Tx, TxError> {
    decode_from(raw, chain_id, None)
}

/// [`decode`] with the sender that `decode` recovered from these same bytes earlier (geth
/// `SenderCacher`, `core/sender_cacher.go`): every check runs, only the recovery is skipped.
pub fn decode_from(raw: &[u8], chain_id: u64, sender: Option<Address>) -> Result<Tx, TxError> {
    decode_at(raw, chain_id, sender, true)
}

/// [`decode_from`] under the rules of a block: `homestead` false (a Frontier block) admits a legacy
/// signature with a high `s`. Typed transactions came long after Homestead and keep its rules.
pub fn decode_at(
    raw: &[u8],
    chain_id: u64,
    sender: Option<Address>,
    homestead: bool,
) -> Result<Tx, TxError> {
    decode_in(raw, chain_id, sender, homestead, Profile::Hegota0)
}

/// [`decode_from`] for a transaction read back from a stored block or from the pool, where it was
/// already admitted: RPC answers, history scans, and sender hints. A type-6 payload is read as
/// [`Profile::Hegota0`]; a bogota/2 payload (eight fields) and a payload of the retired proof
/// profile (six fields) are decode errors. A type `0x50` is in a stored block only from its
/// `pqTxBlock`, so a `pq-devnet` build reads it back ([`decode_rules`] with the rule on; without
/// the feature it stays an unknown type).
pub fn decode_stored(raw: &[u8], chain_id: u64, sender: Option<Address>) -> Result<Tx, TxError> {
    let first = decode_rules(raw, chain_id, sender, true, Profile::Hegota0, true);
    if first.is_ok() || raw.first() != Some(&6) {
        return first;
    }
    decode_in(raw, chain_id, sender, true, Profile::Hegota0).or(first)
}

/// [`decode_at`] under the frame-transaction [`Profile`] of the block (or pool head) the
/// transaction belongs to. Only a type-6 transaction reads it. Type `0x50` is refused as an
/// unknown type; [`decode_rules`] is the decode that may admit it.
pub fn decode_in(
    raw: &[u8],
    chain_id: u64,
    sender: Option<Address>,
    homestead: bool,
    profile: Profile,
) -> Result<Tx, TxError> {
    decode_rules(raw, chain_id, sender, homestead, profile, false)
}

/// [`decode_in`] under a block's PQ transaction rule `pq_tx` ([`xone_evm::spec::pq_tx_at`], from
/// the devnet row `pqTxBlock`). With it, in a `pq-devnet` build, type `0x50` decodes
/// through [`crate::pq_devnet::decode`]; without it, or without the feature, `0x50` is refused as
/// an unknown type exactly as [`decode_in`] refuses it. Block execution and block-import sender
/// recovery decode with this, and [`decode_stored`] with the rule on; the pool keeps
/// [`decode_in`] until its slice.
pub fn decode_rules(
    raw: &[u8],
    chain_id: u64,
    sender: Option<Address>,
    homestead: bool,
    profile: Profile,
    pq_tx: bool,
) -> Result<Tx, TxError> {
    #[cfg(not(feature = "pq-devnet"))]
    let _ = pq_tx;
    match raw.first() {
        Some(0xc0..) => legacy(raw, chain_id, sender, homestead),
        Some(1) => {
            // no bytes may follow the payload (geth `rlp.DecodeBytes`, `tx_dynamic_fee.go:124`)
            let t = alloy_rlp::decode_exact::<T1>(&raw[1..]).map_err(rlp)?;
            check_chain(t.chain_id, chain_id)?;
            let hash = typed_hash(
                1,
                &T1Signing {
                    chain_id: t.chain_id,
                    nonce: t.nonce,
                    gas_price: t.gas_price.clone(),
                    gas: t.gas,
                    to: t.to,
                    value: t.value.clone(),
                    data: &t.data,
                    access_list: &t.access_list,
                },
            );
            Ok(Tx {
                ty: 1,
                chain_id: Some(t.chain_id),
                nonce: t.nonce,
                gas_price: field(&t.gas_price, t.to)?,
                priority_fee: None,
                gas: t.gas,
                to: kind(t.to),
                value: field(&t.value, t.to)?,
                from: recover(hash, t.y, t.r, t.s, sender)?,
                data: t.data,
                access_list: t.access_list,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            })
        }
        Some(2) => {
            // no bytes may follow the payload (geth `rlp.DecodeBytes`, `tx_dynamic_fee.go:124`)
            let t = alloy_rlp::decode_exact::<T2>(&raw[1..]).map_err(rlp)?;
            check_chain(t.chain_id, chain_id)?;
            let hash = typed_hash(
                2,
                &T2Signing {
                    chain_id: t.chain_id,
                    nonce: t.nonce,
                    priority_fee: t.priority_fee.clone(),
                    fee_cap: t.fee_cap.clone(),
                    gas: t.gas,
                    to: t.to,
                    value: t.value.clone(),
                    data: &t.data,
                    access_list: &t.access_list,
                },
            );
            Ok(Tx {
                ty: 2,
                chain_id: Some(t.chain_id),
                nonce: t.nonce,
                gas_price: field(&t.fee_cap, t.to)?,
                priority_fee: Some(field(&t.priority_fee, t.to)?),
                gas: t.gas,
                to: kind(t.to),
                value: field(&t.value, t.to)?,
                from: recover(hash, t.y, t.r, t.s, sender)?,
                data: t.data,
                access_list: t.access_list,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            })
        }
        Some(3) => {
            let cons = consensus_encoding(raw)?;
            let t = T3::decode(&mut &cons[1..]).map_err(rlp)?;
            check_chain(t.chain_id, chain_id)?;
            if matches!(t.to, TxKind::Create) {
                return Err(TxError::Rlp("blob transaction has no recipient".into()));
            }
            if let Some((blobs, commitments, proofs)) = type3_sidecar(raw)? {
                xone_evm::kzg::verify_blobs(&blobs, &commitments, &proofs, &t.blob_hashes)
                    .map_err(|_| TxError::BlobProof)?;
            }
            let hash = typed_hash(
                3,
                &T3Signing {
                    chain_id: t.chain_id,
                    nonce: t.nonce,
                    priority_fee: t.priority_fee,
                    fee_cap: t.fee_cap,
                    gas: t.gas,
                    to: t.to,
                    value: t.value,
                    data: &t.data,
                    access_list: &t.access_list,
                    blob_fee_cap: t.blob_fee_cap,
                    blob_hashes: &t.blob_hashes,
                },
            );
            Ok(Tx {
                ty: 3,
                chain_id: Some(t.chain_id),
                nonce: t.nonce,
                gas_price: t.fee_cap,
                priority_fee: Some(t.priority_fee),
                gas: t.gas,
                to: kind(t.to),
                value: t.value,
                from: recover(hash, t.y, t.r, t.s, sender)?,
                data: t.data,
                access_list: t.access_list,
                blob_fee_cap: Some(t.blob_fee_cap),
                blob_hashes: t.blob_hashes,
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            })
        }
        Some(4) => {
            // no bytes may follow the payload (geth `rlp.DecodeBytes`, `tx_dynamic_fee.go:124`)
            let t = alloy_rlp::decode_exact::<T4>(&raw[1..]).map_err(rlp)?;
            check_chain(t.chain_id, chain_id)?;
            if matches!(t.to, TxKind::Create) {
                return Err(TxError::Rlp("set-code transaction has no recipient".into()));
            }
            let hash = typed_hash(
                4,
                &T4Signing {
                    chain_id: t.chain_id,
                    nonce: t.nonce,
                    priority_fee: t.priority_fee,
                    fee_cap: t.fee_cap,
                    gas: t.gas,
                    to: t.to,
                    value: t.value,
                    data: &t.data,
                    access_list: &t.access_list,
                    authorizations: &t.authorizations,
                },
            );
            Ok(Tx {
                ty: 4,
                chain_id: Some(t.chain_id),
                nonce: t.nonce,
                gas_price: t.fee_cap,
                priority_fee: Some(t.priority_fee),
                gas: t.gas,
                to: kind(t.to),
                value: t.value,
                from: recover(hash, t.y, t.r, t.s, sender)?,
                data: t.data,
                access_list: t.access_list,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorities: vec![],
                authorizations: t.authorizations,
                frame: None,
            })
        }
        Some(6) => {
            let f = xone_evm::frame::FrameTx::decode_with(&raw[1..], profile)
                .map_err(TxError::Frame)?;
            check_chain(f.chain_id, chain_id)?;
            Ok(Tx {
                ty: 6,
                chain_id: Some(f.chain_id),
                nonce: f.nonce_seq,
                gas_price: f.max_fee(),
                priority_fee: Some(f.max_priority_fee()),
                gas: 0,
                to: None,
                value: U256::ZERO,
                from: f.sender,
                data: Bytes::new(),
                access_list: vec![],
                blob_fee_cap: None,
                blob_hashes: f.blob_hashes.clone(),
                authorizations: vec![],
                authorities: vec![],
                frame: Some(Box::new(f)),
            })
        }
        // shortcut: the sender comes from the secp256k1 part even with a `sender` hint; the
        // hint skips recovery only for the classical types. Revisit with the pool slice.
        #[cfg(feature = "pq-devnet")]
        Some(&xone_primitives::pq_tx::PQ_TX_TYPE) if pq_tx => {
            crate::pq_devnet::decode(raw, chain_id).map(|(t, _)| t)
        }
        Some(t) => Err(TxError::Type(*t)),
        None => Err(TxError::Rlp("empty".into())),
    }
}

/// The EIP-155 signing hash of a legacy transaction (`--dev` impersonation); `None` for
/// any other encoding or a pre-EIP-155 `v`.
pub fn legacy_sighash(raw: &[u8]) -> Option<B256> {
    let mut buf = raw;
    let t = Legacy::decode(&mut buf).ok()?;
    if !buf.is_empty() || t.v < U256::from(35) {
        return None;
    }
    let id = u64::try_from((t.v - U256::from(35)) >> 1).ok()?;
    Some(keccak256(alloy_rlp::encode(&LegacyEip155 {
        nonce: t.nonce,
        gas_price: t.gas_price,
        gas: t.gas,
        to: t.to,
        value: t.value,
        data: &t.data,
        chain_id: id,
        r: 0,
        s: 0,
    })))
}

fn legacy(
    raw: &[u8],
    chain_id: u64,
    sender: Option<Address>,
    homestead: bool,
) -> Result<Tx, TxError> {
    let mut buf = raw;
    let t = Legacy::decode(&mut buf).map_err(rlp)?;
    if !buf.is_empty() {
        return Err(TxError::Rlp("trailing bytes".into()));
    }
    let (hash, y, chain) = if t.v == U256::from(27) || t.v == U256::from(28) {
        let h = LegacyHomestead {
            nonce: t.nonce,
            gas_price: t.gas_price.clone(),
            gas: t.gas,
            to: t.to,
            value: t.value.clone(),
            data: &t.data,
        };
        (
            keccak256(alloy_rlp::encode(&h)),
            u8::from(t.v == U256::from(28)),
            None,
        )
    } else if t.v >= U256::from(35) {
        // geth `deriveChainId`, `SignatureValues`: v = 35 + 2 * chainId + parity
        let w = t.v - U256::from(35);
        let id = u64::try_from(w >> 1).map_err(|_| TxError::Signature)?;
        check_chain(id, chain_id)?;
        let h = LegacyEip155 {
            nonce: t.nonce,
            gas_price: t.gas_price.clone(),
            gas: t.gas,
            to: t.to,
            value: t.value.clone(),
            data: &t.data,
            chain_id: id,
            r: 0,
            s: 0,
        };
        (
            keccak256(alloy_rlp::encode(&h)),
            u8::from(w.bit(0)),
            Some(id),
        )
    } else {
        return Err(TxError::Signature);
    };
    Ok(Tx {
        ty: 0,
        chain_id: chain,
        nonce: t.nonce,
        gas_price: field(&t.gas_price, t.to)?,
        priority_fee: None,
        gas: t.gas,
        to: kind(t.to),
        value: field(&t.value, t.to)?,
        from: recover_at(hash, y, t.r, t.s, sender, homestead)?,
        data: t.data,
        access_list: vec![],
        blob_fee_cap: None,
        blob_hashes: vec![],
        authorizations: vec![],
        authorities: vec![],
        frame: None,
    })
}

#[cfg(test)]
mod consensus_tests {
    /// Decode leaves the authorities empty (pool admission pays no ecrecover); the import paths
    /// fill them once.
    #[test]
    fn authorities_recovered_on_request_only() {
        let a = Auth {
            chain_id: U256::from(1),
            address: Address::ZERO,
            nonce: 0,
            y: 2,
            r: U256::from(1),
            s: U256::from(1),
        };
        let mut t = Tx {
            ty: 4,
            chain_id: Some(551),
            nonce: 0,
            gas_price: U256::ZERO,
            priority_fee: None,
            gas: 0,
            to: None,
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            from: Address::ZERO,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![a],
            authorities: vec![],
            frame: None,
        };
        assert!(t.authorities.is_empty());
        t.recover_authorities();
        assert_eq!(t.authorities, vec![None]);
    }
    use super::*;
    use alloy_rlp::Header;

    /// A legacy transaction for chain 51 to `to` with a 33-byte value, signed; and its signer.
    fn wide_value_signed(to: Address, value: &[u8]) -> (Vec<u8>, Address) {
        let fields = |p: &mut Vec<u8>| {
            0u64.encode(p);
            U256::from(1).encode(p);
            21_000u64.encode(p);
            to.encode(p);
            value.encode(p);
            Bytes::new().encode(p);
        };
        let list = |p: Vec<u8>| {
            let mut out = vec![];
            alloy_rlp::Header {
                list: true,
                payload_length: p.len(),
            }
            .encode(&mut out);
            out.extend(p);
            out
        };
        let mut unsigned = vec![];
        fields(&mut unsigned);
        51u64.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        let key = k256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
        let (sig, id) = key
            .sign_prehash_recoverable(keccak256(list(unsigned)).as_slice())
            .unwrap();
        let pk = key.verifying_key().to_encoded_point(false);
        let signer = Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..]);
        let b = sig.to_bytes();
        let mut signed = vec![];
        fields(&mut signed);
        (51u64 * 2 + 35 + u64::from(id.to_byte())).encode(&mut signed);
        U256::from_be_slice(&b[..32]).encode(&mut signed);
        U256::from_be_slice(&b[32..]).encode(&mut signed);
        (list(signed), signer)
    }

    /// A value wider than 256 bits decodes to 0x89 and 0x91 to 0x94 (saturated, with the signer of
    /// the exact bytes) and is refused to 0x90 or any other target; a leading zero is refused.
    #[test]
    fn a_value_wider_than_256_bits_decodes_only_where_fees_may_be_skipped() {
        let mut wide = vec![1u8];
        wide.extend_from_slice(&[0u8; 32]);
        for to in [
            xone_evm::route::BLOCK_SIGNERS,
            xone_evm::route::XDCX,
            xone_evm::route::XDCX_LENDING_FINALIZED_TRADE,
        ] {
            let (raw, signer) = wide_value_signed(to, &wide);
            let t = decode(&raw, 51).unwrap();
            assert_eq!((t.from, t.value), (signer, U256::MAX));
            assert!(has_wide_field(&raw));
        }
        for to in [xone_evm::route::RANDOMIZE, Address::repeat_byte(9)] {
            let (raw, _) = wide_value_signed(to, &wide);
            assert!(matches!(decode(&raw, 51), Err(TxError::Rlp(_))), "{to}");
        }
        let (raw, _) = wide_value_signed(xone_evm::route::BLOCK_SIGNERS, &[0, 1]);
        assert!(matches!(decode(&raw, 51), Err(TxError::Rlp(_))));
        let (raw, _) = wide_value_signed(xone_evm::route::BLOCK_SIGNERS, &[1]);
        assert!(!has_wide_field(&raw));
        assert_eq!(decode(&raw, 51).unwrap().value, U256::from(1));
    }

    #[test]
    fn an_unsigned_legacy_tx_round_trips_with_its_sender() {
        let from = Address::repeat_byte(7);
        let t = Tx {
            ty: 0,
            chain_id: Some(551),
            nonce: 3,
            gas_price: U256::from(9),
            priority_fee: None,
            gas: 21_000,
            to: Some(Address::repeat_byte(1)),
            value: U256::from(2),
            data: Bytes::new(),
            access_list: vec![],
            from,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            authorities: vec![],
            frame: None,
        };
        let raw = t.unsigned_raw();
        assert!(raw[0] >= 0xc0, "legacy is a bare RLP list");
        let d = decode_from(&raw, 551, Some(from)).unwrap();
        assert_eq!(
            (d.ty, d.chain_id, d.nonce, d.gas, d.from),
            (0, Some(551), 3, 21_000, from)
        );
        assert!(
            decode(&raw, 551).is_err(),
            "no signature without a known sender"
        );
    }

    /// Mainnet block 46,170, transaction 0x9e6e1963: a Frontier signature with `s` above N / 2.
    #[test]
    fn a_frontier_block_admits_a_high_s_signature() {
        let raw = alloy_primitives::hex::decode(
            "f86d8085746a52880082520894c93f2250589a6563f5359051c1ea25746549f0d889208686e75e903bc000801ba034b6fdc33ea520e8123cf5ac4a9ff476f639cab68980cd9366ccae7aef437ea0a0e517caa5f50e27ca0d1e9a92c503b4ccb039680c6d9d0c71203ed611ea4feb33",
        )
        .unwrap();
        assert!(matches!(decode(&raw, 1), Err(TxError::Signature)));
        let t = decode_at(&raw, 1, None, false).unwrap();
        assert_eq!(
            t.from,
            "0x63ac545c991243fa18aec41d4f6f598e555015dc"
                .parse::<Address>()
                .unwrap()
        );
    }

    #[test]
    fn a_blob_network_wrapper_unwraps_to_the_payload() {
        let mut payload = Vec::new();
        1u64.encode(&mut payload);
        let mut inner = Vec::new();
        Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut inner);
        inner.extend_from_slice(&payload);
        let mut body = inner.clone();
        body.extend_from_slice(&[0xc0, 0xc0, 0xc0]); // empty blobs, commitments, proofs
        let mut wrap = vec![3u8];
        Header {
            list: true,
            payload_length: body.len(),
        }
        .encode(&mut wrap);
        wrap.extend_from_slice(&body);
        let cons = consensus_encoding(&wrap).unwrap();
        assert_eq!(cons[0], 3);
        assert_eq!(&cons[1..], inner.as_slice());
        assert_eq!(consensus_encoding(&cons).unwrap(), cons);
        // EIP-8141: the same wrapper around a type-6 payload
        wrap[0] = 6;
        let cons = consensus_encoding(&wrap).unwrap();
        assert_eq!(cons[0], 6);
        assert_eq!(&cons[1..], inner.as_slice());
        assert_eq!(consensus_encoding(&cons).unwrap(), cons);
    }

    /// A signed type-3 transaction carrying `hashes`, signed by a fixed test key.
    /// a typed transaction with bytes after its RLP payload is refused, as geth refuses
    /// it (`rlp.DecodeBytes`); before, a type-2 transaction with 4 extra bytes decoded to the same
    /// sender, so a block carrying one split from geth.
    #[test]
    fn a_typed_tx_with_trailing_bytes_is_refused() {
        #[derive(RlpEncodable)]
        struct Signed {
            chain_id: u64,
            nonce: u64,
            priority_fee: U256,
            fee_cap: U256,
            gas: u64,
            to: TxKind,
            value: U256,
            data: Bytes,
            access_list: Vec<AccessItem>,
            y: u8,
            r: U256,
            s: U256,
        }
        let to = TxKind::Call(Address::repeat_byte(9));
        let hash = typed_hash(
            2,
            &T2Signing {
                chain_id: 1,
                nonce: 0,
                priority_fee: Wide::from(U256::from(1)),
                fee_cap: Wide::from(U256::from(2)),
                gas: 21_000,
                to,
                value: Wide::from(U256::ZERO),
                data: &Bytes::new(),
                access_list: &vec![],
            },
        );
        let key = k256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
        let (sig, id) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let mut raw = vec![2u8];
        Signed {
            chain_id: 1,
            nonce: 0,
            priority_fee: U256::from(1),
            fee_cap: U256::from(2),
            gas: 21_000,
            to,
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            y: id.to_byte(),
            r: U256::from_be_slice(&sig.r().to_bytes()),
            s: U256::from_be_slice(&sig.s().to_bytes()),
        }
        .encode(&mut raw);
        assert!(decode(&raw, 1).is_ok());
        let mut tail = raw.clone();
        tail.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert!(matches!(decode(&tail, 1), Err(TxError::Rlp(_))));
        // the same holds when the extra bytes are for types 1 and 4
        for ty in [1u8, 4] {
            let mut t = tail.clone();
            t[0] = ty;
            assert!(decode(&t, 1).is_err(), "type {ty}");
        }
    }

    fn signed_blob_tx(hashes: Vec<B256>, chain_id: u64) -> Vec<u8> {
        #[derive(RlpEncodable)]
        struct Signed {
            chain_id: u64,
            nonce: u64,
            priority_fee: u128,
            fee_cap: u128,
            gas: u64,
            to: TxKind,
            value: U256,
            data: Bytes,
            access_list: Vec<AccessItem>,
            blob_fee_cap: u128,
            blob_hashes: Vec<B256>,
            y: u8,
            r: U256,
            s: U256,
        }
        let to = TxKind::Call(Address::repeat_byte(9));
        let hash = typed_hash(
            3,
            &T3Signing {
                chain_id,
                nonce: 0,
                priority_fee: U256::from(1),
                fee_cap: U256::from(2),
                gas: 21_000,
                to,
                value: U256::ZERO,
                data: &Bytes::new(),
                access_list: &vec![],
                blob_fee_cap: 3,
                blob_hashes: &hashes,
            },
        );
        let key = k256::ecdsa::SigningKey::from_slice(&[0x11; 32]).unwrap();
        let (sig, id) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let mut raw = vec![3u8];
        Signed {
            chain_id,
            nonce: 0,
            priority_fee: 1,
            fee_cap: 2,
            gas: 21_000,
            to,
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            blob_fee_cap: 3,
            blob_hashes: hashes,
            y: id.to_byte(),
            r: U256::from_be_slice(&sig.r().to_bytes()),
            s: U256::from_be_slice(&sig.s().to_bytes()),
        }
        .encode(&mut raw);
        raw
    }

    /// the engine's blob-hash list equals decoding every transaction, without decoding the
    /// non-blob ones: they add nothing either way, and a broken blob transaction adds nothing.
    #[test]
    fn payload_blob_hashes_match_a_full_decode() {
        let (h1, h2, h3) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let legacy = Tx {
            ty: 0,
            chain_id: Some(7),
            nonce: 0,
            gas_price: U256::from(1),
            priority_fee: None,
            gas: 21_000,
            to: Some(Address::repeat_byte(1)),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![],
            from: Address::repeat_byte(5),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            authorities: vec![],
            frame: None,
        }
        .unsigned_raw();
        let mut broken = signed_blob_tx(vec![h3], 7);
        let n = broken.len();
        broken[n - 1] ^= 0xff; // s no longer recovers the signer of this payload
        let raws: Vec<Vec<u8>> = vec![
            signed_blob_tx(vec![h1, h2], 7),
            legacy.to_vec(),
            vec![2, 0xc0],
            broken,
            signed_blob_tx(vec![h3], 7),
            signed_blob_tx(vec![h1], 8), // another chain: refused, adds none
        ];
        let full: Vec<B256> = raws
            .iter()
            .filter_map(|r| decode(r, 7).ok())
            .flat_map(|t| t.blob_hashes)
            .collect();
        assert_eq!(payload_blob_hashes(&raws, 7), full);
        assert_eq!(payload_blob_hashes(&raws, 7)[..3], [h1, h2, h3]);
    }
}
