//! EIP-8141 frame transactions (type 0x06), as EELS `devnets/bogota/2`
//! (`forks/bogota/transactions/frame_transaction.py`): the encoding, the signature hash, the
//! static validity rules and the intrinsic cost. Execution is in [`crate::frame_exec`].

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use alloy_rlp::{Encodable, RlpDecodable, RlpEncodable};

/// `MAX_FRAMES_PER_TX`.
pub const MAX_FRAMES: usize = 64;
/// `MAX_NONCE_KEYS`.
pub const MAX_NONCE_KEYS: usize = 16;
/// `MAX_NONCE_SEQ`.
pub const MAX_NONCE_SEQ: u64 = u64::MAX;
/// `BLOB_COUNT_LIMIT` of a frame transaction.
pub const BLOB_COUNT_LIMIT: usize = 6;
/// `EXPIRY_VERIFIER`.
pub const EXPIRY_VERIFIER: Address = address!("81413f0cf12e9b6a49b1d0439e081c577d57ffff");
/// `NONCE_MANAGER`: the keyed nonce sequences (EIP-8250) live in its storage.
pub const NONCE_MANAGER: Address = address!("8250968c12e01a19d6f667b9b2f3b3a4d0e51cb7");
/// `RECENT_ROOT_ADDRESS` (EIP-8272).
pub const RECENT_ROOT_ADDRESS: Address = address!("8272d9679689ea2f307140cdf9002d27dc00ffff");
/// `FRAME_ENTRY_POINT`: the caller of every frame that is not a SENDER frame.
pub const FRAME_ENTRY_POINT: Address = address!("00000000000000000000000000000000000000aa");

/// `GasCosts` of frame transactions.
pub mod gas {
    pub const TX_FRAME_INTRINSIC: u64 = 12_000;
    pub const TX_PER_FRAME: u64 = 475;
    pub const SIG_SECP256K1: u64 = 2_800;
    pub const SIG_P256: u64 = 6_700;
    pub const SIG_ARBITRARY: u64 = 100;
    /// `COLD_STORAGE_ACCESS + STORAGE_WRITE`.
    pub const KEYED_NONCE_ACCESS: u64 = 2_100 + 10_000;
    pub const TX_VALUE_COST: u64 = 6_000;
    pub const TOKEN_STANDARD: u64 = 4;
    pub const TOKEN_FLOOR: u64 = 16;
    pub const TX_MAX_GAS_LIMIT: u64 = 16_777_216;
    pub const COST_PER_STATE_BYTE: u64 = 1_530;
    /// `StateGasCosts.NEW_ACCOUNT`.
    pub const NEW_ACCOUNT: u64 = 120 * COST_PER_STATE_BYTE;
    /// `StateGasCosts.KEYED_NONCE_FIRST_USE` (a storage set).
    pub const KEYED_NONCE_FIRST_USE: u64 = 64 * COST_PER_STATE_BYTE;
}

/// `FrameMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Default = 0,
    Verify = 1,
    Sender = 2,
    Assert = 3,
}

/// `FrameFlag` bits.
pub const APPROVE_PAYMENT: u8 = 1;
pub const APPROVE_EXECUTION: u8 = 2;
pub const ATOMIC_BATCH: u8 = 4;
/// `APPROVE_SCOPE_MASK`.
pub const APPROVE_SCOPE: u8 = APPROVE_PAYMENT | APPROVE_EXECUTION;

/// `FrameSignatureScheme`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Arbitrary = 0,
    Secp256k1 = 1,
    P256 = 2,
}

impl Scheme {
    pub fn byte(self) -> u8 {
        match self {
            Self::Arbitrary => 0,
            Self::Secp256k1 => 1,
            Self::P256 => 2,
        }
    }
}

impl Mode {
    pub fn byte(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Verify => 1,
            Self::Sender => 2,
            Self::Assert => 3,
        }
    }
}

/// A length as gas arithmetic input.
fn n(x: usize) -> u64 {
    u64::try_from(x).unwrap_or(u64::MAX)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub mode: Mode,
    pub flags: u8,
    /// `None` targets the sender.
    pub to: Option<Address>,
    pub execution_gas: u64,
    pub state_gas: u64,
    pub value: U256,
    pub data: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub scheme: Scheme,
    pub signer: Bytes,
    /// Empty (the signature hash) or 32 bytes.
    pub message: Bytes,
    pub signature: Bytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameTx {
    pub chain_id: u64,
    pub nonce_keys: Vec<U256>,
    pub nonce_seq: u64,
    pub sender: Address,
    pub frames: Vec<Frame>,
    pub signatures: Vec<Signature>,
    /// Fees as encoded; wider than 256 bits is an overflow error, not a decoding error.
    pub max_fee: Bytes,
    pub max_priority_fee: Bytes,
    pub blob_hashes: Vec<B256>,
}

/// Why a frame transaction is invalid; the text maps to the EEST exception names.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("invalid frame format: {0}")]
    Format(&'static str),
    #[error("invalid frame signature: {0}")]
    Signature(&'static str),
    #[error("invalid frame execution: {0}")]
    Execution(&'static str),
    #[error("nonce overflow")]
    NonceMax,
    #[error("frame max fee wider than 256 bits")]
    MaxFeeOverflow,
    #[error("frame priority fee wider than 256 bits")]
    PriorityOverflow,
    #[error("too many blobs")]
    Blobs,
    #[error("blob version not supported")]
    BlobVersion,
    #[error("frame gas greater than the cap")]
    GasCap,
    #[error("frame max fee too low: gas price is less than basefee")]
    MaxFee,
    #[error("nonce too low, expected {want}, got {got}")]
    NonceLow { want: u64, got: u64 },
    #[error("nonce too high, expected {want}, got {got}")]
    NonceHigh { want: u64, got: u64 },
    #[error("frame gas limit reached")]
    BlockGas,
    #[error("blob gas used exceeds the fork cap")]
    BlobGas,
    /// Placeholder until frame execution lands (#2977); maps to no exception name.
    #[error("frame transaction execution is not implemented")]
    Unsupported,
}

// ---- encoding ----

#[derive(RlpEncodable, RlpDecodable)]
struct GasLimits {
    execution: u64,
    state: u64,
}

#[derive(RlpEncodable, RlpDecodable)]
struct RawFrame {
    mode: u8,
    flags: u8,
    to: Bytes,
    gas_limits: GasLimits,
    value: U256,
    data: Bytes,
}

#[derive(RlpEncodable, RlpDecodable)]
struct RawSig {
    scheme: u8,
    signer: Bytes,
    message: Bytes,
    signature: Bytes,
}

#[derive(RlpEncodable, RlpDecodable)]
struct RawFees {
    max_fee: Bytes,
    max_priority_fee: Bytes,
}

#[derive(RlpEncodable, RlpDecodable)]
struct RawTx {
    chain_id: u64,
    nonce_keys: Vec<U256>,
    nonce_seq: u64,
    sender: Address,
    frames: Vec<RawFrame>,
    signatures: Vec<RawSig>,
    fees: RawFees,
    blob_hashes: Vec<B256>,
}

/// An RLP integer as bytes: no leading zero.
fn canonical_int(b: &Bytes) -> bool {
    b.first() != Some(&0)
}

fn big(b: &Bytes) -> Option<U256> {
    (b.len() <= 32).then(|| U256::from_be_slice(b))
}

impl FrameTx {
    /// Decode the payload after the type byte. The whole input must be one transaction.
    pub fn decode(raw: &[u8]) -> Result<Self, FrameError> {
        let t = alloy_rlp::decode_exact::<RawTx>(raw).map_err(|_| FrameError::Format("rlp"))?;
        if !canonical_int(&t.fees.max_fee) || !canonical_int(&t.fees.max_priority_fee) {
            return Err(FrameError::Format("non-canonical fee"));
        }
        let mut frames = Vec::with_capacity(t.frames.len());
        for f in t.frames {
            let mode = match f.mode {
                0 => Mode::Default,
                1 => Mode::Verify,
                2 => Mode::Sender,
                3 => Mode::Assert,
                _ => return Err(FrameError::Format("frame mode")),
            };
            if f.flags & !(APPROVE_SCOPE | ATOMIC_BATCH) != 0 {
                return Err(FrameError::Format("frame flags"));
            }
            let to = match f.to.len() {
                0 => None,
                20 => Some(Address::from_slice(&f.to)),
                _ => return Err(FrameError::Format("frame target")),
            };
            frames.push(Frame {
                mode,
                flags: f.flags,
                to,
                execution_gas: f.gas_limits.execution,
                state_gas: f.gas_limits.state,
                value: f.value,
                data: f.data,
            });
        }
        let mut signatures = Vec::with_capacity(t.signatures.len());
        for s in t.signatures {
            let scheme = match s.scheme {
                0 => Scheme::Arbitrary,
                1 => Scheme::Secp256k1,
                2 => Scheme::P256,
                _ => return Err(FrameError::Format("signature scheme")),
            };
            if !matches!(s.message.len(), 0 | 32) {
                return Err(FrameError::Format("signature message length"));
            }
            signatures.push(Signature {
                scheme,
                signer: s.signer,
                message: s.message,
                signature: s.signature,
            });
        }
        Ok(Self {
            chain_id: t.chain_id,
            nonce_keys: t.nonce_keys,
            nonce_seq: t.nonce_seq,
            sender: t.sender,
            frames,
            signatures,
            max_fee: t.fees.max_fee,
            max_priority_fee: t.fees.max_priority_fee,
            blob_hashes: t.blob_hashes,
        })
    }

    fn raw(&self, elide: bool) -> RawTx {
        RawTx {
            chain_id: self.chain_id,
            nonce_keys: self.nonce_keys.clone(),
            nonce_seq: self.nonce_seq,
            sender: self.sender,
            frames: self
                .frames
                .iter()
                .map(|f| RawFrame {
                    mode: f.mode.byte(),
                    flags: f.flags,
                    to: f
                        .to
                        .map_or_else(Bytes::new, |a| Bytes::copy_from_slice(a.as_slice())),
                    gas_limits: GasLimits {
                        execution: f.execution_gas,
                        state: f.state_gas,
                    },
                    value: f.value,
                    data: f.data.clone(),
                })
                .collect(),
            signatures: self
                .signatures
                .iter()
                .map(|s| RawSig {
                    scheme: s.scheme.byte(),
                    signer: s.signer.clone(),
                    message: s.message.clone(),
                    signature: if elide && s.message.is_empty() {
                        // the length as a minimal big-endian integer
                        let n = s.signature.len().to_be_bytes();
                        let z = n.iter().take_while(|b| **b == 0).count();
                        Bytes::copy_from_slice(&n[z..])
                    } else {
                        s.signature.clone()
                    },
                })
                .collect(),
            fees: RawFees {
                max_fee: self.max_fee.clone(),
                max_priority_fee: self.max_priority_fee.clone(),
            },
            blob_hashes: self.blob_hashes.clone(),
        }
    }

    /// The consensus encoding: `0x06 || rlp(tx)`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![6u8];
        self.raw(false).encode(&mut out);
        out
    }

    /// `compute_frame_signature_hash`: a signature over the signature hash has its bytes
    /// replaced by their length.
    pub fn signature_hash(&self) -> B256 {
        let mut out = vec![6u8];
        self.raw(true).encode(&mut out);
        keccak256(out)
    }

    /// `resolve_frame_target`.
    pub fn target(&self, f: &Frame) -> Address {
        f.to.unwrap_or(self.sender)
    }

    /// `nonce_keys_hash`.
    pub fn nonce_keys_hash(&self) -> B256 {
        let mut b = Vec::with_capacity(32 * (self.nonce_keys.len() + 1));
        b.extend_from_slice(&U256::from(self.nonce_keys.len()).to_be_bytes::<32>());
        for k in &self.nonce_keys {
            b.extend_from_slice(&k.to_be_bytes::<32>());
        }
        keccak256(b)
    }

    pub fn max_fee(&self) -> U256 {
        big(&self.max_fee).unwrap_or(U256::MAX)
    }

    pub fn max_priority_fee(&self) -> U256 {
        big(&self.max_priority_fee).unwrap_or(U256::MAX)
    }

    /// Blob gas of the transaction (`GAS_PER_BLOB` each).
    pub fn blob_gas(&self) -> u64 {
        n(self.blob_hashes.len()).saturating_mul(1 << 17)
    }
}

/// `count_tokens_in_data`.
fn tokens(d: &[u8]) -> u64 {
    let zeros = n(d.iter().filter(|b| **b == 0).count());
    zeros + (n(d.len()) - zeros) * 4
}

/// `IntrinsicGasCost` of a frame transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intrinsic {
    pub execution: u64,
    pub calldata_floor: u64,
}

/// `calculate_frame_transaction_intrinsic_cost`.
pub fn intrinsic(tx: &FrameTx) -> Intrinsic {
    let mut nonce_data = Vec::new();
    tx.nonce_keys.encode(&mut nonce_data);
    if tx.nonce_keys.is_empty() || tx.nonce_seq != MAX_NONCE_SEQ {
        tx.nonce_seq.encode(&mut nonce_data);
    }
    let mut toks = tokens(&nonce_data);
    let mut len = n(nonce_data.len());
    let mut value_gas = 0u64;
    for f in &tx.frames {
        toks += tokens(&f.data);
        len += n(f.data.len());
        if !f.value.is_zero() && f.to.is_some_and(|a| a != tx.sender) {
            value_gas += gas::TX_VALUE_COST;
        }
    }
    let mut sig_gas = 0u64;
    for s in &tx.signatures {
        sig_gas += match s.scheme {
            Scheme::Secp256k1 => gas::SIG_SECP256K1,
            Scheme::P256 => gas::SIG_P256,
            Scheme::Arbitrary => gas::SIG_ARBITRARY,
        };
        for d in [&s.signer, &s.message] {
            toks += tokens(d);
            len += n(d.len());
        }
        let n = n(s.signature.len());
        toks += if s.message.is_empty() {
            n * gas::TOKEN_STANDARD
        } else {
            tokens(&s.signature)
        };
        len += n;
    }
    let floor_tokens = len * gas::TOKEN_STANDARD;
    let base = gas::TX_FRAME_INTRINSIC
        + n(tx.frames.len()) * gas::TX_PER_FRAME
        + sig_gas
        + value_gas
        + n(tx.nonce_keys.len()) * gas::KEYED_NONCE_ACCESS;
    Intrinsic {
        execution: base + toks * gas::TOKEN_STANDARD,
        calldata_floor: base + floor_tokens * gas::TOKEN_FLOOR,
    }
}

/// secp256k1 order and half order.
const N: U256 = U256::from_limbs([
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
]);
/// secp256r1 order.
const N_R1: U256 = U256::from_limbs([
    0xf3b9cac2fc632551,
    0xbce6faada7179e84,
    0xffffffffffffffff,
    0xffffffff00000000,
]);

/// `validate_signature`: the resolved signer, `None` for an ARBITRARY entry.
fn validate_signature(
    s: &Signature,
    sender: Address,
    sig_hash: B256,
) -> Result<Option<Address>, FrameError> {
    let message = match s.message.len() {
        0 => sig_hash,
        32 => {
            if s.message.iter().all(|b| *b == 0) {
                return Err(FrameError::Format("zero signature message"));
            }
            B256::from_slice(&s.message)
        }
        _ => return Err(FrameError::Format("signature message length")),
    };
    let signer = match s.signer.len() {
        0 => sender,
        20 => Address::from_slice(&s.signer),
        _ => return Err(FrameError::Format("signer length")),
    };
    let sig = &s.signature;
    match s.scheme {
        Scheme::Secp256k1 => {
            if sig.len() != 65 {
                return Err(FrameError::Signature("secp256k1 length"));
            }
            let v = sig[0];
            let r = U256::from_be_slice(&sig[1..33]);
            let ss = U256::from_be_slice(&sig[33..65]);
            if v > 1 || r.is_zero() || r >= N || ss.is_zero() || ss > N >> 1 {
                return Err(FrameError::Signature("secp256k1 values"));
            }
            let mut rsv = [0u8; 65];
            rsv[..64].copy_from_slice(&sig[1..65]);
            rsv[64] = v;
            let who = xone_primitives::ecrecover(&message, &rsv)
                .map_err(|_| FrameError::Signature("secp256k1 recovery"))?;
            if who != signer {
                return Err(FrameError::Format("secp256k1 signer mismatch"));
            }
            Ok(Some(signer))
        }
        Scheme::P256 => {
            if sig.len() != 128 {
                return Err(FrameError::Signature("p256 length"));
            }
            let r = U256::from_be_slice(&sig[0..32]);
            let ss = U256::from_be_slice(&sig[32..64]);
            if r.is_zero() || r >= N_R1 || ss.is_zero() || ss > N_R1 >> 1 {
                return Err(FrameError::Signature("p256 values"));
            }
            if Address::from_slice(&keccak256(&sig[64..128])[12..]) != signer {
                return Err(FrameError::Format("p256 signer mismatch"));
            }
            let mut input = [0u8; 160];
            input[..32].copy_from_slice(message.as_slice());
            input[32..].copy_from_slice(sig);
            if !revm::precompile::secp256r1::verify_impl(&input) {
                return Err(FrameError::Signature("p256 verification"));
            }
            Ok(Some(signer))
        }
        Scheme::Arbitrary => {
            if !s.signer.is_empty() {
                return Err(FrameError::Format("arbitrary signer"));
            }
            Ok(None)
        }
    }
}

/// `FrameTransactionValidation`.
#[derive(Debug, Clone)]
pub struct Checked {
    pub intrinsic: Intrinsic,
    pub standard_gas_limit: u64,
    pub max_gas: u64,
    pub signature_hash: B256,
    pub signers: Vec<Option<Address>>,
    pub execution_grant: u64,
    pub state_reservation: u64,
}

/// `validate_frame_transaction`.
pub fn validate(tx: &FrameTx) -> Result<Checked, FrameError> {
    if tx.nonce_keys.is_empty() && tx.nonce_seq == MAX_NONCE_SEQ {
        return Err(FrameError::NonceMax);
    }
    if tx.nonce_keys.len() > MAX_NONCE_KEYS {
        return Err(FrameError::Format("nonce key count"));
    }
    if tx.nonce_keys.windows(2).any(|w| w[1] <= w[0]) {
        return Err(FrameError::Format("nonce keys not increasing"));
    }
    if big(&tx.max_fee).is_none() {
        return Err(FrameError::MaxFeeOverflow);
    }
    if big(&tx.max_priority_fee).is_none() {
        return Err(FrameError::PriorityOverflow);
    }
    if tx.blob_hashes.len() > BLOB_COUNT_LIMIT {
        return Err(FrameError::Blobs);
    }
    if tx.blob_hashes.iter().any(|h| h[0] != 1) {
        return Err(FrameError::BlobVersion);
    }
    if tx.frames.is_empty() || tx.frames.len() > MAX_FRAMES {
        return Err(FrameError::Format("frame count"));
    }
    let signature_hash = tx.signature_hash();
    let signers = tx
        .signatures
        .iter()
        .map(|s| validate_signature(s, tx.sender, signature_hash))
        .collect::<Result<Vec<_>, _>>()?;
    let (mut expiry, mut assert) = (false, false);
    let (mut total, mut exec, mut state) = (0u128, 0u64, 0u64);
    let n = tx.frames.len();
    for (i, f) in tx.frames.iter().enumerate() {
        exec = exec.saturating_add(f.execution_gas);
        state = state.saturating_add(f.state_gas);
        total += u128::from(f.execution_gas) + u128::from(f.state_gas);
        if total > u128::from(u64::MAX) {
            return Err(FrameError::Format("total frame gas overflows"));
        }
        if f.mode != Mode::Sender && !f.value.is_zero() {
            return Err(FrameError::Format("value outside a sender frame"));
        }
        if f.mode == Mode::Assert {
            assert = true;
        } else if assert {
            return Err(FrameError::Format("frame after an assert frame"));
        }
        if f.flags & APPROVE_EXECUTION != 0 && f.to.is_some_and(|a| a != tx.sender) {
            return Err(FrameError::Format("approve execution off the sender"));
        }
        if f.flags & ATOMIC_BATCH != 0 {
            if matches!(f.mode, Mode::Verify | Mode::Assert) || i + 1 >= n {
                return Err(FrameError::Format("atomic batch"));
            }
            if matches!(tx.frames[i + 1].mode, Mode::Verify | Mode::Assert) {
                return Err(FrameError::Format("atomic batch"));
            }
        }
        let in_batch =
            f.flags & ATOMIC_BATCH != 0 || (i > 0 && tx.frames[i - 1].flags & ATOMIC_BATCH != 0);
        if in_batch && f.flags & APPROVE_SCOPE != 0 {
            return Err(FrameError::Format("approval scope in a batch"));
        }
        if f.mode == Mode::Verify && f.to == Some(EXPIRY_VERIFIER) {
            if expiry || f.flags != 0 || !f.value.is_zero() || f.state_gas != 0 || f.data.len() != 8
            {
                return Err(FrameError::Format("expiry verifier frame"));
            }
            expiry = true;
        }
    }
    let intrinsic = intrinsic(tx);
    let standard_gas_limit = intrinsic
        .execution
        .saturating_add(u64::try_from(total).unwrap_or(u64::MAX));
    let max_gas = standard_gas_limit.max(intrinsic.calldata_floor.saturating_add(state));
    let cap_usage = intrinsic
        .execution
        .saturating_add(exec)
        .max(intrinsic.calldata_floor);
    if cap_usage > gas::TX_MAX_GAS_LIMIT {
        return Err(FrameError::GasCap);
    }
    Ok(Checked {
        intrinsic,
        standard_gas_limit,
        max_gas,
        signature_hash,
        signers,
        execution_grant: exec,
        state_reservation: state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_elided_hash() {
        let tx = FrameTx {
            chain_id: 1,
            nonce_keys: vec![],
            nonce_seq: 0,
            sender: Address::repeat_byte(9),
            frames: vec![Frame {
                mode: Mode::Verify,
                flags: 3,
                to: None,
                execution_gas: 100_000,
                state_gas: 400_000,
                value: U256::ZERO,
                data: Bytes::new(),
            }],
            signatures: vec![Signature {
                scheme: Scheme::Arbitrary,
                signer: Bytes::new(),
                message: Bytes::new(),
                signature: Bytes::from_static(&[1; 300]),
            }],
            max_fee: Bytes::from_static(&[1]),
            max_priority_fee: Bytes::new(),
            blob_hashes: vec![],
        };
        let raw = tx.encode();
        assert_eq!(FrameTx::decode(&raw[1..]).expect("decodes"), tx);
        let mut short = tx.clone();
        short.signatures[0].signature = Bytes::from_static(&[0x01, 0x2c]);
        assert_eq!(tx.signature_hash(), keccak256(short.encode()));
    }
}
