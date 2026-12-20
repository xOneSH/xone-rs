//! EIP-8141 frame transactions (type 0x06).
//!
//! The one profile is [`Profile::Hegota0`]: ethereum/EIPs `2a8d5a46622e` as `hegota-devnet-0`
//! (EELS `58942c65`) runs it. Mode 3 is `PROOF`, there is no signature list and no `ASSERT` mode on
//! the wire, and `nonce_keys` is reserved. The older bogota/2 and proof profiles were removed
//! and no rules select them.
//!
//! Execution is in [`crate::frame_exec`].

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use alloy_rlp::{Encodable, RlpDecodable, RlpEncodable};

/// `MAX_FRAMES_PER_TX`.
pub const MAX_FRAMES: usize = 64;
/// `MAX_NONCE_SEQ`.
pub const MAX_NONCE_SEQ: u64 = u64::MAX;
/// `BLOB_COUNT_LIMIT` of a frame transaction.
pub const BLOB_COUNT_LIMIT: usize = 6;
/// `EXPIRY_VERIFIER`.
pub const EXPIRY_VERIFIER: Address = address!("81413f0cf12e9b6a49b1d0439e081c577d57ffff");
/// `RECENT_ROOT_ADDRESS` (EIP-8272).
pub const RECENT_ROOT_ADDRESS: Address = address!("8272d9679689ea2f307140cdf9002d27dc00ffff");
/// `FRAME_ENTRY_POINT`: the caller of every frame that is not a SENDER frame.
pub const FRAME_ENTRY_POINT: Address = address!("00000000000000000000000000000000000000aa");

/// `SET_DELEGATE_SELECTOR`: the first four bytes of `keccak256("setDelegate(address)")`.
pub const SET_DELEGATE_SELECTOR: [u8; 4] = [0xca, 0x5e, 0xb5, 0xe1];
/// `SET_DELEGATE_DATA_LENGTH`: the selector and a 20-byte address.
pub const SET_DELEGATE_DATA_LENGTH: usize = 24;

/// `GasCosts` of frame transactions.
pub mod gas {
    pub const TX_FRAME_INTRINSIC: u64 = 12_000;
    pub const TX_PER_FRAME: u64 = 475;
    pub const TX_VALUE_COST: u64 = 6_000;
    pub const TOKEN_STANDARD: u64 = 4;
    pub const TOKEN_FLOOR: u64 = 16;
    /// `TX_FRAME_FLOOR_PER_BYTE`: `4 * TOKEN_FLOOR`.
    pub const TX_FRAME_FLOOR_PER_BYTE: u64 = 4 * TOKEN_FLOOR;
    pub const TX_MAX_GAS_LIMIT: u64 = 16_777_216;
    pub const COST_PER_STATE_BYTE: u64 = 1_530;
    /// `StateGasCosts.NEW_ACCOUNT`.
    pub const NEW_ACCOUNT: u64 = 120 * COST_PER_STATE_BYTE;
    /// `SETSELFDELEGATE_WRITE_GAS` (EIP-7851), charged by the set-delegate operation.
    pub const SET_DELEGATE_WRITE: u64 = 9_000;
    /// `StateGasCosts.AUTH_BASE`: `STATE_BYTES_PER_AUTH_BASE (23) * COST_PER_STATE_BYTE`.
    pub const AUTH_BASE: u64 = 23 * COST_PER_STATE_BYTE;
}

/// Which frame-transaction rules decode, encode, hash and execute a payload. The wire rules are
/// devnet-0's in both; they differ only in the leanSPHINCS parameter set of the protocol verifier
/// ([`Profile::lean_sphincs`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Profile {
    /// EIP-8141 at ethereum/EIPs `2a8d5a46622e` as `hegota-devnet-0` (EELS `58942c65`) runs it:
    /// the payload is `[chain_id, nonce_keys, nonce, sender, frames, fees, blob_hashes]` with
    /// `nonce_keys` empty, mode 3 is [`Mode::Proof`], there is no `ASSERT` mode and no
    /// `PROOF_COMMIT` flag, the protocol verifiers are `0x81a1` and `0x81a3` only, and every
    /// frame byte is priced at the floor.
    #[default]
    Hegota0,
    /// [`Profile::Hegota0`] with the 160-bit leanSPHINCS set of ethereum/lean-sphincs `b8baf1bf`
    /// ([`crate::frame_sphincs::LEAN_SPHINCS_160`]) behind the leanSPHINCS verifier, for a next devnet.
    /// Only a genesis that sets [`xone_chainspec::LEAN_SPHINCS_SET_KEY`] to `"160"` selects it. Its
    /// sizes are lean-sphincs'; EIP-8141 has not pinned them, and its gas is a target (OPEN).
    Hegota0Lean160,
}

impl Profile {
    /// The leanSPHINCS parameter set (and protocol gas) of the leanSPHINCS verifier.
    pub const fn lean_sphincs(self) -> &'static crate::frame_sphincs::Params {
        match self {
            Self::Hegota0 => &crate::frame_sphincs::LEAN_SPHINCS_144,
            Self::Hegota0Lean160 => &crate::frame_sphincs::LEAN_SPHINCS_160,
        }
    }

    /// Whether the payload and frame rules are hegota-devnet-0's (true for every profile today).
    pub const fn hegota0_frames(self) -> bool {
        matches!(self, Self::Hegota0 | Self::Hegota0Lean160)
    }
}

/// `FrameMode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Default = 0,
    Verify = 1,
    Sender = 2,
    /// Wire byte 3.
    Proof = 4,
}

/// `FrameFlag` bits.
pub const APPROVE_PAYMENT: u8 = 1;
pub const APPROVE_EXECUTION: u8 = 2;
pub const ATOMIC_BATCH: u8 = 4;
/// `PROOF_COMMIT_FLAG` (EIP-8141): the signature hash commits to the proof digest.
pub const PROOF_COMMIT: u8 = 0x8;
/// `APPROVE_SCOPE_MASK`.
pub const APPROVE_SCOPE: u8 = APPROVE_PAYMENT | APPROVE_EXECUTION;

impl Mode {
    /// Wire byte on [`Profile::Hegota0`].
    pub fn byte(self) -> u8 {
        match self {
            Self::Default => 0,
            Self::Verify => 1,
            Self::Sender => 2,
            Self::Proof => 3,
        }
    }
}

/// Map a wire mode byte: 0..=3, where `3` is `PROOF`.
pub fn mode_from_byte(b: u8) -> Result<Mode, FrameError> {
    match b {
        0 => Ok(Mode::Default),
        1 => Ok(Mode::Verify),
        2 => Ok(Mode::Sender),
        3 => Ok(Mode::Proof),
        _ => Err(FrameError::Format("frame mode")),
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
pub struct FrameTx {
    pub chain_id: u64,
    pub profile: Profile,
    pub nonce_keys: Vec<U256>,
    pub nonce_seq: u64,
    pub sender: Address,
    pub frames: Vec<Frame>,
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
    /// Placeholder until frame execution lands; maps to no exception name.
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
struct RawFees {
    max_fee: Bytes,
    max_priority_fee: Bytes,
}

/// The payload: `nonce` is `nonce_keys` and `nonce_seq`. No signature list.
#[derive(RlpEncodable, RlpDecodable)]
struct RawPayload {
    chain_id: u64,
    nonce_keys: Vec<U256>,
    nonce_seq: u64,
    sender: Address,
    frames: Vec<RawFrame>,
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
    /// Decode a [`Profile::Hegota0`] payload. The whole input must be one transaction.
    pub fn decode(raw: &[u8]) -> Result<Self, FrameError> {
        Self::decode_with(raw, Profile::Hegota0)
    }

    /// Decode under `profile`: `[chain_id, nonce_keys, nonce, sender, frames, fees, blob_hashes]`.
    /// `nonce_keys` is decoded as a list and refused by [`validate`] unless it is empty, as EELS
    /// does. A bogota/2 payload (eight fields) and a payload of the retired proof profile (six
    /// fields) are decode errors.
    pub fn decode_with(raw: &[u8], profile: Profile) -> Result<Self, FrameError> {
        let t =
            alloy_rlp::decode_exact::<RawPayload>(raw).map_err(|_| FrameError::Format("rlp"))?;
        if !canonical_int(&t.fees.max_fee) || !canonical_int(&t.fees.max_priority_fee) {
            return Err(FrameError::Format("non-canonical fee"));
        }
        let mut frames = Vec::with_capacity(t.frames.len());
        for f in t.frames {
            let mode = mode_from_byte(f.mode)?;
            // hegota-devnet-0 has no `PROOF_COMMIT`: a proof frame's flags are the strict three bits
            // at decode, and `check_proof_frame` then refuses any of them.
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
        Ok(Self {
            chain_id: t.chain_id,
            profile,
            nonce_keys: t.nonce_keys,
            nonce_seq: t.nonce_seq,
            sender: t.sender,
            frames,
            max_fee: t.fees.max_fee,
            max_priority_fee: t.fees.max_priority_fee,
            blob_hashes: t.blob_hashes,
        })
    }

    /// The consensus encoding: `0x06 || rlp(tx)`, with the proofs intact.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![6u8];
        write_payload(self, false, &mut out);
        out
    }

    /// Bytes hashed by [`Self::signature_hash`], including the type byte.
    pub fn signing_preimage(&self) -> Vec<u8> {
        let mut out = vec![6u8];
        write_payload(self, true, &mut out);
        out
    }

    /// The 40-byte signing digest `SHAKE256(signing_preimage, 40)`: each proof is elided to its
    /// length. The 160-bit leanSPHINCS set signs all 40 bytes.
    pub fn signature_hash_40(&self) -> [u8; 40] {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let mut x = sha3::Shake256::default();
        x.update(&self.signing_preimage());
        let mut out = [0u8; 40];
        x.finalize_xof().read(&mut out);
        out
    }

    /// Canonical signature hash. On [`Profile::Hegota0Lean160`] it is the first 32 bytes of
    /// [`Self::signature_hash_40`]; [`Profile::Hegota0`] keeps `keccak256(signing_preimage)`, so
    /// blocks and fixture vectors of that profile keep their hashes.
    pub fn signature_hash(&self) -> B256 {
        match self.profile {
            Profile::Hegota0Lean160 => B256::from_slice(&self.signature_hash_40()[..32]),
            Profile::Hegota0 => keccak256(self.signing_preimage()),
        }
    }

    /// Keccak of each proof frame's proof, in frame order (`compute_tx_hash`'s digests).
    pub fn proof_digests(&self) -> Vec<B256> {
        self.frames
            .iter()
            .filter(|f| f.mode == Mode::Proof)
            .map(|f| keccak256(f.data.get(64..).unwrap_or(&[])))
            .collect()
    }

    /// `witness_hash`: keccak of the concatenated proof digests. Empty when there is no proof frame.
    pub fn witness_hash(&self) -> B256 {
        let mut raw = Vec::new();
        for d in self.proof_digests() {
            raw.extend_from_slice(d.as_slice());
        }
        keccak256(raw)
    }

    /// Identifying hash: `keccak(0x06 || rlp([sig_hash, witness_hash]))`.
    pub fn identifying_hash(&self) -> B256 {
        let mut payload = Vec::new();
        self.signature_hash().encode(&mut payload);
        self.witness_hash().encode(&mut payload);
        let mut out = vec![6u8];
        rlp_list(&mut out, &payload);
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

    /// The most gas the transaction can use: the intrinsic cost plus every frame's limits, or the
    /// calldata floor plus the state limits when that is higher. [`validate`] gives the same value, but
    /// this one reads no signature, so a mined transaction's receipt can use it.
    pub fn max_gas(&self) -> u64 {
        let i = intrinsic(self);
        let (total, state) = self.frames.iter().fold((0u64, 0u64), |(t, s), f| {
            (
                t.saturating_add(f.execution_gas)
                    .saturating_add(f.state_gas),
                s.saturating_add(f.state_gas),
            )
        });
        i.execution
            .saturating_add(total)
            .max(i.calldata_floor.saturating_add(state))
    }

    /// `calculate_frame_transaction_fees` for `max_gas` (`Checked::max_gas`) at a block's base fee and
    /// blob base fee: what the payer is charged up front, and the per-gas price (`GASPRICE`, the
    /// receipt's `effectiveGasPrice`).
    pub fn fees(&self, max_gas: u64, basefee: U256, blob_price: U256) -> Result<Fees, FrameError> {
        let blob_fee = U256::from(self.blob_gas()) * blob_price;
        let max_gas = U256::from(max_gas.max(1));
        let required = max_gas * basefee + blob_fee;
        let max_fee = self.max_fee();
        if max_fee < required {
            return Err(FrameError::MaxFee);
        }
        let tip_total = self
            .max_priority_fee()
            .saturating_mul(max_gas)
            .min(max_fee - required);
        Ok(Fees {
            max_cost: required + tip_total,
            price: basefee + tip_total / max_gas,
        })
    }

    /// Blob gas of the transaction (`GAS_PER_BLOB` each).
    pub fn blob_gas(&self) -> u64 {
        n(self.blob_hashes.len()).saturating_mul(1 << 17)
    }
}

fn rlp_list(out: &mut Vec<u8>, payload: &[u8]) {
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(out);
    out.extend_from_slice(payload);
}

/// One frame as the RLP list `[mode, flags, to, [execution, state], value, data]`.
fn write_frame(f: &Frame, elide: bool, out: &mut Vec<u8>) {
    let mut one = Vec::new();
    f.mode.byte().encode(&mut one);
    f.flags.encode(&mut one);
    match f.to {
        Some(a) => a.encode(&mut one),
        None => Bytes::new().encode(&mut one),
    }
    let mut limits = Vec::new();
    f.execution_gas.encode(&mut limits);
    f.state_gas.encode(&mut limits);
    rlp_list(&mut one, &limits);
    f.value.encode(&mut one);
    if elide && f.mode == Mode::Proof {
        write_elided_claim(&mut one, f);
    } else {
        f.data.encode(&mut one);
    }
    rlp_list(out, &one);
}

/// The payload. `elide` replaces each proof with its length and, when [`PROOF_COMMIT`] is set,
/// its keccak digest.
fn write_payload(tx: &FrameTx, elide: bool, out: &mut Vec<u8>) {
    let mut body = Vec::new();
    tx.chain_id.encode(&mut body);
    tx.nonce_keys.encode(&mut body);
    tx.nonce_seq.encode(&mut body);
    tx.sender.encode(&mut body);
    let mut frames = Vec::new();
    for f in &tx.frames {
        write_frame(f, elide, &mut frames);
    }
    rlp_list(&mut body, &frames);
    let mut fees = Vec::new();
    tx.max_fee.encode(&mut fees);
    tx.max_priority_fee.encode(&mut fees);
    rlp_list(&mut body, &fees);
    tx.blob_hashes.encode(&mut body);
    rlp_list(out, &body);
}

fn write_elided_claim(out: &mut Vec<u8>, f: &Frame) {
    let data = f.data.as_ref();
    let (claim, proof): (&[u8], &[u8]) = match data.get(..64) {
        Some(claim) => (claim, &data[64..]),
        None => (data, &[]),
    };
    let mut body = Vec::new();
    claim.encode(&mut body);
    let len = u64::try_from(proof.len()).unwrap_or(u64::MAX);
    len.encode(&mut body);
    if f.flags & PROOF_COMMIT != 0 {
        keccak256(proof).encode(&mut body);
    }
    rlp_list(out, &body);
}

/// Static rules of a `PROOF` frame (EIP-8141 constraints). Other modes are unchanged.
fn check_proof_frame(tx: &FrameTx, i: usize, f: &Frame) -> Result<(), FrameError> {
    if f.mode != Mode::Proof {
        return Ok(());
    }
    if i > 0 && tx.frames[i - 1].mode != Mode::Proof {
        return Err(FrameError::Format("proof frame does not lead"));
    }
    // hegota-devnet-0: a proof frame sets no flag at all
    if f.flags != 0 {
        return Err(FrameError::Format("proof frame flags"));
    }
    if f.state_gas != 0 {
        return Err(FrameError::Format("proof frame state gas"));
    }
    if !f.value.is_zero() {
        return Err(FrameError::Format("proof frame value"));
    }
    let data = f.data.as_ref();
    let Some((key, msg)) = data.get(..32).zip(data.get(32..64)) else {
        return Err(FrameError::Format("proof frame key"));
    };
    if key.iter().all(|b| *b == 0) {
        return Err(FrameError::Format("proof frame key"));
    }
    if f.flags & PROOF_COMMIT != 0 && msg.iter().all(|b| *b == 0) {
        return Err(FrameError::Format("committed proof needs a message"));
    }
    Ok(())
}

/// `count_tokens_in_data`.
/// EIP-8141 `frame_data_tokens` of a proof frame: the claim as usual, the proof as if all of it
/// were non-zero, since only its length is committed by the signature hash.
fn proof_tokens(d: &[u8]) -> u64 {
    let claim = d.len().min(64);
    tokens(&d[..claim]) + n(d.len() - claim) * 4
}

fn tokens(d: &[u8]) -> u64 {
    let zeros = n(d.iter().filter(|b| **b == 0).count());
    zeros + (n(d.len()) - zeros) * 4
}

/// [`FrameTx::fees`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fees {
    /// Charged to the payer before the frames run.
    pub max_cost: U256,
    /// `GASPRICE` inside the frames.
    pub price: U256,
}

/// `IntrinsicGasCost` of a frame transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Intrinsic {
    pub execution: u64,
    pub calldata_floor: u64,
}

/// `calculate_frame_transaction_intrinsic_cost` of hegota-devnet-0: the base, the per-frame cost,
/// the weighted tokens of each frame's data (a proof as if all non-zero), and the value cost. The
/// floor prices every byte of every frame as encoded at [`gas::TX_FRAME_FLOOR_PER_BYTE`].
fn intrinsic_hegota0(tx: &FrameTx) -> Intrinsic {
    let (mut toks, mut content, mut value_gas) = (0u64, 0u64, 0u64);
    for f in &tx.frames {
        toks += if f.mode == Mode::Proof {
            proof_tokens(&f.data)
        } else {
            tokens(&f.data)
        };
        let mut enc = Vec::new();
        write_frame(f, false, &mut enc);
        content += n(enc.len());
        if !f.value.is_zero() && f.to.is_some_and(|a| a != tx.sender) {
            value_gas += gas::TX_VALUE_COST;
        }
    }
    Intrinsic {
        execution: gas::TX_FRAME_INTRINSIC
            + n(tx.frames.len()) * gas::TX_PER_FRAME
            + value_gas
            + toks * gas::TOKEN_STANDARD,
        calldata_floor: gas::TX_FRAME_INTRINSIC + content * gas::TX_FRAME_FLOOR_PER_BYTE,
    }
}

/// `calculate_frame_transaction_intrinsic_cost`.
pub fn intrinsic(tx: &FrameTx) -> Intrinsic {
    intrinsic_hegota0(tx)
}

/// `FrameTransactionValidation`.
#[derive(Debug, Clone)]
pub struct Checked {
    pub intrinsic: Intrinsic,
    pub standard_gas_limit: u64,
    pub max_gas: u64,
    pub signature_hash: B256,
    pub execution_grant: u64,
    pub state_reservation: u64,
}

/// `validate_frame_transaction`.
pub fn validate(tx: &FrameTx) -> Result<Checked, FrameError> {
    // hegota-devnet-0 reserves `nonce_keys`: any key is refused
    if !tx.nonce_keys.is_empty() {
        return Err(FrameError::Format("nonce keys must be empty"));
    }
    if tx.nonce_seq == MAX_NONCE_SEQ {
        return Err(FrameError::NonceMax);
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
    let mut expiry = false;
    let (mut total, mut exec, mut state) = (0u128, 0u64, 0u64);
    let n = tx.frames.len();
    for (i, f) in tx.frames.iter().enumerate() {
        exec = exec.saturating_add(f.execution_gas);
        state = state.saturating_add(f.state_gas);
        total += u128::from(f.execution_gas) + u128::from(f.state_gas);
        if total > u128::from(u64::MAX) {
            return Err(FrameError::Format("total frame gas overflows"));
        }
        check_proof_frame(tx, i, f)?;
        if f.mode != Mode::Sender && !f.value.is_zero() {
            return Err(FrameError::Format("value outside a sender frame"));
        }
        if f.flags & APPROVE_EXECUTION != 0 && f.to.is_some_and(|a| a != tx.sender) {
            return Err(FrameError::Format("approve execution off the sender"));
        }
        if f.flags & ATOMIC_BATCH != 0 {
            if f.mode == Mode::Verify || i + 1 >= n {
                return Err(FrameError::Format("atomic batch"));
            }
            if tx.frames[i + 1].mode == Mode::Verify {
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
    let max_gas = tx.max_gas();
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
        execution_grant: exec,
        state_reservation: state,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(key: u8, msg: u8, proof: &[u8]) -> Bytes {
        let mut d = vec![0u8; 64];
        d[31] = key;
        d[63] = msg;
        d.extend_from_slice(proof);
        Bytes::from(d)
    }

    fn proof_frame(flags: u8, data: Bytes) -> Frame {
        Frame {
            mode: Mode::Proof,
            flags,
            to: Some(Address::repeat_byte(2)),
            execution_gas: 80_000,
            state_gas: 0,
            value: U256::ZERO,
            data,
        }
    }

    fn other(mode: Mode) -> Frame {
        Frame {
            mode,
            flags: 0,
            to: Some(Address::repeat_byte(3)),
            execution_gas: 50_000,
            state_gas: 0,
            value: U256::ZERO,
            data: Bytes::new(),
        }
    }

    fn tx_of(frames: Vec<Frame>) -> FrameTx {
        FrameTx {
            chain_id: 1,
            profile: Profile::Hegota0,
            nonce_keys: vec![],
            nonce_seq: 1,
            sender: Address::repeat_byte(1),
            frames,
            max_fee: Bytes::from_static(&[1]),
            max_priority_fee: Bytes::new(),
            blob_hashes: vec![],
        }
    }

    /// The signature-free `max_gas` equals the validated one, whether the frame limits or the
    /// calldata floor decide it.
    #[test]
    fn max_gas_needs_no_signature_check() {
        let mut floor_won = false;
        let mut limits_won = false;
        for (extra, data_len, exec, state) in [
            (0, 0, 100_000, 400_000),
            (3, 0, 21_000, 0),
            (2, 4_000, 1, 0),
            (5, 20_000, 0, 7),
            (63, 33, 50_000, 1_000),
        ] {
            let mut frames = vec![Frame {
                mode: Mode::Verify,
                flags: 3,
                to: None,
                execution_gas: exec,
                state_gas: state,
                value: U256::ZERO,
                data: Bytes::new(),
            }];
            frames.extend((0..extra).map(|i| Frame {
                mode: Mode::Default,
                flags: 0,
                to: Some(Address::with_last_byte(i)),
                execution_gas: exec,
                state_gas: state,
                value: U256::ZERO,
                data: Bytes::from(vec![0xab; data_len]),
            }));
            let tx = tx_of(frames);
            let c = validate(&tx).expect("valid");
            assert_eq!(tx.max_gas(), c.max_gas, "{extra} frames, {data_len} bytes");
            floor_won |= c.max_gas > c.standard_gas_limit;
            limits_won |= c.max_gas == c.standard_gas_limit;
        }
        assert!(floor_won && limits_won, "both branches are covered");
    }

    #[test]
    fn a_proof_is_priced_by_its_length_and_the_claim_by_its_bytes() {
        let price = |proof: &[u8], msg: u8| {
            intrinsic(&tx_of(vec![
                proof_frame(0, claim(1, msg, proof)),
                other(Mode::Default),
            ]))
        };
        // zero and non-zero proof bytes of one length cost the same, in both dimensions
        assert_eq!(price(&[0; 40], 2), price(&[0xff; 40], 2));
        // each proof byte costs a non-zero token (4 x 4 gas)
        assert_eq!(
            price(&[0; 41], 2).execution - price(&[0; 40], 2).execution,
            16
        );
        // the claim is priced byte by byte: a non-zero msg byte costs 3 tokens more
        assert_eq!(
            price(&[], 2).execution - price(&[], 0).execution,
            3 * gas::TOKEN_STANDARD
        );
        // a non-proof frame's data still prices zero bytes low
        let mut zero = other(Mode::Default);
        zero.data = Bytes::from_static(&[0; 40]);
        let mut full = zero.clone();
        full.data = Bytes::from_static(&[0xff; 40]);
        let p = |f: Frame| intrinsic(&tx_of(vec![f])).execution;
        assert_eq!(p(full) - p(zero), 40 * 3 * gas::TOKEN_STANDARD);
    }

    #[test]
    fn proof_frames_lead_and_obey_the_static_rules() {
        let ok = tx_of(vec![
            proof_frame(0, claim(1, 0, &[9])),
            proof_frame(0, claim(2, 3, &[4, 5])),
            other(Mode::Default),
        ]);
        validate(&ok).unwrap();
        let trailing = tx_of(vec![other(Mode::Default), proof_frame(0, claim(1, 2, &[]))]);
        assert!(validate(&trailing).is_err());
        let state = {
            let mut f = proof_frame(0, claim(1, 2, &[]));
            f.state_gas = 1;
            tx_of(vec![f])
        };
        assert!(validate(&state).is_err());
        let value = {
            let mut f = proof_frame(0, claim(1, 2, &[]));
            f.value = U256::from(1);
            tx_of(vec![f])
        };
        assert!(validate(&value).is_err());
        let flags = tx_of(vec![proof_frame(APPROVE_PAYMENT, claim(1, 2, &[]))]);
        assert!(validate(&flags).is_err());
        let zero_key = tx_of(vec![proof_frame(0, claim(0, 2, &[]))]);
        assert!(validate(&zero_key).is_err());
        let short = tx_of(vec![proof_frame(0, Bytes::from(vec![1; 63]))]);
        assert!(validate(&short).is_err());
    }

    #[test]
    fn a_proof_is_elided_to_its_length_in_the_signature_hash() {
        let a = tx_of(vec![proof_frame(0, claim(1, 2, &[9, 9]))]);
        let b = tx_of(vec![proof_frame(0, claim(1, 2, &[8, 8]))]);
        assert_eq!(a.signature_hash(), b.signature_hash());
        assert_ne!(a.identifying_hash(), b.identifying_hash());
        assert_ne!(a.witness_hash(), b.witness_hash());
    }

    /// A bogota/2 payload (eight fields, with a signature list) and a payload of the retired proof
    /// profile (six fields, one `nonce`) are decode errors: no profile reads them any more.
    #[test]
    fn the_retired_payloads_do_not_decode() {
        fn list(items: &[Vec<u8>]) -> Vec<u8> {
            let mut body = Vec::new();
            for i in items {
                body.extend_from_slice(i);
            }
            let mut out = Vec::new();
            rlp_list(&mut out, &body);
            out
        }
        let enc = |x: &dyn Encodable| {
            let mut v = Vec::new();
            x.encode(&mut v);
            v
        };
        let frame = list(&[
            enc(&2u8),
            enc(&0u8),
            enc(&Bytes::new()),
            list(&[enc(&1000u64), enc(&0u64)]),
            enc(&U256::ZERO),
            enc(&Bytes::new()),
        ]);
        let frames = list(&[frame]);
        let fees = list(&[enc(&Bytes::from_static(&[1])), enc(&Bytes::new())]);
        let blobs = list(&[]);
        let (sender, chain) = (enc(&Address::repeat_byte(1)), enc(&1u64));
        let bogota2 = list(&[
            chain.clone(),
            list(&[]),
            enc(&0u64),
            sender.clone(),
            frames.clone(),
            list(&[]),
            fees.clone(),
            blobs.clone(),
        ]);
        assert!(FrameTx::decode(&bogota2).is_err());
        let proof = list(&[chain, enc(&0u64), sender, frames, fees, blobs]);
        assert!(FrameTx::decode(&proof).is_err());
    }

    /// `tests-hegota-devnet@v0.1.0` `transaction_tests/for_bogota/bogota/eip8141_frame_transactions/
    /// transaction_hash/transaction_hash_vectors.json` `name_empty-proof`: the seven-field payload
    /// decodes under [`Profile::Hegota0`], round-trips, and has the fixture's hash and intrinsic gas.
    #[test]
    fn hegota0_payload_hash_and_intrinsic_match_the_fixture() {
        let raw = alloy_primitives::hex::decode(
            "06f8bd01c007941111111111111111111111111111111111111111f893f85f0380942222222222222222222222222222222222222222c4821f408080b84000000000000000000000000000000000000000000000000000000000000000010000000000000000000000000000000000000000000000000000000000000000cf010380c58301388080808412345678e10280943333333333333333333333333333333333333333c48275308080830080ffce880de0b6b3a7640000843b9aca00c0",
        )
        .unwrap();
        let tx = FrameTx::decode_with(&raw[1..], Profile::Hegota0).unwrap();
        assert_eq!(tx.encode(), raw);
        assert!(tx.nonce_keys.is_empty());
        assert_eq!(
            tx.identifying_hash(),
            alloy_primitives::b256!(
                "0a120eec750116dcba2c8c001d20ea388199c761339319ae48f17847923ed974"
            )
        );
        validate(&tx).unwrap();
        assert_eq!(intrinsic(&tx).execution, 0x35e1);
        // `nonce_keys` is reserved: any key is refused, and a PROOF flag bit never decodes
        let mut keyed = tx.clone();
        keyed.nonce_keys = vec![U256::from(1)];
        assert!(validate(&keyed).is_err());
        let mut flagged = tx.clone();
        flagged.frames[0].flags = PROOF_COMMIT;
        assert!(FrameTx::decode_with(&flagged.encode()[1..], Profile::Hegota0).is_err());
        flagged.frames[0].flags = ATOMIC_BATCH;
        assert!(validate(&flagged).is_err(), "a proof frame sets no flag");
        // no ASSERT frame: mode 4 is no mode
        assert!(mode_from_byte(4).is_err());
        assert_eq!(mode_from_byte(3).unwrap(), Mode::Proof);
    }
    /// The 40-byte digest is SHAKE256(signing_preimage, 40), and it elides proofs to their
    /// length like the signature hash.
    #[test]
    fn lean160_signature_hash_is_the_first_32_bytes_of_shake256_40() {
        use sha3::digest::{ExtendableOutput, Update, XofReader};
        let mut t = tx_of(vec![proof_frame(0, claim(1, 2, &[9, 9]))]);
        let mut x = sha3::Shake256::default();
        x.update(&t.signing_preimage());
        let mut want = [0u8; 40];
        x.finalize_xof().read(&mut want);
        assert_eq!(t.signature_hash_40(), want);
        t.profile = Profile::Hegota0Lean160;
        assert_eq!(t.signature_hash(), B256::from_slice(&want[..32]));
        assert_ne!(t.signature_hash(), keccak256(t.signing_preimage()));
        let mut u = tx_of(vec![proof_frame(0, claim(1, 2, &[8, 8]))]);
        u.profile = Profile::Hegota0Lean160;
        assert_eq!(t.signature_hash_40(), u.signature_hash_40());
    }
}
