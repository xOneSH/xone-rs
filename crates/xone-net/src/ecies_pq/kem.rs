//! BEP-708 RLPx v5 (draft head `d8e69623`): the `X25519MLKEM768` share in the EIP-8 tail of auth and
//! ack, the HKDF-SHA256 key schedule, and the negotiation rules. Ported from the lab model
//! (`labs/pq/src/rlpx_v5.rs`) with ML-KEM-768, X25519 and HKDF from aws-lc-rs 1.19.0, which rustls
//! already links. Experimental and devnet-only (`docs/pq/hybrid-kem.md`).
//!
//! Where BEP-708 contradicts itself the stricter reading is taken: a v5 auth whose share has the
//! wrong length aborts (sections 5 and 8), it is not answered with a v4 ack (section 6.2); an
//! all-zero X25519 output aborts (RFC 10024).

use alloy_primitives::keccak256;
use alloy_rlp::{Buf, Decodable, Encodable, Header};
use aws_lc_rs::{agreement, hkdf, kem};
use zeroize::Zeroize;

pub use crate::rlpx::PqMode as Mode;

/// `kem-group` for `X25519MLKEM768`, the IANA TLS `NamedGroup` codepoint (BEP-708 section 2).
pub const X25519MLKEM768: u16 = 0x11EC;
pub const EK_LEN: usize = 1184;
pub const CT_LEN: usize = 1088;
/// `mlkem768-ek || x25519-pub`, ML-KEM first as in RFC 10024.
pub const INIT_SHARE_LEN: usize = EK_LEN + 32;
/// `mlkem768-ct || x25519-pub`.
pub const RESP_SHARE_LEN: usize = CT_LEN + 32;
/// HKDF-Expand info prefix, 12 ASCII bytes, no NUL (BEP-708 section 4.3).
pub const INFO_LABEL: &[u8; 12] = b"rlpx-v5 keys";
pub const VSN_V5: u64 = 5;
/// ENR key that advertises v5 support (BEP-708 section 6.3 (a)).
pub const ENR_KEY: &str = "pqkex";

/// Why a handshake stops. None of these may lead to a v4 retry (section 6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Abort {
    #[error("rlpx-pq: handshake body does not decode")]
    Malformed,
    #[error("rlpx-pq: v5 share has the wrong length")]
    ShareLength,
    #[error("rlpx-pq: encapsulation key rejected")]
    BadEncapsKey,
    #[error("rlpx-pq: X25519 output is all zero")]
    X25519Zero,
    #[error("rlpx-pq: ack names a different kem-group")]
    GroupMismatch,
    #[error("rlpx-pq: --rlpx.pq strict and the handshake would end as v4")]
    StrictNeedsV5,
}

// ---------------------------------------------------------------- key schedule (section 4)

/// Session secrets that replace the v4 Keccak chain; frame AES-CTR and MAC init are unchanged.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Secrets {
    pub aes: [u8; 32],
    pub mac: [u8; 32],
}

struct Len(usize);
impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// `keccak256(auth || ack)` over the complete on-wire messages, size prefixes and ECIES envelopes
/// included (section 4.2).
pub fn transcript(auth_wire: &[u8], ack_wire: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(auth_wire.len() + ack_wire.len());
    b.extend_from_slice(auth_wire);
    b.extend_from_slice(ack_wire);
    keccak256(&b).0
}

/// Section 4.3: `ikm = Z_pq || Z_x || Z_c`, `salt = keccak256(n_i || n_r)`,
/// `okm = HKDF-Expand(HKDF-Extract(salt, ikm), "rlpx-v5 keys" || transcript, 96)`; the first 32
/// bytes (`shared-secret`) are unused by the frame layer, which derives from `aes` and `mac`.
pub fn derive(
    z_pq: &[u8; 32],
    z_x: &[u8; 32],
    z_c: &[u8; 32],
    initiator_nonce: &[u8; 32],
    recipient_nonce: &[u8; 32],
    transcript: &[u8; 32],
) -> Secrets {
    let mut ikm = [0u8; 96];
    ikm[..32].copy_from_slice(z_pq);
    ikm[32..64].copy_from_slice(z_x);
    ikm[64..].copy_from_slice(z_c);
    let mut n = [0u8; 64];
    n[..32].copy_from_slice(initiator_nonce);
    n[32..].copy_from_slice(recipient_nonce);
    let salt = keccak256(n).0;
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &salt).extract(&ikm);
    let mut okm = [0u8; 96];
    prk.expand(&[INFO_LABEL, transcript], Len(96))
        .and_then(|o| o.fill(&mut okm))
        .expect("96 bytes is within the HKDF-SHA256 bound");
    let s = Secrets {
        aes: okm[32..64].try_into().unwrap(),
        mac: okm[64..].try_into().unwrap(),
    };
    ikm.zeroize();
    okm.zeroize();
    s
}

// ------------------------------------------------------------ X25519MLKEM768 shares

/// X25519 with the all-zero check that RFC 10024 requires.
fn x25519(sk: &agreement::PrivateKey, pk: &[u8]) -> Result<[u8; 32], Abort> {
    let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, pk);
    let out = agreement::agree(sk, peer, Abort::X25519Zero, |k| {
        <[u8; 32]>::try_from(k).map_err(|_| Abort::X25519Zero)
    })?;
    if out == [0; 32] {
        return Err(Abort::X25519Zero);
    }
    Ok(out)
}

fn x25519_pair() -> (agreement::PrivateKey, Vec<u8>) {
    let sk = agreement::PrivateKey::generate(&agreement::X25519).expect("OS RNG");
    let pk = sk.compute_public_key().expect("x25519 public key");
    (sk, pk.as_ref().to_vec())
}

/// Initiator's per-attempt PQ state. Fresh for every attempt, never cached (section 3.1).
pub struct InitiatorKem {
    dk: kem::DecapsulationKey,
    ek: Vec<u8>,
    x_sk: agreement::PrivateKey,
    x_pk: Vec<u8>,
}

impl std::fmt::Debug for InitiatorKem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("InitiatorKem(..)")
    }
}

impl InitiatorKem {
    pub fn generate() -> Self {
        let dk = kem::DecapsulationKey::generate(&kem::ML_KEM_768).expect("OS RNG");
        let ek = dk
            .encapsulation_key()
            .and_then(|e| e.key_bytes().map(|b| b.as_ref().to_vec()))
            .expect("ml-kem-768 encapsulation key");
        let (x_sk, x_pk) = x25519_pair();
        InitiatorKem { dk, ek, x_sk, x_pk }
    }

    /// `kem-init-share = ek || x25519-pub`, 1216 bytes.
    pub fn share(&self) -> Vec<u8> {
        [&self.ek[..], &self.x_pk[..]].concat()
    }

    /// `(Z_pq, Z_x)` from the recipient's share. A tampered `ct` shows up as a frame MAC failure
    /// (ML-KEM implicit rejection).
    pub fn finish(&self, resp_share: &[u8]) -> Result<([u8; 32], [u8; 32]), Abort> {
        if resp_share.len() != RESP_SHARE_LEN {
            return Err(Abort::ShareLength);
        }
        let ss = self
            .dk
            .decapsulate(kem::Ciphertext::from(&resp_share[..CT_LEN]))
            .map_err(|_| Abort::ShareLength)?;
        let z_pq = <[u8; 32]>::try_from(ss.as_ref()).map_err(|_| Abort::ShareLength)?;
        let z_x = x25519(&self.x_sk, &resp_share[CT_LEN..])?;
        Ok((z_pq, z_x))
    }
}

/// What the recipient sends back and keeps.
pub struct Response {
    /// `kem-resp-share = ct || x25519-pub`.
    pub share: Vec<u8>,
    pub z_pq: [u8; 32],
    pub z_x: [u8; 32],
}

/// Recipient: length first, then the encapsulation-key check, then encapsulate and X25519.
pub fn respond(init_share: &[u8]) -> Result<Response, Abort> {
    if init_share.len() != INIT_SHARE_LEN {
        return Err(Abort::ShareLength);
    }
    let ek = kem::EncapsulationKey::new(&kem::ML_KEM_768, &init_share[..EK_LEN])
        .map_err(|_| Abort::BadEncapsKey)?;
    let (ct, ss) = ek.encapsulate().map_err(|_| Abort::BadEncapsKey)?;
    let z_pq = <[u8; 32]>::try_from(ss.as_ref()).map_err(|_| Abort::BadEncapsKey)?;
    let (x_sk, x_pk) = x25519_pair();
    let z_x = x25519(&x_sk, &init_share[EK_LEN..])?;
    Ok(Response {
        share: [ct.as_ref(), &x_pk[..]].concat(),
        z_pq,
        z_x,
    })
}

// --------------------------------------------------------- auth/ack bodies (section 3)

/// `kem-group` and its share, the two EIP-8 tail fields v5 adds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kem {
    pub group: u16,
    pub share: Vec<u8>,
}

/// Plain auth body before ECIES: `[sig, initiator-pubk, initiator-nonce, auth-vsn, kem-group,
/// kem-init-share, ...]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthBody {
    pub vsn: u64,
    pub kem: Option<Kem>,
}

/// Plain ack body: `[recipient-ephemeral-pubk, recipient-nonce, ack-vsn, kem-group,
/// kem-resp-share, ...]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AckBody {
    pub vsn: u64,
    pub kem: Option<Kem>,
}

/// The v5 auth body: the v4 fields, `auth-vsn = 5`, then the group and the share.
pub fn encode_auth(sig: &[u8; 65], pubk: &[u8; 64], nonce: &[u8; 32], k: &Kem) -> Vec<u8> {
    encode_list(&[
        &&sig[..],
        &&pubk[..],
        &&nonce[..],
        &VSN_V5,
        &k.group,
        &&k.share[..],
    ])
}

/// The v5 ack body.
pub fn encode_ack(pubk: &[u8; 64], nonce: &[u8; 32], k: &Kem) -> Vec<u8> {
    encode_list(&[&&pubk[..], &&nonce[..], &VSN_V5, &k.group, &&k.share[..]])
}

fn encode_list(items: &[&dyn Encodable]) -> Vec<u8> {
    let payload_length = items.iter().map(|i| i.length()).sum();
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length,
    }
    .encode(&mut out);
    for i in items {
        i.encode(&mut out);
    }
    out
}

/// Skip `n` RLP items, then read `vsn` and the optional `(group, share)` tail. A missing `vsn`
/// reads as 4 (reth-ecies ignores it). Anything after the tail is ignored (EIP-8).
fn decode_after(buf: &[u8], skip: usize) -> Result<(u64, Option<Kem>), Abort> {
    let mut buf = buf;
    let h = Header::decode(&mut buf).map_err(|_| Abort::Malformed)?;
    if !h.list || buf.len() < h.payload_length {
        return Err(Abort::Malformed);
    }
    let p = &mut &buf[..h.payload_length];
    for _ in 0..skip {
        let h = Header::decode(p).map_err(|_| Abort::Malformed)?;
        if p.len() < h.payload_length {
            return Err(Abort::Malformed);
        }
        p.advance(h.payload_length);
    }
    if p.is_empty() {
        return Ok((4, None));
    }
    let vsn = u64::decode(p).map_err(|_| Abort::Malformed)?;
    if p.is_empty() {
        return Ok((vsn, None));
    }
    let group = u64::decode(p).map_err(|_| Abort::Malformed)?;
    if p.is_empty() {
        return Ok((vsn, None)); // a group without a share: nothing offered
    }
    let share = alloy_rlp::Bytes::decode(p).map_err(|_| Abort::Malformed)?;
    Ok((
        vsn,
        u16::try_from(group).ok().map(|group| Kem {
            group,
            share: share.to_vec(),
        }),
    ))
}

impl AuthBody {
    /// Fixed fields: sig, initiator-pubk, initiator-nonce.
    pub fn decode(buf: &[u8]) -> Result<Self, Abort> {
        decode_after(buf, 3).map(|(vsn, kem)| AuthBody { vsn, kem })
    }
}

impl AckBody {
    /// Fixed fields: recipient-ephemeral-pubk, recipient-nonce.
    pub fn decode(buf: &[u8]) -> Result<Self, Abort> {
        decode_after(buf, 2).map(|(vsn, kem)| AckBody { vsn, kem })
    }
}

// ---------------------------------------------------------- negotiation (sections 6, 7)

/// What the recipient answers to an auth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    /// v5 ack with the group from the auth; v5 schedule.
    V5,
    /// v4 ack; v4 schedule verbatim; session `pq = false`.
    V4,
}

pub fn recipient_reply(mode: Mode, auth: &AuthBody) -> Result<Reply, Abort> {
    let offered = match (&auth.kem, auth.vsn >= VSN_V5, mode) {
        (_, _, Mode::Off) | (None, _, _) | (_, false, _) => None,
        (Some(k), true, _) if k.group != X25519MLKEM768 => None, // unknown group: as if none
        (Some(k), true, _) => Some(k),
    };
    match offered {
        Some(k) if k.share.len() != INIT_SHARE_LEN => Err(Abort::ShareLength),
        Some(_) => Ok(Reply::V5),
        None if mode == Mode::Strict => Err(Abort::StrictNeedsV5),
        None => Ok(Reply::V4),
    }
}

/// Initiator's view of the ack: `Ok(true)` = v5 session, `Ok(false)` = v4 session. Fallback happens
/// only on a valid in-band v4 ack, never on a transport failure.
pub fn initiator_outcome(mode: Mode, sent_v5: bool, ack: &AckBody) -> Result<bool, Abort> {
    let v5 = match (&ack.kem, ack.vsn >= VSN_V5) {
        (Some(k), true) if sent_v5 => {
            if k.group != X25519MLKEM768 {
                return Err(Abort::GroupMismatch);
            }
            if k.share.len() != RESP_SHARE_LEN {
                return Err(Abort::ShareLength);
            }
            true
        }
        _ => false,
    };
    if !v5 && mode == Mode::Strict {
        return Err(Abort::StrictNeedsV5);
    }
    Ok(v5)
}

/// Whether the first auth to a peer is v5 (section 6.1). Only `compat` may save the bytes when the
/// peer's verified ENR has no `pqkex` entry or `pqkex = 0`.
pub fn first_offer_v5(mode: Mode, enr_pqkex: Option<u64>) -> bool {
    match mode {
        Mode::Off => false,
        Mode::Compat => enr_pqkex.is_some_and(|v| v >= 1),
        Mode::On | Mode::Strict => true,
    }
}

/// Whether the retry after a failed attempt is v5. A v5 attempt that failed at the transport
/// level (reset, timeout, abort) is retried with v5, never v4 (section 6.3).
pub fn retry_offers_v5(mode: Mode, last_attempt_v5: bool, enr_pqkex: Option<u64>) -> bool {
    mode != Mode::Off && (last_attempt_v5 || first_offer_v5(mode, enr_pqkex))
}

/// Downgrade event (section 6.3): the session is v4 although the peer's signed ENR says
/// `pqkex >= 1`, or both Hellos say `pq-capable`. At stage 0 the node warns and counts it.
pub fn downgrade_event(
    session_pq: bool,
    enr_pqkex: Option<u64>,
    hello_both_pq_capable: bool,
) -> bool {
    !session_pq && (enr_pqkex.is_some_and(|v| v >= 1) || hello_both_pq_capable)
}

/// Per-handshake options. `enr_pqkex` is the `pqkex` entry of the peer's verified ENR, when known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqOpts {
    pub mode: Mode,
    pub enr_pqkex: Option<u64>,
    /// The previous attempt to this peer was v5 and failed below the handshake (section 6.3).
    pub last_attempt_v5: bool,
}

impl PqOpts {
    pub const OFF: PqOpts = PqOpts {
        mode: Mode::Off,
        enr_pqkex: None,
        last_attempt_v5: false,
    };

    pub fn new(mode: Mode) -> Self {
        PqOpts { mode, ..Self::OFF }
    }
}

/// Handshake counters for `p2p/rlpx/handshake/{pq,legacy,failed}`, `p2p/rlpx/downgrade` and the
/// refusals `p2p/rlpx/handshake/{pq_required,invalid_pq_extension}` and `p2p/rlpx/hello/failed`.
pub mod counters {
    use super::Abort;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    pub(crate) static PQ: AtomicU64 = AtomicU64::new(0);
    pub(crate) static LEGACY: AtomicU64 = AtomicU64::new(0);
    pub(crate) static DOWNGRADE: AtomicU64 = AtomicU64::new(0);
    pub(crate) static FAILED: AtomicU64 = AtomicU64::new(0);
    pub(crate) static PQ_REQUIRED: AtomicU64 = AtomicU64::new(0);
    pub(crate) static INVALID_PQ_EXTENSION: AtomicU64 = AtomicU64::new(0);
    pub(crate) static HELLO: AtomicU64 = AtomicU64::new(0);
    pub fn pq() -> u64 {
        PQ.load(Relaxed)
    }
    pub fn legacy() -> u64 {
        LEGACY.load(Relaxed)
    }
    pub fn downgrade() -> u64 {
        DOWNGRADE.load(Relaxed)
    }
    /// ECIES (auth/ack) handshakes that returned an error, whatever the cause: a timeout, a
    /// closed socket, a bad ECIES body, or one of the BEP-708 aborts counted below.
    pub fn failed() -> u64 {
        FAILED.load(Relaxed)
    }
    /// Handshakes aborted because `--rlpx.pq strict` would have ended them as v4.
    pub fn pq_required() -> u64 {
        PQ_REQUIRED.load(Relaxed)
    }
    /// Handshakes aborted on a v5 tail that does not pass: it does not decode, a share has the
    /// wrong length, the encapsulation key is rejected, the ack names another group, or the
    /// X25519 output is all zero.
    pub fn invalid_pq_extension() -> u64 {
        INVALID_PQ_EXTENSION.load(Relaxed)
    }
    /// Sessions whose ECIES handshake completed and whose p2p Hello exchange then failed.
    pub fn hello() -> u64 {
        HELLO.load(Relaxed)
    }
    /// Counts one into its counter when dropped armed: a step that returns an error or whose
    /// future is dropped (a caller's timeout) counts; [`Armed::disarm`] on success.
    pub(crate) struct Armed(Option<&'static AtomicU64>);
    impl Armed {
        pub(crate) fn failed() -> Self {
            Armed(Some(&FAILED))
        }
        pub(crate) fn hello() -> Self {
            Armed(Some(&HELLO))
        }
        pub(crate) fn disarm(mut self) {
            self.0 = None;
        }
    }
    impl Drop for Armed {
        fn drop(&mut self) {
            if let Some(c) = self.0 {
                c.fetch_add(1, Relaxed);
            }
        }
    }
    /// One BEP-708 abort: strict refusal or invalid extension.
    pub(crate) fn abort(a: Abort) {
        match a {
            Abort::StrictNeedsV5 => &PQ_REQUIRED,
            Abort::Malformed
            | Abort::ShareLength
            | Abort::BadEncapsKey
            | Abort::X25519Zero
            | Abort::GroupMismatch => &INVALID_PQ_EXTENSION,
        }
        .fetch_add(1, Relaxed);
    }
}
