//! Lab model of RLPx handshake v5 as written in BSC's draft BEP-708 (bnb-chain/BEPs#708,
//! head `d8e69623`, 14 Aug 2026): a hybrid `X25519MLKEM768` share in the EIP-8 tail of auth and
//! ack, and an HKDF-SHA256 key schedule over `Z_pq || Z_x || Z_c` bound to `keccak256(auth || ack)`.
//! Research only, never linked by a shipping crate (`tests/no_ship.rs`); `xone-net` keeps
//! `pq_hybrid_enabled() == false`. The ECIES envelope and the frame layer are reth-ecies and are
//! not modelled: the transcript takes the on-wire auth and ack bytes as the transport sees them.
//!
//! Where BEP-708 contradicts itself, the lab takes the stricter reading (`docs/pq/hybrid-kem.md`
//! section 6): a v5 auth whose share has the wrong length aborts (sections 5 and 8), it is not
//! answered with a v4 ack (section 6.2).

use alloy_primitives::keccak256;
use alloy_rlp::{Buf, BufMut, Decodable, Encodable, Header};
use curve25519_dalek::montgomery::MontgomeryPoint;
use fips203::ml_kem_768::{self, CipherText, DecapsKey, EncapsKey};
use fips203::traits::{Decaps, Encaps, KeyGen, SerDes};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroize;

/// `kem-group` for `X25519MLKEM768`, the IANA TLS `NamedGroup` codepoint (BEP-708 section 2).
pub const X25519MLKEM768: u16 = 0x11EC;
/// Reserved groups; the lab, like BEP-708, treats them as not offered.
pub const RESERVED_GROUPS: [u16; 2] = [0x11EB, 0x11ED];
pub const EK_LEN: usize = ml_kem_768::EK_LEN; // 1184
pub const CT_LEN: usize = ml_kem_768::CT_LEN; // 1088
/// `mlkem768-ek || x25519-pub`, ML-KEM first as in RFC 10024.
pub const INIT_SHARE_LEN: usize = EK_LEN + 32;
/// `mlkem768-ct || x25519-pub`.
pub const RESP_SHARE_LEN: usize = CT_LEN + 32;
/// HKDF-Expand info prefix, 12 ASCII bytes, no NUL (BEP-708 section 4.3).
pub const INFO_LABEL: &[u8; 12] = b"rlpx-v5 keys";
pub const VSN_V4: u64 = 4;
pub const VSN_V5: u64 = 5;
/// ENR key that advertises v5 support (BEP-708 section 6.3 (a)).
pub const ENR_KEY: &str = "pqkex";
/// Disconnect reason on a detected downgrade from stage 2 (BEP-708 section 6.3).
pub const DISCONNECT_PQ_DOWNGRADE: u8 = 0x10;
/// Floor and soft ceiling for one handshake message (BEP-708 section 3.3 and "Denial of service").
pub const MIN_MSG_LIMIT: usize = 8192;
pub const MAX_MSG_SOFT: usize = 16384;

/// Why a handshake stops. None of these may lead to a v4 retry (section 6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abort {
    /// RLP body does not decode.
    Malformed,
    /// v5 share present with a length other than the group's.
    ShareLength,
    /// `ek` fails the FIPS 203 section 7.2 modulus check.
    BadEncapsKey,
    /// X25519 gave the all-zero output (small-order peer key).
    X25519Zero,
    /// ack names a different `kem-group` than the auth.
    GroupMismatch,
    /// `--rlpx.pq=strict` and the handshake would end as v4.
    StrictNeedsV5,
}

// ------------------------------------------------------------------ key schedule (section 4)

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// RFC 5869 HKDF-Extract with HMAC-SHA256.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac(salt, &[ikm])
}

/// RFC 5869 HKDF-Expand with HMAC-SHA256; `out.len() <= 255 * 32`.
pub fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    assert!(out.len() <= 255 * 32, "RFC 5869 section 2.3 length bound");
    let mut t: Vec<u8> = Vec::new();
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        let block = hmac(prk, &[&t, info, &[i as u8 + 1]]);
        chunk.copy_from_slice(&block[..chunk.len()]);
        t = block.to_vec();
    }
    t.zeroize();
}

/// `keccak256(auth || ack)` over the complete on-wire messages, size prefixes and ECIES envelopes
/// included (section 4.2). Every v5 field (versions, group, both shares, nonces) is inside.
pub fn transcript(auth_wire: &[u8], ack_wire: &[u8]) -> [u8; 32] {
    let mut b = Vec::with_capacity(auth_wire.len() + ack_wire.len());
    b.extend_from_slice(auth_wire);
    b.extend_from_slice(ack_wire);
    keccak256(&b).0
}

/// Session secrets that replace the v4 Keccak chain; frame AES-CTR and MAC init are unchanged.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Secrets {
    pub shared: [u8; 32],
    pub aes: [u8; 32],
    pub mac: [u8; 32],
}

/// Section 4.3: `ikm = Z_pq || Z_x || Z_c`, `salt = keccak256(n_i || n_r)`,
/// `okm = HKDF-Expand(HKDF-Extract(salt, ikm), "rlpx-v5 keys" || transcript, 96)`.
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
    let mut prk = hkdf_extract(&salt, &ikm);
    let mut info = [0u8; 44];
    info[..12].copy_from_slice(INFO_LABEL);
    info[12..].copy_from_slice(transcript);
    let mut okm = [0u8; 96];
    hkdf_expand(&prk, &info, &mut okm);
    let s = Secrets {
        shared: okm[..32].try_into().unwrap(),
        aes: okm[32..64].try_into().unwrap(),
        mac: okm[64..].try_into().unwrap(),
    };
    ikm.zeroize();
    prk.zeroize();
    okm.zeroize();
    s
}

// ------------------------------------------------------------------ X25519MLKEM768 shares

/// RFC 7748 X25519 with the all-zero check that RFC 10024 requires.
pub fn x25519(sk: [u8; 32], pk: [u8; 32]) -> Result<[u8; 32], Abort> {
    let out = MontgomeryPoint(pk).mul_clamped(sk).to_bytes();
    if out == [0; 32] {
        return Err(Abort::X25519Zero);
    }
    Ok(out)
}

fn random32() -> [u8; 32] {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("OS RNG");
    b
}

pub fn x25519_public(sk: [u8; 32]) -> [u8; 32] {
    MontgomeryPoint::mul_base_clamped(sk).to_bytes()
}

/// Initiator's per-attempt PQ state. Fresh for every attempt, never cached (section 3.1).
pub struct InitiatorKem {
    dk: DecapsKey,
    ek: [u8; EK_LEN],
    x_sk: [u8; 32],
}

impl Drop for InitiatorKem {
    fn drop(&mut self) {
        self.x_sk.zeroize();
    }
}

impl InitiatorKem {
    /// Random keys from the OS RNG.
    pub fn generate() -> Self {
        let (ek, dk) = ml_kem_768::KG::try_keygen().expect("rng");
        InitiatorKem {
            ek: ek.into_bytes(),
            dk,
            x_sk: random32(),
        }
    }

    /// Deterministic keys for vectors: ML-KEM seed `d || z` (FIPS 203 section 7.1) and an X25519
    /// private key.
    pub fn from_seed(d: [u8; 32], z: [u8; 32], x_sk: [u8; 32]) -> Self {
        let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
        InitiatorKem {
            ek: ek.into_bytes(),
            dk,
            x_sk,
        }
    }

    /// `kem-init-share = ek || x25519-pub`, 1216 bytes.
    pub fn share(&self) -> Vec<u8> {
        let mut s = Vec::with_capacity(INIT_SHARE_LEN);
        s.extend_from_slice(&self.ek);
        s.extend_from_slice(&x25519_public(self.x_sk));
        s
    }

    /// `(Z_pq, Z_x)` from the recipient's share. FIPS 203 decaps does not fail on a bad
    /// ciphertext (implicit rejection); a tampered `ct` shows up as a frame MAC failure.
    pub fn finish(&self, resp_share: &[u8]) -> Result<([u8; 32], [u8; 32]), Abort> {
        if resp_share.len() != RESP_SHARE_LEN {
            return Err(Abort::ShareLength);
        }
        let ct: [u8; CT_LEN] = resp_share[..CT_LEN].try_into().unwrap();
        let ct = CipherText::try_from_bytes(ct).map_err(|_| Abort::ShareLength)?;
        let z_pq = self.dk.try_decaps(&ct).expect("validated dk").into_bytes();
        let z_x = x25519(self.x_sk, resp_share[CT_LEN..].try_into().unwrap())?;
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

/// Recipient: checks the share (length first, then the FIPS 203 modulus check on `ek`), then
/// encapsulates and does X25519. `m` and `x_sk` are the
/// encapsulation randomness and the X25519 key; `None` draws them from the OS RNG.
pub fn respond(init_share: &[u8], seeds: Option<([u8; 32], [u8; 32])>) -> Result<Response, Abort> {
    if init_share.len() != INIT_SHARE_LEN {
        return Err(Abort::ShareLength);
    }
    let ek: [u8; EK_LEN] = init_share[..EK_LEN].try_into().unwrap();
    let ek = EncapsKey::try_from_bytes(ek).map_err(|_| Abort::BadEncapsKey)?;
    let (z_pq, ct, mut x_sk) = match seeds {
        Some((m, x_sk)) => {
            let (k, ct) = ek.encaps_from_seed(&m);
            (k, ct, x_sk)
        }
        None => {
            let (k, ct) = ek.try_encaps().expect("rng");
            (k, ct, random32())
        }
    };
    let z_x = x25519(x_sk, init_share[EK_LEN..].try_into().unwrap())?;
    let mut share = Vec::with_capacity(RESP_SHARE_LEN);
    share.extend_from_slice(&ct.into_bytes());
    share.extend_from_slice(&x25519_public(x_sk));
    x_sk.zeroize();
    Ok(Response {
        share,
        z_pq: z_pq.into_bytes(),
        z_x,
    })
}

// ------------------------------------------------------------------ auth/ack bodies (section 3)

/// `kem-group` and its share, the two EIP-8 tail fields v5 adds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kem {
    pub group: u16,
    pub share: Vec<u8>,
}

/// Plain auth body before ECIES: `[sig, initiator-pubk, initiator-nonce, auth-vsn, kem-group,
/// kem-init-share, ...]`. The first four are v4's, unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthBody {
    pub sig: [u8; 65],
    pub initiator_pubk: [u8; 64],
    pub nonce: [u8; 32],
    pub vsn: u64,
    pub kem: Option<Kem>,
}

/// Plain ack body: `[recipient-ephemeral-pubk, recipient-nonce, ack-vsn, kem-group,
/// kem-resp-share, ...]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AckBody {
    pub ephemeral_pubk: [u8; 64],
    pub nonce: [u8; 32],
    pub vsn: u64,
    pub kem: Option<Kem>,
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

/// Trailing elements of a list payload after the fixed ones, as `(group, share)` when the first two
/// are an integer and a byte string. Anything after them is ignored (EIP-8).
fn decode_tail(p: &mut &[u8]) -> Result<Option<Kem>, Abort> {
    if p.is_empty() {
        return Ok(None);
    }
    let group = u64::decode(p).map_err(|_| Abort::Malformed)?;
    if p.is_empty() {
        return Ok(None); // a group without a share: nothing offered
    }
    let share = alloy_rlp::Bytes::decode(p).map_err(|_| Abort::Malformed)?;
    Ok(u16::try_from(group).ok().map(|group| Kem {
        group,
        share: share.to_vec(),
    }))
}

fn list_payload<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], Abort> {
    let h = Header::decode(buf).map_err(|_| Abort::Malformed)?;
    if !h.list || buf.len() < h.payload_length {
        return Err(Abort::Malformed);
    }
    let p = &buf[..h.payload_length];
    buf.advance(h.payload_length);
    Ok(p)
}

fn fixed<const N: usize>(p: &mut &[u8]) -> Result<[u8; N], Abort> {
    let b = alloy_rlp::Bytes::decode(p).map_err(|_| Abort::Malformed)?;
    b.as_ref().try_into().map_err(|_| Abort::Malformed)
}

impl AuthBody {
    pub fn encode(&self) -> Vec<u8> {
        let (sig, pk, n) = (&self.sig[..], &self.initiator_pubk[..], &self.nonce[..]);
        match &self.kem {
            None => encode_list(&[&sig, &pk, &n, &self.vsn]),
            Some(k) => encode_list(&[&sig, &pk, &n, &self.vsn, &k.group, &&k.share[..]]),
        }
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, Abort> {
        let mut p = list_payload(&mut buf)?;
        Ok(AuthBody {
            sig: fixed(&mut p)?,
            initiator_pubk: fixed(&mut p)?,
            nonce: fixed(&mut p)?,
            vsn: u64::decode(&mut p).map_err(|_| Abort::Malformed)?,
            kem: decode_tail(&mut p)?,
        })
    }
}

impl AckBody {
    pub fn encode(&self) -> Vec<u8> {
        let (pk, n) = (&self.ephemeral_pubk[..], &self.nonce[..]);
        match &self.kem {
            None => encode_list(&[&pk, &n, &self.vsn]),
            Some(k) => encode_list(&[&pk, &n, &self.vsn, &k.group, &&k.share[..]]),
        }
    }

    pub fn decode(mut buf: &[u8]) -> Result<Self, Abort> {
        let mut p = list_payload(&mut buf)?;
        Ok(AckBody {
            ephemeral_pubk: fixed(&mut p)?,
            nonce: fixed(&mut p)?,
            vsn: u64::decode(&mut p).map_err(|_| Abort::Malformed)?,
            kem: decode_tail(&mut p)?,
        })
    }
}

/// `auth-size || body`: the 2-byte big-endian prefix of the real wire format around a body. The
/// lab leaves out the ECIES envelope, so vectors built with this are lab vectors, not wire bytes.
pub fn sized(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2);
    out.put_u16(body.len() as u16);
    out.extend_from_slice(body);
    out
}

// ------------------------------------------------------------------ negotiation (sections 6, 7)

/// `--rlpx.pq=<mode>` (section 7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Off,
    Compat,
    On,
    Strict,
}

/// Rollout stage (section 9); it only changes what a downgrade event does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Zero,
    One,
    Two,
    Three,
}

/// What the recipient answers to an auth (section 6.2, with the stricter share-length reading).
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

/// Initiator's view of the ack: `Ok(true)` = v5 session, `Ok(false)` = v4 session (`pq = false`).
/// Fallback happens only on a valid in-band v4 ack, never on a transport failure.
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
/// `pqkex >= 1`, or both Hellos say `pq-capable`.
pub fn downgrade_event(
    session_pq: bool,
    enr_pqkex: Option<u64>,
    hello_both_pq_capable: bool,
) -> bool {
    !session_pq && (enr_pqkex.is_some_and(|v| v >= 1) || hello_both_pq_capable)
}

/// What a downgrade event does at a stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnDowngrade {
    WarnAndKeep,
    Disconnect(u8),
}

pub fn on_downgrade(stage: Stage) -> OnDowngrade {
    match stage {
        Stage::Zero | Stage::One => OnDowngrade::WarnAndKeep,
        Stage::Two | Stage::Three => OnDowngrade::Disconnect(DISCONNECT_PQ_DOWNGRADE),
    }
}
