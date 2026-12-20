//! Lab model of a PQ-signed peer endpoint record: what a node would send to its peers over an
//! already authenticated PQ connection so they can dial it without UDP discovery.
//!
//! Lab only. Nothing here is wired into `xone-net` or `xone-node`; no shipping crate uses it.
//! Written from the behaviour described in the tracking issue, not from another code base.
//!
//! Record: `RLP([public_key, ip, port, expires, signature])`, with `ip` as 4 or 16 raw bytes.
//! Digest: `keccak256(RLP([network_domain, ip, port, expires]))`.
//! Signature: ML-DSA (FIPS 204, pure mode) over the digest with [`CONTEXT`], deterministic
//! signing (`rnd` = 32 zero bytes). Node id: `keccak256(public_key)`.
//!
//! ML-DSA-65 and ML-DSA-44 are both lab inputs here; no parameter set is chosen.

use std::net::IpAddr;

use alloy_rlp::{Decodable, Encodable, Header};
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _, Verifier as _};
use fips204::{ml_dsa_44, ml_dsa_65};
use sha3::{Digest as _, Keccak256};

/// Context string for endpoint records. No other message in the workspace uses it
/// (`tests/pq_endpoint.rs` checks the source tree).
pub const CONTEXT: &[u8] = b"xone-pq-lab/peer-endpoint-v1";

/// Record life in seconds. Lab input taken from the issue (ten minutes).
pub const LIFE: u64 = 600;

/// Records in one message, own record included (the issue text gives both "own plus 16" and
/// "16 total"; this model uses 16 total).
pub const MAX_RECORDS: usize = 16;

/// Message size cap taken from the issue (64 KiB).
pub const MAX_MESSAGE: usize = 64 * 1024;

/// ML-DSA parameter set (both are lab inputs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Param {
    MlDsa44,
    MlDsa65,
}

impl Param {
    pub const fn pk_len(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::PK_LEN,
            Self::MlDsa65 => ml_dsa_65::PK_LEN,
        }
    }

    pub const fn sig_len(self) -> usize {
        match self {
            Self::MlDsa44 => ml_dsa_44::SIG_LEN,
            Self::MlDsa65 => ml_dsa_65::SIG_LEN,
        }
    }

    /// Deterministic lab key pair from a 32-byte seed: `(public key, secret key)`.
    pub fn keygen(self, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        match self {
            Self::MlDsa44 => {
                let (pk, sk) = ml_dsa_44::KG::keygen_from_seed(seed);
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
            Self::MlDsa65 => {
                let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
                (pk.into_bytes().to_vec(), sk.into_bytes().to_vec())
            }
        }
    }

    /// Deterministic ML-DSA signature of `msg` under `ctx`.
    pub fn sign(self, sk: &[u8], msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>, &'static str> {
        const RND: [u8; 32] = [0; 32];
        match self {
            Self::MlDsa44 => {
                let sk = ml_dsa_44::PrivateKey::try_from_bytes(
                    sk.try_into().map_err(|_| "bad secret key length")?,
                )?;
                Ok(sk.try_sign_with_seed(&RND, msg, ctx)?.to_vec())
            }
            Self::MlDsa65 => {
                let sk = ml_dsa_65::PrivateKey::try_from_bytes(
                    sk.try_into().map_err(|_| "bad secret key length")?,
                )?;
                Ok(sk.try_sign_with_seed(&RND, msg, ctx)?.to_vec())
            }
        }
    }

    pub fn verify(self, pk: &[u8], msg: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
        match self {
            Self::MlDsa44 => {
                let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
                    return false;
                };
                ml_dsa_44::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(msg, &sig, ctx))
            }
            Self::MlDsa65 => {
                let (Ok(pk), Ok(sig)) = (pk.try_into(), sig.try_into()) else {
                    return false;
                };
                ml_dsa_65::PublicKey::try_from_bytes(pk).is_ok_and(|pk| pk.verify(msg, &sig, ctx))
            }
        }
    }
}

/// Why a record is refused. A receiver ignores a refused record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    AddressLength,
    KeyLength,
    SignatureLength,
    ZeroPort,
    Expired,
    TooFarAhead,
    Unspecified,
    Multicast,
    Ipv4Mapped,
    BadSignature,
    /// A record for the sender's own id whose IP is not the connection IP.
    SenderIpMismatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub public_key: Vec<u8>,
    pub ip: IpAddr,
    pub port: u16,
    pub expires: u64,
    pub signature: Vec<u8>,
}

pub type NodeId = [u8; 32];

pub fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

pub fn node_id(public_key: &[u8]) -> NodeId {
    keccak(public_key)
}

fn ip_bytes(ip: &IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    }
}

/// `keccak256(RLP([domain, ip, port, expires]))`.
pub fn digest(domain: &[u8], ip: &IpAddr, port: u16, expires: u64) -> [u8; 32] {
    let ip = ip_bytes(ip);
    let payload_length = domain.length() + ip[..].length() + port.length() + expires.length();
    let mut out = Vec::with_capacity(payload_length + 4);
    Header {
        list: true,
        payload_length,
    }
    .encode(&mut out);
    domain.encode(&mut out);
    ip[..].encode(&mut out);
    port.encode(&mut out);
    expires.encode(&mut out);
    keccak(&out)
}

/// Sign the node's own record.
pub fn sign(
    param: Param,
    public_key: &[u8],
    sk: &[u8],
    domain: &[u8],
    ip: IpAddr,
    port: u16,
    expires: u64,
) -> Result<Record, &'static str> {
    let signature = param.sign(sk, &digest(domain, &ip, port, expires), CONTEXT)?;
    Ok(Record {
        public_key: public_key.to_vec(),
        ip,
        port,
        expires,
        signature,
    })
}

impl Record {
    fn payload_length(&self) -> usize {
        self.public_key[..].length()
            + ip_bytes(&self.ip)[..].length()
            + self.port.length()
            + self.expires.length()
            + self.signature[..].length()
    }

    pub fn encoded_len(&self) -> usize {
        let p = self.payload_length();
        Header {
            list: true,
            payload_length: p,
        }
        .length()
            + p
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        Header {
            list: true,
            payload_length: self.payload_length(),
        }
        .encode(out);
        self.public_key[..].encode(out);
        ip_bytes(&self.ip)[..].encode(out);
        self.port.encode(out);
        self.expires.encode(out);
        self.signature[..].encode(out);
    }

    pub fn to_rlp(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        self.encode(&mut out);
        out
    }

    /// Decode one record. Length rules (address, key, signature) are applied here.
    pub fn decode(param: Param, buf: &mut &[u8]) -> Result<Self, Refusal> {
        let mut body = Header::decode_bytes(buf, true).map_err(|_| Refusal::Malformed)?;
        let b = &mut body;
        let public_key = Header::decode_bytes(b, false).map_err(|_| Refusal::Malformed)?;
        let ip = Header::decode_bytes(b, false).map_err(|_| Refusal::Malformed)?;
        let port = u16::decode(b).map_err(|_| Refusal::Malformed)?;
        let expires = u64::decode(b).map_err(|_| Refusal::Malformed)?;
        let signature = Header::decode_bytes(b, false).map_err(|_| Refusal::Malformed)?;
        if !b.is_empty() {
            return Err(Refusal::Malformed);
        }
        let ip = match ip.len() {
            4 => IpAddr::from(<[u8; 4]>::try_from(ip).map_err(|_| Refusal::AddressLength)?),
            16 => IpAddr::from(<[u8; 16]>::try_from(ip).map_err(|_| Refusal::AddressLength)?),
            _ => return Err(Refusal::AddressLength),
        };
        if public_key.len() != param.pk_len() {
            return Err(Refusal::KeyLength);
        }
        if signature.len() != param.sig_len() {
            return Err(Refusal::SignatureLength);
        }
        Ok(Self {
            public_key: public_key.to_vec(),
            ip,
            port,
            expires,
            signature: signature.to_vec(),
        })
    }

    /// Field, expiry and signature rules. Returns the record's node id.
    pub fn validate(&self, param: Param, domain: &[u8], now: u64) -> Result<NodeId, Refusal> {
        if self.public_key.len() != param.pk_len() {
            return Err(Refusal::KeyLength);
        }
        if self.signature.len() != param.sig_len() {
            return Err(Refusal::SignatureLength);
        }
        if self.port == 0 {
            return Err(Refusal::ZeroPort);
        }
        if self.expires <= now {
            return Err(Refusal::Expired);
        }
        if self.expires > now.saturating_add(2 * LIFE) {
            return Err(Refusal::TooFarAhead);
        }
        if self.ip.is_unspecified() {
            return Err(Refusal::Unspecified);
        }
        if self.ip.is_multicast() {
            return Err(Refusal::Multicast);
        }
        if let IpAddr::V6(v6) = self.ip {
            if v6.to_ipv4_mapped().is_some() {
                return Err(Refusal::Ipv4Mapped);
            }
        }
        let d = digest(domain, &self.ip, self.port, self.expires);
        if !param.verify(&self.public_key, &d, &self.signature, CONTEXT) {
            return Err(Refusal::BadSignature);
        }
        Ok(node_id(&self.public_key))
    }
}

/// Sender-own-id check, separate from the general relay policy (relay-IP check and netrestrict
/// are not modelled here): a record that carries the sender's own id is accepted only when its
/// IP equals the IP of the connection it arrived on.
pub fn check_sender_own(
    record_id: &NodeId,
    record_ip: IpAddr,
    sender_id: &NodeId,
    conn_ip: IpAddr,
) -> Result<(), Refusal> {
    if record_id == sender_id && record_ip != conn_ip {
        return Err(Refusal::SenderIpMismatch);
    }
    Ok(())
}

/// One message: `RLP([record, ...])`.
pub fn encode_message(records: &[Record]) -> Vec<u8> {
    let payload_length: usize = records.iter().map(Record::encoded_len).sum();
    let mut out = Vec::with_capacity(payload_length + 4);
    Header {
        list: true,
        payload_length,
    }
    .encode(&mut out);
    for r in records {
        r.encode(&mut out);
    }
    out
}
