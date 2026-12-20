//! Core of the lab tool `qnet-verify`: checks the ML-DSA-65 half of a QNet (chain 5051) block seal
//! and of every QC signature in the header's extra data, from public data only (no private key).
//! It is lab code: no shipping crate depends on it (`tests/no_ship.rs`).
//!
//! The decode and the signed bytes are written from `spec/consensus/pq-votes-qc-tc.md` (sections
//! 3, 3.1, 4 and 6), not taken from the node: the RLP, the `M'` framing, the seal hash and the
//! registry slots are rebuilt here. The libraries also differ from the node's: ML-DSA-65 is
//! checked with `fips204` (the node signs and verifies with `ml-dsa`) and ECDSA recovery uses
//! `k256` (the node uses libsecp256k1).
//!
//! What is checked and what is not: `qnet-verify/README.md`.

use std::collections::BTreeSet;

use alloy_primitives::{b256, keccak256, Address, B256, U256};
use alloy_rlp::{Decodable as _, Encodable as _};
use fips204::ml_dsa_65;
use fips204::traits::{SerDes as _, Verifier as _};
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
use serde_json::Value;

/// Chain id of QNet.
pub const CHAIN_ID: u64 = 5051;
/// Genesis hash of QNet, as in `crates/xone-chainspec/genesis/qnet-forks.json`.
pub const GENESIS_HASH: B256 =
    b256!("cffb1130d4226cb6864ae75ad61e6990a8266bd2051127dc426fa620cf5303e6");
/// XDPoS epoch and gap of QNet (blocks).
pub const EPOCH: u64 = 900;
pub const GAP: u64 = 450;
/// `pqConsensusBlock` of the QNet genesis: an epoch whose switch block is below it is classical.
pub const PQ_CONSENSUS_BLOCK: u64 = 2700;
/// `certificateThreshold` of every V2 config of the QNet genesis.
pub const CERT_THRESHOLD: f64 = 0.667;
/// The role-key registry predeploy.
pub const REGISTRY: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0x51,
]);

const SECP256K1: u16 = 0x0001;
const ML_DSA_65: u16 = 0x0002;
const EC_LEN: usize = 65;
const PQ_SIG_LEN: usize = 3_309;
const PQ_PK_LEN: usize = 1_952;
const HYBRID_LEN: usize = EC_LEN + PQ_SIG_LEN;
const RECORDS: u8 = 2;
const LABEL: &[u8] = b"xone-hybrid-v1";

/// The signing domains of the spec (section 2).
pub const TAG_SEAL: &[u8] = b"xone/seal-v2";
pub const TAG_VOTE: &[u8] = b"xone/vote-v2";

/// Registry roles (spec `pq-registry.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Seal = 0,
    Vote = 1,
}

/// `M'`: the bytes the ML-DSA-65 half signs (pure ML-DSA, empty context); the ECDSA half signs
/// `keccak256(M')`.
pub fn signed_message(tag: &[u8], chain_id: u64, genesis: &B256, payload: &[u8]) -> Vec<u8> {
    let len = u8::try_from(tag.len()).expect("tag is 1..=255 bytes");
    let mut pre = vec![len];
    pre.extend_from_slice(tag);
    pre.extend_from_slice(&chain_id.to_be_bytes());
    pre.extend_from_slice(genesis.as_slice());
    pre.extend_from_slice(payload);
    let mut m = LABEL.to_vec();
    m.extend_from_slice(&SECP256K1.to_be_bytes());
    m.extend_from_slice(&ML_DSA_65.to_be_bytes());
    m.push(len);
    m.extend_from_slice(tag);
    m.extend_from_slice(&pre);
    m
}

/// The header fields that the seal hash and the block hash cover, from `eth_getBlockByNumber`.
#[derive(Debug, Clone)]
pub struct Header {
    pub hash: B256,
    pub parent_hash: B256,
    pub uncle_hash: B256,
    pub coinbase: Address,
    pub state_root: B256,
    pub tx_root: B256,
    pub receipt_root: B256,
    pub bloom: Vec<u8>,
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra: Vec<u8>,
    pub mix_digest: B256,
    pub nonce: Vec<u8>,
    pub validators: Vec<u8>,
    pub validator: Vec<u8>,
    pub penalties: Vec<u8>,
    pub base_fee: Option<U256>,
}

/// Header fields this tool does not put in the hash: a block that has one is refused, not guessed.
const UNHANDLED: &[&str] = &[
    "blockAccessListHash",
    "withdrawalsRoot",
    "blobGasUsed",
    "excessBlobGas",
    "parentBeaconBlockRoot",
    "requestsHash",
];

fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str, String> {
    v.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("block JSON: field `{k}` missing or not a string"))
}

/// Hex `0x...` to bytes.
pub fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("`{s}`: no 0x prefix"))?;
    alloy_primitives::hex::decode(h).map_err(|e| format!("`{s}`: {e}"))
}

fn b256_of(v: &Value, k: &str) -> Result<B256, String> {
    let b = hex_bytes(field(v, k)?)?;
    (b.len() == 32)
        .then(|| B256::from_slice(&b))
        .ok_or_else(|| format!("block JSON: `{k}` is not 32 bytes"))
}

/// A hex quantity `0x..`.
pub fn quantity(s: &str) -> Result<U256, String> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("`{s}`: no 0x prefix"))?;
    U256::from_str_radix(h, 16).map_err(|e| format!("`{s}`: {e}"))
}

fn u64_of(v: &Value, k: &str) -> Result<u64, String> {
    u64::try_from(quantity(field(v, k)?)?).map_err(|_| format!("block JSON: `{k}` above u64"))
}

impl Header {
    pub fn from_json(v: &Value) -> Result<Self, String> {
        if let Some(k) = UNHANDLED.iter().find(|k| v.get(**k).is_some()) {
            return Err(format!(
                "block JSON has `{k}`, which this tool does not hash"
            ));
        }
        let coinbase = hex_bytes(field(v, "miner")?)?;
        if coinbase.len() != 20 {
            return Err("block JSON: `miner` is not 20 bytes".into());
        }
        Ok(Self {
            hash: b256_of(v, "hash")?,
            parent_hash: b256_of(v, "parentHash")?,
            uncle_hash: b256_of(v, "sha3Uncles")?,
            coinbase: Address::from_slice(&coinbase),
            state_root: b256_of(v, "stateRoot")?,
            tx_root: b256_of(v, "transactionsRoot")?,
            receipt_root: b256_of(v, "receiptsRoot")?,
            bloom: hex_bytes(field(v, "logsBloom")?)?,
            difficulty: quantity(field(v, "difficulty")?)?,
            number: u64_of(v, "number")?,
            gas_limit: u64_of(v, "gasLimit")?,
            gas_used: u64_of(v, "gasUsed")?,
            timestamp: u64_of(v, "timestamp")?,
            extra: hex_bytes(field(v, "extraData")?)?,
            mix_digest: b256_of(v, "mixHash")?,
            nonce: hex_bytes(field(v, "nonce")?)?,
            validators: hex_bytes(field(v, "validators")?)?,
            validator: hex_bytes(field(v, "validator")?)?,
            penalties: hex_bytes(field(v, "penalties")?)?,
            base_fee: match v.get("baseFeePerGas").and_then(Value::as_str) {
                Some(s) => Some(quantity(s)?),
                None => None,
            },
        })
    }

    fn standard(&self) -> Vec<u8> {
        let mut p = Vec::new();
        self.parent_hash.as_slice().encode(&mut p);
        self.uncle_hash.as_slice().encode(&mut p);
        self.coinbase.as_slice().encode(&mut p);
        self.state_root.as_slice().encode(&mut p);
        self.tx_root.as_slice().encode(&mut p);
        self.receipt_root.as_slice().encode(&mut p);
        self.bloom.as_slice().encode(&mut p);
        self.difficulty.encode(&mut p);
        self.number.encode(&mut p);
        self.gas_limit.encode(&mut p);
        self.gas_used.encode(&mut p);
        self.timestamp.encode(&mut p);
        self.extra.as_slice().encode(&mut p);
        self.mix_digest.as_slice().encode(&mut p);
        self.nonce.as_slice().encode(&mut p);
        p
    }

    /// The V2 seal hash: `keccak256(rlp([15 standard fields, validators, penalties, baseFee?]))`,
    /// the header without the `validator` field.
    pub fn seal_hash(&self) -> B256 {
        let mut p = self.standard();
        self.validators.as_slice().encode(&mut p);
        self.penalties.as_slice().encode(&mut p);
        if let Some(f) = &self.base_fee {
            f.encode(&mut p);
        }
        keccak256(list(&p))
    }

    /// The block hash: the same list with `validator` between `validators` and `penalties`.
    pub fn block_hash(&self) -> B256 {
        let mut p = self.standard();
        self.validators.as_slice().encode(&mut p);
        self.validator.as_slice().encode(&mut p);
        self.penalties.as_slice().encode(&mut p);
        if let Some(f) = &self.base_fee {
            f.encode(&mut p);
        }
        keccak256(list(&p))
    }
}

fn list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out
}

/// A quorum certificate from the V2 extra data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qc {
    pub hash: B256,
    pub round: u64,
    pub number: u64,
    pub signatures: Vec<Vec<u8>>,
    pub gap_number: u64,
}

impl Qc {
    /// The vote payload `rlp([[hash, round, number], gap_number])`.
    pub fn vote_payload(&self) -> Vec<u8> {
        let mut info = Vec::new();
        self.hash.as_slice().encode(&mut info);
        self.round.encode(&mut info);
        self.number.encode(&mut info);
        let mut p = list(&info);
        self.gap_number.encode(&mut p);
        list(&p)
    }
}

/// Opens one RLP list at the front of `buf`: returns its payload and moves `buf` past it.
fn take_list<'a>(buf: &mut &'a [u8], what: &str) -> Result<&'a [u8], String> {
    let h = alloy_rlp::Header::decode(buf).map_err(|e| format!("{what}: {e}"))?;
    if !h.list {
        return Err(format!("{what}: not a list"));
    }
    if buf.len() < h.payload_length {
        return Err(format!("{what}: truncated"));
    }
    let (p, rest) = buf.split_at(h.payload_length);
    *buf = rest;
    Ok(p)
}

fn take_string<'a>(buf: &mut &'a [u8], what: &str) -> Result<&'a [u8], String> {
    let h = alloy_rlp::Header::decode(buf).map_err(|e| format!("{what}: {e}"))?;
    if h.list {
        return Err(format!("{what}: a list where a byte string is expected"));
    }
    if buf.len() < h.payload_length {
        return Err(format!("{what}: truncated"));
    }
    let (p, rest) = buf.split_at(h.payload_length);
    *buf = rest;
    Ok(p)
}

fn take_u64(buf: &mut &[u8], what: &str) -> Result<u64, String> {
    u64::decode(buf).map_err(|e| format!("{what}: {e}"))
}

fn done(buf: &[u8], what: &str) -> Result<(), String> {
    buf.is_empty()
        .then_some(())
        .ok_or_else(|| format!("{what}: {} trailing byte(s)", buf.len()))
}

/// Strict decode of the V2 extra data `0x02 || rlp([round, [[hash, round, number], [sig, ...],
/// gap_number]])`: exactly one value, no trailing bytes, canonical integers.
pub fn decode_extra(extra: &[u8]) -> Result<(u64, Qc), String> {
    let (&version, mut buf) = extra.split_first().ok_or("extra data: empty")?;
    if version != 2 {
        return Err(format!(
            "extra data: version byte {version}, want 2 (XDPoS V2)"
        ));
    }
    let mut fields = take_list(&mut buf, "extra data")?;
    done(buf, "extra data")?;
    let round = take_u64(&mut fields, "extra data round")?;
    let mut qc = take_list(&mut fields, "QC")?;
    done(fields, "extra data")?;
    let mut info = take_list(&mut qc, "QC block info")?;
    let hash = take_string(&mut info, "QC block hash")?;
    if hash.len() != 32 {
        return Err(format!("QC block hash: {} bytes, want 32", hash.len()));
    }
    let qc_round = take_u64(&mut info, "QC round")?;
    let number = take_u64(&mut info, "QC number")?;
    done(info, "QC block info")?;
    let mut sigs = take_list(&mut qc, "QC signatures")?;
    let mut signatures = Vec::new();
    while !sigs.is_empty() {
        signatures.push(take_string(&mut sigs, "QC signature")?.to_vec());
    }
    let gap_number = take_u64(&mut qc, "QC gap number")?;
    done(qc, "QC")?;
    Ok((
        round,
        Qc {
            hash: B256::from_slice(hash),
            round: qc_round,
            number,
            signatures,
            gap_number,
        },
    ))
}

/// The ECDSA signer of `digest`: `v` must be 0 or 1 and `s` low (spec section 5).
pub fn ecrecover(digest: &B256, sig: &[u8]) -> Result<Address, String> {
    if sig.len() != EC_LEN {
        return Err(format!("ECDSA part is {} bytes, want 65", sig.len()));
    }
    let rid = match sig[64] {
        v @ (0 | 1) => RecoveryId::from_byte(v).ok_or("bad v")?,
        v => return Err(format!("ECDSA v is {v}, want 0 or 1")),
    };
    let s = Signature::from_slice(&sig[..64]).map_err(|_| "ECDSA r or s out of range")?;
    if s.normalize_s().is_some() {
        return Err("ECDSA s is not low (s > N/2)".into());
    }
    let vk = VerifyingKey::recover_from_prehash(digest.as_slice(), &s, rid)
        .map_err(|_| "ECDSA part recovers no key")?;
    let p = vk.to_encoded_point(false);
    Ok(Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]))
}

/// Pure ML-DSA-65 verification of `sig` over `msg` with an empty context (FIPS 204 Algorithm 3),
/// with the `fips204` crate.
pub fn mldsa65_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        <[u8; PQ_PK_LEN]>::try_from(pk),
        <[u8; PQ_SIG_LEN]>::try_from(sig),
    ) else {
        return false;
    };
    ml_dsa_65::PublicKey::try_from_bytes(pk).is_ok_and(|k| k.verify(msg, &sig, &[]))
}

/// The storage reads of the registry at one block (the gap block's post-state). Values of slots
/// that were never written are zero.
pub trait Storage {
    fn get(&self, block: u64, slots: &[B256]) -> Result<Vec<B256>, String>;
}

/// Slot of record `k` of `(validator, role)`: `keccak256(keccak256(validator_word || role) || k)`,
/// each operand a 32-byte big-endian word.
pub fn record_slot(validator: Address, role: Role, k: u8) -> B256 {
    let mut a = [0u8; 64];
    a[12..32].copy_from_slice(validator.as_slice());
    a[63] = role as u8;
    let inner = keccak256(a);
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(inner.as_slice());
    b[63] = k;
    keccak256(b)
}

fn slot_plus(base: B256, i: u64) -> B256 {
    B256::from(U256::from_be_bytes(base.0).wrapping_add(U256::from(i)))
}

/// The key of `(validator, role)` in registry epoch `index`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Key {
    /// No record valid now or before: the validator signs classical (65 bytes).
    Unregistered,
    /// A valid record. `alg_id` is the registry's; only ML-DSA-65 is checked here.
    Active { alg_id: u16, public_key: Vec<u8> },
    /// A record ended and none is valid: no signature of this role counts.
    Revoked,
}

/// Reads the registry record pair of `(validator, role)` at `block` and picks the key valid in
/// `index` (the later `valid_from` when both are). Head word: `alg_id << 128 | valid_from << 64 |
/// valid_to` (`valid_to` exclusive, 0 open-ended); key words follow from `base + 1`.
pub fn read_key(
    st: &dyn Storage,
    block: u64,
    validator: Address,
    role: Role,
    index: u64,
) -> Result<Key, String> {
    let bases: Vec<B256> = (0..RECORDS)
        .map(|k| record_slot(validator, role, k))
        .collect();
    let heads = st.get(block, &bases)?;
    let mut best: Option<(u64, B256, u16)> = None;
    let mut ended = false;
    for (base, head) in bases.iter().zip(&heads) {
        let h = U256::from_be_bytes(head.0);
        if h.is_zero() {
            continue;
        }
        let word = |shift: usize| (h >> shift) & U256::from(u64::MAX);
        let from = u64::try_from(word(64)).unwrap_or(u64::MAX);
        let to = u64::try_from(word(0)).unwrap_or(0);
        let alg = u16::try_from((h >> 128) & U256::from(u16::MAX)).unwrap_or(0);
        if from <= index && (to == 0 || index < to) {
            if best.is_none_or(|(f, _, _)| from > f) {
                best = Some((from, *base, alg));
            }
        } else if to != 0 && to <= index {
            ended = true;
        }
    }
    let Some((_, base, alg_id)) = best else {
        return Ok(if ended {
            Key::Revoked
        } else {
            Key::Unregistered
        });
    };
    if alg_id != ML_DSA_65 {
        // fail closed: any other id is reported, never verified as ML-DSA-65
        return Ok(Key::Active {
            alg_id,
            public_key: Vec::new(),
        });
    }
    let words = PQ_PK_LEN.div_ceil(32) as u64;
    let slots: Vec<B256> = (1..=words).map(|i| slot_plus(base, i)).collect();
    let mut key: Vec<u8> = st.get(block, &slots)?.iter().flat_map(|w| w.0).collect();
    key.truncate(PQ_PK_LEN);
    Ok(Key::Active {
        alg_id,
        public_key: key,
    })
}

/// One epoch of the chain, as the verifier needs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Epoch {
    /// The epoch-switch block (first block whose round reaches the epoch's start round).
    pub switch_block: u64,
    /// Masternodes: the `validators` field of the switch block, 20 bytes each.
    pub masternodes: Vec<Address>,
}

impl Epoch {
    /// The gap block whose post-state holds the keys: `s - s % EPOCH - GAP`.
    pub fn gap_block(&self) -> u64 {
        let s = self.switch_block;
        (s - s % EPOCH).saturating_sub(GAP)
    }

    /// The registry epoch index: `s / EPOCH`.
    pub fn index(&self) -> u64 {
        self.switch_block / EPOCH
    }

    /// Whether the epoch is hybrid (`pqConsensusBlock` rule).
    pub fn hybrid(&self) -> bool {
        self.switch_block >= PQ_CONSENSUS_BLOCK
    }
}

/// Splits the `validators` header field into addresses.
pub fn addresses(b: &[u8]) -> Result<Vec<Address>, String> {
    if !b.len().is_multiple_of(20) {
        return Err(format!(
            "validators field: {} bytes, not a multiple of 20",
            b.len()
        ));
    }
    Ok(b.chunks(20).map(Address::from_slice).collect())
}

/// One line of the report.
#[derive(Debug, Clone)]
pub struct Check {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// What a run found for one block.
#[derive(Debug, Clone)]
pub struct Report {
    pub number: u64,
    pub hash: B256,
    pub checks: Vec<Check>,
    /// ML-DSA-65 halves verified and checked (seal plus QC).
    pub pq_ok: usize,
    pub pq_total: usize,
}

impl Report {
    pub fn passed(&self) -> bool {
        self.checks.iter().all(|c| c.ok)
    }

    fn push(&mut self, name: impl Into<String>, ok: bool, detail: impl Into<String>) -> bool {
        self.checks.push(Check {
            name: name.into(),
            ok,
            detail: detail.into(),
        });
        ok
    }

    pub fn render(&self) -> String {
        let mut s = format!("block {} {}\n", self.number, self.hash);
        for c in &self.checks {
            let tag = if c.ok { "ok  " } else { "FAIL" };
            s.push_str(&format!("  [{tag}] {}: {}\n", c.name, c.detail));
        }
        s.push_str(&format!(
            "  ML-DSA-65 halves verified: {} of {}\n",
            self.pq_ok, self.pq_total
        ));
        let failed: Vec<&str> = self
            .checks
            .iter()
            .filter(|c| !c.ok)
            .map(|c| c.name.as_str())
            .collect();
        match failed.is_empty() {
            true => s.push_str("RESULT: PASS\n"),
            false => s.push_str(&format!("RESULT: FAIL ({})\n", failed.join("; "))),
        }
        s
    }
}

/// Everything the verifier reads for one block.
pub struct Input<'a> {
    pub chain_id: u64,
    pub genesis_hash: B256,
    pub block: &'a Value,
    /// The epoch of the block (seal keys).
    pub seal_epoch: &'a Epoch,
    /// The epoch of the parent block (the QC signers and their vote keys).
    pub vote_epoch: &'a Epoch,
    pub storage: &'a dyn Storage,
}

/// What one hybrid signature check found.
enum Sig {
    /// Hybrid signature: ECDSA half recovered `who`; `pq` is whether the ML-DSA-65 half verified.
    Hybrid {
        who: Address,
        pq: Result<(), String>,
    },
    /// 65-byte classical signature from a signer with no registered key.
    Classical {
        who: Address,
    },
    Bad(String),
}

fn check_sig(
    input: &Input<'_>,
    epoch: &Epoch,
    role: Role,
    tag: &[u8],
    payload: &[u8],
    legacy_digest: &B256,
    sig: &[u8],
) -> Result<Sig, String> {
    let key = |who: Address| read_key(input.storage, epoch.gap_block(), who, role, epoch.index());
    match sig.len() {
        EC_LEN => {
            let who = match ecrecover(legacy_digest, sig) {
                Ok(w) => w,
                Err(e) => return Ok(Sig::Bad(e)),
            };
            Ok(match key(who)? {
                Key::Unregistered => Sig::Classical { who },
                k => Sig::Bad(format!(
                    "65-byte signature from {who}, whose {role:?} key is {}",
                    describe(&k)
                )),
            })
        }
        HYBRID_LEN => {
            let m = signed_message(tag, input.chain_id, &input.genesis_hash, payload);
            let (ec, pq) = sig.split_at(EC_LEN);
            let who = match ecrecover(&keccak256(&m), ec) {
                Ok(w) => w,
                Err(e) => return Ok(Sig::Bad(e)),
            };
            let pq = match key(who)? {
                Key::Active { alg_id, public_key } if alg_id == ML_DSA_65 => {
                    match mldsa65_verify(&public_key, &m, pq) {
                        true => Ok(()),
                        false => Err(format!(
                            "ML-DSA-65 half does NOT verify against the registered {role:?} key of {who}"
                        )),
                    }
                }
                k => Err(format!(
                    "{who} has no ML-DSA-65 {role:?} key: {}",
                    describe(&k)
                )),
            };
            Ok(Sig::Hybrid { who, pq })
        }
        n => Ok(Sig::Bad(format!(
            "signature is {n} bytes; allowed: 65 (no PQ key) or {HYBRID_LEN} (hybrid ML-DSA-65)"
        ))),
    }
}

fn describe(k: &Key) -> String {
    match k {
        Key::Unregistered => "unregistered".into(),
        Key::Revoked => "revoked".into(),
        Key::Active { alg_id, .. } => format!("active, algorithm id {alg_id:#06x}"),
    }
}

fn short(a: &Address) -> String {
    format!("{a}")
}

/// Verifies the seal and the QC of one block. `Err` only for input that cannot be read (missing
/// field, storage read failure); a failed check is a `Report` with `passed() == false`.
pub fn verify(input: &Input<'_>) -> Result<Report, String> {
    let h = Header::from_json(input.block)?;
    let mut r = Report {
        number: h.number,
        hash: h.hash,
        checks: Vec::new(),
        pq_ok: 0,
        pq_total: 0,
    };
    r.push(
        "chain",
        input.chain_id == CHAIN_ID && input.genesis_hash == GENESIS_HASH,
        format!(
            "chain id {}, genesis {}",
            input.chain_id, input.genesis_hash
        ),
    );
    let computed = h.block_hash();
    r.push(
        "header hash",
        computed == h.hash,
        if computed == h.hash {
            "keccak256(rlp(header)) equals the block hash".to_string()
        } else {
            format!(
                "keccak256(rlp(header)) is {computed}, the block says {}",
                h.hash
            )
        },
    );
    for (name, e) in [
        ("seal epoch", input.seal_epoch),
        ("vote epoch", input.vote_epoch),
    ] {
        r.push(
            name,
            e.hybrid() && !e.masternodes.is_empty(),
            format!(
                "switch block {}, {} masternodes, registry index {}, keys at the post-state of gap block {}{}",
                e.switch_block,
                e.masternodes.len(),
                e.index(),
                e.gap_block(),
                if e.hybrid() { "" } else { " (classical epoch: out of scope)" }
            ),
        );
    }

    // seal
    let seal_hash = h.seal_hash();
    r.pq_total += 1;
    match check_sig(
        input,
        input.seal_epoch,
        Role::Seal,
        TAG_SEAL,
        seal_hash.as_slice(),
        &seal_hash,
        &h.validator,
    )? {
        Sig::Hybrid { who, pq } => {
            r.push(
                "seal ECDSA half",
                true,
                format!(
                    "{} bytes; recovers {} over keccak256(M'), M' = seal domain over seal hash {seal_hash}",
                    h.validator.len(),
                    short(&who)
                ),
            );
            r.push(
                "seal signer",
                who == h.coinbase && input.seal_epoch.masternodes.contains(&who),
                format!(
                    "{} {} the miner field, {} a masternode of the epoch",
                    short(&who),
                    if who == h.coinbase { "is" } else { "is NOT" },
                    if input.seal_epoch.masternodes.contains(&who) {
                        "is"
                    } else {
                        "is NOT"
                    }
                ),
            );
            match pq {
                Ok(()) => {
                    r.pq_ok += 1;
                    r.push(
                        "seal ML-DSA-65 half",
                        true,
                        format!(
                            "verifies against the registered Seal key of {}",
                            short(&who)
                        ),
                    )
                }
                Err(e) => r.push("seal ML-DSA-65 half", false, e),
            };
        }
        Sig::Classical { who } => {
            r.push(
                "seal ML-DSA-65 half",
                false,
                format!("65-byte classical seal from {who}, who has no Seal key: no ML-DSA-65 half to check"),
            );
        }
        Sig::Bad(e) => {
            r.push("seal ECDSA half", false, e);
        }
    }

    // QC
    let qc = match decode_extra(&h.extra) {
        Ok((round, qc)) => {
            r.push(
                "extra data",
                true,
                format!(
                    "round {round}; QC for block {} round {}, {} signatures, gap {}",
                    qc.number,
                    qc.round,
                    qc.signatures.len(),
                    qc.gap_number
                ),
            );
            qc
        }
        Err(e) => {
            r.push("extra data", false, e);
            return Ok(r);
        }
    };
    let certifies_parent = qc.hash == h.parent_hash && qc.number + 1 == h.number;
    r.push(
        "QC block",
        certifies_parent,
        if certifies_parent {
            "certifies the parent block".to_string()
        } else {
            format!(
                "QC names {} #{}, parent is {}",
                qc.hash, qc.number, h.parent_hash
            )
        },
    );
    let gap = input.vote_epoch.gap_block();
    r.push(
        "QC gap number",
        qc.gap_number == gap,
        format!("{} (gap block of the parent's epoch: {gap})", qc.gap_number),
    );
    let payload = qc.vote_payload();
    let legacy = keccak256(&payload);
    let mut signers = BTreeSet::new();
    let n = qc.signatures.len();
    for (i, sig) in qc.signatures.iter().enumerate() {
        let name = format!("QC signature {}/{n}", i + 1);
        r.pq_total += 1;
        match check_sig(
            input,
            input.vote_epoch,
            Role::Vote,
            TAG_VOTE,
            &payload,
            &legacy,
            sig,
        )? {
            Sig::Hybrid { who, pq } => {
                let member = input.vote_epoch.masternodes.contains(&who);
                signers.insert(who);
                match (pq, member) {
                    (Ok(()), true) => {
                        r.pq_ok += 1;
                        r.push(
                            name,
                            true,
                            format!(
                                "{}: ECDSA half recovers a masternode; ML-DSA-65 half verifies against its Vote key",
                                short(&who)
                            ),
                        )
                    }
                    (Ok(()), false) => {
                        r.pq_ok += 1;
                        r.push(
                            name,
                            false,
                            format!("{} is not a masternode of the parent's epoch", short(&who)),
                        )
                    }
                    (Err(e), _) => r.push(name, false, e),
                };
            }
            Sig::Classical { who } => {
                signers.insert(who);
                r.push(
                    name,
                    false,
                    format!("65-byte classical vote from {who} (no Vote key): no ML-DSA-65 half to check"),
                );
            }
            Sig::Bad(e) => {
                r.push(name, false, e);
            }
        }
    }
    let masternodes = input.vote_epoch.masternodes.len();
    // XDPoS V2: a QC is below threshold when distinct signers < masternodes * threshold
    #[allow(clippy::cast_precision_loss)]
    let enough = (signers.len() as f64) >= (masternodes as f64) * CERT_THRESHOLD;
    r.push(
        "QC threshold",
        enough,
        format!(
            "{} distinct signers of {masternodes} masternodes (threshold {CERT_THRESHOLD})",
            signers.len()
        ),
    );
    Ok(r)
}

/// A captured block: the RPC answers the verifier read, so a check can run offline
/// (`qnet-verify --capture FILE`, then `qnet-verify --fixture FILE`).
#[derive(Debug, Clone)]
pub struct Fixture {
    pub chain_id: u64,
    pub genesis_hash: B256,
    pub block: Value,
    pub seal_epoch: Epoch,
    pub vote_epoch: Epoch,
    /// `(block, slot) -> value` of every registry read.
    pub storage: std::collections::BTreeMap<(u64, B256), B256>,
}

fn epoch_json(e: &Epoch) -> Value {
    serde_json::json!({
        "switch_block": e.switch_block,
        "masternodes": e.masternodes.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
    })
}

fn epoch_from(v: &Value, k: &str) -> Result<Epoch, String> {
    let e = v.get(k).ok_or_else(|| format!("fixture: `{k}` missing"))?;
    let switch_block = e
        .get("switch_block")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("fixture: `{k}.switch_block` missing"))?;
    let masternodes = e
        .get("masternodes")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("fixture: `{k}.masternodes` missing"))?
        .iter()
        .map(|a| {
            let b = hex_bytes(a.as_str().unwrap_or_default())?;
            (b.len() == 20)
                .then(|| Address::from_slice(&b))
                .ok_or_else(|| format!("fixture: `{k}` has a masternode that is not 20 bytes"))
        })
        .collect::<Result<_, _>>()?;
    Ok(Epoch {
        switch_block,
        masternodes,
    })
}

fn word(s: &str) -> Result<B256, String> {
    let b = hex_bytes(s)?;
    (b.len() == 32)
        .then(|| B256::from_slice(&b))
        .ok_or_else(|| format!("`{s}` is not a 32-byte word"))
}

impl Fixture {
    pub fn to_json(&self) -> Value {
        let mut storage = serde_json::Map::new();
        for ((block, slot), val) in &self.storage {
            let m = storage
                .entry(block.to_string())
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Value::Object(m) = m {
                m.insert(slot.to_string(), Value::String(val.to_string()));
            }
        }
        serde_json::json!({
            "format": "qnet-verify fixture v1: RPC answers captured for one block (read-only calls)",
            "chain_id": self.chain_id,
            "genesis_hash": self.genesis_hash.to_string(),
            "block": self.block,
            "seal_epoch": epoch_json(&self.seal_epoch),
            "vote_epoch": epoch_json(&self.vote_epoch),
            "storage": storage,
        })
    }

    pub fn from_json(v: &Value) -> Result<Self, String> {
        let mut storage = std::collections::BTreeMap::new();
        for (block, slots) in v
            .get("storage")
            .and_then(Value::as_object)
            .ok_or("fixture: `storage` missing")?
        {
            let block: u64 = block
                .parse()
                .map_err(|_| format!("fixture: block `{block}`"))?;
            for (slot, val) in slots
                .as_object()
                .ok_or("fixture: storage entry not an object")?
            {
                storage.insert(
                    (block, word(slot)?),
                    word(val.as_str().unwrap_or_default())?,
                );
            }
        }
        Ok(Self {
            chain_id: v
                .get("chain_id")
                .and_then(Value::as_u64)
                .ok_or("fixture: `chain_id` missing")?,
            genesis_hash: word(
                v.get("genesis_hash")
                    .and_then(Value::as_str)
                    .ok_or("fixture: `genesis_hash` missing")?,
            )?,
            block: v.get("block").cloned().ok_or("fixture: `block` missing")?,
            seal_epoch: epoch_from(v, "seal_epoch")?,
            vote_epoch: epoch_from(v, "vote_epoch")?,
            storage,
        })
    }

    pub fn verify(&self) -> Result<Report, String> {
        verify(&Input {
            chain_id: self.chain_id,
            genesis_hash: self.genesis_hash,
            block: &self.block,
            seal_epoch: &self.seal_epoch,
            vote_epoch: &self.vote_epoch,
            storage: self,
        })
    }
}

/// A fixture answers the reads it captured. A slot it did not capture reads as zero, as unset
/// storage does: a tampered block can recover an address whose records were never read, and
/// that address then has no key. A block with no capture at all is an error.
impl Storage for Fixture {
    fn get(&self, block: u64, slots: &[B256]) -> Result<Vec<B256>, String> {
        if !self.storage.keys().any(|(b, _)| *b == block) {
            return Err(format!("fixture: no storage captured at block {block}"));
        }
        Ok(slots
            .iter()
            .map(|s| self.storage.get(&(block, *s)).copied().unwrap_or_default())
            .collect())
    }
}
