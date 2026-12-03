//! EIP-3076-style slashing-protection interchange for XDC signing history.
//!
//! Versioned XDC profile `xdc-1`: genesis identity, proposals, votes, timeouts, V1 seals and
//! signing roots. Export never includes private keys or passwords. Import is monotonic: a
//! document that is behind the local record is rejected, and a successful import never lowers
//! a watermark.

use alloy_primitives::{Address, B256};
use serde::{Deserialize, Serialize};

use super::safety::{BlockRef, SafetyRecord, Slot};

/// Interchange format version of this XDC profile.
pub const FORMAT_VERSION: &str = "xdc-1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("malformed interchange document: {0}")]
    Malformed(&'static str),
    #[error("unsupported interchange format version {0}")]
    UnsupportedVersion(String),
    #[error("interchange genesis {have} does not match this datadir's genesis {want}")]
    WrongGenesis { have: B256, want: B256 },
    #[error("interchange history for {identity} is behind the local {field} watermark")]
    LowerHistory {
        identity: Address,
        field: &'static str,
    },
    #[error("interchange has no entry for {0}")]
    MissingIdentity(Address),
    #[error("interchange lists {0} more than once")]
    DuplicateIdentity(Address),
    #[error("interchange identity {have} does not match the local record {want}")]
    Identity { have: Address, want: Address },
    #[error("conflicting signing roots for {field} at round {round}")]
    ConflictingRoot { field: &'static str, round: u64 },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Document {
    pub metadata: Metadata,
    pub data: Vec<Entry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metadata {
    pub interchange_format_version: String,
    pub genesis_hash: B256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub identity: Address,
    #[serde(default)]
    pub highest_voted_round: u64,
    #[serde(default)]
    pub signed_votes: Vec<Signed>,
    #[serde(default)]
    pub signed_timeouts: Vec<Signed>,
    #[serde(default)]
    pub signed_proposals: Vec<Signed>,
    #[serde(default)]
    pub signed_seals_v1: Vec<Signed>,
    #[serde(default)]
    pub lock_qc: Option<Qc>,
    #[serde(default)]
    pub highest_qc: Qc,
    #[serde(default)]
    pub highest_tc: u64,
    #[serde(default)]
    pub seq: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signed {
    pub round: u64,
    pub signing_root: B256,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Qc {
    pub hash: B256,
    pub round: u64,
    pub number: u64,
}

impl From<BlockRef> for Qc {
    fn from(r: BlockRef) -> Self {
        Self {
            hash: r.hash,
            round: r.round,
            number: r.number,
        }
    }
}

impl From<Qc> for BlockRef {
    fn from(q: Qc) -> Self {
        Self {
            hash: q.hash,
            round: q.round,
            number: q.number,
        }
    }
}

/// Build a document from a local safety record. No private material is included.
pub fn export(genesis_hash: B256, rec: &SafetyRecord) -> Document {
    let slot = |i: usize, field: &str| {
        let s = rec.signed[i];
        if s.round == 0 && s.digest.is_zero() {
            Vec::new()
        } else {
            let _ = field;
            vec![Signed {
                round: s.round,
                signing_root: s.digest,
            }]
        }
    };
    Document {
        metadata: Metadata {
            interchange_format_version: FORMAT_VERSION.into(),
            genesis_hash,
        },
        data: vec![Entry {
            identity: rec.identity,
            highest_voted_round: rec.highest_voted_round,
            signed_votes: slot(0, "vote"),
            signed_timeouts: slot(1, "timeout"),
            signed_proposals: slot(2, "proposal"),
            signed_seals_v1: slot(3, "seal-v1"),
            lock_qc: rec.lock_qc.map(Qc::from),
            highest_qc: Qc::from(rec.highest_qc),
            highest_tc: rec.highest_tc,
            seq: rec.seq,
        }],
    }
}

impl Document {
    pub fn to_json(&self) -> Result<String, Error> {
        serde_json::to_string_pretty(self).map_err(|_| Error::Malformed("cannot encode document"))
    }
}

/// Parse a document from JSON bytes. Rejects malformed input and unknown versions.
pub fn parse(bytes: &[u8]) -> Result<Document, Error> {
    let doc: Document =
        serde_json::from_slice(bytes).map_err(|_| Error::Malformed("invalid JSON"))?;
    if doc.metadata.interchange_format_version != FORMAT_VERSION {
        return Err(Error::UnsupportedVersion(
            doc.metadata.interchange_format_version,
        ));
    }
    if doc.data.is_empty() {
        return Err(Error::Malformed("data is empty"));
    }
    let mut seen = Vec::new();
    for e in &doc.data {
        if seen.contains(&e.identity) {
            return Err(Error::DuplicateIdentity(e.identity));
        }
        seen.push(e.identity);
    }
    Ok(doc)
}

/// Merge `doc` onto an optional local record. `genesis` is the datadir's genesis hash.
/// `want` selects an entry when the document lists several signers; when the local record
/// exists it is always that identity.
pub fn import(
    genesis: B256,
    existing: Option<&SafetyRecord>,
    doc: &Document,
    want: Option<Address>,
) -> Result<SafetyRecord, Error> {
    if doc.metadata.genesis_hash != genesis {
        return Err(Error::WrongGenesis {
            have: doc.metadata.genesis_hash,
            want: genesis,
        });
    }
    let identity = match (existing, want) {
        (Some(r), Some(w)) if r.identity != w => {
            return Err(Error::Identity {
                have: w,
                want: r.identity,
            })
        }
        (Some(r), _) => r.identity,
        (None, Some(w)) => w,
        (None, None) if doc.data.len() == 1 => doc.data[0].identity,
        (None, None) => return Err(Error::Malformed("pass --address to select a signer")),
    };
    let entry = doc
        .data
        .iter()
        .find(|e| e.identity == identity)
        .ok_or(Error::MissingIdentity(identity))?;
    let incoming = record_from_entry(entry)?;
    if let Some(have) = existing {
        if have.identity != incoming.identity {
            return Err(Error::Identity {
                have: incoming.identity,
                want: have.identity,
            });
        }
        reject_lower(have, &incoming)?;
        Ok(raised(have, incoming))
    } else {
        Ok(incoming)
    }
}

/// Highest round, block number or seq a document may carry: 2^48 is millions of years of
/// 2-second rounds, so only a typo or an altered file reaches it. A round near `u64::MAX` would
/// refuse every later vote and timeout, and a seq there would wrap.
pub const MAX_WATERMARK: u64 = 1 << 48;

fn record_from_entry(e: &Entry) -> Result<SafetyRecord, Error> {
    let lists = [
        &e.signed_votes,
        &e.signed_timeouts,
        &e.signed_proposals,
        &e.signed_seals_v1,
    ];
    let qcs = e.lock_qc.iter().chain([&e.highest_qc]);
    if [e.highest_voted_round, e.highest_tc, e.seq]
        .into_iter()
        .chain(lists.iter().flat_map(|l| l.iter().map(|s| s.round)))
        .chain(qcs.flat_map(|q| [q.round, q.number]))
        .any(|v| v > MAX_WATERMARK)
    {
        return Err(Error::Malformed("watermark out of range"));
    }
    let mut rec = SafetyRecord::new(e.identity);
    rec.signed[0] = slot_of(&e.signed_votes, "vote")?;
    // A document may omit `highest_voted_round` or carry it below a signed vote: a vote is a
    // voted round, so the record never lets a timeout go below it.
    rec.highest_voted_round = e.highest_voted_round.max(rec.signed[0].round);
    rec.signed[1] = slot_of(&e.signed_timeouts, "timeout")?;
    rec.signed[2] = slot_of(&e.signed_proposals, "proposal")?;
    rec.signed[3] = slot_of(&e.signed_seals_v1, "seal-v1")?;
    rec.lock_qc = e.lock_qc.map(BlockRef::from);
    rec.highest_qc = BlockRef::from(e.highest_qc);
    rec.highest_tc = e.highest_tc;
    rec.seq = e.seq;
    Ok(rec)
}

fn slot_of(list: &[Signed], field: &'static str) -> Result<Slot, Error> {
    let mut best: Option<Signed> = None;
    for s in list {
        match best {
            None => best = Some(*s),
            Some(b) if s.round > b.round => best = Some(*s),
            Some(b) if s.round == b.round && s.signing_root != b.signing_root => {
                return Err(Error::ConflictingRoot {
                    field,
                    round: s.round,
                })
            }
            _ => {}
        }
    }
    Ok(best.map_or(Slot::default(), |s| Slot {
        round: s.round,
        digest: s.signing_root,
    }))
}

fn reject_lower(have: &SafetyRecord, incoming: &SafetyRecord) -> Result<(), Error> {
    let id = incoming.identity;
    let chk = |field, a, b| {
        if a < b {
            Err(Error::LowerHistory {
                identity: id,
                field,
            })
        } else {
            Ok(())
        }
    };
    chk(
        "highest_voted_round",
        incoming.highest_voted_round,
        have.highest_voted_round,
    )?;
    chk("vote", incoming.signed[0].round, have.signed[0].round)?;
    chk("timeout", incoming.signed[1].round, have.signed[1].round)?;
    chk("proposal", incoming.signed[2].round, have.signed[2].round)?;
    chk("seal-v1", incoming.signed[3].round, have.signed[3].round)?;
    // highest_tc, highest_qc and lock_qc are observations of the network, not signatures: a
    // lower one is not stale history, and `raised` keeps the higher of each.
    same_root("vote", incoming.signed[0], have.signed[0])?;
    // no timeout check: a same-round timeout is signed again when the gap changes
    // (`safety::decide`), so a second digest there is not a conflict; `raised` keeps the newer
    same_root("proposal", incoming.signed[2], have.signed[2])?;
    same_root("seal-v1", incoming.signed[3], have.signed[3])?;
    same_qc("highest_qc", incoming.highest_qc, have.highest_qc)?;
    if let (Some(a), Some(b)) = (incoming.lock_qc, have.lock_qc) {
        same_qc("lock_qc", a, b)?;
    }
    Ok(())
}

fn same_root(field: &'static str, incoming: Slot, have: Slot) -> Result<(), Error> {
    if incoming.round == have.round && incoming.round != 0 && incoming.digest != have.digest {
        return Err(Error::ConflictingRoot {
            field,
            round: incoming.round,
        });
    }
    Ok(())
}

fn same_qc(field: &'static str, incoming: BlockRef, have: BlockRef) -> Result<(), Error> {
    if incoming.round == have.round
        && incoming.round != 0
        && (incoming.hash != have.hash || incoming.number != have.number)
    {
        return Err(Error::ConflictingRoot {
            field,
            round: incoming.round,
        });
    }
    Ok(())
}

/// Index of the timeout slot in `SafetyRecord::signed`.
const TIMEOUT: usize = 1;

/// Adopt any strictly higher watermarks. The local seq advances when the record changes.
fn raised(have: &SafetyRecord, incoming: SafetyRecord) -> SafetyRecord {
    let mut out = have.clone();
    let mut changed = false;
    if incoming.highest_voted_round > out.highest_voted_round {
        out.highest_voted_round = incoming.highest_voted_round;
        changed = true;
    }
    for i in 0..4 {
        let newer_timeout = i == TIMEOUT
            && incoming.signed[i].round == out.signed[i].round
            && incoming.signed[i].digest != out.signed[i].digest
            && incoming.seq > have.seq;
        if incoming.signed[i].round > out.signed[i].round || newer_timeout {
            out.signed[i] = incoming.signed[i];
            changed = true;
        }
    }
    if incoming.highest_tc > out.highest_tc {
        out.highest_tc = incoming.highest_tc;
        changed = true;
    }
    if incoming.highest_qc.round > out.highest_qc.round {
        out.highest_qc = incoming.highest_qc;
        changed = true;
    }
    let have_lock = out.lock_qc.map_or(0, |q| q.round);
    let in_lock = incoming.lock_qc.map_or(0, |q| q.round);
    if in_lock > have_lock {
        out.lock_qc = incoming.lock_qc;
        changed = true;
    }
    if changed {
        out.seq = have.seq.saturating_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    fn id() -> Address {
        address!("0x1111111111111111111111111111111111111111")
    }

    fn genesis() -> B256 {
        B256::from([0xab; 32])
    }

    fn other_genesis() -> B256 {
        B256::from([0xcd; 32])
    }

    fn rec() -> SafetyRecord {
        let mut r = SafetyRecord::new(id());
        r.highest_voted_round = 4;
        r.signed[0] = Slot {
            round: 4,
            digest: B256::from([1; 32]),
        };
        r.signed[1] = Slot {
            round: 5,
            digest: B256::from([2; 32]),
        };
        r.signed[2] = Slot {
            round: 3,
            digest: B256::from([3; 32]),
        };
        r.highest_qc = BlockRef {
            hash: B256::from([4; 32]),
            round: 3,
            number: 30,
        };
        r.highest_tc = 5;
        r.seq = 9;
        r
    }

    fn json_roundtrip() -> (SafetyRecord, Document, String) {
        let r = rec();
        let doc = export(genesis(), &r);
        let s = doc.to_json().expect("json");
        (r, doc, s)
    }

    #[test]
    fn round_trip_preserves_watermarks() {
        let (r, _, s) = json_roundtrip();
        let parsed = parse(s.as_bytes()).expect("parse");
        let got = import(genesis(), None, &parsed, None).expect("import");
        assert_eq!(got.identity, r.identity);
        assert_eq!(got.highest_voted_round, r.highest_voted_round);
        assert_eq!(got.signed, r.signed);
        assert_eq!(got.highest_qc, r.highest_qc);
        assert_eq!(got.highest_tc, r.highest_tc);
        assert!(!s.contains("private"), "document must not mention keys");
        assert!(!s.to_lowercase().contains("password"));
        assert!(s.contains("xdc-1"));
    }

    #[test]
    fn wrong_genesis_is_rejected() {
        let (_, doc, _) = json_roundtrip();
        let err = import(other_genesis(), None, &doc, None).unwrap_err();
        assert!(matches!(err, Error::WrongGenesis { .. }));
    }

    #[test]
    fn lower_history_is_rejected_and_does_not_weaken() {
        let have = rec();
        let mut older = have.clone();
        older.signed[0].round = 1;
        older.highest_voted_round = 1;
        let doc = export(genesis(), &older);
        let err = import(genesis(), Some(&have), &doc, None).unwrap_err();
        assert!(matches!(
            err,
            Error::LowerHistory {
                field: "highest_voted_round" | "vote",
                ..
            }
        ));
        // existing record is not mutated by import
        assert_eq!(have.signed[0].round, 4);
    }

    #[test]
    fn import_never_weakens_when_document_is_ahead() {
        let have = rec();
        let mut ahead = have.clone();
        ahead.signed[0].round = 8;
        ahead.signed[0].digest = B256::from([8; 32]);
        ahead.highest_voted_round = 8;
        let doc = export(genesis(), &ahead);
        let got = import(genesis(), Some(&have), &doc, None).expect("ahead");
        assert_eq!(got.signed[0].round, 8);
        assert_eq!(got.signed[1].round, 5, "other slots stay");
        assert_eq!(got.seq, have.seq + 1);
        assert_eq!(got.identity, have.identity);
    }

    #[test]
    fn lower_observations_do_not_veto_higher_signing_history() {
        let mut have = rec();
        have.highest_tc = 100;
        have.highest_qc.round = 50;
        have.lock_qc = Some(have.highest_qc);
        let mut doc_rec = rec();
        doc_rec.highest_tc = 5;
        doc_rec.highest_voted_round = 9;
        doc_rec.signed[0] = Slot {
            round: 9,
            digest: B256::from([9; 32]),
        };
        let doc = export(genesis(), &doc_rec);
        let got = import(genesis(), Some(&have), &doc, None).expect("observations are merged");
        assert_eq!(got.signed[0].round, 9);
        assert_eq!(got.highest_voted_round, 9);
        assert_eq!(got.highest_tc, 100, "the higher observation stays");
        assert_eq!(got.highest_qc, have.highest_qc);
        assert_eq!(got.lock_qc, have.lock_qc);
    }

    #[test]
    fn a_same_round_timeout_with_a_new_digest_is_merged() {
        let have = rec();
        let mut doc_rec = have.clone();
        doc_rec.signed[1].digest = B256::from([7; 32]);
        doc_rec.seq = have.seq + 5;
        let doc = export(genesis(), &doc_rec);
        let got = import(genesis(), Some(&have), &doc, None).expect("re-signed timeout");
        assert_eq!(
            got.signed[1], doc_rec.signed[1],
            "the newer record's digest"
        );
        assert_eq!(got.seq, have.seq + 1);
        // an older record's digest does not replace the local one
        doc_rec.seq = have.seq - 1;
        let doc = export(genesis(), &doc_rec);
        let got = import(genesis(), Some(&have), &doc, None).expect("older digest");
        assert_eq!(got.signed[1], have.signed[1]);
        // votes keep the conflict
        doc_rec.signed[0].digest = B256::from([7; 32]);
        let doc = export(genesis(), &doc_rec);
        assert!(matches!(
            import(genesis(), Some(&have), &doc, None),
            Err(Error::ConflictingRoot { field: "vote", .. })
        ));
    }

    #[test]
    fn out_of_range_watermarks_are_rejected() {
        let ok = export(genesis(), &rec());
        let set: [fn(&mut Entry); 5] = [
            |e| e.highest_voted_round = u64::MAX,
            |e| e.signed_timeouts[0].round = MAX_WATERMARK + 1,
            |e| e.highest_tc = u64::MAX,
            |e| e.highest_qc.number = u64::MAX,
            |e| e.seq = u64::MAX,
        ];
        for f in set {
            let mut doc = ok.clone();
            f(&mut doc.data[0]);
            assert_eq!(
                import(genesis(), None, &doc, None),
                Err(Error::Malformed("watermark out of range"))
            );
        }
        let mut doc = ok;
        doc.data[0].highest_voted_round = MAX_WATERMARK;
        assert!(
            import(genesis(), None, &doc, None).is_ok(),
            "the bound itself is allowed"
        );
    }

    #[test]
    fn equal_history_is_a_no_op() {
        let have = rec();
        let doc = export(genesis(), &have);
        let got = import(genesis(), Some(&have), &doc, None).expect("equal");
        assert_eq!(got.signed, have.signed);
        assert_eq!(got.seq, have.seq);
    }

    #[test]
    fn duplicate_identities_are_rejected() {
        let r = rec();
        let mut doc = export(genesis(), &r);
        doc.data.push(doc.data[0].clone());
        let raw = serde_json::to_vec(&doc).expect("json");
        let err = parse(&raw).unwrap_err();
        assert!(matches!(err, Error::DuplicateIdentity(_)));
    }

    #[test]
    fn malformed_documents_are_rejected() {
        assert!(matches!(
            parse(b"not json"),
            Err(Error::Malformed("invalid JSON"))
        ));
        let mut doc = export(genesis(), &rec());
        doc.metadata.interchange_format_version = "5".into();
        let raw = serde_json::to_vec(&doc).expect("json");
        assert!(matches!(
            parse(&raw),
            Err(Error::UnsupportedVersion(v)) if v == "5"
        ));
        doc = export(genesis(), &rec());
        doc.data.clear();
        let raw = serde_json::to_vec(&doc).expect("json");
        assert!(matches!(
            parse(&raw),
            Err(Error::Malformed("data is empty"))
        ));
    }

    #[test]
    fn conflicting_roots_at_the_same_round_are_rejected() {
        let mut doc = export(genesis(), &rec());
        doc.data[0].signed_votes.push(Signed {
            round: 4,
            signing_root: B256::from([9; 32]),
        });
        let err = import(genesis(), None, &doc, None).unwrap_err();
        assert!(matches!(
            err,
            Error::ConflictingRoot {
                field: "vote",
                round: 4
            }
        ));
    }
}
