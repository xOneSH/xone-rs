//! Signed evidence of XDPoS V2 equivocation: a masternode that votes for two blocks in one
//! round, or a leader that seals two blocks for one round. Both signed items are kept, so an
//! evidence file can be checked without this node: each item's signature recovers to the same
//! signer. Files go to `<datadir>/xone/evidence/<round>-<kind>-<signer>.json`, at most
//! [`MAX_FILES`] files and [`MAX_BYTES`] bytes (oldest dropped). `XDPoS_getEvidence` serves them,
//! and `xone_equivocations_total{kind}` counts them.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        Mutex,
    },
};

use alloy_primitives::{hex, Address};
use serde_json::{json, Value};
use xone_primitives::{ecrecover, Header, Vote};

pub const MAX_FILES: usize = 256;
pub const MAX_BYTES: u64 = 16 << 20;
/// Rounds of proposals kept to detect a second one (the BFT vote pool keeps about as many).
pub const PROPOSAL_WINDOW: u64 = 900;
/// Proposals kept, over all rounds.
const PROPOSALS_MAX: usize = 8192;

static VOTES: AtomicU64 = AtomicU64::new(0);
static PROPOSALS: AtomicU64 = AtomicU64::new(0);

/// `(vote, proposal)` evidence recorded since start.
pub fn counts() -> (u64, u64) {
    (VOTES.load(Relaxed), PROPOSALS.load(Relaxed))
}

/// The evidence directory and the recent proposals by `(round, author)`.
pub struct Evidence {
    dir: PathBuf,
    proposals: Mutex<BTreeMap<(u64, Address), Header>>,
}

fn vote_signer(v: &Vote) -> Option<Address> {
    let d = xone_consensus::v2::cert::vote_digest(&v.proposed_block_info, v.gap_number);
    ecrecover(&d, &v.signature).ok()
}

impl Evidence {
    /// Evidence under `datadir`/xone/evidence.
    pub fn new(datadir: &Path) -> Self {
        Self {
            dir: datadir.join("xone").join("evidence"),
            proposals: Mutex::default(),
        }
    }

    /// Two votes of one signer for two blocks in one round. Returns the file written.
    pub fn record_votes(&self, round: u64, signer: Address, a: &Vote, b: &Vote) -> Option<PathBuf> {
        VOTES.fetch_add(1, Relaxed);
        let item = |v: &Vote| {
            json!({
                "blockHash": format!("{:#x}", v.proposed_block_info.hash),
                "blockNumber": format!("{:#x}", v.proposed_block_info.number),
                "gapNumber": format!("{:#x}", v.gap_number),
                "rlp": format!("0x{}", hex::encode(alloy_rlp::encode(v))),
                "recovered": vote_signer(v).map(|s| format!("{s:#x}")),
            })
        };
        self.write("vote", round, signer, [item(a), item(b)])
    }

    /// A verified V2 header: a second header of the same round sealed by the same author is a
    /// double proposal and is written with the first. Returns the file written.
    pub fn observe_header(&self, h: &Header) -> Option<PathBuf> {
        let round = h.extra_fields_v2().ok()?.round;
        // The author is the coinbase: header verification recovers a V2 seal over
        // v2_sig_hash (or with the hybrid scheme on a pq-devnet chain) and refuses a header
        // whose coinbase is not that signer, so the coinbase is the verified author of every
        // verified V2 header, classical or hybrid.
        let author = h.coinbase;
        let first = {
            let mut g = self.proposals.lock().unwrap_or_else(|e| e.into_inner());
            let keep = round.saturating_sub(PROPOSAL_WINDOW);
            if g.first_key_value().is_some_and(|((r, _), _)| *r < keep) {
                *g = g.split_off(&(keep, Address::ZERO));
            }
            match g.get(&(round, author)) {
                Some(f) if f.hash() == h.hash() => return None,
                Some(f) => f.clone(),
                None => {
                    if g.len() < PROPOSALS_MAX {
                        g.insert((round, author), h.clone());
                    }
                    return None;
                }
            }
        };
        PROPOSALS.fetch_add(1, Relaxed);
        let item = |x: &Header| {
            json!({
                "blockHash": format!("{:#x}", x.hash()),
                "blockNumber": format!("{:#x}", x.number),
                "rlp": format!("0x{}", hex::encode(alloy_rlp::encode(x))),
                "recovered": Some(format!("{:#x}", x.coinbase)),
            })
        };
        self.write("proposal", round, author, [item(&first), item(h)])
    }

    fn write(&self, kind: &str, round: u64, signer: Address, items: [Value; 2]) -> Option<PathBuf> {
        let ev = json!({
            "kind": kind,
            "round": format!("{round:#x}"),
            "signer": format!("{signer:#x}"),
            "items": items,
            "observedAt": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        });
        eprintln!("WARN: {kind} equivocation by {signer:#x} in round {round}: evidence kept");
        std::fs::create_dir_all(&self.dir).ok()?;
        let path = self
            .dir
            .join(format!("{round:020}-{kind}-{signer:#x}.json"));
        std::fs::write(&path, serde_json::to_vec_pretty(&ev).ok()?).ok()?;
        self.bound();
        Some(path)
    }

    /// Drops the oldest files (lowest round first) past the bounds.
    fn bound(&self) {
        let mut files = self.files();
        let mut total: u64 = files.iter().map(|(_, n)| *n).sum();
        while files.len() > MAX_FILES || total > MAX_BYTES {
            let (p, n) = files.remove(0);
            let _ = std::fs::remove_file(p);
            total = total.saturating_sub(n);
        }
    }

    /// `(path, bytes)` of each evidence file, by name (round first).
    fn files(&self) -> Vec<(PathBuf, u64)> {
        let mut v: Vec<(PathBuf, u64)> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().extension().is_some_and(|x| x == "json"))
            .map(|e| (e.path(), e.metadata().map_or(0, |m| m.len())))
            .collect();
        v.sort();
        v
    }

    /// The evidence of round `from_round` and later, oldest first.
    pub fn list(&self, from_round: u64) -> Vec<Value> {
        self.files()
            .into_iter()
            .filter_map(|(p, _)| serde_json::from_slice::<Value>(&std::fs::read(p).ok()?).ok())
            .filter(|v| {
                v["round"]
                    .as_str()
                    .and_then(|r| u64::from_str_radix(r.trim_start_matches("0x"), 16).ok())
                    .is_some_and(|r| r >= from_round)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, B256};
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};

    fn key(n: u8) -> k256::ecdsa::SigningKey {
        k256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap()
    }

    fn sign(k: &k256::ecdsa::SigningKey, digest: &B256) -> Bytes {
        let (sig, rec) = k.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let mut b = sig.to_bytes().to_vec();
        b.push(rec.to_byte());
        b.into()
    }

    fn addr_of(k: &k256::ecdsa::SigningKey) -> Address {
        Address::from_public_key(k.verifying_key())
    }

    fn tmp() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "xone-evidence-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    fn header(k: &k256::ecdsa::SigningKey, round: u64, tx_root: u8) -> Header {
        let f = ExtraFieldsV2 {
            round,
            quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::repeat_byte(1),
                    round: round - 1,
                    number: 99,
                },
                signatures: vec![],
                gap_number: 0,
            },
        };
        let mut extra = vec![2u8];
        alloy_rlp::Encodable::encode(&f, &mut extra);
        let mut h = Header {
            number: 100,
            extra_data: extra.into(),
            tx_root: B256::repeat_byte(tx_root),
            ..Header::default()
        };
        h.coinbase = addr_of(k);
        h.validator = sign(k, &h.v2_sig_hash());
        h
    }

    /// Both kinds: the file holds both items, each recovering to the signer, and the list reads it.
    #[test]
    fn equivocation_evidence_verifies_on_its_own() {
        let dir = tmp();
        let ev = Evidence::new(&dir);
        let k = key(7);
        let me = addr_of(&k);
        let vote = |hash: u8| {
            let info = BlockInfo {
                hash: B256::repeat_byte(hash),
                round: 5,
                number: 50,
            };
            let sig = sign(&k, &xone_consensus::v2::cert::vote_digest(&info, 0));
            Vote {
                proposed_block_info: info,
                signature: sig,
                gap_number: 0,
            }
        };
        let p = ev.record_votes(5, me, &vote(0xa), &vote(0xb)).unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        assert_eq!(v["kind"], "vote");
        for it in v["items"].as_array().unwrap() {
            assert_eq!(it["recovered"], format!("{me:#x}"));
        }
        // a proposal seen twice (the same hash) is not evidence; a second hash is
        let a = header(&k, 9, 1);
        assert!(ev.observe_header(&a).is_none());
        assert!(ev.observe_header(&a).is_none());
        assert!(
            ev.observe_header(&header(&key(8), 9, 2)).is_none(),
            "another author"
        );
        let p = ev.observe_header(&header(&k, 9, 3)).unwrap();
        let v: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        assert_eq!(v["kind"], "proposal");
        let items = v["items"].as_array().unwrap();
        assert_ne!(items[0]["blockHash"], items[1]["blockHash"]);
        for it in items {
            assert_eq!(it["recovered"], format!("{me:#x}"));
            let raw = hex::decode(it["rlp"].as_str().unwrap()).unwrap();
            let h: Header = alloy_rlp::Decodable::decode(&mut raw.as_slice()).unwrap();
            assert_eq!(ecrecover(&h.v2_sig_hash(), &h.validator).unwrap(), me);
        }
        assert_eq!(ev.list(0).len(), 2);
        assert_eq!(ev.list(6).len(), 1);
        let (votes, proposals) = counts();
        assert!(votes >= 1 && proposals >= 1);
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---- V2 header sealed over v2_sig_hash, as the producer and import verifier do ----
    /// A V2 header sealed the way the producer and the import verifier do it: over
    /// `v2_sig_hash` (full extra + validators + penalties), not the V1 `seal_hash`.
    fn v2_header(k: &k256::ecdsa::SigningKey, round: u64, tx_root: u8) -> Header {
        header(k, round, tx_root)
    }

    /// Checks one recorded double proposal: the file is on disk and listed, it names the leader,
    /// and each item decodes to its header and recovers to the leader over the V2 seal digest.
    fn assert_v2_double_proposal(ev: &Evidence, p: &Path, me: Address, a: &Header, b: &Header) {
        assert!(p.is_file(), "evidence file persisted");
        let v: Value = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        assert_eq!(v["kind"], "proposal");
        assert_eq!(v["signer"], format!("{me:#x}"));
        let items = v["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let mut hashes: Vec<String> = items
            .iter()
            .map(|it| it["blockHash"].as_str().unwrap().to_string())
            .collect();
        hashes.sort();
        let mut want = vec![format!("{:#x}", a.hash()), format!("{:#x}", b.hash())];
        want.sort();
        assert_eq!(hashes, want);
        for it in items {
            assert_eq!(it["recovered"], format!("{me:#x}"));
            let raw = hex::decode(it["rlp"].as_str().unwrap()).unwrap();
            let h: Header = alloy_rlp::Decodable::decode(&mut raw.as_slice()).unwrap();
            assert_eq!(h.coinbase, me);
            if h.validator.len() == 65 {
                assert_eq!(ecrecover(&h.v2_sig_hash(), &h.validator).unwrap(), me);
            }
        }
        assert!(
            ev.list(0)
                .iter()
                .any(|e| e["kind"] == "proposal" && e["signer"] == format!("{me:#x}")),
            "XDPoS_getEvidence lists the double proposal"
        );
    }

    #[test]
    fn hunt_h39_double_proposal_with_real_v2_seals_is_recorded() {
        let dir = tmp();
        let ev = Evidence::new(&dir);
        let k = key(7);
        let me = addr_of(&k);
        let a = v2_header(&k, 9, 1);
        let b = v2_header(&k, 9, 3);
        assert_ne!(a.hash(), b.hash());
        // The seal is a real V2 seal: it recovers to the leader over v2_sig_hash, and recovery
        // over the V1 seal_hash names some other address.
        assert_eq!(ecrecover(&a.v2_sig_hash(), &a.validator).unwrap(), me);
        assert_ne!(ecrecover(&a.seal_hash(), &a.validator).ok(), Some(me));
        let before = counts().1;
        assert!(ev.observe_header(&a).is_none());
        // the same header again is not a second proposal
        assert!(ev.observe_header(&a).is_none());
        // another leader in the same round is not a double proposal
        assert!(ev.observe_header(&v2_header(&key(8), 9, 2)).is_none());
        let p = ev.observe_header(&b).expect(
            "two different V2 blocks sealed by the same leader in round 9 must be recorded as a double proposal",
        );
        assert_v2_double_proposal(&ev, &p, me, &a, &b);
        assert!(counts().1 > before, "proposal equivocation counted");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A hybrid seal (ECDSA half then ML-DSA) is longer than 65 bytes, so no ECDSA recovery of
    /// the seal bytes works; the verified coinbase still names the leader, and a second header
    /// of the same round by the same leader is recorded, counted and persisted.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn hunt_h39_double_proposal_with_hybrid_seals_is_recorded() {
        let dir = tmp();
        let ev = Evidence::new(&dir);
        let k = key(7);
        let me = addr_of(&k);
        let hybrid = |tx_root: u8| {
            let mut h = v2_header(&k, 9, tx_root);
            let mut v = h.validator.to_vec();
            v.extend(std::iter::repeat_n(0x5a, 3_309));
            h.validator = v.into();
            h
        };
        let a = hybrid(1);
        let b = hybrid(3);
        assert_eq!(a.validator.len(), 3_374);
        assert_ne!(a.hash(), b.hash());
        assert!(ecrecover(&a.v2_sig_hash(), &a.validator).is_err());
        let before = counts().1;
        assert!(ev.observe_header(&a).is_none());
        let p = ev
            .observe_header(&b)
            .expect("two hybrid-sealed V2 blocks of one leader in one round are recorded");
        assert_v2_double_proposal(&ev, &p, me, &a, &b);
        assert!(counts().1 > before, "proposal equivocation counted");
        let _ = std::fs::remove_dir_all(dir);
    }
}
