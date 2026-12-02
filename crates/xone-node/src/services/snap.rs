//! snap/1, xpre/1 and xpre/2 served from the node's retained state window (`spec/snap/`).
//!
//! A request names a state root. The node answers it when the root is the state root of a canonical
//! block inside its retained window. Ranges, proofs and trie nodes are read from paged table walks
//! and streamed path proofs: serving a small range does not allocate memory proportional to
//! the whole state, and the chain lock is held only long enough to clone the environment. Any other
//! root is answered empty, as geth answers a root it does not hold. xpre/1 answers the address or
//! slot behind a hashed key from the preimage table.
//!
//! One task serves every peer in arrival order, so at most one request is in work.

use std::{sync::Arc, time::Instant};

use alloy_primitives::{Bytes, B256, B512};
use tokio::sync::mpsc::Receiver;
use xone_net::{eth::Message as Eth, peers::Peers, rlpx::PeerId, rlpx::Sub};
use xone_snap::{
    codec::Message,
    les,
    preimage::{self, Preimages},
    server::{byte_codes_from, empty_reply, Handled, Limits, Reject},
    witness,
};
use xone_sync::mdbx::{rowsnap, snapserve};
use xone_sync::store::Store;

use super::core::Core;

pub struct SnapServer {
    core: Arc<Core>,
    peers: Peers,
    limits: Limits,
    active: Vec<B512>,
    tokens: i128,
    last_ms: u64,
    strikes: Strikes,
    start: Instant,
    wit: witness::Server,
    les: les::Server,
    /// `--p2p.maxupload`: snap answers count against it.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
}

/// Entries kept in the strike map before old ones go.
const MAX_STRIKE_PEERS: usize = 1024;
/// A strike older than this is forgotten when the map is full.
const STRIKE_TTL_MS: u64 = 60_000;

/// Refused requests per peer, with the time of the last one. Bounded: a peer that was refused
/// and left does not keep its entry for the life of the process.
#[derive(Default)]
struct Strikes(std::collections::HashMap<B512, (u32, u64)>);

impl Strikes {
    /// Counts one refusal of `peer` and returns its count.
    fn hit(&mut self, peer: B512, now_ms: u64) -> u32 {
        if !self.0.contains_key(&peer) && self.0.len() >= MAX_STRIKE_PEERS {
            self.0
                .retain(|_, (_, last)| now_ms.saturating_sub(*last) < STRIKE_TTL_MS);
            if self.0.len() >= MAX_STRIKE_PEERS {
                if let Some(old) = self.0.iter().min_by_key(|(_, (_, l))| *l).map(|(k, _)| *k) {
                    self.0.remove(&old);
                }
            }
        }
        let e = self.0.entry(peer).or_insert((0, now_ms));
        e.0 += 1;
        e.1 = now_ms;
        e.0
    }

    fn clear(&mut self, peer: &B512) {
        self.0.remove(peer);
    }
}

/// one second of serving time costs this many seconds of the byte rate, so the serving
/// task is busy at most about 1 / (1 + WORK_WEIGHT) of the time on answers that send little.
const WORK_WEIGHT: i128 = 4;

/// Rate tokens one answer costs: its bytes, or [`WORK_WEIGHT`] times the byte rate for the time it
/// took, whichever is larger.
fn cost(sent: usize, took: std::time::Duration, bytes_per_sec: u64) -> i128 {
    let bytes = i128::try_from(sent).unwrap_or(i128::MAX);
    let work = i128::try_from(took.as_millis())
        .unwrap_or(i128::MAX)
        .saturating_mul(i128::from(bytes_per_sec))
        .saturating_mul(WORK_WEIGHT)
        / 1000;
    bytes.max(work)
}

/// Blocks below the head a node on disk state serves snap/1 for: a mainnet pivot stays in
/// it for about 15 minutes; the window of a request is built once per head from the changesets.
pub(crate) const DISK_WINDOW: u64 = 448;

/// One request of a peer: the capability, the code relative to it and the body.
pub type Request = (PeerId, Sub, u64, Bytes);

fn root_of(m: &Message) -> Option<B256> {
    match m {
        Message::GetAccountRange(r) => Some(r.root),
        Message::GetStorageRanges(r) => Some(r.root),
        Message::GetTrieNodes(r) => Some(r.root),
        _ => None,
    }
}

impl SnapServer {
    pub fn new(core: Arc<Core>, peers: Peers) -> Self {
        let limits = Limits::default();
        Self {
            core,
            peers,
            tokens: i128::from(limits.bytes_per_sec),
            limits,
            active: Vec::new(),
            last_ms: 0,
            strikes: Strikes::default(),
            start: Instant::now(),
            wit: witness::Server::new(),
            les: les::Server::new(),
            budget: None,
        }
    }

    /// The canonical block in the snap window whose state root is `root`.
    ///
    /// geth's snap server only holds the last 128 states (the tip and 127
    /// ancestors). A root older than that is answered empty (Hive AccountRange
    /// test 11: genesis after 128+ blocks). `--history.state` may be larger;
    /// this protocol limit stays at 127.
    fn block_of(&self, root: B256) -> Option<(u64, B256)> {
        let h = self.core.hist.read();
        let tip = h.tip_number();
        // a node on disk state serves a block below its head from its changesets: a client
        // keeps its pivot while it downloads, minutes and hundreds of blocks, as geth-XDC serves it
        let window = if self.core.disk_state && !self.core.archive {
            self.core.retention.min(DISK_WINDOW)
        } else {
            self.core.retention.min(127)
        };
        (tip.saturating_sub(window)..=tip).rev().find_map(|n| {
            let x = h.header_at(n)?;
            (x.state_root == root).then(|| (n, x.hash()))
        })
    }

    /// Block hash used to open a snap view for the root of `msg`. A storage-trie root of
    /// `GetTrieNodes` is served from the tip, where the account that owns it lives. An account or
    /// storage range for a root outside the window has no view: it is answered empty without
    /// a state copy.
    fn view_hash_of(&self, msg: &Message) -> Option<B256> {
        let root = root_of(msg)?;
        if let Some((_, hash)) = self.block_of(root) {
            return Some(hash);
        }
        if !matches!(msg, Message::GetTrieNodes(_)) {
            return None;
        }
        let h = self.core.hist.read();
        let x = h.header_at(h.tip_number())?;
        Some(x.hash())
    }

    fn admit(&mut self, peer: B512, now_ms: u64) -> Result<(), Reject> {
        let cap = i128::from(self.limits.bytes_per_sec);
        let gained = i128::from(now_ms.saturating_sub(self.last_ms)) * cap / 1000;
        self.tokens = (self.tokens + gained).min(cap);
        self.last_ms = self.last_ms.max(now_ms);
        let mine = self.active.iter().filter(|p| **p == peer).count();
        if mine >= self.limits.per_peer {
            Err(Reject::PerPeer)
        } else if self.active.len() >= self.limits.sessions {
            Err(Reject::Sessions)
        } else if self.tokens <= 0 {
            Err(Reject::Rate)
        } else {
            self.active.push(peer);
            Ok(())
        }
    }

    /// Ends one admitted request. The rate budget pays for the bytes sent or for the serving time,
    /// whichever is larger: an answer that is small but took long to compute (a whole
    /// state copied and hashed for an empty reply) costs [`WORK_WEIGHT`] times its share of a second
    /// of the byte rate, so a peer cannot keep the one serving task busy for free.
    fn release(&mut self, peer: B512, sent: usize, took: std::time::Duration) {
        if let Some(i) = self.active.iter().position(|p| *p == peer) {
            self.active.swap_remove(i);
        }
        self.tokens = self
            .tokens
            .saturating_sub(cost(sent, took, self.limits.bytes_per_sec));
    }

    fn admit_handle(&mut self, peer: B512, now_ms: u64, msg: &Message) -> Option<Handled> {
        let Some(empty) = empty_reply(msg) else {
            return Some(Handled::Disconnect);
        };
        if let Err(why) = self.admit(peer, now_ms) {
            let n = self.strikes.hit(peer, now_ms);
            return Some(if n > self.limits.strikes {
                self.strikes.clear(&peer);
                Handled::Disconnect
            } else {
                Handled::RateExceeded { reply: empty, why }
            });
        }
        self.strikes.clear(&peer);
        None
    }

    /// `--p2p.maxupload`.
    pub fn with_budget(mut self, b: Option<Arc<super::upload_budget::UploadBudget>>) -> Self {
        self.budget = b;
        self
    }

    async fn answer(&mut self, peer: PeerId, sub: Sub, code: u64, body: &[u8]) -> Option<Eth> {
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (code, body) = match sub {
            Sub::Snap | Sub::Snap2 => {
                // EIP-8189: GetTrieNodes is removed on snap/2; drop the peer.
                if sub == Sub::Snap2
                    && (code == xone_snap::codec::GET_TRIE_NODES
                        || code == xone_snap::codec::TRIE_NODES)
                {
                    let _ = self
                        .peers
                        .disconnect(&peer, xone_net::rlpx::DisconnectReason::ProtocolError);
                    return None;
                }
                let msg = Message::decode(code, body).ok()?;
                let empty = empty_reply(&msg)?;
                if !super::upload_budget::allows(self.budget.as_deref()) {
                    // the budget is spent; the empty answer sends the peer elsewhere
                    return Some(Eth::Sub {
                        sub,
                        code: empty.code(),
                        body: empty.encode().into(),
                    });
                }
                if let Some(h) = self.admit_handle(peer, now, &msg) {
                    let m = match h {
                        Handled::Reply(m) | Handled::RateExceeded { reply: m, .. } => m,
                        Handled::Disconnect => return None,
                    };
                    return Some(Eth::Sub {
                        sub,
                        code: m.code(),
                        body: m.encode().into(),
                    });
                }
                // bytecodes pay the rate budget like every other snap answer
                if let Message::GetByteCodes(r) = &msg {
                    let t0 = Instant::now();
                    let reply = Message::ByteCodes(byte_codes_from(r, |h| self.core.code(*h)));
                    let body = reply.encode();
                    self.release(peer, body.len(), t0.elapsed());
                    super::upload_budget::charge(self.budget.as_deref(), body.len());
                    return Some(Eth::Sub {
                        sub,
                        code: reply.code(),
                        body: body.into(),
                    });
                }
                // the state copy of an in-memory view is part of the work the request costs
                let t0 = Instant::now();
                let reply = match self.view_hash_of(&msg) {
                    Some(hash) => {
                        let core = self.core.clone();
                        let msg = msg.clone();
                        // the view (a state copy, or a disk walk) and the answer are blocking work
                        let answer = tokio::task::spawn_blocking(move || {
                            // Prefer the in-memory retained state (changesets already
                            // rewound). Disk table walks of a non-head root can return
                            // the head tables (Hive AccountRange test 12, GetTrieNodes
                            // test 2).
                            // An in-memory view is shared by every request at this block
                            // (`Core::state_view`): no state copy per request.
                            let (header, disk) =
                                core.chain.with_store(|s| (s.header(hash), s.disk_state()));
                            let rows = match header {
                                Some(h) if !disk => core.state_view(hash, h.state_root).ok(),
                                _ => None,
                            };
                            let view = match rows {
                                Some(v) => SnapAnswer::Rows(v),
                                None => SnapAnswer::Disk(
                                    core.chain.with_store(|s| snapserve::view(s, hash))?,
                                ),
                            };
                            view.handle(&msg)
                        })
                        .await;
                        match answer {
                            Ok(Ok(m)) => {
                                self.release(peer, m.encode().len(), t0.elapsed());
                                m
                            }
                            _ => {
                                self.release(peer, 0, t0.elapsed());
                                empty
                            }
                        }
                    }
                    None => {
                        self.release(peer, 0, t0.elapsed());
                        empty
                    }
                };
                let body = reply.encode();
                super::upload_budget::charge(self.budget.as_deref(), body.len());
                (reply.code(), body)
            }
            Sub::Les => {
                let les::Message::Get(req) = les::Message::decode(code, body).ok()? else {
                    return None;
                };
                let reply = self.les.serve(&req).ok()?;
                let m = les::Message::Answer(reply);
                (m.code(), m.encode())
            }
            Sub::Xpre | Sub::Xpre2 => {
                if code == witness::GET_BLOCK_WITNESS_HASHES {
                    let witness::Message::Get(req) = witness::Message::decode(code, body).ok()?
                    else {
                        return None;
                    };
                    let now = self.start.elapsed().as_millis() as u64;
                    let peer_key = peer.0[0..8]
                        .iter()
                        .fold(0u64, |a, b| a.rotate_left(8) | u64::from(*b));
                    let reply = self.wit.serve(peer_key, now, &req).ok()?;
                    let m = witness::Message::Answer(reply);
                    (m.code(), m.encode())
                } else {
                    let preimage::Message::Get(req) = preimage::Message::decode(code, body).ok()?
                    else {
                        return None;
                    };
                    // preimage lookups pay the snap rate budget and the upload budget;
                    // over either the request is dropped
                    if !super::upload_budget::allows(self.budget.as_deref())
                        || self.admit(peer, now).is_err()
                    {
                        return None;
                    }
                    let t0 = Instant::now();
                    let reply = Preimages {
                        id: req.id,
                        preimages: self.core.chain.with_store(|st| {
                            req.hashes
                                .iter()
                                .take(preimage::MAX_PREIMAGES)
                                .filter_map(|h| st.preimage(*h))
                                .collect()
                        }),
                    };
                    let m = preimage::Message::Answer(reply);
                    let body = m.encode();
                    self.release(peer, body.len(), t0.elapsed());
                    super::upload_budget::charge(self.budget.as_deref(), body.len());
                    (m.code(), body)
                }
            }
        };
        Some(Eth::Sub {
            sub,
            code,
            body: body.into(),
        })
    }

    pub async fn run(mut self, mut rx: Receiver<Request>) {
        while let Some((peer, sub, code, body)) = rx.recv().await {
            if let Some(reply) = self.answer(peer, sub, code, &body).await {
                let _ = self.peers.send(&peer, reply);
            }
        }
    }
}

enum SnapAnswer {
    Rows(std::sync::Arc<rowsnap::RowSnap>),
    Disk(snapserve::DiskSnap),
}

impl SnapAnswer {
    fn handle(
        &self,
        msg: &xone_snap::codec::Message,
    ) -> Result<xone_snap::codec::Message, xone_state::Missing> {
        match self {
            Self::Rows(v) => v.handle(msg),
            Self::Disk(v) => v.handle(msg),
        }
    }
}

#[cfg(test)]
mod work_tests {
    use super::{cost, WORK_WEIGHT};
    use std::time::Duration;

    /// an empty answer that took a second costs WORK_WEIGHT seconds of the byte rate; a
    /// fast answer of many bytes costs its bytes; a fast empty answer costs almost nothing.
    #[test]
    fn audit_sec1295_slow_small_answers_pay_for_serving_time() {
        let rate = 16 * 1024 * 1024u64;
        let r = i128::from(rate);
        assert_eq!(cost(10, Duration::from_secs(1), rate), r * WORK_WEIGHT);
        assert_eq!(
            cost(0, Duration::from_millis(250), rate),
            r * WORK_WEIGHT / 4
        );
        assert_eq!(cost(1_000_000, Duration::ZERO, rate), 1_000_000);
        assert_eq!(cost(0, Duration::ZERO, rate), 0);
        // the full budget of one second refills in one second, so one second of work locks the
        // server out of new requests for WORK_WEIGHT seconds less the one it already holds
        assert!(cost(0, Duration::from_secs(1), rate) > r);
        assert!(cost(usize::MAX, Duration::MAX, u64::MAX) > 0);
    }
}

#[cfg(test)]
mod strike_tests {
    use super::{Strikes, MAX_STRIKE_PEERS, STRIKE_TTL_MS};
    use alloy_primitives::B512;

    /// peers refused once and gone do not grow the map without bound; counts still add up.
    #[test]
    fn strikes_count_and_stay_bounded() {
        let mut s = Strikes::default();
        let a = B512::repeat_byte(1);
        assert_eq!(s.hit(a, 0), 1);
        assert_eq!(s.hit(a, 1), 2);
        s.clear(&a);
        assert_eq!(s.hit(a, 2), 1);
        for i in 0..5000u64 {
            let mut k = [0u8; 64];
            k[..8].copy_from_slice(&i.to_be_bytes());
            s.hit(B512::from(k), 10 + i);
            assert!(s.0.len() <= MAX_STRIKE_PEERS);
        }
        // a later peer after the TTL still fits
        s.hit(B512::repeat_byte(9), 10_000 + STRIKE_TTL_MS);
        assert!(s.0.len() <= MAX_STRIKE_PEERS);
    }
}

#[cfg(test)]
mod budget_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_primitives::{keccak256, KECCAK256_EMPTY};
    use xone_snap::{codec::GetByteCodes, preimage::GetPreimages};

    fn server(tag: &str) -> (SnapServer, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("xone-snap-budget-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let (spec, g) = (net.spec().unwrap(), net.genesis().unwrap());
        let core = Arc::new(Core::open(spec, &g, &d.join("xone"), 0).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("snap-budget", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_slice(&[1; 32]).unwrap(),
        )
        .0;
        (SnapServer::new(core, peers), d)
    }

    fn codes(n: usize) -> Message {
        Message::GetByteCodes(GetByteCodes {
            id: 7,
            hashes: vec![KECCAK256_EMPTY; n],
            bytes: 1 << 20,
        })
    }

    /// bytecode and preimage answers take from the snap rate budget, and a peer over it
    /// gets an empty bytecode answer and no preimage answer.
    #[test]
    fn audit_sec1314_bytecodes_and_preimages_pay_the_rate_budget() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut s, d) = server("rate");
        let peer = B512::repeat_byte(3);
        let full = s.tokens;
        let req = codes(4);
        let ask = |s: &mut SnapServer, m: &Message| {
            rt.block_on(s.answer(peer, Sub::Snap, m.code(), &m.encode()))
        };
        let reply = |e: Option<Eth>| match e {
            Some(Eth::Sub { code, body, .. }) => Message::decode(code, &body).unwrap(),
            other => panic!("no snap answer: {other:?}"),
        };
        match reply(ask(&mut s, &req)) {
            Message::ByteCodes(b) => assert_eq!(b.codes.len(), 4),
            m => panic!("{m:?}"),
        }
        assert!(s.tokens < full, "a served bytecode answer is charged");
        // far below zero, so the refill between two calls does not lift it
        s.tokens = -(1 << 50);
        match reply(ask(&mut s, &req)) {
            Message::ByteCodes(b) => assert!(b.codes.is_empty(), "over the budget: empty"),
            m => panic!("{m:?}"),
        }
        // preimages: refused over the budget, answered and charged under it
        let pre = preimage::Message::Get(GetPreimages {
            id: 1,
            hashes: vec![keccak256(b"x")],
        });
        let ask_pre =
            |s: &mut SnapServer| rt.block_on(s.answer(peer, Sub::Xpre, pre.code(), &pre.encode()));
        assert!(ask_pre(&mut s).is_none());
        s.tokens = full;
        assert!(ask_pre(&mut s).is_some());
        assert!(s.tokens < full, "a served preimage answer is charged");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// an account range for a root that no block of the window has is answered
    /// empty. (The state-copy counter is `#[cfg(test)]` inside xone-sync, so this crate
    /// cannot read it.)
    #[test]
    fn audit_xor_hunt_334_an_unknown_root_copies_no_state() {
        use xone_snap::codec::GetAccountRange;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut s, d) = server("unknown-root");
        let req = Message::GetAccountRange(GetAccountRange {
            id: 3,
            root: B256::repeat_byte(0xab),
            origin: B256::ZERO,
            limit: B256::repeat_byte(0xff),
            bytes: 1 << 20,
        });
        match rt.block_on(s.answer(B512::repeat_byte(4), Sub::Snap, req.code(), &req.encode())) {
            Some(Eth::Sub { code, body, .. }) => match Message::decode(code, &body).unwrap() {
                Message::AccountRange(a) => assert!(a.accounts.is_empty() && a.proof.is_empty()),
                m => panic!("{m:?}"),
            },
            other => panic!("no snap answer: {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// snap/1 requests at one block of an in-memory state share one read view: three account
    /// range requests copy the whole state once, and every answer is the same.
    #[test]
    fn snap_requests_at_one_block_copy_the_state_once() {
        use xone_snap::codec::GetAccountRange;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut s, d) = server("copies");
        let peer = B512::repeat_byte(4);
        let (_, head) = s.core.head();
        let root = s
            .core
            .chain
            .with_store(|st| st.header(head))
            .unwrap()
            .state_root;
        let req = Message::GetAccountRange(GetAccountRange {
            id: 3,
            root,
            origin: B256::ZERO,
            limit: B256::repeat_byte(0xff),
            bytes: 1 << 20,
        });
        assert!(s.core.held_state_view().is_none());
        let mut answers = Vec::new();
        let mut first_view = None;
        for _ in 0..3 {
            match rt.block_on(s.answer(peer, Sub::Snap, req.code(), &req.encode())) {
                Some(Eth::Sub { code, body, .. }) => match Message::decode(code, &body).unwrap() {
                    Message::AccountRange(a) => answers.push(a.accounts.len()),
                    m => panic!("{m:?}"),
                },
                other => panic!("no snap answer: {other:?}"),
            }
            let (h, view) = s
                .core
                .held_state_view()
                .expect("a served request keeps the view of its block");
            assert_eq!((h, view.root()), (head, root));
            // A request that built its own copy would replace the held view.
            match &first_view {
                None => first_view = Some(view),
                Some(v) => assert!(
                    std::sync::Arc::ptr_eq(v, &view),
                    "three requests at one block copy the state once, not once per request"
                ),
            }
        }
        assert!(answers[0] > 0, "the genesis state is served");
        assert!(answers.iter().all(|n| *n == answers[0]));
        let _ = std::fs::remove_dir_all(&d);
    }
}
