//! snap/1 and xpre/1 served from the node's retained state window (`spec/snap/`).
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

use alloy_primitives::{Bytes, B256};
use tokio::sync::mpsc::Receiver;
use xone_net::{eth::Message as Eth, peers::Peers, rlpx::PeerId, rlpx::Sub};
use xone_snap::{
    codec::Message,
    preimage::{self, Preimages},
    server::{byte_codes_from, empty_reply, Admission, Handled, Limits},
};
use xone_sync::mdbx::{rowsnap, snapserve};
use xone_sync::store::Store;

use super::core::Core;

pub struct SnapServer {
    core: Arc<Core>,
    peers: Peers,
    admission: Admission,
    start: Instant,
    /// `--p2p.maxupload`: snap answers count against it.
    budget: Option<Arc<super::upload_budget::UploadBudget>>,
    /// A peer refused more than [`Limits::strikes`] times in a row: its session is closed once
    /// the empty answer of that request is sent ([`Self::run`]).
    close: Option<PeerId>,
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
        Self {
            core,
            peers,
            admission: Admission::new(Limits::default()),
            start: Instant::now(),
            budget: None,
            close: None,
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
                if let Some(h) = self.admission.check(peer, now, &msg) {
                    let m = match h {
                        Handled::Reply(m) | Handled::RateExceeded { reply: m, .. } => m,
                        // ADR-007 Q15: repeated refusals disconnect; the empty answer still goes
                        // first, so the peer moves on at once
                        Handled::Disconnect => {
                            self.close = Some(peer);
                            empty
                        }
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
                    self.admission.release(peer, body.len(), t0.elapsed());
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
                                self.admission.release(peer, m.encode().len(), t0.elapsed());
                                m
                            }
                            _ => {
                                self.admission.release(peer, 0, t0.elapsed());
                                empty
                            }
                        }
                    }
                    None => {
                        self.admission.release(peer, 0, t0.elapsed());
                        empty
                    }
                };
                let body = reply.encode();
                super::upload_budget::charge(self.budget.as_deref(), body.len());
                (reply.code(), body)
            }
            Sub::Xpre => {
                let preimage::Message::Get(req) = preimage::Message::decode(code, body).ok()?
                else {
                    return None;
                };
                // preimage lookups pay the snap rate budget and the upload budget;
                // over either the request is dropped
                if !super::upload_budget::allows(self.budget.as_deref())
                    || self.admission.admit(peer, now).is_err()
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
                self.admission.release(peer, body.len(), t0.elapsed());
                super::upload_budget::charge(self.budget.as_deref(), body.len());
                (m.code(), body)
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
            if let Some(p) = self.close.take() {
                let _ = self
                    .peers
                    .disconnect(&p, xone_net::rlpx::DisconnectReason::UselessPeer);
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
mod budget_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_primitives::{keccak256, B512, KECCAK256_EMPTY};
    use xone_snap::{codec::GetByteCodes, preimage::GetPreimages};

    fn server(tag: &str) -> (SnapServer, std::path::PathBuf) {
        let d = std::env::temp_dir().join(format!("xone-snap-budget-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let (spec, g) = (net.spec().unwrap(), net.genesis().unwrap());
        let core = Arc::new(Core::open(spec, &g, &d.join("xone"), 0).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("snap-budget", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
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
        let full = s.admission.tokens();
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
        assert!(
            s.admission.tokens() < full,
            "a served bytecode answer is charged"
        );
        // far below zero, so the refill between two calls does not lift it
        s.admission.set_tokens(-(1 << 50));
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
        s.admission.set_tokens(full);
        assert!(ask_pre(&mut s).is_some());
        assert!(
            s.admission.tokens() < full,
            "a served preimage answer is charged"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// a peer that spent the rate bucket and is refused more than `strikes` times in a row still
    /// gets the empty answer, and the refusal that passes the limit closes its session.
    #[test]
    fn repeated_refusals_disconnect_the_peer() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (mut s, d) = server("strikes");
        let peer = B512::repeat_byte(5);
        let req = codes(1);
        let mut silent = 0;
        for _ in 0..4 {
            s.admission
                .release(peer, 1 << 50, std::time::Duration::ZERO);
            if rt
                .block_on(s.answer(peer, Sub::Snap, req.code(), &req.encode()))
                .is_none()
            {
                silent += 1;
            }
        }
        assert_eq!(
            silent, 0,
            "a refused request was dropped silently instead of answered empty"
        );
        assert_eq!(s.close, Some(peer), "the fourth refusal closes the session");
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
