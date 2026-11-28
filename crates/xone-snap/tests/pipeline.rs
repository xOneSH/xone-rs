#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! GAP-1207, GAP-1213: storage, bytecode and heal requests overlap (several in flight, answers out of
//! order), a peer timing out costs only that request, and every proof is checked as before.

use alloy_primitives::{keccak256, Bytes, B256, U256};
use std::collections::{BTreeMap, VecDeque};
use xone_snap::{
    client::*,
    codec::*,
    server::*,
    testkit::{addr, flat_state, Loopback},
};
use xone_state::{trie::flat_root, FlatRead, FlatWrite, MemFlat};

fn server(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>) -> Server {
    Server::new(Snapshot::from_flat(flat, codes.clone()), Limits::default())
}

fn small() -> Config {
    Config {
        request_bytes: 32 * 1024,
        // the request counts of these runs were made with geth's client count
        codes: 84,
        ..Config::default()
    }
}

type Tamper = fn(Message) -> Message;

/// A source with `depth` requests in flight, served by one loopback server. Answers come back in
/// an order that is not the order of the requests (every other one from the back of the queue).
struct Pipe {
    inner: Loopback,
    depth: usize,
    queue: VecDeque<Message>,
    served: usize,
    /// The most requests that were out at once.
    most: usize,
    /// Requests (by count served) that time out instead of being answered.
    timeouts: Vec<usize>,
    /// From this count served on, every request times out (a peer that went silent).
    silent_from: Option<usize>,
    /// Changes the answer of the request with this count.
    tamper: Option<(usize, Tamper)>,
    reported: Vec<u64>,
    /// Requests of each kind that were answered or timed out: account, storage, code, node.
    asked: [usize; 4],
    /// The kind (index of `asked`) of each request served, in order.
    kinds: Vec<usize>,
    canceled: usize,
}

impl Pipe {
    fn new(flat: &MemFlat, codes: &BTreeMap<B256, Bytes>, depth: usize) -> Self {
        Self {
            inner: Loopback::new(server(flat, codes)),
            depth,
            queue: VecDeque::new(),
            served: 0,
            most: 0,
            timeouts: Vec::new(),
            silent_from: None,
            tamper: None,
            reported: Vec::new(),
            asked: [0; 4],
            kinds: Vec::new(),
            canceled: 0,
        }
    }
}

impl PeerSource for Pipe {
    fn exchange(&mut self, req: Message) -> Result<Message, PeerError> {
        self.inner.exchange(req)
    }
    fn depth(&self) -> usize {
        self.depth
    }
    fn submit(&mut self, req: Message) {
        self.queue.push_back(req);
        self.most = self.most.max(self.queue.len());
    }
    fn poll(&mut self) -> Option<(u64, Result<Message, PeerError>)> {
        let req = if self.served % 2 == 1 {
            self.queue.pop_back()?
        } else {
            self.queue.pop_front()?
        };
        self.served += 1;
        let n = self.served;
        let kind = match &req {
            Message::GetAccountRange(_) => Some(0),
            Message::GetStorageRanges(_) => Some(1),
            Message::GetByteCodes(_) => Some(2),
            Message::GetTrieNodes(_) => Some(3),
            _ => None,
        };
        if let Some(k) = kind {
            self.asked[k] += 1;
            self.kinds.push(k);
        }
        let id = req.id();
        if self.timeouts.contains(&n) || self.silent_from.is_some_and(|s| n >= s) {
            return Some((id, Err(PeerError::Timeout)));
        }
        let mut r = self.inner.exchange(req);
        if let (Some((at, f)), Ok(m)) = (self.tamper, &mut r) {
            if at == n {
                *m = f(m.clone());
            }
        }
        Some((id, r))
    }
    fn report_request(&mut self, id: u64, _: &Fault) {
        self.reported.push(id);
    }
    fn cancel(&mut self) {
        self.canceled += 1;
        self.queue.clear();
    }
}

fn assert_synced(store: &StateStore, flat: &MemFlat, codes: &BTreeMap<B256, Bytes>) {
    let want = flat_root(flat);
    assert_eq!(store.progress.verified, Some(want));
    assert_eq!(store.accounts.len(), flat.accounts().count());
    let slots: usize = store.storage.values().map(BTreeMap::len).sum();
    let flat_slots: usize = flat.accounts().map(|(a, _)| flat.slots(a).count()).sum();
    assert_eq!(slots, flat_slots);
    assert_eq!(&store.codes, codes);
    assert_eq!(store.snapshot().root(), want);
}

#[test]
fn overlapping_requests_download_the_exact_state() {
    let (flat, codes) = flat_state(3_000);
    let mut serial = Loopback::new(server(&flat, &codes));
    sync(
        &mut StateStore::new(flat_root(&flat)),
        &mut serial,
        &small(),
    )
    .unwrap();

    let mut p = Pipe::new(&flat, &codes, 6);
    let mut store = StateStore::new(flat_root(&flat));
    sync(&mut store, &mut p, &small()).unwrap();
    assert_synced(&store, &flat, &codes);
    assert!(
        p.most >= 3,
        "storage requests overlapped (most in flight: {})",
        p.most
    );
    assert!(p.reported.is_empty(), "no answer was bad");
    // the same data is fetched in about the same number of requests: nothing is asked twice
    let (s, c) = (p.asked[1], p.asked[2]);
    assert!(s > 0 && c > 0, "storage {s}, code {c}");
    let (total, serial_total) = (p.inner.log.len(), serial.log.len());
    assert!(
        total <= serial_total + 2 * 6,
        "{total} requests against {serial_total} one at a time"
    );
    assert!(p.canceled >= 2, "each phase leaves nothing queued");
}

/// #2848: with requests in flight, bytecodes are fetched beside the storage (geth fetches both at
/// once), not only after the last storage answer; every code is still fetched once and checked.
#[test]
fn codes_are_fetched_beside_the_storage() {
    let (flat, codes) = flat_state(3_000);
    let mut p = Pipe::new(&flat, &codes, 8);
    let mut store = StateStore::new(flat_root(&flat));
    sync(&mut store, &mut p, &small()).unwrap();
    assert_synced(&store, &flat, &codes);
    let last_storage = p.kinds.iter().rposition(|k| *k == 1).unwrap();
    let first_code = p.kinds.iter().position(|k| *k == 2).unwrap();
    assert!(
        first_code < last_storage,
        "first code request at {first_code}, last storage request at {last_storage}"
    );
    assert!(p.reported.is_empty(), "no answer was bad");
}

/// A source with one request in flight is the old one-at-a-time run.
#[test]
fn depth_one_is_the_sequential_run() {
    let (flat, codes) = flat_state(1_200);
    let mut p = Pipe::new(&flat, &codes, 1);
    let mut store = StateStore::new(flat_root(&flat));
    sync(&mut store, &mut p, &small()).unwrap();
    assert_synced(&store, &flat, &codes);
    assert_eq!(
        p.most, 0,
        "nothing was submitted: every request went through exchange"
    );
}

/// GAP-1213: a request that times out is asked again; what the others delivered stays, and the
/// run still ends at the exact root.
#[test]
fn a_timeout_costs_one_request_and_keeps_the_progress() {
    let (flat, codes) = flat_state(3_000);
    let mut clean = Pipe::new(&flat, &codes, 6);
    sync(&mut StateStore::new(flat_root(&flat)), &mut clean, &small()).unwrap();
    let clean_total = clean.inner.log.len();

    let mut p = Pipe::new(&flat, &codes, 6);
    // timeouts early, in the middle and near the end of the run
    p.timeouts = vec![2, 3, clean.served / 2, clean.served - 1];
    let mut store = StateStore::new(flat_root(&flat));
    sync(&mut store, &mut p, &small()).unwrap();
    assert_synced(&store, &flat, &codes);
    assert_eq!(
        p.reported.len(),
        4,
        "each timeout is reported once, to its request"
    );
    // the answers served are the clean run's plus nothing that was repeated: a timeout re-asks
    // its own request only
    assert!(
        p.inner.log.len() <= clean_total + 1,
        "{} served against {clean_total} in a clean run",
        p.inner.log.len()
    );
}

/// A peer that goes silent ends the run with a peer error after the limit, and everything stored
/// until then is kept: a second run over the same store asks only for what is missing.
#[test]
fn a_silent_peer_stops_the_run_but_not_the_progress() {
    let (flat, codes) = flat_state(3_000);
    let want = flat_root(&flat);
    let mut store = StateStore::new(want);
    let mut p = Pipe::new(&flat, &codes, 4);
    p.silent_from = Some(12);
    let e = sync(&mut store, &mut p, &small()).unwrap_err();
    assert_eq!(e, SyncError::Peer(PeerError::Timeout));
    let kept = store.accounts.len();
    let slots: usize = store.storage.values().map(BTreeMap::len).sum();
    assert!(
        kept > 0 && slots > 0,
        "{kept} accounts and {slots} slots are kept"
    );
    let mut again = Pipe::new(&flat, &codes, 4);
    sync(&mut store, &mut again, &small()).unwrap();
    assert_synced(&store, &flat, &codes);
    let mut fresh = Pipe::new(&flat, &codes, 4);
    sync(&mut StateStore::new(want), &mut fresh, &small()).unwrap();
    assert!(
        again.inner.log.len() < fresh.inner.log.len(),
        "the resumed run asked for {} requests, a fresh one {}",
        again.inner.log.len(),
        fresh.inner.log.len()
    );
}

fn flip_slot(m: Message) -> Message {
    match m {
        Message::StorageRanges(mut r) => {
            if let Some(set) = r.slots.iter_mut().find(|s| !s.is_empty()) {
                set[0].body = Bytes::from(alloy_rlp::encode(U256::from(0xdead_beefu64)));
            }
            Message::StorageRanges(r)
        }
        other => other,
    }
}

fn flip_code(m: Message) -> Message {
    match m {
        Message::ByteCodes(mut r) => {
            if let Some(c) = r.codes.first_mut() {
                *c = Bytes::from_static(b"not the code");
            }
            Message::ByteCodes(r)
        }
        other => other,
    }
}

/// Every proof check is as before: a wrong slot or a wrong code in one of several overlapping
/// answers is refused and reported against its request, nothing of it is stored, and the run goes
/// on to the exact state.
#[test]
fn a_bad_answer_among_overlapping_ones_is_refused() {
    let (flat, codes) = flat_state(3_000);
    let tampers: [(&str, Tamper); 2] = [("storage", flip_slot), ("code", flip_code)];
    for (name, f) in tampers {
        // tamper with each answer in turn: the first one that carries something to change is
        // reported, once, and the run still ends at the exact state
        let mut refused = false;
        for n in 1..=40usize {
            let mut p = Pipe::new(&flat, &codes, 6);
            p.tamper = Some((n, f));
            let mut store = StateStore::new(flat_root(&flat));
            let r = sync(&mut store, &mut p, &small());
            if !p.reported.is_empty() {
                refused = true;
                assert_eq!(p.reported.len(), 1, "{name} at {n}");
                r.unwrap_or_else(|e| panic!("{name} at {n}: {e}"));
                assert_synced(&store, &flat, &codes);
                break;
            }
        }
        assert!(refused, "{name}: a tampered answer was reported");
    }
}

/// A wrong slot value is never stored even when the whole run fails because of it.
#[test]
fn a_tampered_slot_is_not_stored() {
    let (flat, codes) = flat_state(1_500);
    let want = flat_root(&flat);
    let mut store = StateStore::new(want);
    let mut bad = Pipe::new(&flat, &codes, 4);
    bad.tamper = Some((6, flip_slot));
    sync(&mut store, &mut bad, &small()).unwrap();
    let slot_of_flip = U256::from(0xdead_beefu64);
    assert!(
        store
            .storage
            .values()
            .flat_map(|s| s.values())
            .all(|v| *v != slot_of_flip),
        "the forged value was stored"
    );
    assert_synced(&store, &flat, &codes);
}

/// The heal pass overlaps too: a pivot that moved is repaired with several trie-node requests at
/// once, to the exact new state.
#[test]
fn heal_requests_overlap_and_reach_the_new_root() {
    let (flat_a, codes_a) = flat_state(2_000);
    let (mut flat_b, mut codes_b) = flat_state(2_300);
    for i in (0..2_000).step_by(13) {
        if let Some(mut a) = flat_b.account(addr(i)) {
            a.nonce += 1;
            flat_b.set_account(addr(i), Some(a));
        }
    }
    let slot = |s: usize| keccak256(format!("slot0-{s}"));
    flat_b.set_slot(addr(0), slot(5), U256::from(123_456u64));
    codes_b.insert(keccak256(b"unused"), Bytes::from_static(b"unused"));
    let (root_a, root_b) = (flat_root(&flat_a), flat_root(&flat_b));
    let mut store = StateStore::new(root_a);
    sync(&mut store, &mut Pipe::new(&flat_a, &codes_a, 6), &small()).unwrap();
    store.set_root(root_b);
    let mut p = Pipe::new(&flat_b, &codes_b, 6);
    let cfg = Config {
        nodes: 8, // several requests for the changed paths
        ..small()
    };
    sync(&mut store, &mut p, &cfg).unwrap();
    assert_eq!(store.progress.verified, Some(root_b));
    assert_eq!(store.snapshot().root(), root_b);
    assert!(p.asked[3] >= 2, "{} trie-node requests", p.asked[3]);
}
