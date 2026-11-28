//! The storage tries of a `--state.disk` snap download, built while the slots download (GAP-1225).
//!
//! An account whose slots are all written (the slot writer says so after its commit) is hashed by
//! a pool of threads that read its slots from the store (read transactions only) and build its
//! rows in one pass ([`rowbuild`]); a large account is built in parts (the node at each position of
//! `depth` nibbles) on all of them. The rows go back to the slot writer, the store's one writer
//! during the download ([`Sink`]): round 2 had builders that wrote themselves, and the download's
//! writes waited for their transactions; a first try here wrote them to a file of their own and
//! the verify step spent longer reading them back than hashing them. In the DUP_SORT `TrieNodes`
//! (GAP-1224) each storage trie is its own nested tree, so an account written out of key order
//! splits no other account's pages, and its rows go in as appended duplicates.
//!
//! At the verify step an account built at its current generation keeps its rows and its root
//! ([`super::trierows::rebuild_parallel_with`]); only the account trie and the others are built.
//! Nothing is trusted that was not before: every storage root goes into the account trie, whose root
//! must be the pivot's. Every account the download writes to gets a new generation, and so does
//! one whose slots a heal, a snap/2 catch-up or a delete changes; its rows are deleted in the same
//! write, and a build of an older generation is never written.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Condvar, Mutex, PoisonError,
    },
    thread::JoinHandle,
};

use alloy_primitives::{B256, U256};
use alloy_trie::{nodes::RlpNode, Nibbles};
use xone_db::mdbx::{prefix_end, Env, MdbxError, Wr, T};
use xone_state::{
    mpt::STORAGE_PREFIX,
    rowbuild::{self, Row},
};

use super::trierows::{join_parts, part_nibbles};

type R<V> = Result<V, MdbxError>;

/// Built rows the slot writer has not taken yet, at most (each holds the rows of an account or a
/// part, a few MB): builders wait for room.
const BUILT_QUEUE: usize = 64;

/// One build job: an account whole, or one part of a large one.
#[derive(Clone, Copy)]
enum Job {
    Whole {
        ha: B256,
        gen: u64,
    },
    Part {
        ha: B256,
        gen: u64,
        part: usize,
        depth: usize,
    },
}

/// What a builder hands the slot writer.
pub struct Built {
    ha: B256,
    gen: u64,
    /// The part and the part nibbles; `None` for an account built whole.
    part: Option<(usize, usize)>,
    node: Option<RlpNode>,
    rows: Vec<Row>,
}

#[derive(Default)]
struct State {
    queue: VecDeque<Job>,
    /// Jobs taken and not yet handed over.
    busy: usize,
    /// The current generation of each account the download wrote to.
    gens: HashMap<B256, u64>,
    /// Accounts whose rows are in the store: (generation, storage root).
    built: HashMap<B256, (u64, B256)>,
    /// Large accounts whose parts are queued as their slots download: (generation, parts queued).
    queued: HashMap<B256, (u64, usize)>,
    stop: bool,
}

struct Shared {
    st: Mutex<State>,
    /// Work queued, or the queue drained.
    changed: Condvar,
    failed: AtomicBool,
    next_gen: AtomicU64,
}

fn lock<V>(m: &Mutex<V>) -> std::sync::MutexGuard<'_, V> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The builders of one download.
pub struct Prebuild {
    shared: Arc<Shared>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    rx: Mutex<Option<mpsc::Receiver<Built>>>,
}

impl Prebuild {
    /// Starts `workers` builders over the store `chain`.
    pub fn start(chain: Arc<Env>, workers: usize) -> Self {
        let shared = Arc::new(Shared {
            st: Mutex::new(State::default()),
            changed: Condvar::new(),
            failed: AtomicBool::new(false),
            next_gen: AtomicU64::new(1),
        });
        let (tx, rx) = mpsc::sync_channel(BUILT_QUEUE);
        let mut threads = Vec::new();
        for i in 0..workers.max(1) {
            let (chain, sh, tx) = (chain.clone(), shared.clone(), tx.clone());
            if let Ok(t) = std::thread::Builder::new()
                .name(format!("snap-prebuild-{i}"))
                .spawn(move || work(&chain, &sh, &tx))
            {
                threads.push(t);
            }
        }
        Self {
            shared,
            threads: Mutex::new(threads),
            rx: Mutex::new(Some(rx)),
        }
    }

    /// What the builders hand over, for the slot writer (once).
    pub fn sink(self: &Arc<Self>) -> Option<Sink> {
        lock(&self.rx).take().map(|rx| Sink {
            pre: self.clone(),
            rx,
            parts: HashMap::new(),
        })
    }

    /// The slots of `ha` change: what was built of it is void (the caller deletes its rows in the
    /// same write).
    pub fn touch(&self, ha: &B256) -> u64 {
        let g = self.shared.next_gen.fetch_add(1, Ordering::Relaxed);
        let mut st = lock(&self.shared.st);
        st.gens.insert(*ha, g);
        st.built.remove(ha);
        st.queued.remove(ha);
        g
    }

    /// Every build is void (the state tables were cleared).
    pub fn touch_all(&self) {
        let g = self.shared.next_gen.fetch_add(1, Ordering::Relaxed);
        let mut st = lock(&self.shared.st);
        st.built.clear();
        st.queue.clear();
        st.queued.clear();
        for v in st.gens.values_mut() {
            *v = g;
        }
    }

    fn current(&self, ha: &B256, gen: u64) -> bool {
        lock(&self.shared.st).gens.get(ha) == Some(&gen)
    }

    /// The slots of `ha` at generation `gen` are written up to the start of part `upto` of
    /// 16^`depth` (`usize::MAX`: all of them): build what was not queued yet, whole when `depth`
    /// is 0. A large account downloads in key order, so a part below its cursor is final and is
    /// built while the rest downloads (GAP-1228). Never blocks.
    pub fn complete(&self, ha: B256, gen: u64, depth: usize, upto: usize) {
        let mut st = lock(&self.shared.st);
        if st.stop || st.gens.get(&ha) != Some(&gen) {
            return;
        }
        if depth == 0 {
            st.queue.push_back(Job::Whole { ha, gen });
        } else {
            let n = 1usize << (4 * depth);
            let from = match st.queued.get(&ha) {
                Some((g, k)) if *g == gen => *k,
                _ => 0,
            };
            let upto = upto.min(n).max(from);
            st.queue.extend((from..upto).map(|part| Job::Part {
                ha,
                gen,
                part,
                depth,
            }));
            st.queued.insert(ha, (gen, upto));
        }
        drop(st);
        self.shared.changed.notify_all();
    }

    /// Waits until every queued job is built and handed over (the slot writer takes what is
    /// handed over when it settles).
    pub fn drain(&self) {
        let mut st = lock(&self.shared.st);
        while !st.stop && (!st.queue.is_empty() || st.busy > 0) {
            st = self
                .shared
                .changed
                .wait(st)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Stops the builders and gives the accounts whose rows are in the store at their current
    /// generation, with their storage roots. Call after the slot writer settled.
    pub fn finish(&self) -> HashMap<B256, B256> {
        self.stop();
        if self.shared.failed.load(Ordering::Relaxed) {
            return HashMap::new();
        }
        let st = lock(&self.shared.st);
        st.built
            .iter()
            .filter(|(ha, (g, _))| st.gens.get(*ha) == Some(g))
            .map(|(ha, (_, root))| (*ha, *root))
            .collect()
    }

    fn stop(&self) {
        lock(&self.shared.st).stop = true;
        self.shared.changed.notify_all();
        for t in lock(&self.threads).drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for Prebuild {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The slot writer's end: writes what the builders handed over, in its own transactions.
pub struct Sink {
    pre: Arc<Prebuild>,
    rx: mpsc::Receiver<Built>,
    /// The parts of large accounts handed over and not yet written (written in part order, so that
    /// each account's rows go in as appended duplicates), with the nodes of those written.
    parts: HashMap<B256, Parts>,
}

struct Parts {
    gen: u64,
    depth: usize,
    next: usize,
    waiting: BTreeMap<usize, (Option<RlpNode>, Vec<Row>)>,
    refs: Vec<Option<RlpNode>>,
}

impl Sink {
    /// Writes into `tx` what was handed over so far, up to about `rows` rows (`None`: until nothing
    /// is left), and gives how many builds it took. A build of a generation that is not current is
    /// dropped. The budget keeps a transaction that carries slots or codes short: those are what
    /// the download waits for (GAP-1228).
    pub fn write(&mut self, tx: &Wr, rows: Option<usize>) -> R<usize> {
        let (mut n, mut written) = (0, 0usize);
        while rows.is_none_or(|r| written < r) {
            let Ok(b) = self.rx.try_recv() else {
                break;
            };
            n += 1;
            written += b.rows.len();
            self.take(tx, b)?;
        }
        Ok(n)
    }

    fn take(&mut self, tx: &Wr, b: Built) -> R<()> {
        if !self.pre.current(&b.ha, b.gen) {
            self.parts.remove(&b.ha);
            return Ok(());
        }
        let Some((part, depth)) = b.part else {
            tx.put_ordered(T::TrieNodes, b.rows.iter().map(|(k, v)| (k, v)))?;
            self.record(b.ha, b.gen, rowbuild::root_of(b.node.as_ref()));
            return Ok(());
        };
        let n = 1usize << (4 * depth);
        let fresh = || Parts {
            gen: b.gen,
            depth,
            next: 0,
            waiting: BTreeMap::new(),
            refs: vec![None; n],
        };
        let ps = self.parts.entry(b.ha).or_insert_with(fresh);
        if ps.gen != b.gen {
            // the parts of an older generation: their rows go, this one starts over
            *ps = fresh();
            let p = prefix(&b.ha);
            tx.del_range(T::TrieNodes, &p, prefix_end(&p).as_deref())?;
        }
        ps.waiting.insert(part, (b.node, b.rows));
        while let Some((node, rows)) = ps.waiting.remove(&ps.next) {
            tx.put_ordered(T::TrieNodes, rows.iter().map(|(k, v)| (k, v)))?;
            ps.refs[ps.next] = node;
            ps.next += 1;
        }
        if ps.next < n {
            return Ok(());
        }
        let Some(ps) = self.parts.remove(&b.ha) else {
            return Ok(());
        };
        let mut top = Vec::new();
        if let Some(root) = join_parts(&b.ha, ps.refs, ps.depth, &mut top) {
            tx.put_ordered(T::TrieNodes, top.iter().map(|(k, v)| (k, v)))?;
            self.record(b.ha, b.gen, root);
        } else {
            // not a branch above the parts: the account is built whole at the verify step
            let p = prefix(&b.ha);
            tx.del_range(T::TrieNodes, &p, prefix_end(&p).as_deref())?;
        }
        Ok(())
    }

    fn record(&self, ha: B256, gen: u64, root: B256) {
        let mut st = lock(&self.pre.shared.st);
        if st.gens.get(&ha) == Some(&gen) {
            st.built.insert(ha, (gen, root));
        }
    }
}

/// The `TrieNodes` prefix of the storage trie of `ha`.
pub fn prefix(ha: &B256) -> Vec<u8> {
    [&[STORAGE_PREFIX][..], ha.as_slice()].concat()
}

/// Builders wait for work until stopped; a queued job of a stopped pool is dropped (its account is
/// built at the verify step).
fn work(chain: &Env, sh: &Shared, out: &mpsc::SyncSender<Built>) {
    loop {
        let job = {
            let mut st = lock(&sh.st);
            loop {
                if st.stop {
                    return;
                }
                if let Some(j) = st.queue.pop_front() {
                    st.busy += 1;
                    break j;
                }
                st = sh.changed.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
        };
        let r = build(chain, job).map(|b| out.send(b).is_ok());
        let mut st = lock(&sh.st);
        st.busy -= 1;
        match r {
            Ok(true) => {}
            Ok(false) => st.stop = true,
            Err(e) => {
                if !sh.failed.swap(true, Ordering::Relaxed) {
                    eprintln!(
                        "snap: storage tries not prebuilt ({e}); they are built at the verify step"
                    );
                }
                st.stop = true;
            }
        }
        drop(st);
        sh.changed.notify_all();
    }
}

/// The leaves of the slots in `[from, to)` (keys of `HashedStorages`).
fn leaves(chain: &Env, from: Vec<u8>, to: Option<Vec<u8>>) -> R<Vec<(Nibbles, Vec<u8>)>> {
    const PAGE: usize = 8_192;
    let rd = chain.read()?;
    let mut out = Vec::new();
    let mut at = from;
    loop {
        let page = rd.range_limit(T::HashedStorages, &at, to.as_deref(), PAGE)?;
        let last = page.len() == PAGE;
        if let Some((k, _)) = page.last() {
            at = [k.as_slice(), &[0]].concat();
        }
        for (k, v) in &page {
            if v.len() > 32 || k.len() != 64 {
                return Err(MdbxError::corrupted());
            }
            let value = U256::from_be_slice(v);
            if !value.is_zero() {
                out.push((
                    Nibbles::unpack(B256::from_slice(&k[32..])),
                    alloy_rlp::encode(value),
                ));
            }
        }
        if !last {
            return Ok(out);
        }
    }
}

fn build(chain: &Env, job: Job) -> R<Built> {
    Ok(match job {
        Job::Whole { ha, gen } => {
            let leaves = leaves(chain, ha.to_vec(), prefix_end(ha.as_slice()))?;
            let mut rows = Vec::new();
            let node =
                rowbuild::subtrie_rows(&prefix(&ha), &Nibbles::default(), &leaves, &mut rows);
            Built {
                ha,
                gen,
                part: None,
                node,
                rows,
            }
        }
        Job::Part {
            ha,
            gen,
            part,
            depth,
        } => {
            let n = 1usize << (4 * depth);
            let bound = |q: usize| [ha.as_slice(), &part_nibbles(q, depth).pack()].concat();
            let to = if part + 1 < n {
                Some(bound(part + 1))
            } else {
                prefix_end(ha.as_slice())
            };
            let leaves = leaves(chain, bound(part), to)?;
            let mut rows = Vec::new();
            let node = rowbuild::subtrie_rows(
                &prefix(&ha),
                &part_nibbles(part, depth),
                &leaves,
                &mut rows,
            );
            Built {
                ha,
                gen,
                part: Some((part, depth)),
                node,
                rows,
            }
        }
    })
}
