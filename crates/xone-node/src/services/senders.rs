//! Transaction senders recovered ahead of execution on worker threads that live as long as the node
//! (geth `SenderCacher`, `core/sender_cacher.go:104`; `insertChain` recovers the senders of the whole
//! batch before it executes it, `core/blockchain.go:2526`). The chain service gives every body that
//! arrives to [`Senders::warm`] while the blocks before it execute; the import takes an ordered
//! stream of fully decoded transactions ([`Senders::stream`]) so execution of transaction *i*
//! can start as soon as its sender is known. [`Senders::of`] still returns only the
//! addresses, for tests and callers that do not stream.
//!
//! A held result is what `tx::decode` recovers from the same bytes, so it is never wrong, only
//! early; a transaction that does not decode is never held. The stream decodes each body once
//! (using a held sender when one is ready) and reports a bad signature at that transaction index.

use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicUsize, Ordering},
        mpsc, Arc, Mutex, PoisonError,
    },
};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use xone_executor::{tx, ExecError, Tx, TxError};
use xone_primitives::{signer_cache, Header};

/// Transactions per job.
const CHUNK: usize = 256;
/// ponytail: warming stops while this many transactions wait for a thread (about 25 blocks of
/// 20,000), so a peer that floods bodies costs no more than that; the import recovers the rest.
const MAX_QUEUED: usize = 500_000;
/// ponytail: the held results are dropped when this many are held (results of blocks that were not
/// imported: a refused answer, a block another peer gave first). An LRU if that ever matters.
const MAX_HELD: usize = 1 << 20;
/// Most QC signatures warmed per unverified header, whatever the core count: 16
/// headers ahead (`SENDERS_AHEAD`) then fill at most one `signer_cache` generation, and an honest
/// mainnet QC (about 73 signatures) is still warmed in full on a host of 19 cores or more.
pub const MAX_QC_WARM: usize = signer_cache::CAPACITY / 16;

type Job = Box<dyn FnOnce() + Send>;

struct Shared {
    chain_id: u64,
    held: Mutex<HashMap<B256, Address>>,
    queued: AtomicUsize,
}

impl Shared {
    fn held(&self) -> std::sync::MutexGuard<'_, HashMap<B256, Address>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn recover(&self, raw: &[u8]) -> Option<Address> {
        // a network wrapper is not a block transaction: no decode and no KZG work for it
        if tx::is_network_wrapper(raw) {
            return None;
        }
        tx::decode_stored(raw, self.chain_id, None)
            .ok()
            .map(|t| t.from)
    }
}

pub struct Senders {
    shared: Arc<Shared>,
    jobs: mpsc::Sender<Job>,
    workers: usize,
}

impl Senders {
    /// One worker per core, as geth's `NewTxSenderCacher(runtime.NumCPU())`.
    pub fn new(chain_id: u64) -> Self {
        let threads = xone_primitives::cpus::cpus();
        Self::with_threads(chain_id, threads)
    }

    pub fn with_threads(chain_id: u64, threads: usize) -> Self {
        let (jobs, rx) = mpsc::channel::<Job>();
        let rx = Arc::new(Mutex::new(rx));
        let workers = (0..threads)
            .filter(|i| {
                let rx = rx.clone();
                std::thread::Builder::new()
                    .name(format!("senders-{i}"))
                    .spawn(move || {
                        loop {
                            let job = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
                            let Ok(job) = job else { return };
                            // a job that panics loses its results, not the worker: the import recovers them
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
                        }
                    })
                    .is_ok()
            })
            .count();
        Self {
            shared: Arc::new(Shared {
                chain_id,
                held: Mutex::new(HashMap::new()),
                queued: AtomicUsize::new(0),
            }),
            jobs,
            workers,
        }
    }

    fn run(&self, job: Job) {
        if self.workers == 0 {
            return job();
        }
        if let Err(mpsc::SendError(job)) = self.jobs.send(job) {
            job();
        }
    }

    /// Starts the recovery of `raws` (consensus encodings) and returns at once.
    pub fn warm(&self, raws: Vec<Bytes>) {
        let s = &self.shared;
        // reserve the slots atomically, so concurrent callers cannot pass the bound together
        let n = raws.len();
        if n == 0
            || s.queued
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |q| {
                    (q + n <= MAX_QUEUED).then_some(q + n)
                })
                .is_err()
        {
            return;
        }
        for part in raws.chunks(CHUNK) {
            let (s, part) = (s.clone(), part.to_vec());
            self.run(Box::new(move || {
                // a transaction warmed twice (on arrival, then ahead of its import) is recovered once
                let done: Vec<_> = part
                    .iter()
                    .map(|raw| (keccak256(raw), raw))
                    .filter(|(h, _)| !s.held().contains_key(h))
                    .filter_map(|(h, raw)| Some((h, s.recover(raw)?)))
                    .collect();
                let mut held = s.held();
                if held.len() + done.len() > MAX_HELD {
                    held.clear();
                }
                held.extend(done);
                drop(held);
                s.queued.fetch_sub(part.len(), Ordering::Relaxed);
            }));
        }
    }

    /// Recovers the seal signer of `h` into `signer_cache` on the workers, so the import thread's
    /// header check only looks it up. `v2` is `None` for a V1 seal, else the `bind_bal` rule of
    /// its V2 digest. The cache key is the exact digest and signature, so the verdict stays the
    /// import thread's: a forged seal caches a different signer (or nothing) and is still refused.
    pub fn warm_seal(&self, h: Header, v2: Option<bool>) {
        self.run(Box::new(move || {
            let _ = match v2 {
                None => h.v1_signer(),
                Some(bind_bal) => h.v2_signer_with(bind_bal),
            };
            // and the QC signatures of a V2 header (about 2/3 of the masternodes per block); the
            // import thread's `verify_qc` then finds them cached. The header is not verified yet,
            // so no more than `verify_qc`'s first batch is warmed: `verify_qc` recovers that much
            // anyway before it refuses a QC of outsiders, and recovers the rest of
            // an honest QC itself, in parallel batches. [`MAX_QC_WARM`] caps it on large hosts.
            if v2.is_some() {
                if let Ok(f) = h.extra_fields_v2() {
                    use xone_consensus::v2::cert;
                    let qc = &f.quorum_cert;
                    let digest = cert::qc_digest(qc);
                    let first_batch =
                        (xone_primitives::cpus::cpus() * cert::BATCH_PER_WORKER).min(MAX_QC_WARM);
                    for sig in qc.signatures.iter().take(first_batch) {
                        let _ = signer_cache::recover(&digest, sig);
                    }
                }
            }
        }));
    }

    /// The senders of `raws` in order: the warmed ones, the rest recovered now on the workers (after
    /// the warm jobs queued before them, whose results they take). `None` when one does not decode.
    pub fn of(&self, raws: &[Bytes]) -> Option<Vec<Address>> {
        let hashes: Vec<B256> = raws.iter().map(keccak256).collect();
        let mut out: Vec<Option<Address>> = {
            let mut held = self.shared.held();
            hashes.iter().map(|h| held.remove(h)).collect()
        };
        let missing: Vec<usize> = (0..raws.len()).filter(|i| out[*i].is_none()).collect();
        let (tx, rx) = mpsc::channel();
        for part in missing.chunks(CHUNK) {
            let items: Vec<(usize, B256, Bytes)> = part
                .iter()
                .map(|i| (*i, hashes[*i], raws[*i].clone()))
                .collect();
            let (s, tx) = (self.shared.clone(), tx.clone());
            self.run(Box::new(move || {
                for (i, h, raw) in items {
                    // the guard of `held()` must be gone before the recovery; held across
                    // it (a temporary lives to the end of its statement) it ran the workers one
                    // at a time, and a full block's senders took as long as on one thread
                    let early = s.held().remove(&h);
                    let a = early.or_else(|| s.recover(&raw));
                    let _ = tx.send((i, a));
                }
            }));
        }
        drop(tx);
        for (i, a) in rx {
            out[i] = a;
        }
        out.into_iter().collect()
    }

    /// Recovers and decodes `raws` on the workers, one transaction at a time, in block order.
    /// Execution can pull transaction *i* as soon as it is ready. A held sender skips
    /// the secp recovery; the rest of the decode still runs once. `homestead` is the rule of
    /// the block, the same flag `run_block` uses; `profile` is the frame-transaction profile of the block's rules,
    /// and `pq_tx` its PQ transaction rule ([`xone_evm::spec::pq_tx_at`], [`tx::decode_rules`]).
    pub fn stream(
        &self,
        raws: &[Bytes],
        homestead: bool,
        profile: xone_evm::frame::Profile,
        pq_tx: bool,
    ) -> TxStream {
        let hashes: Vec<B256> = raws.iter().map(keccak256).collect();
        let early: Vec<Option<Address>> = {
            let mut held = self.shared.held();
            hashes.iter().map(|h| held.remove(h)).collect()
        };
        let (tx, rx) = mpsc::channel();
        let total = raws.len();
        for part in (0..total).collect::<Vec<_>>().chunks(CHUNK) {
            let items: Vec<(usize, B256, Bytes, Option<Address>)> = part
                .iter()
                .map(|&i| (i, hashes[i], raws[i].clone(), early[i]))
                .collect();
            let (s, tx) = (self.shared.clone(), tx.clone());
            self.run(Box::new(move || {
                for (i, h, raw, known) in items {
                    let known = known.or_else(|| s.held().remove(&h));
                    let t = if tx::is_network_wrapper(&raw) {
                        Err(tx::network_wrapper_in_block())
                    } else {
                        tx::decode_rules(&raw, s.chain_id, known, homestead, profile, pq_tx).map(
                            |mut t| {
                                t.recover_authorities();
                                t
                            },
                        )
                    };
                    let _ = tx.send((i, t));
                }
            }));
        }
        drop(tx);
        TxStream {
            rx,
            buf: HashMap::new(),
            next: 0,
            total,
        }
    }
}

/// Ordered stream of transactions recovered by [`Senders::stream`].
pub struct TxStream {
    rx: mpsc::Receiver<(usize, Result<Tx, TxError>)>,
    buf: HashMap<usize, Result<Tx, TxError>>,
    next: usize,
    total: usize,
}

impl TxStream {
    /// Number of transactions in the block (including ones not yet received).
    pub fn total(&self) -> usize {
        self.total
    }

    /// Append recovered transactions to `txs` until it holds index `up_to` (inclusive).
    /// A bad signature at index *k* returns [`ExecError::Tx`] with that index; earlier
    /// transactions already sit in `txs`.
    pub fn fill(&mut self, txs: &mut Vec<Tx>, up_to: usize) -> Result<(), ExecError> {
        if self.total == 0 {
            return Ok(());
        }
        let last = up_to.min(self.total - 1);
        while txs.len() <= last {
            let i = self.next;
            if i >= self.total {
                return Err(ExecError::Unsupported("sender recovery stopped"));
            }
            let item = if let Some(v) = self.buf.remove(&i) {
                v
            } else {
                loop {
                    match self.rx.recv() {
                        Ok((j, v)) if j == i => break v,
                        Ok((j, v)) => {
                            self.buf.insert(j, v);
                        }
                        Err(_) => {
                            return Err(ExecError::Unsupported("sender recovery stopped"));
                        }
                    }
                }
            };
            self.next += 1;
            let t = item.map_err(|error| ExecError::Tx { index: i, error })?;
            txs.push(t);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use alloy_rlp::Encodable;
    use secp256k1::{Message, SecretKey};

    /// A signed legacy EIP-155 transfer of `nonce` on chain 2040, and its signer.
    fn signed(nonce: u64) -> (Bytes, Address) {
        let key = SecretKey::from_secret_bytes([7u8; 32]).unwrap();
        let pk = key.public_key().serialize_uncompressed();
        let signer = Address::from_slice(&keccak256(&pk[1..])[12..]);
        let fields = |v: u64, r: U256, s: U256| {
            let mut p = vec![];
            nonce.encode(&mut p);
            1u64.encode(&mut p);
            21_000u64.encode(&mut p);
            Address::repeat_byte(1).encode(&mut p);
            U256::from(1).encode(&mut p);
            Bytes::new().encode(&mut p);
            v.encode(&mut p);
            r.encode(&mut p);
            s.encode(&mut p);
            let mut out = vec![];
            alloy_rlp::Header {
                list: true,
                payload_length: p.len(),
            }
            .encode(&mut out);
            out.extend(p);
            out
        };
        let digest = keccak256(fields(2040, U256::ZERO, U256::ZERO));
        let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
            Message::from_digest(digest.0),
            &key,
        );
        let (id, rs) = sig.serialize_compact();
        let v = 35 + 2 * 2040 + u64::from(u8::from(id));
        let (r, s) = (
            U256::from_be_slice(&rs[..32]),
            U256::from_be_slice(&rs[32..]),
        );
        (Bytes::from(fields(v, r, s)), signer)
    }

    /// Warmed or not, with workers or none, the answer is the sequential `tx::decode`'s; a body with
    /// one transaction that does not decode is `None`; nothing stays held once the import took it.
    #[test]
    fn senders_are_those_of_the_sequential_decode() {
        let txs: Vec<(Bytes, Address)> = (0..600).map(signed).collect();
        let raws: Vec<Bytes> = txs.iter().map(|t| t.0.clone()).collect();
        let want: Vec<Address> = txs.iter().map(|t| t.1).collect();
        let seq: Vec<Address> = raws
            .iter()
            .map(|r| tx::decode(r, 2040).unwrap().from)
            .collect();
        assert_eq!(seq, want);
        for threads in [0, 1, 4] {
            let s = Senders::with_threads(2040, threads);
            assert_eq!(s.of(&raws).unwrap(), want);
            // warmed twice (on arrival, then ahead of the import): the same answer
            s.warm(raws[..300].to_vec());
            s.warm(raws[..300].to_vec());
            assert_eq!(s.of(&raws).unwrap(), want);
            // one worker runs the jobs in order, so the import takes every warmed result (with more,
            // a warm job still running when the import recovers the same transaction leaves its
            // result held until `MAX_HELD`)
            let ordered = threads <= 1;
            assert!(!ordered || s.shared.held().is_empty());
            let mut bad = raws.clone();
            bad[450] = Bytes::from_static(&[0xc1, 0x80]);
            s.warm(bad.clone());
            assert_eq!(s.of(&bad), None);
            assert!(!ordered || s.shared.held().is_empty());
            // signed for chain 2040: another chain recovers none
            assert_eq!(Senders::with_threads(1, threads).of(&raws[..1]), None);
        }
    }

    /// A body with a bad signature at index k fails at k; the earlier transactions are yielded.
    #[test]
    fn a_bad_signature_fails_at_that_index() {
        let txs: Vec<(Bytes, Address)> = (0..16).map(signed).collect();
        let want: Vec<Address> = txs.iter().map(|t| t.1).collect();
        let mut raws: Vec<Bytes> = txs.iter().map(|t| t.0.clone()).collect();
        // A well-formed legacy list with r = s = 0: recover_at refuses the signature.
        let mut payload = vec![];
        7u64.encode(&mut payload);
        1u64.encode(&mut payload);
        21_000u64.encode(&mut payload);
        Address::repeat_byte(1).encode(&mut payload);
        U256::from(1).encode(&mut payload);
        Bytes::new().encode(&mut payload);
        37u64.encode(&mut payload);
        U256::ZERO.encode(&mut payload);
        U256::ZERO.encode(&mut payload);
        let mut bad = vec![];
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut bad);
        bad.extend(payload);
        raws[7] = Bytes::from(bad);
        for threads in [0, 1, 4] {
            let mut stream = Senders::with_threads(2040, threads).stream(
                &raws,
                true,
                xone_evm::frame::Profile::Hegota0,
                false,
            );
            let mut got = Vec::new();
            stream.fill(&mut got, 6).unwrap();
            assert_eq!(got.iter().map(|t| t.from).collect::<Vec<_>>(), want[..7]);
            let err = stream.fill(&mut got, 7).unwrap_err();
            assert!(
                matches!(err, ExecError::Tx { index: 7, .. }),
                "threads={threads}: {err:?}"
            );
            assert_eq!(got.len(), 7);
        }
    }

    /// A blob-type transaction in network-wrapper form is not a block transaction: the stream fails
    /// at its index with the wrapper error (no decode, no KZG work), and the warm-up recovers none.
    #[test]
    fn a_network_wrapper_in_a_body_fails_at_its_index() {
        let (raw, _) = signed(0);
        // 0x03 || rlp([[..payload..], [], [], []]): only the outer shape is read
        let mut wrapped = vec![0x03, 0xc5, 0xc1, 0x80];
        wrapped.extend_from_slice(&[alloy_rlp::EMPTY_LIST_CODE; 3]);
        let raws = vec![raw, Bytes::from(wrapped)];
        for threads in [0, 1, 4] {
            let mut stream = Senders::with_threads(2040, threads).stream(
                &raws,
                true,
                xone_evm::frame::Profile::Hegota0,
                false,
            );
            let mut got = Vec::new();
            match stream.fill(&mut got, 1) {
                Err(ExecError::Tx {
                    index: 1,
                    error: tx::TxError::Rlp(msg),
                }) => assert!(msg.contains("network wrapper"), "threads={threads}: {msg}"),
                other => panic!("threads={threads}: {other:?}"),
            }
            assert_eq!(got.len(), 1);
            assert_eq!(Senders::with_threads(2040, threads).of(&raws), None);
        }
    }

    /// a warm batch that would pass `MAX_QUEUED` is dropped and reserves nothing.
    #[test]
    fn a_warm_past_the_bound_is_dropped() {
        let s = Senders::with_threads(2040, 0);
        s.shared.queued.store(MAX_QUEUED - 1, Ordering::Relaxed);
        let (raw, _) = signed(0);
        s.warm(vec![raw.clone(), raw]);
        assert_eq!(s.shared.queued.load(Ordering::Relaxed), MAX_QUEUED - 1);
        assert!(s.shared.held().is_empty());
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(16))]
        /// Callers that start together on a barrier never reserve more than `MAX_QUEUED`
        /// slots between them (the check and the reservation are one atomic step).
        #[test]
        fn prop_concurrent_warms_never_pass_the_bound(threads in 2usize..9, room in 1usize..64) {
            let s = Arc::new(Senders::with_threads(2040, 1));
            // the only worker waits, so the reserved slots stay reserved
            let (release, hold) = mpsc::channel::<()>();
            s.run(Box::new(move || {
                let _ = hold.recv();
            }));
            s.shared.queued.store(MAX_QUEUED - room, Ordering::Relaxed);
            let (raw, _) = signed(0);
            let start = Arc::new(std::sync::Barrier::new(threads));
            let hs: Vec<_> = (0..threads)
                .map(|_| {
                    let (s, start, raw) = (s.clone(), start.clone(), raw.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        for _ in 0..room {
                            s.warm(vec![raw.clone()]);
                        }
                    })
                })
                .collect();
            for h in hs {
                h.join().unwrap();
            }
            let queued = s.shared.queued.load(Ordering::Relaxed);
            drop(release);
            proptest::prop_assert_eq!(queued, MAX_QUEUED);
        }
    }
}
