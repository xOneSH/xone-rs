//! Optional address-appearance index for `ots_searchTransactionsBefore/After` (#2663).
//!
//! Off by default: no side database is opened and no row is written. With `--ots.index` a hook
//! records, after a block becomes canonical, every address the search matches in it (see
//! [`xone_rpc::ots::touched`]) into `<datadir>/xone/otsindex`; a reorg drops the displaced block.
//! The RPC layer reads the index only while it covers every block from genesis to the head, and
//! scans otherwise, so a half-built index never gives a short page.
//!
//! With `--ots.index.frames` the writer also traces each block and indexes the `from` and `to` of
//! every call frame, internal calls included (Erigon `TracesFromIdx` / `TracesToIdx`), with the
//! transaction position, so the search returns a transaction that reaches the address only
//! through an internal call. A block that cannot be traced (its parent state is pruned) is not
//! written: the covered range stops there and the search scans.

use std::{
    collections::BTreeSet,
    path::Path,
    sync::{
        mpsc::{self, Sender},
        Arc, Mutex, OnceLock,
    },
    thread,
};

use alloy_primitives::{Address, Bytes, B256};
use xone_db::mdbx::Env;

use crate::hooks::{ChainEvent, LiveHooks};

/// `address(20) | number(8)` -> block hash(32).
const ADDR: &str = "addr";
/// `number(8) | hash(32)` -> the addresses written for that block, 20 bytes each.
const BLK: &str = "blk";
/// `lo(8) | hi(8)`: the block range written without a gap.
const META: &str = "meta";
const COVER: &[u8] = b"cover";
/// `address(20) | number(8) | tx index(4)` -> empty: the address is a call-frame `from` or `to`
/// in that transaction (`--ots.index.frames`).
const FRM: &str = "frm";
/// `number(8) | hash(32)` -> the `address(20) | tx index(4)` pairs written to [`FRM`].
const BLKF: &str = "blkf";
/// `1` when the rows were written with call frames, `0` without.
const MODE: &[u8] = b"frames";

/// The call-frame addresses of each transaction of canonical block `(number, hash)`.
pub type FrameSource =
    Box<dyn Fn(u64, B256) -> Result<Vec<BTreeSet<Address>>, String> + Send + Sync>;

enum Job {
    Write {
        number: u64,
        hash: B256,
        txs: Vec<Bytes>,
        receipts: Vec<Bytes>,
    },
    Remove {
        number: u64,
        hash: B256,
    },
    Flush(Sender<()>),
}

pub struct OtsIndex {
    env: Env,
    chain_id: u64,
    tx: Mutex<Option<Sender<Job>>>,
    frames: OnceLock<FrameSource>,
    /// The rows hold call frames (`--ots.index.frames`).
    with_frames: bool,
}

fn key(a: Address, n: u64) -> Vec<u8> {
    [a.as_slice(), &n.to_be_bytes()].concat()
}

impl OtsIndex {
    /// Opens the index. `frames` says whether call frames are indexed; when it differs from the
    /// mode the rows were written with, every row is dropped so the backfill rewrites every block
    /// in the new mode, and the search scans until then.
    pub fn open(datadir: &Path, chain_id: u64, frames: bool) -> Result<Arc<Self>, String> {
        let dir = datadir.join("xone").join("otsindex");
        let env = Env::open(&dir, &[ADDR, BLK, META, FRM, BLKF])
            .map_err(|e| format!("ots index: {e}"))?;
        let want = [u8::from(frames)];
        let wr = env.write().map_err(|e| e.to_string())?;
        let mode = wr.get_in(META, MODE).map_err(|e| e.to_string())?;
        // an index written before the mode existed has no call frames
        if mode.as_deref().unwrap_or(&[0]) != want {
            if wr.get_in(META, COVER).map_err(|e| e.to_string())?.is_some() {
                eprintln!(
                    "ots index: call-frame mode changed; the index is rebuilt by the backfill"
                );
            }
            for t in [ADDR, BLK, FRM, BLKF] {
                wr.clear_in(t).map_err(|e| e.to_string())?;
            }
            wr.del_in(META, COVER).map_err(|e| e.to_string())?;
            wr.put_in(META, MODE, &want).map_err(|e| e.to_string())?;
        }
        wr.commit().map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            env,
            chain_id,
            tx: Mutex::new(None),
            frames: OnceLock::new(),
            with_frames: frames,
        }))
    }

    /// Sets where call frames come from (`--ots.index.frames`). Without it only the transaction
    /// senders, targets and log emitters are indexed.
    pub fn set_frames(&self, src: FrameSource) {
        let _ = self.frames.set(src);
    }

    /// A live hook that queues the writes; import does not wait.
    pub fn hook(self: &Arc<Self>) -> Arc<dyn LiveHooks> {
        let (tx, rx) = mpsc::channel();
        *self.tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
        let me = self.clone();
        let _ = thread::Builder::new()
            .name("ots-index".into())
            .spawn(move || {
                while let Ok(job) = rx.recv() {
                    let r = match job {
                        Job::Flush(d) => {
                            let _ = d.send(());
                            Ok(())
                        }
                        Job::Write {
                            number,
                            hash,
                            txs,
                            receipts,
                        } => me.put(number, hash, &txs, &receipts),
                        Job::Remove { number, hash } => me.remove(number, hash),
                    };
                    if let Err(e) = r {
                        eprintln!("ots index: {e}");
                    }
                }
            });
        Arc::new(Hook(self.clone()))
    }

    fn send(&self, job: Job) {
        if let Some(tx) = self.tx.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = tx.send(job);
        }
    }

    /// Waits until the jobs queued so far are done (tests).
    pub fn flush(&self) {
        let (tx, rx) = mpsc::channel();
        self.send(Job::Flush(tx));
        let _ = rx.recv();
    }

    fn cover(&self) -> Option<(u64, u64)> {
        parse_cover(&self.env.read().ok()?.get_in(META, COVER).ok()??)
    }

    /// Writes the rows of one block and extends the covered range, or restarts it at a gap. With
    /// call frames on, the frame source traces the block first.
    pub fn put(
        &self,
        number: u64,
        hash: B256,
        txs: &[Bytes],
        receipts: &[Bytes],
    ) -> Result<(), String> {
        let frames = match self.frames.get() {
            Some(src) => {
                src(number, hash).map_err(|e| format!("block {number}: call frames: {e}"))?
            }
            None => Vec::new(),
        };
        self.put_frames(number, hash, txs, receipts, &frames)
    }

    /// [`Self::put`] with the call-frame addresses of each transaction already known.
    pub fn put_frames(
        &self,
        number: u64,
        hash: B256,
        txs: &[Bytes],
        receipts: &[Bytes],
        frames: &[BTreeSet<Address>],
    ) -> Result<(), String> {
        let mut addrs = xone_rpc::ots::touched(txs, receipts, self.chain_id);
        let mut pairs = Vec::new();
        for (i, set) in frames.iter().enumerate() {
            let i = u32::try_from(i).map_err(|_| "too many transactions".to_string())?;
            for a in set {
                addrs.insert(*a);
                pairs.push((*a, i));
            }
        }
        let wr = self.env.write().map_err(|e| e.to_string())?;
        // read under the write transaction: the live hook and the backfill both write
        let old = wr
            .get_in(META, COVER)
            .map_err(|e| e.to_string())?
            .and_then(|raw| parse_cover(&raw));
        let cover = match old {
            Some((lo, hi)) if number == hi + 1 => (lo, number),
            Some((lo, hi)) if number <= hi && number >= lo => (lo, hi),
            // the backfill walks down from the bottom of the covered range
            Some((lo, hi)) if number + 1 == lo => (number, hi),
            _ => (number, number),
        };
        let mut blk = Vec::with_capacity(addrs.len() * 20);
        for a in &addrs {
            wr.put_in(ADDR, &key(*a, number), hash.as_slice())
                .map_err(|e| e.to_string())?;
            blk.extend_from_slice(a.as_slice());
        }
        let bk = [&number.to_be_bytes()[..], hash.as_slice()].concat();
        wr.put_in(BLK, &bk, &blk).map_err(|e| e.to_string())?;
        if !pairs.is_empty() {
            let mut blkf = Vec::with_capacity(pairs.len() * 24);
            for (a, i) in &pairs {
                wr.put_in(FRM, &frm_key(*a, number, *i), &[])
                    .map_err(|e| e.to_string())?;
                blkf.extend_from_slice(a.as_slice());
                blkf.extend_from_slice(&i.to_be_bytes());
            }
            wr.put_in(BLKF, &bk, &blkf).map_err(|e| e.to_string())?;
        }
        let c = [cover.0.to_be_bytes(), cover.1.to_be_bytes()].concat();
        wr.put_in(META, COVER, &c).map_err(|e| e.to_string())?;
        wr.commit().map_err(|e| e.to_string())
    }

    /// Drops a reorged block; the covered range ends below it.
    pub fn remove(&self, number: u64, hash: B256) -> Result<(), String> {
        let bk = [&number.to_be_bytes()[..], hash.as_slice()].concat();
        let rd = self.env.read().ok();
        let old = rd.as_ref().and_then(|r| r.get_in(BLK, &bk).ok().flatten());
        let old_f = rd.as_ref().and_then(|r| r.get_in(BLKF, &bk).ok().flatten());
        drop(rd);
        let wr = self.env.write().map_err(|e| e.to_string())?;
        let cover = wr
            .get_in(META, COVER)
            .map_err(|e| e.to_string())?
            .and_then(|raw| parse_cover(&raw));
        for a in old.iter().flat_map(|b| b.chunks_exact(20)) {
            let k = key(Address::from_slice(a), number);
            wr.del_in(ADDR, &k).map_err(|e| e.to_string())?;
        }
        wr.del_in(BLK, &bk).map_err(|e| e.to_string())?;
        for p in old_f.iter().flat_map(|b| b.chunks_exact(24)) {
            let (a, i) = p.split_at(20);
            let i = u32::from_be_bytes(i.try_into().map_err(|_| "bad frame row".to_string())?);
            wr.del_in(FRM, &frm_key(Address::from_slice(a), number, i))
                .map_err(|e| e.to_string())?;
        }
        wr.del_in(BLKF, &bk).map_err(|e| e.to_string())?;
        if let Some((lo, hi)) = cover.filter(|(_, hi)| number <= *hi) {
            let c = [
                lo.to_be_bytes(),
                number.saturating_sub(1).min(hi).to_be_bytes(),
            ]
            .concat();
            wr.put_in(META, COVER, &c).map_err(|e| e.to_string())?;
        }
        wr.commit().map_err(|e| e.to_string())
    }

    /// Fills the index down to block 1 from the blocks the node already holds (#2663): starts at
    /// `head` on an empty index, else below the covered range, and stops at block 1 or at the first
    /// block `fetch` does not return (`(hash, transactions, receipts)` of canonical block `n`).
    /// Returns the number of blocks written. Live blocks keep extending the range at the top while
    /// it runs, so the RPC uses the index once the backfill reaches block 1.
    pub fn backfill(
        &self,
        head: u64,
        fetch: impl Fn(u64) -> Option<(B256, Vec<Bytes>, Vec<Bytes>)>,
    ) -> Result<u64, String> {
        let mut written = 0u64;
        loop {
            let next = match self.cover() {
                None => head,
                Some((lo, _)) => lo.saturating_sub(1),
            };
            if next == 0 {
                return Ok(written);
            }
            let Some((hash, txs, receipts)) = fetch(next) else {
                return Err(format!(
                    "block {next} is not held; the index stays below the head only ({written} blocks written)"
                ));
            };
            self.put(next, hash, &txs, &receipts)?;
            written += 1;
        }
    }

    /// Drops every row and the covered range; the frames mode stays.
    pub fn reset(&self) -> Result<(), String> {
        let wr = self.env.write().map_err(|e| e.to_string())?;
        for t in [ADDR, BLK, FRM, BLKF] {
            wr.clear_in(t).map_err(|e| e.to_string())?;
        }
        wr.del_in(META, COVER).map_err(|e| e.to_string())?;
        wr.commit().map_err(|e| e.to_string())
    }

    /// Whether the rows hold call frames (`--ots.index.frames`).
    pub fn with_frames(&self) -> bool {
        self.with_frames
    }

    /// The block range written without a gap, if any.
    pub fn covered(&self) -> Option<(u64, u64)> {
        self.cover()
    }

    /// Offline build for `xone db ots-index build` (#2663): brings the index to cover blocks 1 to
    /// `head`. `rebuild` drops every row first; a covered range above `head` (a datadir that was
    /// unwound) is dropped too. Otherwise it keeps what is covered: blocks above the range are
    /// added upwards, then blocks below it downwards. `fetch` returns `(hash, transactions,
    /// receipts)` of canonical block `n`; `frames_of` the call-frame addresses of each
    /// transaction (read only with call frames on); `progress(done, total)` runs after each
    /// block. Stops with an error at the first block it cannot read or trace; the blocks written
    /// before it stay, so a rerun continues there. Returns the number of blocks written.
    pub fn build(
        &self,
        head: u64,
        rebuild: bool,
        fetch: impl Fn(u64) -> Option<(B256, Vec<Bytes>, Vec<Bytes>)>,
        frames_of: impl Fn(u64, B256) -> Result<Vec<BTreeSet<Address>>, String>,
        mut progress: impl FnMut(u64, u64),
    ) -> Result<u64, String> {
        if rebuild || self.cover().is_some_and(|(_, hi)| hi > head) {
            self.reset()?;
        }
        let todo = match self.cover() {
            None => head,
            Some((lo, hi)) => (head - hi) + lo.saturating_sub(1),
        };
        let mut done = 0u64;
        let mut step = |n: u64| -> Result<(), String> {
            let Some((hash, txs, receipts)) = fetch(n) else {
                return Err(format!(
                    "block {n} is not held ({done} blocks written; rerun to continue)"
                ));
            };
            let frames = if self.with_frames {
                frames_of(n, hash).map_err(|e| {
                    format!(
                        "block {n}: call frames: {e} ({done} blocks written; rerun to continue)"
                    )
                })?
            } else {
                Vec::new()
            };
            self.put_frames(n, hash, &txs, &receipts, &frames)?;
            done += 1;
            progress(done, todo);
            Ok(())
        };
        match self.cover() {
            None if head >= 1 => step(head)?,
            _ => {}
        }
        if let Some((_, hi)) = self.cover() {
            for n in hi + 1..=head {
                step(n)?;
            }
        }
        while let Some((lo, _)) = self.cover() {
            if lo <= 1 {
                break;
            }
            step(lo - 1)?;
        }
        Ok(done)
    }

    /// See `Chain::ots_index_blocks`. `None` unless the index holds every block up to `head`.
    /// A read transaction with a cursor that stops after `max` rows: a hot address costs one page,
    /// and import does not wait (#2663).
    pub fn blocks(
        &self,
        who: Address,
        start: u64,
        before: bool,
        max: usize,
        head: u64,
    ) -> Option<Vec<u64>> {
        let (lo, hi) = self.cover()?;
        if lo > 1 || hi < head {
            return None;
        }
        let rd = self.env.read().ok()?;
        let nums = |rows: Vec<(Vec<u8>, Vec<u8>)>| -> Vec<u64> {
            rows.iter()
                .filter_map(|(k, _)| Some(u64::from_be_bytes(k.get(20..28)?.try_into().ok()?)))
                .collect()
        };
        if before {
            let to = key(who, start.min(head + 1));
            Some(nums(
                rd.range_rev_limit_in(ADDR, &key(who, 0), &to, max).ok()?,
            ))
        } else {
            let from = key(who, start.checked_add(1)?);
            Some(nums(
                rd.range_limit_in(ADDR, &from, Some(&key(who, u64::MAX)), max)
                    .ok()?,
            ))
        }
    }

    /// The blocks in `[from, to]` in which any of `who` is a call-frame `from` or `to`, a
    /// transaction sender or target, or a log emitter, for `trace_filter` (#2663). `None` unless
    /// the rows hold call frames and cover every block from genesis to `head`: an index without
    /// internal calls would miss traces.
    pub fn trace_blocks(
        &self,
        who: &[Address],
        from: u64,
        to: u64,
        head: u64,
    ) -> Option<BTreeSet<u64>> {
        if !self.with_frames {
            return None;
        }
        let (lo, hi) = self.cover()?;
        if lo > 1 || hi < head {
            return None;
        }
        let rd = self.env.read().ok()?;
        let mut out = BTreeSet::new();
        for a in who {
            let end = to.checked_add(1).map(|t| key(*a, t));
            let rows = rd
                .range_limit_in(ADDR, &key(*a, from), end.as_deref(), usize::MAX)
                .ok()?;
            for (k, _) in rows {
                out.insert(u64::from_be_bytes(k.get(20..28)?.try_into().ok()?));
            }
        }
        Some(out)
    }

    /// The positions of the transactions of block `number` in which `who` is a call-frame `from`
    /// or `to` (`--ots.index.frames`); empty without call frames.
    pub fn frame_txs(&self, who: Address, number: u64) -> Result<Vec<usize>, String> {
        let rd = self.env.read().map_err(|e| format!("ots index: {e}"))?;
        let (from, to) = (frm_key(who, number, 0), frm_key(who, number, u32::MAX));
        let rows = rd
            .range_limit_in(FRM, &from, Some(&to), usize::MAX)
            .map_err(|e| format!("ots index: {e}"))?;
        Ok(rows
            .iter()
            .filter_map(|(k, _)| {
                let i = u32::from_be_bytes(k.get(28..32)?.try_into().ok()?);
                usize::try_from(i).ok()
            })
            .collect())
    }
}

fn frm_key(a: Address, n: u64, i: u32) -> Vec<u8> {
    [a.as_slice(), &n.to_be_bytes(), &i.to_be_bytes()].concat()
}

fn parse_cover(raw: &[u8]) -> Option<(u64, u64)> {
    let lo = u64::from_be_bytes(raw.get(0..8)?.try_into().ok()?);
    let hi = u64::from_be_bytes(raw.get(8..16)?.try_into().ok()?);
    Some((lo, hi))
}

/// `xone db ots-index build` over an opened datadir: the index of `core`'s chain, with call
/// frames when `frames`, brought to cover blocks 1 to the head. Returns the index and the number
/// of blocks written. `progress(done, total)` runs after each block.
pub fn build_offline(
    core: &crate::services::core::Core,
    frames: bool,
    rebuild: bool,
    datadir: &Path,
    progress: impl FnMut(u64, u64),
) -> Result<(Arc<OtsIndex>, u64), String> {
    let idx = OtsIndex::open(datadir, core.spec.chain_id, frames)?;
    let head = core.head().0;
    let n = idx.build(
        head,
        rebuild,
        |n| {
            let hash = core.canonical_hash(n)?;
            let (body, receipts) = core.records(n, hash)?;
            Some((hash, body.transactions, receipts))
        },
        |_, hash| crate::trace_store::frame_addresses(core, hash),
        progress,
    )?;
    Ok((idx, n))
}

struct Hook(Arc<OtsIndex>);

impl LiveHooks for Hook {
    fn on_block(&self, ev: ChainEvent<'_>) {
        self.0.send(if ev.removed {
            Job::Remove {
                number: ev.number,
                hash: ev.hash,
            }
        } else {
            Job::Write {
                number: ev.number,
                hash: ev.hash,
                txs: ev.transactions.to_vec(),
                receipts: ev.receipts.to_vec(),
            }
        });
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn tmp(n: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("xone-otsindex-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn blocks_come_back_in_walk_order_only_while_covered() {
        let d = tmp("cover");
        let s = OtsIndex::open(&d, 51, false).unwrap();
        let a = Address::repeat_byte(7);
        // no signed txs here: a row needs a real sender, so write rows by hand
        let wr = s.env.write().unwrap();
        for n in [2u64, 5, 9] {
            wr.put_in(ADDR, &key(a, n), B256::ZERO.as_slice()).unwrap();
        }
        wr.put_in(
            META,
            COVER,
            &[0u64.to_be_bytes(), 10u64.to_be_bytes()].concat(),
        )
        .unwrap();
        wr.commit().unwrap();
        assert_eq!(s.blocks(a, 100, true, 2, 10), Some(vec![9, 5]));
        assert_eq!(s.blocks(a, 2, false, 5, 10), Some(vec![5, 9]));
        assert_eq!(s.blocks(a, 9, true, 5, 10), Some(vec![5, 2]));
        // the head moved past the covered range: scan instead
        assert_eq!(s.blocks(a, 100, true, 2, 11), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #2663: an index enabled on a datadir that already holds blocks fills down to block 1, while
    /// a live block written first extends the same range at the top.
    #[test]
    fn backfill_fills_down_to_block_one_beside_live_writes() {
        let d = tmp("backfill");
        let s = OtsIndex::open(&d, 51, false).unwrap();
        let hash = |n: u64| B256::from(alloy_primitives::U256::from(n));
        // a live block lands before the backfill starts
        s.put(11, hash(11), &[], &[]).unwrap();
        assert_eq!(s.cover(), Some((11, 11)));
        assert_eq!(s.blocks(Address::ZERO, 100, true, 5, 11), None);
        let seen = Mutex::new(Vec::new());
        let n = s
            .backfill(10, |n| {
                seen.lock().unwrap().push(n);
                Some((hash(n), vec![], vec![]))
            })
            .unwrap();
        assert_eq!(n, 10);
        assert_eq!(*seen.lock().unwrap(), (1..=10).rev().collect::<Vec<_>>());
        assert_eq!(s.cover(), Some((1, 11)));
        assert_eq!(s.blocks(Address::ZERO, 100, true, 5, 11), Some(vec![]));
        // nothing left to do
        assert_eq!(s.backfill(11, |_| None).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn backfill_stops_at_a_block_the_node_does_not_hold() {
        let d = tmp("backfill-gap");
        let s = OtsIndex::open(&d, 51, false).unwrap();
        let e = s
            .backfill(10, |n| (n > 6).then(|| (B256::ZERO, vec![], vec![])))
            .unwrap_err();
        assert!(
            e.contains("block 6 is not held") && e.contains("4 blocks"),
            "{e}"
        );
        assert_eq!(s.cover(), Some((7, 10)));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #2663: a hot address answers one page from either side, and its rows do not leak into the
    /// neighbouring addresses' pages.
    #[test]
    fn a_hot_address_pages_from_both_sides() {
        let d = tmp("hot");
        let s = OtsIndex::open(&d, 51, false).unwrap();
        let (a, b, c) = (
            Address::repeat_byte(6),
            Address::repeat_byte(7),
            Address::repeat_byte(8),
        );
        let wr = s.env.write().unwrap();
        for n in 1..=5000u64 {
            wr.put_in(ADDR, &key(b, n), B256::ZERO.as_slice()).unwrap();
        }
        wr.put_in(ADDR, &key(a, 3), B256::ZERO.as_slice()).unwrap();
        wr.put_in(ADDR, &key(c, 4), B256::ZERO.as_slice()).unwrap();
        wr.put_in(
            META,
            COVER,
            &[1u64.to_be_bytes(), 5000u64.to_be_bytes()].concat(),
        )
        .unwrap();
        wr.commit().unwrap();
        assert_eq!(
            s.blocks(b, 5001, true, 3, 5000),
            Some(vec![5000, 4999, 4998])
        );
        assert_eq!(
            s.blocks(b, 2500, true, 3, 5000),
            Some(vec![2499, 2498, 2497])
        );
        assert_eq!(s.blocks(b, 0, false, 3, 5000), Some(vec![1, 2, 3]));
        assert_eq!(s.blocks(b, 4998, false, 5, 5000), Some(vec![4999, 5000]));
        assert_eq!(s.blocks(b, 2, true, 5, 5000), Some(vec![1]));
        assert_eq!(s.blocks(a, 5001, true, 5, 5000), Some(vec![3]));
        assert_eq!(s.blocks(a, 0, false, 5, 5000), Some(vec![3]));
        assert_eq!(s.blocks(c, 5001, true, 5, 5000), Some(vec![4]));
        assert_eq!(
            s.blocks(Address::repeat_byte(9), 5001, true, 5, 5000),
            Some(vec![])
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn remove_drops_rows_and_shrinks_the_cover() {
        let d = tmp("remove");
        let s = OtsIndex::open(&d, 51, false).unwrap();
        let a = Address::repeat_byte(7);
        let h = B256::repeat_byte(1);
        let wr = s.env.write().unwrap();
        wr.put_in(ADDR, &key(a, 4), h.as_slice()).unwrap();
        wr.put_in(
            BLK,
            &[&4u64.to_be_bytes()[..], h.as_slice()].concat(),
            a.as_slice(),
        )
        .unwrap();
        wr.put_in(
            META,
            COVER,
            &[0u64.to_be_bytes(), 4u64.to_be_bytes()].concat(),
        )
        .unwrap();
        wr.commit().unwrap();
        s.remove(4, h).unwrap();
        assert_eq!(s.cover(), Some((0, 3)));
        assert_eq!(s.blocks(a, 100, true, 5, 3), Some(vec![]));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #2663: with call frames, an address reached only by an internal call is indexed with the
    /// position of its transaction, and a reorg drops those rows too.
    #[test]
    fn call_frames_index_internal_addresses_with_their_transaction() {
        let d = tmp("frames");
        let s = OtsIndex::open(&d, 51, true).unwrap();
        let (x, y, z) = (
            Address::repeat_byte(0x11),
            Address::repeat_byte(0x22),
            Address::repeat_byte(0x33),
        );
        s.set_frames(Box::new(move |n, _| {
            Ok(if n == 5 {
                vec![[x, y].into_iter().collect(), [z, y].into_iter().collect()]
            } else {
                vec![]
            })
        }));
        let h = B256::repeat_byte(5);
        for n in 1..=6u64 {
            let hash = if n == 5 { h } else { B256::repeat_byte(1) };
            s.put(n, hash, &[], &[]).unwrap();
        }
        assert_eq!(s.cover(), Some((1, 6)));
        assert_eq!(s.blocks(x, 100, true, 5, 6), Some(vec![5]));
        assert_eq!(s.blocks(z, 0, false, 5, 6), Some(vec![5]));
        assert_eq!(s.frame_txs(x, 5).unwrap(), vec![0]);
        assert_eq!(s.frame_txs(y, 5).unwrap(), vec![0, 1]);
        assert_eq!(s.frame_txs(z, 5).unwrap(), vec![1]);
        assert!(s.frame_txs(z, 4).unwrap().is_empty() && s.frame_txs(z, 6).unwrap().is_empty());
        s.remove(5, h).unwrap();
        assert!(s.frame_txs(y, 5).unwrap().is_empty());
        assert_eq!(s.blocks(y, 100, true, 5, 4), Some(vec![]));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #2663: a source that cannot trace a block writes nothing for it, so the covered range never
    /// claims a block whose internal calls are missing.
    #[test]
    fn a_block_that_cannot_be_traced_is_not_written() {
        let d = tmp("frames-fail");
        let s = OtsIndex::open(&d, 51, true).unwrap();
        s.set_frames(Box::new(|n, _| {
            if n < 4 {
                Err("parent state is pruned".into())
            } else {
                Ok(vec![])
            }
        }));
        let e = s
            .backfill(6, |_| Some((B256::ZERO, vec![], vec![])))
            .unwrap_err();
        assert!(
            e.contains("block 3: call frames: parent state is pruned"),
            "{e}"
        );
        assert_eq!(s.cover(), Some((4, 6)));
        assert_eq!(s.blocks(Address::ZERO, 100, true, 5, 6), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #2663: switching call frames on or off drops the rows and the covered range, so the
    /// backfill rebuilds the index in the new mode; an index from before the mode keeps its rows.
    #[test]
    fn changing_the_frames_mode_rebuilds_the_index() {
        let d = tmp("mode");
        let a = Address::repeat_byte(7);
        let fill = |s: &OtsIndex| {
            let wr = s.env.write().unwrap();
            wr.put_in(ADDR, &key(a, 2), B256::ZERO.as_slice()).unwrap();
            wr.put_in(
                META,
                COVER,
                &[1u64.to_be_bytes(), 2u64.to_be_bytes()].concat(),
            )
            .unwrap();
            wr.del_in(META, MODE).unwrap();
            wr.commit().unwrap();
        };
        let s = OtsIndex::open(&d, 51, false).unwrap();
        fill(&s);
        drop(s);
        // no mode row: written without frames, kept
        let s = OtsIndex::open(&d, 51, false).unwrap();
        assert_eq!(s.blocks(a, 100, true, 5, 2), Some(vec![2]));
        drop(s);
        let s = OtsIndex::open(&d, 51, true).unwrap();
        assert_eq!(s.cover(), None);
        assert!(s
            .env
            .read()
            .unwrap()
            .get_in(ADDR, &key(a, 2))
            .unwrap()
            .is_none());
        drop(s);
        let s = OtsIndex::open(&d, 51, true).unwrap();
        s.put(1, B256::ZERO, &[], &[]).unwrap();
        drop(s);
        let s = OtsIndex::open(&d, 51, true).unwrap();
        assert_eq!(s.cover(), Some((1, 1)));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #2663: trace_filter gets blocks only from an index with call frames that covers the chain;
    /// the range is inclusive at both ends and spans every address asked.
    #[test]
    fn trace_blocks_need_call_frames_and_the_whole_chain() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let fill = |s: &OtsIndex| {
            let wr = s.env.write().unwrap();
            for (w, n) in [(a, 2u64), (a, 5), (a, 9), (b, 7), (b, 12)] {
                wr.put_in(ADDR, &key(w, n), B256::ZERO.as_slice()).unwrap();
            }
            wr.put_in(
                META,
                COVER,
                &[1u64.to_be_bytes(), 12u64.to_be_bytes()].concat(),
            )
            .unwrap();
            wr.commit().unwrap();
        };
        let d = tmp("trace-noframes");
        let s = OtsIndex::open(&d, 51, false).unwrap();
        fill(&s);
        assert_eq!(s.trace_blocks(&[a], 1, 12, 12), None);
        drop(s);
        let _ = std::fs::remove_dir_all(&d);
        let d = tmp("trace-frames");
        let s = OtsIndex::open(&d, 51, true).unwrap();
        fill(&s);
        let got = s.trace_blocks(&[a, b], 5, 9, 12).unwrap();
        assert_eq!(got.into_iter().collect::<Vec<_>>(), vec![5, 7, 9]);
        assert_eq!(s.trace_blocks(&[b], 0, u64::MAX, 12).unwrap().len(), 2);
        // the head moved past the covered range
        assert_eq!(s.trace_blocks(&[a], 1, 12, 13), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    fn held(n: u64) -> Option<(B256, Vec<Bytes>, Vec<Bytes>)> {
        Some((B256::from(alloy_primitives::U256::from(n)), vec![], vec![]))
    }

    /// #2663 `xone db ots-index build`: a fresh build walks from the head to block 1 with call
    /// frames, reports progress after each block, and a source that fails midway leaves what was
    /// written so a rerun continues there.
    #[test]
    fn build_fills_from_the_head_reports_progress_and_resumes() {
        let d = tmp("build");
        let x = Address::repeat_byte(0x44);
        let frames = |n: u64, _| {
            Ok(if n.is_multiple_of(2) {
                vec![[x].into()]
            } else {
                vec![]
            })
        };
        let s = OtsIndex::open(&d, 51, true).unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let failing = |n: u64, h| {
            if n == 3 {
                Err("parent state is pruned".to_string())
            } else {
                frames(n, h)
            }
        };
        let e = s
            .build(6, false, held, failing, |d, t| {
                seen.borrow_mut().push((d, t))
            })
            .unwrap_err();
        assert!(
            e.contains("block 3: call frames") && e.contains("3 blocks written"),
            "{e}"
        );
        assert_eq!(*seen.borrow(), vec![(1, 6), (2, 6), (3, 6)]);
        assert_eq!(s.covered(), Some((4, 6)));
        // the rerun writes only blocks 3 down to 1
        seen.borrow_mut().clear();
        let n = s
            .build(6, false, held, frames, |d, t| {
                seen.borrow_mut().push((d, t))
            })
            .unwrap();
        assert_eq!(n, 3);
        assert_eq!(*seen.borrow(), vec![(1, 3), (2, 3), (3, 3)]);
        assert_eq!(s.covered(), Some((1, 6)));
        assert_eq!(s.blocks(x, 100, true, 10, 6), Some(vec![6, 4, 2]));
        assert_eq!(s.frame_txs(x, 4).unwrap(), vec![0]);
        // nothing left to do
        assert_eq!(s.build(6, false, held, frames, |_, _| {}).unwrap(), 0);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #2663: a build adds the blocks above a covered range, `--rebuild` and a range above the
    /// head start over, and with call frames off the frame source is never asked.
    #[test]
    fn build_tops_up_rebuilds_and_skips_frames_when_off() {
        let d = tmp("build-top");
        let x = Address::repeat_byte(0x55);
        let no_frames = |_: u64, _| -> Result<Vec<BTreeSet<Address>>, String> {
            Err("must not be called".into())
        };
        let s = OtsIndex::open(&d, 51, false).unwrap();
        s.build(4, false, held, no_frames, |_, _| {}).unwrap();
        assert_eq!(s.covered(), Some((1, 4)));
        // the chain grew: only 5 and 6 are written, upwards
        let seen = std::cell::RefCell::new(Vec::new());
        let n = s
            .build(6, false, held, no_frames, |d, t| {
                seen.borrow_mut().push((d, t))
            })
            .unwrap();
        assert_eq!((n, s.covered()), (2, Some((1, 6))));
        assert_eq!(*seen.borrow(), vec![(1, 2), (2, 2)]);
        // a stale row survives a plain build and is gone after a rebuild
        let wr = s.env.write().unwrap();
        wr.put_in(ADDR, &key(x, 3), B256::ZERO.as_slice()).unwrap();
        wr.commit().unwrap();
        s.build(6, false, held, no_frames, |_, _| {}).unwrap();
        assert_eq!(s.blocks(x, 100, true, 5, 6), Some(vec![3]));
        assert_eq!(s.build(6, true, held, no_frames, |_, _| {}).unwrap(), 6);
        assert_eq!(s.blocks(x, 100, true, 5, 6), Some(vec![]));
        // an unwound datadir: the covered range is above the head, so the index starts over
        assert_eq!(s.build(2, false, held, no_frames, |_, _| {}).unwrap(), 2);
        assert_eq!(s.covered(), Some((1, 2)));
        // a block the node does not hold stops the build with the count
        let e = s
            .build(
                5,
                true,
                |n| (n > 4).then(|| held(n)).flatten(),
                no_frames,
                |_, _| {},
            )
            .unwrap_err();
        assert!(e.contains("block 4 is not held"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
