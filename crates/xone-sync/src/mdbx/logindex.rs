//! Persistent address/topic-to-block log index (#333).
//!
//! One table, two key kinds:
//! - `0 || address(20) || block u64 BE`
//! - `1 || topic(32) || block u64 BE`
//!
//! `Meta` key `logindex` holds the inclusive contiguous coverage `(from, to)`.
//! Keys may exist outside that range; queries use the coverage, never treat a
//! missing coverage as "no matches", and the RPC falls back to a full scan
//! for uncovered retained blocks.

use super::{be, be_u64, R};
use alloy_primitives::{Address, Bytes, B256};
use xone_consensus::verify::Receipt;
use xone_db::mdbx::{Rd, Wr, T};

/// `Meta` row: `from u64 BE || to u64 BE` (inclusive coverage).
pub const META_KEY: &[u8] = b"logindex";
const ADDR: u8 = 0;
const TOPIC: u8 = 1;

fn addr_key(addr: &Address, n: u64) -> [u8; 29] {
    let mut k = [0u8; 29];
    k[0] = ADDR;
    k[1..21].copy_from_slice(addr.as_slice());
    k[21..].copy_from_slice(&be(n));
    k
}

fn topic_key(topic: &B256, n: u64) -> [u8; 41] {
    let mut k = [0u8; 41];
    k[0] = TOPIC;
    k[1..33].copy_from_slice(topic.as_slice());
    k[33..].copy_from_slice(&be(n));
    k
}

fn block_of_key(k: &[u8]) -> Option<u64> {
    if k.len() == 29 && k[0] == ADDR {
        be_u64(&k[21..])
    } else if k.len() == 41 && k[0] == TOPIC {
        be_u64(&k[33..])
    } else {
        None
    }
}

fn parse_cov(v: Option<Vec<u8>>) -> Option<(u64, u64)> {
    let v = v?;
    if v.len() != 16 {
        return None;
    }
    be_u64(&v[..8]).zip(be_u64(&v[8..]))
}

pub fn coverage(tx: &Rd<'_>) -> R<Option<(u64, u64)>> {
    Ok(parse_cov(tx.get(T::Meta, META_KEY)?))
}

fn coverage_wr(tx: &Wr<'_>) -> R<Option<(u64, u64)>> {
    Ok(parse_cov(tx.get(T::Meta, META_KEY)?))
}

fn set_coverage(tx: &Wr, from: u64, to: u64) -> R<()> {
    let mut v = [0u8; 16];
    v[..8].copy_from_slice(&be(from));
    v[8..].copy_from_slice(&be(to));
    tx.put(T::Meta, META_KEY, &v)
}

fn clear_coverage(tx: &Wr) -> R<()> {
    tx.del(T::Meta, META_KEY)?;
    Ok(())
}

/// Index the receipts of canonical block `n` and extend coverage when contiguous.
pub fn put(tx: &Wr, n: u64, receipts: &[Bytes]) -> R<()> {
    let mut keys = Vec::new();
    keys_of(n, receipts, &mut keys);
    for k in &keys {
        tx.put(T::LogIndex, k, &[1])?;
    }
    extend_coverage(tx, n, n)
}

/// The keys [`put`] writes for block `n`.
pub fn keys_of(n: u64, receipts: &[Bytes], out: &mut Vec<Vec<u8>>) {
    for raw in receipts {
        let Ok(r) = Receipt::decode(raw) else {
            continue;
        };
        for lg in &r.logs {
            out.push(addr_key(&lg.address, n).to_vec());
            for t in lg.data.topics() {
                out.push(topic_key(t, n).to_vec());
            }
        }
    }
}

/// The keys of blocks `from..=to` in key order (what a deferred build collects, #2054), and coverage.
pub fn put_sorted(tx: &Wr, mut keys: Vec<Vec<u8>>, from: u64, to: u64) -> R<()> {
    keys.sort_unstable();
    keys.dedup();
    for k in &keys {
        tx.put(T::LogIndex, k, &[1])?;
    }
    extend_coverage(tx, from, to)
}

/// Coverage grows to `to` when the blocks `from..=to` follow it (or there is none).
fn extend_coverage(tx: &Wr, from: u64, to: u64) -> R<()> {
    match coverage_wr(tx)? {
        None => set_coverage(tx, from, to),
        Some((f, t)) if from == t.saturating_add(1) => set_coverage(tx, f, to),
        Some(_) => Ok(()),
    }
}

/// Drop the index rows of block `n` (unwind or prune) and shrink coverage.
pub fn del(tx: &Wr, n: u64, receipts: &[Bytes]) -> R<()> {
    for raw in receipts {
        let Ok(r) = Receipt::decode(raw) else {
            continue;
        };
        for lg in &r.logs {
            tx.del(T::LogIndex, &addr_key(&lg.address, n))?;
            for t in lg.data.topics() {
                tx.del(T::LogIndex, &topic_key(t, n))?;
            }
        }
    }
    if let Some((f, t)) = coverage_wr(tx)? {
        if n < f {
            // already below the window
        } else if n == f && n == t {
            clear_coverage(tx)?;
        } else if n == f {
            set_coverage(tx, n.saturating_add(1), t)?;
        } else if n > t {
        } else {
            // a hole at the tip (unwind) or inside: cut the tip to n-1 when n is the new head+1
            set_coverage(tx, f, n.saturating_sub(1))?;
        }
    }
    Ok(())
}

/// Cut coverage to `head` after an unwind (canonical tip is `head`).
pub fn unwind_coverage(tx: &Wr, head: u64) -> R<()> {
    match coverage_wr(tx)? {
        None => Ok(()),
        Some((f, _)) if f > head => clear_coverage(tx),
        Some((f, t)) if t > head => set_coverage(tx, f, head),
        Some(_) => Ok(()),
    }
}

/// Raise the covered floor after receipt pruning (`records_from` is the new first retained block).
pub fn prune_floor(tx: &Wr, records_from: u64) -> R<()> {
    match coverage_wr(tx)? {
        None => Ok(()),
        Some((_, t)) if t < records_from => clear_coverage(tx),
        Some((f, t)) if f < records_from => set_coverage(tx, records_from, t),
        Some(_) => Ok(()),
    }
}

fn blocks_for(tx: &Rd<'_>, from_key: &[u8], to_key: &[u8], from: u64, to: u64) -> R<Vec<u64>> {
    let mut out = Vec::new();
    // exclusive end is to_key, which is the first key past `to`
    let rows = tx.range_limit(T::LogIndex, from_key, Some(to_key), usize::MAX)?;
    for (k, _) in rows {
        if let Some(n) = block_of_key(&k) {
            if n >= from && n <= to {
                out.push(n);
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

fn addr_blocks(tx: &Rd<'_>, addr: &Address, from: u64, to: u64) -> R<Vec<u64>> {
    let start = addr_key(addr, from);
    let end = if to == u64::MAX {
        let mut e = addr_key(addr, to);
        // bump past this address prefix: first byte 0, then addr, then all 0xff already
        // use a key just past the 29-byte prefix
        let mut past = [0u8; 29];
        past.copy_from_slice(&e);
        // exclusive: next prefix after this address
        if let Some(i) = (1..21).rev().find(|&i| past[i] != 0xff) {
            past[i] = past[i].saturating_add(1);
            for b in past[i + 1..21].iter_mut() {
                *b = 0;
            }
            past[21..].fill(0);
            return blocks_for(tx, &start, &past, from, to);
        }
        e[0] = 1; // past all addresses
        e[1..].fill(0);
        e
    } else {
        addr_key(addr, to.saturating_add(1))
    };
    blocks_for(tx, &start, &end, from, to)
}

fn topic_blocks(tx: &Rd<'_>, topic: &B256, from: u64, to: u64) -> R<Vec<u64>> {
    let start = topic_key(topic, from);
    let end = if to == u64::MAX {
        let mut e = [0u8; 41];
        e[0] = TOPIC + 1;
        e
    } else {
        topic_key(topic, to.saturating_add(1))
    };
    blocks_for(tx, &start, &end, from, to)
}

fn intersect(a: Vec<u64>, b: Vec<u64>) -> Vec<u64> {
    let sb: std::collections::BTreeSet<u64> = b.into_iter().collect();
    a.into_iter().filter(|n| sb.contains(n)).collect()
}

fn union(mut a: Vec<u64>, b: Vec<u64>) -> Vec<u64> {
    a.extend(b);
    a.sort_unstable();
    a.dedup();
    a
}

/// Candidate block numbers in `[from, to]` that the index covers, plus the covered range.
/// The blocks to scan and the covered range.
pub type Hint = (Vec<u64>, (u64, u64));

/// `None` when there is no usable coverage overlapping the query (the caller must fall back).
pub fn hint(
    tx: &Rd<'_>,
    from: u64,
    to: u64,
    addrs: &[Address],
    topics: &[Vec<B256>],
) -> R<Option<Hint>> {
    let Some((cf, ct)) = coverage(tx)? else {
        return Ok(None);
    };
    let lo = from.max(cf);
    let hi = to.min(ct);
    if lo > hi {
        return Ok(None);
    }
    // A filter with no address and only wildcard topics would select every covered block;
    // the caller already skips the index in that case. Still return the covered window.
    let mut cands: Option<Vec<u64>> = None;
    if !addrs.is_empty() {
        let mut acc = Vec::new();
        for a in addrs {
            acc = union(acc, addr_blocks(tx, a, lo, hi)?);
        }
        cands = Some(acc);
    }
    for pos in topics {
        if pos.is_empty() {
            continue; // wildcard position
        }
        let mut acc = Vec::new();
        for t in pos {
            acc = union(acc, topic_blocks(tx, t, lo, hi)?);
        }
        cands = Some(match cands {
            Some(prev) => intersect(prev, acc),
            None => acc,
        });
    }
    let cands = cands.unwrap_or_else(|| (lo..=hi).collect());
    Ok(Some((cands, (cf, ct))))
}
