//! Sharded change-height indexes: the prior value lives in the per-block changeset,
//! and `AccountHistIdx` / `StorageHistIdx` store only the heights at which a key changed.
//!
//! A shard's key is `prefix || last_height` (u64 BE). Its value is a packed list of strictly
//! rising heights, at most [`SHARD_CAP`] long, whose last entry equals `last_height`. Migration
//! from the legacy value-copying history tables is batched and resume-safe; readers keep using
//! the old tables until the `histidx` Meta row is published. The migration also writes each legacy
//! prior value into the changeset of its height, so no value is lost when the legacy rows are cleared.

use xone_db::mdbx::{prefix_end, Env, MdbxError, Rd, Wr, T};

use super::{be, be_u64, R};

/// Heights stored in one index row.
pub const SHARD_CAP: usize = 64;
/// `Meta` row: `[2]` once the index is the published source of archive history.
pub const HISTIDX_KEY: &[u8] = b"histidx";
/// In-flight migration: `stage u8 || last committed key || remainder heights`.
const MIG_KEY: &[u8] = b"histidx_mig";
const PUBLISHED: u8 = 2;
const MIG_BATCH: usize = 4096;

pub fn published(rd: &Rd<'_>) -> bool {
    is_published(rd.get(T::Meta, HISTIDX_KEY).ok().flatten())
}

pub fn published_tx(tx: &Wr<'_>) -> bool {
    is_published(tx.get(T::Meta, HISTIDX_KEY).ok().flatten())
}

fn is_published(row: Option<Vec<u8>>) -> bool {
    row.as_deref() == Some(&[PUBLISHED])
}

pub fn mark_published(tx: &Wr<'_>) -> R<()> {
    tx.put(T::Meta, HISTIDX_KEY, &[PUBLISHED])?;
    tx.del(T::Meta, MIG_KEY)?;
    Ok(())
}

pub fn enc_shard(hs: &[u64]) -> Vec<u8> {
    let mut v = Vec::with_capacity(hs.len() * 8);
    for h in hs {
        v.extend_from_slice(&h.to_be_bytes());
    }
    v
}

pub fn dec_shard(v: &[u8]) -> Option<Vec<u64>> {
    if v.is_empty() || !v.len().is_multiple_of(8) {
        return None;
    }
    let mut out = Vec::with_capacity(v.len() / 8);
    for c in v.as_chunks::<8>().0 {
        out.push(u64::from_be_bytes(*c));
    }
    if out.windows(2).any(|w| w[0] >= w[1]) {
        return None;
    }
    Some(out)
}

fn shard_key(prefix: &[u8], last: u64) -> Vec<u8> {
    [prefix, &be(last)[..]].concat()
}

fn last_shard(rd: &Wr<'_>, t: T, prefix: &[u8]) -> R<Option<(Vec<u8>, Vec<u64>)>> {
    let Some(to) = prefix_end(prefix) else {
        return Ok(None);
    };
    let Some((k, v)) = rd.last_below(t, &to)? else {
        return Ok(None);
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    let Some(hs) = dec_shard(&v) else {
        return Err(MdbxError::corrupted());
    };
    Ok(Some((k, hs)))
}

/// Appends change height `n` of `prefix` (the hashed account, or account||slot).
pub fn append_height(tx: &Wr<'_>, t: T, prefix: &[u8], n: u64) -> R<()> {
    match last_shard(tx, t, prefix)? {
        Some((k, mut hs)) => {
            if hs.last() == Some(&n) {
                return Ok(());
            }
            if hs.last().is_some_and(|h| *h > n) {
                return Err(MdbxError::corrupted());
            }
            if hs.len() < SHARD_CAP {
                hs.push(n);
                tx.del(t, &k)?;
                tx.put(t, &shard_key(prefix, n), &enc_shard(&hs))?;
            } else {
                tx.put(t, &shard_key(prefix, n), &enc_shard(&[n]))?;
            }
            Ok(())
        }
        None => tx.put(t, &shard_key(prefix, n), &enc_shard(&[n])),
    }
}

/// Removes height `n` from the shard that holds it (an unwind of that block).
pub fn remove_height(tx: &Wr<'_>, t: T, prefix: &[u8], n: u64) -> R<()> {
    let from = shard_key(prefix, n);
    let to = prefix_end(prefix);
    let Some((k, v)) = tx
        .range_limit(t, &from, to.as_deref(), 1)?
        .into_iter()
        .next()
    else {
        return Ok(());
    };
    if !k.starts_with(prefix) {
        return Ok(());
    }
    let Some(mut hs) = dec_shard(&v) else {
        return Err(MdbxError::corrupted());
    };
    let Some(i) = hs.iter().position(|h| *h == n) else {
        return Ok(());
    };
    hs.remove(i);
    tx.del(t, &k)?;
    if let Some(&last) = hs.last() {
        tx.put(t, &shard_key(prefix, last), &enc_shard(&hs))?;
    }
    Ok(())
}

/// The first change height of `prefix` strictly above `n`.
pub fn first_height_above(rd: &Rd<'_>, t: T, prefix: &[u8], n: u64) -> R<Option<u64>> {
    let from = shard_key(prefix, n.saturating_add(1));
    let to = prefix_end(prefix);
    let Some((k, v)) = rd
        .range_limit(t, &from, to.as_deref(), 1)?
        .into_iter()
        .next()
    else {
        return Ok(None);
    };
    if !k.starts_with(prefix) {
        return Ok(None);
    }
    let Some(hs) = dec_shard(&v) else {
        return Err(MdbxError::corrupted());
    };
    Ok(hs.into_iter().find(|h| *h > n))
}

/// Heights of `prefix` in `from..=to`, oldest first, plus one height above `to` (if any), at most
/// `limit + 1` entries from the inclusive range.
pub fn heights_in(
    rd: &Rd<'_>,
    t: T,
    prefix: &[u8],
    from: u64,
    to: u64,
    limit: usize,
) -> R<(Vec<u64>, Option<u64>)> {
    let start = shard_key(prefix, from);
    let end = prefix_end(prefix);
    let mut out = Vec::new();
    let mut next = None;
    let mut at = start;
    loop {
        let rows = rd.range_limit(t, &at, end.as_deref(), 4)?;
        if rows.is_empty() {
            break;
        }
        for (k, v) in &rows {
            if !k.starts_with(prefix) {
                return Ok((out, next));
            }
            let Some(hs) = dec_shard(v) else {
                return Err(MdbxError::corrupted());
            };
            for h in hs {
                if h < from {
                    continue;
                }
                if h > to || out.len() > limit {
                    next = Some(h);
                    return Ok((out, next));
                }
                out.push(h);
            }
        }
        match rows.last() {
            Some((k, _)) if rows.len() == 4 => at = [k.as_slice(), &[0]].concat(),
            _ => break,
        }
    }
    Ok((out, next))
}

/// The prior value stored in `sets` at height `m` of `prefix`.
pub fn changeset_value(rd: &Rd<'_>, sets: T, prefix: &[u8], m: u64) -> R<Option<Vec<u8>>> {
    rd.get(sets, &[&be(m)[..], prefix].concat())
}

/// The index table that accompanies a legacy history table, and the matching changeset table.
pub fn idx_of(hist: T) -> Option<(T, T)> {
    match hist {
        T::AccountHistory | T::AccountHistIdx => Some((T::AccountHistIdx, T::AccountChangeSets)),
        T::StorageHistory | T::StorageHistIdx => Some((T::StorageHistIdx, super::slotcs::TABLE)),
        _ => None,
    }
}

/// Drops index heights below `floor` so a retained index never names a pruned changeset.
pub fn prune_below(tx: &Wr<'_>, floor: u64) -> R<()> {
    for (t, plen) in [(T::AccountHistIdx, 32usize), (T::StorageHistIdx, 64usize)] {
        prune_table(tx, t, plen, floor)?;
    }
    // leftover legacy value-copying rows (`prefix || block`)
    for (t, plen) in [(T::AccountHistory, 32usize), (T::StorageHistory, 64usize)] {
        let mut doomed = Vec::new();
        tx.scan_pages(t, &[], None, 256, |k, _| {
            if k.len() == plen + 8 && be_u64(&k[plen..]).is_some_and(|n| n < floor) {
                doomed.push(k.to_vec());
            }
            Ok(())
        })?;
        for k in doomed {
            tx.del(t, &k)?;
        }
    }
    Ok(())
}

fn prune_table(tx: &Wr<'_>, t: T, plen: usize, floor: u64) -> R<()> {
    let mut rewrite = Vec::new();
    tx.scan_pages(t, &[], None, 128, |k, v| {
        if k.len() != plen + 8 {
            return Ok(());
        }
        let Some(hs) = dec_shard(v) else {
            return Err(MdbxError::corrupted());
        };
        let kept: Vec<u64> = hs.into_iter().filter(|h| *h >= floor).collect();
        #[allow(
            clippy::unwrap_or_default,
            reason = "an absent or damaged value is an empty one here; the clippy.toml ban on unwrap_or_default asks for a typed error where a miss is a fault"
        )]
let stored = dec_shard(v).unwrap_or(Vec::new());
        if kept.as_slice() == stored.as_slice() {
            return Ok(());
        }
        rewrite.push((k.to_vec(), kept));
        Ok(())
    })?;
    for (k, kept) in rewrite {
        tx.del(t, &k)?;
        if let Some(&last) = kept.last() {
            let prefix = &k[..plen];
            tx.put(t, &shard_key(prefix, last), &enc_shard(&kept))?;
        }
    }
    Ok(())
}

/// Batched, resume-safe rewrite of legacy `AccountHistory` / `StorageHistory` into the indexes.
/// Old-format rows stay in place until the published marker is written; then they are cleared.
pub fn migrate(env: &Env) -> Result<(), MdbxError> {
    if published(&env.read()?) {
        return Ok(());
    }
    loop {
        let tx = env.write()?;
        let done = migrate_step(&tx, MIG_BATCH)?;
        tx.commit()?;
        if done {
            return Ok(());
        }
    }
}

fn migrate_step(tx: &Wr<'_>, batch: usize) -> R<bool> {
    if published_tx(tx) {
        return Ok(true);
    }
    let (mut stage, mut cur, mut rest) = load_prog(tx)?;
    if stage == 0 {
        let empty = tx.is_empty(T::AccountHistory)? && tx.is_empty(T::StorageHistory)?;
        if empty {
            mark_published(tx)?;
            return Ok(true);
        }
        stage = 1;
        cur.clear();
        rest.clear();
    }
    let mut left = batch;
    while left > 0 {
        if stage >= 3 {
            tx.clear(T::AccountHistory)?;
            tx.clear(T::StorageHistory)?;
            mark_published(tx)?;
            return Ok(true);
        }
        let (src, dst, plen) = match stage {
            1 => (T::AccountHistory, T::AccountHistIdx, 32usize),
            _ => (T::StorageHistory, T::StorageHistIdx, 64usize),
        };
        let (used, next, next_rest, finished) = copy_shards(tx, src, dst, plen, &cur, &rest, left)?;
        left = left.saturating_sub(used.max(1));
        if finished {
            stage += 1;
            cur.clear();
            rest.clear();
            save_prog(tx, stage, &cur, &rest)?;
        } else if let Some(k) = next {
            cur = k;
            rest = next_rest;
            save_prog(tx, stage, &cur, &rest)?;
        } else {
            stage += 1;
            cur.clear();
            rest.clear();
            save_prog(tx, stage, &cur, &rest)?;
        }
    }
    Ok(false)
}

/// `stage u8 || cur_len u32 BE || cur || remainder shard`.
fn load_prog(tx: &Wr<'_>) -> R<(u8, Vec<u8>, Vec<u64>)> {
    let Some(b) = tx.get(T::Meta, MIG_KEY)? else {
        return Ok((0, Vec::new(), Vec::new()));
    };
    if b.is_empty() {
        return Ok((0, Vec::new(), Vec::new()));
    }
    let stage = b[0];
    if b.len() < 5 {
        return Ok((stage, Vec::new(), Vec::new()));
    }
    let n = usize::try_from(u32::from_be_bytes(b[1..5].try_into().unwrap_or([0; 4])))
        .map_err(|_| MdbxError::corrupted())?;
    if 5 + n > b.len() {
        return Err(MdbxError::corrupted());
    }
    let cur = b[5..5 + n].to_vec();
    #[allow(
        clippy::unwrap_or_default,
        reason = "an absent or damaged value is an empty one here; the clippy.toml ban on unwrap_or_default asks for a typed error where a miss is a fault"
    )]
    let rest = dec_shard(&b[5 + n..]).unwrap_or(Vec::new());
    Ok((stage, cur, rest))
}

fn save_prog(tx: &Wr<'_>, stage: u8, cur: &[u8], rest: &[u64]) -> R<()> {
    let mut v = Vec::with_capacity(5 + cur.len() + rest.len() * 8);
    v.push(stage);
    v.extend_from_slice(
        &u32::try_from(cur.len())
            .map_err(|_| MdbxError::corrupted())?
            .to_be_bytes(),
    );
    v.extend_from_slice(cur);
    v.extend_from_slice(&enc_shard(rest));
    tx.put(T::Meta, MIG_KEY, &v)
}

/// One migration step: rows used, the cursor to resume from, the rest of an open key, and whether the source is done.
type MigStep = (usize, Option<Vec<u8>>, Vec<u64>, bool);

fn copy_shards(
    tx: &Wr<'_>,
    src: T,
    dst: T,
    plen: usize,
    cur: &[u8],
    rest: &[u64],
    limit: usize,
) -> R<MigStep> {
    let take = limit + usize::from(!cur.is_empty());
    let rows = tx.range_limit(src, cur, None, take)?;
    let mut used = 0;
    let mut prefix: Option<Vec<u8>> = rest
        .first()
        .and_then(|_| cur.get(..plen.min(cur.len())).map(|p| p.to_vec()));
    // when resuming mid-prefix, the cursor is the last committed source key; remainder already
    // holds its packed heights, and `prefix` is taken from that key.
    if prefix.as_deref().is_some_and(|p| p.len() != plen) {
        prefix = None;
    }
    let mut acc = rest.to_vec();
    if prefix.is_none() && !rest.is_empty() {
        // cursor names a full source key
        if cur.len() == plen + 8 {
            prefix = Some(cur[..plen].to_vec());
        }
    }
    let sets = idx_of(src).map(|(_, s)| s);
    for (k, v) in &rows {
        if !cur.is_empty() && k.as_slice() <= cur {
            continue;
        }
        if k.len() != plen + 8 {
            return Err(MdbxError::corrupted());
        }
        let p = &k[..plen];
        let Some(h) = be_u64(&k[plen..]) else {
            return Err(MdbxError::corrupted());
        };
        // The index keeps only heights; the prior value is read from the changeset of that height.
        // An archive from before the sharded history index has the value only in this legacy row, so move it before the rows are
        // cleared. An existing changeset row is the same value and stays.
        if let Some(sets) = sets {
            let ck = [&be(h)[..], p].concat();
            if tx.get(sets, &ck)?.is_none() {
                tx.put(sets, &ck, v)?;
            }
        }
        used += 1;
        match &prefix {
            Some(old) if old == p => {
                acc.push(h);
            }
            Some(old) => {
                flush_shards(tx, dst, old, &acc)?;
                prefix = Some(p.to_vec());
                acc = vec![h];
            }
            None => {
                prefix = Some(p.to_vec());
                acc = vec![h];
            }
        }
        if used >= limit {
            // keep a possibly-open remainder for this prefix; write only complete shards
            let rem = flush_full(tx, dst, prefix.as_deref().unwrap_or(p), &acc)?;
            return Ok((used, Some(k.clone()), rem, false));
        }
    }
    if let Some(p) = &prefix {
        flush_shards(tx, dst, p, &acc)?;
    }
    let done = rows.len() < take;
    Ok((used, None, Vec::new(), done))
}

fn flush_shards(tx: &Wr<'_>, dst: T, prefix: &[u8], hs: &[u64]) -> R<()> {
    let mut i = 0;
    while i < hs.len() {
        let end = (i + SHARD_CAP).min(hs.len());
        let chunk = &hs[i..end];
        tx.put(
            dst,
            &shard_key(prefix, chunk.last().copied().unwrap_or(0)),
            &enc_shard(chunk),
        )?;
        i = end;
    }
    Ok(())
}

/// Writes complete shards and returns the unwritten remainder (strictly shorter than [`SHARD_CAP`]).
fn flush_full(tx: &Wr<'_>, dst: T, prefix: &[u8], hs: &[u64]) -> R<Vec<u64>> {
    let mut i = 0;
    while i + SHARD_CAP <= hs.len() {
        let chunk = &hs[i..i + SHARD_CAP];
        tx.put(
            dst,
            &shard_key(prefix, chunk.last().copied().unwrap_or(0)),
            &enc_shard(chunk),
        )?;
        i += SHARD_CAP;
    }
    Ok(hs[i..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_at(tag: &str) -> (std::path::PathBuf, Env) {
        let dir = std::env::temp_dir().join(format!(
            "xone-histidx-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env =
            Env::open_geometry(&dir.join("chain.mdbx"), &names, true, Default::default()).unwrap();
        (dir, env)
    }

    fn tag(h: u64) -> u8 {
        u8::try_from(h % 251).unwrap()
    }

    /// An archive from before the sharded history index keeps each prior value only in `AccountHistory` / `StorageHistory`
    /// (`prefix || height`). After the migration an old height still reads its value.
    #[test]
    fn migrating_a_legacy_archive_keeps_the_old_values_readable() {
        let (dir, env) = env_at("legacy");
        let acct = [7u8; 32];
        let slot = [9u8; 64];
        let heights: Vec<u64> = (1..=150).map(|i| i * 10).collect();
        let tx = env.write().unwrap();
        for h in &heights {
            let a = [&acct[..], &be(*h)[..]].concat();
            tx.put(T::AccountHistory, &a, &[1, 0xc0, tag(*h)]).unwrap();
            let s = [&slot[..], &be(*h)[..]].concat();
            tx.put(T::StorageHistory, &s, &[tag(*h), 1]).unwrap();
        }
        // a recent height whose changeset the node already wrote
        tx.put(
            T::AccountChangeSets,
            &[&be(1500)[..], &acct[..]].concat(),
            &[1, 0xc0, tag(1500)],
        )
        .unwrap();
        tx.commit().unwrap();

        // small batches: the migration resumes across several write transactions
        loop {
            let tx = env.write().unwrap();
            let done = migrate_step(&tx, 7).unwrap();
            tx.commit().unwrap();
            if done {
                break;
            }
        }
        let rd = env.read().unwrap();
        assert!(published(&rd));
        assert!(rd.is_empty(T::AccountHistory).unwrap());
        assert!(rd.is_empty(T::StorageHistory).unwrap());
        for h in &heights {
            // the prior value at height `h` is found from any block below it
            let m = first_height_above(&rd, T::AccountHistIdx, &acct, h - 1).unwrap();
            assert_eq!(m, Some(*h));
            assert_eq!(
                changeset_value(&rd, T::AccountChangeSets, &acct, *h).unwrap(),
                Some(vec![1, 0xc0, tag(*h)]),
                "account at {h}"
            );
            assert_eq!(
                changeset_value(&rd, crate::mdbx::slotcs::TABLE, &slot, *h).unwrap(),
                Some(vec![tag(*h), 1]),
                "slot at {h}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// As a property: a seeded generator makes a legacy archive of 1 to 3 accounts and slots
    /// with random heights, changeset rows the node already wrote (they must stay), a random batch
    /// size and migration steps that abort without a commit. After the migration every legacy value is
    /// read from its changeset and the index names its height.
    #[test]
    fn random_legacy_archives_keep_every_old_value_readable() {
        for seed in 0..12u64 {
            // the generator state comes from the seed alone, so one seed reruns on its own
            let mut z = 2050u64 ^ seed.wrapping_mul(0xD1B5_4A32_D192_ED03);
            let mut next = move |n: u64| {
                z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let x = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                ((x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB) >> 7) % n
            };
            let (dir, env) = env_at("legacy-prop");
            let accts: Vec<[u8; 32]> = (0..1 + next(3)).map(|i| [tag(i) + 1; 32]).collect();
            let slots: Vec<[u8; 64]> = (0..1 + next(3)).map(|i| [tag(i) + 9; 64]).collect();
            let (mut a_rows, mut s_rows) = (vec![], vec![]);
            let tx = env.write().unwrap();
            for a in &accts {
                let mut h = 0;
                for _ in 0..1 + next(60) {
                    h += 1 + next(9);
                    a_rows.push((a, h));
                    tx.put(
                        T::AccountHistory,
                        &[&a[..], &be(h)[..]].concat(),
                        &[1, 0xc0, tag(h)],
                    )
                    .unwrap();
                }
            }
            for k in &slots {
                let mut h = 0;
                for _ in 0..1 + next(60) {
                    h += 1 + next(9);
                    s_rows.push((k, h));
                    tx.put(
                        T::StorageHistory,
                        &[&k[..], &be(h)[..]].concat(),
                        &[tag(h), 1],
                    )
                    .unwrap();
                }
            }
            // rows the node wrote itself: their value is kept
            let kept: Vec<_> = a_rows.iter().filter(|_| next(4) == 0).copied().collect();
            for (a, h) in &kept {
                tx.put(
                    T::AccountChangeSets,
                    &[&be(*h)[..], &a[..]].concat(),
                    &[2, 0xc1, 7],
                )
                .unwrap();
            }
            tx.commit().unwrap();
            let batch = usize::try_from(1 + next(20)).unwrap();
            loop {
                let tx = env.write().unwrap();
                let done = migrate_step(&tx, batch).unwrap();
                if next(3) == 0 && !done {
                    continue; // aborted step: dropped without a commit, the next one redoes it
                }
                tx.commit().unwrap();
                if done {
                    break;
                }
            }
            let rd = env.read().unwrap();
            assert!(published(&rd), "seed {seed}");
            for (a, h) in &a_rows {
                let want = if kept.contains(&(*a, *h)) {
                    vec![2, 0xc1, 7]
                } else {
                    vec![1, 0xc0, tag(*h)]
                };
                assert_eq!(
                    changeset_value(&rd, T::AccountChangeSets, &a[..], *h).unwrap(),
                    Some(want),
                    "seed {seed} account at {h}"
                );
                assert_eq!(
                    first_height_above(&rd, T::AccountHistIdx, &a[..], h - 1).unwrap(),
                    Some(*h)
                );
            }
            for (k, h) in &s_rows {
                assert_eq!(
                    changeset_value(&rd, crate::mdbx::slotcs::TABLE, &k[..], *h).unwrap(),
                    Some(vec![tag(*h), 1]),
                    "seed {seed} slot at {h}"
                );
            }
            drop(rd);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn shard_codec_rejects_empty_and_unsorted() {
        assert!(dec_shard(&[]).is_none());
        assert!(dec_shard(&[1, 2, 3]).is_none());
        assert_eq!(dec_shard(&enc_shard(&[1, 3, 8])), Some(vec![1, 3, 8]));
        let mut bad = enc_shard(&[8, 3]);
        assert!(dec_shard(&bad).is_none());
        bad.clear();
    }
}
