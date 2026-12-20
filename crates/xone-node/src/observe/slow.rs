//! Slow-block log (`--debug.logslowblock`, geth-XDC `core/blockchain_stats.go` `logSlow`): one
//! JSON line per imported block whose processing took at least the threshold, with the time of
//! each phase, as the message of a warn record (geth `log.Warn(string(jsonBytes))`), so `--log.format` and
//! the verbosity apply to it. geth semantics: a negative threshold is off (the default), 0 logs every block.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

/// The time of each phase of one block import ([`crate::services::core::Core::import`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Phases {
    /// Header and QC verification (`NodeCheck`).
    pub verify: Duration,
    /// Waiting for the sender recovery of the body.
    pub senders: Duration,
    /// Transaction execution and the state root (`execute_verified`).
    pub execute: Duration,
    /// The whole `Chain::insert`: verification, execution and the store commit.
    pub insert: Duration,
    /// The history record, consensus rows, subscriptions and checkpoint start after the commit.
    pub history: Duration,
    /// Start of the import to the end.
    pub total: Duration,
    /// What the block writes (cross-client `state_writes`).
    pub writes: Writes,
    /// What the block read from the disk state and its caches (cross-client `state_reads`, `cache`).
    pub reads: Reads,
    /// The state root (cross-client `timing.state_hash_ms`).
    pub state_hash: Duration,
    /// Time and gas of each transaction, in block order; a parallel block times its speculations.
    pub txs: Vec<(Duration, u64)>,
    /// The transactions over `--debug.logslowblock.tx`, at most [`MAX_SLOW_TXS`]; set by the caller.
    pub slow_txs: Vec<SlowTx>,
    /// Storage-trie rows the block loaded from disk (`StateTrie::last_loads`).
    pub trie_node_loads: usize,
}

/// Most entries of `slow_txs` in one line.
pub const MAX_SLOW_TXS: usize = 16;

/// A transaction that took at least the per-transaction threshold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlowTx {
    pub index: usize,
    pub hash: alloy_primitives::B256,
    pub gas_used: u64,
    pub time: Duration,
}

impl Phases {
    /// Fills `slow_txs`: the transactions of `raw` (encoded, hashed here) whose time reaches
    /// `threshold`, the first [`MAX_SLOW_TXS`] in block order. `None` is off.
    pub fn find_slow_txs(&mut self, threshold: Option<Duration>, raw: &[alloy_primitives::Bytes]) {
        let Some(t) = threshold else { return };
        self.slow_txs = self
            .txs
            .iter()
            .zip(raw)
            .enumerate()
            .filter(|(_, ((d, _), _))| *d >= t)
            .take(MAX_SLOW_TXS)
            .map(|(index, ((time, gas_used), r))| SlowTx {
                index,
                hash: alloy_primitives::keccak256(r),
                gas_used: *gas_used,
                time: *time,
            })
            .collect();
    }
}

/// Account and storage reads of one block served from the disk-state caches (`hits`) or from the
/// database (`misses`): the change of the [`xone_sync::mdbx::diskflat::Stats`] counters over the
/// import. Prefetch reads count too. `code` is the change of the shared code-cache counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reads {
    pub account_hits: u64,
    pub account_misses: u64,
    pub slot_hits: u64,
    pub slot_misses: u64,
    /// Time in database reads on a cache miss (`timing.state_read_ms`).
    pub read: Duration,
    pub code: xone_executor::code_cache::Stats,
}

impl Reads {
    pub fn between(
        before: &xone_sync::mdbx::diskflat::Stats,
        after: &xone_sync::mdbx::diskflat::Stats,
    ) -> Self {
        let d = |a: u64, b: u64| a.saturating_sub(b);
        Self {
            account_hits: d(after.account_hits, before.account_hits),
            account_misses: d(after.account_misses, before.account_misses),
            slot_hits: d(after.slot_hits, before.slot_hits),
            slot_misses: d(after.slot_misses, before.slot_misses),
            read: Duration::from_nanos(d(after.read_ns, before.read_ns)),
            code: Default::default(),
        }
    }

    /// The reads of one import: disk counters when the node has disk state (`None` on memory
    /// state, which leaves them 0), plus the code-cache change, which every node has.
    pub fn over_import(
        disk: Option<(
            &xone_sync::mdbx::diskflat::Stats,
            &xone_sync::mdbx::diskflat::Stats,
        )>,
        code: (
            &xone_executor::code_cache::Stats,
            &xone_executor::code_cache::Stats,
        ),
    ) -> Self {
        disk.map(|(b, a)| Self::between(b, a))
            .unwrap_or_default()
            .with_code(code.0, code.1)
    }

    /// Adds the code-cache change over the same span.
    pub fn with_code(
        mut self,
        before: &xone_executor::code_cache::Stats,
        after: &xone_executor::code_cache::Stats,
    ) -> Self {
        let d = |a: u64, b: u64| a.saturating_sub(b);
        self.code = xone_executor::code_cache::Stats {
            hits: d(after.hits, before.hits),
            misses: d(after.misses, before.misses),
            hit_bytes: d(after.hit_bytes, before.hit_bytes),
            miss_bytes: d(after.miss_bytes, before.miss_bytes),
        };
        self
    }
}

/// Percent, 0 to 100, as geth and reth write it.
fn hit_rate(hits: u64, misses: u64) -> f64 {
    #[allow(clippy::as_conversions)] // counts to f64 for a ratio
    let (h, t) = (hits as f64, hits.saturating_add(misses) as f64);
    if t > 0.0 {
        h / t * 100.0
    } else {
        0.0
    }
}

/// The size of the state a block writes, counted from its [`xone_state::StateDiff`] and new code
/// (the cross-client `state_writes` section of the slow-block line).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Writes {
    pub accounts: usize,
    pub accounts_deleted: usize,
    pub storage_slots: usize,
    pub storage_slots_deleted: usize,
    pub code: usize,
    pub code_bytes: usize,
}

impl Writes {
    pub fn of(
        diff: &xone_state::StateDiff,
        codes: &std::collections::BTreeMap<alloy_primitives::B256, alloy_primitives::Bytes>,
    ) -> Self {
        let deleted = diff.accounts.values().filter(|a| a.is_none()).count();
        let zeroed = diff.storage.values().filter(|v| v.is_zero()).count();
        Self {
            accounts: diff.accounts.len() - deleted,
            accounts_deleted: deleted,
            storage_slots: diff.storage.len() - zeroed,
            storage_slots_deleted: zeroed,
            code: codes.len(),
            code_bytes: codes.values().map(|c| c.len()).sum(),
        }
    }
}

impl Phases {
    /// The store commit: what `Chain::insert` spent outside verification and execution.
    pub fn commit(&self) -> Duration {
        self.insert
            .saturating_sub(self.verify)
            .saturating_sub(self.senders)
            .saturating_sub(self.execute)
    }
}

/// `true` when a block of `total` must be logged: the threshold is set and `total` reaches it.
pub fn is_slow(threshold: Option<Duration>, total: Duration) -> bool {
    threshold.is_some_and(|t| total >= t)
}

fn ms(d: Duration) -> f64 {
    d.as_secs_f64() * 1000.0
}

fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// The line logged when a peer first announces or delivers a block. Written only when
/// `--debug.logslowblock` is set (any threshold, so the same switch that turns the phase lines on),
/// and only for the highest block of an announcement, so the log stays bounded. `mono` counts from
/// the start of the chain service; `unix_ms` is the wall clock. The same `hash` appears in the
/// phase line (`Slow block`) of that block, whose `end_unix_ms` is when the import ended.
pub fn receive_line(
    threshold: Option<Duration>,
    how: &str,
    number: u64,
    hash: &str,
    peer: &str,
    mono: Duration,
    wall: SystemTime,
) -> Option<String> {
    threshold?;
    Some(
        json!({
            "level": "debug",
            "msg": "Block received",
            "how": how,
            "block": {"number": number, "hash": hash},
            "peer": peer,
            "mono_ms": ms(mono),
            "unix_ms": unix_ms(wall),
        })
        .to_string(),
    )
}

/// The log line (geth `slowBlockLog`: level, msg, block, timing, throughput; the timing fields
/// are the xOne phases).
pub fn line(number: u64, hash: &str, gas_used: u64, tx_count: usize, p: &Phases) -> String {
    let secs = p.total.as_secs_f64();
    #[allow(clippy::as_conversions)] // gas to f64 for a rate shown with 2 decimals
    let mgas = if secs > 0.0 {
        gas_used as f64 / 1e6 / secs
    } else {
        0.0
    };
    json!({
        "level": "warn",
        "msg": "Slow block",
        "block": {"number": number, "hash": hash, "gas_used": gas_used, "tx_count": tx_count},
        "timing": {
            "verify_ms": ms(p.verify),
            "senders_ms": ms(p.senders),
            "execution_ms": ms(p.execute),
            "state_read_ms": ms(p.reads.read),
            "state_hash_ms": ms(p.state_hash),
            "commit_ms": ms(p.commit()),
            "history_ms": ms(p.history),
            "total_ms": ms(p.total),
        },
        "throughput": {"mgas_per_sec": mgas},
        // every account and slot the block loaded, cache hit or miss (geth `state_reads` without code)
        "state_reads": {
            "accounts": p.reads.account_hits.saturating_add(p.reads.account_misses),
            "storage_slots": p.reads.slot_hits.saturating_add(p.reads.slot_misses),
            "code": p.reads.code.hits.saturating_add(p.reads.code.misses),
            "code_bytes": p.reads.code.hit_bytes.saturating_add(p.reads.code.miss_bytes),
        },
        "cache": {
            "account": {
                "hits": p.reads.account_hits,
                "misses": p.reads.account_misses,
                "hit_rate": hit_rate(p.reads.account_hits, p.reads.account_misses),
            },
            "storage": {
                "hits": p.reads.slot_hits,
                "misses": p.reads.slot_misses,
                "hit_rate": hit_rate(p.reads.slot_hits, p.reads.slot_misses),
            },
            "code": {
                "hits": p.reads.code.hits,
                "misses": p.reads.code.misses,
                "hit_rate": hit_rate(p.reads.code.hits, p.reads.code.misses),
                "hit_bytes": p.reads.code.hit_bytes,
                "miss_bytes": p.reads.code.miss_bytes,
            },
        },
        "trie_node_loads": p.trie_node_loads,
        "state_writes": {
            "accounts": p.writes.accounts,
            "accounts_deleted": p.writes.accounts_deleted,
            "storage_slots": p.writes.storage_slots,
            "storage_slots_deleted": p.writes.storage_slots_deleted,
            "code": p.writes.code,
            "code_bytes": p.writes.code_bytes,
        },
        "slow_txs": p.slow_txs.iter().map(|t| json!({
            "index": t.index,
            "hash": t.hash.to_string(),
            "gas_used": t.gas_used,
            "ms": ms(t.time),
        })).collect::<Vec<_>>(),
        // the wall clock when the import ended: the head moved at about this time
        "end_unix_ms": unix_ms(SystemTime::now()),
    })
    .to_string()
}

/// A Go `time.ParseDuration` value (`1s`, `500ms`, `1m30s`, `1.5s`, `0`, `-1ns`): `None` when
/// negative (off), the duration otherwise.
pub fn parse_duration(s: &str) -> Result<Option<Duration>, String> {
    let bad = || format!("{s:?} is not a duration (examples: 1s, 500ms, 0, -1ns)");
    let (neg, mut rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    if rest == "0" {
        return Ok((!neg).then_some(Duration::ZERO));
    }
    if rest.is_empty() {
        return Err(bad());
    }
    let mut nanos: u128 = 0;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .ok_or_else(bad)?;
        let (num, tail) = rest.split_at(num_end);
        let unit_end = tail
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(tail.len());
        let (unit, next) = tail.split_at(unit_end);
        let scale: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            _ => return Err(bad()),
        };
        let (int, frac) = num.split_once('.').unwrap_or((num, ""));
        if int.is_empty() && frac.is_empty() {
            return Err(bad());
        }
        let int: u128 = if int.is_empty() {
            0
        } else {
            int.parse().map_err(|_| bad())?
        };
        let mut part = int.checked_mul(scale).ok_or_else(bad)?;
        let mut div: u128 = 1;
        for c in frac.chars().take(18) {
            let d = u128::from(c.to_digit(10).ok_or_else(bad)?);
            div = div.saturating_mul(10);
            part = part.saturating_add(d.saturating_mul(scale) / div);
        }
        nanos = nanos.checked_add(part).ok_or_else(bad)?;
        rest = next;
    }
    if neg {
        return Ok(None);
    }
    let secs = u64::try_from(nanos / 1_000_000_000).map_err(|_| bad())?;
    let sub = u32::try_from(nanos % 1_000_000_000).map_err(|_| bad())?;
    Ok(Some(Duration::new(secs, sub)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_durations() {
        let d = |s| parse_duration(s);
        assert_eq!(d("1s"), Ok(Some(Duration::from_secs(1))));
        assert_eq!(d("500ms"), Ok(Some(Duration::from_millis(500))));
        assert_eq!(d("1.5s"), Ok(Some(Duration::from_millis(1500))));
        assert_eq!(d("1m30s"), Ok(Some(Duration::from_secs(90))));
        assert_eq!(d("250us"), Ok(Some(Duration::from_micros(250))));
        assert_eq!(d("0"), Ok(Some(Duration::ZERO)));
        assert_eq!(d("0s"), Ok(Some(Duration::ZERO)));
        assert_eq!(d("-1ns"), Ok(None));
        assert_eq!(d("-1s"), Ok(None));
        for bad in ["", "1", "s", "1x", "-", "1.2.3s", "ms5"] {
            assert!(d(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_cache_section_is_the_counter_change_over_the_block() {
        use xone_sync::mdbx::diskflat::Stats;
        let st = |ah, am, sh, sm| Stats {
            account_hits: ah,
            account_misses: am,
            slot_hits: sh,
            slot_misses: sm,
            read_ns: sm * 1_000_000,
            ..Stats::default()
        };
        let cs = |h, m, hb, mb| xone_executor::code_cache::Stats {
            hits: h,
            misses: m,
            hit_bytes: hb,
            miss_bytes: mb,
        };
        let reads = Reads::between(&st(10, 5, 7, 1), &st(13, 6, 7, 4))
            .with_code(&cs(2, 1, 100, 50), &cs(5, 2, 400, 80));
        let p = Phases {
            reads,
            ..Phases::default()
        };
        let v: serde_json::Value = serde_json::from_str(&line(1, "0x", 0, 0, &p)).unwrap();
        assert_eq!(v["timing"]["state_read_ms"], 3.0);
        assert_eq!(v["state_reads"]["accounts"], 4);
        assert_eq!(v["state_reads"]["storage_slots"], 3);
        assert_eq!(v["cache"]["account"]["hits"], 3);
        assert_eq!(v["cache"]["account"]["hit_rate"], 75.0);
        assert_eq!(v["cache"]["storage"]["hit_rate"], 0.0);
        assert_eq!(v["state_reads"]["code"], 4);
        assert_eq!(v["state_reads"]["code_bytes"], 330);
        assert_eq!(v["cache"]["code"]["hits"], 3);
        assert_eq!(v["cache"]["code"]["hit_rate"], 75.0);
        assert_eq!(v["cache"]["code"]["hit_bytes"], 300);
        assert_eq!(v["cache"]["code"]["miss_bytes"], 30);
    }

    /// Memory state has no disk counters; the code counters must still be filled.
    #[test]
    fn code_counters_are_filled_without_disk_state() {
        let cs = |h, m| xone_executor::code_cache::Stats {
            hits: h,
            misses: m,
            hit_bytes: 10 * h,
            miss_bytes: 10 * m,
        };
        let r = Reads::over_import(None, (&cs(1, 1), &cs(4, 2)));
        assert_eq!((r.code.hits, r.code.misses, r.code.hit_bytes), (3, 1, 30));
        assert_eq!((r.account_hits, r.slot_hits), (0, 0));
    }

    #[test]
    fn slow_txs_are_the_transactions_over_the_threshold_with_their_hash() {
        use alloy_primitives::Bytes;
        let ms = Duration::from_millis;
        let raw = [
            Bytes::from(vec![1u8]),
            Bytes::from(vec![2u8]),
            Bytes::from(vec![3u8]),
        ];
        let mut p = Phases {
            txs: vec![(ms(5), 21_000), (ms(50), 90_000), (ms(10), 1)],
            state_hash: ms(7),
            ..Phases::default()
        };
        p.find_slow_txs(None, &raw);
        assert!(p.slow_txs.is_empty());
        p.find_slow_txs(Some(ms(10)), &raw);
        let v: serde_json::Value = serde_json::from_str(&line(1, "0x", 0, 3, &p)).unwrap();
        let s = v["slow_txs"].as_array().unwrap();
        assert_eq!(s.len(), 2);
        assert_eq!(s[0]["index"], 1);
        assert_eq!(s[0]["gas_used"], 90_000);
        assert_eq!(s[0]["ms"], 50.0);
        assert_eq!(s[0]["hash"], alloy_primitives::keccak256([2u8]).to_string());
        assert_eq!(s[1]["index"], 2);
        assert_eq!(v["timing"]["state_hash_ms"], 7.0);
    }

    #[test]
    fn the_line_names_the_trie_node_loads() {
        let p = Phases {
            trie_node_loads: 42,
            ..Phases::default()
        };
        let v: serde_json::Value = serde_json::from_str(&line(1, "0x", 0, 0, &p)).unwrap();
        assert_eq!(v["trie_node_loads"], 42);
    }

    #[test]
    fn threshold() {
        let ms = Duration::from_millis;
        assert!(!is_slow(None, ms(10_000)));
        assert!(is_slow(Some(Duration::ZERO), Duration::ZERO));
        assert!(is_slow(Some(ms(1000)), ms(1000)));
        assert!(!is_slow(Some(ms(1000)), ms(999)));
    }

    #[test]
    fn line_has_every_phase() {
        let ms = Duration::from_millis;
        let p = Phases {
            verify: ms(10),
            senders: ms(5),
            execute: ms(800),
            insert: ms(900),
            history: ms(100),
            total: ms(1000),
            trie_node_loads: 0,
            ..Phases::default()
        };
        assert_eq!(p.commit(), ms(85));
        let v: serde_json::Value = serde_json::from_str(&line(7, "0xab", 30_000_000, 12, &p))
            .unwrap_or(serde_json::Value::Null);
        assert_eq!(v["msg"], "Slow block");
        assert_eq!(v["block"]["number"], 7);
        assert_eq!(v["block"]["tx_count"], 12);
        for k in [
            "verify_ms",
            "senders_ms",
            "execution_ms",
            "commit_ms",
            "history_ms",
            "total_ms",
        ] {
            assert!(v["timing"][k].is_number(), "{k}");
        }
        assert_eq!(v["timing"]["commit_ms"], 85.0);
        assert_eq!(v["throughput"]["mgas_per_sec"], 30.0);
    }

    #[test]
    fn the_state_writes_section_counts_the_diff_and_the_new_code() {
        use alloy_primitives::{Address, Bytes, B256, U256};
        let mut d = xone_state::StateDiff::default();
        d.accounts
            .insert(Address::repeat_byte(1), Some(Default::default()));
        d.accounts.insert(Address::repeat_byte(2), None);
        d.storage
            .insert((Address::repeat_byte(1), B256::ZERO), U256::from(5));
        d.storage
            .insert((Address::repeat_byte(1), B256::repeat_byte(1)), U256::ZERO);
        let codes = [(B256::ZERO, Bytes::from(vec![0u8; 7]))].into();
        let p = Phases {
            writes: Writes::of(&d, &codes),
            ..Phases::default()
        };
        let v: serde_json::Value = serde_json::from_str(&line(1, "0x", 0, 0, &p)).unwrap();
        let w = &v["state_writes"];
        assert_eq!(
            (
                w["accounts"].as_u64(),
                w["accounts_deleted"].as_u64(),
                w["storage_slots"].as_u64()
            ),
            (Some(1), Some(1), Some(1))
        );
        assert_eq!(
            (
                w["storage_slots_deleted"].as_u64(),
                w["code"].as_u64(),
                w["code_bytes"].as_u64()
            ),
            (Some(1), Some(1), Some(7))
        );
    }

    #[test]
    fn the_receive_line_is_emitted_only_with_the_switch_and_names_block_peer_and_times() {
        let wall = SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_123);
        let l = receive_line(
            Some(Duration::from_secs(5)),
            "NewBlock",
            847_716,
            "0xab",
            "1a2b",
            Duration::from_millis(2_500),
            wall,
        )
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&l).unwrap();
        assert_eq!(v["msg"], "Block received");
        assert_eq!(v["how"], "NewBlock");
        assert_eq!(v["block"]["number"], 847_716);
        assert_eq!(v["block"]["hash"], "0xab");
        assert_eq!(v["peer"], "1a2b");
        assert_eq!(v["mono_ms"], 2500.0);
        assert_eq!(v["unix_ms"], 1_700_000_000_123u64);
        assert!(receive_line(None, "NewBlock", 1, "0x", "p", Duration::ZERO, wall).is_none());
        assert!(receive_line(
            Some(Duration::ZERO),
            "NewBlockHashes",
            1,
            "0x",
            "p",
            Duration::ZERO,
            wall
        )
        .is_some());
    }

    #[test]
    fn the_phase_line_carries_the_end_time_to_line_up_with_the_receive_line() {
        let l = line(1, "0xab", 0, 0, &Phases::default());
        let v: serde_json::Value = serde_json::from_str(&l).unwrap();
        assert!(v["end_unix_ms"].as_u64().unwrap() > 1_700_000_000_000);
        assert_eq!(v["block"]["hash"], "0xab");
    }
}
