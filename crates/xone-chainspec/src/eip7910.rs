//! EIP-7910 `eth_config` and EIP-2124 fork hashes, from a geth/Hive genesis `config`.

use alloy_primitives::{Address, B256, U256};
use serde_json::Value;
use std::collections::BTreeMap;

/// Blob-parameter schedule entry (EIP-7840).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobSchedule {
    pub target: u64,
    pub max: u64,
    pub base_fee_update_fraction: u64,
}

/// Material for `eth_config` on an Ethereum-rules chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eip7910 {
    /// EIP-2124 checksum updates in geth declaration order, zeros and duplicates dropped.
    pub fork_checksums: Vec<u64>,
    /// `(activation_time, schedule_key)` in declaration order (`shanghai`, `cancun`, ...).
    pub time_forks: Vec<(u64, String)>,
    pub blob_schedule: BTreeMap<String, BlobSchedule>,
    pub deposit_contract: Option<Address>,
    /// Merge threshold from `terminalTotalDifficulty` (None on XDC).
    pub terminal_total_difficulty: Option<U256>,
    /// `mergeNetsplitBlock`, if the genesis declares it.
    pub merge_netsplit_block: Option<u64>,
    /// `(activation_block, genesis key)` of every declared block fork in geth order, zeros kept
    /// (`debug_config`, #2281).
    pub block_forks: Vec<(u64, String)>,
    /// `daoForkSupport` (geth `DAOForkSupport`): the chain takes the DAO fork at `daoForkBlock`.
    pub dao_fork_support: bool,
}

/// Geth's checksumUpdate / GatherForks order (blocks then times).
pub(crate) const BLOCK_FORKS: &[&str] = &[
    "homesteadBlock",
    "daoForkBlock",
    "eip150Block",
    "eip155Block",
    "eip158Block",
    "byzantiumBlock",
    "constantinopleBlock",
    "petersburgBlock",
    "istanbulBlock",
    "muirGlacierBlock",
    "berlinBlock",
    "londonBlock",
    "arrowGlacierBlock",
    "grayGlacierBlock",
    "mergeNetsplitBlock",
    "mergeBlock",
];

const TIME_FORKS: &[(&str, &str)] = &[
    ("shanghaiTime", "shanghai"),
    ("cancunTime", "cancun"),
    ("pragueTime", "prague"),
    ("osakaTime", "osaka"),
    ("bpo1Time", "bpo1"),
    ("bpo2Time", "bpo2"),
    ("bpo3Time", "bpo3"),
    ("bpo4Time", "bpo4"),
    ("bpo5Time", "bpo5"),
    ("amsterdamTime", "amsterdam"),
    ("bogotaTime", "bogota"),
];

/// Read EIP-7910 material from a genesis `config` object. `None` when nothing Ethereum-specific is present.
pub fn from_config(config: &serde_json::Map<String, Value>) -> Option<Eip7910> {
    let mut seen = std::collections::BTreeSet::new();
    let mut fork_checksums = Vec::new();
    let mut block_forks = Vec::new();
    for key in BLOCK_FORKS {
        if let Some(v) = qty(config.get(*key)) {
            block_forks.push((v, (*key).to_string()));
            if v != 0 && seen.insert(v) {
                fork_checksums.push(v);
            }
        }
    }
    let mut time_forks = Vec::new();
    for (key, name) in TIME_FORKS {
        if let Some(v) = qty(config.get(*key)) {
            if v != 0 && seen.insert(v) {
                fork_checksums.push(v);
            }
            if v != 0 || config.contains_key(*key) {
                time_forks.push((v, (*name).to_string()));
            }
        }
    }
    let mut blob_schedule = BTreeMap::new();
    if let Some(obj) = config.get("blobSchedule").and_then(Value::as_object) {
        for (k, v) in obj {
            let o = match v.as_object() {
                Some(o) => o,
                None => continue,
            };
            let sched = BlobSchedule {
                target: qty(o.get("target")).unwrap_or(0),
                max: qty(o.get("max")).unwrap_or(0),
                base_fee_update_fraction: qty(o.get("baseFeeUpdateFraction")).unwrap_or(0),
            };
            blob_schedule.insert(k.clone(), sched);
        }
    }
    let deposit_contract = config
        .get("depositContractAddress")
        .and_then(Value::as_str)
        .and_then(|s| s.parse().ok());
    let terminal_total_difficulty = config.get("terminalTotalDifficulty").and_then(qty_u256);
    let merge_netsplit_block = qty(config.get("mergeNetsplitBlock"));
    if fork_checksums.is_empty()
        && time_forks.is_empty()
        && blob_schedule.is_empty()
        && deposit_contract.is_none()
        && terminal_total_difficulty.is_none()
    {
        return None;
    }
    Some(Eip7910 {
        fork_checksums,
        time_forks,
        blob_schedule,
        deposit_contract,
        terminal_total_difficulty,
        merge_netsplit_block,
        block_forks,
        dao_fork_support: config
            .get("daoForkSupport")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    })
}

/// Whether the block fork `key` (`byzantiumBlock`, ...) is active at block `number`.
pub fn block_fork_active(info: &Eip7910, key: &str, number: u64) -> bool {
    info.block_forks
        .iter()
        .any(|(b, k)| k == key && *b <= number)
}

fn qty_u256(v: &Value) -> Option<U256> {
    use std::str::FromStr;
    match v {
        Value::Number(n) => n
            .as_u64()
            .map(U256::from)
            .or_else(|| U256::from_str(&n.to_string()).ok()),
        Value::String(s) => U256::from_str(s).ok(),
        _ => None,
    }
}

fn qty(v: Option<&Value>) -> Option<u64> {
    match v? {
        Value::Number(n) => n.as_u64(),
        Value::String(s) if s.starts_with("0x") || s.starts_with("0X") => {
            u64::from_str_radix(&s[2..], 16).ok()
        }
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// IEEE CRC-32 (zlib / geth `crc32.ChecksumIEEE`).
pub fn crc32(data: &[u8], init: u32) -> u32 {
    let mut crc = !init;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// EIP-2124 fork hash: CRC32 of the genesis hash, then of each checksum update as a big-endian u64.
pub fn fork_hash(genesis: B256, updates: &[u64]) -> [u8; 4] {
    let mut h = crc32(genesis.as_slice(), 0);
    for u in updates {
        h = crc32(&u.to_be_bytes(), h);
    }
    h.to_be_bytes()
}

/// EIP-2124 fork hash of the fork active at `timestamp`: the block checksums, and the time
/// checksums not later than `timestamp` (#1506; the scheduled future forks are left out).
pub fn fork_hash_at(genesis: B256, info: &Eip7910, timestamp: u64) -> [u8; 4] {
    let future: Vec<u64> = info
        .time_forks
        .iter()
        .map(|(t, _)| *t)
        .filter(|t| *t > timestamp)
        .collect();
    let passed: Vec<u64> = info
        .fork_checksums
        .iter()
        .copied()
        .filter(|u| !future.contains(u))
        .collect();
    fork_hash(genesis, &passed)
}

/// Whether the time fork `name` is active at `timestamp`.
pub fn time_fork_active(info: &Eip7910, name: &str, timestamp: u64) -> bool {
    info.time_forks
        .iter()
        .any(|(t, n)| n == name && *t <= timestamp)
}

/// The activation times of the forks after `timestamp`: (first, last). `None` without one.
pub fn future_fork_times(info: &Eip7910, timestamp: u64) -> Option<(u64, u64)> {
    let future = info
        .time_forks
        .iter()
        .map(|(t, _)| *t)
        .filter(|t| *t > timestamp);
    Some((future.clone().min()?, future.max()?))
}

/// The current time-fork name and activation time at `timestamp`.
pub fn current_time_fork(info: &Eip7910, timestamp: u64) -> Option<(&str, u64)> {
    info.time_forks
        .iter()
        .rev()
        .find(|(t, _)| *t <= timestamp)
        .map(|(t, n)| (n.as_str(), *t))
}

/// The blob schedule in force at `timestamp` (the latest named schedule whose fork is active).
pub fn active_blob_schedule(info: &Eip7910, timestamp: u64) -> Option<&BlobSchedule> {
    let mut found = None;
    for (t, name) in &info.time_forks {
        if *t <= timestamp {
            if let Some(s) = info.blob_schedule.get(name) {
                found = Some(s);
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;

    #[test]
    fn fork_hash_at_leaves_out_future_forks() {
        let mut cfg = serde_json::Map::new();
        cfg.insert("londonBlock".into(), serde_json::json!(5));
        cfg.insert("shanghaiTime".into(), serde_json::json!(0));
        cfg.insert("cancunTime".into(), serde_json::json!(100));
        cfg.insert("pragueTime".into(), serde_json::json!(200));
        let info = from_config(&cfg).unwrap();
        let g = B256::repeat_byte(1);
        assert_eq!(fork_hash_at(g, &info, 99), fork_hash(g, &[5]));
        assert_eq!(fork_hash_at(g, &info, 100), fork_hash(g, &[5, 100]));
        assert_eq!(
            fork_hash_at(g, &info, 500),
            fork_hash(g, &info.fork_checksums)
        );
        assert_eq!(future_fork_times(&info, 99), Some((100, 200)));
        assert_eq!(future_fork_times(&info, 150), Some((200, 200)));
        assert_eq!(future_fork_times(&info, 200), None);
        assert!(time_fork_active(&info, "cancun", 100));
        assert!(!time_fork_active(&info, "prague", 199));
    }

    #[test]
    fn official_hive_rpc_compat_fork_hash() {
        let genesis = b256!("202f4eff9f2f9447e497280d37eca304ec075091bc3c694f887cfe067f9cd43f");
        assert_eq!(crc32(genesis.as_slice(), 0), 0xa82a_b029);
        let updates = [
            3u64, 6, 9, 12, 15, 18, 21, 24, 27, 30, 33, 36, 390, 420, 450, 480, 510, 540, 570,
        ];
        assert_eq!(fork_hash(genesis, &updates), [0xf1, 0x41, 0xe5, 0xfa]);
    }
}
