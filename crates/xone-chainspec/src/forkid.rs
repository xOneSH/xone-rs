//! EIP-2124 fork identifier, matching geth `core/forkid`.
//!
//! Only the public Ethereum `*Block` and `*Time` fields of a geth `ChainConfig`
//! are gathered. XDC TIP rows must not enter the checksum: Hive testers use
//! the same schedule as go-ethereum.

use alloy_primitives::B256;
use alloy_rlp::{RlpDecodable, RlpEncodable};
use serde_json::Value;

/// geth `params.ChainConfig` block-fork JSON keys, in any order (we sort values).
const ETH_BLOCK_KEYS: &[&str] = &[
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
];

/// geth `params.ChainConfig` timestamp-fork JSON keys.
const ETH_TIME_KEYS: &[&str] = &[
    "shanghaiTime",
    "cancunTime",
    "pragueTime",
    "osakaTime",
    "bpo1Time",
    "bpo2Time",
    "bpo3Time",
    "bpo4Time",
    "bpo5Time",
    "amsterdamTime",
    "bogotaTime",
    "ubtTime",
    // devnet row (`crate::EIP8151_BASE_2800_TIME_KEY`): a gas change, so peers that differ split
    "eip8151Base2800Time",
    // devnet row (EIP-8131, `crate::EIP8131_TIME_KEY`): a rule change, so peers that differ split
    "eip8131Time",
    // devnet row (EIP-3298, `crate::EIP3298_TIME_KEY`): a rule change, so peers that differ split
    "eip3298Time",
    // devnet row (EIP-7709, `crate::EIP7709_TIME_KEY`): a rule change, so peers that differ split
    "eip7709Time",
    // devnet row (EIP-8116, `crate::EIP8116_TIME_KEY`): a receipt change, so peers that differ split
    "eip8116Time",
];

/// Passed and upcoming forks used to build a ForkID, after geth `gatherForks`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ForkSchedule {
    /// Genesis timestamp; time forks at or before this are skipped.
    pub genesis_time: u64,
    /// Unique, sorted block forks, with 0 (genesis rules) removed.
    pub block_forks: Vec<u64>,
    /// Unique, sorted time forks, with values `<= genesis_time` removed.
    pub time_forks: Vec<u64>,
}

/// EIP-2124 identifier: CRC32 of the genesis hash and passed forks, plus the
/// next unpassed fork (or 0).
/// On the wire (eth Status, ENR `eth`) it is the RLP list `[hash, next]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, RlpEncodable, RlpDecodable)]
pub struct ForkId {
    pub hash: [u8; 4],
    pub next: u64,
}

impl ForkSchedule {
    /// Build the schedule from a geth/Hive genesis `config` object and genesis time.
    pub fn from_config(config: &Value, genesis_time: u64) -> Self {
        let Some(obj) = config.as_object() else {
            return Self {
                genesis_time,
                ..Self::default()
            };
        };
        let mut block_forks = Vec::new();
        for key in ETH_BLOCK_KEYS {
            if let Some(n) = json_u64(obj.get(*key)) {
                block_forks.push(n);
            }
        }
        let mut time_forks = Vec::new();
        for key in ETH_TIME_KEYS {
            if let Some(n) = json_u64(obj.get(*key)) {
                time_forks.push(n);
            }
        }
        dedup_sort(&mut block_forks);
        dedup_sort(&mut time_forks);
        if block_forks.first().copied() == Some(0) {
            block_forks.remove(0);
        }
        while time_forks.first().is_some_and(|t| *t <= genesis_time) {
            time_forks.remove(0);
        }
        Self {
            genesis_time,
            block_forks,
            time_forks,
        }
    }

    /// `forkid.NewID`: checksum at (`head` number, `time`).
    pub fn id(&self, genesis_hash: B256, head: u64, time: u64) -> ForkId {
        let mut hash = crc32_ieee(genesis_hash.as_slice());
        for fork in &self.block_forks {
            if *fork <= head {
                hash = checksum_update(hash, *fork);
                continue;
            }
            return ForkId {
                hash: hash.to_be_bytes(),
                next: *fork,
            };
        }
        for fork in &self.time_forks {
            if *fork <= time {
                hash = checksum_update(hash, *fork);
                continue;
            }
            return ForkId {
                hash: hash.to_be_bytes(),
                next: *fork,
            };
        }
        ForkId {
            hash: hash.to_be_bytes(),
            next: 0,
        }
    }
}

/// Why [`ForkSchedule::validate`] refused a remote ForkID. `Display` is geth's `forkid` error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ForkIdError {
    #[error("remote needs update")]
    RemoteStale,
    #[error("local incompatible or needs update")]
    LocalIncompatibleOrStale,
}

impl ForkSchedule {
    /// EIP-2124 validation of `remote` against our chain at (`head`, `time`), after geth
    /// `forkid.newFilter`. Rule numbers are those of the EIP.
    pub fn validate(
        &self,
        genesis_hash: B256,
        head: u64,
        time: u64,
        remote: ForkId,
    ) -> Result<(), ForkIdError> {
        let nb = self.block_forks.len();
        let forks: Vec<u64> = self
            .block_forks
            .iter()
            .chain(&self.time_forks)
            .copied()
            .collect();
        let mut sums = Vec::with_capacity(forks.len() + 1);
        let mut hash = crc32_ieee(genesis_hash.as_slice());
        sums.push(hash.to_be_bytes());
        for f in &forks {
            hash = checksum_update(hash, *f);
            sums.push(hash.to_be_bytes());
        }
        let passed = |i: usize| match forks.get(i) {
            None => false, // the dummy last fork is never passed
            Some(f) if i < nb => head >= *f,
            Some(f) => time >= *f,
        };
        for i in 0..=forks.len() {
            if passed(i) {
                continue;
            }
            if sums[i] == remote.hash {
                // rule 1a: a fork the remote announces has already passed here
                return if remote.next > 0
                    && (if i < nb || self.time_forks.is_empty() {
                        head
                    } else {
                        time
                    }) >= remote.next
                {
                    Err(ForkIdError::LocalIncompatibleOrStale)
                } else {
                    Ok(())
                };
            }
            // rule 2: the remote checksum is a subset of ours
            if let Some(j) = sums[..i].iter().position(|s| *s == remote.hash) {
                return if forks[j] != remote.next {
                    Err(ForkIdError::RemoteStale)
                } else {
                    Ok(())
                };
            }
            // rule 3: a superset, we are only out of sync
            if sums[i + 1..].contains(&remote.hash) {
                return Ok(());
            }
            return Err(ForkIdError::LocalIncompatibleOrStale);
        }
        Ok(())
    }
}

fn json_u64(v: Option<&Value>) -> Option<u64> {
    let v = v?;
    if v.is_null() {
        return None;
    }
    if let Some(n) = v.as_u64() {
        return Some(n);
    }
    if let Some(s) = v.as_str() {
        return s
            .parse()
            .ok()
            .or_else(|| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
    }
    None
}

fn dedup_sort(v: &mut Vec<u64>) {
    v.sort_unstable();
    v.dedup();
}

fn crc32_ieee(data: &[u8]) -> u32 {
    crate::eip7910::crc32(data, 0)
}

fn checksum_update(hash: u32, fork: u64) -> u32 {
    crate::eip7910::crc32(&fork.to_be_bytes(), hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;
    use serde_json::json;

    /// The wire form is the geth `[hash, next]` list: mainnet's Homestead id, golden bytes.
    #[test]
    fn fork_id_rlp_is_the_geth_list() {
        let id = ForkId {
            hash: [0xfc, 0x64, 0xec, 0x04],
            next: 1_150_000,
        };
        let want = [0xc9, 0x84, 0xfc, 0x64, 0xec, 0x04, 0x83, 0x11, 0x8c, 0x30];
        assert_eq!(alloy_rlp::encode(id), want);
        assert_eq!(
            <ForkId as alloy_rlp::Decodable>::decode(&mut &want[..]),
            Ok(id)
        );
    }

    #[test]
    fn ieee_crc32_of_the_check_string_is_cbf43926() {
        assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);
        assert_eq!(crate::eip7910::crc32(b"123456789", 0), 0xcbf4_3926);
    }

    #[test]
    fn genesis_only_forkid_is_crc32_of_the_hash() {
        let genesis = b256!("1518c33dab6ed4dbb2d0c48239ac2f00acc0e28dc43660bb745a0f127552024c");
        let sched = ForkSchedule::default();
        let id = sched.id(genesis, 0, 0);
        assert_eq!(id.hash, crc32_ieee(genesis.as_slice()).to_be_bytes());
        assert_eq!(id.next, 0);
    }

    #[test]
    fn hive_devp2p_schedule_skips_block_zero_and_shanghai_at_genesis() {
        let cfg = json!({
            "homesteadBlock": 0,
            "londonBlock": 0,
            "mergeNetsplitBlock": 0,
            "shanghaiTime": 0,
            "cancunTime": 60,
            "pragueTime": 120,
            "osakaTime": 180,
            "bpo1Time": 240,
            "bpo2Time": 300,
            "amsterdamTime": 360,
            "tip2019Block": 999999999
        });
        let s = ForkSchedule::from_config(&cfg, 0);
        assert!(s.block_forks.is_empty(), "{:?}", s.block_forks);
        assert_eq!(s.time_forks, vec![60, 120, 180, 240, 300, 360]);
        let genesis = B256::ZERO;
        let at_genesis = s.id(genesis, 0, 0);
        assert_eq!(at_genesis.next, 60);
        assert_eq!(
            at_genesis.hash,
            crc32_ieee(genesis.as_slice()).to_be_bytes()
        );
        let after_cancun = s.id(genesis, 10, 60);
        assert_eq!(after_cancun.next, 120);
        assert_ne!(after_cancun.hash, at_genesis.hash);
    }

    /// EIP-2124 mainnet table (forks up to Petersburg) and its filter cases.
    #[test]
    fn eip2124_mainnet_vectors() {
        let genesis = b256!("d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3");
        let s = ForkSchedule {
            genesis_time: 0,
            block_forks: vec![
                1_150_000, 1_920_000, 2_463_000, 2_675_000, 4_370_000, 7_280_000,
            ],
            time_forks: vec![],
        };
        for (head, hash, next) in [
            (0, 0xfc64_ec04u32, 1_150_000),
            (1_149_999, 0xfc64_ec04, 1_150_000),
            (1_150_000, 0x97c2_c34c, 1_920_000),
            (1_920_000, 0x91d1_f948, 2_463_000),
            (2_463_000, 0x7a64_da13, 2_675_000),
            (2_675_000, 0x3edd_5b10, 4_370_000),
            (4_370_000, 0xa00b_c324, 7_280_000),
            (7_280_000, 0x668d_b0af, 0),
            (7_987_396, 0x668d_b0af, 0),
        ] {
            let id = s.id(genesis, head, 0);
            assert_eq!(
                (id.hash, id.next),
                (hash.to_be_bytes(), next),
                "head {head}"
            );
        }
        let id = |h: u32, next| ForkId {
            hash: h.to_be_bytes(),
            next,
        };
        let stale = Err(ForkIdError::RemoteStale);
        let bad = Err(ForkIdError::LocalIncompatibleOrStale);
        for (head, remote, want) in [
            // same chain, same fork state
            (7_987_396, id(0x668d_b0af, 0), Ok(())),
            (7_279_999, id(0xa00b_c324, 7_280_000), Ok(())),
            (7_987_396, id(0x668d_b0af, 7_280_000 + 1_000_000), Ok(())),
            // remote has not passed Petersburg and announces it: fine
            (7_987_396, id(0xa00b_c324, 7_280_000), Ok(())),
            // remote has not passed Petersburg and does not announce it: it is stale
            (7_987_396, id(0xa00b_c324, 0), stale),
            (7_987_396, id(0xa00b_c324, 7_280_001), stale),
            // remote is ahead of us: we are only out of sync
            (4_369_999, id(0x668d_b0af, 0), Ok(())),
            (0, id(0x97c2_c34c, 1_920_000), Ok(())),
            // rule 1a: the remote fork already passed here, we are stale or on another chain
            (7_987_396, id(0x668d_b0af, 7_000_000), bad),
            // unknown checksum
            (7_987_396, id(0xdead_beef, 0), bad),
            (0, id(0xdead_beef, 1_150_000), bad),
        ] {
            assert_eq!(
                s.validate(genesis, head, 0, remote),
                want,
                "head {head} {remote:?}"
            );
        }
        assert_eq!(
            ForkIdError::LocalIncompatibleOrStale.to_string(),
            "local incompatible or needs update"
        );
        assert_eq!(ForkIdError::RemoteStale.to_string(), "remote needs update");
    }

    #[test]
    fn time_forks_are_filtered_by_timestamp() {
        let g = B256::ZERO;
        let s = ForkSchedule {
            genesis_time: 0,
            block_forks: vec![],
            time_forks: vec![60, 120],
        };
        let at = |t| s.id(g, 100, t);
        assert!(s.validate(g, 100, 130, at(130)).is_ok());
        // the remote is behind Cancun-like fork 120 and does not announce it
        let old = ForkId { next: 0, ..at(60) };
        assert_eq!(s.validate(g, 100, 130, old), Err(ForkIdError::RemoteStale));
        // our clock has passed the fork the remote announces
        let ahead = ForkId {
            hash: at(0).hash,
            next: 60,
        };
        assert_eq!(s.validate(g, 100, 0, ahead), Ok(()));
        // rule 1a on a time fork: we passed the fork the remote announces for itself
        let same = ForkId {
            hash: at(60).hash,
            next: 100,
        };
        assert!(s.validate(g, 100, 130, same).is_err());
    }
}
