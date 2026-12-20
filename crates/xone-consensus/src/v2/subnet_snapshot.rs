//! Official XDC-Subnet snapshots.
//!
//! Official `SnapshotV2` (XinFinOrg/XDC-Subnet `engines/engine_v2/snapshot.go` at
//! `5f9d76693293`) is a gap-block record of the next epoch's masternodes and
//! `NextEpochPenalties`. It is not the mainnet V2 candidate pool
//! ([`super::gap_snapshot::SnapshotV2`]): that type and its packed
//! `ConsensusSnapshot` row stay unchanged, and these helpers are used only when
//! `XdposConfig::subnet` is true.
//!
//! Epoch switch is `block % epoch == 0`. The snapshot of a gap block is keyed
//! by that block's hash. At the following epoch switch, current validators are
//! the snapshot's masternodes minus its penalties, cut at
//! [`SUBNET_MAX_MASTERNODES`].

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, Bytes, B256};
use serde::{Deserialize, Serialize};

use super::masternodes;
use crate::v1::checkpoint::masternodes_of;

/// Official `common.MaxMasternodes` on an XDC-Subnet (`common/constants.go`).
pub const SUBNET_MAX_MASTERNODES: usize = 108;
/// Official `common.MinimunMinerBlockPerEpoch`: a masternode that mines fewer
/// blocks than this in an epoch is penalised.
pub const SUBNET_MIN_MINER_BLOCKS: u64 = 1;

/// Official gap-block snapshot (`SnapshotV2` in engine_v2/snapshot.go).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubnetSnapshot {
    pub number: u64,
    pub hash: B256,
    /// Official JSON key `masterNodes`.
    #[serde(rename = "masterNodes")]
    pub next_masters: Vec<Address>,
    /// Official JSON key `penalties` (`NextEpochPenalties`).
    #[serde(rename = "penalties", default)]
    pub next_penalties: Vec<Address>,
}

impl SubnetSnapshot {
    pub fn new(
        number: u64,
        hash: B256,
        next_masters: Vec<Address>,
        next_penalties: Vec<Address>,
    ) -> Self {
        Self {
            number,
            hash,
            next_masters,
            next_penalties,
        }
    }

    /// Genesis snapshot: masternodes packed in `extraData[32:len-65]`, no penalties
    /// (`epochSwitch.go` for block 0, and the first stored snapshot when the V2
    /// switch is 0).
    pub fn from_genesis_extra(
        extra: &[u8],
        hash: B256,
    ) -> Result<Self, crate::verify::HeaderError> {
        Ok(Self::new(0, hash, masternodes_of(extra)?, Vec::new()))
    }

    /// Official `calcMasternodes`: candidates minus penalties, in candidate
    /// order, cut at [`SUBNET_MAX_MASTERNODES`].
    pub fn validators(&self) -> Vec<Address> {
        masternodes::calc(
            &self.next_masters,
            &self.next_penalties,
            SUBNET_MAX_MASTERNODES,
        )
    }

    /// Official on-disk JSON (`storeSnapshot` / `loadSnapshot`).
    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

/// Official `IsEpochSwitch`: `number % epoch == 0`. `false` when `epoch` is 0.
pub fn is_epoch_switch(number: u64, epoch: u64) -> bool {
    epoch != 0 && number.is_multiple_of(epoch)
}

/// Official `IsGapPlusOneBlock`: block 1, or `number % epoch == epoch - gap + 1`. The `+ 1`
/// wraps as Go's `uint64` does (only at `epoch = u64::MAX, gap = 0`). `gap == epoch` is a legal
/// config (`validate` refuses only `gap > epoch`) and gives `number % epoch == 1`, as in Go.
pub fn is_gap_plus_one(number: u64, epoch: u64, gap: u64) -> bool {
    if epoch == 0 || gap > epoch {
        return false;
    }
    if number == 1 {
        return true;
    }
    number % epoch == (epoch - gap).wrapping_add(1)
}

/// Official `getSnapshot` gap of `number`: `number - number % epoch - gap`, or 0
/// when that would underflow.
pub fn snapshot_gap(number: u64, epoch: u64, gap: u64) -> Option<u64> {
    super::gap_snapshot::gap_number(number, epoch, gap).ok()
}

/// Validator, next-validator and penalty lists a header at `number` must carry
/// (official `Prepare` / `verifyHeader`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderLists {
    pub validators: Vec<Address>,
    pub next_validators: Vec<Address>,
    pub penalties: Vec<Address>,
}

/// Lists for a header: current validators only at an epoch switch; next
/// validators and penalties only at the gap-plus-one block, from the snapshot
/// of the gap (parent) block.
/// Packed 20-byte address list used on the in-memory [`crate::verify`] header.
pub fn pack(addrs: &[Address]) -> Bytes {
    addrs.iter().flat_map(|a| a.0).collect::<Vec<u8>>().into()
}

pub fn lists_for(number: u64, epoch: u64, gap: u64, snap: Option<&SubnetSnapshot>) -> HeaderLists {
    let mut out = HeaderLists::default();
    if is_epoch_switch(number, epoch) {
        if let Some(s) = snap {
            out.validators = s.validators();
        }
    }
    if is_gap_plus_one(number, epoch, gap) {
        if let Some(s) = snap {
            out.next_validators = s.next_masters.clone();
            out.penalties = s.next_penalties.clone();
        }
    }
    out
}

/// One canonical header in a penalty walk (newest first from the parent of the
/// gap). `masternodes` is the signer set of the epoch that header is in.
#[derive(Debug, Clone)]
pub struct MinedBlock {
    pub number: u64,
    pub coinbase: Address,
    pub penalties: Vec<Address>,
    pub masternodes: Vec<Address>,
}

/// Official `HookPenalty` at a gap block (`eth/hooks/engine_v2_hooks.go`):
/// masternodes that mined fewer than `min_blocks` in an epoch, plus the
/// previous epoch's header penalties, minus comeback signers, unique and
/// sorted by address bytes.
///
/// `walk` is the parent of the gap, then each ancestor, down through
/// `stop_number` (gap − epoch, or 1 when the gap is in the first epoch).
/// `comebacks` are signers of signing transactions in the official search
/// window; pass an empty set when none apply.
pub fn penalties_at_gap(
    walk: &[MinedBlock],
    gap_number: u64,
    epoch: u64,
    min_blocks: u64,
    comebacks: &BTreeSet<Address>,
) -> Vec<Address> {
    let stop = if gap_number <= epoch {
        1
    } else {
        gap_number.saturating_sub(epoch)
    };
    let prev_pen_at = stop.saturating_add(1);
    let mut penalties: Vec<Address> = Vec::new();
    let mut prev_penalties: Vec<Address> = Vec::new();
    let mut stats: BTreeMap<Address, u64> = BTreeMap::new();

    for b in walk {
        if b.number == prev_pen_at {
            prev_penalties = b.penalties.clone();
        }
        *stats.entry(b.coinbase).or_insert(0) += 1;
        if is_epoch_switch(b.number, epoch) || b.number <= stop {
            for addr in &b.masternodes {
                let total = stats.get(addr).copied().unwrap_or(0);
                if total < min_blocks {
                    penalties.push(*addr);
                }
            }
            stats.clear();
            if b.number <= stop {
                break;
            }
        }
    }
    penalties.extend(prev_penalties);

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for p in penalties {
        if comebacks.contains(&p) {
            continue;
        }
        if seen.insert(p) {
            out.push(p);
        }
    }
    out.sort_by_key(|x| x.to_checksum(None));
    out
}

/// In-memory snapshot store, keyed by the gap block hash (official `XDPoS-V2-` + hash).
/// Mainnet history does not use this map.
#[derive(Debug, Default, Clone)]
pub struct SnapshotStore {
    by_hash: BTreeMap<B256, SubnetSnapshot>,
}

impl SnapshotStore {
    pub fn put(&mut self, snap: SubnetSnapshot) {
        self.by_hash.insert(snap.hash, snap);
    }

    pub fn get(&self, hash: B256) -> Option<&SubnetSnapshot> {
        self.by_hash.get(&hash)
    }

    pub fn is_empty(&self) -> bool {
        self.by_hash.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::checkpoint::EXTRA_VANITY;
    use alloy_primitives::bytes;
    use xone_primitives::EXTRA_SEAL;

    fn a(n: u8) -> Address {
        Address::repeat_byte(n)
    }

    fn genesis_extra(masters: &[Address]) -> Vec<u8> {
        let mut extra = vec![0u8; EXTRA_VANITY];
        for m in masters {
            extra.extend_from_slice(m.as_slice());
        }
        extra.extend_from_slice(&[0u8; EXTRA_SEAL]);
        extra
    }

    fn block(
        number: u64,
        coinbase: Address,
        masternodes: &[Address],
        penalties: Vec<Address>,
    ) -> MinedBlock {
        MinedBlock {
            number,
            coinbase,
            penalties,
            masternodes: masternodes.to_vec(),
        }
    }

    #[test]
    fn genesis_snapshot_reads_masternodes_from_extra_and_has_no_penalties() {
        let masters = vec![a(1), a(2), a(3)];
        let hash = B256::repeat_byte(0x11);
        let snap = SubnetSnapshot::from_genesis_extra(&genesis_extra(&masters), hash).unwrap();
        assert_eq!(snap.number, 0);
        assert_eq!(snap.hash, hash);
        assert_eq!(snap.next_masters, masters);
        assert!(snap.next_penalties.is_empty());
        assert_eq!(snap.validators(), masters);
        assert!(is_epoch_switch(0, 90));
    }

    #[test]
    fn official_json_round_trips_and_uses_official_keys() {
        let snap = SubnetSnapshot::new(450, B256::repeat_byte(0xab), vec![a(1), a(2)], vec![a(9)]);
        let raw = snap.to_json().unwrap();
        let v: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert!(v.get("masterNodes").is_some(), "{v}");
        assert!(v.get("penalties").is_some(), "{v}");
        assert!(v.get("NextEpochPenalties").is_none());
        assert_eq!(SubnetSnapshot::from_json(&raw).unwrap(), snap);
        // A missing penalties field is an empty list (official nil slice).
        let mut obj = v;
        obj.as_object_mut().unwrap().remove("penalties");
        let back = SubnetSnapshot::from_json(obj.to_string().as_bytes()).unwrap();
        assert!(back.next_penalties.is_empty());
    }

    #[test]
    fn epoch_switch_and_gap_plus_one_follow_official_rules() {
        let epoch = 900;
        let gap = 450;
        assert!(is_epoch_switch(0, epoch));
        assert!(is_epoch_switch(epoch, epoch));
        assert!(is_epoch_switch(2 * epoch, epoch));
        assert!(!is_epoch_switch(1, epoch));
        assert!(!is_epoch_switch(epoch + 1, epoch));
        assert!(!is_epoch_switch(0, 0));

        assert!(is_gap_plus_one(1, epoch, gap));
        assert!(is_gap_plus_one(epoch - gap + 1, epoch, gap)); // 451
        assert!(is_gap_plus_one(epoch + (epoch - gap + 1), epoch, gap)); // 1351
        assert!(!is_gap_plus_one(450, epoch, gap));
        assert!(!is_gap_plus_one(epoch, epoch, gap));
        assert!(!is_gap_plus_one(2, 90, 45)); // 90-45+1 = 46, not 2
        assert!(is_gap_plus_one(0, u64::MAX, 0)); // Go's uint64: MAX - 0 + 1 wraps to 0
        assert!(!is_gap_plus_one(2, u64::MAX, 0));
        // gap == epoch: Go `epoch - gap + 1` is 1
        assert!(is_gap_plus_one(901, 900, 900));
        assert!(is_gap_plus_one(1801, 900, 900));
        assert!(!is_gap_plus_one(900, 900, 900));
    }

    #[test]
    fn rotate_at_epoch_and_double_epoch_applies_queued_penalties() {
        let epoch = 90;
        let gap = 45;
        let hash0 = B256::repeat_byte(0x10);
        let genesis =
            SubnetSnapshot::from_genesis_extra(&genesis_extra(&[a(1), a(2), a(3)]), hash0).unwrap();
        let store = {
            let mut s = SnapshotStore::default();
            s.put(genesis.clone());
            s
        };
        // First epoch: no penalties queued, validators stay the genesis set.
        let at_90 = lists_for(epoch, epoch, gap, store.get(hash0));
        assert_eq!(at_90.validators, vec![a(1), a(2), a(3)]);
        assert!(at_90.next_validators.is_empty());
        assert!(at_90.penalties.is_empty());

        // Gap of the second epoch (90 - 0 - 45 = 45, and later 180-0-45=135).
        let snap45 = SubnetSnapshot::new(
            45,
            B256::repeat_byte(0x45),
            vec![a(1), a(2), a(3), a(4)],
            vec![a(2)],
        );
        let mut store = store;
        store.put(snap45.clone());
        let at_90_from_gap = lists_for(epoch, epoch, gap, Some(&snap45));
        assert_eq!(at_90_from_gap.validators, vec![a(1), a(3), a(4)]);

        let at_46 = lists_for(46, epoch, gap, Some(&snap45));
        assert!(at_46.validators.is_empty());
        assert_eq!(at_46.next_validators, vec![a(1), a(2), a(3), a(4)]);
        assert_eq!(at_46.penalties, vec![a(2)]);

        // Next gap queues a new penalty; switch at 180 applies it.
        let snap135 = SubnetSnapshot::new(
            135,
            B256::repeat_byte(0x87),
            vec![a(1), a(3), a(4), a(5)],
            vec![a(3), a(5)],
        );
        let at_180 = lists_for(2 * epoch, epoch, gap, Some(&snap135));
        assert_eq!(at_180.validators, vec![a(1), a(4)]);
        assert!(at_180.next_validators.is_empty());
        assert!(at_180.penalties.is_empty());
    }

    #[test]
    fn penalties_count_idle_masternodes_and_carry_the_previous_epoch() {
        let epoch = 90;
        let _gap = 45;
        // First gap is 45. Walk 44..=1, stop = 1. Epoch switch at 0 is not in the
        // walk; the first-epoch masternodes are attached to every mid-epoch block.
        let m1 = [a(1), a(2), a(3)];
        // 1 mined by 1, 2..44 mined by 1 and 3 only: 2 mined nothing.
        let mut walk = Vec::new();
        for n in (1..=44).rev() {
            let who = if n == 2 { a(3) } else { a(1) };
            walk.push(block(n, who, &m1, vec![]));
        }
        let first = penalties_at_gap(&walk, 45, epoch, SUBNET_MIN_MINER_BLOCKS, &BTreeSet::new());
        assert_eq!(first, vec![a(2)], "{first:?}");

        // Second gap 135. Walk 134..=45. Epoch switch 90. Previous penalties sit
        // on the previous gap+1 block (stop=45, prev at 46).
        let m2 = [a(1), a(3), a(4)];
        let mut walk = Vec::new();
        for n in (45..=134).rev() {
            let mn = if n >= 90 { &m2[..] } else { &m1[..] };
            // a(4) never mines in 90..=134; a(3) mines once; a(1) mines the rest.
            // a(2) was already penalised and is carried via header.Penalties at 46.
            // a(3) mines once in each epoch segment so it is not penalised.
            let who = if n == 100 || n == 50 { a(3) } else { a(1) };
            let penalties = if n == 46 { vec![a(2)] } else { vec![] };
            walk.push(block(n, who, mn, penalties));
        }
        let second = penalties_at_gap(&walk, 135, epoch, SUBNET_MIN_MINER_BLOCKS, &BTreeSet::new());
        assert_eq!(second, vec![a(2), a(4)], "{second:?}");

        // A comeback signing transaction lifts a(2) out of the carried set.
        let mut back = BTreeSet::new();
        back.insert(a(2));
        let released = penalties_at_gap(&walk, 135, epoch, SUBNET_MIN_MINER_BLOCKS, &back);
        assert_eq!(released, vec![a(4)], "{released:?}");
    }

    #[test]
    fn cap_cuts_after_removing_penalties() {
        let masters: Vec<_> = (1..=110).map(a).collect();
        let snap = SubnetSnapshot::new(45, B256::ZERO, masters, vec![a(1), a(2)]);
        let v = snap.validators();
        assert_eq!(v.len(), SUBNET_MAX_MASTERNODES);
        assert_eq!(v[0], a(3));
        assert!(!v.contains(&a(1)) && !v.contains(&a(2)));
    }

    #[test]
    fn packed_mainnet_gap_row_is_not_this_json() {
        // The mainnet ConsensusSnapshot row is packed addresses, not JSON.
        // A SubnetSnapshot JSON must not be readable as that row.
        let snap = SubnetSnapshot::new(5, B256::repeat_byte(1), vec![a(1), a(2)], vec![a(3)]);
        let json = snap.to_json().unwrap();
        assert!(!json.len().is_multiple_of(20) || json.is_empty() || json[0] == b'{');
        assert_eq!(json[0], b'{');
        // And a packed row is not official JSON.
        let packed = bytes!("0101010101010101010101010101010101010101");
        assert!(SubnetSnapshot::from_json(packed.as_ref()).is_err());
    }
}

/// Kani harness, invariant 28 (`ci/kani.sh`). Bound: all `u64` inputs, epoch 0 included.
#[cfg(kani)]
mod proofs {
    #[kani::proof]
    fn gap_functions_are_total() {
        let (n, e, g) = (kani::any(), kani::any(), kani::any());
        let r = super::super::gap_snapshot::gap_number(n, e, g);
        assert_eq!(r.is_err(), e == 0);
        if let Ok(b) = r {
            assert!(b <= n);
        }
        let _ = super::is_gap_plus_one(n, e, g);
    }
}
