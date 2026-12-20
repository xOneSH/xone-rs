//! How far below a block every rule reads, derived from the chain spec, and the typed refusal for
//! history that a pivoted node does not hold. The table with the source line of every row is
//! `spec/retention.md`; the arms below carry the arithmetic.
//!
//! A lookback is a number of blocks below the block `n` the rule runs on: the rule reads block
//! `n - lookback` and everything above it up to `n`. `E` is `XDPoS.epoch`, `G` is `XDPoS.gap`.
//! Epochs are counted in rounds and a round makes at most one block, so an epoch holds at most `E`
//! blocks and the walk to the `k`-th epoch switch below `n` is at most `k * E` blocks. On the
//! Apothem archive the spacing of 2,532 consecutive switches is 12 to 900 blocks, the two-switch
//! span is at most 1,800 and the five-switch span is exactly 4,500 (`tests/bootstrap/`).

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::Address;

use xone_chainspec::{ChainSpec, V2Config, V2};
use xone_consensus::chain::RANGE_RETURN_SIGNER;
use xone_consensus::penalty::{v1::LIMIT_PENALTY_EPOCH, v2::post_upgrade_limit};
use xone_consensus::reward::{self, v1::checkpoint_period, Rule as Pay};

/// A kind of data a rule reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    Header,
    Body,
    Receipt,
    /// The candidate pool (`SnapshotV2`, or the V1 signer snapshot) stored at a gap block. It is
    /// derived from the 0x88 state at that block, which a node that pivoted above it does not have.
    GapSnapshot,
    /// The state of the pivot block. Nothing below it is kept.
    State,
}

/// A rule that reads history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    V1Reward,
    V2Reward,
    TieredReward,
    V1Penalty,
    V2PenaltyPre,
    V2PenaltyPost,
    GapPool,
    V1Snapshot,
    QcEpoch,
    ThreeChain,
    TcWalk,
    RpcMasternodes,
    RpcMissedRounds,
    RpcGetLogs,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Missing {
    #[error(
        "{class:?} of block {block} is below the retained history (first retained {floor}, pivot {pivot})"
    )]
    UnsupportedHistory {
        class: Class,
        block: u64,
        floor: u64,
        pivot: u64,
    },
    /// The state is held, but a read of the store failed while it was read: the answer
    /// is refused rather than reported as an absent account or a zero slot.
    #[error("a read of the state store failed: {0}")]
    StorageFailure(String),
    /// Receipts below the full floor were kept only for selected contracts. A query that
    /// is not limited to those contracts, or that starts below the selective coverage, is
    /// refused: it is never answered as an empty log or receipt list.
    #[error(
        "receipts of block {block} are selectively retained (full receipts from {full_from}, selective coverage from {selective_from:?}); this query is not limited to the kept contracts or is below that coverage"
    )]
    IncompleteReceipts {
        block: u64,
        full_from: u64,
        selective_from: Option<u64>,
    },
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the epoch is zero")]
    ZeroEpoch,
    #[error("block number out of range")]
    Overflow,
    #[error(transparent)]
    Missing(#[from] Missing),
}

impl Rule {
    /// The rules a block triggers by itself. They set the retention.
    pub const CONSENSUS: [Rule; 11] = [
        Rule::V1Reward,
        Rule::V2Reward,
        Rule::TieredReward,
        Rule::V1Penalty,
        Rule::V2PenaltyPre,
        Rule::V2PenaltyPost,
        Rule::GapPool,
        Rule::V1Snapshot,
        Rule::QcEpoch,
        Rule::ThreeChain,
        Rule::TcWalk,
    ];
    /// The rules a client request triggers. They are served inside the retention, not the reverse.
    pub const RPC: [Rule; 3] = [
        Rule::RpcMasternodes,
        Rule::RpcMissedRounds,
        Rule::RpcGetLogs,
    ];

    /// What the rule reads when it runs on block `n`: (class, blocks below `n`). Empty when the
    /// rule does not run on `n` (another fork row or consensus version is in force).
    pub fn lookback(self, spec: &ChainSpec, n: u64) -> Result<Vec<(Class, u64)>, Error> {
        let x = &spec.xdpos;
        let (e, g) = (x.epoch, x.gap);
        if e == 0 {
            return Err(Error::ZeroEpoch);
        }
        let switch = x.v2.as_ref().map(|v| v.switch_block);
        let v2 = switch.is_some_and(|s| n > s);
        let comeback = switch.is_some_and(|s| n > e.saturating_add(s));
        let w = u64::try_from(RANGE_RETURN_SIGNER).map_err(|_| Error::Overflow)?;
        let two = e.saturating_mul(2);
        let pool = e.saturating_mul(3).saturating_add(g) - 1; // see TieredReward
        let reads: Vec<(Class, u64)> = match self {
            // reward.go:80-91: blocks n-2r+1 ..= n-1 and the checkpoint header n-2r. Before
            // TIPSigning a sign transaction needs its receipt (reward.go:131-145).
            Self::V1Reward if reward::rule(spec, n) == Pay::V1 => {
                let r = checkpoint_period(spec).saturating_mul(2);
                let mut v = vec![(Class::Header, r), (Class::Body, r - 1)];
                if !spec
                    .effective
                    .tip_signing
                    .is_active(n.saturating_sub(r - 1))
                {
                    v.push((Class::Receipt, r - 1));
                }
                v
            }
            // engine_v2_hooks.go:681-728: walk to the second epoch switch below n (its header is
            // read), bodies of every block above it. Two epochs of at most E blocks.
            Self::V2Reward if reward::rule(spec, n) == Pay::V2 => {
                vec![(Class::Header, two), (Class::Body, two - 1)]
            }
            // The same window, plus GetStandbynodes(h) at engine_v2_hooks.go:985: the snapshot of
            // the gap block of h's epoch, h being the switch up to 2E below n and the gap block
            // up to E-1+G below h.
            Self::TieredReward if matches!(reward::rule(spec, n), Pay::Tiered { .. }) => {
                if pool_needed(x.v2.as_ref(), n) {
                    vec![
                        (Class::Header, pool),
                        (Class::Body, two - 1),
                        (Class::GapSnapshot, pool),
                    ]
                } else {
                    vec![(Class::Header, two), (Class::Body, two - 1)]
                }
            }
            // hooks.go:182-296: headers n-E+1 ..= n-1 (sealers) and n-E (masternodes), the header
            // n-(LimitPenaltyEpoch+1)*E (comeback `Penalties`, hooks.go:200), the last 150 blocks
            // (hooks.go:260), the signer snapshot of the gap block n-G.
            Self::V1Penalty if !v2 && spec.effective.tip_signing.is_active(n) => vec![
                (Class::Header, (LIMIT_PENALTY_EPOCH + 1).saturating_mul(e)),
                (Class::Body, w.min(e)),
                (Class::GapSnapshot, g),
            ],
            // engine_v2_hooks.go:346 (walk to the previous switch, one epoch), :390-433 (150 blocks).
            Self::V2PenaltyPre if v2 && !spec.tip_upgrade_penalty.is_active(n) => {
                let mut v = vec![(Class::Header, e)];
                if comeback {
                    v.push((Class::Body, w.min(e)));
                }
                v
            }
            // engine_v2_hooks.go:471-511: `Penalties` of the last `limit` switches (epochSwitch.go:34
            // walks one epoch per step) and the bodies of the epoch that ends. `limit` is the
            // config's `limitPenaltyEpoch` (1 when 0) of any round the block can have.
            Self::V2PenaltyPost if v2 && spec.tip_upgrade_penalty.is_active(n) => {
                let limit = post_limit(x.v2.as_ref(), n);
                let mut v = vec![(Class::Header, limit.saturating_mul(e))];
                if comeback {
                    v.push((Class::Body, e));
                }
                v
            }
            // engine.go:915-927, :2036: the snapshot of the gap block `n - n%E - G`.
            Self::GapPool if v2 => {
                vec![(Class::Header, e - 1 + g), (Class::GapSnapshot, e - 1 + g)]
            }
            // xdpos.go:2305-2345: walk back to the last gap block, at most E blocks.
            Self::V1Snapshot if !v2 => vec![(Class::Header, e), (Class::GapSnapshot, e)],
            // utils.go:322: the epoch switch of the block the QC names, at most E below n.
            Self::QcEpoch if v2 => vec![(Class::Header, e)],
            // utils.go:530-598: parent and grandparent of the block the QC names.
            Self::ThreeChain if switch.is_some_and(|s| n > s.saturating_add(2)) => {
                vec![(Class::Header, 3)]
            }
            // timeout.go:334-362: the switch of the TC's epoch; xOne serves the previous epoch,
            // so up to 2E below n, and its gap snapshot up to E-1+G below that switch.
            Self::TcWalk if v2 => vec![(Class::Header, two), (Class::GapSnapshot, pool)],
            // api_extended.go:171-215: switch of the block (E-1), then its gap block (E-1+G).
            Self::RpcMasternodes if v2 => {
                let l = two.saturating_add(g) - 2;
                vec![(Class::Header, l), (Class::GapSnapshot, l)]
            }
            // api_extended.go:328, utils.go:824: the switch of the block's epoch.
            Self::RpcMissedRounds if v2 => vec![(Class::Header, e)],
            // The receipts of the block itself, and of each block of the range.
            Self::RpcGetLogs => vec![(Class::Receipt, 0)],
            _ => Vec::new(),
        };
        Ok(reads)
    }
}

/// The configs a block can run under. Its round is at least `n - switch`, since every block of a
/// chain has a higher round than its parent, and has no upper bound.
fn configs_from(v2: &V2, n: u64) -> impl Iterator<Item = &V2Config> {
    let round = n.saturating_sub(v2.switch_block);
    let from = v2
        .configs
        .range(..=round)
        .next_back()
        .map_or(0, |(k, _)| *k);
    v2.configs.range(from..).map(|(_, c)| c)
}

fn post_limit(v2: Option<&V2>, n: u64) -> u64 {
    v2.and_then(|v| {
        configs_from(v, n)
            .map(|c| post_upgrade_limit(c.limit_penalty_epoch))
            .max()
    })
    .unwrap_or(1)
}

pub fn pool_needed(v2: Option<&V2>, n: u64) -> bool {
    v2.is_some_and(|v| {
        configs_from(v, n).any(|c| c.max_protector_nodes.saturating_add(c.max_observer_nodes) > 0)
    })
}

/// What a pivoted node keeps at and below the pivot: the largest window each class needs for any
/// rule that can run on the next `epoch` blocks, with the rule that sets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retention {
    pub pivot: u64,
    windows: BTreeMap<Class, (u64, Rule)>,
}

impl Retention {
    /// The window of every class for a pivot. A rule that runs on block `pivot + 1 + j` and reads
    /// `l` blocks below it needs `l - j` blocks at and below the pivot. The first block after
    /// the pivot can be a reward block, so `j = 0` is in the range. A switch comes within `epoch`
    /// blocks of any block, so `j` stops at `epoch - 1`; the fork rows inside that range are
    /// evaluated too, and the larger need wins.
    pub fn derive(spec: &ChainSpec, pivot: u64) -> Result<Self, Error> {
        if spec.xdpos.epoch == 0 {
            return Err(Error::ZeroEpoch);
        }
        let mut windows: BTreeMap<Class, (u64, Rule)> = BTreeMap::new();
        for j in 0..spec.xdpos.epoch {
            let n = pivot
                .checked_add(1)
                .and_then(|p| p.checked_add(j))
                .ok_or(Error::Overflow)?;
            for rule in Rule::CONSENSUS {
                for (class, l) in rule.lookback(spec, n)? {
                    let w = l.saturating_sub(j);
                    if w > windows.get(&class).map_or(0, |(have, _)| *have) {
                        windows.insert(class, (w, rule));
                    }
                }
            }
        }
        Ok(Self { pivot, windows })
    }

    /// A retention that is exactly one rule's lookback on block `n` (the pivot is `n - 1`).
    pub fn of_rule(spec: &ChainSpec, rule: Rule, n: u64) -> Result<Self, Error> {
        let mut windows = BTreeMap::new();
        for (class, l) in rule.lookback(spec, n)? {
            windows.insert(class, (l, rule));
        }
        Ok(Self {
            pivot: n.saturating_sub(1),
            windows,
        })
    }

    /// Blocks kept at and below the pivot for `class`, and the rule that sets it.
    pub fn window(&self, class: Class) -> (u64, Option<Rule>) {
        match self.windows.get(&class) {
            Some((w, r)) => (*w, Some(*r)),
            None => (0, None),
        }
    }

    /// The first block of `class` that is kept. Above the pivot everything is the node's own.
    pub fn floor(&self, class: Class) -> u64 {
        if class == Class::State {
            return self.pivot;
        }
        self.pivot
            .saturating_add(1)
            .saturating_sub(self.window(class).0)
    }

    /// `block` of `class` is held, or the typed refusal. There is no empty answer.
    pub fn is_within(&self, class: Class, block: u64) -> Result<(), Missing> {
        let floor = self.floor(class);
        if block >= floor {
            return Ok(());
        }
        Err(Missing::UnsupportedHistory {
            class,
            block,
            floor,
            pivot: self.pivot,
        })
    }

    /// A request of kind `rule` about `block` can be served: every class it reads is held down to
    /// `block - lookback`.
    pub fn serves(&self, spec: &ChainSpec, rule: Rule, block: u64) -> Result<(), Error> {
        for (class, l) in rule.lookback(spec, block)? {
            self.is_within(class, block.saturating_sub(l))?;
        }
        Ok(())
    }
}

/// Address-selective receipt retention.
///
/// Blocks at or above [`Self::full_from`] still have every receipt. Blocks in
/// `[selective_from, full_from)` keep only receipts whose logs name one of
/// [`Self::addresses`]. A query over an incomplete range is refused unless it
/// is limited to those addresses and the range is covered; it is never answered
/// as an empty result.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReceiptKeep {
    pub addresses: BTreeSet<Address>,
    /// Per-address windows (`--history.retain-logs addr:distance:N|before:B`). An address
    /// with no entry is kept for the whole pruned range, as before windows existed.
    pub windows: BTreeMap<Address, AddrWindow>,
    /// First block that still has every receipt (the receipt history floor).
    pub full_from: u64,
    /// First block that has a selectively retained receipt, if any.
    pub selective_from: Option<u64>,
}

/// How long the receipts that name one address are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// Every pruned block.
    Full,
    /// The latest `N` blocks at prune time.
    Distance(u64),
    /// Blocks from `B` on (reth's `before:B` prunes the address's receipts below `B`).
    Before(u64),
}

/// A window and the lowest block from which this address's receipts are complete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AddrWindow {
    pub window: Window,
    pub floor: u64,
}

/// Parses `addr`, `addr:full`, `addr:distance:N` or `addr:before:B`; a list is comma-separated.
pub fn parse_retain_logs(s: &str) -> Result<Vec<(Address, Window)>, String> {
    let mut out = Vec::new();
    for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (a, mode) = part.split_once(':').unwrap_or((part, "full"));
        let addr: Address = a.parse().map_err(|_| format!("not an address: {a}"))?;
        let num = |n: &str| {
            n.parse::<u64>()
                .map_err(|_| format!("bad block count in {part}"))
        };
        let w = match mode.split_once(':') {
            None if mode == "full" => Window::Full,
            Some(("distance", n)) => Window::Distance(num(n)?),
            Some(("before", n)) => Window::Before(num(n)?),
            _ => return Err(format!("mode must be full, distance:N or before:B: {part}")),
        };
        out.push((addr, w));
    }
    // the stored ReceiptKeep counts addresses and windows in a u16: more would be dropped silently
    let distinct: BTreeSet<_> = out.iter().map(|(a, _)| a).collect();
    if distinct.len() > usize::from(u16::MAX) {
        return Err(format!(
            "at most {} distinct addresses are allowed, got {}",
            u16::MAX,
            distinct.len()
        ));
    }
    Ok(out)
}

impl ReceiptKeep {
    pub fn new(addresses: BTreeSet<Address>, full_from: u64) -> Self {
        Self {
            addresses,
            windows: BTreeMap::new(),
            full_from,
            selective_from: None,
        }
    }

    /// `Ok` when a log or receipt query over `from..=to` with `filter` can be
    /// served honestly. An empty `filter` asks for every log.
    pub fn allow_logs(
        &self,
        from: u64,
        to: u64,
        filter: &[Address],
        pivot: u64,
    ) -> Result<(), Missing> {
        let start = from.min(to);
        if start >= self.full_from {
            return Ok(());
        }
        if self.addresses.is_empty() {
            return Err(Missing::UnsupportedHistory {
                class: Class::Receipt,
                block: start,
                floor: self.full_from,
                pivot,
            });
        }
        let covered = self.selective_from.unwrap_or(self.full_from);
        let limited = !filter.is_empty() && filter.iter().all(|a| self.addresses.contains(a));
        let in_window = filter
            .iter()
            .all(|a| self.windows.get(a).is_none_or(|w| start >= w.floor));
        if !limited || start < covered || !in_window {
            return Err(Missing::IncompleteReceipts {
                block: start,
                full_from: self.full_from,
                selective_from: self.selective_from,
            });
        }
        Ok(())
    }

    /// Whether a decoded receipt should be kept when the block falls below the full floor.
    pub fn keep_logs(&self, log_addrs: impl IntoIterator<Item = Address>) -> bool {
        self.keep_logs_at(0, log_addrs)
    }

    /// [`Self::keep_logs`] for block `n`: an address with a window keeps only from its floor.
    pub fn keep_logs_at(&self, n: u64, log_addrs: impl IntoIterator<Item = Address>) -> bool {
        log_addrs.into_iter().any(|a| {
            self.addresses.contains(&a) && self.windows.get(&a).is_none_or(|w| n >= w.floor)
        })
    }

    /// Raise the windowed floors for a prune pass at `head`. Floors only rise.
    pub fn apply_head(&mut self, head: u64) {
        for w in self.windows.values_mut() {
            let want = match w.window {
                Window::Full => 0,
                Window::Distance(n) => head.saturating_add(1).saturating_sub(n),
                Window::Before(b) => b,
            };
            w.floor = w.floor.max(want);
        }
    }
}

#[cfg(test)]
mod receipt_keep_tests {
    use super::*;
    use alloy_primitives::Address;

    fn addr(b: u8) -> Address {
        Address::repeat_byte(b)
    }

    #[test]
    fn selected_queries_are_served_and_others_are_refused() {
        let mut k = ReceiptKeep::new(BTreeSet::from([addr(1), addr(2)]), 100);
        k.selective_from = Some(40);
        // full window
        k.allow_logs(100, 120, &[], 0).unwrap();
        // limited to a kept contract, inside coverage
        k.allow_logs(40, 99, &[addr(1)], 0).unwrap();
        // unfiltered: would look empty for dropped receipts
        assert!(matches!(
            k.allow_logs(40, 99, &[], 0),
            Err(Missing::IncompleteReceipts {
                block: 40,
                full_from: 100,
                ..
            })
        ));
        // a contract that was not kept
        assert!(matches!(
            k.allow_logs(40, 99, &[addr(3)], 0),
            Err(Missing::IncompleteReceipts { block: 40, .. })
        ));
        // mixed kept + not kept
        assert!(matches!(
            k.allow_logs(40, 99, &[addr(1), addr(3)], 0),
            Err(Missing::IncompleteReceipts { .. })
        ));
        // below selective coverage
        assert!(matches!(
            k.allow_logs(10, 50, &[addr(1)], 0),
            Err(Missing::IncompleteReceipts { block: 10, .. })
        ));
    }

    #[test]
    fn parse_retain_logs_refuses_more_than_u16_max_addresses() {
        let list = |n: u32| {
            (0..n)
                .map(|i| format!("0x{:040x}", i + 1))
                .collect::<Vec<_>>()
                .join(",")
        };
        assert_eq!(
            parse_retain_logs(&list(u32::from(u16::MAX))).unwrap().len(),
            usize::from(u16::MAX)
        );
        let e = parse_retain_logs(&list(u32::from(u16::MAX) + 1)).unwrap_err();
        assert!(e.contains("65535"), "{e}");
    }

    #[test]
    fn windows_parse_and_gate_queries() {
        let a = "0x0101010101010101010101010101010101010101";
        let l = parse_retain_logs(&format!("{a},{a}:full, {a}:distance:5,{a}:before:9")).unwrap();
        assert_eq!(l[0].1, Window::Full);
        assert_eq!(l[2].1, Window::Distance(5));
        assert_eq!(l[3].1, Window::Before(9));
        assert!(parse_retain_logs(&format!("{a}:later:1")).is_err());
        let mut k = ReceiptKeep::new(BTreeSet::from([addr(1), addr(2)]), 100);
        k.selective_from = Some(10);
        k.windows.insert(
            addr(1),
            AddrWindow {
                window: Window::Before(60),
                floor: 0,
            },
        );
        k.apply_head(500);
        assert!(k.keep_logs_at(60, [addr(1)]) && !k.keep_logs_at(59, [addr(1)]));
        assert!(k.keep_logs_at(11, [addr(2)]));
        k.allow_logs(60, 99, &[addr(1)], 0).unwrap();
        assert!(k.allow_logs(59, 99, &[addr(1)], 0).is_err());
        k.allow_logs(11, 99, &[addr(2)], 0).unwrap();
    }

    #[test]
    fn with_no_selection_the_receipt_floor_is_unchanged() {
        let k = ReceiptKeep::new(BTreeSet::new(), 80);
        assert!(matches!(
            k.allow_logs(10, 20, &[addr(1)], 7),
            Err(Missing::UnsupportedHistory {
                class: Class::Receipt,
                block: 10,
                floor: 80,
                pivot: 7
            })
        ));
        k.allow_logs(80, 90, &[], 7).unwrap();
        assert!(!k.keep_logs([addr(1)]));
    }

    #[test]
    fn keep_logs_matches_any_named_contract() {
        let k = ReceiptKeep::new(BTreeSet::from([addr(9)]), 1);
        assert!(k.keep_logs([addr(1), addr(9)]));
        assert!(!k.keep_logs([addr(1), addr(2)]));
    }
}
