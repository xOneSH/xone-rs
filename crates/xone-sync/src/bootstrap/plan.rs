//! What a node must hold before the first block after a pivot can be verified. The plan is the
//! worst case: the first block after the pivot may open an epoch (a round can skip to the next
//! epoch at any block), so every rule is evaluated on `pivot + 1` and on each block up to one
//! epoch later, across every fork row and the V2 switch in that range, and the largest need wins
//! ([`Retention::derive`]). Nothing here reads a header: the plan is a function of the chain spec
//! and the pivot number alone.

use alloy_primitives::Address;
use xone_chainspec::ChainSpec;
use xone_consensus::v1::checkpoint::addresses;
use xone_consensus::v2::epoch_switch;
use xone_primitives::Header;

use super::anchor::Anchor;
use super::retention::{pool_needed, Class, Error, Retention, Rule};

/// A range of one class, inclusive, and the rule whose lookback sets its first block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Need {
    pub class: Class,
    pub first: u64,
    pub last: u64,
    pub rule: Option<Rule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub pivot: u64,
    pub retention: Retention,
    /// Headers, bodies and receipts as one range each; one entry per gap snapshot (its gap
    /// block); the pivot state. The order is the class order.
    pub needs: Vec<Need>,
}

impl Plan {
    pub fn of(&self, class: Class) -> impl Iterator<Item = &Need> {
        self.needs.iter().filter(move |n| n.class == class)
    }
}

/// The plan for a pivot block.
pub fn plan_at(spec: &ChainSpec, pivot: u64) -> Result<Plan, Error> {
    let retention = Retention::derive(spec, pivot)?;
    let mut needs = Vec::new();
    for class in [Class::Header, Class::Body, Class::Receipt] {
        let (w, rule) = retention.window(class);
        if w > 0 {
            needs.push(Need {
                class,
                first: retention.floor(class),
                last: pivot,
                rule,
            });
        }
    }
    // The gap blocks are the numbers `k * epoch - gap` (`isGapNumber`, engine.go:924, xdpos.go:2320).
    let (e, g) = (spec.xdpos.epoch, spec.xdpos.gap);
    let (w, rule) = retention.window(Class::GapSnapshot);
    if w > 0 {
        // a V2 pivot never reads the pool of a gap block at or below the V2 switch: the first V2
        // epoch takes the V1 list (`gap_snapshot::uses_v1_list`, `getSnapshot`)
        let v1_top = spec
            .xdpos
            .v2
            .as_ref()
            .map(|v| v.switch_block)
            .filter(|sw| pivot > *sw);
        let floor = retention.floor(Class::GapSnapshot);
        let mut k = floor.saturating_add(g).div_ceil(e).max(1);
        while let Some(at) = k.checked_mul(e).and_then(|m| m.checked_sub(g)) {
            if at > pivot {
                break;
            }
            if at > 0 && v1_top.is_none_or(|sw| at > sw) {
                needs.push(Need {
                    class: Class::GapSnapshot,
                    first: at,
                    last: at,
                    rule,
                });
            }
            k += 1;
        }
    }
    needs.push(Need {
        class: Class::State,
        first: pivot,
        last: pivot,
        rule: None,
    });
    Ok(Plan {
        pivot,
        retention,
        needs,
    })
}

/// The plan for the pivot an anchor names.
pub fn pivot_plan(spec: &ChainSpec, anchor: &Anchor) -> Result<Plan, Error> {
    plan_at(spec, anchor.number)
}

/// Why [`header_pool`] cannot stand in for the 0x88 pool of a gap block.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HeaderPoolError {
    /// A rule of this network reads the standby candidates (protector or observer nodes): the
    /// seated masternodes of a header are not the pool.
    #[error("a rule of this network reads the candidate pool itself")]
    PoolNeeded,
    /// The epoch of the gap block may still open another switch above the pivot, which is derived
    /// from the pool and executed live: it keeps the state-derived rule.
    #[error("the switch headers of the epoch end at {end}, above the pivot {pivot}")]
    AbovePivot { end: u64, pivot: u64 },
    #[error("no epoch switch header in {from}..={to}")]
    NoSwitch { from: u64, to: u64 },
    #[error("header {0} of the window: {1}")]
    Header(u64, String),
    #[error("the chain has no V2 section")]
    NoV2,
}

/// The masternodes a gap block's epoch seats, read from the epoch-switch headers the gap feeds
/// (geth's header-seeded snapshot, `getSnapshot`: a switch belongs to gap `g` when
/// `number - number % epoch - gap == g`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderPool {
    /// The first of those switch headers.
    pub switch: u64,
    /// Their `Validators`, first seen first, without repeats.
    pub masternodes: Vec<Address>,
}

/// What a node that holds no 0x88 state of gap block `g` can use instead, for a gap at or below
/// the pivot. The headers `header` serves are linked by parent hash from the verified anchor, so
/// the lists they carry are authenticated by the chain, not by a peer. Only when every switch
/// that can use the gap is at or below the pivot: above it the pool derives the next switch and
/// the state-derived rule stands. It carries the seated masternodes, not the standby candidates,
/// so a network whose rules read those ([`pool_needed`]) is refused.
pub fn header_pool(
    spec: &ChainSpec,
    pivot: u64,
    g: u64,
    header: impl Fn(u64) -> Option<Header>,
) -> Result<HeaderPool, HeaderPoolError> {
    let x = &spec.xdpos;
    let v2 = x.v2.as_ref().ok_or(HeaderPoolError::NoV2)?;
    if pool_needed(Some(v2), g) {
        return Err(HeaderPoolError::PoolNeeded);
    }
    let from = g.saturating_add(x.gap);
    let to = from.saturating_add(x.epoch.saturating_sub(1));
    if to > pivot {
        return Err(HeaderPoolError::AbovePivot { end: to, pivot });
    }
    let (mut first, mut list) = (None, Vec::<Address>::new());
    for n in from.max(v2.switch_block.saturating_add(1))..=to {
        let h = header(n).ok_or_else(|| HeaderPoolError::Header(n, "not downloaded".into()))?;
        let (is_switch, _) = epoch_switch::of_header(v2, x.epoch, &h)
            .map_err(|e| HeaderPoolError::Header(n, e.to_string()))?;
        if !is_switch {
            continue;
        }
        let set = addresses(&h.validators);
        if set.is_empty() {
            return Err(HeaderPoolError::Header(
                n,
                "a switch without masternodes".into(),
            ));
        }
        first.get_or_insert(n);
        for a in set {
            if !list.contains(&a) {
                list.push(a);
            }
        }
    }
    first
        .map(|switch| HeaderPool {
            switch,
            masternodes: list,
        })
        .ok_or(HeaderPoolError::NoSwitch { from, to })
}

#[cfg(test)]
mod header_pool_tests {
    #![allow(clippy::unwrap_used, reason = "test code")]
    use super::*;
    use alloy_primitives::Bytes;
    use xone_chainspec::Network;
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};

    const E: u64 = 900;
    const G: u64 = 450;

    fn who(i: u8) -> Address {
        Address::repeat_byte(i)
    }

    fn extra(round: u64, qc_round: u64, qc_number: u64) -> Bytes {
        ExtraFieldsV2 {
            round,
            quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: Default::default(),
                    round: qc_round,
                    number: qc_number,
                },
                signatures: vec![],
                gap_number: 0,
            },
        }
        .encode_extra()
        .into()
    }

    /// A V2 header whose round is its number: a switch at every multiple of the epoch.
    fn header(n: u64, set: &[Address]) -> Header {
        let mut h = Header {
            number: n,
            ..Header::default()
        };
        h.extra_data = extra(n, n - 1, n - 1);
        if n.is_multiple_of(E) {
            h.validators = Bytes::from(set.iter().flat_map(|a| a.0).collect::<Vec<u8>>());
        }
        h
    }

    /// Mainnet rules; the switches carry `who(k)` for the epoch they open.
    fn window(spec: &ChainSpec) -> impl Fn(u64) -> Option<Header> {
        let sw = spec.xdpos.v2.as_ref().unwrap().switch_block;
        move |n| {
            (n > sw).then(|| {
                header(
                    n,
                    &[who(1), who(2), who(u8::try_from(n / E % 200).unwrap() + 3)],
                )
            })
        }
    }

    #[test]
    fn an_old_gap_takes_the_masternodes_of_its_switch_header() {
        let spec = Network::Mainnet.spec();
        let sw = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let pivot = (sw / E + 10) * E + 5;
        let g = (sw / E + 5) * E - G;
        let p = header_pool(&spec, pivot, g, window(&spec)).unwrap();
        assert_eq!(p.switch, g + G);
        assert_eq!(p.masternodes.len(), 3);
        assert_eq!(&p.masternodes[..2], &[who(1), who(2)]);
        // the oldest gap of the retained window, the one a gap RPC that proves ~1,300 blocks cannot
        let oldest = plan_at(&spec, pivot)
            .unwrap()
            .of(Class::GapSnapshot)
            .next()
            .unwrap()
            .first;
        assert!(pivot - oldest > 3000 - E, "{oldest}");
        let p = header_pool(&spec, pivot, oldest, window(&spec)).unwrap();
        assert_eq!(p.switch, oldest + G);
    }

    #[test]
    fn a_gap_whose_epoch_reaches_above_the_pivot_keeps_the_state_rule() {
        let spec = Network::Mainnet.spec();
        let sw = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let g = (sw / E + 5) * E - G;
        // the switch (g + G) is below the pivot, but the epoch's last block is not
        let pivot = g + G + 10;
        assert_eq!(
            header_pool(&spec, pivot, g, window(&spec)),
            Err(HeaderPoolError::AbovePivot {
                end: g + G + E - 1,
                pivot
            })
        );
        // a gap above the pivot
        assert!(matches!(
            header_pool(&spec, g - 1, g, window(&spec)),
            Err(HeaderPoolError::AbovePivot { .. })
        ));
    }

    #[test]
    fn a_network_with_protector_or_observer_nodes_still_needs_the_pool() {
        let mut spec = Network::Mainnet.spec();
        let sw = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let (pivot, g) = ((sw / E + 10) * E, (sw / E + 5) * E - G);
        header_pool(&spec, pivot, g, window(&spec)).unwrap();
        for c in spec.xdpos.v2.as_mut().unwrap().configs.values_mut() {
            c.max_protector_nodes = 1;
        }
        assert_eq!(
            header_pool(&spec, pivot, g, window(&spec)),
            Err(HeaderPoolError::PoolNeeded)
        );
    }

    #[test]
    fn a_missing_header_or_no_switch_is_refused() {
        let spec = Network::Mainnet.spec();
        let sw = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let (pivot, g) = ((sw / E + 10) * E, (sw / E + 5) * E - G);
        assert!(matches!(
            header_pool(&spec, pivot, g, |_| None),
            Err(HeaderPoolError::Header(..))
        ));
        // headers without a switch: every round is the previous one plus one inside one epoch
        let flat = |n: u64| {
            let mut h = header(n, &[who(1)]);
            h.validators = Bytes::new();
            h.extra_data = extra(g + G + 1, g + G, n - 1);
            Some(h)
        };
        assert!(matches!(
            header_pool(&spec, pivot, g, flat),
            Err(HeaderPoolError::NoSwitch { .. })
        ));
    }
}
