//! Plan a bounded historical-state reconstruction for traces (#1176).
//!
//! When the parent state of a traced block is not retained, walk back the canonical
//! parent chain at most `reexec` steps to the nearest retained ancestor, then replay
//! the blocks in between on ephemeral state. Nothing is written to the store.

use crate::types::RpcError;
use alloy_primitives::B256;

/// geth `TraceConfig.Reexec` default (`eth/tracers/api.go`).
pub const DEFAULT: u64 = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Post-state of this canonical block is retained and is the start of the replay.
    pub ancestor: (u64, B256),
    /// Blocks to execute after `ancestor`, in order; the last is the parent of the traced block.
    /// Empty when the parent state itself is retained.
    pub replay: Vec<(u64, B256)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    MissingParent,
    AncestorCap { need: u64, cap: u64 },
    MissingBlock { number: u64, hash: B256 },
    Noncanonical { number: u64 },
    Cancelled,
}

impl Error {
    pub fn into_rpc(self) -> RpcError {
        match self {
            Self::Cancelled => RpcError::server("request cancelled"),
            Self::MissingParent => RpcError::server("necessary historical state is not available"),
            Self::AncestorCap { need, cap } => RpcError::server(format!(
                "reexec {cap} is not enough to find historical state (need {need} ancestors)"
            )),
            Self::MissingBlock { number, hash } => RpcError::server(format!(
                "block not found while reconstructing state at {number}: {hash:#x}"
            )),
            Self::Noncanonical { number } => {
                RpcError::server(format!("hash is not currently canonical at {number}"))
            }
        }
    }
}

/// `reexec` from a geth `TraceConfig` object; default [`DEFAULT`].
pub fn from_config(
    cfg: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<u64, RpcError> {
    match cfg.and_then(|o| o.get("reexec")) {
        None | Some(serde_json::Value::Null) => Ok(DEFAULT),
        Some(serde_json::Value::Number(n)) => n.as_u64().ok_or_else(|| {
            RpcError::invalid_params(
                "json: cannot unmarshal into Go struct field TraceConfig.reexec of type uint64",
            )
        }),
        Some(serde_json::Value::String(s)) => crate::types::parse_quantity(s).map_err(|_| {
            RpcError::invalid_params(
                "json: cannot unmarshal into Go struct field TraceConfig.reexec of type uint64",
            )
        }),
        Some(_) => Err(RpcError::invalid_params(
            "json: cannot unmarshal into Go struct field TraceConfig.reexec of type uint64",
        )),
    }
}

/// Walk back from `parent` along the canonical chain until a retained post-state is found,
/// at most `reexec` steps away.
pub fn plan(
    parent: (u64, B256),
    reexec: u64,
    has_state: impl Fn(u64, B256) -> bool,
    header: impl Fn(B256) -> Option<(u64, B256)>,
    canonical: impl Fn(u64) -> Option<B256>,
    cancelled: impl Fn() -> bool,
) -> Result<Plan, Error> {
    if cancelled() {
        return Err(Error::Cancelled);
    }
    if canonical(parent.0) != Some(parent.1) {
        return Err(Error::Noncanonical { number: parent.0 });
    }
    if has_state(parent.0, parent.1) {
        return Ok(Plan {
            ancestor: parent,
            replay: Vec::new(),
        });
    }
    let mut chain = vec![parent];
    let mut cur = parent;
    loop {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let chain_len = u64::try_from(chain.len()).unwrap_or(u64::MAX);
        if chain_len > reexec {
            return Err(Error::AncestorCap {
                need: chain_len,
                cap: reexec,
            });
        }
        let Some((number, parent_hash)) = header(cur.1) else {
            return Err(Error::MissingBlock {
                number: cur.0,
                hash: cur.1,
            });
        };
        if number != cur.0 {
            return Err(Error::MissingBlock {
                number: cur.0,
                hash: cur.1,
            });
        }
        if number == 0 {
            return Err(Error::MissingParent);
        }
        let next = (number.saturating_sub(1), parent_hash);
        if canonical(next.0) != Some(next.1) {
            return Err(Error::Noncanonical { number: next.0 });
        }
        if has_state(next.0, next.1) {
            chain.reverse();
            return Ok(Plan {
                ancestor: next,
                replay: chain,
            });
        }
        chain.push(next);
        cur = next;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use std::collections::{HashMap, HashSet};
    use std::sync::atomic::{AtomicBool, Ordering};

    fn h(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    /// Canonical chain 0..=20, hash = repeat_byte(number), parent of n is n-1.
    #[allow(
        clippy::as_conversions,
        clippy::type_complexity,
        reason = "a test fixture over chains of at most 21 blocks: the numbers are single bytes"
    )]
    fn world(
        state: HashSet<u64>,
        missing: HashSet<u64>,
        side: HashMap<u64, B256>,
    ) -> (
        impl Fn(u64, B256) -> bool,
        impl Fn(B256) -> Option<(u64, B256)>,
        impl Fn(u64) -> Option<B256>,
    ) {
        let has = move |n: u64, hash: B256| hash == h(n as u8) && state.contains(&n);
        let header = move |hash: B256| {
            let n = hash.0[0] as u64;
            if missing.contains(&n) {
                return None;
            }
            if n > 20 {
                return None;
            }
            Some((n, if n == 0 { B256::ZERO } else { h((n - 1) as u8) }))
        };
        let canon = move |n: u64| {
            if n > 20 {
                return None;
            }
            Some(*side.get(&n).unwrap_or(&h(n as u8)))
        };
        (has, header, canon)
    }

    #[test]
    fn retained_parent_needs_no_replay() {
        let (has, header, canon) =
            world([14].into_iter().collect(), HashSet::new(), HashMap::new());
        let p = plan((14, h(14)), 128, has, header, canon, || false).unwrap();
        assert_eq!(p.ancestor, (14, h(14)));
        assert!(p.replay.is_empty());
    }

    #[test]
    fn walks_to_retained_ancestor() {
        let (has, header, canon) =
            world([10].into_iter().collect(), HashSet::new(), HashMap::new());
        let p = plan((14, h(14)), 128, has, header, canon, || false).unwrap();
        assert_eq!(p.ancestor, (10, h(10)));
        assert_eq!(
            p.replay,
            vec![(11, h(11)), (12, h(12)), (13, h(13)), (14, h(14))]
        );
    }

    #[test]
    fn missing_parent_with_no_ancestor() {
        let (has, header, canon) = world(HashSet::new(), HashSet::new(), HashMap::new());
        assert_eq!(
            plan((3, h(3)), 128, has, header, canon, || false).unwrap_err(),
            Error::MissingParent
        );
    }

    #[test]
    fn ancestor_cap() {
        let (has, header, canon) =
            world([10].into_iter().collect(), HashSet::new(), HashMap::new());
        assert!(matches!(
            plan((14, h(14)), 2, has, header, canon, || false).unwrap_err(),
            Error::AncestorCap { cap: 2, .. }
        ));
    }

    #[test]
    fn missing_block() {
        let (has, header, canon) = world(
            [10].into_iter().collect(),
            [12].into_iter().collect(),
            HashMap::new(),
        );
        assert!(matches!(
            plan((14, h(14)), 128, has, header, canon, || false).unwrap_err(),
            Error::MissingBlock { number: 12, .. }
        ));
    }

    #[test]
    fn noncanonical_branch() {
        let mut side = HashMap::new();
        side.insert(12, h(99));
        let (has, header, canon) = world([10].into_iter().collect(), HashSet::new(), side);
        assert!(matches!(
            plan((14, h(14)), 128, has, header, canon, || false).unwrap_err(),
            Error::Noncanonical { number: 12 }
        ));
    }

    #[test]
    fn cancellation() {
        let stop = AtomicBool::new(true);
        let (has, header, canon) =
            world([10].into_iter().collect(), HashSet::new(), HashMap::new());
        assert_eq!(
            plan((14, h(14)), 128, has, header, canon, || stop
                .load(Ordering::Relaxed))
            .unwrap_err(),
            Error::Cancelled
        );
    }
}
