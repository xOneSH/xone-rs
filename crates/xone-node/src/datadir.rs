//! The datadir chain marker. `init` and the first start write it; every later start
//! must match it, so a datadir made for chain X cannot be opened as chain Y.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xone_chainspec::{
    ChainSpec, ExpTimeoutConfig, ForkBlock, Genesis, Network, PqReadiness, V2Config,
};

use crate::Config;

pub const MARKER: &str = "xone-chain.json";

/// The encoding of the stored [`Schedule`]. 0: a marker written before the version was
/// recorded, whose v2 round configurations are Rust `Debug` text. 1: each round configuration is
/// an explicit `name=value` list ([`v2_config_text`]). 2: a chain under Ethereum rules records
/// `rules.ethereum`; an older marker takes it from the build. A marker with an older version
/// is converted on read and rewritten. 3: `fork.tip_increase_masternodes` and
/// `xdpos.maxMasternodesV2` carry the network constants; an older marker that holds
/// the unset placeholders (`never`, `0`) takes the build's values. 4: the xOne-only rows
/// (`xone.wide_balance_fix`, `xone.coinbase_owner_per_tx`, `xone.eip7997_factory`) are recorded;
/// an older marker takes the build's values for them. 5: the time forks of an Ethereum chain are
/// recorded as `time.<fork>` rows (value and `from` are the unix time); an older marker takes the
/// build's times. 6: the PQ rows (`xone.pq_block`, `xone.pq_consensus_block`) are recorded;
/// an older marker (a `pqDevnet` datadir of version 5) takes the build's values for them. 7: the
/// PQ transaction row (`xone.pq_tx_block`) is recorded; an older marker takes the build's
/// value, refused when that block is at or below the head ([`refuse_pq_tx_backfill`]). 8: the chain
/// PQ policy row (`xone.pq_policy`, its `policyHash` from its registration height) is recorded;
/// an older marker takes the build's value under the same refusal.
/// 9: the strict PQ consensus row (`xone.pq_strict_block`) is recorded; an older marker takes the
/// build's value. 10: the PQ readiness row (`xone.pq_readiness`: `pqReadinessBlock` and every
/// value of `pqReadinessRule`, from the block) is recorded; an older marker takes the build's value,
/// refused when that block is at or below the head ([`refuse_pq_tx_backfill`]).
/// 11: the SLH-DSA backup switch row (`xone.pq_backup_switch_block`) is recorded; an older marker
/// takes the build's value, refused when its epoch's keys are already read at or below the head
/// ([`refuse_pq_tx_backfill`]).
/// 12: the fixed-verify row (`xone.pq_fixed_verify_block`) is recorded; an older marker takes the
/// build's value, refused when that block is at or below the head ([`refuse_pq_tx_backfill`]): the
/// chain ran those blocks with the placeholder gas and without 0x0026 and 0x0101.
/// 13: the frame rows (`xone.frame_fee_rule`, `xone.lean_sphincs_set`), which apply from
/// `bogotaTime`, are recorded with `from` the Bogota time; an older marker takes the build's
/// values. A change to them is judged against the head block's timestamp, not its number.
/// 14: the remaining consensus rows (`xone.receipt_gas_fix`, `xone.restricted_ecrecover`,
/// `xone.set_self_delegate`, `xone.pq_verify_block`, `xone.pq_v05_stage1_block`..`stage4_block`,
/// and the five time rows `xone.eip8131_time`, `xone.eip3298_time`, `xone.eip7709_time`,
/// `xone.eip8116_time`, `xone.eip8151_base_2800_time`) are recorded; an older marker takes the
/// build's values.
pub const SCHEDULE_VERSION: u32 = 17;

/// The [`Schedule`] row of [`ChainSpec::pq_tx_block`].
const PQ_TX_ROW: &str = "xone.pq_tx_block";
/// The [`Schedule`] row of [`ChainSpec::pq_policy`]: the `policyHash`, or `none`.
const PQ_POLICY_ROW: &str = "xone.pq_policy";
/// The [`Schedule`] row of [`ChainSpec::pq_readiness`]: [`readiness_text`], or `none`.
const PQ_READINESS_ROW: &str = "xone.pq_readiness";
/// The [`Schedule`] row of [`ChainSpec::pq_backup_switch_block`].
const PQ_BACKUP_ROW: &str = "xone.pq_backup_switch_block";
/// The [`Schedule`] row of [`ChainSpec::pq_fixed_verify_block`].
const PQ_FIXED_VERIFY_ROW: &str = "xone.pq_fixed_verify_block";
/// The [`Schedule`] row of [`ChainSpec::pq_registry_upgrade_block`].
const PQ_REGISTRY_UPGRADE_ROW: &str = "xone.pq_registry_upgrade_block";
/// The [`Schedule`] row of [`ChainSpec::pq_registry_v2_upgrade_block`].
const PQ_REGISTRY_V2_UPGRADE_ROW: &str = "xone.pq_registry_v2_upgrade_block";
/// The [`Schedule`] row of [`ChainSpec::pq_verify_extended_block`].
const PQ_VERIFY_EXTENDED_ROW: &str = "xone.pq_verify_extended_block";
/// The schedule rows of the frame fee rule and the leanSPHINCS set.
/// Their `from` is a unix time (the Bogota time), so they are checked like `time.*` rows.
const FRAME_ROWS: [&str; 7] = [
    "xone.frame_fee_rule",
    "xone.lean_sphincs_set",
    "xone.eip8131_time",
    "xone.eip3298_time",
    "xone.eip7709_time",
    "xone.eip8116_time",
    "xone.eip8151_base_2800_time",
];
/// Rows a marker records from a version on, whose backfill into an older marker is refused at or
/// below the head ([`refuse_pq_tx_backfill`]): `(row, first version that records it)`.
const BACKFILL_CHECKED_ROWS: [(&str, u32); 8] = [
    (PQ_TX_ROW, 7),
    (PQ_POLICY_ROW, 8),
    (PQ_READINESS_ROW, 10),
    (PQ_BACKUP_ROW, 11),
    (PQ_FIXED_VERIFY_ROW, 12),
    (PQ_REGISTRY_UPGRADE_ROW, 15),
    (PQ_VERIFY_EXTENDED_ROW, 16),
    (PQ_REGISTRY_V2_UPGRADE_ROW, 17),
];

/// Rows an older build recorded as unset placeholders before the network constants were applied
/// (mainnet and Apothem, and custom chains): `(name, placeholder)`.
const BACKFILLED_ROWS: [(&str, &str); 2] = [
    ("fork.tip_increase_masternodes", "never"),
    ("xdpos.maxMasternodesV2", "0"),
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Marker {
    pub chain_id: u64,
    pub genesis_hash: String,
    /// The consensus rules the datadir runs with. Absent in a marker written before it:
    /// the next start records it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedule: Option<Schedule>,
    /// The encoding of `schedule` ([`SCHEDULE_VERSION`]); 0 when absent.
    #[serde(default)]
    pub schedule_version: u32,
}

/// Every consensus rule of a chain spec by name: the fork rows, the effective activations and the
/// XDPoS parameters, each with the block it takes effect at.
pub type Schedule = BTreeMap<String, Rule>;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub value: String,
    /// The first block it applies to; `None`: never active.
    pub from: Option<u64>,
}

/// The [`Schedule`] of `spec`. The XDPoS v1 parameters apply from block 0; the v2 switch and its
/// per-round configurations from the switch block (the round of a block is not known here, so a
/// round configuration counts as active once the chain is past the switch).
pub fn schedule_of(spec: &ChainSpec) -> Schedule {
    let fork = |f: ForkBlock| match f {
        ForkBlock::At(n) => Rule {
            value: n.to_string(),
            from: Some(n),
        },
        ForkBlock::Unscheduled => Rule {
            value: "unscheduled".into(),
            from: None,
        },
        ForkBlock::Never => Rule {
            value: "never".into(),
            from: None,
        },
    };
    let mut s = Schedule::new();
    for (k, f) in spec.fork_rows() {
        s.insert(format!("fork.{k}"), fork(f));
    }
    for (k, f) in spec.effective.rows() {
        s.insert(format!("effective.{k}"), fork(f));
    }
    // time forks (Ethereum rules): `from` is a unix time, not a block; see `time_changes`
    for (t, name) in spec.eip7910.iter().flat_map(|e| &e.time_forks) {
        s.insert(
            format!("time.{name}"),
            Rule {
                value: t.to_string(),
                from: Some(*t),
            },
        );
    }
    // xOne-only rows: not geth-XDC fork rows, but they change consensus results
    // the frame fee rule and the leanSPHINCS set apply from bogotaTime
    let bogota = spec.time_fork("bogota");
    s.insert(
        FRAME_ROWS[0].into(),
        Rule {
            value: if spec.frame_fee_burn {
                "burn"
            } else {
                "coinbase"
            }
            .into(),
            from: bogota,
        },
    );
    s.insert(
        FRAME_ROWS[1].into(),
        Rule {
            value: if spec.lean_sphincs_160 { "160" } else { "144" }.into(),
            from: bogota,
        },
    );
    s.insert("xone.wide_balance_fix".into(), fork(spec.wide_balance_fix));
    s.insert(
        "xone.coinbase_owner_per_tx".into(),
        fork(spec.coinbase_owner_per_tx),
    );
    s.insert("xone.receipt_gas_fix".into(), fork(spec.receipt_gas_fix));
    s.insert(
        "xone.restricted_ecrecover".into(),
        fork(spec.restricted_ecrecover),
    );
    s.insert(
        "xone.set_self_delegate".into(),
        fork(spec.set_self_delegate),
    );
    s.insert("xone.pq_verify_block".into(), fork(spec.pq_verify_block));
    s.insert(
        "xone.pq_v05_stage1_block".into(),
        fork(spec.pq_v05_stage1_block),
    );
    s.insert(
        "xone.pq_v05_stage2_block".into(),
        fork(spec.pq_v05_stage2_block),
    );
    s.insert(
        "xone.pq_v05_stage3_block".into(),
        fork(spec.pq_v05_stage3_block),
    );
    s.insert(
        "xone.pq_v05_stage4_block".into(),
        fork(spec.pq_v05_stage4_block),
    );
    let opt_time = |t: Option<u64>| match t {
        Some(ts) => Rule {
            value: ts.to_string(),
            from: Some(ts),
        },
        None => Rule {
            value: "none".into(),
            from: None,
        },
    };
    s.insert(FRAME_ROWS[2].into(), opt_time(spec.eip8131_time));
    s.insert(FRAME_ROWS[3].into(), opt_time(spec.eip3298_time));
    s.insert(FRAME_ROWS[4].into(), opt_time(spec.eip7709_time));
    s.insert(FRAME_ROWS[5].into(), opt_time(spec.eip8116_time));
    s.insert(FRAME_ROWS[6].into(), opt_time(spec.eip8151_base_2800_time));
    s.insert("xone.pq_block".into(), fork(spec.pq_block));
    s.insert(
        "xone.pq_consensus_block".into(),
        fork(spec.pq_consensus_block),
    );
    s.insert(PQ_TX_ROW.into(), fork(spec.pq_tx_block));
    s.insert(PQ_FIXED_VERIFY_ROW.into(), fork(spec.pq_fixed_verify_block));
    s.insert(
        PQ_REGISTRY_UPGRADE_ROW.into(),
        fork(spec.pq_registry_upgrade_block),
    );
    s.insert(
        PQ_REGISTRY_V2_UPGRADE_ROW.into(),
        fork(spec.pq_registry_v2_upgrade_block),
    );
    s.insert(
        PQ_VERIFY_EXTENDED_ROW.into(),
        fork(spec.pq_verify_extended_block),
    );
    s.insert("xone.pq_strict_block".into(), fork(spec.pq_strict_block));
    // the readiness gate decides which masternodes a switch header lists, from its block on
    s.insert(
        PQ_READINESS_ROW.into(),
        spec.pq_readiness.as_ref().map_or_else(
            || Rule {
                value: "none".into(),
                from: None,
            },
            |r| Rule {
                value: readiness_text(r),
                from: Some(r.block),
            },
        ),
    );
    // The backup row decides which vote and timeout signatures count from its epoch. The node reads
    // and keeps that epoch's keys at its gap block (`PqStore`), so the row applies from that gap
    // block: a change is refused once the head has reached it, when the stored key maps are built.
    s.insert(PQ_BACKUP_ROW.into(), {
        let mut rule = fork(spec.pq_backup_switch_block);
        rule.from = rule.from.map(|n| n.saturating_sub(spec.xdpos.gap));
        rule
    });
    // a policy is never edited in place: a changed hash is a schedule change from its registration
    s.insert(
        PQ_POLICY_ROW.into(),
        spec.pq_policy().map_or_else(
            || Rule {
                value: "none".into(),
                from: None,
            },
            |p| Rule {
                value: format!("{:?}", p.policy_hash()),
                from: Some(p.activation.registration),
            },
        ),
    );
    // unset follows Amsterdam, which is its own row
    s.insert(
        "xone.eip7997_factory".into(),
        spec.eip7997_factory.map_or_else(
            || Rule {
                value: "amsterdam".into(),
                from: match spec.amsterdam {
                    ForkBlock::At(n) => Some(n),
                    _ => None,
                },
            },
            fork,
        ),
    );
    let x = &spec.xdpos;
    let at = |v: String, from: u64| Rule {
        value: v,
        from: Some(from),
    };
    for (k, v) in [
        ("period", x.period.to_string()),
        ("epoch", x.epoch.to_string()),
        ("reward", x.reward.to_string()),
        ("rewardCheckpoint", x.reward_checkpoint.to_string()),
        ("gap", x.gap.to_string()),
        ("foundationWallet", x.foundation_wallet.to_string()),
        ("maxMasternodesV2", x.max_masternodes_v2.to_string()),
    ] {
        s.insert(format!("xdpos.{k}"), at(v, 0));
    }
    // a switch between XDC and Ethereum rules changes block 0 and every rule after it
    if spec.ethereum_rules {
        s.insert(
            "rules.ethereum".into(),
            Rule {
                value: "true".into(),
                from: Some(0),
            },
        );
    }
    if let Some(v2) = &x.v2 {
        let b = v2.switch_block;
        s.insert("xdpos.v2.switchBlock".into(), at(b.to_string(), b));
        s.insert(
            "xdpos.v2.switchEpoch".into(),
            at(v2.switch_epoch.to_string(), b),
        );
        for (round, c) in &v2.configs {
            s.insert(format!("xdpos.v2.config.{round}"), at(v2_config_text(c), b));
        }
    }
    s
}

/// A PQ readiness rule as a stable `name=value` list. Every field is named here, so a new
/// [`PqReadiness`] field does not compile until it is recorded.
fn readiness_text(r: &PqReadiness) -> String {
    let PqReadiness {
        block,
        min_registered,
        floor,
        last_start_block,
    } = *r;
    let opt = |v: Option<u64>| v.map_or_else(|| "none".to_owned(), |n| n.to_string());
    format!(
        "block={block},minRegistered={},floor={floor},lastStartBlock={}",
        opt(min_registered),
        opt(last_start_block)
    )
}

/// A v2 round configuration as a stable `name=value` list in field order. Every field is
/// named here, so a new `V2Config` field does not compile until it is given a name, and the stored
/// text then needs a new [`SCHEDULE_VERSION`].
pub fn v2_config_text(c: &V2Config) -> String {
    let V2Config {
        mine_period,
        timeout_sync_threshold,
        timeout_period,
        cert_threshold,
        max_masternodes,
        max_protector_nodes,
        max_observer_nodes,
        masternode_reward,
        protector_reward,
        observer_reward,
        minimum_miner_block_per_epoch,
        limit_penalty_epoch,
        minimum_signing_tx,
        exp_timeout: ExpTimeoutConfig { base, max_exponent },
    } = c;
    [
        ("mine_period", mine_period.to_string()),
        ("timeout_sync_threshold", timeout_sync_threshold.to_string()),
        ("timeout_period", timeout_period.to_string()),
        ("cert_threshold", cert_threshold.to_string()),
        ("max_masternodes", max_masternodes.to_string()),
        ("max_protector_nodes", max_protector_nodes.to_string()),
        ("max_observer_nodes", max_observer_nodes.to_string()),
        ("masternode_reward", masternode_reward.to_string()),
        ("protector_reward", protector_reward.to_string()),
        ("observer_reward", observer_reward.to_string()),
        (
            "minimum_miner_block_per_epoch",
            minimum_miner_block_per_epoch.to_string(),
        ),
        ("limit_penalty_epoch", limit_penalty_epoch.to_string()),
        ("minimum_signing_tx", minimum_signing_tx.to_string()),
        ("exp_timeout.base", base.to_string()),
        ("exp_timeout.max_exponent", max_exponent.to_string()),
    ]
    .map(|(k, v)| format!("{k}={v}"))
    .join(",")
}

/// The fields of a Rust `Debug` struct text (`Name { a: 1, b: Inner { c: 2.0 } }`) as dotted
/// `name=value` pairs; `None` when the text is not of that shape.
fn debug_fields(text: &str, prefix: &str, out: &mut Vec<String>) -> Option<()> {
    let open = text.find('{')?;
    let body = text
        .get(open.checked_add(1)?..)?
        .trim_end()
        .strip_suffix('}')?;
    let mut depth = 0usize;
    let mut start = 0usize;
    let mut parts = Vec::new();
    for (i, ch) in body.char_indices() {
        match ch {
            '{' => depth = depth.checked_add(1)?,
            '}' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                parts.push(body.get(start..i)?);
                start = i.checked_add(1)?;
            }
            _ => {}
        }
    }
    parts.push(body.get(start..)?);
    for part in parts.into_iter().map(str::trim).filter(|p| !p.is_empty()) {
        let (name, value) = part.split_once(':')?;
        let (name, value) = (name.trim(), value.trim());
        let key = format!("{prefix}{name}");
        if value.contains('{') {
            debug_fields(value, &format!("{key}."), out)?;
        } else if let Ok(n) = value.parse::<u64>() {
            out.push(format!("{key}={n}"));
        } else {
            out.push(format!("{key}={}", value.parse::<f64>().ok()?));
        }
    }
    Some(())
}

/// A version-0 v2 round configuration (`Debug` text) in the [`v2_config_text`] encoding; `None`
/// when the text cannot be read.
fn v2_config_from_debug(text: &str) -> Option<String> {
    if !text.trim_start().starts_with("V2Config") {
        return None;
    }
    let mut out = Vec::new();
    debug_fields(text, "", &mut out)?;
    Some(out.join(","))
}

/// A stored schedule of `version` in the current encoding. The v2 round configurations are
/// converted from `Debug` text; a row the older build did not record takes `want`'s value, since
/// that build never checked it. Rows the older build did record keep their stored value, so a
/// change to one is still found.
fn upgrade_schedule(have: &Schedule, version: u32, want: &Schedule) -> Schedule {
    let mut out = have.clone();
    if version >= SCHEDULE_VERSION {
        return out;
    }
    for (k, rule) in out.iter_mut() {
        if k.starts_with("xdpos.v2.config.") {
            if let Some(v) = v2_config_from_debug(&rule.value) {
                rule.value = v;
            }
        }
    }
    for (k, rule) in want {
        out.entry(k.clone()).or_insert_with(|| rule.clone());
    }
    if version < 3 {
        for (k, placeholder) in BACKFILLED_ROWS {
            if let (Some(rule), Some(w)) = (out.get_mut(k), want.get(k)) {
                if rule.value == placeholder {
                    *rule = w.clone();
                }
            }
        }
    }
    out
}

/// A marker older than version 7 has no [`PQ_TX_ROW`], one older than 8 no [`PQ_POLICY_ROW`], one
/// older than 10 no [`PQ_READINESS_ROW`], one older than 11 no [`PQ_BACKUP_ROW`] and one older than 12
/// no [`PQ_FIXED_VERIFY_ROW`] ([`BACKFILL_CHECKED_ROWS`]); [`upgrade_schedule`] takes the build's value for such a row
/// unchecked. Refuse that value when it takes effect at or below the stored head (`head`, read only
/// when needed): the chain was made without those rules there. A `pqTxBlock` at or below
/// `pqBlock` never gets here; the chain spec loader refuses it.
fn refuse_pq_tx_backfill(
    have: &Schedule,
    version: u32,
    want: &Schedule,
    head: impl FnOnce() -> Result<Option<u64>, DatadirError>,
) -> Result<(), DatadirError> {
    let backfilled: Vec<(&str, u64)> = BACKFILL_CHECKED_ROWS
        .iter()
        .filter(|(row, since)| version < *since && !have.contains_key(*row))
        .filter_map(|(row, _)| want.get(*row).and_then(|r| r.from).map(|t| (*row, t)))
        .collect();
    let Some(first) = backfilled.iter().map(|(_, t)| *t).min() else {
        return Ok(());
    };
    match head()? {
        Some(h) if first <= h => Err(DatadirError::ScheduleActive {
            head: h,
            changes: backfilled
                .iter()
                .filter(|(_, t)| *t <= h)
                .map(|(row, t)| format!("{row} absent -> {t} (active)"))
                .collect::<Vec<_>>()
                .join(", "),
        }),
        _ => Ok(()),
    }
}

/// The rules whose value differs between `have` and `want` (absent on one side included), as
/// `(name, have, want)`, and whether one of them already applies at `head`.
///
/// A v2 round configuration (`xdpos.v2.config.{round}`) is keyed by a round: with the round of the
/// head block known (`head_round`) it applies once that round is reached, so a configuration for a
/// future round can be announced. Without it the row counts from the switch block.
#[cfg(test)]
fn schedule_changes(
    have: &Schedule,
    want: &Schedule,
    head: Option<u64>,
    head_round: Option<u64>,
) -> (Vec<String>, bool) {
    schedule_changes_at(have, want, head, head_round, None)
}

/// [`schedule_changes`] with the head block's timestamp, which decides whether a frame row
/// (whose `from` is the Bogota time) already applies.
fn schedule_changes_at(
    have: &Schedule,
    want: &Schedule,
    head: Option<u64>,
    head_round: Option<u64>,
    head_time: Option<u64>,
) -> (Vec<String>, bool) {
    let none = Rule {
        value: "absent".into(),
        from: None,
    };
    let mut out = Vec::new();
    let mut active = false;
    for k in have
        .keys()
        .chain(want.keys().filter(|k| !have.contains_key(*k)))
    {
        if k.starts_with(TIME_PREFIX) {
            continue;
        }
        let (a, b) = (have.get(k).unwrap_or(&none), want.get(k).unwrap_or(&none));
        if a.value == b.value {
            continue;
        }
        let from = [a.from, b.from].into_iter().flatten().min();
        let round = k
            .strip_prefix("xdpos.v2.config.")
            .and_then(|r| r.parse::<u64>().ok());
        let live = if FRAME_ROWS.contains(&k.as_str()) {
            matches!((from, head_time), (Some(f), Some(h)) if f <= h)
        } else {
            match (round, head_round) {
                (Some(r), Some(hr)) => from.is_some() && hr >= r,
                _ => matches!((from, head), (Some(f), Some(h)) if f <= h),
            }
        };
        active |= live;
        out.push(format!(
            "{k} {} -> {}{}",
            a.value,
            b.value,
            if live { " (active)" } else { "" }
        ));
    }
    (out, active)
}

const TIME_PREFIX: &str = "time.";

/// The time-fork rows whose time differs between `have` and `want` (absent on one side
/// included), and whether one of them is at or below `head_time`, the timestamp of the head
/// block (geth `CheckCompatible`: a fork that the chain has passed cannot move).
fn time_changes(have: &Schedule, want: &Schedule, head_time: Option<u64>) -> (Vec<String>, bool) {
    let mut out = Vec::new();
    let mut active = false;
    for k in have
        .keys()
        .chain(want.keys().filter(|k| !have.contains_key(*k)))
        .filter(|k| k.starts_with(TIME_PREFIX))
    {
        let (a, b) = (have.get(k), want.get(k));
        if a.map(|r| &r.value) == b.map(|r| &r.value) {
            continue;
        }
        let from = [a, b].into_iter().flatten().filter_map(|r| r.from).min();
        let live = matches!((from, head_time), (Some(f), Some(h)) if f <= h);
        active |= live;
        let v = |r: Option<&Rule>| r.map_or("absent".to_owned(), |r| r.value.clone());
        out.push(format!(
            "{} {} -> {}{}",
            &k[TIME_PREFIX.len()..],
            v(a),
            v(b),
            if live { " (passed)" } else { "" }
        ));
    }
    (out, active)
}

#[derive(Debug, thiserror::Error)]
pub enum DatadirError {
    #[error("{path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("{0} is not a valid chain marker: {1}")]
    BadMarker(PathBuf, String),
    #[error("datadir was initialised for chain {have} (genesis {have_hash}); refusing to use it for chain {want} (genesis {want_hash})")]
    ChainMismatch {
        have: u64,
        have_hash: String,
        want: u64,
        want_hash: String,
    },
    #[error("the consensus rules of this datadir changed where they already apply (head {head}): {changes}; the chain was made under the recorded rules and cannot run under these")]
    ScheduleActive { head: u64, changes: String },
    #[error("the consensus rules of this datadir changed ahead of its head ({head}): {changes}; pass --chainspec.update to record the new schedule")]
    ScheduleChange { head: String, changes: String },
    #[error("the fork times of this datadir changed where the chain has passed them (head time {head_time}): {changes}; the chain was made under the recorded times and cannot run under these")]
    TimeForkPassed { head_time: u64, changes: String },
    #[error("--networkid {given} does not match the genesis chain id {genesis}")]
    NetworkId { given: u64, genesis: u64 },
    #[error(
        "--chainspec is for private chains; chain id {0} is public and has only its built-in spec"
    )]
    PublicChainspec(u64),
    #[error("--chainspec needs the genesis file of the private chain (--override.genesis)")]
    ChainspecWithoutGenesis,
    #[error("the --chainspec table's genesis.{field} is {table}, but the genesis file gives {file}; fix the table or regenerate it")]
    TableGenesis {
        field: &'static str,
        table: String,
        file: String,
    },
    #[error("genesis json: {0}")]
    GenesisJson(String),
    #[error("--chainspec.strict: chain {chain_id}: {gaps}")]
    RewardGap { chain_id: u64, gaps: String },
    #[error("genesis: {0}")]
    Genesis(#[from] xone_chainspec::Error),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> DatadirError + '_ {
    |source| DatadirError::Io {
        path: path.to_owned(),
        source,
    }
}

/// The chain spec, the parsed genesis and the identity of a genesis file. The hash needs the fork
/// schedule. A built-in network is found by `config.chainId`; another chain id takes its spec from
/// the file's own `config` block ([`ChainSpec::from_genesis_json`], a missing or unknown row is a
/// typed error). A file without a config block (the devnet551 export) must equal a built-in genesis.
fn identify(genesis_json: &str) -> Result<(ChainSpec, Genesis, Marker), DatadirError> {
    if xone_chainspec::is_nethermind_subnet(genesis_json) {
        let (spec, genesis) = xone_chainspec::load_nethermind_subnet(genesis_json)
            .map_err(|e| DatadirError::GenesisJson(e.to_string()))?;
        let marker = Marker {
            chain_id: spec.chain_id,
            genesis_hash: genesis.hash(&spec)?.to_string(),
            schedule: Some(schedule_of(&spec)),
            schedule_version: SCHEDULE_VERSION,
        };
        return Ok((spec, genesis, marker));
    }
    let v: serde_json::Value =
        serde_json::from_str(genesis_json).map_err(|e| DatadirError::GenesisJson(e.to_string()))?;
    let genesis = Genesis::from_json(genesis_json)?;
    let spec = match v["config"]["chainId"].as_u64() {
        Some(id) => match Network::ALL.into_iter().find(|n| n.spec().chain_id == id) {
            Some(Network::Qnet) if !crate::config::QNET_BUILD => {
                return Err(DatadirError::GenesisJson(
                    crate::config::QNET_FEATURES.into(),
                ));
            }
            Some(n) => n.spec(),
            None => {
                let spec = ChainSpec::from_genesis_json(genesis_json)?;
                // an XDPoS genesis that the heuristic sends to Ethereum rules is named at start
                if let Some(why) = ChainSpec::xdpos_genesis_ethereum_reason(genesis_json) {
                    eprintln!(
                        "genesis: chain {} has an XDPoS section but runs Ethereum rules ({why}): Ethereum header layout and EVM rules, no XDC system contracts, unmodelled fork rows ignored",
                        spec.chain_id
                    );
                }
                spec
            }
        },
        None => Network::ALL
            .into_iter()
            .find(|n| n.genesis().ok().as_ref() == Some(&genesis))
            .ok_or_else(|| DatadirError::GenesisJson("config.chainId is missing".into()))?
            .spec(),
    };
    let marker = Marker {
        chain_id: spec.chain_id,
        genesis_hash: genesis.hash(&spec)?.to_string(),
        schedule: Some(schedule_of(&spec)),
        schedule_version: SCHEDULE_VERSION,
    };
    Ok((spec, genesis, marker))
}

/// Chain id and genesis hash of a genesis file.
pub fn identity(genesis_json: &str) -> Result<Marker, DatadirError> {
    identify(genesis_json).map(|(_, _, m)| m)
}

fn read_marker(datadir: &Path) -> Result<Option<Marker>, DatadirError> {
    let path = datadir.join(MARKER);
    match std::fs::read_to_string(&path) {
        Ok(t) => serde_json::from_str(&t)
            .map(Some)
            .map_err(|e| DatadirError::BadMarker(path, e.to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io(&path)(e)),
    }
}

/// The chain marker of a datadir, which must have one.
pub fn marker(datadir: &Path) -> Result<Marker, DatadirError> {
    read_marker(datadir)?.ok_or_else(|| {
        DatadirError::BadMarker(
            datadir.join(MARKER),
            "no chain marker: pass --network".into(),
        )
    })
}

/// Warn about each reward schedule gap of `spec`; with `strict` refuse the chain instead.
pub fn check_reward_schedule(spec: &ChainSpec, strict: bool) -> Result<(), DatadirError> {
    let gaps = xone_chainspec::reward_schedule_gaps(spec);
    if strict && !gaps.is_empty() {
        let gaps = gaps
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(DatadirError::RewardGap {
            chain_id: spec.chain_id,
            gaps,
        });
    }
    for g in &gaps {
        eprintln!("WARN chain {}: {g}", spec.chain_id);
    }
    Ok(())
}

/// Write the marker for `genesis_json`, or check an existing one against it.
pub fn init(datadir: &Path, genesis_json: &str) -> Result<Marker, DatadirError> {
    init_checked(datadir, genesis_json, false)
}

/// [`init`] after [`check_reward_schedule`] (`xone init`, `--chainspec.strict`).
pub fn init_checked(
    datadir: &Path,
    genesis_json: &str,
    strict: bool,
) -> Result<Marker, DatadirError> {
    let (spec, _, want) = identify(genesis_json)?;
    check_reward_schedule(&spec, strict)?;
    let update = Network::ALL
        .into_iter()
        .any(|n| n.spec().chain_id == want.chain_id);
    init_marker(datadir, want, update)
}

/// The committed head of the datadir's store, read-only; `None` before the first block.
fn stored_head(datadir: &Path) -> Result<Option<u64>, DatadirError> {
    let path = datadir.join("xone").join("chain.mdbx");
    xone_sync::mdbx::stored_head(&path)
        .map_err(|e| DatadirError::BadMarker(path, format!("reading the head: {e}")))
}

/// The V2 round of the datadir's committed head block, read-only. `None` when it cannot be
/// read (no block, a V1 head, the store in use by a running node, or a read error): the caller then
/// keeps the conservative rule.
fn stored_head_round(datadir: &Path) -> Option<u64> {
    stored_head_block(datadir)?
        .extra_fields_v2()
        .ok()
        .map(|x| x.round)
}

/// The committed head header, read-only; `None` when it cannot be read.
fn stored_head_block(datadir: &Path) -> Option<xone_primitives::Header> {
    let dir = datadir.join("xone");
    let path = dir.join("chain.mdbx");
    if !path.exists() {
        return None;
    }
    let segs = xone_db::segments::Segs::new(
        xone_db::segments::OsDir::open(&dir).ok()?,
        xone_db::segments::BLOCKS_PER_FILE,
    );
    xone_sync::mdbx::stored_head_header(&path, &segs).ok()?
}

/// Check `want` against the datadir's marker. A schedule change at a rule the chain already
/// applies is refused; one ahead of the head is refused unless `update` (then recorded). A marker
/// written before schedules were recorded takes `want`'s; one with an older
/// [`SCHEDULE_VERSION`] is compared after [`upgrade_schedule`] and rewritten when it matches.
/// Nothing is written on a refusal.
fn settle(datadir: &Path, want: &Marker, update: bool) -> Result<Option<Marker>, DatadirError> {
    let Some(have) = read_marker(datadir)? else {
        return Ok(Some(want.clone()));
    };
    if (have.chain_id, &have.genesis_hash) != (want.chain_id, &want.genesis_hash) {
        return Err(mismatch(have, want.clone()));
    }
    let (Some(old), Some(new)) = (&have.schedule, &want.schedule) else {
        return Ok((have.schedule.is_none() && want.schedule.is_some()).then(|| want.clone()));
    };
    refuse_pq_tx_backfill(old, have.schedule_version, new, || stored_head(datadir))?;
    let old = &upgrade_schedule(old, have.schedule_version, new);
    let stale = have.schedule_version < SCHEDULE_VERSION;
    if old == new {
        return Ok(stale.then(|| want.clone()));
    }
    let head = stored_head(datadir)?;
    let round_rows = old
        .keys()
        .chain(new.keys())
        .any(|k| k.starts_with("xdpos.v2.config.") && old.get(k) != new.get(k));
    let head_round = if round_rows {
        stored_head_round(datadir)
    } else {
        None
    };
    // A head that exists but cannot be read is treated as later than every fork time: the
    // change is refused rather than recorded under rules the chain may not have been built with.
    let head_time = match stored_head_block(datadir) {
        Some(h) => Some(h.timestamp),
        None => head.map(|_| u64::MAX),
    };
    let (times, passed) = time_changes(old, new, head_time);
    if passed {
        return Err(DatadirError::TimeForkPassed {
            head_time: head_time.unwrap_or(0),
            changes: times.join(", "),
        });
    }
    let (changes, active) = schedule_changes_at(old, new, head, head_round, head_time);
    let record = || {
        if !times.is_empty() {
            tracing::warn!(changes = %times.join(", "), "fork times changed ahead of the head; recording them");
        }
        Ok(Some(want.clone()))
    };
    if changes.is_empty() {
        return record();
    }
    if active {
        return Err(DatadirError::ScheduleActive {
            head: head.unwrap_or(0),
            changes: changes.join(", "),
        });
    }
    if !update {
        return Err(DatadirError::ScheduleChange {
            head: head.map_or("none".into(), |h| h.to_string()),
            changes: changes.join(", "),
        });
    }
    record()
}

/// A missing datadir (and its missing parents) is created with mode 0700, as geth does; a datadir
/// that exists keeps its mode. The store, the safety record and the producer files sit under it.
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

fn init_marker(datadir: &Path, want: Marker, update: bool) -> Result<Marker, DatadirError> {
    if let Some(m) = settle(datadir, &want, update)? {
        create_private_dir(datadir).map_err(io(datadir))?;
        let path = datadir.join(MARKER);
        let tmp = datadir.join(format!("{MARKER}.tmp"));
        let text = serde_json::to_string_pretty(&m)
            .map_err(|e| DatadirError::BadMarker(path.clone(), e.to_string()))?;
        // data before the rename and the rename before return: a power loss must leave the
        // old marker or the new one, never a short file that refuses the start
        let mut f = std::fs::File::create(&tmp).map_err(io(&tmp))?;
        std::io::Write::write_all(&mut f, (text + "\n").as_bytes())
            .and_then(|()| f.sync_all())
            .map_err(io(&tmp))?;
        std::fs::rename(&tmp, &path).map_err(io(&path))?;
        std::fs::File::open(datadir)
            .and_then(|d| d.sync_all())
            .map_err(io(datadir))?;
    }
    Ok(want)
}

/// A schedule change ahead of the head is taken without `--chainspec.update` on a built-in
/// network: its rules come with the build.
fn may_update(cfg: &Config, chain_id: u64) -> bool {
    cfg.chainspec_update
        || (cfg.chainspec.is_none()
            && Network::ALL
                .into_iter()
                .any(|n| n.spec().chain_id == chain_id))
}

/// Start-up check: pick the genesis (`--override.genesis`, else the profile's built-in,
/// else XDC mainnet), reject a `--networkid` that disagrees, then [`init`],
/// and return the chain spec and genesis the node runs. With `--chainspec` the spec is the fork table
/// of a private chain; chain ids 50 and 51 are public and have only their built-in spec.
pub fn prepare_chain(cfg: &Config) -> Result<(Marker, ChainSpec, Genesis), DatadirError> {
    let (marker, spec, genesis) = resolve_chain(cfg)?;
    check_reward_schedule(&spec, cfg.chainspec_strict)?;
    let update = may_update(cfg, marker.chain_id);
    Ok((init_marker(&cfg.datadir, marker, update)?, spec, genesis))
}

/// The marker, chain spec and genesis the configuration selects (built-in network, or
/// `override_genesis` with an optional private `chainspec`), without touching the datadir.
pub fn resolve(cfg: &Config) -> Result<(Marker, ChainSpec, Genesis), DatadirError> {
    resolve_chain(cfg)
}

/// What [`prepare_chain`] checks, read-only: the genesis, the chain spec and the
/// `--networkid` are resolved, and an existing marker must match. Nothing is created or written;
/// `Ok(false)` means the datadir has no marker yet (a first start would write it).
pub fn check_chain(cfg: &Config) -> Result<(Marker, bool), DatadirError> {
    let (want, _, _) = resolve_chain(cfg)?;
    let existing = cfg.datadir.join(MARKER).exists();
    settle(&cfg.datadir, &want, may_update(cfg, want.chain_id))?;
    Ok((want, existing))
}

fn mismatch(have: Marker, want: Marker) -> DatadirError {
    DatadirError::ChainMismatch {
        have: have.chain_id,
        have_hash: have.genesis_hash,
        want: want.chain_id,
        want_hash: want.genesis_hash,
    }
}

/// the genesis hash and state root of a `--chainspec` table must be the ones computed from the
/// genesis file. A zero value in the table means "not set" and takes the computed one, in the spec
/// the node runs (not only in the marker).
fn check_table_genesis(
    spec: &mut ChainSpec,
    hash: alloy_primitives::B256,
    state_root: alloy_primitives::B256,
) -> Result<(), DatadirError> {
    for (field, have, file) in [
        ("hash", &mut spec.genesis_hash, hash),
        ("stateRoot", &mut spec.genesis_state_root, state_root),
    ] {
        if have.is_zero() {
            *have = file;
        } else if *have != file {
            return Err(DatadirError::TableGenesis {
                field,
                table: have.to_string(),
                file: file.to_string(),
            });
        }
    }
    Ok(())
}

/// `json` with the `--override.<fork>` times of `cfg` applied, and a WARN line for each; `json`
/// itself when there are none.
fn patch_fork_times(json: &str, cfg: &Config) -> Result<String, DatadirError> {
    if cfg.fork_overrides.is_empty() {
        return Ok(json.to_owned());
    }
    let (json, changes) = xone_chainspec::apply_time_overrides(json, &cfg.fork_overrides)
        .map_err(|e| DatadirError::GenesisJson(e.to_string()))?;
    for (fork, old, new) in changes {
        tracing::warn!(
            fork,
            ?old,
            new,
            "fork time overridden from the command line"
        );
    }
    Ok(json)
}

/// The `--override.<fork>` changes of `cfg` as `(fork, bundled time, new time)`, in fork-name
/// order; empty without overrides. The genesis is the one a start patches.
pub fn fork_override_changes(
    cfg: &Config,
) -> Result<Vec<xone_chainspec::TimeChange>, DatadirError> {
    if cfg.fork_overrides.is_empty() {
        return Ok(Vec::new());
    }
    let json = match (cfg.ethereum_chain, &cfg.override_genesis) {
        (Some(eth), _) => eth.genesis_json().to_owned(),
        (None, Some(p)) => std::fs::read_to_string(p).map_err(io(p))?,
        (None, None) => return Ok(Vec::new()),
    };
    xone_chainspec::apply_time_overrides(&json, &cfg.fork_overrides)
        .map(|(_, changes)| changes)
        .map_err(|e| DatadirError::GenesisJson(e.to_string()))
}

/// The genesis, chain spec and marker the configuration selects, without touching the datadir.
fn resolve_chain(cfg: &Config) -> Result<(Marker, ChainSpec, Genesis), DatadirError> {
    if let Some(eth) = cfg.ethereum_chain {
        let json = patch_fork_times(eth.genesis_json(), cfg)?;
        let bad = |e: xone_chainspec::Error| DatadirError::GenesisJson(e.to_string());
        let spec = ChainSpec::from_ethereum_genesis_json(&json).map_err(bad)?;
        let genesis = Genesis::from_json(&json).map_err(bad)?;
        let marker = Marker {
            chain_id: spec.chain_id,
            genesis_hash: spec.genesis_hash.to_string(),
            schedule: Some(schedule_of(&spec)),
            schedule_version: SCHEDULE_VERSION,
        };
        if let Some(given) = cfg.network_id.filter(|n| *n != marker.chain_id) {
            return Err(DatadirError::NetworkId {
                given,
                genesis: marker.chain_id,
            });
        }
        return Ok((marker, spec, genesis));
    }
    let json = match &cfg.override_genesis {
        Some(p) => patch_fork_times(&std::fs::read_to_string(p).map_err(io(p))?, cfg)?,
        None => cfg
            .profile
            .map_or(Network::Mainnet, |p| p.network())
            .genesis_json()
            .to_owned(),
    };
    let (spec, genesis, marker) = match &cfg.chainspec {
        Some(p) => {
            let table = std::fs::read_to_string(p).map_err(io(p))?;
            if xone_chainspec::is_nethermind_subnet(&table) {
                let (spec, genesis) = xone_chainspec::load_nethermind_subnet(&table)
                    .map_err(|e| DatadirError::GenesisJson(e.to_string()))?;
                if matches!(spec.chain_id, 50 | 51) {
                    return Err(DatadirError::PublicChainspec(spec.chain_id));
                }
                let hash = genesis.hash(&spec)?;
                let marker = Marker {
                    chain_id: spec.chain_id,
                    genesis_hash: hash.to_string(),
                    schedule: Some(schedule_of(&spec)),
                    schedule_version: SCHEDULE_VERSION,
                };
                return Ok((marker, spec, genesis));
            }
            let mut spec = xone_chainspec::load_custom(&table)?;
            if matches!(spec.chain_id, 50 | 51) {
                return Err(DatadirError::PublicChainspec(spec.chain_id));
            }
            // a private fork table goes with its own genesis file, never the mainnet one
            if cfg.override_genesis.is_none() {
                return Err(DatadirError::ChainspecWithoutGenesis);
            }
            let genesis = Genesis::from_json(&json)?;
            spec.read_pq_rows_from_genesis(&json, &genesis)
                .map_err(|e| DatadirError::GenesisJson(e.to_string()))?;
            let hash = genesis.hash(&spec)?;
            check_table_genesis(&mut spec, hash, genesis.state_root())?;
            let marker = Marker {
                chain_id: spec.chain_id,
                genesis_hash: hash.to_string(),
                schedule: Some(schedule_of(&spec)),
                schedule_version: SCHEDULE_VERSION,
            };
            (spec, genesis, marker)
        }
        None => identify(&json)?,
    };
    if let Some(given) = cfg.network_id.filter(|n| *n != marker.chain_id) {
        return Err(DatadirError::NetworkId {
            given,
            genesis: marker.chain_id,
        });
    }
    Ok((marker, spec, genesis))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fork_override_reaches_the_chain_spec_and_a_bad_order_is_refused() {
        let mut cfg = Config {
            ethereum_chain: Some(xone_chainspec::EthereumNetwork::Hoodi),
            ..Config::default()
        };
        cfg.fork_overrides.insert("amsterdam".into(), 1_900_000_000);
        let (_, spec, _) = resolve_chain(&cfg).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.time_fork("amsterdam"), Some(1_900_000_000));
        cfg.fork_overrides.insert("amsterdam".into(), 1_762_955_000);
        assert!(resolve_chain(&cfg).is_err());
        // the same through --override.genesis
        let d = dir("ovgen");
        std::fs::create_dir_all(&d).unwrap();
        let g = d.join("eth.json");
        std::fs::write(&g, xone_chainspec::EthereumNetwork::Hoodi.genesis_json()).unwrap();
        let mut cfg = Config {
            override_genesis: Some(g),
            ..Config::default()
        };
        cfg.fork_overrides.insert("amsterdam".into(), 1_900_000_000);
        let (_, spec, _) = resolve_chain(&cfg).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.time_fork("amsterdam"), Some(1_900_000_000));
        // a fork table would drop the override: refused
        cfg.chainspec = Some(d.join("forks.json"));
        assert!(cfg.validate().is_err());
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-dd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// a datadir that the node creates is private; an existing one keeps its mode.
    #[test]
    fn a_new_datadir_is_created_with_mode_0700_and_an_existing_one_keeps_its_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).map(|m| m.permissions().mode() & 0o777);
        let json = Network::Net2040.genesis_json();
        let fresh = dir("private").join("a").join("b");
        init(&fresh, json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(mode(&fresh).ok(), Some(0o700));
        assert_eq!(mode(fresh.parent().unwrap_or(&fresh)).ok(), Some(0o700));
        let old = dir("shared");
        std::fs::create_dir_all(&old).unwrap_or_else(|e| panic!("{e}"));
        std::fs::set_permissions(&old, std::fs::Permissions::from_mode(0o755))
            .unwrap_or_else(|e| panic!("{e}"));
        init(&old, json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(mode(&old).ok(), Some(0o755));
    }

    #[test]
    fn hash_equals_chainspec_for_every_built_in() {
        for n in Network::ALL {
            // a build that cannot run QNet refuses its genesis, naming the features
            if n == Network::Qnet && !crate::config::QNET_BUILD {
                let e = identity(n.genesis_json()).unwrap_err().to_string();
                assert!(e.contains("pq-devnet and rlpx-pq"), "{e}");
                continue;
            }
            let m = identity(n.genesis_json()).unwrap_or_else(|e| panic!("{}: {e}", n.name()));
            assert_eq!(
                m.genesis_hash,
                n.spec().genesis_hash.to_string(),
                "{}",
                n.name()
            );
            assert_eq!(m.chain_id, n.spec().chain_id);
        }
    }

    #[test]
    fn chain_selects_official_ethereum_and_network_mainnet_stays_xdc() {
        use xone_chainspec::EthereumNetwork;
        for net in EthereumNetwork::ALL {
            let cfg = crate::config::Config {
                ethereum_chain: Some(net),
                datadir: dir(&format!("eth-{}", net.name())),
                ..Default::default()
            };
            let (marker, spec, _) = resolve(&cfg).unwrap_or_else(|e| panic!("{}: {e}", net.name()));
            assert_eq!(marker.chain_id, net.chain_id(), "{}", net.name());
            assert_eq!(spec.chain_id, net.chain_id(), "{}", net.name());
            assert!(spec.ethereum_rules, "{}", net.name());
            assert_eq!(
                marker.genesis_hash,
                net.official_genesis_hash().to_string(),
                "{}",
                net.name()
            );
        }
        let xdc = crate::config::Config {
            profile: Some(crate::config::Profile::Mainnet),
            datadir: dir("xdc-mainnet"),
            ..Default::default()
        };
        let (marker, spec, _) = resolve(&xdc).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(marker.chain_id, 50);
        assert!(!spec.ethereum_rules);
        assert_ne!(
            marker.genesis_hash,
            EthereumNetwork::Mainnet.official_genesis_hash().to_string()
        );
    }

    #[test]
    fn chain_x_datadir_refuses_chain_y() {
        let d = dir("mismatch");
        init(&d, Network::Apothem.genesis_json()).unwrap_or_else(|e| panic!("{e}"));
        // same chain again is fine
        assert!(init(&d, Network::Apothem.genesis_json()).is_ok());
        let err = init(&d, Network::Mainnet.genesis_json()).err();
        assert!(
            matches!(
                err,
                Some(DatadirError::ChainMismatch {
                    have: 51,
                    want: 50,
                    ..
                })
            ),
            "{err:?}"
        );
        let mut cfg = Config {
            datadir: d.clone(),
            profile: Some(crate::config::Profile::Mainnet),
            ..Config::default()
        };
        assert!(matches!(
            prepare_chain(&cfg).map(|(m, _, _)| m),
            Err(DatadirError::ChainMismatch { .. })
        ));
        cfg.profile = Some(crate::config::Profile::Apothem);
        cfg.network_id = Some(50);
        assert!(matches!(
            prepare_chain(&cfg).map(|(m, _, _)| m),
            Err(DatadirError::NetworkId { .. })
        ));
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn unknown_chain_takes_the_spec_of_its_file() {
        let json = Network::Net2040
            .genesis_json()
            .replace("\"chainId\": 2040", "\"chainId\": 777");
        let m = identity(&json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.chain_id, 777);
        // a required fork row missing from the file is a typed error, not a default
        let json = json.replace("\"berlinBlock\"", "\"berlin\"");
        assert!(matches!(
            identity(&json),
            Err(DatadirError::Genesis(xone_chainspec::Error::MissingFork(
                "berlinBlock"
            )))
        ));
        assert!(identity("{}").is_err());
    }

    /// Ethereum rules are a recorded rule; a v1 marker without the row takes it on upgrade, and
    /// an XDC datadir is refused under Ethereum rules.
    #[test]
    fn ethereum_rules_are_recorded_in_the_schedule() {
        let eth = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        assert!(schedule_of(&eth).contains_key("rules.ethereum"));
        let xdc = Network::Net2040.spec();
        assert!(!schedule_of(&xdc).contains_key("rules.ethereum"));
        // an Ethereum marker written at version 1 (no row) upgrades without a change
        let mut v1 = schedule_of(&eth);
        v1.remove("rules.ethereum");
        assert_eq!(
            upgrade_schedule(&v1, 1, &schedule_of(&eth)),
            schedule_of(&eth)
        );
        // XDC rules recorded, Ethereum rules wanted: refused where it applies (block 0)
        let mut want = schedule_of(&xdc);
        want.insert(
            "rules.ethereum".into(),
            Rule {
                value: "true".into(),
                from: Some(0),
            },
        );
        let (changes, active) = schedule_changes(&schedule_of(&xdc), &want, Some(0), None);
        assert!(active, "{changes:?}");
    }

    /// a v2 round configuration is live from its round, read from the head header: one for a
    /// future round is a change ahead of the head (overridable with --chainspec.update), one for a
    /// passed round stays refused, and without the head round the switch-block rule is kept.
    #[test]
    fn a_round_config_ahead_of_the_head_round_is_not_active() {
        let spec = Network::Net2040.spec();
        let old = schedule_of(&spec);
        let switch = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let c = spec
            .xdpos
            .v2
            .as_ref()
            .unwrap()
            .configs
            .values()
            .next()
            .unwrap()
            .clone();
        let with = |round: u64| {
            let mut s = old.clone();
            s.insert(
                format!("xdpos.v2.config.{round}"),
                Rule {
                    value: v2_config_text(&c),
                    from: Some(switch),
                },
            );
            s
        };
        let head = Some(switch + 100_000);
        assert!(!schedule_changes(&old, &with(1_000_000), head, Some(50_000)).1);
        assert!(schedule_changes(&old, &with(40_000), head, Some(50_000)).1);
        assert!(schedule_changes(&old, &with(50_000), head, Some(50_000)).1);
        assert!(schedule_changes(&old, &with(1_000_000), head, None).1);
        // a datadir without a store has no head round
        assert_eq!(stored_head_round(&dir("no-store")), None);
    }

    /// The `--chainspec` path reads `pqBlock` and `pqConsensusBlock` from the genesis file, with the
    /// same rules as `--override.genesis`: refused beside `pqDevnet`, and scheduled only in a `pq-devnet` build.
    #[test]
    fn a_chainspec_table_reads_the_pq_rows_of_its_genesis() {
        use serde_json::{json, Value};
        let d = dir("table-pq-rows");
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        let mut t: Value = serde_json::from_str(xone_chainspec::FORKS_JSON).unwrap_or_default();
        let mut n = t["networks"]["devnet"].take();
        n["chainId"] = json!("777");
        let zero = alloy_primitives::B256::ZERO.to_string();
        n["genesis"] = json!({"hash": zero, "stateRoot": zero});
        let tpath = d.join("forks.json");
        let table = json!({"pin": t["pin"], "networks": {"p": n}}).to_string();
        std::fs::write(&tpath, table).unwrap_or_else(|e| panic!("{e}"));
        let gpath = d.join("genesis.json");
        let cfg = Config {
            datadir: d.join("data"),
            override_genesis: Some(gpath.clone()),
            chainspec: Some(tpath),
            ..Config::default()
        };
        let mut g: Value = serde_json::from_str(Network::Devnet.genesis_json()).unwrap_or_default();
        g["config"]["chainId"] = json!(777);
        // devnet: epoch 900, V2 switch 2700
        g["config"][xone_chainspec::PQ_BLOCK_KEY] = json!(3600);
        g["config"][xone_chainspec::PQ_CONSENSUS_BLOCK_KEY] = json!(3600);
        g["config"][xone_chainspec::PQ_TX_BLOCK_KEY] = json!(3601);
        std::fs::write(&gpath, g.to_string()).unwrap_or_else(|e| panic!("{e}"));
        match resolve(&cfg) {
            Ok((m, spec, _)) => {
                if !xone_chainspec::PQ_DEVNET_BUILD {
                    panic!("scheduled rows without the feature");
                }
                assert_eq!(spec.pq_block, ForkBlock::At(3600));
                assert_eq!(spec.pq_consensus_block, ForkBlock::At(3600));
                assert_eq!(spec.pq_tx_block, ForkBlock::At(3601));
                let rows = m.schedule.unwrap_or_default();
                assert_eq!(rows.get(PQ_TX_ROW).and_then(|r| r.from), Some(3601));
                assert_eq!(
                    rows.get("xone.pq_consensus_block").and_then(|r| r.from),
                    Some(3600)
                );
            }
            Err(e) => assert!(
                !xone_chainspec::PQ_DEVNET_BUILD && e.to_string().contains("pq-devnet"),
                "{e}"
            ),
        }
        // 2700 is the V2 switch block itself: refused in a pq-devnet build
        g["config"][xone_chainspec::PQ_CONSENSUS_BLOCK_KEY] = json!(2700);
        std::fs::write(&gpath, g.to_string()).unwrap_or_else(|e| panic!("{e}"));
        assert!(resolve(&cfg).is_err());
        g["config"][xone_chainspec::PQ_CONSENSUS_BLOCK_KEY] = Value::Null;
        g["config"][xone_chainspec::PQ_BLOCK_KEY] = Value::Null;
        g["config"][xone_chainspec::PQ_DEVNET_KEY] = json!(true);
        std::fs::write(&gpath, g.to_string()).unwrap_or_else(|e| panic!("{e}"));
        assert!(resolve(&cfg).is_err(), "pqDevnet beside the rows");
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }

    /// a `--chainspec` table must agree with its genesis file, and needs one.
    #[test]
    fn a_chainspec_table_must_match_its_genesis_file() {
        use serde_json::{json, Value};
        let d = dir("table-genesis");
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        let table = |hash: String, root: String| {
            let mut t: Value = serde_json::from_str(xone_chainspec::FORKS_JSON).unwrap();
            let mut n = t["networks"]["devnet"].take();
            n["chainId"] = json!("777");
            n["genesis"] = json!({"hash": hash, "stateRoot": root});
            json!({"pin": t["pin"], "networks": {"p": n}}).to_string()
        };
        let gjson = Network::Devnet.genesis_json();
        let zero = alloy_primitives::B256::ZERO.to_string();
        let spec = xone_chainspec::load_custom(&table(zero.clone(), zero.clone())).unwrap();
        let genesis = Genesis::from_json(gjson).unwrap();
        let (hash, root) = (genesis.hash(&spec).unwrap(), genesis.state_root());
        let gpath = d.join("genesis.json");
        let tpath = d.join("forks.json");
        std::fs::write(&gpath, gjson).unwrap();
        let cfg = Config {
            datadir: d.join("data"),
            override_genesis: Some(gpath.clone()),
            chainspec: Some(tpath.clone()),
            ..Config::default()
        };
        // the right values pass
        std::fs::write(&tpath, table(hash.to_string(), root.to_string())).unwrap();
        let (m, spec, _) = resolve(&cfg).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(m.genesis_hash, hash.to_string());
        assert_eq!((spec.genesis_hash, spec.genesis_state_root), (hash, root));
        // zero means not set: the spec takes the computed values
        std::fs::write(&tpath, table(zero.clone(), zero.clone())).unwrap();
        let (_, spec, _) = resolve(&cfg).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((spec.genesis_hash, spec.genesis_state_root), (hash, root));
        assert!(!spec.pq_devnet());

        let mut pq_genesis: Value = serde_json::from_str(gjson).unwrap();
        pq_genesis["config"]["chainId"] = json!(777);
        pq_genesis["config"][xone_chainspec::PQ_DEVNET_KEY] = json!(true);
        std::fs::write(&gpath, pq_genesis.to_string()).unwrap();
        let (_, spec, _) = resolve(&cfg).unwrap();
        assert!(spec.pq_devnet());

        pq_genesis["config"]["chainId"] = json!(778);
        std::fs::write(&gpath, pq_genesis.to_string()).unwrap();
        assert!(matches!(
            resolve(&cfg),
            Err(DatadirError::GenesisJson(reason)) if reason.contains("chainId must match")
        ));

        pq_genesis["config"]["chainId"] = json!(777);
        pq_genesis["config"]["xoneRules"] = json!("ethereum");
        std::fs::write(&gpath, pq_genesis.to_string()).unwrap();
        assert!(matches!(
            resolve(&cfg),
            Err(DatadirError::GenesisJson(reason)) if reason.contains("pqDevnet")
        ));
        pq_genesis["config"]
            .as_object_mut()
            .unwrap()
            .remove("xoneRules");

        pq_genesis["config"][xone_chainspec::PQ_DEVNET_KEY] = json!("true");
        std::fs::write(&gpath, pq_genesis.to_string()).unwrap();
        assert!(matches!(resolve(&cfg), Err(DatadirError::GenesisJson(_))));

        pq_genesis["config"][xone_chainspec::PQ_DEVNET_KEY] = json!(true);
        for chain_id in [50, 51] {
            pq_genesis["config"]["chainId"] = json!(chain_id);
            std::fs::write(&gpath, pq_genesis.to_string()).unwrap();
            assert!(
                matches!(resolve(&cfg), Err(DatadirError::GenesisJson(reason)) if reason.contains("not allowed on chain id"))
            );
        }
        std::fs::write(&gpath, gjson).unwrap();

        // a wrong hash or state root is refused
        let other = alloy_primitives::B256::repeat_byte(7).to_string();
        std::fs::write(&tpath, table(other.clone(), root.to_string())).unwrap();
        assert!(matches!(
            resolve(&cfg),
            Err(DatadirError::TableGenesis { field: "hash", .. })
        ));
        std::fs::write(&tpath, table(hash.to_string(), other)).unwrap();
        assert!(matches!(
            resolve(&cfg),
            Err(DatadirError::TableGenesis {
                field: "stateRoot",
                ..
            })
        ));
        // no genesis file: refused, not paired with the mainnet genesis
        let cfg = Config {
            override_genesis: None,
            ..cfg
        };
        assert!(matches!(
            resolve(&cfg),
            Err(DatadirError::ChainspecWithoutGenesis)
        ));
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn check_chain_is_read_only_and_refuses_a_mismatch() {
        let d = dir("check");
        let mut cfg = Config {
            datadir: d.clone(),
            profile: Some(crate::config::Profile::Apothem),
            ..Config::default()
        };
        // a fresh datadir: resolved, reported as new, and nothing is created
        let (m, existing) = check_chain(&cfg).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((m.chain_id, existing), (51, false));
        assert!(!d.exists());
        // after a start wrote the marker, the same config matches it
        prepare_chain(&cfg)
            .map(|(m, _, _)| m)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(check_chain(&cfg), Ok((_, true))));
        // another chain or a wrong --networkid is refused, and the marker is unchanged
        cfg.profile = Some(crate::config::Profile::Mainnet);
        assert!(matches!(
            check_chain(&cfg),
            Err(DatadirError::ChainMismatch { .. })
        ));
        cfg.profile = Some(crate::config::Profile::Apothem);
        cfg.network_id = Some(50);
        assert!(matches!(
            check_chain(&cfg),
            Err(DatadirError::NetworkId { .. })
        ));
        assert_eq!(marker(&d).unwrap_or_else(|e| panic!("{e}")).chain_id, 51);
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }

    #[test]
    fn hunt_h51_frame_rows_are_in_the_schedule_marker() {
        // one XDC genesis with bogotaTime, differing only in xdcFrameFeeRule / xoneLeanSphincsSet
        let base = Network::Net2040
            .genesis_json()
            .replace("\"chainId\": 2040", "\"chainId\": 777");
        let with = |key: &str, val: &str| {
            let mut v: serde_json::Value = serde_json::from_str(&base).unwrap();
            v["config"]["bogotaTime"] = serde_json::json!(0);
            v["config"][key] = serde_json::json!(val);
            v.to_string()
        };
        for (key, a, b) in [
            ("xdcFrameFeeRule", "coinbase", "burn"),
            ("xoneLeanSphincsSet", "144", "160"),
        ] {
            let (ja, jb) = (with(key, a), with(key, b));
            let (sa, _, ma) = identify(&ja).unwrap_or_else(|e| panic!("{e}"));
            let (sb, _, mb) = identify(&jb).unwrap_or_else(|e| panic!("{e}"));
            assert!(
                (sa.frame_fee_burn, sa.lean_sphincs_160)
                    != (sb.frame_fee_burn, sb.lean_sphincs_160)
            );
            assert_eq!(ma.genesis_hash, mb.genesis_hash);
            let d = dir(&format!("hunt-h51-{key}"));
            init_marker(&d, ma.clone(), false).unwrap_or_else(|e| panic!("{e}"));
            let r = init_marker(&d, mb.clone(), false);
            std::fs::remove_dir_all(&d).ok();
            assert_ne!(
                ma.schedule, mb.schedule,
                "{key} {a} -> {b} is not recorded in the schedule marker"
            );
            assert!(
                matches!(
                    r,
                    Err(DatadirError::ScheduleChange { .. } | DatadirError::TimeForkPassed { .. })
                ),
                "{key} {a} -> {b}: restart accepted: {r:?}"
            );
        }
        // the rows carry the Bogota time as from
        let (_, _, m) = identify(&with("xdcFrameFeeRule", "burn")).unwrap();
        let sched = m.schedule.unwrap();
        assert_eq!(sched["xone.frame_fee_rule"].value, "burn");
        assert_eq!(sched["xone.frame_fee_rule"].from, Some(0));
        assert_eq!(sched["xone.lean_sphincs_set"].value, "144");
    }

    #[test]
    fn hunt_h71_consensus_rows_are_in_the_schedule_marker() {
        use serde_json::{json, Value};
        let xdc = Network::Net2040
            .genesis_json()
            .replace("\"chainId\": 2040", "\"chainId\": 777");
        let eth = format!(
            r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
            "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
            "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
            "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
            "osakaTime":0,"amsterdamTime":0,"bogotaTime":0}},
            "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
            "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
            "baseFeePerGas":"0x7"}}"#,
            z = "0".repeat(64),
            a = "0".repeat(40),
        );
        let prague: Vec<(&str, Value)> = vec![("pragueBlock", json!(1))];
        type ForkCase<'a> = (&'a str, &'a str, Vec<(&'a str, Value)>);
        let mut cases: Vec<ForkCase<'_>> = vec![
            ("xdc", "wideBalanceFixBlock", vec![]),
            ("xdc", "coinbaseOwnerPerTxBlock", vec![]),
            ("xdc", "receiptGasFixBlock", vec![]),
            ("xdc", "restrictedEcrecoverBlock", prague.clone()),
            ("xdc", "setSelfDelegateBlock", prague),
            ("eth", "eip8131Time", vec![]),
            ("eth", "eip3298Time", vec![]),
            ("eth", "eip7709Time", vec![]),
            ("eth", "eip8116Time", vec![]),
            ("eth", "eip8151Base2800Time", vec![]),
        ];
        if cfg!(feature = "pq-devnet") {
            let pq: Vec<(&str, Value)> = vec![("pqDevnet", json!(true))];
            cases.push(("xdc", "pqVerifyBlock", pq.clone()));
            cases.push(("xdc", "pqV05Stage1Block", pq));
            cases.push((
                "xdc",
                "pqV05Stage2Block",
                vec![("pqDevnet", json!(true)), ("pqV05Stage1Block", json!(2))],
            ));
            cases.push((
                "xdc",
                "pqV05Stage3Block",
                vec![
                    ("pqDevnet", json!(true)),
                    ("pqVerifyBlock", json!(1)),
                    ("pqV05Stage1Block", json!(2)),
                    ("pqV05Stage2Block", json!(3)),
                ],
            ));
            cases.push((
                "xdc",
                "pqV05Stage4Block",
                vec![
                    ("pqDevnet", json!(true)),
                    ("pqVerifyBlock", json!(1)),
                    ("pqV05Stage1Block", json!(2)),
                    ("pqV05Stage2Block", json!(3)),
                    ("pqV05Stage3Block", json!(4)),
                ],
            ));
        }
        for (kind, key, prereqs) in cases {
            let base = if kind == "eth" { &eth } else { &xdc };
            let make = |val: u64| {
                let mut v: Value = serde_json::from_str(base).unwrap();
                for (pk, pv) in &prereqs {
                    v["config"][*pk] = pv.clone();
                }
                v["config"][key] = json!(val);
                v.to_string()
            };
            let (_, _, ma) = identify(&make(5)).unwrap();
            let (_, _, mb) = identify(&make(9)).unwrap();
            assert_eq!(ma.genesis_hash, mb.genesis_hash, "{key}");
            assert_ne!(
                ma.schedule, mb.schedule,
                "{key} 5 -> 9 is not recorded in the schedule marker"
            );
            let d = dir(&format!("hunt-h71-{key}"));
            init_marker(&d, ma, false).unwrap_or_else(|e| panic!("{key}: {e}"));
            let r = init_marker(&d, mb, false);
            std::fs::remove_dir_all(&d).ok();
            assert!(
                matches!(r, Err(DatadirError::ScheduleChange { .. })),
                "{key}: restart with edited genesis was accepted: {r:?}"
            );
        }
    }
    /// A frame row change after bogotaTime has passed is refused: the comparison uses the head
    /// timestamp, not the block number.
    #[test]
    fn frame_row_changes_are_judged_by_the_head_timestamp() {
        let rule = |v: &str, from: u64| Rule {
            value: v.into(),
            from: Some(from),
        };
        let mut old = Schedule::new();
        old.insert(FRAME_ROWS[0].into(), rule("coinbase", 1_000));
        let mut new = Schedule::new();
        new.insert(FRAME_ROWS[0].into(), rule("burn", 1_000));
        // not reported as a block-numbered change
        // judged by the head timestamp: passed at or after the Bogota time, ahead before it
        assert!(schedule_changes_at(&old, &new, Some(5), None, Some(1_000)).1);
        assert!(!schedule_changes_at(&old, &new, Some(5_000), None, Some(999)).1);
        // no head timestamp: a change, but not active
        let (c, a) = schedule_changes_at(&old, &new, None, None, None);
        assert_eq!((c.len(), a), (1, false));
    }

    /// A version-12 marker has no frame rows: it takes the build's values.
    #[test]
    fn a_version_12_marker_takes_the_frame_rows_of_the_build() {
        let want = schedule_of(&Network::Net2040.spec());
        let mut v12 = want.clone();
        for k in FRAME_ROWS {
            assert!(v12.remove(k).is_some(), "{k}");
        }
        assert_eq!(upgrade_schedule(&v12, 12, &want), want);
    }

    #[test]
    fn schedule_changes_are_refused_where_active_and_explicit_ahead() {
        let d = dir("schedule");
        let json = Network::Net2040
            .genesis_json()
            .replace("\"chainId\": 2040", "\"chainId\": 777");
        let want = identity(&json).unwrap_or_else(|e| panic!("{e}"));
        let rows = want.schedule.clone().unwrap_or_default();
        assert!(rows.contains_key("fork.shanghai") && rows.contains_key("xdpos.epoch"));
        init_marker(&d, want.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            marker(&d).unwrap_or_else(|e| panic!("{e}")).schedule,
            want.schedule
        );
        // a fork moved further ahead, with no block stored: explicit only
        let mut later = want.clone();
        later.schedule.as_mut().map(|s| {
            s.insert(
                "fork.shanghai".into(),
                Rule {
                    value: "90000000".into(),
                    from: Some(90_000_000),
                },
            )
        });
        assert!(matches!(
            init_marker(&d, later.clone(), false),
            Err(DatadirError::ScheduleChange { .. })
        ));
        assert_eq!(
            marker(&d).unwrap_or_else(|e| panic!("{e}")).schedule,
            want.schedule
        );
        init_marker(&d, later.clone(), true).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            marker(&d).unwrap_or_else(|e| panic!("{e}")).schedule,
            later.schedule
        );
        // a rule in force at the head is reported active; one ahead of it is not
        let (old, new) = (
            want.schedule.unwrap_or_default(),
            later.schedule.clone().unwrap_or_default(),
        );
        let from = old["fork.shanghai"].from;
        if let Some(f) = from {
            assert!(schedule_changes(&old, &new, Some(f), None).1);
            assert!(!schedule_changes(&old, &new, f.checked_sub(1), None).1);
        }
        let mut epoch = old.clone();
        epoch.insert(
            "xdpos.epoch".into(),
            Rule {
                value: "1".into(),
                from: Some(0),
            },
        );
        let (list, active) = schedule_changes(&old, &epoch, Some(0), None);
        assert!(
            active && list.len() == 1 && list[0].starts_with("xdpos.epoch"),
            "{list:?}"
        );
        assert!(!schedule_changes(&old, &epoch, None, None).1);
        // a marker written before schedules were recorded takes the current one
        let legacy = Marker {
            schedule: None,
            ..later.clone()
        };
        std::fs::write(
            d.join(MARKER),
            serde_json::to_string(&legacy).unwrap_or_default(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        init_marker(&d, later.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            marker(&d).unwrap_or_else(|e| panic!("{e}")).schedule,
            later.schedule
        );
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }

    fn time_row(t: u64) -> Rule {
        Rule {
            value: t.to_string(),
            from: Some(t),
        }
    }

    /// A time fork at or below the head timestamp cannot move; one ahead of it can.
    #[test]
    fn a_passed_fork_time_is_refused_and_a_future_one_is_not() {
        let old: Schedule = [("time.osaka".to_owned(), time_row(1000))].into();
        let new: Schedule = [("time.osaka".to_owned(), time_row(2000))].into();
        // head at the old time, and past it: refused, with both times named
        for head in [1000, 1500] {
            let (list, passed) = time_changes(&old, &new, Some(head));
            assert!(passed, "head {head}");
            assert_eq!(list, ["osaka 1000 -> 2000 (passed)"]);
        }
        // head before both times, or no block: allowed
        assert!(!time_changes(&old, &new, Some(999)).1);
        assert!(!time_changes(&old, &new, None).1);
        // moved earlier than the head: the new time is already past
        let early: Schedule = [("time.osaka".to_owned(), time_row(500))].into();
        assert!(time_changes(&new, &early, Some(600)).1);
        // a head that exists but cannot be read counts as later than every time
        assert!(time_changes(&old, &new, Some(u64::MAX)).1);
        // no change, no report
        assert!(time_changes(&old, &old, Some(5000)).0.is_empty());
        // a fork the marker lacks counts from the time it now has
        assert!(time_changes(&Schedule::new(), &new, Some(2000)).1);
    }

    /// An Ethereum chain records its fork times; a change ahead of the head is recorded
    /// without `--chainspec.update`, and a marker of the previous version takes the build's times.
    #[test]
    fn fork_times_are_recorded_and_a_future_change_is_rewritten() {
        let d = dir("forktimes");
        let json = xone_chainspec::EthereumNetwork::Hoodi.genesis_json();
        let want = identity(json).unwrap_or_else(|e| panic!("{e}"));
        let rows = want.schedule.clone().unwrap_or_default();
        assert_eq!(rows["time.amsterdam"], time_row(1_797_361_944));
        init_marker(&d, want.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        // the same times again: nothing to do
        init_marker(&d, want.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        // Amsterdam moved later, with no block stored: recorded, no flag needed
        let mut later = want.clone();
        later
            .schedule
            .as_mut()
            .map(|s| s.insert("time.amsterdam".into(), time_row(1_800_000_000)));
        init_marker(&d, later.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            marker(&d).unwrap_or_else(|e| panic!("{e}")).schedule,
            later.schedule
        );
        // a version-4 marker has no time rows: it takes the build's, with no refusal
        let mut v4 = want.clone();
        v4.schedule_version = 4;
        if let Some(s) = v4.schedule.as_mut() {
            s.retain(|k, _| !k.starts_with(TIME_PREFIX));
        }
        std::fs::write(
            d.join(MARKER),
            serde_json::to_string(&v4).unwrap_or_default(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        init_marker(&d, want.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            marker(&d).unwrap_or_else(|e| panic!("{e}")).schedule,
            want.schedule
        );
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }

    /// XDC networks have no time forks: their schedule has no `time.` rows.
    #[test]
    fn an_xdc_schedule_has_no_time_rows() {
        let m = identity(Network::Net2040.genesis_json()).unwrap_or_else(|e| panic!("{e}"));
        assert!(m
            .schedule
            .unwrap_or_default()
            .keys()
            .all(|k| !k.starts_with(TIME_PREFIX)));
    }

    /// The schedule of a private chain with v2 round configurations, as a version-0 build wrote
    /// it: `Debug` text for every round configuration and one fork row it did not model.
    fn version0(spec: &ChainSpec, want: &Schedule) -> Schedule {
        let mut old = want.clone();
        if let Some(v2) = &spec.xdpos.v2 {
            for (round, c) in &v2.configs {
                if let Some(r) = old.get_mut(&format!("xdpos.v2.config.{round}")) {
                    r.value = format!("{c:?}");
                }
            }
        }
        old.remove("fork.shanghai");
        old
    }

    /// every built-in round configuration reads back from its `Debug` text to the stable
    /// encoding, which names each field.
    #[test]
    fn debug_round_configs_convert_to_the_stable_encoding() {
        let mut seen = 0;
        for n in Network::ALL {
            let Some(v2) = n.spec().xdpos.v2 else {
                continue;
            };
            for c in v2.configs.values() {
                let text = v2_config_text(c);
                assert!(text.starts_with("mine_period=") && text.contains("exp_timeout.base="));
                assert_eq!(v2_config_from_debug(&format!("{c:?}")), Some(text));
                seen += 1;
            }
        }
        assert!(seen > 0);
        assert_eq!(v2_config_from_debug("garbage"), None);
    }

    /// An Apothem marker written before the network constants holds the unset placeholders
    /// for the masternode rows; it is upgraded to the build's values, while a real recorded value
    /// is kept and still found as a change.
    #[test]
    fn unset_masternode_rows_of_an_old_marker_take_the_network_constants() {
        let want = schedule_of(&Network::Apothem.spec());
        let mut have = want.clone();
        have.insert(
            "fork.tip_increase_masternodes".into(),
            Rule {
                value: "never".into(),
                from: None,
            },
        );
        have.insert(
            "xdpos.maxMasternodesV2".into(),
            Rule {
                value: "0".into(),
                from: Some(0),
            },
        );
        assert_ne!(have, want);
        assert_eq!(upgrade_schedule(&have, 0, &want), want);
        assert_eq!(upgrade_schedule(&have, 2, &want), want);
        assert_eq!(upgrade_schedule(&have, SCHEDULE_VERSION, &want), have);
        let mut real = want.clone();
        real.insert(
            "xdpos.maxMasternodesV2".into(),
            Rule {
                value: "18".into(),
                from: Some(0),
            },
        );
        assert_eq!(upgrade_schedule(&real, 0, &want), real);
    }

    /// the xOne-only rows are recorded: a v3 marker without them opens unchanged, and a change to
    /// one on a current marker is refused where it applies.
    #[test]
    fn the_xone_only_rows_are_recorded_and_a_change_is_refused() {
        let spec = Network::Net2040.spec();
        let want = schedule_of(&spec);
        for k in [
            "xone.wide_balance_fix",
            "xone.coinbase_owner_per_tx",
            "xone.eip7997_factory",
        ] {
            assert!(want.contains_key(k), "{k}");
            // a marker of the previous version lacks the row and takes the build's value
            let mut v3 = want.clone();
            v3.remove(k);
            assert_eq!(upgrade_schedule(&v3, 3, &want), want, "{k}");
            // a current marker that records another value: a change, active at block 0
            let mut have = want.clone();
            have.insert(
                k.into(),
                Rule {
                    value: "0".into(),
                    from: Some(0),
                },
            );
            let (list, active) = schedule_changes(&have, &want, Some(1), None);
            assert!(
                active && list.len() == 1 && list[0].starts_with(k),
                "{list:?}"
            );
        }
    }

    /// A version-5 marker of a `pqDevnet` datadir has no PQ rows: it takes the build's values (both
    /// at block 0), opens unchanged and is rewritten with both rows recorded.
    #[test]
    fn a_version_5_pq_devnet_marker_takes_the_pq_rows_of_the_build() {
        let d = dir("schedule-v5-pq");
        let mut json: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap_or_default();
        json["config"]["chainId"] = 5052.into();
        json["config"][xone_chainspec::PQ_DEVNET_KEY] = true.into();
        let (_, _, want) = identify(&json.to_string()).unwrap_or_else(|e| panic!("{e}"));
        let rows = want.schedule.clone().unwrap_or_default();
        let at0 = Rule {
            value: "0".into(),
            from: Some(0),
        };
        assert_eq!(rows.get("xone.pq_block"), Some(&at0));
        assert_eq!(rows.get("xone.pq_consensus_block"), Some(&at0));
        let mut v5 = rows.clone();
        v5.remove("xone.pq_block");
        v5.remove("xone.pq_consensus_block");
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        let old = Marker {
            schedule: Some(v5),
            schedule_version: 5,
            ..want.clone()
        };
        std::fs::write(
            d.join(MARKER),
            serde_json::to_string(&old).unwrap_or_default(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        init_marker(&d, want.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(marker(&d).unwrap_or_else(|e| panic!("{e}")), want);
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }

    /// A version-6 marker has no `xone.pq_tx_block` row: it takes the build's value, opens
    /// unchanged and is rewritten as version 7 with the row recorded.
    #[test]
    fn a_version_6_marker_takes_the_pq_tx_row_of_the_build() {
        let d = dir("schedule-v6-pq-tx");
        let mut json: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap_or_default();
        json["config"]["chainId"] = 5052.into();
        json["config"][xone_chainspec::PQ_DEVNET_KEY] = true.into();
        if cfg!(feature = "pq-devnet") {
            json["config"][xone_chainspec::PQ_TX_BLOCK_KEY] = 2801.into();
        }
        let (_, _, want) = identify(&json.to_string()).unwrap_or_else(|e| panic!("{e}"));
        let rows = want.schedule.clone().unwrap_or_default();
        let from = cfg!(feature = "pq-devnet").then_some(2801);
        assert_eq!(rows.get(PQ_TX_ROW).map(|r| r.from), Some(from));
        let mut v6 = rows.clone();
        v6.remove(PQ_TX_ROW);
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        let old = Marker {
            schedule: Some(v6),
            schedule_version: 6,
            ..want.clone()
        };
        std::fs::write(
            d.join(MARKER),
            serde_json::to_string(&old).unwrap_or_default(),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        init_marker(&d, want.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        let now = marker(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((now.schedule_version, &now), (SCHEDULE_VERSION, &want));
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }

    /// The backfill of `xone.pq_tx_block` into an older marker is refused when the row is at or
    /// below the head; above the head, without a head, never, or already recorded, it is taken.
    #[test]
    fn a_backfilled_pq_tx_row_at_or_below_the_head_is_refused() {
        let at = |n: u64| Rule {
            value: n.to_string(),
            from: Some(n),
        };
        let want: Schedule = [(PQ_TX_ROW.to_string(), at(2801))].into();
        let none = Schedule::new();
        let head = |h: Option<u64>| move || Ok(h);
        for h in [2801, 2802, 12_700] {
            let e = refuse_pq_tx_backfill(&none, 6, &want, head(Some(h)));
            assert!(
                matches!(&e, Err(DatadirError::ScheduleActive { head, .. }) if *head == h),
                "{e:?}"
            );
        }
        for h in [None, Some(0), Some(2800)] {
            assert!(
                refuse_pq_tx_backfill(&none, 6, &want, head(h)).is_ok(),
                "{h:?}"
            );
        }
        // a recorded row or a v7 marker goes through the ordinary schedule check instead
        assert!(refuse_pq_tx_backfill(&want, 6, &want, head(Some(9_999))).is_ok());
        assert!(refuse_pq_tx_backfill(&none, 7, &want, head(Some(9_999))).is_ok());
        let never: Schedule = [(
            PQ_TX_ROW.to_string(),
            Rule {
                value: "never".into(),
                from: None,
            },
        )]
        .into();
        assert!(refuse_pq_tx_backfill(&none, 6, &never, head(Some(9_999))).is_ok());
    }

    /// `pqBackupSwitchBlock` is a recorded row (`SCHEDULE_VERSION` 11): adding, moving or removing it
    /// is a schedule change. It applies from the gap block of its epoch, where that epoch's keys are
    /// read and kept, so it is refused from there on and an explicit update is needed before.
    #[test]
    fn a_changed_pq_backup_switch_row_is_a_schedule_change() {
        let base = Network::Devnet.spec();
        let (epoch, gap) = (base.xdpos.epoch, base.xdpos.gap);
        let (row, later) = (4 * epoch, 5 * epoch);
        let with = |b: ForkBlock| {
            let mut s = base.clone();
            s.pq_backup_switch_block = b;
            schedule_of(&s)
        };
        let never = with(ForkBlock::Never);
        let at = with(ForkBlock::At(row));
        assert_eq!(
            never.get(PQ_BACKUP_ROW),
            Some(&Rule {
                value: "never".into(),
                from: None
            })
        );
        assert_eq!(
            at.get(PQ_BACKUP_ROW),
            Some(&Rule {
                value: row.to_string(),
                from: Some(row - gap)
            })
        );
        let moved = with(ForkBlock::At(later));
        let others = |a: &Schedule, b: &Schedule| {
            a.iter()
                .filter(|(k, _)| *k != PQ_BACKUP_ROW)
                .eq(b.iter().filter(|(k, _)| *k != PQ_BACKUP_ROW))
        };
        assert!(others(&never, &at) && others(&at, &moved));
        // added, moved or removed: found below and above the head, active from the gap block
        for (have, want, what) in [
            (&never, &at, "added"),
            (&at, &moved, "moved"),
            (&at, &never, "removed"),
        ] {
            let (list, active) = schedule_changes(have, want, Some(row - gap - 1), None);
            assert!(
                !active && list.len() == 1 && list[0].starts_with(PQ_BACKUP_ROW),
                "{what} {list:?}"
            );
            assert!(
                !schedule_changes(have, want, None, None).1,
                "{what}: no head"
            );
            for h in [row - gap, row, row + 1] {
                let (list, active) = schedule_changes(have, want, Some(h), None);
                assert!(
                    active && list[0].ends_with("(active)"),
                    "{what} {h} {list:?}"
                );
            }
        }
        // a datadir does not take the change silently: ahead of the head it needs an update
        let d = dir("schedule-pq-backup");
        let json = Network::Net2040
            .genesis_json()
            .replace("\"chainId\": 2040", "\"chainId\": 777");
        let plain = identity(&json).unwrap_or_else(|e| panic!("{e}"));
        let mut scheduled = plain.clone();
        if let Some(s) = scheduled.schedule.as_mut() {
            s.insert(PQ_BACKUP_ROW.into(), at[PQ_BACKUP_ROW].clone());
        }
        init_marker(&d, plain.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            init_marker(&d, scheduled.clone(), false),
            Err(DatadirError::ScheduleChange { .. })
        ));
        init_marker(&d, scheduled.clone(), true).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(marker(&d).unwrap_or_else(|e| panic!("{e}")), scheduled);
        assert!(matches!(
            init_marker(&d, plain, false),
            Err(DatadirError::ScheduleChange { .. })
        ));
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }

    /// A version-10 marker has no `xone.pq_backup_switch_block` row: it takes the build's value, refused
    /// when that row applies at or below the head (`BACKFILL_CHECKED_ROWS`), as for the other PQ rows.
    #[test]
    fn a_backfilled_pq_backup_switch_row_at_or_below_the_head_is_refused() {
        let base = Network::Devnet.spec();
        let (epoch, gap) = (base.xdpos.epoch, base.xdpos.gap);
        let row = 4 * epoch;
        let schedule = |b: ForkBlock| {
            let mut s = base.clone();
            s.pq_backup_switch_block = b;
            schedule_of(&s)
        };
        let want = schedule(ForkBlock::At(row));
        let mut v10 = want.clone();
        v10.remove(PQ_BACKUP_ROW);
        let head = |h: Option<u64>| move || Ok(h);
        for h in [row - gap, row, row + 1_000] {
            let e = refuse_pq_tx_backfill(&v10, 10, &want, head(Some(h)));
            assert!(
                matches!(&e, Err(DatadirError::ScheduleActive { head, changes }) if *head == h && changes.contains(PQ_BACKUP_ROW)),
                "{e:?}"
            );
        }
        for h in [None, Some(0), Some(row - gap - 1)] {
            assert!(
                refuse_pq_tx_backfill(&v10, 10, &want, head(h)).is_ok(),
                "{h:?}"
            );
        }
        // a version-11 marker, a recorded row and a build without the row go the ordinary way
        assert!(refuse_pq_tx_backfill(&v10, 11, &want, head(Some(9_999))).is_ok());
        assert!(refuse_pq_tx_backfill(&want, 10, &want, head(Some(9_999))).is_ok());
        let off = schedule(ForkBlock::Never);
        assert!(refuse_pq_tx_backfill(&v10, 10, &off, head(Some(9_999))).is_ok());
        // the upgrade of such a marker takes the build's row
        assert_eq!(upgrade_schedule(&v10, 10, &want), want);
    }

    /// `pqFixedVerifyBlock` is a recorded row (`SCHEDULE_VERSION` 12): never when unset, its block when
    /// set; a version-11 marker has no such row and takes the build's value, refused when that block is
    /// at or below the head (`BACKFILL_CHECKED_ROWS`): the chain ran those blocks with the placeholder
    /// verify gas and without 0x0026 and 0x0101. A chain with no row is never refused.
    #[test]
    fn a_backfilled_pq_fixed_verify_row_at_or_below_the_head_is_refused() {
        let base = Network::Devnet.spec();
        let schedule = |b: ForkBlock| {
            let mut s = base.clone();
            s.pq_fixed_verify_block = b;
            schedule_of(&s)
        };
        let row = 4_000;
        let want = schedule(ForkBlock::At(row));
        assert_eq!(
            schedule(ForkBlock::Never).get(PQ_FIXED_VERIFY_ROW),
            Some(&Rule {
                value: "never".into(),
                from: None
            })
        );
        assert_eq!(
            want.get(PQ_FIXED_VERIFY_ROW).and_then(|r| r.from),
            Some(row)
        );
        let mut v11 = want.clone();
        v11.remove(PQ_FIXED_VERIFY_ROW);
        let head = |h: Option<u64>| move || Ok(h);
        for h in [row, row + 1, 9_999] {
            let e = refuse_pq_tx_backfill(&v11, 11, &want, head(Some(h)));
            assert!(
                matches!(&e, Err(DatadirError::ScheduleActive { head, changes }) if *head == h && changes.contains(PQ_FIXED_VERIFY_ROW)),
                "{e:?}"
            );
        }
        for h in [None, Some(0), Some(row - 1)] {
            assert!(
                refuse_pq_tx_backfill(&v11, 11, &want, head(h)).is_ok(),
                "{h:?}"
            );
        }
        // a version-12 marker, a recorded row and a build without the row go the ordinary way
        assert!(refuse_pq_tx_backfill(&v11, 12, &want, head(Some(9_999))).is_ok());
        assert!(refuse_pq_tx_backfill(&want, 11, &want, head(Some(9_999))).is_ok());
        let off = schedule(ForkBlock::Never);
        let mut v11_off = off.clone();
        v11_off.remove(PQ_FIXED_VERIFY_ROW);
        assert!(refuse_pq_tx_backfill(&v11_off, 11, &off, head(Some(9_999))).is_ok());
        // the upgrade of such a marker takes the build's row, and moving the row later is a schedule change
        assert_eq!(upgrade_schedule(&v11, 11, &want), want);
        assert_eq!(upgrade_schedule(&v11_off, 11, &off), off);
        assert_ne!(schedule(ForkBlock::At(row + 1)), want);
    }

    /// The policy row is checked the same way from version 8: a version-7 marker that lacks it takes
    /// a build value whose registration is above the head, and is refused at or below it.
    #[test]
    fn a_backfilled_pq_policy_row_at_or_below_the_head_is_refused() {
        let hash = Rule {
            value: format!("{:?}", alloy_primitives::B256::repeat_byte(7)),
            from: Some(1800),
        };
        let want: Schedule = [(PQ_POLICY_ROW.to_string(), hash)].into();
        let none = Schedule::new();
        let head = |h: Option<u64>| move || Ok(h);
        for h in [1800, 1801, 9_000] {
            let e = refuse_pq_tx_backfill(&none, 7, &want, head(Some(h)));
            assert!(
                matches!(&e, Err(DatadirError::ScheduleActive { head, changes }) if *head == h && changes.contains(PQ_POLICY_ROW)),
                "{e:?}"
            );
        }
        for h in [None, Some(1799)] {
            assert!(refuse_pq_tx_backfill(&none, 7, &want, head(h)).is_ok());
        }
        assert!(refuse_pq_tx_backfill(&none, 8, &want, head(Some(9_999))).is_ok());
        assert!(refuse_pq_tx_backfill(&want, 7, &want, head(Some(9_999))).is_ok());
    }

    /// A policy row is recorded by its hash from its registration height; a different policy on the
    /// same datadir is a schedule change, refused once the registration height is reached.
    #[test]
    fn a_changed_pq_policy_is_a_schedule_change() {
        let mut json: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap_or_default();
        json["config"]["chainId"] = 5053.into();
        let (spec, _, plain) = identify(&json.to_string()).unwrap_or_else(|e| panic!("{e}"));
        let rows = plain.schedule.clone().unwrap_or_default();
        assert_eq!(
            rows.get(PQ_POLICY_ROW).map(|r| (r.value.as_str(), r.from)),
            Some(("none", None))
        );
        if !cfg!(any(feature = "pq-devnet", feature = "pq-profiles-lab")) {
            return;
        }
        let e = spec.xdpos.epoch;
        let r = (spec.xdpos.v2.as_ref().map_or(0, |v| v.switch_block) / e + 1) * e;
        let row = |ids: &[u16]| {
            serde_json::json!({
                "version": 1,
                "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
                "accounts": { "schemes": ids, "mode": "hybrid" },
                "minCategory": 3,
                "activation": { "registration": r, "hybrid": r + 2 * e }
            })
        };
        json["config"][xone_chainspec::PQ_POLICY_KEY] = row(&[2]);
        let (spec2, _, a) = identify(&json.to_string()).unwrap_or_else(|e| panic!("{e}"));
        let hash = spec2.pq_policy().map(|p| format!("{:?}", p.policy_hash()));
        let ra = a.schedule.clone().unwrap_or_default();
        assert_eq!(
            ra.get(PQ_POLICY_ROW).map(|x| Some(x.value.clone())),
            Some(hash)
        );
        assert_eq!(ra.get(PQ_POLICY_ROW).and_then(|x| x.from), Some(r));
        json["config"][xone_chainspec::PQ_POLICY_KEY] = row(&[2, 3]);
        let (_, _, b) = identify(&json.to_string()).unwrap_or_else(|e| panic!("{e}"));
        let rb = b.schedule.clone().unwrap_or_default();
        let (changes, active) = schedule_changes(&ra, &rb, Some(r - 1), None);
        assert_eq!((changes.len(), active), (1, false), "{changes:?}");
        assert!(changes[0].starts_with(PQ_POLICY_ROW), "{changes:?}");
        let (_, active) = schedule_changes(&ra, &rb, Some(r), None);
        assert!(active);
    }

    /// The datadir records the policy from its registration height, and the rules apply its account
    /// list from the same height: with `pqTxBlock < head < registration` a changed list is not an
    /// active change, and the stored blocks are judged by the same rule under the old and the new
    /// list. From `registration` the change is active and the two lists judge differently.
    #[test]
    fn a_changed_pq_policy_between_pq_tx_block_and_registration_does_not_move_the_verdict_of_a_stored_block(
    ) {
        if !cfg!(any(feature = "pq-devnet", feature = "pq-profiles-lab")) {
            return;
        }
        let mut json: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap_or_default();
        json["config"]["chainId"] = 5053.into();
        let (spec, _, _) = identify(&json.to_string()).unwrap_or_else(|e| panic!("{e}"));
        let e = spec.xdpos.epoch;
        let r = (spec.xdpos.v2.as_ref().map_or(0, |v| v.switch_block) / e + 1) * e;
        let mut load = |ids: &[u16]| {
            json["config"][xone_chainspec::PQ_POLICY_KEY] = serde_json::json!({
                "version": 1,
                "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
                "accounts": { "schemes": ids, "mode": "hybrid" },
                "minCategory": 3,
                "activation": { "registration": r, "hybrid": r + 2 * e }
            });
            let (mut s, _, m) = identify(&json.to_string()).unwrap_or_else(|e| panic!("{e}"));
            // `pqTxBlock` is well below `registration`
            s.pq_tx_block = xone_chainspec::ForkBlock::At(5);
            (s, m.schedule.unwrap_or_default())
        };
        let (old_spec, old) = load(&[2]);
        let (new_spec, new) = load(&[2, 3]);
        assert_eq!(old.get(PQ_POLICY_ROW).and_then(|x| x.from), Some(r));
        let verdict = |s: &ChainSpec, h: u64, id: u16| {
            xone_evm::spec::rules(s, h)
                .unwrap_or_else(|e| panic!("{e}"))
                .pq_account_allowed(id)
        };
        for head in [6, r / 2, r - 1] {
            assert!(5 < head && head < r);
            let (changes, active) = schedule_changes(&old, &new, Some(head), None);
            assert_eq!(
                (changes.len(), active),
                (1, false),
                "head {head}: {changes:?}"
            );
            for h in 6..=head {
                assert!(verdict(&old_spec, h, 3), "old list, block {h}");
                assert!(verdict(&new_spec, h, 3), "new list, block {h}");
            }
        }
        for head in [r, r + 1] {
            let (_, active) = schedule_changes(&old, &new, Some(head), None);
            assert!(active, "head {head}");
            assert!(!verdict(&old_spec, head, 3) && verdict(&new_spec, head, 3));
        }
    }

    /// The readiness gate decides which masternodes a switch header lists, so it is a schedule row
    /// from its block. Adding, removing, moving or editing it is a schedule change, refused once
    /// its block is at or below the head. A marker older than version 10 has no row: it takes the
    /// build's row when its block is above the head and is refused at or below it.
    #[test]
    fn a_changed_pq_readiness_rule_is_a_schedule_change() {
        let mut spec = Network::Net2040.spec();
        let none = schedule_of(&spec);
        assert_eq!(
            none.get(PQ_READINESS_ROW)
                .map(|r| (r.value.as_str(), r.from)),
            Some(("none", None))
        );
        let rule = PqReadiness {
            block: 3600,
            min_registered: None,
            floor: 4,
            last_start_block: None,
        };
        spec.pq_readiness = Some(rule);
        let gated = schedule_of(&spec);
        assert_eq!(
            gated
                .get(PQ_READINESS_ROW)
                .map(|r| (r.value.as_str(), r.from)),
            Some((
                "block=3600,minRegistered=none,floor=4,lastStartBlock=none",
                Some(3600)
            ))
        );
        for edited in [
            PqReadiness {
                block: 4500,
                ..rule
            },
            PqReadiness {
                min_registered: Some(5),
                ..rule
            },
            PqReadiness { floor: 5, ..rule },
            PqReadiness {
                last_start_block: Some(5400),
                ..rule
            },
        ] {
            spec.pq_readiness = Some(edited);
            let want = schedule_of(&spec);
            let (changes, active) = schedule_changes(&gated, &want, Some(3599), None);
            assert_eq!(
                (changes.len(), active),
                (1, false),
                "{edited:?} {changes:?}"
            );
            assert!(changes[0].starts_with(PQ_READINESS_ROW), "{changes:?}");
            assert!(
                schedule_changes(&gated, &want, Some(3600), None).1,
                "{edited:?}"
            );
        }
        let (changes, active) = schedule_changes(&none, &gated, Some(3599), None);
        assert_eq!((changes.len(), active), (1, false), "{changes:?}");
        assert!(schedule_changes(&none, &gated, Some(3600), None).1, "added");
        assert!(
            schedule_changes(&gated, &none, Some(3600), None).1,
            "removed"
        );
        let mut v9 = gated.clone();
        v9.remove(PQ_READINESS_ROW);
        let head = |h: Option<u64>| move || Ok(h);
        for h in [3600, 3601, 9_000] {
            let e = refuse_pq_tx_backfill(&v9, 9, &gated, head(Some(h)));
            assert!(
                matches!(&e, Err(DatadirError::ScheduleActive { head, changes }) if *head == h && changes.contains(PQ_READINESS_ROW)),
                "{e:?}"
            );
        }
        for h in [None, Some(0), Some(3599)] {
            assert!(
                refuse_pq_tx_backfill(&v9, 9, &gated, head(h)).is_ok(),
                "{h:?}"
            );
        }
        assert!(refuse_pq_tx_backfill(&v9, 10, &gated, head(Some(9_000))).is_ok());
        assert!(
            refuse_pq_tx_backfill(&v9, 9, &none, head(Some(9_000))).is_ok(),
            "no row in the build"
        );
        assert_eq!(upgrade_schedule(&v9, 9, &gated), gated);
    }

    /// a version-0 marker of an unchanged private chain is accepted and rewritten in the
    /// current encoding; a changed round configuration at a rule in force is still refused.
    #[test]
    fn an_old_schedule_encoding_is_converted_and_a_real_change_still_refused() {
        let d = dir("schedule-v0");
        let json = Network::Net2040
            .genesis_json()
            .replace("\"chainId\": 2040", "\"chainId\": 777");
        let (spec, _, want) = identify(&json).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(want.schedule_version, SCHEDULE_VERSION);
        let rows = want.schedule.clone().unwrap_or_default();
        let (round, cfg) = spec
            .xdpos
            .v2
            .as_ref()
            .and_then(|v| v.configs.iter().next())
            .unwrap_or_else(|| panic!("net2040 has v2 configs"));
        let key = format!("xdpos.v2.config.{round}");
        assert_eq!(rows[&key].value, v2_config_text(cfg));
        let old = Marker {
            schedule: Some(version0(&spec, &rows)),
            schedule_version: 0,
            ..want.clone()
        };
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        let write = |m: &Marker| {
            std::fs::write(d.join(MARKER), serde_json::to_string(m).unwrap_or_default())
                .unwrap_or_else(|e| panic!("{e}"))
        };
        // the field was absent before this change: it reads as version 0
        let mut text = serde_json::to_value(&old).unwrap_or_default();
        if let Some(o) = text.as_object_mut() {
            o.remove("schedule_version");
        }
        std::fs::write(d.join(MARKER), text.to_string()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(marker(&d).unwrap_or_else(|e| panic!("{e}")), old);
        // accepted without --chainspec.update and rewritten in the current encoding
        init_marker(&d, want.clone(), false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(marker(&d).unwrap_or_else(|e| panic!("{e}")), want);
        // the same marker again: nothing to rewrite
        assert!(matches!(settle(&d, &want, false), Ok(None)));
        // a version-0 marker whose round configuration really differs: a change, active once the
        // chain is past the switch block
        let mut changed = cfg.clone();
        changed.mine_period = changed.mine_period.saturating_add(1);
        let mut stored = version0(&spec, &rows);
        if let Some(r) = stored.get_mut(&key) {
            r.value = format!("{changed:?}");
        }
        let up = upgrade_schedule(&stored, 0, &rows);
        let switch = rows[&key].from;
        let (list, active) = schedule_changes(&up, &rows, switch, None);
        assert!(
            active && list.len() == 1 && list[0].starts_with(&key),
            "{list:?}"
        );
        assert!(!schedule_changes(&up, &rows, None, None).1);
        write(&Marker {
            schedule: Some(stored),
            schedule_version: 0,
            ..want.clone()
        });
        assert!(matches!(
            settle(&d, &want, false),
            Err(DatadirError::ScheduleChange { .. })
        ));
        // a current-version marker is not converted: its rows are compared as stored
        assert_eq!(
            upgrade_schedule(&version0(&spec, &rows), SCHEDULE_VERSION, &rows).len(),
            rows.len().saturating_sub(1)
        );
        std::fs::remove_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    }
}
