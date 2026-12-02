//! The datadir chain marker. `init` and the first start write it; every later start
//! must match it, so a datadir made for chain X cannot be opened as chain Y.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xone_chainspec::{ChainSpec, ExpTimeoutConfig, ForkBlock, Genesis, Network, V2Config};

use crate::Config;

pub const MARKER: &str = "xone-chain.json";

/// The encoding of the stored [`Schedule`]. 0: a marker written before the version was
/// recorded, whose v2 round configurations are Rust `Debug` text. 1: each round configuration is
/// an explicit `name=value` list ([`v2_config_text`]). 2: a chain under Ethereum rules records
/// `rules.ethereum`; an older marker takes it from the build. A marker with an older version
/// is converted on read and rewritten. 3: `fork.tip_increase_masternodes` and
/// `xdpos.maxMasternodesV2` carry the network constants; an older marker that holds
/// the unset placeholders (`never`, `0`) takes the build's values.
pub const SCHEDULE_VERSION: u32 = 3;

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

/// The rules whose value differs between `have` and `want` (absent on one side included), as
/// `(name, have, want)`, and whether one of them already applies at `head`.
///
/// A v2 round configuration (`xdpos.v2.config.{round}`) is keyed by a round: with the round of the
/// head block known (`head_round`) it applies once that round is reached, so a configuration for a
/// future round can be announced. Without it the row counts from the switch block.
fn schedule_changes(
    have: &Schedule,
    want: &Schedule,
    head: Option<u64>,
    head_round: Option<u64>,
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
        let (a, b) = (have.get(k).unwrap_or(&none), want.get(k).unwrap_or(&none));
        if a.value == b.value {
            continue;
        }
        let from = [a.from, b.from].into_iter().flatten().min();
        let round = k
            .strip_prefix("xdpos.v2.config.")
            .and_then(|r| r.parse::<u64>().ok());
        let live = match (round, head_round) {
            (Some(r), Some(hr)) => from.is_some() && hr >= r,
            _ => matches!((from, head), (Some(f), Some(h)) if f <= h),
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

/// Write the marker for `genesis_json`, or check an existing one against it.
pub fn init(datadir: &Path, genesis_json: &str) -> Result<Marker, DatadirError> {
    let want = identity(genesis_json)?;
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
    let dir = datadir.join("xone");
    let path = dir.join("chain.mdbx");
    if !path.exists() {
        return None;
    }
    let segs = xone_db::segments::Segs::new(
        xone_db::segments::OsDir::open(&dir).ok()?,
        xone_db::segments::BLOCKS_PER_FILE,
    );
    let h = xone_sync::mdbx::stored_head_header(&path, &segs).ok()??;
    h.extra_fields_v2().ok().map(|x| x.round)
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
    let (changes, active) = schedule_changes(old, new, head, head_round);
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
    Ok(Some(want.clone()))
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
/// else XDC mainnet), reject a `--networkid` that disagrees, then [`init`].
pub fn prepare(cfg: &Config) -> Result<Marker, DatadirError> {
    prepare_chain(cfg).map(|(m, _, _)| m)
}

/// [`prepare`], and the chain spec and genesis the node runs. With `--chainspec` the spec is the fork table
/// of a private chain; chain ids 50 and 51 are public and have only their built-in spec.
pub fn prepare_chain(cfg: &Config) -> Result<(Marker, ChainSpec, Genesis), DatadirError> {
    let (marker, spec, genesis) = resolve_chain(cfg)?;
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

/// The genesis, chain spec and marker the configuration selects, without touching the datadir.
fn resolve_chain(cfg: &Config) -> Result<(Marker, ChainSpec, Genesis), DatadirError> {
    if let Some(eth) = cfg.ethereum_chain {
        let spec = eth
            .spec()
            .map_err(|e| DatadirError::GenesisJson(e.to_string()))?;
        let genesis = eth
            .genesis()
            .map_err(|e| DatadirError::GenesisJson(e.to_string()))?;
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
        Some(p) => std::fs::read_to_string(p).map_err(io(p))?,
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
            prepare(&cfg),
            Err(DatadirError::ChainMismatch { .. })
        ));
        cfg.profile = Some(crate::config::Profile::Apothem);
        cfg.network_id = Some(50);
        assert!(matches!(prepare(&cfg), Err(DatadirError::NetworkId { .. })));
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
        prepare(&cfg).unwrap_or_else(|e| panic!("{e}"));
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
