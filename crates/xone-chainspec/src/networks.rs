//! The four built-in XDC networks, loaded from `generated/forks.json`.

use std::{collections::BTreeMap, str::FromStr};

use alloy_primitives::{address, Address, B256};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::{
    ChainSpec, Effective, Error, ExpTimeoutConfig, ForkBlock, Genesis, V2Config, XdposConfig, V2,
};

/// Written by `conformance/exporter` from the pinned geth-XDC. Never edit it.
pub const FORKS_JSON: &str = include_str!("../generated/forks.json");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Mainnet,
    Apothem,
    Devnet,
    Devnet551,
    Net2040,
}

impl Network {
    pub const ALL: [Network; 5] = [
        Self::Mainnet,
        Self::Apothem,
        Self::Devnet,
        Self::Devnet551,
        Self::Net2040,
    ];
    pub const NAMES: [&'static str; 5] = ["mainnet", "apothem", "devnet", "devnet551", "net2040"];

    pub fn name(self) -> &'static str {
        #[allow(clippy::as_conversions)] // fieldless enum, discriminant indexes NAMES (same order)
        let i = self as usize;
        Self::NAMES[i]
    }

    /// The built-in spec, or the typed error of a damaged generated table.
    pub fn try_spec(self) -> Result<ChainSpec, Error> {
        load(self, FORKS_JSON)
    }

    /// The built-in spec. `generated/forks.json` is part of the build and a
    /// test loads every network from it, so this cannot fail in a shipped binary.
    #[allow(clippy::expect_used)] // forks.json is embedded and every network is loaded by a test
    pub fn spec(self) -> ChainSpec {
        self.try_spec()
            .expect("generated/forks.json is checked by the test suite")
    }

    /// Accounts outside the genesis alloc whose balance is above 2^256. snap/1 gives only their
    /// hashed key, and the executor needs their address; a snap sync checks each entry by its hash.
    /// Apothem: `0xb6c1…5233`, 258 bits at block 85,837,077 (key `0xfc192f40…b30e`).
    pub fn known_wide_accounts(self) -> &'static [Address] {
        const APOTHEM: [Address; 1] = [address!("b6c1f9da410d0739efbe934b4c30dfbee2755233")];
        match self {
            Self::Apothem => &APOTHEM,
            _ => &[],
        }
    }

    /// The byte-exact genesis file from the geth-XDC pin.
    pub fn genesis_json(self) -> &'static str {
        match self {
            Self::Mainnet => include_str!("../genesis/mainnet.json"),
            Self::Apothem => include_str!("../genesis/apothem.json"),
            Self::Devnet => include_str!("../genesis/devnet.json"),
            Self::Devnet551 => include_str!("../genesis/devnet551.json"),
            Self::Net2040 => include_str!("../genesis/net2040.json"),
        }
    }

    pub fn genesis(self) -> Result<Genesis, Error> {
        Genesis::from_json(self.genesis_json())
    }
}

impl FromStr for Network {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|n| n.name() == s)
            .ok_or_else(|| Error::UnknownNetwork(s.to_owned()))
    }
}

/// Chain 50.
pub fn mainnet() -> ChainSpec {
    Network::Mainnet.spec()
}

/// Chain 51.
pub fn apothem() -> ChainSpec {
    Network::Apothem.spec()
}

/// Chain 5551.
pub fn devnet() -> ChainSpec {
    Network::Devnet.spec()
}

/// Chain 551.
pub fn devnet551() -> ChainSpec {
    Network::Devnet551.spec()
}

/// Chain 2040, the end-to-end devnet: every fork live within its first 21,600 blocks.
pub fn net2040() -> ChainSpec {
    Network::Net2040.spec()
}

// Shapes of generated/forks.json. Unknown keys are an error so that a field
// added to the exporter cannot be ignored here.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[allow(dead_code)] // checked against genesis/PIN by a test
    pin: String,
    networks: BTreeMap<String, RawNetwork>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawNetwork {
    chain_id: String,
    blocks: BTreeMap<String, Option<String>>,
    effective: BTreeMap<String, Option<String>>,
    xdpos: RawXdpos,
    genesis: RawGenesis,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawGenesis {
    hash: B256,
    state_root: B256,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawXdpos {
    period: u64,
    epoch: u64,
    reward: u64,
    reward_checkpoint: u64,
    gap: u64,
    foudation_wallet_addr: Address,
    max_masternodes_v2: u64,
    v2: RawV2,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawV2 {
    switch_block: String,
    switch_epoch: u64,
    all_configs: BTreeMap<u64, RawV2Config>,
    /// geth `V2.BALSealBlock` (`balSealBlock`, a big integer, omitted when unset).
    #[serde(default)]
    bal_seal_block: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawV2Config {
    // geth leaves it unset on several entries; the map key is authoritative.
    #[allow(dead_code)]
    switch_round: u64,
    mine_period: u64,
    timeout_sync_threshold: u64,
    timeout_period: u64,
    #[serde(rename = "certificateThreshold")]
    cert_threshold: f64,
    max_masternodes: u64,
    max_protector_nodes: u64,
    max_observer_nodes: u64,
    masternode_reward: f64,
    protector_reward: f64,
    observer_reward: f64,
    minimum_miner_block_per_epoch: u64,
    limit_penalty_epoch: u64,
    minimum_signing_tx: u64,
    exp_timeout_config: RawExpTimeout,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawExpTimeout {
    base: f64,
    max_exponent: u8,
}

/// Build the spec of `net` from the text of a generated fork table. A row the
/// table lacks, a value that is not a decimal block number, or a fork this
/// crate does not model is an error; nothing defaults.
pub fn load(net: Network, json: &str) -> Result<ChainSpec, Error> {
    load_named(net.name(), json)
}

/// [`load`] for a table row whose network is not built in (a devnet exported
/// with `conformance/exporter blocks -forks-out`).
pub fn load_named(name: &'static str, json: &str) -> Result<ChainSpec, Error> {
    let mut file: RawFile = serde_json::from_str(json)?;
    let raw = file
        .networks
        .remove(name)
        .ok_or(Error::MissingNetwork(name))?;
    spec_of(raw)
}

/// The one network of a fork table of a private chain (`--chainspec`): the same table format as the built-in
/// networks, with exactly one entry. The caller decides which chain ids it accepts.
pub fn load_custom(json: &str) -> Result<ChainSpec, Error> {
    if crate::is_nethermind_subnet(json) {
        return crate::load_nethermind_subnet(json).map(|(spec, _)| spec);
    }
    let file: RawFile = serde_json::from_str(json)?;
    let mut rows = file.networks.into_values();
    match (rows.next(), rows.next()) {
        (Some(raw), None) => {
            let spec = spec_of(raw)?;
            spec.xdpos.validate()?;
            Ok(spec)
        }
        _ => Err(Error::MissingNetwork("exactly one network")),
    }
}

fn spec_of(raw: RawNetwork) -> Result<ChainSpec, Error> {
    let x = raw.xdpos;
    let switch_block =
        x.v2.switch_block
            .parse()
            .map_err(|_| Error::invalid("v2.switchBlock", &x.v2.switch_block))?;
    let configs =
        x.v2.all_configs
            .into_iter()
            .map(|(round, c)| {
                let cfg = V2Config {
                    mine_period: c.mine_period,
                    timeout_sync_threshold: c.timeout_sync_threshold,
                    timeout_period: c.timeout_period,
                    cert_threshold: c.cert_threshold,
                    max_masternodes: c.max_masternodes,
                    max_protector_nodes: c.max_protector_nodes,
                    max_observer_nodes: c.max_observer_nodes,
                    masternode_reward: c.masternode_reward,
                    protector_reward: c.protector_reward,
                    observer_reward: c.observer_reward,
                    minimum_miner_block_per_epoch: c.minimum_miner_block_per_epoch,
                    limit_penalty_epoch: c.limit_penalty_epoch,
                    minimum_signing_tx: c.minimum_signing_tx,
                    exp_timeout: ExpTimeoutConfig {
                        base: c.exp_timeout_config.base,
                        max_exponent: c.exp_timeout_config.max_exponent,
                    },
                };
                (round, cfg)
            })
            .collect();
    let xdpos = XdposConfig {
        period: x.period,
        epoch: x.epoch,
        reward: x.reward,
        reward_checkpoint: x.reward_checkpoint,
        gap: x.gap,
        foundation_wallet: x.foudation_wallet_addr,
        max_masternodes_v2: x.max_masternodes_v2,
        v2: Some(V2 {
            switch_block,
            switch_epoch: x.v2.switch_epoch,
            configs,
            bal_seal_block: x.v2.bal_seal_block,
        }),
        subnet: false,
        network_name: String::new(),
    };
    let chain_id = raw
        .chain_id
        .parse()
        .map_err(|_| Error::invalid("chainId", &raw.chain_id))?;
    let spec = ChainSpec::from_table(
        chain_id,
        &raw.blocks,
        Effective::from_table(&raw.effective)?,
        xdpos,
        (raw.genesis.hash, raw.genesis.state_root),
    )?;
    Ok(apply_network_constants(spec))
}

/// Gap G2: geth `SetNetworkConstants` (`consensus/XDPoS/network_constants.go`) values that the
/// generated fork table does not carry (`IsTIPIncreaseMasternodes` is unset there). Applied by
/// chain id, as geth does. Without this, mainnet rejects checkpoint 5,001,300.
///
/// an XDPoS chain id that is not built in gets geth-XDC's custom-chain backfill
/// (`core/genesis.go` `hydrateLegacyCompatibleCustomChainConfig`, source `params.LocalnetChainConfig`):
/// a missing `tipIncreaseMasternodesBlock` is 0 and a missing `maxMasternodesV2` is 108. xOneGo's
/// `DefaultPrivateConfig` has the same cap (`MaxMasternodes: 108`). Before, the cap stayed 0, so the body
/// check refused every signing transaction, and the V1 cap stayed 18. The built-in devnets and net2040
/// keep their tables as they are.
fn apply_network_constants(mut spec: ChainSpec) -> ChainSpec {
    let (tip, max_v2) = match spec.chain_id {
        50 => (5_000_000, 108), // mainnetConstants
        51 => (5_000_000, 15),  // apothemConstants
        _ if spec.ethereum_rules || BUILT_IN_DEVNETS.contains(&spec.chain_id) => return spec,
        _ => (0, CUSTOM_MAX_MASTERNODES_V2),
    };
    if spec.tip_increase_masternodes == ForkBlock::Never {
        spec.tip_increase_masternodes = ForkBlock::At(tip);
    }
    // The reference geth-XDC release (v1.17.10-xdc.27, `02826090`, F-2026-20641) reads the
    // TRC21 fee owner for each transaction from TIPUpgradePenalty on (Apothem 83,600,000; canonical
    // XDPoSChain v2.8.0 onward) and once per block before it. Mainnet has no TIPUpgradePenalty, so the
    // row stays never there. `wideBalanceFixBlock` stays never: that release still moves only the low
    // 256 bits on SELFDESTRUCT of a wide contract.
    if spec.chain_id == 51 && spec.coinbase_owner_per_tx == ForkBlock::Never {
        spec.coinbase_owner_per_tx = APOTHEM_COINBASE_OWNER_PER_TX;
    }
    if spec.xdpos.max_masternodes_v2 == 0 {
        spec.xdpos.max_masternodes_v2 = max_v2;
    }
    spec
}

/// Apothem `coinbaseOwnerPerTxBlock`: its TIPUpgradePenalty block, where the reference geth-XDC starts
/// to read the fee owner per transaction.
pub const APOTHEM_COINBASE_OWNER_PER_TX: ForkBlock = ForkBlock::At(83_600_000);

/// The built-in devnets and net2040, whose tables are used as they are by [`apply_network_constants`].
const BUILT_IN_DEVNETS: [u64; 3] = [551, 2040, 5551];
/// geth-XDC `LocalnetChainConfig.XDPoS.MaxMasternodesV2`, the backfill of a custom XDPoS chain.
const CUSTOM_MAX_MASTERNODES_V2: u64 = 108;

/// Geth rows a custom genesis must state: the ones `Effective` copies and the EVM ladder.
/// For these geth falls back to a per-chain-id global when the row is absent, which xOne has
/// no table for, so absence is an error. Every other row absent is geth `nil`: never active.
const REQUIRED: [&str; 19] = [
    "homesteadBlock",
    "eip150Block",
    "eip155Block",
    "eip158Block",
    "byzantiumBlock",
    "constantinopleBlock",
    "istanbulBlock",
    "berlinBlock",
    "londonBlock",
    "tip2019Block",
    "tipSigningBlock",
    "tipRandomizeBlock",
    "tipNoHalvingMNRewardBlock",
    "tipXDCXBlock",
    "tipXDCXCancellationFeeBlock",
    "tipTRC21FeeBlock",
    "gas50xBlock",
    "tipXDCXMinerDisableBlock",
    "tipXDCXReceiverDisableBlock",
];

/// geth reads `tipUpgradeRewardBlock` as the old name of `tipFixedRewardBlock`
/// (`params/config.go:2337-2380`).
const LEGACY_FIXED_REWARD: &str = "tipUpgradeRewardBlock";

/// The `XDPoS` keys of a genesis `config`, by level, as geth-XDC names them.
const XDPOS_KEYS: &[&str] = &[
    "period",
    "epoch",
    "reward",
    "rewardCheckpoint",
    "gap",
    "foudationWalletAddr",
    "maxMasternodesV2",
    "SkipV1Validation",
    "v2",
    "networkName",
    "denom",
];
const V2_KEYS: &[&str] = &[
    "switchBlock",
    "switchEpoch",
    "allConfigs",
    "config",
    "balSealBlock",
];
const V2_CONFIG_KEYS: &[&str] = &[
    "switchRound",
    "minePeriod",
    "timeoutSyncThreshold",
    "timeoutPeriod",
    "certificateThreshold",
    "maxMasternodes",
    "maxProtectorNodes",
    "maxObserverNodes",
    "masternodeReward",
    "protectorReward",
    "observerReward",
    "minimumMinerBlockPerEpoch",
    "limitPenaltyEpoch",
    "minimumSigningTx",
    "expTimeoutConfig",
];
const EXP_TIMEOUT_KEYS: &[&str] = &["base", "maxExponent"];

/// Official XDC-Subnet V2Config JSON (puppeth / params.V2Config) lists only the timeout,
/// period and certificate fields. Fill the mainnet-only fields so `RawV2Config` can load
/// the file without changing those values on a non-subnet genesis.
fn fill_official_subnet_v2_defaults(v2: &mut serde_json::Map<String, Value>) {
    let Some(all) = v2.get_mut("allConfigs").and_then(Value::as_object_mut) else {
        return;
    };
    for cfg in all.values_mut().filter_map(Value::as_object_mut) {
        cfg.entry("maxMasternodes").or_insert(json!(108));
        cfg.entry("maxProtectorNodes").or_insert(json!(0));
        cfg.entry("maxObserverNodes").or_insert(json!(0));
        cfg.entry("masternodeReward").or_insert(json!(0.0));
        cfg.entry("protectorReward").or_insert(json!(0.0));
        cfg.entry("observerReward").or_insert(json!(0.0));
        cfg.entry("minimumMinerBlockPerEpoch").or_insert(json!(0));
        cfg.entry("limitPenaltyEpoch").or_insert(json!(0));
        cfg.entry("minimumSigningTx").or_insert(json!(0));
        cfg.entry("expTimeoutConfig")
            .or_insert(json!({"base": 0.0, "maxExponent": 0}));
    }
}

const TRC21_ISSUER_KEY: &str = "trc21IssuerSMC";

/// rename the keys of a genesis `config` (fork rows, `chainId`, the Ethereum markers and every
/// level of `XDPoS`) that differ from geth's names only in case, as Go's decoder matches them.
fn fold_config_keys(cfg: &mut serde_json::Map<String, Value>) -> Result<(), Error> {
    use crate::genesis::fold_keys;
    let top: Vec<&str> = ChainSpec::FORK_KEYS
        .iter()
        .copied()
        .chain(REQUIRED.iter().copied())
        .chain([
            LEGACY_FIXED_REWARD,
            "chainId",
            "XDPoS",
            "mergeNetsplitBlock",
            "terminalTotalDifficulty",
            "terminalTotalDifficultyPassed",
            "shanghaiTime",
            "cancunTime",
            "pragueTime",
            "clique",
            RULES_KEY,
            TRC21_ISSUER_KEY,
            crate::WIDE_BALANCE_FIX_KEY,
            crate::COINBASE_OWNER_PER_TX_KEY,
            "xdcxListingSMC",
            "relayerRegistrationSMC",
            "lendingRegistrationSMC",
        ])
        .collect();
    fold_keys(cfg, &top)?;
    let Some(x) = cfg.get_mut("XDPoS").and_then(Value::as_object_mut) else {
        return Ok(());
    };
    fold_keys(x, XDPOS_KEYS)?;
    let Some(v2) = x.get_mut("v2").and_then(Value::as_object_mut) else {
        return Ok(());
    };
    fold_keys(v2, V2_KEYS)?;
    let mut levels: Vec<&mut serde_json::Map<String, Value>> = Vec::new();
    if let Some(c) = v2.get_mut("allConfigs").and_then(Value::as_object_mut) {
        levels.extend(c.values_mut().filter_map(Value::as_object_mut));
    }
    for c in levels {
        fold_keys(c, V2_CONFIG_KEYS)?;
        if let Some(e) = c.get_mut("expTimeoutConfig").and_then(Value::as_object_mut) {
            fold_keys(e, EXP_TIMEOUT_KEYS)?;
        }
    }
    Ok(())
}

/// the `config` key that names the rule set of a custom genesis explicitly, `"xdc"` or
/// `"ethereum"`. When it is absent the shape of the file decides, as before (see [`ethereum_marker`]).
pub const RULES_KEY: &str = "xoneRules";

/// The rule set of a custom genesis: `Some(reason)` for Ethereum rules, `None` for XDC rules. An
/// explicit [`RULES_KEY`] wins over the shape of the file; any other value is a typed error.
fn rules_of(
    extra_len: usize,
    config: &serde_json::Map<String, Value>,
) -> Result<Option<String>, Error> {
    match config.get(RULES_KEY) {
        None => Ok(ethereum_marker(extra_len, config)),
        Some(v) => match v.as_str().map(str::to_ascii_lowercase).as_deref() {
            Some("ethereum") => Ok(Some(format!("config sets `{RULES_KEY}: ethereum`"))),
            Some("xdc") => Ok(None),
            _ => Err(Error::InvalidValue {
                field: RULES_KEY,
                value: format!("{v} (expected \"xdc\" or \"ethereum\")"),
            }),
        },
    }
}

/// Why a custom genesis runs under Ethereum rules, or `None` for XDC rules: a short
/// `extraData` (not XDPoS vanity + seal) or one Ethereum marker key in `config`.
fn ethereum_marker(extra_len: usize, config: &serde_json::Map<String, Value>) -> Option<String> {
    if extra_len < 32 + 65 {
        return Some(format!(
            "extraData is {extra_len} bytes (XDPoS needs at least 97)"
        ));
    }
    [
        "mergeNetsplitBlock",
        "terminalTotalDifficulty",
        "terminalTotalDifficultyPassed",
        "shanghaiTime",
        "cancunTime",
        "pragueTime",
        "clique",
    ]
    .into_iter()
    .find(|k| config.contains_key(*k))
    .map(|k| format!("config sets `{k}`"))
}

impl ChainSpec {
    /// why [`Self::from_genesis_json`] gives `json` Ethereum rules although it has an `XDPoS`
    /// section, so the node can say so at start. `None` for XDC rules, a file without `XDPoS`, or a
    /// file that does not parse.
    pub fn xdpos_genesis_ethereum_reason(json: &str) -> Option<String> {
        let mut file: Value = serde_json::from_str(json).ok()?;
        let top = file.as_object_mut()?;
        crate::genesis::fold_keys(top, crate::genesis::GENESIS_KEYS).ok()?;
        let cfg = top.get_mut("config")?.as_object_mut()?;
        fold_config_keys(cfg).ok()?;
        if !cfg.contains_key("XDPoS") {
            return None;
        }
        let cfg = cfg.clone();
        rules_of(Genesis::from_json(json).ok()?.extra_data.len(), &cfg)
            .ok()
            .flatten()
    }

    /// The spec of a custom genesis file: its `config` block (fork rows, XDPoS and V2 parameters)
    /// and the genesis hash and state root computed from the file. A required row that is absent
    /// is [`Error::MissingFork`]; a row this crate does not model is [`Error::UnmodelledFork`].
    /// The result is the same value the built-in loader gives for the same data.
    pub fn from_genesis_json(json: &str) -> Result<Self, Error> {
        let mut file: Value = serde_json::from_str(json)?;
        // geth matches keys without regard to case
        if let Some(top) = file.as_object_mut() {
            crate::genesis::fold_keys(top, crate::genesis::GENESIS_KEYS)?;
            if let Some(cfg) = top.get_mut("config").and_then(Value::as_object_mut) {
                fold_config_keys(cfg)?;
            }
        }
        let file = file;
        let config = file
            .get("config")
            .and_then(Value::as_object)
            .ok_or(Error::MissingConfig("config"))?;
        let genesis = Genesis::from_json(json)?;
        // A short extraData is a public Ethereum genesis (Hive), not XDPoS vanity+seal.
        // Engine API tests also use Clique-length extraData (32+20+65) with
        // mergeNetsplitBlock / TTD / timestamp forks. Official XDC
        // genesis files do not set those keys, so XDC rules stay unchanged.
        // an explicit `xoneRules` key decides; without it the shape decides as below.
        let ethereum = rules_of(genesis.extra_data.len(), config)?.is_some();
        // A private Ethereum genesis (local post-Merge devnet, some Hive fixtures)
        // has TTD / time-fork keys and no XDPoS table. Load it the same way as
        // `--chain`. Official XDC files and Hive fixtures that include XDPoS keep
        // the XDC table path below.
        if ethereum && !config.contains_key("XDPoS") {
            return Self::from_ethereum_genesis_json(json);
        }
        // Public Ethereum *Block keys (daoFork, arrowGlacier, ...) are ForkID-only;
        // they are not XDPoS table rows. Skip them so Hive testers that declare
        // them still load. Only an Ethereum genesis may skip them; on an
        // XDC genesis they stay typed errors.
        let modelled: std::collections::HashSet<&str> = ChainSpec::FORK_KEYS
            .iter()
            .copied()
            .chain(REQUIRED.iter().copied())
            .chain([LEGACY_FIXED_REWARD])
            .collect();
        let mut blocks: BTreeMap<String, Value> = BTreeMap::new();
        let xone_rows = [
            crate::WIDE_BALANCE_FIX_KEY,
            crate::COINBASE_OWNER_PER_TX_KEY,
        ];
        for (key, v) in config
            .iter()
            .filter(|(k, _)| k.ends_with("Block") && !xone_rows.contains(&k.as_str()))
        {
            // Ethereum rows (`daoForkBlock`, ...) are not XDC rows. Only an Ethereum
            // genesis may skip them; on an XDC genesis they stay typed errors.
            if !modelled.contains(key.as_str()) {
                if ethereum {
                    continue;
                }
                return Err(Error::UnmodelledFork(key.clone()));
            }
            if !(v.is_null() || v.is_u64()) {
                return Err(Error::InvalidValue {
                    field: "config block",
                    value: format!("{key}: {v}"),
                });
            }
            let key = if key == LEGACY_FIXED_REWARD {
                "tipFixedRewardBlock"
            } else {
                key
            };
            // the table holds decimal strings
            let row = v
                .as_u64()
                .map_or(Value::Null, |n| Value::String(n.to_string()));
            if blocks
                .insert(key.to_owned(), row.clone())
                .is_some_and(|old| old != row)
            {
                return Err(Error::InvalidValue {
                    field: "config block",
                    value: format!("{key} and {LEGACY_FIXED_REWARD} disagree"),
                });
            }
        }
        for key in REQUIRED {
            if blocks.get(key).is_none_or(Value::is_null) {
                // Official puppeth subnet genesis only lists the early EVM ladder
                // (Homestead..Byzantium). Missing XDC TIP and later EVM rows stay
                // never-active, as geth does with a nil pointer.
                let network_name = config
                    .get("XDPoS")
                    .and_then(Value::as_object)
                    .and_then(|x| x.get("networkName"))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                if !network_name.is_empty() {
                    blocks.entry((*key).to_owned()).or_insert(Value::Null);
                    continue;
                }
                return Err(Error::MissingFork(key));
            }
        }
        for key in ChainSpec::FORK_KEYS {
            blocks.entry((*key).to_owned()).or_insert(Value::Null);
        }
        let num = |k: &str| {
            blocks
                .get(k)
                .and_then(Value::as_str)
                .and_then(|n| n.parse::<u64>().ok())
        };
        let first = |a: Option<u64>, b: Option<u64>| [a, b].into_iter().flatten().min();
        let cancel = num("tipXDCXCancellationFeeBlock");
        // `IsIstanbul` and `IsPetersburg` also fire at `TIPXDCXCancellationFee`; a nil Petersburg
        // row means Constantinople (`params/config.go`, see `ChainSpec::is_petersburg`).
        let petersburg = num("petersburgBlock").or(num("constantinopleBlock"));
        let opt = |n: Option<u64>| n.map_or(Value::Null, |n| Value::String(n.to_string()));
        let same = |k: &str| opt(num(k));
        let effective = json!({
            "constantinople": same("constantinopleBlock"),
            "eip1559": same("eip1559Block"),
            "gas50x": same("gas50xBlock"),
            "istanbul": opt(first(num("istanbulBlock"), cancel)),
            "petersburg": opt(first(cancel, petersburg)),
            "tip2019": same("tip2019Block"),
            "tipNoHalvingMNReward": same("tipNoHalvingMNRewardBlock"),
            "tipRandomize": same("tipRandomizeBlock"),
            "tipSigning": same("tipSigningBlock"),
            "tipTRC21Fee": same("tipTRC21FeeBlock"),
            "tipXDCX": same("tipXDCXBlock"),
            "tipXDCXCancellationFee": same("tipXDCXCancellationFeeBlock"),
            "tipXDCXMinerDisable": same("tipXDCXMinerDisableBlock"),
            "tipXDCXReceiverDisable": same("tipXDCXReceiverDisableBlock"),
        });
        let mut xdpos = config
            .get("XDPoS")
            .cloned()
            .ok_or(Error::MissingConfig("XDPoS"))?;
        let x = xdpos.as_object_mut().ok_or(Error::MissingConfig("XDPoS"))?;
        // Official XDC-Subnet (`puppeth` default name `xdc-subnet`): a non-empty
        // `networkName` selects the subnet header layout and epoch rule.
        let network_name = x
            .get("networkName")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();
        let subnet = !network_name.is_empty();
        // `SkipV1Validation` switches off V1 header checks; xOne never skips a check.
        if x.remove("SkipV1Validation")
            .is_some_and(|v| v != json!(false))
        {
            return Err(Error::Unsupported("XDPoS.SkipV1Validation"));
        }
        x.entry("maxMasternodesV2").or_insert(json!(0));
        // Official keys that RawXdpos (the generated table shape) does not carry.
        x.remove("networkName");
        x.remove("denom");
        if subnet {
            x.entry("rewardCheckpoint").or_insert(json!(0));
        }
        let v2 = x
            .get_mut("v2")
            .and_then(Value::as_object_mut)
            .ok_or(Error::MissingConfig("XDPoS.v2"))?;
        // the current round's config is `allConfigs`' entry for it
        v2.remove("config");
        if subnet {
            v2.entry("switchEpoch").or_insert(json!(0));
            fill_official_subnet_v2_defaults(v2);
        }
        if let Some(b) = v2.get_mut("switchBlock") {
            *b = Value::String(b.to_string());
        }
        let chain_id = config
            .get("chainId")
            .ok_or(Error::MissingConfig("chainId"))?;
        let zero = B256::ZERO;
        let table = json!({"pin": "genesis", "networks": {"custom": {
            "chainId": chain_id.to_string(),
            "blocks": blocks,
            "effective": effective,
            "xdpos": xdpos,
            "genesis": {"hash": zero, "stateRoot": zero},
        }}});
        let mut spec = load_named("custom", &table.to_string())?;
        if subnet && matches!(spec.chain_id, 50 | 51) {
            return Err(Error::invalid(
                "XDPoS.networkName",
                &format!(
                    "{network_name} on chain id {} (subnet mode is refused on mainnet and Apothem)",
                    spec.chain_id
                ),
            ));
        }
        // geth reads `trc21IssuerSMC`; the other three SMC keys have no consumer here, so a value
        // is refused rather than silently dropped.
        let (trc21, listing, relayer, lending) = smc_addresses(spec.chain_id);
        let smc = |key: &str, default: Address| -> Result<Option<Address>, Error> {
            match config.get(key).filter(|v| !v.is_null()) {
                None => Ok(None),
                Some(v) => match serde_json::from_value::<Address>(v.clone()) {
                    Ok(a) if a != default => Ok(Some(a)),
                    Ok(_) => Ok(None),
                    Err(_) => Err(Error::invalid(
                        "config system contract",
                        &format!("{key}: {v}"),
                    )),
                },
            }
        };
        spec.trc21_issuer = smc(TRC21_ISSUER_KEY, trc21)?;
        for (idx, (key, default)) in [
            ("xdcxListingSMC", listing),
            ("relayerRegistrationSMC", relayer),
            ("lendingRegistrationSMC", lending),
        ]
        .into_iter()
        .enumerate()
        {
            let idx = idx + 1;
            // a built-in value (copied from a public genesis) is accepted: it is the default
            let builtin = |i: usize| {
                let (m, p) = (smc_addresses(50), smc_addresses(51));
                [[m.0, m.1, m.2, m.3][i], [p.0, p.1, p.2, p.3][i]]
            };
            if let Some(a) = smc(key, default)?.filter(|a| !builtin(idx).contains(a)) {
                return Err(Error::invalid(
                    "config system contract",
                    &format!("{key}: {a} (not supported, would be ignored)"),
                ));
            }
        }
        // xOne-only rows: null is never, as for a geth row; absent keeps the chain-id default of
        // `apply_network_constants` (Apothem's `coinbaseOwnerPerTxBlock`), never elsewhere.
        let xone_row = |key: &'static str, default: ForkBlock| match config.get(key) {
            None => Ok(default),
            Some(Value::Null) => Ok(ForkBlock::Never),
            Some(v) => v
                .as_u64()
                .map(ForkBlock::At)
                .ok_or_else(|| Error::invalid(key, &v.to_string())),
        };
        spec.wide_balance_fix = xone_row(crate::WIDE_BALANCE_FIX_KEY, spec.wide_balance_fix)?;
        spec.coinbase_owner_per_tx =
            xone_row(crate::COINBASE_OWNER_PER_TX_KEY, spec.coinbase_owner_per_tx)?;
        spec.xdpos.subnet = subnet;
        spec.xdpos.network_name = network_name;
        // the reward code refuses a zero foundation wallet at the second reward checkpoint (block
        // 1800 at epoch 900): refuse it at load, where it costs nothing. An Ethereum
        // genesis pays no XDPoS reward.
        if !ethereum {
            spec.xdpos.validate()?;
        }
        if !ethereum && spec.xdpos.foundation_wallet.is_zero() {
            return Err(Error::invalid(
                "XDPoS.foudationWalletAddr",
                "0x0000000000000000000000000000000000000000 (the reward checkpoint needs a non-zero wallet)",
            ));
        }
        spec.genesis_state_root = genesis.state_root();
        if ethereum {
            spec.ethereum_rules = true;
            // geth activates EIP-1559 at London; xOneRS's eip1559Block is an XDC
            // row that Hive genesis files omit.
            if spec.eip1559 == ForkBlock::Never {
                spec.eip1559 = spec.london;
            }
            if spec.effective.eip1559 == ForkBlock::Never {
                spec.effective.eip1559 = spec.london;
            }
            if let Some(cfg) = file.get("config") {
                spec.fork_schedule = crate::ForkSchedule::from_config(cfg, genesis.timestamp);
            }
            spec.eip7910 = crate::eip7910::from_config(config);
        }
        spec.genesis_hash = genesis.hash(&spec)?;
        Ok(spec)
    }
}

/// Built-in `TRC21IssuerSMC` / `XDCXListingSMC` / `RelayerRegistrationSMC` /
/// `LendingRegistrationSMC` of geth `params/config_networks.go` (`cb1ef79`).
/// Custom chain ids with no genesis row stay zero and are omitted.
pub fn smc_addresses(
    chain_id: u64,
) -> (
    alloy_primitives::Address,
    alloy_primitives::Address,
    alloy_primitives::Address,
    alloy_primitives::Address,
) {
    const MAIN: (
        alloy_primitives::Address,
        alloy_primitives::Address,
        alloy_primitives::Address,
        alloy_primitives::Address,
    ) = (
        alloy_primitives::address!("8c0faeb5C6bEd2129b8674F262Fd45c4e9468bee"),
        alloy_primitives::address!("DE34dD0f536170993E8CFF639DdFfCF1A85D3E53"),
        alloy_primitives::address!("16c63b79f9C8784168103C0b74E6A59EC2de4a02"),
        alloy_primitives::address!("7d761afd7ff65a79e4173897594a194e3c506e57"),
    );
    const APOTHEM: (
        alloy_primitives::Address,
        alloy_primitives::Address,
        alloy_primitives::Address,
        alloy_primitives::Address,
    ) = (
        alloy_primitives::address!("0E2C88753131CE01c7551B726b28BFD04e44003F"),
        alloy_primitives::address!("14B2Bf043b9c31827A472CE4F94294fE9a6277e0"),
        alloy_primitives::address!("A1996F69f47ba14Cb7f661010A7C31974277958c"),
        alloy_primitives::address!("28d7fC2Cf5c18203aaCD7459EFC6Af0643C97bE8"),
    );
    match chain_id {
        51 => APOTHEM,
        50 | 551 | 2040 | 5151 => MAIN,
        _ => (
            alloy_primitives::Address::ZERO,
            alloy_primitives::Address::ZERO,
            alloy_primitives::Address::ZERO,
            alloy_primitives::Address::ZERO,
        ),
    }
}
