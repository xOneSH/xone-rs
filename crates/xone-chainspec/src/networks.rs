//! The four built-in XDC networks, loaded from `generated/forks.json`.

use std::{collections::BTreeMap, str::FromStr};

use alloy_primitives::{address, b256, Address, B256};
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
    /// Chain 5051, XDC QNet: the XDPoS PQ v0.5 devnet (`pqBlock` 1, `pqConsensusBlock` 120, stages
    /// at 120 / 300 / 480)
    /// whose nodes all run `--rlpx.pq strict`. Its fork table is the one the live nodes run
    /// (`genesis/qnet-forks.json`), not a row of `generated/forks.json`. Running it needs a
    /// binary with the `pq-devnet` and `rlpx-pq` features.
    Qnet,
}

/// Chain id of [`Network::Qnet`].
pub const QNET_CHAIN_ID: u64 = 5051;

impl Network {
    pub const ALL: [Network; 6] = [
        Self::Mainnet,
        Self::Apothem,
        Self::Devnet,
        Self::Devnet551,
        Self::Net2040,
        Self::Qnet,
    ];
    pub const NAMES: [&'static str; 6] = [
        "mainnet",
        "apothem",
        "devnet",
        "devnet551",
        "net2040",
        "qnet",
    ];

    pub fn name(self) -> &'static str {
        #[allow(clippy::as_conversions)] // fieldless enum, discriminant indexes NAMES (same order)
        let i = self as usize;
        Self::NAMES[i]
    }

    /// The built-in spec, or the typed error of a damaged generated table.
    pub fn try_spec(self) -> Result<ChainSpec, Error> {
        if self != Self::Qnet {
            return load(self, FORKS_JSON);
        }
        let mut spec = load_custom(include_str!("../genesis/qnet-forks.json"))?;
        // the PQ rows live in the genesis file; a build without `pq-devnet` refuses them, and
        // cannot run this chain anyway (the node refuses `--network qnet` there)
        if cfg!(feature = "pq-devnet") {
            let json = self.genesis_json();
            spec.read_pq_rows_from_genesis(json, &Genesis::from_json(json)?)?;
        }
        Ok(spec)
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
            Self::Qnet => include_str!("../genesis/qnet.json"),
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

/// Chain 5051, XDC QNet ([`Network::Qnet`]).
pub fn qnet() -> ChainSpec {
    Network::Qnet.spec()
}

// Shapes of generated/forks.json. Unknown keys are an error so that a field
// added to the exporter cannot be ignored here.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    #[allow(dead_code)] // checked against conformance/PIN by a test
    pin: String,
    networks: BTreeMap<String, RawNetwork>,
    /// A generated chain whose tokenomics are not mainnet's says why here (`xone network init --rewards
    /// devnet`, `ops/devnet/gen.py --short-epoch`); a note for the operator, never read.
    #[serde(default)]
    #[allow(dead_code)]
    tokenomics: Option<String>,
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

/// The PQ devnet rows of a genesis `config`, one list for every place that reads them: the case
/// fold, the profile exclusion and the two paths of a genesis paired with a `--chainspec` table.
/// A new row added here reaches all four.
const PQ_DEVNET_ROWS: [&str; 17] = [
    crate::PQ_DEVNET_KEY,
    crate::PQ_BLOCK_KEY,
    crate::PQ_CONSENSUS_BLOCK_KEY,
    crate::PQ_TX_BLOCK_KEY,
    crate::PQ_FIXED_VERIFY_BLOCK_KEY,
    crate::PQ_VERIFY_BLOCK_KEY,
    crate::PQ_V05_STAGE1_BLOCK_KEY,
    crate::PQ_V05_STAGE2_BLOCK_KEY,
    crate::PQ_V05_STAGE3_BLOCK_KEY,
    crate::PQ_V05_STAGE4_BLOCK_KEY,
    crate::PQ_REGISTRY_UPGRADE_BLOCK_KEY,
    crate::PQ_REGISTRY_V2_UPGRADE_BLOCK_KEY,
    crate::PQ_V05_EQUIVOCATION_POLICY_KEY,
    crate::PQ_BACKUP_SWITCH_BLOCK_KEY,
    crate::PQ_STRICT_BLOCK_KEY,
    crate::PQ_READINESS_BLOCK_KEY,
    crate::PQ_READINESS_RULE_KEY,
];

/// The Bogota frame-account rows of a genesis `config` (`bogotaTime`, `xdcFrameFeeRule`,
/// `xoneLeanSphincsSet`), forwarded alongside [`PQ_DEVNET_ROWS`] when a genesis is paired with a
/// `--chainspec` table.
const BOGOTA_GENESIS_ROWS: [&str; 3] = [
    "bogotaTime",
    crate::XDC_FRAME_FEE_RULE_KEY,
    crate::LEAN_SPHINCS_SET_KEY,
];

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
            "bogotaTime",
            "clique",
            RULES_KEY,
            TRC21_ISSUER_KEY,
            crate::WIDE_BALANCE_FIX_KEY,
            crate::COINBASE_OWNER_PER_TX_KEY,
            crate::EIP7997_FACTORY_KEY,
        ])
        .chain(PQ_DEVNET_ROWS)
        .chain([
            crate::PQ_PROFILE_KEY,
            crate::PQ_POLICY_KEY,
            crate::RESTRICTED_ECRECOVER_KEY,
            crate::SET_SELF_DELEGATE_KEY,
            crate::RECEIPT_GAS_FIX_KEY,
            crate::XDC_FRAME_FEE_RULE_KEY,
            crate::LEAN_SPHINCS_SET_KEY,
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

fn parse_pq_devnet(value: Option<&Value>, chain_id: u64, ethereum: bool) -> Result<bool, Error> {
    match value {
        None => Ok(false),
        Some(v) if matches!(chain_id, 50 | 51) => Err(Error::invalid(
            crate::PQ_DEVNET_KEY,
            &format!("{v} (not allowed on chain id {chain_id})"),
        )),
        Some(Value::Bool(enabled)) if !(ethereum && *enabled) => Ok(*enabled),
        Some(v) => Err(Error::invalid(crate::PQ_DEVNET_KEY, &v.to_string())),
    }
}

/// The PQ rows of a genesis `config`: the legacy `pqDevnet` switch ([`ChainSpec::set_pq_devnet`]), or
/// explicit `pqBlock` / `pqConsensusBlock` rows (null or absent is never), not both. `Some` for explicit rows,
/// whose rules [`ChainSpec::check_pq_rows`] then checks; `None` for the legacy switch, whose value is `.1`.
/// Refused on chain ids 50 and 51, on an Ethereum genesis, and in a build without the `pq-devnet` feature.
fn parse_pq_rows(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<(Option<(ForkBlock, ForkBlock)>, bool), Error> {
    let keys = [crate::PQ_BLOCK_KEY, crate::PQ_CONSENSUS_BLOCK_KEY];
    let Some(key) = keys.into_iter().find(|k| config.contains_key(*k)) else {
        return Ok((
            None,
            parse_pq_devnet(config.get(crate::PQ_DEVNET_KEY), chain_id, ethereum)?,
        ));
    };
    let refuse = |why: String| Err(Error::invalid(key, &why));
    if config.contains_key(crate::PQ_DEVNET_KEY) {
        return refuse(format!(
            "set together with {} (use one or the other)",
            crate::PQ_DEVNET_KEY
        ));
    }
    if matches!(chain_id, 50 | 51) {
        return refuse(format!("not allowed on chain id {chain_id}"));
    }
    let row = |k: &'static str| match config.get(k) {
        None | Some(Value::Null) => Ok(ForkBlock::Never),
        Some(v) => v
            .as_u64()
            .map(ForkBlock::At)
            .ok_or_else(|| Error::invalid(k, &v.to_string())),
    };
    let rows = (row(keys[0])?, row(keys[1])?);
    let scheduled = rows != (ForkBlock::Never, ForkBlock::Never);
    if scheduled && ethereum {
        return refuse("not allowed on a genesis with Ethereum rules".into());
    }
    if scheduled && !cfg!(feature = "pq-devnet") {
        return refuse("this build has no pq-devnet feature".into());
    }
    Ok((Some(rows), false))
}

/// The `xonePqProfileLab` row of a genesis `config` ([`crate::PQ_PROFILE_KEY`]), or `None` when it is
/// absent. Refused in a build without the `pq-profiles-lab` feature, on chain ids 50 and 51 and
/// every built-in network (QNet included), on an Ethereum-rules genesis, on a subnet genesis, and
/// beside any `pqDevnet` / `pqBlock` / `pqConsensusBlock` / `pqTxBlock` key. A present key is never
/// ignored: null is refused too.
fn pq_profile_row(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
    subnet: bool,
) -> Result<Option<&Value>, Error> {
    let key = crate::PQ_PROFILE_KEY;
    let Some(v) = config.get(key) else {
        return Ok(None);
    };
    let refuse = |why: &str| Err(Error::invalid(key, why));
    if !cfg!(feature = "pq-profiles-lab") {
        return refuse("this build has no pq-profiles-lab feature");
    }
    let builtin = Network::ALL
        .into_iter()
        .any(|n| n.try_spec().is_ok_and(|s| s.chain_id == chain_id));
    if matches!(chain_id, 50 | 51) || builtin {
        return refuse(&format!(
            "not allowed on chain id {chain_id} (a built-in network)"
        ));
    }
    if ethereum {
        return refuse("not allowed on a genesis with Ethereum rules");
    }
    if subnet {
        return refuse("not allowed on a subnet genesis");
    }
    if let Some(other) = PQ_DEVNET_ROWS.into_iter().find(|k| config.contains_key(*k)) {
        return refuse(&format!(
            "set together with {other} (the PQ devnet rows and a profile exclude each other)"
        ));
    }
    Ok(Some(v))
}

/// A `config` key that starts with `xonePq` (any case) and is not a row this build reads: a later
/// row (a new policy form, a fork entry) that this build would otherwise skip without a word. The
/// node refuses to start instead.
fn refuse_unknown_pq_keys(config: &serde_json::Map<String, Value>) -> Result<(), Error> {
    let known = [crate::PQ_PROFILE_KEY, crate::PQ_POLICY_KEY];
    match config.keys().find(|k| {
        k.to_ascii_lowercase().starts_with("xonepq") && !known.contains(&k.as_str())
    }) {
        Some(k) => Err(Error::invalid(
            "config",
            &format!("{k} (a post-quantum row this build does not know; it refuses to start rather than ignore it)"),
        )),
        None => Ok(()),
    }
}

/// The `xonePqPolicy` row of a genesis `config` ([`crate::PQ_POLICY_KEY`]), or `None` when it is
/// absent. Refused on chain ids 50 and 51, on an Ethereum-rules genesis, and in a build with neither
/// the `pq-devnet` nor the `pq-profiles-lab` feature (such a build cannot enforce it). A present
/// key is never ignored: null is refused by the row check.
fn pq_policy_row(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<Option<&Value>, Error> {
    refuse_unknown_pq_keys(config)?;
    let key = crate::PQ_POLICY_KEY;
    let Some(v) = config.get(key) else {
        return Ok(None);
    };
    let refuse = |why: String| Err(Error::invalid(key, &why));
    if matches!(chain_id, 50 | 51) {
        return refuse(crate::PolicyError::ChainRefused(chain_id).to_string());
    }
    if ethereum {
        return refuse("not allowed on a genesis with Ethereum rules".into());
    }
    if !cfg!(any(feature = "pq-devnet", feature = "pq-profiles-lab")) {
        return refuse(
            "this build has neither the pq-devnet nor the pq-profiles-lab feature and cannot enforce it"
                .into(),
        );
    }
    Ok(Some(v))
}

/// Reads and checks the policy row `v` of `spec` ([`crate::PqPolicy::from_value`]), the same
/// check `xone pq policy-check` runs.
pub(crate) fn parse_pq_policy(v: &Value, spec: &ChainSpec) -> Result<crate::PqPolicy, Error> {
    crate::PqPolicy::from_value(v, policy_context(spec))
        .map_err(|e| Error::invalid(crate::PQ_POLICY_KEY, &e.to_string()))
}

/// The chain facts a policy row is checked against.
fn policy_context(spec: &ChainSpec) -> crate::PolicyContext {
    crate::PolicyContext {
        chain_id: spec.chain_id,
        epoch: spec.xdpos.epoch,
        v2_switch: spec.xdpos.v2.as_ref().map(|v| v.switch_block),
    }
}

/// Reads and checks the profile row `v`: every field required, no unknown field, a value no
/// specification defines yet is refused, and the lengths, ranges and key-set digest agree.
#[cfg(feature = "pq-profiles-lab")]
fn parse_pq_profile(v: &Value, spec: &ChainSpec) -> Result<crate::PqProfile, Error> {
    use crate::{LeafRule, PqProfile, RosterCheck};
    let key = crate::PQ_PROFILE_KEY;
    let refuse = |why: String| Err(Error::invalid(key, &why));
    let p: PqProfile = match serde_json::from_value(v.clone()) {
        Ok(p) => p,
        Err(e) => return refuse(e.to_string()),
    };
    match p.leaf_rule {
        LeafRule::CarriedCounter => {
            return refuse(
                "leafRule carriedCounter is not specified yet; the genesis cannot name it".into(),
            )
        }
        LeafRule::Fixed { stride, .. } if !matches!(stride, 3 | 4) => {
            return refuse(format!("leafRule stride {stride} (expected 3 or 4)"))
        }
        LeafRule::Fixed { .. } => {}
    }
    if p.roster == RosterCheck::ExactOrder {
        return refuse(
            "rosterCheck exactOrder is not specified yet; the genesis cannot name it".into(),
        );
    }
    check_keyset(&p, spec.chain_id, "", &p.keys, p.keyset_hash)
        .map_err(|e| Error::invalid(key, &e))?;
    for (n, k) in p.next_keysets.iter().enumerate() {
        check_keyset(
            &p,
            spec.chain_id,
            &format!("nextKeysets[{n}]."),
            &k.keys,
            k.keyset_hash,
        )
        .map_err(|e| Error::invalid(key, &e))?;
    }
    check_rotation(&p, spec).map_err(|e| Error::invalid(key, &e))?;
    Ok(p)
}

/// The row checks of one key set (`at` names it in an error): not empty, one row per address, the
/// pair's key length, a leaf range for leanXMSS only, the digest, and a leaf-0 proof of possession
/// per row bound to this chain, profile and address.
#[cfg(feature = "pq-profiles-lab")]
fn check_keyset(
    p: &crate::PqProfile,
    chain_id: u64,
    at: &str,
    keys: &[crate::PqKeyRow],
    hash: B256,
) -> Result<(), String> {
    if keys.is_empty() {
        return Err(format!("{at}keys is empty"));
    }
    let (pk_len, _) = p.pair.sizes();
    let mut seen = std::collections::HashSet::new();
    for (i, k) in keys.iter().enumerate() {
        if !seen.insert(k.address) {
            return Err(format!("{at}keys[{i}]: duplicate address {}", k.address));
        }
        if k.public_key.len() != pk_len {
            return Err(format!(
                "{at}keys[{i}]: public key is {} bytes (the pair needs {pk_len})",
                k.public_key.len()
            ));
        }
        match (p.pair.stateful(), k.leaves) {
            (true, None) => return Err(format!("{at}keys[{i}]: leaves is required for leanXMSS")),
            (false, Some(_)) => {
                return Err(format!(
                    "{at}keys[{i}]: leaves must be absent for ML-DSA-65"
                ))
            }
            (true, Some((lo, hi))) if lo > hi => {
                return Err(format!("{at}keys[{i}]: leaves {lo} is above {hi}"))
            }
            _ => {}
        }
    }
    let want = crate::PqProfile::compute_keyset_hash(keys);
    if hash != want {
        return Err(format!(
            "{at}keysetHash {hash} does not match the keys (expected {want})"
        ));
    }
    let pair = match p.pair {
        crate::PqPair::EcdsaLeanXmss => xone_pq_profile::pair::PqPair::EcdsaLeanXmss,
        crate::PqPair::EcdsaLeanXmss160 => xone_pq_profile::pair::PqPair::EcdsaLeanXmss160,
        crate::PqPair::EcdsaMlDsa65 => xone_pq_profile::pair::PqPair::EcdsaMlDsa65,
        crate::PqPair::EcdsaFalcon512 => xone_pq_profile::pair::PqPair::EcdsaFalcon512,
        crate::PqPair::EcdsaFalcon1024 => xone_pq_profile::pair::PqPair::EcdsaFalcon1024,
    };
    for (i, k) in keys.iter().enumerate() {
        let Some(pop) = &k.pop else {
            return Err(format!(
                "{at}keys[{i}]: pop is required (a leaf-0 proof of possession)"
            ));
        };
        if !xone_pq_profile::pop::verify_pop(
            pair,
            chain_id,
            p.profile_id,
            &k.address.0 .0,
            &k.public_key,
            pop,
        ) {
            return Err(format!(
                "{at}keys[{i}]: pop is not a valid proof of possession"
            ));
        }
    }
    Ok(())
}

/// The rotation rules of `docs/pq/proposals/leanxmss-key-rotation.md` section 3.3 between each key
/// set and the next: versions count up by one, the switch epoch goes up and is after the first V2
/// epoch, the same addresses, no key used before. For leanXMSS, with `first` the first round of the
/// switch epoch and `M` one epoch of rounds: every old range signs to `first - 1 + M` (a `headView`
/// timeout of the old epoch can come after the switch), every new range starts at or before the leaf
/// of `first` and signs to at least `first + 2 * epoch`.
#[cfg(feature = "pq-profiles-lab")]
fn check_rotation(p: &crate::PqProfile, spec: &ChainSpec) -> Result<(), String> {
    if p.next_keysets.is_empty() {
        return Ok(());
    }
    let epoch_len = spec.xdpos.epoch;
    let Some(v2) = spec.xdpos.v2.as_ref().filter(|_| epoch_len > 0) else {
        return Err("nextKeysets needs an XDPoS V2 section and a non-zero epoch".into());
    };
    let rule_of = |r: crate::LeafRule| match r {
        crate::LeafRule::Fixed {
            origin_round,
            stride,
        } => Ok(xone_pq_profile::msg::LeafRule {
            origin_round,
            stride: u64::from(stride),
            epoch_len,
            gap_len: spec.xdpos.gap,
        }),
        crate::LeafRule::CarriedCounter => Err("nextKeysets needs a fixed leaf rule".to_string()),
    };
    let sets: Vec<_> = p.keysets().collect();
    let mut used: std::collections::HashSet<&[u8]> =
        p.keys.iter().map(|k| k.public_key.as_ref()).collect();
    let addrs = |keys: &[crate::PqKeyRow]| {
        let mut a: Vec<_> = keys.iter().map(|k| k.address).collect();
        a.sort();
        a
    };
    for (n, pair) in sets.windows(2).enumerate() {
        let (prev, k) = (&pair[0], &pair[1]);
        let at = format!("nextKeysets[{n}]");
        let (prev_version, prev_keys) = (prev.keyset_version, prev.keys);
        // the genesis set starts at the first V2 epoch
        let prev_epoch = prev.from_epoch.max(v2.switch_epoch);
        if Some(k.keyset_version) != prev_version.checked_add(1) {
            return Err(format!(
                "{at}: keysetVersion {} (expected {} + 1)",
                k.keyset_version, prev_version
            ));
        }
        if k.from_epoch <= prev_epoch {
            return Err(format!(
                "{at}: fromEpoch {} is not after {prev_epoch}",
                k.from_epoch
            ));
        }
        if addrs(k.keys) != addrs(prev_keys) {
            return Err(format!(
                "{at}: the addresses differ from the key set before it"
            ));
        }
        for (i, row) in k.keys.iter().enumerate() {
            if !used.insert(row.public_key.as_ref()) {
                return Err(format!("{at}.keys[{i}]: the public key was used before"));
            }
        }
        if p.pair.stateful() {
            let first = (k.from_epoch - v2.switch_epoch)
                .checked_mul(epoch_len)
                .ok_or_else(|| format!("{at}: fromEpoch {} overflows a round", k.from_epoch))?;
            let need_old = (first - 1).saturating_add(epoch_len);
            let (old_rule, rule) = (rule_of(prev.leaf_rule)?, rule_of(k.leaf_rule)?);
            for (i, row) in prev_keys.iter().enumerate() {
                let hi = row.leaves.map_or(0, |r| r.1);
                if old_rule.last_round(hi).is_none_or(|r| r < need_old) {
                    return Err(format!(
                        "{at}: the key set before it (row {i}) ends before round {need_old}, one epoch after the switch round {first}"
                    ));
                }
            }
            let start = rule.leaf_for_slot(first, 0).map_err(|e| {
                format!("{at}: no leaf for the switch round {first} (originRound after it?): {e:?}")
            })?;
            let need_new = first.saturating_add(2 * epoch_len);
            for (i, row) in k.keys.iter().enumerate() {
                let (lo, hi) = row.leaves.unwrap_or((u32::MAX, 0));
                if lo > start {
                    return Err(format!(
                        "{at}.keys[{i}]: first leaf {lo} is after leaf {start} of the switch round {first}"
                    ));
                }
                if rule.last_round(hi).is_none_or(|r| r < need_new) {
                    return Err(format!(
                        "{at}.keys[{i}]: the range ends before round {need_new}, two epochs after the switch"
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The `pqTxBlock` row of a genesis `config`: null or absent is never. Independent of the
/// pair above, so it sits beside `pqDevnet` or the explicit rows. Refused on chain ids 50 and 51,
/// and (when scheduled) on an Ethereum genesis and in a build without the `pq-devnet` feature.
fn parse_pq_tx_row(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<ForkBlock, Error> {
    let key = crate::PQ_TX_BLOCK_KEY;
    let Some(v) = config.get(key) else {
        return Ok(ForkBlock::Never);
    };
    if matches!(chain_id, 50 | 51) {
        return Err(Error::invalid(
            key,
            &format!("not allowed on chain id {chain_id}"),
        ));
    }
    let row = match v {
        Value::Null => return Ok(ForkBlock::Never),
        v => ForkBlock::At(
            v.as_u64()
                .ok_or_else(|| Error::invalid(key, &v.to_string()))?,
        ),
    };
    if ethereum {
        return Err(Error::invalid(
            key,
            "not allowed on a genesis with Ethereum rules",
        ));
    }
    if !cfg!(feature = "pq-devnet") {
        return Err(Error::invalid(key, "this build has no pq-devnet feature"));
    }
    Ok(row)
}

/// The `pqFixedVerifyBlock` row of a genesis `config`: null or absent is never. A scheduled row needs
/// `pqTxBlock` (`pq_tx`) and is at or after it, so the type `0x50` rules and the registry exist from
/// before the row; one before it, or one with `pqTxBlock` never, is refused. Refused on chain ids 50 and 51,
/// on an Ethereum genesis and in a build without the `pq-devnet` feature, as `pqTxBlock`.
fn parse_pq_fixed_verify_row(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
    pq_tx: ForkBlock,
) -> Result<ForkBlock, Error> {
    let key = crate::PQ_FIXED_VERIFY_BLOCK_KEY;
    let Some(v) = config.get(key) else {
        return Ok(ForkBlock::Never);
    };
    if matches!(chain_id, 50 | 51) {
        return Err(Error::invalid(
            key,
            &format!("not allowed on chain id {chain_id}"),
        ));
    }
    let row = match v {
        Value::Null => return Ok(ForkBlock::Never),
        v => v
            .as_u64()
            .ok_or_else(|| Error::invalid(key, &v.to_string()))?,
    };
    if ethereum {
        return Err(Error::invalid(
            key,
            "not allowed on a genesis with Ethereum rules",
        ));
    }
    if !cfg!(feature = "pq-devnet") {
        return Err(Error::invalid(key, "this build has no pq-devnet feature"));
    }
    if let ForkBlock::At(t) = pq_tx {
        if row < t {
            return Err(Error::invalid(
                key,
                &format!("{row} (must be at or after {} {t})", crate::PQ_TX_BLOCK_KEY),
            ));
        }
    }
    Ok(ForkBlock::At(row))
}

/// [`crate::XDC_FRAME_FEE_RULE_KEY`] of an XDC genesis: `"burn"` is Ethereum's rule (true),
/// `"coinbase"` or no key is XDC's (false). Refused without `bogotaTime`, where no frame transaction
/// exists to price, on chain ids 50 and 51, and on Ethereum rules (`ethereum`), which always burn.
/// One v0.5 migration stage row of a genesis `config`: null or absent is never. Refused on chain
/// ids 50 and 51, on an Ethereum genesis and in a build without the `pq-devnet` feature.
fn parse_pq_v05_stage_row(
    config: &serde_json::Map<String, Value>,
    key: &'static str,
    chain_id: u64,
    ethereum: bool,
) -> Result<ForkBlock, Error> {
    let Some(v) = config.get(key) else {
        return Ok(ForkBlock::Never);
    };
    if matches!(chain_id, 50 | 51) {
        return Err(Error::invalid(
            key,
            &format!("not allowed on chain id {chain_id}"),
        ));
    }
    let row = match v {
        Value::Null => return Ok(ForkBlock::Never),
        v => v
            .as_u64()
            .ok_or_else(|| Error::invalid(key, &v.to_string()))?,
    };
    if ethereum {
        return Err(Error::invalid(
            key,
            "not allowed on a genesis with Ethereum rules",
        ));
    }
    if !cfg!(feature = "pq-devnet") {
        return Err(Error::invalid(key, "this build has no pq-devnet feature"));
    }
    if row == 0 {
        return Err(Error::invalid(key, "0 (must be >= 1)"));
    }
    Ok(ForkBlock::At(row))
}

/// `deadline1Block` of the standalone `PQRegistry` in the genesis alloc (`0x…009b`, slot 0,
/// bits 192..255). 0 (disabled) when the account or the slot is absent.
fn pq_v05_genesis_deadline1(genesis: &Genesis) -> u64 {
    let registry = address!("000000000000000000000000000000000000009b");
    genesis
        .alloc
        .get(&registry)
        .and_then(|a| a.storage.get(&B256::ZERO))
        .map_or(0, |w| {
            let b = w.as_slice();
            u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
        })
}

/// Stage ordering of the v0.5 migration: a later stage needs the earlier one, and
/// Stage 1 <= Stage 2 <= Stage 3 <= Stage 4. A scheduled Stage 3 needs `pqVerifyBlock` active at or before it.
fn check_pq_v05_stages(
    s1: ForkBlock,
    s2: ForkBlock,
    s3: ForkBlock,
    s4: ForkBlock,
    verify: ForkBlock,
) -> Result<(), Error> {
    let order =
        |later: ForkBlock, later_key: &'static str, earlier: ForkBlock, earlier_key: &str| {
            let ForkBlock::At(l) = later else {
                return Ok(());
            };
            match earlier {
                ForkBlock::At(e) if e <= l => Ok(()),
                ForkBlock::At(e) => Err(Error::invalid(
                    later_key,
                    &format!("{l} (must be at or after {earlier_key} {e})"),
                )),
                _ => Err(Error::invalid(
                    later_key,
                    &format!("{l} (needs {earlier_key} to be scheduled)"),
                )),
            }
        };
    order(
        s2,
        crate::PQ_V05_STAGE2_BLOCK_KEY,
        s1,
        crate::PQ_V05_STAGE1_BLOCK_KEY,
    )?;
    order(
        s3,
        crate::PQ_V05_STAGE3_BLOCK_KEY,
        s2,
        crate::PQ_V05_STAGE2_BLOCK_KEY,
    )?;
    order(
        s4,
        crate::PQ_V05_STAGE4_BLOCK_KEY,
        s3,
        crate::PQ_V05_STAGE3_BLOCK_KEY,
    )?;
    if let ForkBlock::At(l) = s3 {
        if !matches!(verify, ForkBlock::At(v) if v <= l) {
            return Err(Error::invalid(
                crate::PQ_V05_STAGE3_BLOCK_KEY,
                &format!(
                    "{l} (needs {} active at or before it)",
                    crate::PQ_VERIFY_BLOCK_KEY
                ),
            ));
        }
    }
    Ok(())
}

/// Penalty mode of the v0.5 PQ equivocation policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PqEquivocationPenalty {
    /// Record nothing beyond key retirement: epoch-switch penalty lists stay as today.
    #[default]
    None,
    /// Record the offender in the v0.5 equivocation penalty map and add every recorded
    /// offender of the ending pool to the epoch-switch penalties.
    Exclude,
}

/// v0.5 PQ equivocation policy of a chain (genesis `config` key
/// [`crate::PQ_V05_EQUIVOCATION_POLICY_KEY`]). Disabled unless a devnet genesis sets it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PqEquivocationPolicy {
    /// First block at which verified evidence is enforced; `None` disables the policy.
    pub activation_block: Option<u64>,
    /// Penalty mode.
    pub penalty: PqEquivocationPenalty,
    /// Retire the offender's candidate PQ key in `PQRegistry` (`0x...009b`).
    pub retire_key: bool,
}

impl PqEquivocationPolicy {
    /// The policy of every built-in network.
    pub const DISABLED: Self = Self {
        activation_block: None,
        penalty: PqEquivocationPenalty::None,
        retire_key: false,
    };

    /// Whether verified PQ equivocation evidence is enforced at block `number`. Always
    /// `false` outside a `pq-devnet` build and on Ethereum rules.
    pub fn active_at(&self, spec: &ChainSpec, number: u64) -> bool {
        if spec.ethereum_rules || !cfg!(feature = "pq-devnet") {
            return false;
        }
        matches!(self.activation_block, Some(b) if number >= b)
    }
}

/// v0.5 migration stage of the chain at `number`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PqMigrationStage {
    /// Before Stage 1, or no stage scheduled.
    Inactive,
    /// Stage 1: PQ registration open, ECDSA still active.
    Stage1Registration,
    /// Stage 2: hybrid consensus, PQ and ECDSA.
    Stage2Hybrid,
    /// Stage 3: ECDSA frozen, PQ-only authorization.
    Stage3EcdsaFreeze,
    /// Stage 4: pure PQ consensus; a PQ signature is required and ECDSA is no longer required.
    Stage4PurePq,
}

impl ChainSpec {
    /// The v0.5 migration stage at `number`. Always [`PqMigrationStage::Inactive`] on Ethereum
    /// rules and outside a `pq-devnet` build.
    pub fn pq_migration_stage(&self, number: u64) -> PqMigrationStage {
        if self.ethereum_rules || !cfg!(feature = "pq-devnet") {
            return PqMigrationStage::Inactive;
        }
        if self.pq_v05_stage4_block.is_active(number) {
            PqMigrationStage::Stage4PurePq
        } else if self.pq_v05_stage3_block.is_active(number) {
            PqMigrationStage::Stage3EcdsaFreeze
        } else if self.pq_v05_stage2_block.is_active(number) {
            PqMigrationStage::Stage2Hybrid
        } else if self.pq_v05_stage1_block.is_active(number) {
            PqMigrationStage::Stage1Registration
        } else {
            PqMigrationStage::Inactive
        }
    }
}

/// The `pqV05EquivocationPolicy` object of a genesis `config`: absent or null is disabled.
/// Shape: `{"activationBlock": n, "penalty": "none" | "exclude", "retireKey": bool}`.
/// `activationBlock` is required and at least 1; `penalty` defaults to `"none"` and
/// `retireKey` to `true`. Refused on chain ids 50 and 51, on an Ethereum genesis and in a
/// build without the `pq-devnet` feature.
fn parse_pq_v05_equivocation_policy(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<PqEquivocationPolicy, Error> {
    let key = crate::PQ_V05_EQUIVOCATION_POLICY_KEY;
    let Some(v) = config.get(key) else {
        return Ok(PqEquivocationPolicy::DISABLED);
    };
    if v.is_null() {
        return Ok(PqEquivocationPolicy::DISABLED);
    }
    if matches!(chain_id, 50 | 51) {
        return Err(Error::invalid(
            key,
            &format!("not allowed on chain id {chain_id}"),
        ));
    }
    if ethereum {
        return Err(Error::invalid(
            key,
            "not allowed on a genesis with Ethereum rules",
        ));
    }
    if !cfg!(feature = "pq-devnet") {
        return Err(Error::invalid(key, "this build has no pq-devnet feature"));
    }
    let Some(obj) = v.as_object() else {
        return Err(Error::invalid(key, &v.to_string()));
    };
    for k in obj.keys() {
        if !["activationBlock", "penalty", "retireKey"].contains(&k.as_str()) {
            return Err(Error::invalid(key, &format!("unknown field {k}")));
        }
    }
    let activation = obj
        .get("activationBlock")
        .and_then(Value::as_u64)
        .filter(|&n| n >= 1)
        .ok_or_else(|| Error::invalid(key, "activationBlock (required, an integer >= 1)"))?;
    let penalty = match obj.get("penalty") {
        None | Some(Value::Null) => PqEquivocationPenalty::None,
        Some(Value::String(m)) if m == "none" => PqEquivocationPenalty::None,
        Some(Value::String(m)) if m == "exclude" => PqEquivocationPenalty::Exclude,
        Some(other) => {
            return Err(Error::invalid(
                key,
                &format!("penalty {other} (none or exclude)"),
            ))
        }
    };
    let retire_key = match obj.get("retireKey") {
        None | Some(Value::Null) => true,
        Some(Value::Bool(b)) => *b,
        Some(other) => {
            return Err(Error::invalid(
                key,
                &format!("retireKey {other} (true or false)"),
            ))
        }
    };
    Ok(PqEquivocationPolicy {
        activation_block: Some(activation),
        penalty,
        retire_key,
    })
}

/// The `pqVerifyBlock` row of a genesis `config`: null or absent is never. Refused on chain
/// ids 50 and 51, on an Ethereum genesis and in a build without the `pq-devnet` feature.
fn parse_pq_verify_row(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<ForkBlock, Error> {
    let key = crate::PQ_VERIFY_BLOCK_KEY;
    let Some(v) = config.get(key) else {
        return Ok(ForkBlock::Never);
    };
    if matches!(chain_id, 50 | 51) {
        return Err(Error::invalid(
            key,
            &format!("not allowed on chain id {chain_id}"),
        ));
    }
    let row = match v {
        Value::Null => return Ok(ForkBlock::Never),
        v => v
            .as_u64()
            .ok_or_else(|| Error::invalid(key, &v.to_string()))?,
    };
    if ethereum {
        return Err(Error::invalid(
            key,
            "not allowed on a genesis with Ethereum rules",
        ));
    }
    if !cfg!(feature = "pq-devnet") {
        return Err(Error::invalid(key, "this build has no pq-devnet feature"));
    }
    if row == 0 {
        return Err(Error::invalid(key, "0 (must be >= 1)"));
    }
    Ok(ForkBlock::At(row))
}

fn xdc_frame_fee_rule(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<bool, Error> {
    let key = crate::XDC_FRAME_FEE_RULE_KEY;
    let Some(v) = config.get(key) else {
        return Ok(false);
    };
    if ethereum {
        return Err(Error::invalid(
            key,
            &format!("{v} (an XDC genesis key; Ethereum rules always burn)"),
        ));
    }
    if matches!(chain_id, 50 | 51) || !config.contains_key("bogotaTime") {
        return Err(Error::invalid(
            key,
            &format!("{v} (needs bogotaTime; never on chain id 50 or 51)"),
        ));
    }
    match v.as_str() {
        Some("burn") => Ok(true),
        Some("coinbase") => Ok(false),
        _ => Err(Error::invalid(
            key,
            &format!("{v} (\"burn\" or \"coinbase\")"),
        )),
    }
}

/// [`crate::LEAN_SPHINCS_SET_KEY`] of a genesis: absent or `"144"` is the devnet-0 set (false),
/// `"160"` the 160-bit set (true). Needs `bogotaTime`; refused on chain ids 50 and 51.
fn lean_sphincs_set(config: &serde_json::Map<String, Value>, chain_id: u64) -> Result<bool, Error> {
    let key = crate::LEAN_SPHINCS_SET_KEY;
    let Some(v) = config.get(key) else {
        return Ok(false);
    };
    if matches!(chain_id, 50 | 51) || !config.contains_key("bogotaTime") {
        return Err(Error::invalid(
            key,
            &format!("{v} (needs bogotaTime; never on chain id 50 or 51)"),
        ));
    }
    match v.as_str() {
        Some("144") => Ok(false),
        Some("160") => Ok(true),
        _ => Err(Error::invalid(key, &format!("{v} (\"144\" or \"160\")"))),
    }
}

/// An XDC devnet row that needs Prague (`restrictedEcrecoverBlock`, `setSelfDelegateBlock`) under
/// `key` of a genesis `config`: null or absent is never. Refused on chain ids 50 and 51, and when
/// scheduled on an Ethereum genesis (Bogota carries its own EIPs) or before `pragueBlock`.
fn parse_prague_devnet_row(
    config: &serde_json::Map<String, Value>,
    key: &'static str,
    chain_id: u64,
    ethereum: bool,
    prague: ForkBlock,
) -> Result<ForkBlock, Error> {
    let Some(v) = config.get(key) else {
        return Ok(ForkBlock::Never);
    };
    let refuse = |why: String| -> Result<ForkBlock, Error> { Err(Error::invalid(key, &why)) };
    if matches!(chain_id, 50 | 51) {
        return refuse(format!("{v} (not allowed on chain id {chain_id})"));
    }
    if v.is_null() {
        return Ok(ForkBlock::Never);
    }
    let Some(n) = v.as_u64() else {
        return refuse(v.to_string());
    };
    if ethereum {
        return refuse(format!(
            "{n} (not allowed on a genesis with Ethereum rules)"
        ));
    }
    if !matches!(prague, ForkBlock::At(p) if n >= p) {
        return refuse(format!("{n} (must be a block at or after pragueBlock)"));
    }
    Ok(ForkBlock::At(n))
}

/// The `pqBackupSwitchBlock` row of a genesis `config`: null or absent is never. Refused on
/// chain ids 50 and 51, and when scheduled on an Ethereum genesis, in a build without the
/// `pq-devnet` feature, and unless it is a multiple of the epoch after `pqConsensusBlock` (`consensus`).
fn parse_pq_backup_row(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
    consensus: ForkBlock,
    epoch: u64,
) -> Result<ForkBlock, Error> {
    let key = crate::PQ_BACKUP_SWITCH_BLOCK_KEY;
    let Some(v) = config.get(key) else {
        return Ok(ForkBlock::Never);
    };
    let refuse = |why: String| -> Result<ForkBlock, Error> { Err(Error::invalid(key, &why)) };
    if matches!(chain_id, 50 | 51) {
        return refuse(format!("{v} (not allowed on chain id {chain_id})"));
    }
    if v.is_null() {
        return Ok(ForkBlock::Never);
    }
    let Some(n) = v.as_u64() else {
        return refuse(v.to_string());
    };
    if ethereum {
        return refuse(format!(
            "{n} (not allowed on a genesis with Ethereum rules)"
        ));
    }
    if !cfg!(feature = "pq-devnet") {
        return refuse(format!("{n} (this build has no pq-devnet feature)"));
    }
    if !matches!(consensus, ForkBlock::At(c) if n > c) || epoch == 0 || !n.is_multiple_of(epoch) {
        return refuse(format!(
            "{n} (must be a multiple of the epoch {epoch} after {} {consensus:?})",
            crate::PQ_CONSENSUS_BLOCK_KEY
        ));
    }
    Ok(ForkBlock::At(n))
}

/// The optional minimum rule of the readiness gate ([`crate::PQ_READINESS_RULE_KEY`]).
#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawReadinessRule {
    min_registered: Option<u64>,
    floor: Option<u64>,
    last_start_block: Option<u64>,
}

/// The readiness gate of a genesis `config` ([`crate::PqReadiness`]): the `pqReadinessBlock` row (null
/// or absent is none) and its optional `pqReadinessRule`, which needs the row. Refused on chain ids 50
/// and 51, on an Ethereum genesis, in a build without the `pq-devnet` feature, and unless the row is a
/// multiple of the epoch at or after `pqConsensusBlock` (`consensus`). The rule's floor is at least 1,
/// and its `lastStartBlock` a multiple of the epoch at or after the row.
fn parse_pq_readiness(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
    consensus: ForkBlock,
    epoch: u64,
) -> Result<Option<crate::PqReadiness>, Error> {
    let (key, rule_key) = (crate::PQ_READINESS_BLOCK_KEY, crate::PQ_READINESS_RULE_KEY);
    let rule = config.get(rule_key).filter(|v| !v.is_null());
    let Some(v) = config.get(key).filter(|v| !v.is_null()) else {
        return match rule {
            None => Ok(None),
            Some(_) => Err(Error::invalid(rule_key, &format!("set without {key}"))),
        };
    };
    let refuse = |why: String| Err(Error::invalid(key, &why));
    let Some(block) = v.as_u64() else {
        return refuse(v.to_string());
    };
    if matches!(chain_id, 50 | 51) {
        return refuse(format!("{block} (not allowed on chain id {chain_id})"));
    }
    if ethereum {
        return refuse(format!(
            "{block} (not allowed on a genesis with Ethereum rules)"
        ));
    }
    if !cfg!(feature = "pq-devnet") {
        return refuse(format!("{block} (this build has no pq-devnet feature)"));
    }
    let on_epoch = |n: u64| epoch != 0 && n.is_multiple_of(epoch);
    if !matches!(consensus, ForkBlock::At(c) if block >= c) || !on_epoch(block) {
        return refuse(format!(
            "{block} (must be a multiple of the epoch {epoch} at or after {} {consensus:?})",
            crate::PQ_CONSENSUS_BLOCK_KEY
        ));
    }
    let raw: RawReadinessRule = match rule {
        None => RawReadinessRule::default(),
        Some(r) => serde_json::from_value(r.clone())
            .map_err(|e| Error::invalid(rule_key, &e.to_string()))?,
    };
    let floor = raw.floor.unwrap_or(crate::PqReadiness::DEFAULT_FLOOR);
    if floor == 0 {
        return Err(Error::invalid(rule_key, "floor 0 (at least 1)"));
    }
    if let Some(h) = raw.last_start_block {
        if h < block || !on_epoch(h) {
            return Err(Error::invalid(
                rule_key,
                &format!("lastStartBlock {h} (must be a multiple of the epoch {epoch} at or after {key} {block})"),
            ));
        }
    }
    Ok(Some(crate::PqReadiness {
        block,
        min_registered: raw.min_registered,
        floor,
        last_start_block: raw.last_start_block,
    }))
}

impl ChainSpec {
    /// The `pqStrictBlock` row: null or absent is never. Refused on chain ids 50 and 51, on
    /// Ethereum rules, without the `pq-devnet` feature, before `pqConsensusBlock` (or without it),
    /// and off an epoch boundary.
    fn parse_pq_strict_row(
        &self,
        config: &serde_json::Map<String, Value>,
        chain_id: u64,
        ethereum: bool,
    ) -> Result<ForkBlock, Error> {
        let key = crate::PQ_STRICT_BLOCK_KEY;
        let Some(v) = config.get(key) else {
            return Ok(ForkBlock::Never);
        };
        let refuse = |why: String| Err(Error::invalid(key, &why));
        if matches!(chain_id, 50 | 51) {
            return refuse(format!("{v} (not allowed on chain id {chain_id})"));
        }
        if v.is_null() {
            return Ok(ForkBlock::Never);
        }
        let Some(n) = v.as_u64() else {
            return refuse(v.to_string());
        };
        if ethereum {
            return refuse(format!(
                "{n} (not allowed on a genesis with Ethereum rules)"
            ));
        }
        if !cfg!(feature = "pq-devnet") {
            return refuse(format!("{n} (this build has no pq-devnet feature)"));
        }
        match self.pq_consensus_block {
            ForkBlock::At(c) if n >= c => {}
            c => {
                return refuse(format!(
                    "{n} (must be at or after {} {c:?})",
                    crate::PQ_CONSENSUS_BLOCK_KEY
                ))
            }
        }
        if self.xdpos.epoch == 0 || n % self.xdpos.epoch != 0 {
            return refuse(format!(
                "{n} (must be a multiple of the epoch {})",
                self.xdpos.epoch
            ));
        }
        Ok(ForkBlock::At(n))
    }

    /// Sets the PQ rows of `config` ([`parse_pq_rows`]) and checks explicit ones.
    fn apply_pq_rows(
        &mut self,
        config: &serde_json::Map<String, Value>,
        chain_id: u64,
        ethereum: bool,
    ) -> Result<(), Error> {
        match parse_pq_rows(config, chain_id, ethereum)? {
            (Some(rows), _) => {
                (self.pq_block, self.pq_consensus_block) = rows;
                self.check_pq_rows()?;
            }
            (None, on) => self.set_pq_devnet(on),
        }
        self.pq_tx_block = parse_pq_tx_row(config, chain_id, ethereum)?;
        self.pq_fixed_verify_block =
            parse_pq_fixed_verify_row(config, chain_id, ethereum, self.pq_tx_block)?;
        self.pq_verify_block = parse_pq_verify_row(config, chain_id, ethereum)?;
        self.pq_v05_stage1_block =
            parse_pq_v05_stage_row(config, crate::PQ_V05_STAGE1_BLOCK_KEY, chain_id, ethereum)?;
        self.pq_v05_stage2_block =
            parse_pq_v05_stage_row(config, crate::PQ_V05_STAGE2_BLOCK_KEY, chain_id, ethereum)?;
        self.pq_v05_stage3_block =
            parse_pq_v05_stage_row(config, crate::PQ_V05_STAGE3_BLOCK_KEY, chain_id, ethereum)?;
        self.pq_v05_stage4_block =
            parse_pq_v05_stage_row(config, crate::PQ_V05_STAGE4_BLOCK_KEY, chain_id, ethereum)?;
        self.pq_registry_upgrade_block =
            if config.contains_key(crate::PQ_REGISTRY_UPGRADE_BLOCK_KEY) {
                parse_pq_v05_stage_row(
                    config,
                    crate::PQ_REGISTRY_UPGRADE_BLOCK_KEY,
                    chain_id,
                    ethereum,
                )?
            } else {
                ForkBlock::Never
            };
        self.pq_registry_v2_upgrade_block =
            if config.contains_key(crate::PQ_REGISTRY_V2_UPGRADE_BLOCK_KEY) {
                parse_pq_v05_stage_row(
                    config,
                    crate::PQ_REGISTRY_V2_UPGRADE_BLOCK_KEY,
                    chain_id,
                    ethereum,
                )?
            } else {
                ForkBlock::Never
            };
        self.pq_verify_extended_block = if config.contains_key(crate::PQ_VERIFY_EXTENDED_BLOCK_KEY)
        {
            parse_pq_v05_stage_row(
                config,
                crate::PQ_VERIFY_EXTENDED_BLOCK_KEY,
                chain_id,
                ethereum,
            )?
        } else {
            ForkBlock::Never
        };
        check_pq_v05_stages(
            self.pq_v05_stage1_block,
            self.pq_v05_stage2_block,
            self.pq_v05_stage3_block,
            self.pq_v05_stage4_block,
            self.pq_verify_block,
        )?;
        self.pq_v05_equivocation_policy =
            parse_pq_v05_equivocation_policy(config, chain_id, ethereum)?;
        self.pq_backup_switch_block = parse_pq_backup_row(
            config,
            chain_id,
            ethereum,
            self.pq_consensus_block,
            self.xdpos.epoch,
        )?;
        self.pq_strict_block = self.parse_pq_strict_row(config, chain_id, ethereum)?;
        if let (ForkBlock::At(t), p) = (self.pq_tx_block, self.pq_block) {
            if !matches!(p, ForkBlock::At(p) if p < t) {
                return Err(Error::invalid(
                    crate::PQ_TX_BLOCK_KEY,
                    &format!("{t} (must be after {} {p:?})", crate::PQ_BLOCK_KEY),
                ));
            }
        }
        self.pq_readiness = parse_pq_readiness(
            config,
            chain_id,
            ethereum,
            self.pq_consensus_block,
            self.xdpos.epoch,
        )?;
        Ok(())
    }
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

    /// The policy row of the genesis `json` checked against this build's scheme table by the same
    /// function the node runs at start ([`crate::PqPolicy::from_value`]), without the feature gate,
    /// so a build without PQ features can check a row too. `None`: the genesis has no row. The rest
    /// of the genesis must load in this build.
    pub fn check_pq_policy_json(json: &str) -> Result<Option<crate::PqPolicy>, Error> {
        let mut file: Value = serde_json::from_str(json)?;
        let Some(top) = file.as_object_mut() else {
            return Err(Error::MissingConfig("config"));
        };
        crate::genesis::fold_keys(top, crate::genesis::GENESIS_KEYS)?;
        let config = top
            .get_mut("config")
            .and_then(Value::as_object_mut)
            .ok_or(Error::MissingConfig("config"))?;
        fold_config_keys(config)?;
        let Some(row) = config.remove(crate::PQ_POLICY_KEY) else {
            return Ok(None);
        };
        let spec = Self::from_genesis_json(&file.to_string())?;
        if spec.ethereum_rules {
            return Err(Error::invalid(
                crate::PQ_POLICY_KEY,
                "not allowed on a genesis with Ethereum rules",
            ));
        }
        parse_pq_policy(&row, &spec).map(Some)
    }

    /// Read the PQ and Bogota frame-account rows (`bogotaTime`, `xdcFrameFeeRule`,
    /// `xoneLeanSphincsSet`) of a genesis paired with an external private fork table (`--chainspec`)
    /// into `self`, the table's spec: the same keys and rules as [`Self::from_genesis_json`].
    pub fn read_pq_rows_from_genesis(
        &mut self,
        json: &str,
        genesis: &Genesis,
    ) -> Result<(), Error> {
        let mut file: Value = serde_json::from_str(json)?;
        let Some(top) = file.as_object_mut() else {
            return Ok(());
        };
        crate::genesis::fold_keys(top, &["config"])?;
        let Some(config) = top.get_mut("config").and_then(Value::as_object_mut) else {
            return Ok(());
        };
        crate::genesis::fold_keys(config, &[crate::PQ_PROFILE_KEY, crate::PQ_POLICY_KEY])?;
        for key in [crate::PQ_PROFILE_KEY, crate::PQ_POLICY_KEY] {
            if config.contains_key(key) {
                return Err(Error::invalid(
                    key,
                    "not read from a genesis paired with a --chainspec table",
                ));
            }
        }
        refuse_unknown_pq_keys(config)?;
        const XONE_EXTRA_GENESIS_ROWS: [&str; 6] = [
            crate::WIDE_BALANCE_FIX_KEY,
            crate::COINBASE_OWNER_PER_TX_KEY,
            crate::RECEIPT_GAS_FIX_KEY,
            crate::EIP7997_FACTORY_KEY,
            crate::RESTRICTED_ECRECOVER_KEY,
            crate::SET_SELF_DELEGATE_KEY,
        ];
        crate::genesis::fold_keys(config, &PQ_DEVNET_ROWS)?;
        crate::genesis::fold_keys(config, &BOGOTA_GENESIS_ROWS)?;
        crate::genesis::fold_keys(config, &XONE_EXTRA_GENESIS_ROWS)?;
        let has_pq = PQ_DEVNET_ROWS.iter().any(|k| config.contains_key(*k));
        let has_bogota = BOGOTA_GENESIS_ROWS.iter().any(|k| config.contains_key(*k));
        let has_xone = XONE_EXTRA_GENESIS_ROWS
            .iter()
            .any(|k| config.contains_key(*k));
        if !has_pq && !has_bogota && !has_xone {
            return Ok(());
        }
        fold_config_keys(config)?;
        let table_chain_id = self.chain_id;
        let chain_id = config.get("chainId").and_then(Value::as_u64);
        let effective_chain_id = if matches!(table_chain_id, 50 | 51) {
            table_chain_id
        } else {
            chain_id.unwrap_or(table_chain_id)
        };
        let ethereum = rules_of(genesis.extra_data.len(), config)?.is_some();
        if has_pq {
            self.apply_pq_rows(config, effective_chain_id, ethereum)?;
            if cfg!(feature = "pq-devnet") && self.pq_v05_stage1_block != ForkBlock::Never {
                self.pq_v05_deadline1_block = pq_v05_genesis_deadline1(genesis);
            }
            if self.pq_devnet() && chain_id != Some(table_chain_id) {
                return Err(Error::invalid(
                    crate::PQ_DEVNET_KEY,
                    &format!("set, but config.chainId must match --chainspec ({table_chain_id})"),
                ));
            }
        }
        if has_bogota {
            if let Some(t) = config.get("bogotaTime") {
                // An XDC devnet takes `bogotaTime` alone (EIP-8141 frame transactions); other
                // Ethereum time keys stay ignored here, matching `from_genesis_json`.
                let only = serde_json::Map::from_iter([("bogotaTime".to_string(), t.clone())]);
                self.eip7910 = crate::eip7910::from_config(&only);
            }
            self.frame_fee_burn = xdc_frame_fee_rule(config, effective_chain_id, ethereum)?;
            self.lean_sphincs_160 = lean_sphincs_set(config, effective_chain_id)?;
        }
        if has_xone {
            self.apply_xone_extra_rows(config, effective_chain_id, ethereum)?;
        }
        Ok(())
    }

    /// Apply xOne-only genesis fork rows using the same rules in both `from_genesis_json` and
    /// `read_pq_rows_from_genesis`.
    fn apply_xone_extra_rows(
        &mut self,
        config: &serde_json::Map<String, Value>,
        chain_id: u64,
        ethereum: bool,
    ) -> Result<(), Error> {
        let xone_row = |key: &'static str, default: ForkBlock| match config.get(key) {
            None => Ok(default),
            Some(Value::Null) => Ok(ForkBlock::Never),
            Some(v) => v
                .as_u64()
                .map(ForkBlock::At)
                .ok_or_else(|| Error::invalid(key, &v.to_string())),
        };
        if matches!(chain_id, 50 | 51) {
            for key in [
                crate::WIDE_BALANCE_FIX_KEY,
                crate::COINBASE_OWNER_PER_TX_KEY,
                crate::EIP7997_FACTORY_KEY,
                crate::RECEIPT_GAS_FIX_KEY,
            ] {
                if let Some(v) = config.get(key) {
                    return Err(Error::invalid(
                        key,
                        &format!("{v} (not allowed on chain id {chain_id})"),
                    ));
                }
            }
        }
        self.wide_balance_fix = xone_row(crate::WIDE_BALANCE_FIX_KEY, self.wide_balance_fix)?;
        self.coinbase_owner_per_tx =
            xone_row(crate::COINBASE_OWNER_PER_TX_KEY, self.coinbase_owner_per_tx)?;
        self.receipt_gas_fix = xone_row(crate::RECEIPT_GAS_FIX_KEY, self.receipt_gas_fix)?;
        if config.contains_key(crate::EIP7997_FACTORY_KEY) {
            let row = xone_row(crate::EIP7997_FACTORY_KEY, ForkBlock::Never)?;
            // the install is an Amsterdam rule: a block before Amsterdam, or any block while
            // Amsterdam is not scheduled, would install the factory under pre-Amsterdam rules
            if let ForkBlock::At(n) = row {
                if !matches!(self.amsterdam, ForkBlock::At(a) if n >= a) {
                    return Err(Error::invalid(
                        crate::EIP7997_FACTORY_KEY,
                        &format!("{n} (must be null or a block at or after amsterdamBlock)"),
                    ));
                }
            }
            self.eip7997_factory = Some(row);
        }
        if config.contains_key(crate::RESTRICTED_ECRECOVER_KEY) {
            self.restricted_ecrecover = parse_prague_devnet_row(
                config,
                crate::RESTRICTED_ECRECOVER_KEY,
                chain_id,
                ethereum,
                self.prague,
            )?;
        }
        if config.contains_key(crate::SET_SELF_DELEGATE_KEY) {
            self.set_self_delegate = parse_prague_devnet_row(
                config,
                crate::SET_SELF_DELEGATE_KEY,
                chain_id,
                ethereum,
                self.prague,
            )?;
        }
        Ok(())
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
            pq_policy_row(
                config,
                config.get("chainId").and_then(Value::as_u64).unwrap_or(0),
                true,
            )?;
            pq_profile_row(
                config,
                config.get("chainId").and_then(Value::as_u64).unwrap_or(0),
                true,
                false,
            )?;
            if PQ_DEVNET_ROWS.iter().any(|k| config.contains_key(*k)) {
                let chain_id = config
                    .get("chainId")
                    .and_then(Value::as_u64)
                    .ok_or(Error::MissingConfig("chainId"))?;
                parse_pq_rows(config, chain_id, true)?;
                parse_pq_tx_row(config, chain_id, true)?;
                parse_pq_fixed_verify_row(config, chain_id, true, ForkBlock::Never)?;
                parse_pq_verify_row(config, chain_id, true)?;
                for key in [
                    crate::PQ_V05_STAGE1_BLOCK_KEY,
                    crate::PQ_V05_STAGE2_BLOCK_KEY,
                    crate::PQ_V05_STAGE3_BLOCK_KEY,
                    crate::PQ_V05_STAGE4_BLOCK_KEY,
                ] {
                    parse_pq_v05_stage_row(config, key, chain_id, true)?;
                }
                parse_pq_backup_row(config, chain_id, true, ForkBlock::Never, 0)?;
                parse_pq_readiness(config, chain_id, true, ForkBlock::Never, 0)?;
                parse_pq_v05_equivocation_policy(config, chain_id, true)?;
            }
            let chain_id = config.get("chainId").and_then(Value::as_u64).unwrap_or(0);
            for key in [
                crate::RESTRICTED_ECRECOVER_KEY,
                crate::SET_SELF_DELEGATE_KEY,
            ] {
                parse_prague_devnet_row(config, key, chain_id, true, ForkBlock::Never)?;
            }
            xdc_frame_fee_rule(config, chain_id, true)?;
            let lean_sphincs_160 = lean_sphincs_set(config, chain_id)?;
            let mut spec = Self::from_ethereum_genesis_json(json)?;
            spec.lean_sphincs_160 = lean_sphincs_160;
            return Ok(spec);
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
            crate::EIP7997_FACTORY_KEY,
            crate::PQ_BLOCK_KEY,
            crate::PQ_CONSENSUS_BLOCK_KEY,
            crate::PQ_TX_BLOCK_KEY,
            crate::PQ_FIXED_VERIFY_BLOCK_KEY,
            crate::PQ_VERIFY_BLOCK_KEY,
            crate::PQ_V05_STAGE1_BLOCK_KEY,
            crate::PQ_V05_STAGE2_BLOCK_KEY,
            crate::PQ_V05_STAGE3_BLOCK_KEY,
            crate::PQ_V05_STAGE4_BLOCK_KEY,
            crate::PQ_BACKUP_SWITCH_BLOCK_KEY,
            crate::PQ_STRICT_BLOCK_KEY,
            crate::PQ_READINESS_BLOCK_KEY,
            crate::RESTRICTED_ECRECOVER_KEY,
            crate::SET_SELF_DELEGATE_KEY,
            crate::RECEIPT_GAS_FIX_KEY,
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
        // the built-in networks' rows are fixed (a copy of a public genesis names none of these)
        if matches!(spec.chain_id, 50 | 51) {
            for key in [
                crate::WIDE_BALANCE_FIX_KEY,
                crate::COINBASE_OWNER_PER_TX_KEY,
                crate::EIP7997_FACTORY_KEY,
                crate::RECEIPT_GAS_FIX_KEY,
            ] {
                if let Some(v) = config.get(key) {
                    return Err(Error::invalid(
                        key,
                        &format!("{v} (not allowed on chain id {})", spec.chain_id),
                    ));
                }
            }
        }
        spec.wide_balance_fix = xone_row(crate::WIDE_BALANCE_FIX_KEY, spec.wide_balance_fix)?;
        spec.coinbase_owner_per_tx =
            xone_row(crate::COINBASE_OWNER_PER_TX_KEY, spec.coinbase_owner_per_tx)?;
        spec.receipt_gas_fix = xone_row(crate::RECEIPT_GAS_FIX_KEY, spec.receipt_gas_fix)?;
        if config.contains_key(crate::EIP7997_FACTORY_KEY) {
            let row = xone_row(crate::EIP7997_FACTORY_KEY, ForkBlock::Never)?;
            // the install is an Amsterdam rule: a block before Amsterdam, or any block while
            // Amsterdam is not scheduled, would install the factory under pre-Amsterdam rules
            if let ForkBlock::At(n) = row {
                if !matches!(spec.amsterdam, ForkBlock::At(a) if n >= a) {
                    return Err(Error::invalid(
                        crate::EIP7997_FACTORY_KEY,
                        &format!("{n} (must be null or a block at or after amsterdamBlock)"),
                    ));
                }
            }
            spec.eip7997_factory = Some(row);
        }
        spec.restricted_ecrecover = parse_prague_devnet_row(
            config,
            crate::RESTRICTED_ECRECOVER_KEY,
            spec.chain_id,
            ethereum,
            spec.prague,
        )?;
        spec.set_self_delegate = parse_prague_devnet_row(
            config,
            crate::SET_SELF_DELEGATE_KEY,
            spec.chain_id,
            ethereum,
            spec.prague,
        )?;
        spec.xdpos.subnet = subnet;
        spec.xdpos.network_name = network_name;
        // the reward code refuses a zero foundation wallet at the second reward checkpoint (block
        // 1800 at epoch 900): refuse it at load, where it costs nothing. An Ethereum
        // genesis pays no XDPoS reward.
        if !ethereum {
            spec.xdpos.validate()?;
        }
        // before the devnet rows, so that a profile beside them is refused under its own key
        let profile_row = pq_profile_row(config, spec.chain_id, ethereum, subnet)?;
        #[cfg(feature = "pq-profiles-lab")]
        {
            let profile = profile_row
                .map(|v| parse_pq_profile(v, &spec))
                .transpose()?;
            spec.pq_profile = profile;
        }
        #[cfg(not(feature = "pq-profiles-lab"))]
        let _ = profile_row; // present rows were refused above
        spec.apply_pq_rows(config, spec.chain_id, ethereum)?;
        if cfg!(feature = "pq-devnet") && spec.pq_v05_stage1_block != ForkBlock::Never {
            spec.pq_v05_deadline1_block = pq_v05_genesis_deadline1(&genesis);
        }
        spec.pq_policy = pq_policy_row(config, spec.chain_id, ethereum)?
            .map(|v| parse_pq_policy(v, &spec))
            .transpose()?;
        // the genesis profile row is the lab form of the policy's consensus pair: both name one pair
        #[cfg(feature = "pq-profiles-lab")]
        if let (Some(profile), Some(policy)) = (&spec.pq_profile, &spec.pq_policy) {
            let same = matches!(
                (profile.pair, policy.consensus.pair),
                (
                    crate::PqPair::EcdsaLeanXmss,
                    crate::PolicyPair::EcdsaLeanXmss
                ) | (crate::PqPair::EcdsaMlDsa65, crate::PolicyPair::EcdsaMlDsa65)
            );
            if !same {
                return Err(Error::invalid(
                    crate::PQ_POLICY_KEY,
                    &format!(
                        "consensus.pair {} differs from the {} pair {:?}",
                        policy.consensus.pair.name(),
                        crate::PQ_PROFILE_KEY,
                        profile.pair
                    ),
                ));
            }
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
            xdc_frame_fee_rule(config, spec.chain_id, true)?;
            spec.lean_sphincs_160 = lean_sphincs_set(config, spec.chain_id)?;
            spec.eip8151_base_2800_time =
                crate::ethereum::eip8151_base_2800_time(config, spec.chain_id, true)?;
            spec.eip8131_time = crate::ethereum::eip8131_time(config, spec.chain_id, true)?;
            spec.eip3298_time = crate::ethereum::eip3298_time(config, spec.chain_id, true)?;
            spec.eip7709_time = crate::ethereum::eip7709_time(config, spec.chain_id, true)?;
            spec.eip8116_time = crate::ethereum::eip8116_time(config, spec.chain_id, true)?;
        } else {
            if let Some(t) = config.get("bogotaTime") {
                // An XDC devnet takes `bogotaTime` alone (EIP-8141 frame transactions); no
                // built-in XDC genesis sets it, and the other Ethereum time keys stay ignored here
                let only = serde_json::Map::from_iter([("bogotaTime".to_string(), t.clone())]);
                spec.eip7910 = crate::eip7910::from_config(&only);
            }
            // refused here: XDC keeps its restrictedEcrecoverBlock price
            crate::ethereum::eip8151_base_2800_time(config, spec.chain_id, false)?;
            spec.frame_fee_burn = xdc_frame_fee_rule(config, spec.chain_id, false)?;
            spec.lean_sphincs_160 = lean_sphincs_set(config, spec.chain_id)?;
            // refused here: EIP-8131 is a delta on Ethereum's Amsterdam floor
            crate::ethereum::eip8131_time(config, spec.chain_id, false)?;
            // refused here: EIP-3298 is a delta on Ethereum's Amsterdam gas rules
            crate::ethereum::eip3298_time(config, spec.chain_id, false)?;
            // refused here: EIP-7709 is an Ethereum-rules devnet row
            crate::ethereum::eip7709_time(config, spec.chain_id, false)?;
            // refused here: EIP-8116 is an Ethereum-rules devnet row
            crate::ethereum::eip8116_time(config, spec.chain_id, false)?;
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

/// The total difficulty geth-XDC stores at the XDPoS V2 switch block of a public network, as
/// `(genesis hash, switch block, switch block hash, total difficulty)`. geth-XDC accumulates TD from
/// genesis as `td(n) = td(n - 1) + difficulty(n)` (`xdcTDBackfill`); V1 difficulty varies per block,
/// so its sum is pinned here, and every V2 block has difficulty 1 (checked by header
/// verification). Read on 4 Dec 2026 with `eth_getBlockByNumber` from the public geth-XDC RPCs
/// (`erpc.xinfin.network` and `rpc.xinfin.network` agree for mainnet; `erpc.apothem.network`);
/// block `switch + 1` reported `td + 1` on each.
pub const V2_SWITCH_TD: [(B256, u64, B256, u64); 2] = [
    (
        b256!("4a9d748bd78a8d0385b67788c2435dcdb914f98a96250b68863a1f8b7642d6b1"),
        80_370_000,
        b256!("83b8e385682ca0faa29e0cc4dbf7de08512ec36bc7d4f0cf173ca5a6dbf034dc"),
        7_423_991_484,
    ),
    (
        b256!("bdea512b4f12ff1135ec92c00dc047ffb93890c2ea1aa0eefe9b013d80640075"),
        56_828_700,
        b256!("5ac967a20d0826edb4e50d0d6ceb6c2f3ae3356b43b28b307756e42e0bd35905"),
        313_165_935,
    ),
];

/// The pinned total difficulty at block `n` of the chain with genesis `genesis`: the switch TD plus
/// one per V2 block after it. `None` for another chain or a block before the switch.
pub fn v2_total_difficulty(genesis: B256, n: u64) -> Option<u64> {
    let (_, switch, _, td) = V2_SWITCH_TD.iter().find(|(g, ..)| *g == genesis)?;
    td.checked_add(n.checked_sub(*switch)?)
}
