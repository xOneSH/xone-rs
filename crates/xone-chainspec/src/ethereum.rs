//! Built-in public Ethereum networks, selected by `--chain mainnet|sepolia|hoodi`.
//!
//! These are not members of [`Network`]: that enum is XDC-only, and
//! `--network mainnet` remains XDC chain 50. Official hashes and fork
//! schedules are asserted against geth `params/config.go` and
//! `params/chainspecs` (see `genesis/ethereum/SOURCE.md`).

use std::str::FromStr;

use alloy_primitives::{address, b256, Address, B256, U256};
use serde_json::Value;

use crate::{eip7910, ChainSpec, Effective, Error, ForkBlock, ForkSchedule, Genesis, XdposConfig};

/// Public Ethereum execution-layer network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EthereumNetwork {
    Mainnet,
    Sepolia,
    Hoodi,
}

impl EthereumNetwork {
    pub const ALL: [Self; 3] = [Self::Mainnet, Self::Sepolia, Self::Hoodi];
    pub const NAMES: [&'static str; 3] = ["mainnet", "sepolia", "hoodi"];

    pub fn name(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Sepolia => "sepolia",
            Self::Hoodi => "hoodi",
        }
    }

    /// Execution chain id and network id (the same value on these three networks).
    pub fn chain_id(self) -> u64 {
        match self {
            Self::Mainnet => 1,
            Self::Sepolia => 11_155_111,
            Self::Hoodi => 560_048,
        }
    }

    /// Official genesis hash from geth `params/config.go`.
    pub fn official_genesis_hash(self) -> B256 {
        match self {
            Self::Mainnet => {
                b256!("d4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3")
            }
            Self::Sepolia => {
                b256!("25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9")
            }
            Self::Hoodi => {
                b256!("bbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b")
            }
        }
    }

    pub fn genesis_json(self) -> &'static str {
        match self {
            Self::Mainnet => include_str!("../genesis/ethereum/mainnet.json"),
            Self::Sepolia => include_str!("../genesis/ethereum/sepolia.json"),
            Self::Hoodi => include_str!("../genesis/ethereum/hoodi.json"),
        }
    }

    pub fn genesis(self) -> Result<Genesis, Error> {
        Genesis::from_json(self.genesis_json())
    }

    pub fn spec(self) -> Result<ChainSpec, Error> {
        ChainSpec::from_ethereum_genesis_json(self.genesis_json())
    }
}

impl FromStr for EthereumNetwork {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|n| n.name() == s)
            .ok_or_else(|| Error::UnknownNetwork(s.to_owned()))
    }
}

impl ChainSpec {
    /// Load an official (or Hive-style) Ethereum genesis: no XDPoS table, no
    /// XDC TIP rows. All XDC forks stay [`ForkBlock::Never`]. `ethereum_rules`
    /// is on.
    pub fn from_ethereum_genesis_json(json: &str) -> Result<Self, Error> {
        let file: Value = serde_json::from_str(json)?;
        let config = file
            .get("config")
            .and_then(Value::as_object)
            .ok_or(Error::MissingConfig("config"))?;
        let genesis = Genesis::from_json(json)?;
        let fork = |key: &str| match qty(config.get(key)) {
            Some(n) => ForkBlock::At(n),
            None => ForkBlock::Never,
        };
        // EIP-1559 is London on public Ethereum (no separate eip1559Block).
        let london = fork("londonBlock");
        let constantinople = fork("constantinopleBlock");
        let istanbul = fork("istanbulBlock");
        let petersburg = if config.contains_key("petersburgBlock") {
            fork("petersburgBlock")
        } else {
            constantinople
        };
        let never = Effective {
            constantinople,
            eip1559: london,
            gas50x: ForkBlock::Never,
            istanbul,
            petersburg,
            tip2019: ForkBlock::Never,
            tip_no_halving_mn_reward: ForkBlock::Never,
            tip_randomize: ForkBlock::Never,
            tip_signing: ForkBlock::Never,
            tip_trc21_fee: ForkBlock::Never,
            tip_xdcx: ForkBlock::Never,
            tip_xdcx_cancellation_fee: ForkBlock::Never,
            tip_xdcx_miner_disable: ForkBlock::Never,
            tip_xdcx_receiver_disable: ForkBlock::Never,
        };
        let chain_id = qty(config.get("chainId")).ok_or(Error::MissingConfig("chainId"))?;
        let ts = genesis.timestamp;
        let mut spec = Self {
            chain_id,
            homestead: fork("homesteadBlock"),
            eip150: fork("eip150Block"),
            eip155: fork("eip155Block"),
            eip158: fork("eip158Block"),
            byzantium: fork("byzantiumBlock"),
            constantinople,
            petersburg,
            istanbul,
            berlin: fork("berlinBlock"),
            london,
            eip1559: london,
            cancun: fork("cancunBlock"),
            prague: fork("pragueBlock"),
            osaka: fork("osakaBlock"),
            amsterdam: fork("amsterdamBlock"),
            tip_fixed_reward: ForkBlock::Never,
            tip_upgrade_penalty: ForkBlock::Never,
            tip_proportional_reward: ForkBlock::Never,
            gas2500x: ForkBlock::Never,
            dynamic_gas_limit: ForkBlock::Never,
            signing_tx_bound: ForkBlock::Never,
            validator_order: ForkBlock::Never,
            parole_dedup: ForkBlock::Never,
            tip_signing: ForkBlock::Never,
            tip2019: ForkBlock::Never,
            tip_randomize: ForkBlock::Never,
            tip_increase_masternodes: ForkBlock::Never,
            denylist: ForkBlock::Never,
            tip_no_halving_mn_reward: ForkBlock::Never,
            tip_xdcx: ForkBlock::Never,
            tip_xdcx_lending: ForkBlock::Never,
            tip_xdcx_cancellation_fee: ForkBlock::Never,
            tip_trc21_fee: ForkBlock::Never,
            gas50x: ForkBlock::Never,
            tip_xdcx_miner_disable: ForkBlock::Never,
            tip_xdcx_receiver_disable: ForkBlock::Never,
            tip_epoch_halving: ForkBlock::Never,
            merge: fork("mergeNetsplitBlock"),
            shanghai: fork("shanghaiBlock"),
            effective: never,
            xdpos: disabled_xdpos(),
            genesis_hash: B256::ZERO,
            genesis_state_root: genesis.state_root(),
            ethereum_rules: true,
            eip7910: eip7910::from_config(config),
            fork_schedule: ForkSchedule::from_config(&Value::Object(config.clone()), ts),
            trc21_issuer: None,
            zero_nonce_storage_accounts: zero_nonce_accounts(config)?,
            wide_balance_fix: ForkBlock::Never,
            coinbase_owner_per_tx: ForkBlock::Never,
            eip7997_factory: None,
            pq_block: ForkBlock::Never,
            pq_consensus_block: ForkBlock::Never,
            pq_tx_block: ForkBlock::Never,
            pq_fixed_verify_block: ForkBlock::Never,
            pq_verify_block: ForkBlock::Never,
            pq_v05_stage1_block: ForkBlock::Never,
            pq_v05_stage2_block: ForkBlock::Never,
            pq_v05_stage3_block: ForkBlock::Never,
            pq_v05_stage4_block: ForkBlock::Never,
            pq_registry_upgrade_block: ForkBlock::Never,
            pq_registry_v2_upgrade_block: ForkBlock::Never,
            pq_verify_extended_block: ForkBlock::Never,
            pq_v05_deadline1_block: 0,
            pq_backup_switch_block: ForkBlock::Never,
            pq_readiness: None,
            pq_strict_block: ForkBlock::Never,
            restricted_ecrecover: ForkBlock::Never,
            set_self_delegate: ForkBlock::Never,
            receipt_gas_fix: ForkBlock::Never,
            frame_fee_burn: true,
            lean_sphincs_160: false,
            eip8151_base_2800_time: eip8151_base_2800_time(config, chain_id, true)?,
            eip8131_time: eip8131_time(config, chain_id, true)?,
            eip3298_time: eip3298_time(config, chain_id, true)?,
            eip7709_time: eip7709_time(config, chain_id, true)?,
            eip8116_time: eip8116_time(config, chain_id, true)?,
            #[cfg(feature = "pq-profiles-lab")]
            pq_profile: None,
            pq_policy: None,
            pq_v05_equivocation_policy: crate::PqEquivocationPolicy::DISABLED,
        };
        spec.genesis_hash = genesis.hash(&spec)?;
        Ok(spec)
    }
}

/// Chain ids that never take a devnet EIP row such as [`crate::EIP8131_TIME_KEY`]: Ethereum mainnet,
/// Sepolia, Holesky and Hoodi, and XDC mainnet and Apothem.
pub const NO_DEVNET_EIP_ROWS: [u64; 6] = [1, 11_155_111, 17_000, 560_048, 50, 51];

/// [`crate::EIP8131_TIME_KEY`] of a genesis `config`: the timestamp from which EIP-8131 applies, or
/// `None` when the key is absent or null. Only on an Ethereum-rules devnet (`ethereum`) whose
/// `amsterdamTime` is set and not later; refused on [`NO_DEVNET_EIP_ROWS`]. The EIP is a delta on
/// the EIP-2780, 7976 and 7981 floor, which xOneRS ships with Amsterdam.
pub(crate) fn eip8131_time(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<Option<u64>, Error> {
    let key = crate::EIP8131_TIME_KEY;
    let Some(v) = config.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let bad = |why: &str| Err(Error::invalid(key, &format!("{v} ({why})")));
    if !ethereum || NO_DEVNET_EIP_ROWS.contains(&chain_id) {
        return bad("a devnet row: Ethereum-rules devnets only, never a public network or XDC");
    }
    let Some(t) = qty(Some(v)) else {
        return bad("a timestamp");
    };
    match qty(config.get("amsterdamTime")) {
        Some(a) if a <= t => Ok(Some(t)),
        Some(_) => bad("before amsterdamTime"),
        None => bad("needs amsterdamTime: EIP-8131 is a delta on the EIP-7976 and EIP-7981 floor"),
    }
}

/// [`crate::EIP3298_TIME_KEY`] of a genesis `config`: the timestamp from which EIP-3298 applies, or
/// `None` when the key is absent or null. Only on an Ethereum-rules devnet (`ethereum`) whose
/// `amsterdamTime` is set and not later; refused on [`NO_DEVNET_EIP_ROWS`]. The EIP is a delta on
/// EIP-2780, 7778, 8037 and 8038, which xOneRS ships with Amsterdam.
pub(crate) fn eip3298_time(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<Option<u64>, Error> {
    let key = crate::EIP3298_TIME_KEY;
    let Some(v) = config.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let bad = |why: &str| Err(Error::invalid(key, &format!("{v} ({why})")));
    if !ethereum || NO_DEVNET_EIP_ROWS.contains(&chain_id) {
        return bad("a devnet row: Ethereum-rules devnets only, never a public network or XDC");
    }
    let Some(t) = qty(Some(v)) else {
        return bad("a timestamp");
    };
    match qty(config.get("amsterdamTime")) {
        Some(a) if a <= t => Ok(Some(t)),
        Some(_) => bad("before amsterdamTime"),
        None => bad("needs amsterdamTime: EIP-3298 is a delta on EIP-8037 and EIP-8038"),
    }
}

/// [`crate::EIP8151_BASE_2800_TIME_KEY`] of a genesis `config`: the timestamp from which the EIP-8151
/// ECRECOVER base is 2,800, or `None` when the key is absent or null. Only on an Ethereum-rules
/// devnet (`ethereum`) whose `bogotaTime` is set and not later; refused on [`NO_DEVNET_EIP_ROWS`].
pub(crate) fn eip8151_base_2800_time(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<Option<u64>, Error> {
    let key = crate::EIP8151_BASE_2800_TIME_KEY;
    let Some(v) = config.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let bad = |why: &str| Err(Error::invalid(key, &format!("{v} ({why})")));
    if !ethereum || NO_DEVNET_EIP_ROWS.contains(&chain_id) {
        return bad("a devnet row: Ethereum-rules devnets only, never a public network or XDC");
    }
    let Some(t) = qty(Some(v)) else {
        return bad("a timestamp");
    };
    match qty(config.get("bogotaTime")) {
        Some(b) if b <= t => Ok(Some(t)),
        Some(_) => bad("before bogotaTime"),
        None => bad("needs bogotaTime: it changes the EIP-8151 ECRECOVER that Bogota adds"),
    }
}

/// [`crate::EIP8116_TIME_KEY`] of a genesis `config`: the timestamp from which EIP-8116 applies, or
/// `None` when the key is absent or null. Only on an Ethereum-rules devnet (`ethereum`) whose
/// `amsterdamTime` is set and not later; refused on [`NO_DEVNET_EIP_ROWS`].
pub(crate) fn eip8116_time(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<Option<u64>, Error> {
    let key = crate::EIP8116_TIME_KEY;
    let Some(v) = config.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let bad = |why: &str| Err(Error::invalid(key, &format!("{v} ({why})")));
    if !ethereum || NO_DEVNET_EIP_ROWS.contains(&chain_id) {
        return bad("a devnet row: Ethereum-rules devnets only, never a public network or XDC");
    }
    let Some(t) = qty(Some(v)) else {
        return bad("a timestamp");
    };
    match qty(config.get("amsterdamTime")) {
        Some(a) if a <= t => Ok(Some(t)),
        Some(_) => bad("before amsterdamTime"),
        None => bad("needs amsterdamTime: EIP-8116 changes the receipt of an Amsterdam block"),
    }
}

/// [`crate::EIP7709_TIME_KEY`] of a genesis `config`: the timestamp from which EIP-7709 applies, or `None` when
/// the key is absent or null. Only on an Ethereum-rules devnet (`ethereum`) whose `pragueTime` is set and
/// not later; refused on [`NO_DEVNET_EIP_ROWS`].
pub(crate) fn eip7709_time(
    config: &serde_json::Map<String, Value>,
    chain_id: u64,
    ethereum: bool,
) -> Result<Option<u64>, Error> {
    let key = crate::EIP7709_TIME_KEY;
    let Some(v) = config.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let bad = |why: &str| Err(Error::invalid(key, &format!("{v} ({why})")));
    if !ethereum || NO_DEVNET_EIP_ROWS.contains(&chain_id) {
        return bad("a devnet row: Ethereum-rules devnets only, never a public network or XDC");
    }
    let Some(t) = qty(Some(v)) else {
        return bad("a timestamp");
    };
    match qty(config.get("pragueTime")) {
        Some(a) if a <= t => Ok(Some(t)),
        Some(_) => bad("before pragueTime"),
        None => bad("needs pragueTime: EIP-7709 reads the EIP-2935 history contract"),
    }
}

/// Time forks an operator may move with `--override.<fork>`, in schedule order.
pub const OVERRIDE_FORKS: [&str; 7] =
    ["osaka", "bpo1", "bpo2", "bpo3", "bpo4", "bpo5", "amsterdam"];

/// One applied override: fork name, old time, new time.
pub type TimeChange = (String, Option<u64>, u64);

/// A genesis JSON with the time forks of `overrides` (`name -> unix seconds`) set, and each
/// change as `(name, old, new)`. Only for an Ethereum-rules genesis: an XDPoS config or chain id
/// 50 or 51 is refused. A time at or before the genesis time, or one that puts a fork before an
/// earlier one, is refused.
pub fn apply_time_overrides(
    json: &str,
    overrides: &std::collections::BTreeMap<String, u64>,
) -> Result<(String, Vec<TimeChange>), Error> {
    let mut v: Value = serde_json::from_str(json)?;
    let bad = |why: String| Error::InvalidValue {
        field: "override",
        value: why,
    };
    let config = v
        .get_mut("config")
        .and_then(Value::as_object_mut)
        .ok_or(Error::MissingConfig("config"))?;
    // the loader matches keys without regard to case, so the refusal does too
    if config.keys().any(|k| k.eq_ignore_ascii_case("XDPoS"))
        || matches!(qty(config.get("chainId")), Some(50 | 51))
    {
        return Err(bad(
            "fork time overrides are for Ethereum chains, not XDC".into()
        ));
    }
    let genesis_time = Genesis::from_json(json)?.timestamp;
    let mut changes = Vec::new();
    for (name, ts) in overrides {
        if !OVERRIDE_FORKS.contains(&name.as_str()) {
            return Err(bad(format!("unknown fork `{name}`")));
        }
        if *ts <= genesis_time {
            return Err(bad(format!(
                "{name}: {ts} is not after the genesis time {genesis_time}"
            )));
        }
        if name.starts_with("bpo")
            && !config
                .get("blobSchedule")
                .and_then(Value::as_object)
                .is_some_and(|o| o.contains_key(name))
        {
            return Err(bad(format!(
                "{name}: config.blobSchedule has no `{name}` entry"
            )));
        }
        let key = format!("{name}Time");
        let old = qty(config.get(&key));
        config.insert(key, Value::from(*ts));
        changes.push((name.clone(), old, *ts));
    }
    // schedule order, with the list of the EIP-7910 table. A set fork needs every earlier
    // non-BPO fork and, for a BPO, the BPO before it: geth refuses a gap.
    let order: Vec<&str> = crate::eip7910::TIME_FORKS.iter().map(|(k, _)| *k).collect();
    let mut prev: Option<(&str, u64)> = None;
    let mut unset: Option<&str> = None;
    for key in order {
        let Some(t) = qty(config.get(key)) else {
            if !key.starts_with("bpo") {
                unset = Some(key);
            }
            continue;
        };
        if let Some(gap) = unset {
            return Err(bad(format!("{key} is set but {gap} is not")));
        }
        if let Some(n) = key
            .strip_prefix("bpo")
            .and_then(|r| r[..1].parse::<u8>().ok())
        {
            if n > 1 && qty(config.get(&format!("bpo{}Time", n - 1))).is_none() {
                return Err(bad(format!("{key} is set but bpo{}Time is not", n - 1)));
            }
        }
        if let Some((pk, pt)) = prev.filter(|(_, pt)| *pt > t) {
            return Err(bad(format!("{key} {t} is before {pk} {pt}")));
        }
        prev = Some((key, t));
    }
    Ok((v.to_string(), changes))
}

/// `zeroNonceStorageAccounts` (EIP-8253): a list of addresses, empty when the key is absent.
fn zero_nonce_accounts(
    config: &serde_json::Map<String, Value>,
) -> Result<Vec<alloy_primitives::Address>, Error> {
    let bad = |v: &Value| Error::InvalidValue {
        field: "zeroNonceStorageAccounts",
        value: v.to_string(),
    };
    match config.get("zeroNonceStorageAccounts") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| bad(v))
            })
            .collect(),
        Some(v) => Err(bad(v)),
    }
}

/// XDPoS is never used on an Ethereum-rules chain. The producer is not started
/// without `--mine`, which `--chain` refuses.
fn disabled_xdpos() -> XdposConfig {
    XdposConfig {
        period: 0,
        epoch: 0,
        reward: 0,
        reward_checkpoint: 0,
        gap: 0,
        foundation_wallet: Address::ZERO,
        max_masternodes_v2: 0,
        v2: None,
        subnet: false,
        network_name: String::new(),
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

/// Official deposit contracts (geth chainspecs / eth-clients READMEs).
pub fn official_deposit_contract(net: EthereumNetwork) -> Address {
    match net {
        EthereumNetwork::Sepolia => address!("0x7f02c3e3c98b133055b8b348b2ac625669ed295d"),
        EthereumNetwork::Mainnet | EthereumNetwork::Hoodi => {
            address!("0x00000000219ab540356cBB839Cbe05303d7705Fa")
        }
    }
}

/// Official terminal total difficulty.
/// The first block after the Merge on Ethereum mainnet, which sets the Merge by total difficulty
/// and has no `mergeNetsplitBlock`.
pub const MAINNET_MERGE_BLOCK: u64 = 15_537_394;

/// The first post-merge block of an Ethereum-rules chain: its `mergeNetsplitBlock`, else mainnet's
/// known block, else 0 (no pre-merge history).
pub fn merge_block(spec: &crate::ChainSpec) -> u64 {
    match spec.merge {
        crate::ForkBlock::At(n) => n,
        _ if spec.chain_id == 1 => MAINNET_MERGE_BLOCK,
        _ => 0,
    }
}

pub fn official_ttd(net: EthereumNetwork) -> U256 {
    match net {
        EthereumNetwork::Mainnet => U256::from(58_750_000_000_000_000_000_000u128),
        EthereumNetwork::Sepolia => U256::from(17_000_000_000_000_000u64),
        EthereumNetwork::Hoodi => U256::ZERO,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Network;

    #[test]
    fn official_genesis_hashes_match_geth() {
        for net in EthereumNetwork::ALL {
            let spec = net.spec().unwrap_or_else(|e| panic!("{}: {e}", net.name()));
            assert_eq!(
                spec.genesis_hash,
                net.official_genesis_hash(),
                "{}",
                net.name()
            );
            assert_eq!(spec.chain_id, net.chain_id(), "{}", net.name());
            assert!(spec.ethereum_rules, "{}", net.name());
            assert_eq!(spec.xdpos.v2, None, "{}", net.name());
            // XDC TIP rows stay off.
            assert_eq!(spec.tip_xdcx, ForkBlock::Never, "{}", net.name());
            // Hoodi: the state root a client README publishes.
            if net == EthereumNetwork::Hoodi {
                let want =
                    b256!("da87d7f5f91c51508791bbcbd4aa5baf04917830b86985eeb9ad3d5bfb657576");
                assert_eq!(spec.genesis_state_root, want, "{}", net.name());
            }
        }
    }

    #[test]
    fn fork_schedules_and_deposits_match_geth_chainspecs() {
        let main = EthereumNetwork::Mainnet.spec().unwrap();
        assert_eq!(main.homestead, ForkBlock::At(1_150_000));
        assert_eq!(main.london, ForkBlock::At(12_965_000));
        assert_eq!(main.eip1559, ForkBlock::At(12_965_000));
        assert_eq!(main.time_fork("shanghai"), Some(1_681_338_455));
        assert_eq!(main.time_fork("cancun"), Some(1_710_338_135));
        assert_eq!(main.time_fork("prague"), Some(1_746_612_311));
        assert_eq!(main.time_fork("osaka"), Some(1_764_798_551));
        let e = main.eip7910.as_ref().expect("eip7910");
        assert_eq!(
            e.deposit_contract,
            Some(official_deposit_contract(EthereumNetwork::Mainnet))
        );
        assert_eq!(
            e.terminal_total_difficulty,
            Some(official_ttd(EthereumNetwork::Mainnet))
        );

        let sep = EthereumNetwork::Sepolia.spec().unwrap();
        assert_eq!(sep.london, ForkBlock::At(0));
        assert_eq!(sep.merge, ForkBlock::At(1_735_371));
        assert_eq!(sep.time_fork("shanghai"), Some(1_677_557_088));
        assert_eq!(sep.time_fork("cancun"), Some(1_706_655_072));
        assert_eq!(sep.time_fork("prague"), Some(1_741_159_776));
        assert_eq!(sep.time_fork("osaka"), Some(1_760_427_360));
        assert_eq!(sep.time_fork("amsterdam"), Some(1_791_294_816));
        let e = sep.eip7910.as_ref().expect("eip7910");
        assert_eq!(
            e.deposit_contract,
            Some(official_deposit_contract(EthereumNetwork::Sepolia))
        );
        assert_eq!(
            e.terminal_total_difficulty,
            Some(official_ttd(EthereumNetwork::Sepolia))
        );

        let hoodi = EthereumNetwork::Hoodi.spec().unwrap();
        assert_eq!(hoodi.london, ForkBlock::At(0));
        assert_eq!(hoodi.merge, ForkBlock::At(0));
        // shanghaiTime/cancunTime are 0: both forks are on at genesis.
        assert_eq!(hoodi.time_fork("shanghai"), Some(0));
        assert_eq!(hoodi.time_fork("cancun"), Some(0));
        assert_eq!(hoodi.time_fork("prague"), Some(1_742_999_832));
        assert_eq!(hoodi.time_fork("osaka"), Some(1_761_677_592));
        assert_eq!(hoodi.time_fork("amsterdam"), Some(1_797_361_944));
        assert!(!hoodi.is_amsterdam_at(0, 1_797_361_943));
        assert!(hoodi.is_amsterdam_at(0, 1_797_361_944));
        let g = EthereumNetwork::Hoodi.genesis().unwrap();
        assert!(hoodi.is_shanghai_at(0, g.timestamp));
        assert!(hoodi.is_cancun_at(0, g.timestamp));
        assert!(!hoodi.is_prague_at(0, g.timestamp));
        let e = hoodi.eip7910.as_ref().expect("eip7910");
        assert_eq!(
            e.deposit_contract,
            Some(official_deposit_contract(EthereumNetwork::Hoodi))
        );
        assert_eq!(
            e.terminal_total_difficulty,
            Some(official_ttd(EthereumNetwork::Hoodi))
        );
        assert_eq!(e.blob_schedule["cancun"].max, 6);
        assert_eq!(e.blob_schedule["prague"].max, 9);
    }

    #[test]
    fn time_overrides_move_the_fork_id_and_refuse_bad_order_and_xdc() {
        use std::collections::BTreeMap;
        let o = |k: &str, t: u64| BTreeMap::from([(k.to_owned(), t)]);
        let hoodi = EthereumNetwork::Hoodi.genesis_json();
        let base = EthereumNetwork::Hoodi.spec().unwrap();
        let ts = 1_900_000_000;
        let (json, changes) = apply_time_overrides(hoodi, &o("amsterdam", ts)).unwrap();
        assert_eq!(changes, vec![("amsterdam".into(), Some(1_797_361_944), ts)]);
        let spec = ChainSpec::from_ethereum_genesis_json(&json).unwrap();
        assert_eq!(spec.time_fork("amsterdam"), Some(ts));
        assert_eq!(spec.genesis_hash, base.genesis_hash);
        // eth_config reads this table
        let e = spec.eip7910.as_ref().unwrap();
        assert!(e.time_forks.contains(&(ts, "amsterdam".to_owned())));
        let id = |s: &ChainSpec, t| s.fork_schedule.id(s.genesis_hash, 0, t);
        // between the old and the new time the override is still pending, the bundled fork passed
        assert_eq!(id(&spec, 1_800_000_000).next, ts);
        assert_ne!(id(&spec, 1_800_000_000), id(&base, 1_800_000_000));
        // amsterdam before bpo2, a time at genesis, a non-overridable fork: refused
        assert!(apply_time_overrides(hoodi, &o("amsterdam", 1_762_955_000)).is_err());
        assert!(apply_time_overrides(hoodi, &o("osaka", 1_742_212_800)).is_err());
        assert!(apply_time_overrides(hoodi, &o("prague", ts)).is_err());
        let xdc = crate::Network::Mainnet.genesis_json();
        assert!(apply_time_overrides(xdc, &o("osaka", ts)).is_err());
        // the section key in another case is still an XDC chain
        let lower = r#"{"config":{"chainId":1337,"xdpos":{}},"difficulty":"0x1","gasLimit":"0x1"}"#;
        assert!(apply_time_overrides(lower, &o("osaka", ts)).is_err());
        // a BPO with no blob schedule entry, a BPO after a gap, and a fork after bogota
        assert!(apply_time_overrides(hoodi, &o("bpo3", ts)).is_err());
        let gap = hoodi.replace("\"bpo1Time\"", "\"x1Time\"");
        assert!(apply_time_overrides(&gap, &o("bpo2", ts)).is_err());
        let bogota = hoodi.replacen(
            "\"amsterdamTime\"",
            "\"bogotaTime\":500,\"amsterdamTime\"",
            1,
        );
        assert!(apply_time_overrides(&bogota, &o("amsterdam", ts)).is_err());
    }

    fn zero_nonce_genesis(extra: &str) -> String {
        format!(
            r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
            "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
            "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
            "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
            "osakaTime":0,"amsterdamTime":0,"bogotaTime":100{extra}}},
            "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
            "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
            "baseFeePerGas":"0x7"}}"#,
            z = "0".repeat(64),
            a = "0".repeat(40),
        )
    }

    /// EIP-8131 is a devnet row: read on an Ethereum-rules devnet at or after `amsterdamTime`, refused
    /// without Amsterdam, before it, on a public network or XDC, and part of the fork id.
    #[test]
    fn the_eip8131_row_is_an_ethereum_devnet_row_only() {
        let at = |t: &str| {
            ChainSpec::from_genesis_json(&zero_nonce_genesis(&format!(r#","eip8131Time":{t}"#)))
        };
        assert_eq!(at("50").unwrap().eip8131_time, Some(50));
        assert_eq!(at("null").unwrap().eip8131_time, None);
        let none = ChainSpec::from_genesis_json(&zero_nonce_genesis("")).unwrap();
        assert_eq!(none.eip8131_time, None);
        assert!(at(r#""x""#).is_err());
        // the fork id of a node with the row differs from one without it once it is scheduled
        let with = at("50").unwrap();
        assert_ne!(
            with.fork_schedule.id(with.genesis_hash, 0, 0),
            none.fork_schedule.id(none.genesis_hash, 0, 0)
        );
        let cfg =
            |json: &str| -> serde_json::Map<String, Value> { serde_json::from_str(json).unwrap() };
        let row = cfg(r#"{"amsterdamTime":10,"eip8131Time":20}"#);
        assert_eq!(eip8131_time(&row, 1337, true).unwrap(), Some(20));
        // before Amsterdam, without it, on XDC rules, and on every public chain id: refused
        assert!(
            eip8131_time(&cfg(r#"{"amsterdamTime":30,"eip8131Time":20}"#), 1337, true).is_err()
        );
        assert!(eip8131_time(&cfg(r#"{"eip8131Time":20}"#), 1337, true).is_err());
        assert!(eip8131_time(&row, 551, false).is_err());
        for id in NO_DEVNET_EIP_ROWS {
            assert!(eip8131_time(&row, id, true).is_err(), "chain id {id}");
        }
        // every built-in Ethereum network loads without it
        for n in EthereumNetwork::ALL {
            assert_eq!(n.spec().unwrap().eip8131_time, None, "{}", n.name());
        }
    }

    /// EIP-3298 is a devnet row: read on an Ethereum-rules devnet at or after `amsterdamTime`, refused
    /// without Amsterdam, before it, on a public network or XDC, and part of the fork id.
    #[test]
    fn the_eip3298_row_is_an_ethereum_devnet_row_only() {
        let at = |t: &str| {
            ChainSpec::from_genesis_json(&zero_nonce_genesis(&format!(r#","eip3298Time":{t}"#)))
        };
        assert_eq!(at("50").unwrap().eip3298_time, Some(50));
        assert_eq!(at("null").unwrap().eip3298_time, None);
        let none = ChainSpec::from_genesis_json(&zero_nonce_genesis("")).unwrap();
        assert_eq!(none.eip3298_time, None);
        assert!(at(r#""x""#).is_err());
        // the fork id of a node with the row differs from one without it once it is scheduled
        let with = at("50").unwrap();
        assert_ne!(
            with.fork_schedule.id(with.genesis_hash, 0, 0),
            none.fork_schedule.id(none.genesis_hash, 0, 0)
        );
        let cfg =
            |json: &str| -> serde_json::Map<String, Value> { serde_json::from_str(json).unwrap() };
        let row = cfg(r#"{"amsterdamTime":10,"eip3298Time":20}"#);
        assert_eq!(eip3298_time(&row, 1337, true).unwrap(), Some(20));
        // before Amsterdam, without it, on XDC rules, and on every public chain id: refused
        assert!(
            eip3298_time(&cfg(r#"{"amsterdamTime":30,"eip3298Time":20}"#), 1337, true).is_err()
        );
        assert!(eip3298_time(&cfg(r#"{"eip3298Time":20}"#), 1337, true).is_err());
        assert!(eip3298_time(&row, 551, false).is_err());
        for id in NO_DEVNET_EIP_ROWS {
            assert!(eip3298_time(&row, id, true).is_err(), "chain id {id}");
        }
        // every built-in Ethereum network loads without it
        for n in EthereumNetwork::ALL {
            assert_eq!(n.spec().unwrap().eip3298_time, None, "{}", n.name());
        }
    }

    /// EIP-8116 is a devnet row: read on an Ethereum-rules devnet at or after `amsterdamTime`, refused
    /// without Amsterdam, before it, on a public network or XDC, and part of the fork id.
    #[test]
    fn the_eip8116_row_is_an_ethereum_devnet_row_only() {
        let at = |t: &str| {
            ChainSpec::from_genesis_json(&zero_nonce_genesis(&format!(r#","eip8116Time":{t}"#)))
        };
        assert_eq!(at("50").unwrap().eip8116_time, Some(50));
        assert_eq!(at("null").unwrap().eip8116_time, None);
        let none = ChainSpec::from_genesis_json(&zero_nonce_genesis("")).unwrap();
        assert_eq!(none.eip8116_time, None);
        assert!(!none.is_eip8116_at(u64::MAX));
        assert!(at("50").unwrap().is_eip8116_at(50));
        assert!(!at("50").unwrap().is_eip8116_at(49));
        let with = at("50").unwrap();
        assert_ne!(
            with.fork_schedule.id(with.genesis_hash, 0, 0),
            none.fork_schedule.id(none.genesis_hash, 0, 0)
        );
        let cfg =
            |json: &str| -> serde_json::Map<String, Value> { serde_json::from_str(json).unwrap() };
        let row = cfg(r#"{"amsterdamTime":10,"eip8116Time":20}"#);
        assert_eq!(eip8116_time(&row, 1337, true).unwrap(), Some(20));
        assert!(
            eip8116_time(&cfg(r#"{"amsterdamTime":30,"eip8116Time":20}"#), 1337, true).is_err()
        );
        assert!(eip8116_time(&cfg(r#"{"eip8116Time":20}"#), 1337, true).is_err());
        assert!(eip8116_time(&row, 551, false).is_err());
        for id in NO_DEVNET_EIP_ROWS {
            assert!(eip8116_time(&row, id, true).is_err(), "chain id {id}");
        }
        for n in EthereumNetwork::ALL {
            assert_eq!(n.spec().unwrap().eip8116_time, None, "{}", n.name());
        }
        for n in [Network::Mainnet, Network::Apothem, Network::Qnet] {
            assert_eq!(n.spec().eip8116_time, None, "{n:?}");
            assert!(!n.spec().is_eip8116_at(u64::MAX));
        }
    }

    /// The EIP-8151 2,800 base is a devnet row: read on an Ethereum-rules devnet at or after
    /// `bogotaTime`, refused without Bogota, before it, on a public network or XDC, and part of the
    /// fork id.
    #[test]
    fn the_eip8151_base_2800_row_is_an_ethereum_devnet_row_only() {
        let at = |t: &str| {
            ChainSpec::from_genesis_json(&zero_nonce_genesis(&format!(
                r#","eip8151Base2800Time":{t}"#
            )))
        };
        // zero_nonce_genesis sets bogotaTime 100
        let none = ChainSpec::from_genesis_json(&zero_nonce_genesis("")).unwrap();
        let with = at("150").unwrap();
        assert_eq!(with.eip8151_base_2800_time, Some(150));
        assert!(at("50").is_err(), "before bogotaTime");
        assert_eq!(at("null").unwrap().eip8151_base_2800_time, None);
        assert_eq!(none.eip8151_base_2800_time, None);
        assert!(at(r#""x""#).is_err());
        // past bogotaTime the row is the next fork of a node that has it
        assert_ne!(
            with.fork_schedule.id(with.genesis_hash, 0, 120),
            none.fork_schedule.id(none.genesis_hash, 0, 120)
        );
        let cfg =
            |json: &str| -> serde_json::Map<String, Value> { serde_json::from_str(json).unwrap() };
        let row = cfg(r#"{"bogotaTime":10,"eip8151Base2800Time":20}"#);
        assert_eq!(eip8151_base_2800_time(&row, 1337, true).unwrap(), Some(20));
        assert!(eip8151_base_2800_time(
            &cfg(r#"{"bogotaTime":30,"eip8151Base2800Time":20}"#),
            1337,
            true
        )
        .is_err());
        assert!(eip8151_base_2800_time(&cfg(r#"{"eip8151Base2800Time":20}"#), 1337, true).is_err());
        assert!(eip8151_base_2800_time(&row, 551, false).is_err());
        for id in NO_DEVNET_EIP_ROWS {
            assert!(
                eip8151_base_2800_time(&row, id, true).is_err(),
                "chain id {id}"
            );
        }
        for n in EthereumNetwork::ALL {
            assert_eq!(
                n.spec().unwrap().eip8151_base_2800_time,
                None,
                "{}",
                n.name()
            );
        }
    }

    /// EIP-7709 is a devnet row: read on an Ethereum-rules devnet at or after `pragueTime`, refused
    /// without it, before it, on a public network or XDC, and part of the fork id.
    #[test]
    fn the_eip7709_row_is_an_ethereum_devnet_row_only() {
        let at = |t: &str| {
            ChainSpec::from_genesis_json(&zero_nonce_genesis(&format!(r#","eip7709Time":{t}"#)))
        };
        // zero_nonce_genesis runs every fork from 0 and Bogota from 100
        assert_eq!(at("150").unwrap().eip7709_time, Some(150));
        assert_eq!(at("null").unwrap().eip7709_time, None);
        let none = ChainSpec::from_genesis_json(&zero_nonce_genesis("")).unwrap();
        assert_eq!(none.eip7709_time, None);
        assert!(at(r#""x""#).is_err());
        // past bogotaTime the row is the next fork of a node that has it
        let with = at("150").unwrap();
        assert_ne!(
            with.fork_schedule.id(with.genesis_hash, 0, 120),
            none.fork_schedule.id(none.genesis_hash, 0, 120)
        );
        let cfg =
            |json: &str| -> serde_json::Map<String, Value> { serde_json::from_str(json).unwrap() };
        let row = cfg(r#"{"pragueTime":10,"eip7709Time":20}"#);
        assert_eq!(eip7709_time(&row, 1337, true).unwrap(), Some(20));
        assert!(eip7709_time(&cfg(r#"{"pragueTime":30,"eip7709Time":20}"#), 1337, true).is_err());
        assert!(eip7709_time(&cfg(r#"{"eip7709Time":20}"#), 1337, true).is_err());
        assert!(eip7709_time(&row, 551, false).is_err());
        for id in NO_DEVNET_EIP_ROWS {
            assert!(eip7709_time(&row, id, true).is_err(), "chain id {id}");
        }
        for n in EthereumNetwork::ALL {
            assert_eq!(n.spec().unwrap().eip7709_time, None, "{}", n.name());
        }
    }

    #[test]
    fn zero_nonce_storage_accounts_are_read_and_the_fork_block_found() {
        let list = r#","zeroNonceStorageAccounts":["0x1111111111111111111111111111111111111111"]"#;
        let spec = ChainSpec::from_genesis_json(&zero_nonce_genesis(list)).unwrap();
        assert_eq!(
            spec.zero_nonce_storage_accounts,
            vec![Address::repeat_byte(0x11)]
        );
        // first block at or after bogotaTime whose parent is before it
        assert!(!spec.is_bogota_fork_block(98, 99));
        assert!(spec.is_bogota_fork_block(99, 100));
        assert!(spec.is_bogota_fork_block(99, 130));
        assert!(!spec.is_bogota_fork_block(100, 112));
        let none = ChainSpec::from_genesis_json(&zero_nonce_genesis("")).unwrap();
        assert!(none.zero_nonce_storage_accounts.is_empty());
        let bad = r#","zeroNonceStorageAccounts":["nope"]"#;
        assert!(ChainSpec::from_genesis_json(&zero_nonce_genesis(bad)).is_err());
    }

    #[test]
    fn xdc_mainnet_is_still_chain_50() {
        let xdc = Network::Mainnet;
        assert_eq!(xdc.name(), "mainnet");
        assert_eq!(xdc.spec().chain_id, 50);
        assert!(!xdc.spec().ethereum_rules);
        assert_ne!(
            xdc.spec().genesis_hash,
            EthereumNetwork::Mainnet.official_genesis_hash()
        );
        assert!(EthereumNetwork::from_str("mainnet").is_ok());
        assert_eq!(EthereumNetwork::from_str("mainnet").unwrap().chain_id(), 1);
        assert!(EthereumNetwork::from_str("apothem").is_err());
    }

    #[test]
    fn forkid_uses_official_genesis_and_schedule() {
        for net in EthereumNetwork::ALL {
            let spec = net.spec().unwrap();
            let g = net.genesis().unwrap();
            let id = spec.fork_schedule.id(spec.genesis_hash, 0, g.timestamp);
            assert_ne!(id.hash, [0; 4], "{}", net.name());
            // At genesis time, forks at or before genesis time are already in the
            // checksum (except 0, which gatherForks drops). next is the first
            // later fork, or 0.
            if net == EthereumNetwork::Hoodi {
                // shanghaiTime and cancunTime are 0, so the first next fork is Prague.
                assert_eq!(id.next, 1_742_999_832, "hoodi next");
            }
        }
    }

    #[test]
    fn private_ethereum_genesis_without_xdpos_loads() {
        // A local post-Merge devnet genesis has TTD / time forks and no XDPoS table.
        // `--override.genesis` uses from_genesis_json; it must not require XDC TIP rows.
        let json = r#"{
            "config": {
                "chainId": 32382,
                "homesteadBlock": 0,
                "eip150Block": 0,
                "eip155Block": 0,
                "eip158Block": 0,
                "byzantiumBlock": 0,
                "constantinopleBlock": 0,
                "petersburgBlock": 0,
                "istanbulBlock": 0,
                "berlinBlock": 0,
                "londonBlock": 0,
                "mergeNetsplitBlock": 0,
                "terminalTotalDifficulty": 0,
                "terminalTotalDifficultyPassed": true,
                "shanghaiTime": 0,
                "cancunTime": 0,
                "pragueTime": 0
            },
            "difficulty": "0x0",
            "gasLimit": "0x1c9c380",
            "timestamp": "0x0",
            "nonce": "0x0",
            "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "coinbase": "0x0000000000000000000000000000000000000000",
            "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
            "extraData": "0x",
            "alloc": {}
        }"#;
        let spec = ChainSpec::from_genesis_json(json).expect("private ethereum genesis");
        assert!(spec.ethereum_rules);
        assert_eq!(spec.chain_id, 32382);
        assert_eq!(spec.london, ForkBlock::At(0));
        assert_eq!(spec.eip1559, ForkBlock::At(0));
        assert!(spec.is_shanghai_at(0, 0));
        assert!(spec.is_cancun_at(0, 0));
        assert!(spec.is_prague_at(0, 0));
        assert_eq!(spec.tip2019, ForkBlock::Never);
        assert_ne!(spec.genesis_hash, B256::ZERO);
        let header = Genesis::from_json(json)
            .expect("genesis json")
            .to_header(&spec)
            .expect("prague-at-genesis header");
        assert_eq!(
            header.requests_hash,
            Some(alloy_primitives::b256!(
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            ))
        );
        assert_eq!(header.parent_beacon_root, Some(B256::ZERO));
        assert_eq!(header.withdrawals_hash, Some(alloy_trie::EMPTY_ROOT_HASH));
    }
}
