//! `XDPoS_getConfig` (XinFinOrg/XDPoSChain `params/chainconfigview`, EIP-7910 shape
//! with `activationBlock`). XDPoSChain master methods, pinned at `cb1ef79`.

use crate::json::{addr, hex, q};
use alloy_primitives::{address, Address};
use serde_json::{json, Map, Value};
use xone_chainspec::{eip7910, ChainSpec, ForkBlock};

/// HISTORY_STORAGE_ADDRESS (EIP-2935), the same address as geth `params.HistoryStorageAddress`.
const HISTORY_STORAGE: Address = address!("0000f90827f1c53a10cb7a02335b175320002935");
const MASTERNODE_VOTING: Address = address!("0000000000000000000000000000000000000088");
const BLOCK_SIGNERS: Address = address!("0000000000000000000000000000000000000089");
const RANDOMIZE: Address = address!("0000000000000000000000000000000000000090");
const XDCX: Address = address!("0000000000000000000000000000000000000091");
const TRADING_STATE: Address = address!("0000000000000000000000000000000000000092");
const XDCX_LENDING: Address = address!("0000000000000000000000000000000000000093");
const XDCX_LENDING_FINALIZED: Address = address!("0000000000000000000000000000000000000094");

/// The current / next / last config view at `head`, or an error if the chain has no genesis hash.
pub fn get_config(spec: &ChainSpec, head: u64) -> Value {
    let forks = gather_fork_blocks(spec);
    let (current, next, last) = config_blocks(&forks, head);
    json!({
        "current": current.map(|b| assemble(spec, b)),
        "next": next.map(|b| assemble(spec, b)),
        "last": last.map(|b| assemble(spec, b)),
    })
}

/// Unique scheduled block forks, matching a running geth after its built-in backfill:
/// every modelled `*Block` that is a concrete height, every effective predicate height, and
/// the V2 switch. The far-future placeholder (`ForkBlock::Unscheduled`) is left out, so a
/// head past the last real fork reports no `next` / `last`. Block 0 is skipped as in
/// `ChainConfig.GatherForks`.
pub fn gather_fork_blocks(spec: &ChainSpec) -> Vec<u64> {
    let mut blocks = Vec::new();
    let mut push = |fb: ForkBlock| {
        if let ForkBlock::At(n) = fb {
            if n != 0 {
                blocks.push(n);
            }
        }
    };
    for (_, fb) in spec.fork_rows() {
        push(fb);
    }
    for (_, fb) in spec.effective.rows() {
        push(fb);
    }
    if let Some(v) = &spec.xdpos.v2 {
        if v.switch_block != 0 {
            blocks.push(v.switch_block);
        }
    }
    blocks.sort_unstable();
    blocks.dedup();
    blocks
}

/// `(current, next, last)` activation blocks at `head`, after `chainconfigview.configBlocks`.
pub fn config_blocks(forks: &[u64], head: u64) -> (Option<u64>, Option<u64>, Option<u64>) {
    if forks.is_empty() {
        return (Some(0), None, None);
    }
    let idx = match forks.binary_search(&head) {
        Ok(i) => i + 1,
        Err(i) => i,
    };
    let current = if idx > 0 {
        Some(forks[idx - 1])
    } else {
        Some(0)
    };
    if idx >= forks.len() {
        return (current, None, None);
    }
    let next = Some(forks[idx]);
    let last = forks.last().copied();
    (current, next, last)
}

fn assemble(spec: &ChainSpec, block: u64) -> Value {
    let passed: Vec<u64> = gather_fork_blocks(spec)
        .into_iter()
        .filter(|b| *b <= block)
        .collect();
    let fork = eip7910::fork_hash(spec.genesis_hash, &passed);
    json!({
        "activationBlock": block,
        "chainId": q(spec.chain_id),
        "forkId": hex(&fork),
        "activeForks": active_forks(spec, block),
        "precompiles": precompiles(spec, block),
        "systemContracts": system_contracts(spec, block),
    })
}

/// geth `ActiveForks`: names sorted in ascending ASCII order.
fn active_forks(spec: &ChainSpec, n: u64) -> Vec<&'static str> {
    let e = &spec.effective;
    let on = |fb: ForkBlock| fb.is_active(n);
    let or_e = |raw: ForkBlock, eff: ForkBlock| raw.is_active(n) || eff.is_active(n);
    let mut names = Vec::new();
    let mut add = |ok: bool, name: &'static str| {
        if ok {
            names.push(name);
        }
    };
    add(on(spec.amsterdam), "Amsterdam");
    add(on(spec.berlin), "Berlin");
    add(on(spec.byzantium), "Byzantium");
    add(on(spec.cancun), "Cancun");
    add(
        or_e(spec.constantinople, e.constantinople),
        "Constantinople",
    );
    add(on(spec.denylist), "Denylist");
    add(on(spec.dynamic_gas_limit), "DynamicGasLimit");
    add(spec.is_eip1559(n), "EIP1559");
    add(on(spec.eip158), "EIP158");
    add(on(spec.gas2500x), "Gas2500x");
    add(or_e(spec.gas50x, e.gas50x), "Gas50x");
    add(on(spec.homestead), "Homestead");
    add(spec.is_istanbul(n), "Istanbul");
    add(on(spec.london), "London");
    add(on(spec.merge), "Merge");
    add(on(spec.osaka), "Osaka");
    add(spec.is_petersburg(n), "Petersburg");
    add(on(spec.prague), "Prague");
    add(on(spec.shanghai), "Shanghai");
    add(on(spec.eip155), "SpuriousDragon");
    add(or_e(spec.tip2019, e.tip2019), "TIP2019");
    add(on(spec.tip_epoch_halving), "TIPEpochHalving");
    add(on(spec.tip_fixed_reward), "TIPFixedReward");
    add(on(spec.tip_increase_masternodes), "TIPIncreaseMasternodes");
    add(
        or_e(spec.tip_no_halving_mn_reward, e.tip_no_halving_mn_reward),
        "TIPNoHalvingMNReward",
    );
    add(on(spec.tip_proportional_reward), "TIPProportionalReward");
    add(or_e(spec.tip_randomize, e.tip_randomize), "TIPRandomize");
    add(or_e(spec.tip_signing, e.tip_signing), "TIPSigning");
    add(or_e(spec.tip_trc21_fee, e.tip_trc21_fee), "TIPTRC21Fee");
    add(on(spec.tip_upgrade_penalty), "TIPUpgradePenalty");
    add(or_e(spec.tip_xdcx, e.tip_xdcx), "TIPXDCX");
    add(
        or_e(spec.tip_xdcx_cancellation_fee, e.tip_xdcx_cancellation_fee),
        "TIPXDCXCancellationFee",
    );
    // Lending follows the XDCX window when the raw row is unset (live Apothem lists it).
    add(
        on(spec.tip_xdcx_lending) || e.tip_xdcx.is_active(n),
        "TIPXDCXLending",
    );
    add(spec.is_tip_xdcx_receiver(n), "TIPXDCXReceiver");
    add(on(spec.eip150), "TangerineWhistle");
    add(
        or_e(spec.tip_xdcx_miner_disable, e.tip_xdcx_miner_disable),
        "XDCxDisable",
    );
    add(
        !spec.ethereum_rules && spec.xdpos.v2.as_ref().is_some_and(|v| n >= v.switch_block),
        "XDPoSV2",
    );
    names
}

fn precompiles(spec: &ChainSpec, n: u64) -> Value {
    let mut m = Map::new();
    let mut add = |name: &str, a: Address| {
        m.insert(name.into(), addr(a));
    };
    add(
        "ECREC",
        address!("0000000000000000000000000000000000000001"),
    );
    add(
        "SHA256",
        address!("0000000000000000000000000000000000000002"),
    );
    add(
        "RIPEMD160",
        address!("0000000000000000000000000000000000000003"),
    );
    add("ID", address!("0000000000000000000000000000000000000004"));
    if !spec.byzantium.is_active(n) && !spec.effective.constantinople.is_active(n) {
        return Value::Object(m);
    }
    add(
        "MODEXP",
        address!("0000000000000000000000000000000000000005"),
    );
    add(
        "BN256_ADD",
        address!("0000000000000000000000000000000000000006"),
    );
    add(
        "BN256_MUL",
        address!("0000000000000000000000000000000000000007"),
    );
    add(
        "BN256_PAIRING",
        address!("0000000000000000000000000000000000000008"),
    );
    let xdcx_on = !spec.ethereum_rules
        && !spec.effective.tip_xdcx_miner_disable.is_active(n)
        && !spec.tip_xdcx_miner_disable.is_active(n);
    if xdcx_on && (spec.is_istanbul(n) || spec.byzantium.is_active(n)) {
        add(
            "RING_SIG_VERIFY",
            address!("000000000000000000000000000000000000001e"),
        );
        add(
            "BULLET_PROOF_VERIFY",
            address!("0000000000000000000000000000000000000028"),
        );
        add(
            "XDCX_LAST_PRICE",
            address!("0000000000000000000000000000000000000029"),
        );
        add(
            "XDCX_EPOCH_PRICE",
            address!("000000000000000000000000000000000000002a"),
        );
    }
    if spec.is_istanbul(n) {
        add(
            "BLAKE2F",
            address!("0000000000000000000000000000000000000009"),
        );
    }
    if spec.prague.is_active(n) || spec.osaka.is_active(n) {
        add(
            "KZG_POINT_EVALUATION",
            address!("000000000000000000000000000000000000000a"),
        );
        add(
            "BLS12_G1ADD",
            address!("000000000000000000000000000000000000000b"),
        );
        add(
            "BLS12_G1MSM",
            address!("000000000000000000000000000000000000000c"),
        );
        add(
            "BLS12_G2ADD",
            address!("000000000000000000000000000000000000000d"),
        );
        add(
            "BLS12_G2MSM",
            address!("000000000000000000000000000000000000000e"),
        );
        add(
            "BLS12_PAIRING_CHECK",
            address!("000000000000000000000000000000000000000f"),
        );
        add(
            "BLS12_MAP_FP_TO_G1",
            address!("0000000000000000000000000000000000000010"),
        );
        add(
            "BLS12_MAP_FP2_TO_G2",
            address!("0000000000000000000000000000000000000011"),
        );
    }
    if spec.osaka.is_active(n) {
        add(
            "P256VERIFY",
            address!("0000000000000000000000000000000000000100"),
        );
    }
    Value::Object(m)
}

fn system_contracts(spec: &ChainSpec, n: u64) -> Value {
    let e = &spec.effective;
    let mut m = Map::new();
    let mut add = |name: &str, a: Address| {
        if !a.is_zero() {
            m.insert(name.into(), addr(a));
        }
    };
    if !spec.ethereum_rules {
        add("MASTERNODE_VOTING_SMC", MASTERNODE_VOTING);
        if !e.tip_signing.is_active(n) && !spec.tip_signing.is_active(n) {
            add("BLOCK_SIGNERS", BLOCK_SIGNERS);
        }
        if e.tip_randomize.is_active(n) || spec.tip_randomize.is_active(n) {
            add("RANDOMIZE_SMC", RANDOMIZE);
        }
        let (trc21, listing, relayer, lending) = xone_chainspec::smc_addresses(spec.chain_id);
        if e.tip_xdcx.is_active(n) || spec.tip_xdcx.is_active(n) {
            add("XDCX_LISTING_SMC", listing);
            add("RELAYER_REGISTRATION_SMC", relayer);
        }
        if spec.tip_xdcx_lending.is_active(n) || e.tip_xdcx.is_active(n) {
            add("LENDING_REGISTRATION_SMC", lending);
        }
        if spec.is_tip_xdcx_receiver(n) {
            add("XDCX_ADDRESS", XDCX);
            add("TRADING_STATE_ADDRESS", TRADING_STATE);
            add("XDCX_LENDING_ADDRESS", XDCX_LENDING);
            add(
                "XDCX_LENDING_FINALIZED_TRADE_ADDRESS",
                XDCX_LENDING_FINALIZED,
            );
        }
        if e.tip_trc21_fee.is_active(n) || spec.tip_trc21_fee.is_active(n) {
            add("TRC21_ISSUER_SMC", spec.trc21_issuer.unwrap_or(trc21));
        }
    }
    if spec.prague.is_active(n) {
        add("HISTORY_STORAGE_ADDRESS", HISTORY_STORAGE);
    }
    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use xone_chainspec::{apothem, mainnet};

    #[test]
    fn config_blocks_match_the_go_vectors() {
        assert_eq!(config_blocks(&[1000], 2000), (Some(1000), None, None));
        assert_eq!(config_blocks(&[1000, 2000], 3000), (Some(2000), None, None));
        assert_eq!(
            config_blocks(&[1000, 2000, 3000], 1500),
            (Some(1000), Some(2000), Some(3000))
        );
        assert_eq!(config_blocks(&[], 25), (Some(0), None, None));
        assert_eq!(config_blocks(&[1000], 1000), (Some(1000), None, None));
        assert_eq!(
            config_blocks(&[1000, 2000], 500),
            (Some(0), Some(1000), Some(2000))
        );
    }

    #[test]
    fn apothem_at_the_last_scheduled_fork_matches_the_live_node() {
        // Live `XDPoS_getConfig` on erpc.apothem.network, 22 Nov 2026: current.activationBlock
        // is 84_733_000 (TIPProportionalReward), next and last are omitted, head was 0x51ba447.
        let spec = apothem();
        let head = 84_733_000u64;
        let v = get_config(&spec, head);
        let current = v["current"].as_object().expect("current");
        assert_eq!(current["activationBlock"], json!(head));
        assert_eq!(current["chainId"], json!("0x33"));
        assert_eq!(current["forkId"], json!("0x74a32537"));
        assert!(v["next"].is_null(), "{v}");
        assert!(v["last"].is_null(), "{v}");
        let pre = current["precompiles"].as_object().unwrap();
        for k in [
            "ECREC",
            "SHA256",
            "RIPEMD160",
            "ID",
            "MODEXP",
            "BN256_ADD",
            "BN256_MUL",
            "BN256_PAIRING",
            "BLAKE2F",
            "KZG_POINT_EVALUATION",
            "BLS12_G1ADD",
            "BLS12_G1MSM",
            "BLS12_G2ADD",
            "BLS12_G2MSM",
            "BLS12_PAIRING_CHECK",
            "BLS12_MAP_FP_TO_G1",
            "BLS12_MAP_FP2_TO_G2",
        ] {
            assert!(pre.contains_key(k), "missing precompile {k}: {pre:?}");
        }
        assert!(!pre.contains_key("RING_SIG_VERIFY"));
        assert!(!pre.contains_key("P256VERIFY"));
        let sys = current["systemContracts"].as_object().unwrap();
        assert_eq!(
            sys["MASTERNODE_VOTING_SMC"],
            json!("0x0000000000000000000000000000000000000088")
        );
        assert_eq!(
            sys["RANDOMIZE_SMC"],
            json!("0x0000000000000000000000000000000000000090")
        );
        assert_eq!(
            sys["TRC21_ISSUER_SMC"],
            json!("0x0e2c88753131ce01c7551b726b28bfd04e44003f")
        );
        assert_eq!(
            sys["XDCX_LISTING_SMC"],
            json!("0x14b2bf043b9c31827a472ce4f94294fe9a6277e0")
        );
        assert_eq!(
            sys["RELAYER_REGISTRATION_SMC"],
            json!("0xa1996f69f47ba14cb7f661010a7c31974277958c")
        );
        assert_eq!(
            sys["LENDING_REGISTRATION_SMC"],
            json!("0x28d7fc2cf5c18203aacd7459efc6af0643c97be8")
        );
        assert_eq!(
            sys["HISTORY_STORAGE_ADDRESS"],
            json!("0x0000f90827f1c53a10cb7a02335b175320002935")
        );
        assert!(!sys.contains_key("BLOCK_SIGNERS"));
        let forks: Vec<_> = current["activeForks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x.as_str().unwrap())
            .collect();
        assert!(forks.windows(2).all(|w| w[0] <= w[1]), "{forks:?}");
        for name in [
            "Berlin",
            "Byzantium",
            "Cancun",
            "EIP1559",
            "Homestead",
            "Istanbul",
            "Prague",
            "TIPProportionalReward",
            "TIPXDCX",
            "XDCxDisable",
            "XDPoSV2",
        ] {
            assert!(forks.contains(&name), "missing fork {name}: {forks:?}");
        }
    }

    #[test]
    fn a_head_before_the_first_fork_reports_genesis_and_the_scheduled_tail() {
        let spec = apothem();
        // homestead is block 1, so head 0 is before every gathered fork except none at 0
        let forks = gather_fork_blocks(&spec);
        assert_eq!(forks.first().copied(), Some(1));
        let (current, next, last) = config_blocks(&forks, 0);
        assert_eq!(current, Some(0));
        assert_eq!(next, Some(1));
        assert_eq!(last, forks.last().copied());
    }

    #[test]
    fn mainnet_system_contracts_use_the_built_in_mainnet_addresses() {
        let spec = mainnet();
        // After TIPXDCX and TIPSigning on mainnet (both well below the V2 switch).
        let v = get_config(&spec, 80_000_000);
        let sys = v["current"]["systemContracts"].as_object().unwrap();
        assert_eq!(
            sys["TRC21_ISSUER_SMC"],
            json!("0x8c0faeb5c6bed2129b8674f262fd45c4e9468bee")
        );
        assert_eq!(
            sys["XDCX_LISTING_SMC"],
            json!("0xde34dd0f536170993e8cff639ddffcf1a85d3e53")
        );
    }
}
