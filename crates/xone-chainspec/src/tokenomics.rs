//! XDC mainnet tokenomics, the default of every generated private chain (`xone network init`, `xone --dev`,
//! `ops/devnet/gen.py`, `ops/devnet/gen-gate-d.py`).
//!
//! Nothing here is typed by hand: [`Tokenomics::mainnet`] reads the supply, the supply holder and the 0x88
//! stake minimums from `genesis/mainnet.json`, and the reward, the reward checkpoint, the epoch, the foundation
//! wallet and the V2 tier rewards from the mainnet row of `generated/forks.json`. Only the test-fund caps are
//! policy, not mainnet values.

use alloy_primitives::{Address, U256};
use serde_json::Value;

use crate::{Error, Network, FORKS_JSON};

/// The 0x88 validator contract.
pub const VALIDATOR_CONTRACT: Address =
    alloy_primitives::address!("0000000000000000000000000000000000000088");
/// The 0x88 storage slot of `minCandidateCap` (the masternode minimum stake).
pub const MIN_CANDIDATE_CAP_SLOT: u64 = 11;
/// The 0x88 storage slot of `minVoterCap` (the voter minimum).
pub const MIN_VOTER_CAP_SLOT: u64 = 12;
/// The most wei one test account of a generated chain gets: 1,000,000 XDC.
pub const TEST_ACCOUNT_CAP: u128 = 1_000_000 * 10u128.pow(18);
/// The most wei all test accounts of a generated chain get together: 10,000,000 XDC. They are carved from
/// the treasury, so the supply stays mainnet's.
pub const TEST_TOTAL_CAP: u128 = 10 * TEST_ACCOUNT_CAP;

/// The mainnet numbers a generated chain copies.
#[derive(Debug, Clone, PartialEq)]
pub struct Tokenomics {
    /// The sum of the genesis `alloc` balances.
    pub supply: U256,
    /// The account that holds the supply less the 0x88 stakes (never a generated chain's treasury).
    pub holder: Address,
    /// The foundation wallet (never a generated chain's treasury).
    pub foundation: Address,
    /// 0x88 `minCandidateCap`: the stake of each genesis candidate.
    pub candidate_cap: U256,
    /// 0x88 `minVoterCap`.
    pub voter_cap: U256,
    pub epoch: u64,
    /// XDC per reward checkpoint (`reward * 10^18` wei before the halving rule).
    pub reward: u64,
    pub reward_checkpoint: u64,
    /// The tier rewards of the newest mainnet V2 config.
    pub masternode_reward: f64,
    pub protector_reward: f64,
    pub observer_reward: f64,
}

impl Tokenomics {
    /// Read from the mainnet genesis and fork table built into this crate.
    pub fn mainnet() -> Result<Self, Error> {
        Self::from_files(Network::Mainnet.genesis_json(), FORKS_JSON)
    }

    /// Read from a mainnet genesis and a fork table with a `mainnet` row.
    pub fn from_files(genesis: &str, forks: &str) -> Result<Self, Error> {
        let g: Value = serde_json::from_str(genesis)?;
        let t: Value = serde_json::from_str(forks)?;
        let alloc = g["alloc"]
            .as_object()
            .ok_or(Error::MissingConfig("alloc"))?;
        let mut supply = U256::ZERO;
        let mut holder = (U256::ZERO, Address::ZERO);
        for (k, a) in alloc {
            let b = balance(&a["balance"])?;
            supply += b;
            if a.get("code").is_none() && b > holder.0 {
                let addr = k.strip_prefix("xdc").unwrap_or(k);
                holder = (b, addr.parse().map_err(|_| Error::invalid("alloc", k))?);
            }
        }
        let st = alloc
            .get(&alloy_primitives::hex::encode(VALIDATOR_CONTRACT))
            .and_then(|a| a["storage"].as_object())
            .ok_or(Error::MissingConfig("alloc 0x88 storage"))?;
        let slot = |n: u64| -> Result<U256, Error> {
            st.iter()
                .find(|(k, _)| word(k) == Some(U256::from(n)))
                .and_then(|(_, v)| v.as_str().and_then(word))
                .ok_or(Error::MissingConfig("0x88 stake minimum slot"))
        };
        let x = &t["networks"]["mainnet"]["xdpos"];
        let num = |k: &'static str| x[k].as_u64().ok_or(Error::MissingConfig(k));
        let newest = x["v2"]["allConfigs"]
            .as_object()
            .and_then(|a| a.iter().max_by_key(|(k, _)| k.parse::<u64>().unwrap_or(0)))
            .map(|(_, c)| c)
            .ok_or(Error::MissingConfig("xdpos.v2.allConfigs"))?;
        let tier = |k: &'static str| newest[k].as_f64().ok_or(Error::MissingConfig(k));
        Ok(Self {
            supply,
            holder: holder.1,
            foundation: x["foudationWalletAddr"]
                .as_str()
                .and_then(|a| a.parse().ok())
                .ok_or(Error::MissingConfig("foudationWalletAddr"))?,
            candidate_cap: slot(MIN_CANDIDATE_CAP_SLOT)?,
            voter_cap: slot(MIN_VOTER_CAP_SLOT)?,
            epoch: num("epoch")?,
            reward: num("reward")?,
            reward_checkpoint: num("rewardCheckpoint")?,
            masternode_reward: tier("masternodeReward")?,
            protector_reward: tier("protectorReward")?,
            observer_reward: tier("observerReward")?,
        })
    }
}

/// A genesis balance: 0x hex or decimal, absent is 0.
fn balance(v: &Value) -> Result<U256, Error> {
    match v.as_str() {
        None => Ok(U256::ZERO),
        Some(s) => match s.strip_prefix("0x") {
            Some(h) => U256::from_str_radix(h, 16),
            None => U256::from_str_radix(s, 10),
        }
        .map_err(|_| Error::invalid("alloc balance", s)),
    }
}

/// A 0x hex storage word.
fn word(s: &str) -> Option<U256> {
    U256::from_str_radix(s.strip_prefix("0x").unwrap_or(s), 16).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The values come from the files: a changed mainnet balance or stake slot changes them.
    #[test]
    fn mainnet_values_are_read_from_the_files() {
        let t = Tokenomics::mainnet().unwrap_or_else(|e| panic!("{e}"));
        assert!(t.supply > t.candidate_cap && t.candidate_cap > t.voter_cap);
        assert!(!t.voter_cap.is_zero() && !t.holder.is_zero() && !t.foundation.is_zero());
        assert_eq!(t.reward_checkpoint, t.epoch);
        let mut g: Value =
            serde_json::from_str(Network::Mainnet.genesis_json()).unwrap_or_else(|e| panic!("{e}"));
        let h = alloy_primitives::hex::encode(t.holder);
        g["alloc"][&h]["balance"] = Value::from("0x1");
        let st = &mut g["alloc"][alloy_primitives::hex::encode(VALIDATOR_CONTRACT)]["storage"];
        let k = format!("0x{MIN_VOTER_CAP_SLOT:064x}");
        st[&k] = Value::from("0x2");
        let changed =
            Tokenomics::from_files(&g.to_string(), FORKS_JSON).unwrap_or_else(|e| panic!("{e}"));
        assert_ne!(changed.supply, t.supply);
        assert_eq!(changed.voter_cap, U256::from(2));
        assert_eq!(changed.candidate_cap, t.candidate_cap);
    }

    #[test]
    fn the_test_caps_fit_the_supply() {
        let t = Tokenomics::mainnet().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(TEST_TOTAL_CAP, 10 * TEST_ACCOUNT_CAP);
        assert!(U256::from(TEST_TOTAL_CAP) < t.supply);
    }
}
