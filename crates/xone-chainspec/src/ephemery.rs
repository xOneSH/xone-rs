//! Ephemery, the periodically reset Ethereum testnet.
//!
//! The genesis differs per iteration (chain id, timestamp, validator set), so it cannot be built
//! in: the operator supplies the released `genesis.json` (`--chain ephemery --override.genesis <file>`),
//! and this module only says which iteration is current and refuses a genesis from another one.
//! No network access. Spec: github.com/ephemery-testnet/ephemery-genesis (`values.env`).

use crate::Error;

/// Chain id of iteration `n` is `CHAIN_ID_BASE + n`.
pub const CHAIN_ID_BASE: u64 = 39_438_000;
/// Anchor from `values.env`: an iteration, its genesis time and the reset period (seconds).
/// ponytail: one fixed anchor; if upstream changes the period again, bump these three.
pub const ANCHOR_ITERATION: u64 = 167;
pub const ANCHOR_GENESIS_TIME: u64 = 1_797_534_000;
pub const PERIOD_SECS: u64 = 2_419_200;

/// Iteration current at unix time `now` (before the anchor it counts back; floors at 0).
pub fn iteration_at(now: u64) -> u64 {
    let steps = (i128::from(now) - i128::from(ANCHOR_GENESIS_TIME)).div_euclid(PERIOD_SECS.into());
    u64::try_from((i128::from(ANCHOR_ITERATION) + steps).max(0)).unwrap_or(u64::MAX)
}

pub fn chain_id(iteration: u64) -> u64 {
    CHAIN_ID_BASE + iteration
}

/// Accept `json` only when it is the genesis of the iteration current at `now`.
pub fn check_genesis(json: &str, now: u64) -> Result<(), Error> {
    let want = iteration_at(now);
    let v: serde_json::Value = serde_json::from_str(json)?;
    let id = v["config"]["chainId"]
        .as_u64()
        .ok_or(Error::MissingConfig("chainId"))?;
    if id != chain_id(want) {
        return Err(Error::InvalidValue {
            field: "ephemery chainId (not the current iteration: get the new genesis)",
            value: format!("{id}, want {}", chain_id(want)),
        });
    }
    let ts = crate::Genesis::from_json(json)?.timestamp;
    if i128::from(ts) + i128::from(PERIOD_SECS) <= i128::from(now) {
        return Err(Error::InvalidValue {
            field: "ephemery genesis timestamp (expired)",
            value: ts.to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iteration_from_fixed_times() {
        assert_eq!(iteration_at(ANCHOR_GENESIS_TIME), 167);
        assert_eq!(iteration_at(ANCHOR_GENESIS_TIME - 1), 166);
        assert_eq!(iteration_at(ANCHOR_GENESIS_TIME + PERIOD_SECS - 1), 167);
        assert_eq!(iteration_at(ANCHOR_GENESIS_TIME + PERIOD_SECS), 168);
        assert_eq!(iteration_at(0), 0);
        assert_eq!(chain_id(167), 39_438_167);
    }

    #[test]
    fn expired_or_foreign_genesis_is_refused() {
        let g = |id: u64, ts: u64| {
            format!(
                r#"{{"config":{{"chainId":{id}}},"timestamp":"{ts:#x}","gasLimit":"0x1","nonce":"0x0","extraData":"0x","mixHash":"0x0000000000000000000000000000000000000000000000000000000000000000","coinbase":"0x0000000000000000000000000000000000000000","parentHash":"0x0000000000000000000000000000000000000000000000000000000000000000","difficulty":"0x0","alloc":{{}}}}"#
            )
        };
        let now = ANCHOR_GENESIS_TIME + 10;
        check_genesis(&g(39_438_167, ANCHOR_GENESIS_TIME), now).unwrap();
        assert!(check_genesis(&g(39_438_166, ANCHOR_GENESIS_TIME), now).is_err());
        let later = ANCHOR_GENESIS_TIME + PERIOD_SECS + 1;
        assert!(check_genesis(&g(39_438_168, ANCHOR_GENESIS_TIME + PERIOD_SECS), later).is_ok());
        assert!(check_genesis(&g(39_438_168, ANCHOR_GENESIS_TIME - 1), later).is_err());
    }
}
