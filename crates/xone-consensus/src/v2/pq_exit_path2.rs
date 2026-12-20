//! Stage-3 `PQOwnerVault` pins and deterministic Exit Path 2 post-transaction system calls
//! (`spec/consensus/pq-v05-params.md` Section 5, U6; XDPoS PQ Consensus v0.5).
//!
//! * pinned `solc 0.8.28` creation and runtime bytecode of `PQOwnerVault.sol` and the
//!   `CREATE2` address rule of `PQRegistry.onboardPQNewcomer`;
//! * decoder for the `ExitPath2Requested` record written by `PQRegistry.requestExitPath2`;
//! * builder of the deterministic system call `0x88.resign(candidate)` or
//!   `0x88.withdraw(blockNumber, index)` with `caller = legacyOwner`, plus the signed
//!   `sweepTo` destination. `0x88` bytecode and storage layout are never modified.
//!
//! Nothing here activates on any live network without a fork-block decision by the owner.
//!
//! Side-channel note: vault and bridge verify public PQ signatures through `0x0101` only, and
//! this module handles public log data only; no secret key material is touched. Off-chain owner
//! signers must use constant-time ML-DSA implementations and keep cold keys offline.

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};

use crate::v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS;

/// Untouched `XDCValidator`.
pub const VALIDATOR_0X88_ADDRESS: Address = address!("0000000000000000000000000000000000000088");

/// Pinned Solidity compiler version.
pub const PQ_VAULT_SOLC_VERSION: &str = "0.8.28+commit.7893614a";

/// Pinned `PQOwnerVault` creation bytecode hex (includes constructor logic; immutables are
/// filled at deployment).
pub const PQ_OWNER_VAULT_INIT_HEX: &str = include_str!("../../contracts/PQOwnerVault.bin");
/// Pinned `PQOwnerVault` runtime bytecode hex as emitted by solc (immutable slots zeroed).
pub const PQ_OWNER_VAULT_RUNTIME_HEX: &str =
    include_str!("../../contracts/PQOwnerVault.bin-runtime");
pub const PQ_OWNER_VAULT_INIT_BYTES_LEN: usize = 6208;
pub const PQ_OWNER_VAULT_RUNTIME_BYTES_LEN: usize = 5929;

pub const EXIT_ACTION_RESIGN: u8 = 0;
pub const EXIT_ACTION_WITHDRAW: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ExitPath2Error {
    #[error("log is not an ExitPath2Requested record from PQRegistry")]
    NotExitLog,
    #[error("malformed ExitPath2Requested data")]
    MalformedLog,
    #[error("unknown exit action")]
    UnknownAction,
    #[error("zero sweep destination")]
    ZeroSweepTo,
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    alloy_primitives::hex::decode(s.trim()).ok()
}

pub fn pq_owner_vault_init_bytes() -> Option<Vec<u8>> {
    decode_hex(PQ_OWNER_VAULT_INIT_HEX)
}

pub fn pq_owner_vault_runtime_bytes() -> Option<Vec<u8>> {
    decode_hex(PQ_OWNER_VAULT_RUNTIME_HEX)
}

/// `salt = keccak256(abi.encode(ownerPqHash, candidate, deployNonce))`.
pub fn vault_salt(owner_pq_hash: B256, candidate: Address, deploy_nonce: u64) -> B256 {
    let mut buf = [0u8; 96];
    buf[..32].copy_from_slice(owner_pq_hash.as_slice());
    buf[32..64].copy_from_slice(candidate.into_word().as_slice());
    buf[64..].copy_from_slice(&U256::from(deploy_nonce).to_be_bytes::<32>());
    keccak256(buf)
}

/// Creation code actually deployed: init bytecode followed by `abi.encode(owner, candidate)`.
pub fn vault_creation_code(owner: Address, candidate: Address) -> Option<Vec<u8>> {
    let mut code = pq_owner_vault_init_bytes()?;
    code.extend_from_slice(owner.into_word().as_slice());
    code.extend_from_slice(candidate.into_word().as_slice());
    Some(code)
}

/// `CREATE2` address: `keccak256(0xff || registry || salt || keccak256(creationCode))[12..]`.
pub fn predict_vault_address(
    owner: Address,
    candidate: Address,
    owner_pq_hash: B256,
    deploy_nonce: u64,
) -> Option<Address> {
    let code = vault_creation_code(owner, candidate)?;
    let salt = vault_salt(owner_pq_hash, candidate, deploy_nonce);
    let mut buf = Vec::with_capacity(85);
    buf.push(0xff);
    buf.extend_from_slice(PQ_REGISTRY_A1_ADDRESS.as_slice());
    buf.extend_from_slice(salt.as_slice());
    buf.extend_from_slice(keccak256(&code).as_slice());
    Some(Address::from_slice(&keccak256(&buf)[12..]))
}

/// Decoded `ExitPath2Requested` record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitPath2Intent {
    pub legacy_owner: Address,
    pub candidate: Address,
    pub action: u8,
    pub sweep_to: Address,
    pub withdraw_block: u64,
    pub withdraw_index: u64,
    pub nonce: u64,
}

/// Deterministic post-transaction system call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExitSystemCall {
    pub caller: Address,
    pub to: Address,
    pub data: Bytes,
    /// Destination the execution layer sweeps the withdrawn balance to.
    pub sweep_to: Address,
}

/// Event signature hash of `ExitPath2Requested(address,address,uint8,address,uint64,uint64,uint64)`.
pub fn exit_path2_event_topic() -> B256 {
    keccak256("ExitPath2Requested(address,address,uint8,address,uint64,uint64,uint64)")
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig);
    [h[0], h[1], h[2], h[3]]
}

fn word_address(w: &[u8]) -> Option<Address> {
    if w.len() != 32 || w[..12].iter().any(|&b| b != 0) {
        return None;
    }
    Some(Address::from_slice(&w[12..]))
}

fn word_u64(w: &[u8]) -> Option<u64> {
    if w.len() != 32 || w[..24].iter().any(|&b| b != 0) {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&w[24..]);
    Some(u64::from_be_bytes(b))
}

/// Decode an `ExitPath2Requested` log emitted by `PQRegistry`.
pub fn decode_exit_path2_log(
    emitter: Address,
    topics: &[B256],
    data: &[u8],
) -> Result<ExitPath2Intent, ExitPath2Error> {
    if emitter != PQ_REGISTRY_A1_ADDRESS
        || topics.len() != 3
        || topics[0] != exit_path2_event_topic()
    {
        return Err(ExitPath2Error::NotExitLog);
    }
    if data.len() != 5 * 32 {
        return Err(ExitPath2Error::MalformedLog);
    }
    let legacy_owner = word_address(topics[1].as_slice()).ok_or(ExitPath2Error::MalformedLog)?;
    let candidate = word_address(topics[2].as_slice()).ok_or(ExitPath2Error::MalformedLog)?;
    let action_word = word_u64(&data[..32]).ok_or(ExitPath2Error::MalformedLog)?;
    let action = u8::try_from(action_word).map_err(|_| ExitPath2Error::UnknownAction)?;
    if action > EXIT_ACTION_WITHDRAW {
        return Err(ExitPath2Error::UnknownAction);
    }
    let sweep_to = word_address(&data[32..64]).ok_or(ExitPath2Error::MalformedLog)?;
    if sweep_to.is_zero() {
        return Err(ExitPath2Error::ZeroSweepTo);
    }
    Ok(ExitPath2Intent {
        legacy_owner,
        candidate,
        action,
        sweep_to,
        withdraw_block: word_u64(&data[64..96]).ok_or(ExitPath2Error::MalformedLog)?,
        withdraw_index: word_u64(&data[96..128]).ok_or(ExitPath2Error::MalformedLog)?,
        nonce: word_u64(&data[128..160]).ok_or(ExitPath2Error::MalformedLog)?,
    })
}

/// Build the deterministic `0x88` system call for a decoded exit intent.
pub fn exit_path2_system_call(intent: &ExitPath2Intent) -> Result<ExitSystemCall, ExitPath2Error> {
    let mut data = Vec::with_capacity(68);
    match intent.action {
        EXIT_ACTION_RESIGN => {
            data.extend_from_slice(&selector("resign(address)"));
            data.extend_from_slice(intent.candidate.into_word().as_slice());
        }
        EXIT_ACTION_WITHDRAW => {
            data.extend_from_slice(&selector("withdraw(uint256,uint256)"));
            data.extend_from_slice(&U256::from(intent.withdraw_block).to_be_bytes::<32>());
            data.extend_from_slice(&U256::from(intent.withdraw_index).to_be_bytes::<32>());
        }
        _ => return Err(ExitPath2Error::UnknownAction),
    }
    Ok(ExitSystemCall {
        caller: intent.legacy_owner,
        to: VALIDATOR_0X88_ADDRESS,
        data: Bytes::from(data),
        sweep_to: intent.sweep_to,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn word(v: u64) -> [u8; 32] {
        U256::from(v).to_be_bytes::<32>()
    }

    fn log_data(action: u64, sweep: Address, wb: u64, wi: u64, nonce: u64) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend_from_slice(&word(action));
        d.extend_from_slice(sweep.into_word().as_slice());
        d.extend_from_slice(&word(wb));
        d.extend_from_slice(&word(wi));
        d.extend_from_slice(&word(nonce));
        d
    }

    #[test]
    fn vault_pins_decode_with_solc_footer() {
        let init = pq_owner_vault_init_bytes().unwrap();
        let rt = pq_owner_vault_runtime_bytes().unwrap();
        assert_eq!(init.len(), PQ_OWNER_VAULT_INIT_BYTES_LEN);
        assert_eq!(rt.len(), PQ_OWNER_VAULT_RUNTIME_BYTES_LEN);
        let footer = [
            0xa1, 0x64, 0x73, 0x6f, 0x6c, 0x63, 0x43, 0x00, 0x08, 0x1c, 0x00, 0x0a,
        ];
        assert!(init.ends_with(&footer) && rt.ends_with(&footer));
    }

    #[test]
    fn create2_address_is_deterministic_and_binds_inputs() {
        let owner = Address::repeat_byte(0x11);
        let cand = Address::repeat_byte(0x22);
        let kh = B256::repeat_byte(0xaa);
        let a = predict_vault_address(owner, cand, kh, 0).unwrap();
        assert_eq!(a, predict_vault_address(owner, cand, kh, 0).unwrap());
        assert_ne!(a, predict_vault_address(owner, cand, kh, 1).unwrap());
        assert_ne!(
            a,
            predict_vault_address(owner, cand, B256::repeat_byte(0xab), 0).unwrap()
        );
        assert_ne!(
            a,
            predict_vault_address(owner, Address::repeat_byte(0x23), kh, 0).unwrap()
        );
        assert_ne!(a, Address::ZERO);
        assert_eq!(
            vault_creation_code(owner, cand).unwrap().len(),
            PQ_OWNER_VAULT_INIT_BYTES_LEN + 64
        );
    }

    #[test]
    fn exit_logs_decode_and_build_system_calls() {
        let owner = Address::repeat_byte(0x11);
        let cand = Address::repeat_byte(0x22);
        let sweep = Address::repeat_byte(0x55);
        let topics = [
            exit_path2_event_topic(),
            owner.into_word(),
            cand.into_word(),
        ];
        let reg = PQ_REGISTRY_A1_ADDRESS;
        let resign = decode_exit_path2_log(reg, &topics, &log_data(0, sweep, 0, 0, 0)).unwrap();
        let call = exit_path2_system_call(&resign).unwrap();
        assert_eq!(call.caller, owner);
        assert_eq!(call.to, VALIDATOR_0X88_ADDRESS);
        assert_eq!(call.sweep_to, sweep);
        assert_eq!(&call.data[..4], &keccak256("resign(address)")[..4]);
        assert_eq!(&call.data[4..], cand.into_word().as_slice());

        let wd = decode_exit_path2_log(reg, &topics, &log_data(1, sweep, 77, 3, 4)).unwrap();
        assert_eq!((wd.withdraw_block, wd.withdraw_index, wd.nonce), (77, 3, 4));
        let call = exit_path2_system_call(&wd).unwrap();
        assert_eq!(
            &call.data[..4],
            &keccak256("withdraw(uint256,uint256)")[..4]
        );
        assert_eq!(&call.data[4..36], &word(77));
        assert_eq!(&call.data[36..68], &word(3));
    }

    #[test]
    fn malformed_exit_logs_fail_closed() {
        let owner = Address::repeat_byte(0x11);
        let cand = Address::repeat_byte(0x22);
        let sweep = Address::repeat_byte(0x55);
        let topics = [
            exit_path2_event_topic(),
            owner.into_word(),
            cand.into_word(),
        ];
        let reg = PQ_REGISTRY_A1_ADDRESS;
        let good = log_data(0, sweep, 0, 0, 0);
        assert_eq!(
            decode_exit_path2_log(VALIDATOR_0X88_ADDRESS, &topics, &good),
            Err(ExitPath2Error::NotExitLog)
        );
        let bad_topic = [B256::repeat_byte(1), owner.into_word(), cand.into_word()];
        assert_eq!(
            decode_exit_path2_log(reg, &bad_topic, &good),
            Err(ExitPath2Error::NotExitLog)
        );
        assert_eq!(
            decode_exit_path2_log(reg, &topics[..2], &good),
            Err(ExitPath2Error::NotExitLog)
        );
        assert_eq!(
            decode_exit_path2_log(reg, &topics, &good[..159]),
            Err(ExitPath2Error::MalformedLog)
        );
        assert_eq!(
            decode_exit_path2_log(reg, &topics, &log_data(2, sweep, 0, 0, 0)),
            Err(ExitPath2Error::UnknownAction)
        );
        assert_eq!(
            decode_exit_path2_log(reg, &topics, &log_data(0, Address::ZERO, 0, 0, 0)),
            Err(ExitPath2Error::ZeroSweepTo)
        );
        let mut dirty = good.clone();
        dirty[0] = 1;
        assert_eq!(
            decode_exit_path2_log(reg, &topics, &dirty),
            Err(ExitPath2Error::MalformedLog)
        );
    }
}
