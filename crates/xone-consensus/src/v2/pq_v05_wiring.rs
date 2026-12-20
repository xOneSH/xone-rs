//! End-to-end v0.5 devnet execution wiring for the standalone Option A1 `PQRegistry` at
//! `0x0000…009b` (XDPoS PQ Consensus v0.5). Built only with the `pq-devnet` feature.
//!
//! Pure, deterministic helpers with no I/O, no clock and no global state. The block processor
//! (`xone-executor`) is the intended caller; this module does not call it and it does not call
//! this module yet. The integration points are listed below and in
//! `spec/consensus/pq-v05-devnet-wiring.md`.
//!
//! * [`registry_genesis_alloc`]: the genesis `alloc` entry of `0x…009b` (pinned runtime code and
//!   the packed slot-0 configuration). `0x88` is never part of the entry.
//! * [`gap_block_commit`]: at the gap block of an epoch, from migration Stage 1 on, the slot-7
//!   (`pqKeysRoot[epoch]`) and slot-8 (`latestCommittedEpoch`) writes of the active key set.
//! * [`post_tx_exit_dispatch`]: after each successful transaction, in Stage 3 only, the `0x88`
//!   system calls for the `ExitPath2Requested` logs that transaction emitted.
//!
//! Every helper returns no writes unless the stage allows it, and every stage is
//! `PqMigrationStage::Inactive` unless a devnet genesis schedules the stage rows, so nothing here
//! activates on any live network without a fork-block decision by the owner.
//!
//! Side-channel note: all inputs (addresses, public keys, roots, logs, stage numbers) are public
//! on-chain or configuration data; no secret key material is handled, so no constant-time
//! requirement applies to this module. Off-chain owner and validator signers must still use
//! constant-time ML-DSA / SLH-DSA implementations.

use alloy_primitives::{Address, Bytes, Log, B256, U256};
use xone_chainspec::PqMigrationStage;

use crate::v2::pq_exit_path2::{decode_exit_path2_log, exit_path2_system_call, ExitSystemCall};
use crate::v2::pq_keys_root::{plan_epoch_commit, ActiveKeyLeaf, StorageWrite};
use crate::v2::pq_registry_a1::{
    pq_registry_a1_runtime_bytes, RegistryConfig, PQ_REGISTRY_A1_ADDRESS, SLOT_CONFIG,
};

/// Largest number of `ExitPath2Requested` logs dispatched from one transaction.
pub const MAX_EXIT_DISPATCH_PER_TX: usize = 64;

/// Genesis `alloc` entry of the `PQRegistry`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistryGenesisAlloc {
    /// Always [`PQ_REGISTRY_A1_ADDRESS`].
    pub address: Address,
    /// Pinned `PQRegistry` runtime bytecode.
    pub code: Bytes,
    /// Slot 0 and the packed configuration word.
    pub storage: [(B256, U256); 1],
}

/// Why a wiring helper refused its input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WiringError {
    /// The pinned runtime hex did not decode or had the wrong length.
    RuntimeUnavailable,
    /// Slot-0 field is zero where the contract needs a positive length, or `gap_len >= epoch_len`.
    BadConfig,
    /// The epoch commit could not be planned (zero root, too many or duplicate keys, stale epoch).
    Commit(crate::v2::pq_keys_root::PqKeysRootError),
    /// More exit logs in one transaction than [`MAX_EXIT_DISPATCH_PER_TX`].
    TooManyExitLogs,
}

/// Pack a slot-0 configuration word: `epochLen` bits 0..63, `gapLen` bits 64..127,
/// `freezeBlock` bits 128..191, `deadline1Block` bits 192..255 (little-endian field order,
/// matching `pq_registry_a1::read_config`).
pub fn pack_config_slot0(cfg: &RegistryConfig) -> U256 {
    U256::from(cfg.epoch_len)
        | (U256::from(cfg.gap_len) << 64)
        | (U256::from(cfg.freeze_block) << 128)
        | (U256::from(cfg.deadline1_block) << 192)
}

/// Build the genesis `alloc` entry for `0x…009b`. Rejects a zero length or `gap_len >= epoch_len`.
pub fn registry_genesis_alloc(cfg: &RegistryConfig) -> Result<RegistryGenesisAlloc, WiringError> {
    if cfg.epoch_len == 0 || cfg.gap_len == 0 || cfg.gap_len >= cfg.epoch_len {
        return Err(WiringError::BadConfig);
    }
    let code = pq_registry_a1_runtime_bytes().ok_or(WiringError::RuntimeUnavailable)?;
    Ok(RegistryGenesisAlloc {
        address: PQ_REGISTRY_A1_ADDRESS,
        code: Bytes::from(code),
        storage: [(B256::from(U256::from(SLOT_CONFIG)), pack_config_slot0(cfg))],
    })
}

/// True for the gap block of an epoch: `number % epoch_len == epoch_len - gap_len`, for
/// `number > 0` and `0 < gap_len < epoch_len`.
pub fn is_gap_block(number: u64, epoch_len: u64, gap_len: u64) -> bool {
    if number == 0 || epoch_len == 0 || gap_len == 0 || gap_len >= epoch_len {
        return false;
    }
    number % epoch_len == epoch_len - gap_len
}

/// Epoch index that the gap block `number` fixes: `number / epoch_len + 1`.
pub fn epoch_of_gap_block(number: u64, epoch_len: u64) -> u64 {
    if epoch_len == 0 {
        return 0;
    }
    number / epoch_len + 1
}

/// Storage writes for the gap block `number`.
///
/// Returns an empty list unless `stage >= Stage1Registration` and `number` is a gap block.
/// Integration point: the end of gap-block execution in the block processor, applied to the
/// `0x…009b` account of the block's state diff after the block's transactions.
pub fn gap_block_commit(
    stage: PqMigrationStage,
    number: u64,
    cfg: &RegistryConfig,
    entries: &[ActiveKeyLeaf],
    sload_registry: impl Fn(B256) -> U256,
) -> Result<Vec<StorageWrite>, WiringError> {
    if stage < PqMigrationStage::Stage1Registration
        || !is_gap_block(number, cfg.epoch_len, cfg.gap_len)
    {
        return Ok(Vec::new());
    }
    let epoch = epoch_of_gap_block(number, cfg.epoch_len);
    let writes = plan_epoch_commit(epoch, entries, sload_registry).map_err(WiringError::Commit)?;
    Ok(writes.to_vec())
}

/// System calls for the `ExitPath2Requested` logs of one successful transaction.
///
/// Returns an empty list unless `stage >= Stage3EcdsaFreeze` (Stage 3 or Stage 4) and the transaction succeeded.
/// Logs from any other emitter, or with another topic, are ignored; a malformed exit log is
/// skipped (the registry only emits well-formed ones). More than
/// [`MAX_EXIT_DISPATCH_PER_TX`] exit logs is an error.
/// Integration point: after each transaction receipt in the block processor, in receipt order,
/// executed as system calls before the next transaction.
pub fn post_tx_exit_dispatch(
    stage: PqMigrationStage,
    tx_success: bool,
    logs: &[Log],
) -> Result<Vec<ExitSystemCall>, WiringError> {
    if stage < PqMigrationStage::Stage3EcdsaFreeze || !tx_success {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for log in logs {
        let Ok(intent) =
            decode_exit_path2_log(log.address, log.data.topics(), log.data.data.as_ref())
        else {
            continue;
        };
        if out.len() == MAX_EXIT_DISPATCH_PER_TX {
            return Err(WiringError::TooManyExitLogs);
        }
        if let Ok(call) = exit_path2_system_call(&intent) {
            out.push(call);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloy_primitives::{address, LogData};

    use super::*;
    use crate::v2::pq_exit_path2::{
        exit_path2_event_topic, EXIT_ACTION_RESIGN, VALIDATOR_0X88_ADDRESS,
    };
    use crate::v2::pq_keys_root::pq_keys_root;
    use crate::v2::pq_registry_a1::{read_config, PQ_REGISTRY_A1_RUNTIME_BYTES_LEN};

    fn cfg() -> RegistryConfig {
        RegistryConfig {
            epoch_len: 60,
            gap_len: 30,
            freeze_block: 480,
            deadline1_block: 600,
        }
    }

    fn fallback_alloc() -> RegistryGenesisAlloc {
        RegistryGenesisAlloc {
            address: Address::ZERO,
            code: Bytes::new(),
            storage: [(B256::ZERO, U256::ZERO)],
        }
    }

    fn exit_log(emitter: Address, nonce: u64) -> Log {
        let mut data = Vec::new();
        data.extend_from_slice(&U256::from(EXIT_ACTION_RESIGN).to_be_bytes::<32>());
        data.extend_from_slice(
            address!("00000000000000000000000000000000000000aa")
                .into_word()
                .as_slice(),
        );
        for v in [0u64, 0, nonce] {
            data.extend_from_slice(&U256::from(v).to_be_bytes::<32>());
        }
        let topics = vec![
            exit_path2_event_topic(),
            address!("00000000000000000000000000000000000000b1").into_word(),
            address!("00000000000000000000000000000000000000c1").into_word(),
        ];
        Log {
            address: emitter,
            data: LogData::new_unchecked(topics, Bytes::from(data)),
        }
    }

    fn entries() -> Vec<ActiveKeyLeaf> {
        vec![ActiveKeyLeaf {
            candidate: address!("00000000000000000000000000000000000000c1"),
            scheme_id: 1,
            active_pk: vec![7u8; 1312],
        }]
    }

    #[test]
    fn genesis_alloc_pins_runtime_and_round_trips_slot0() {
        let a = registry_genesis_alloc(&cfg()).unwrap_or_else(|_| fallback_alloc());
        assert_eq!(a.address, PQ_REGISTRY_A1_ADDRESS);
        assert_eq!(a.code.len(), PQ_REGISTRY_A1_RUNTIME_BYTES_LEN);
        assert_ne!(a.address, VALIDATOR_0X88_ADDRESS);
        let (slot, value) = a.storage[0];
        assert_eq!(slot, B256::ZERO);
        let read = read_config(|s| if s == slot { value } else { U256::ZERO });
        assert_eq!(read, cfg());
        for bad in [
            RegistryConfig {
                epoch_len: 0,
                ..cfg()
            },
            RegistryConfig {
                gap_len: 0,
                ..cfg()
            },
            RegistryConfig {
                gap_len: 60,
                ..cfg()
            },
        ] {
            assert_eq!(registry_genesis_alloc(&bad), Err(WiringError::BadConfig));
        }
    }

    #[test]
    fn gap_block_detection_matches_epoch_60_gap_30() {
        assert!(is_gap_block(30, 60, 30));
        assert!(is_gap_block(90, 60, 30));
        assert!(!is_gap_block(29, 60, 30));
        assert!(!is_gap_block(31, 60, 30));
        assert!(!is_gap_block(0, 60, 30));
        assert!(!is_gap_block(60, 60, 30));
        assert_eq!(epoch_of_gap_block(30, 60), 1);
        assert_eq!(epoch_of_gap_block(90, 60), 2);
    }

    #[test]
    fn gap_commit_only_from_stage1_and_only_on_gap_blocks() {
        let empty = |_s: B256| U256::ZERO;
        assert_eq!(
            gap_block_commit(PqMigrationStage::Inactive, 30, &cfg(), &entries(), empty),
            Ok(Vec::new())
        );
        for stage in [
            PqMigrationStage::Stage1Registration,
            PqMigrationStage::Stage2Hybrid,
            PqMigrationStage::Stage3EcdsaFreeze,
        ] {
            assert_eq!(
                gap_block_commit(stage, 31, &cfg(), &entries(), empty),
                Ok(Vec::new())
            );
            let w = gap_block_commit(stage, 30, &cfg(), &entries(), empty)
                .unwrap_or_else(|_| Vec::new());
            assert_eq!(w.len(), 2);
            let root = pq_keys_root(&entries()).unwrap_or(B256::ZERO);
            assert_eq!(w[0].value, U256::from_be_bytes(root.0));
            assert_eq!(w[1].slot, B256::from(U256::from(8u64)));
            assert_eq!(w[1].value, U256::from(1u64));
        }
    }

    #[test]
    fn gap_commit_rejects_a_stale_epoch() {
        let committed = |s: B256| {
            if s == B256::from(U256::from(8u64)) {
                U256::from(1u64)
            } else {
                U256::ZERO
            }
        };
        assert!(matches!(
            gap_block_commit(
                PqMigrationStage::Stage1Registration,
                30,
                &cfg(),
                &entries(),
                committed
            ),
            Err(WiringError::Commit(_))
        ));
        // the next gap block commits epoch 2
        let w = gap_block_commit(
            PqMigrationStage::Stage2Hybrid,
            90,
            &cfg(),
            &entries(),
            committed,
        )
        .unwrap_or_else(|_| Vec::new());
        assert_eq!(w.len(), 2);
        assert_eq!(w[1].value, U256::from(2u64));
    }

    #[test]
    fn exit_dispatch_only_in_stage3_for_successful_registry_logs() {
        let logs = vec![
            exit_log(PQ_REGISTRY_A1_ADDRESS, 1),
            exit_log(VALIDATOR_0X88_ADDRESS, 2),
        ];
        for stage in [
            PqMigrationStage::Inactive,
            PqMigrationStage::Stage1Registration,
            PqMigrationStage::Stage2Hybrid,
        ] {
            assert_eq!(post_tx_exit_dispatch(stage, true, &logs), Ok(Vec::new()));
        }
        assert_eq!(
            post_tx_exit_dispatch(PqMigrationStage::Stage3EcdsaFreeze, false, &logs),
            Ok(Vec::new())
        );
        let calls = post_tx_exit_dispatch(PqMigrationStage::Stage3EcdsaFreeze, true, &logs)
            .unwrap_or_else(|_| Vec::new());
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].to, VALIDATOR_0X88_ADDRESS);
        assert_eq!(
            calls[0].caller,
            address!("00000000000000000000000000000000000000b1")
        );
    }

    #[test]
    fn exit_dispatch_is_bounded() {
        let logs: Vec<Log> = (0..=MAX_EXIT_DISPATCH_PER_TX)
            .map(|i| exit_log(PQ_REGISTRY_A1_ADDRESS, u64::try_from(i).unwrap_or(0)))
            .collect();
        assert_eq!(
            post_tx_exit_dispatch(PqMigrationStage::Stage3EcdsaFreeze, true, &logs),
            Err(WiringError::TooManyExitLogs)
        );
        assert_eq!(
            post_tx_exit_dispatch(
                PqMigrationStage::Stage3EcdsaFreeze,
                true,
                &logs[..MAX_EXIT_DISPATCH_PER_TX]
            )
            .map(|v| v.len()),
            Ok(MAX_EXIT_DISPATCH_PER_TX)
        );
    }
}
