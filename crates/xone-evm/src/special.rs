//! Transactions that do not run in the EVM, and the `TIPSigning` block rule.
//!
//! * [`apply_sign_tx`]: geth `ApplySigningTransaction`, `core/state_processor.go:883-933`;
//! * [`apply_empty_tx`]: geth `ApplyEmptyTransaction`, `core/state_processor.go:943-975`;
//! * [`tip_signing_diff`]: geth `ApplyTIPSigningHardFork`, `core/state_processor.go:321-327`.
//!
//! Both transaction paths use no gas, so `usedGas` of the block does not change and the receipt
//! carries the running `cumulativeGasUsed` unchanged. The receipt is a legacy receipt whatever the
//! transaction type (`state_processor.go:917-927`): the type decides the receipt-trie encoding.

use crate::route::BLOCK_SIGNERS;
use alloy_primitives::{logs_bloom, Address, Bloom, Log, LogData, B256};
use alloy_rlp::{Encodable, Header};
use xone_chainspec::{ChainSpec, ForkBlock};

/// The consensus fields of a receipt (geth `types.Receipt`, `core/types/receipt.go`). A log keeps
/// only address, topics and data: block number, hashes and indices are derived, not encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    /// Transaction type, which is the receipt-trie prefix byte when not zero.
    pub tx_type: u8,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub gas_used: u64,
    pub logs: Vec<Log>,
    pub bloom: Bloom,
    /// Intermediate state root after this transaction (pre-Byzantium). When
    /// set, it is the first receipt field instead of the status flag.
    pub post_state: Option<B256>,
    /// EIP-8141 (Bogota): a frame transaction's receipt, `rlp([cumulativeGasUsed, payer,
    /// frameReceipts])` behind type 6, with no status and no bloom. `logs` and `bloom` then hold
    /// every frame's logs in frame order, for the block bloom.
    pub frame: Option<Box<FrameTxReceipt>>,
}

/// The per-transaction part of a frame transaction receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameTxReceipt {
    pub payer: Address,
    pub frames: Vec<FrameReceipt>,
}

/// One frame's outcome: status 0 failed, 1 succeeded, 2 skipped.
#[derive(Debug, Clone, PartialEq, Eq, alloy_rlp::RlpEncodable, alloy_rlp::RlpDecodable)]
pub struct FrameReceipt {
    pub status: u8,
    pub gas_used: FrameGasUsed,
    pub logs: Vec<Log>,
}

/// Gas a frame used, per dimension.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, alloy_rlp::RlpEncodable, alloy_rlp::RlpDecodable,
)]
pub struct FrameGasUsed {
    pub execution: u64,
    pub state: u64,
}

impl Receipt {
    /// A frame transaction receipt; `logs` are taken from the frames.
    pub fn frame(cumulative_gas_used: u64, gas_used: u64, f: FrameTxReceipt) -> Self {
        let logs: Vec<Log> = f
            .frames
            .iter()
            .flat_map(|r| r.logs.iter().cloned())
            .collect();
        let mut r = Self::new(6, true, cumulative_gas_used, gas_used, logs);
        r.frame = Some(Box::new(f));
        r
    }

    pub fn new(
        tx_type: u8,
        success: bool,
        cumulative_gas_used: u64,
        gas_used: u64,
        logs: Vec<Log>,
    ) -> Self {
        let bloom = logs_bloom(logs.iter());
        Self {
            tx_type,
            success,
            cumulative_gas_used,
            gas_used,
            logs,
            bloom,
            post_state: None,
            frame: None,
        }
    }

    /// The bytes a receipt trie holds (geth `Receipt.MarshalBinary`):
    /// `rlp([status or postState, cumulativeGasUsed, bloom, logs])`, behind the
    /// type byte for a typed receipt. Before Byzantium the first field is the
    /// intermediate state root.
    pub fn encode(&self) -> Vec<u8> {
        if let Some(f) = &self.frame {
            let payload_length =
                self.cumulative_gas_used.length() + f.payer.length() + f.frames.length();
            let mut out = vec![6];
            Header {
                list: true,
                payload_length,
            }
            .encode(&mut out);
            self.cumulative_gas_used.encode(&mut out);
            f.payer.encode(&mut out);
            f.frames.encode(&mut out);
            return out;
        }
        let status = u64::from(self.success);
        let first_len = self
            .post_state
            .as_ref()
            .map_or_else(|| status.length(), Encodable::length);
        let payload_length = first_len
            + self.cumulative_gas_used.length()
            + self.bloom.length()
            + self.logs.length();
        let mut out = Vec::new();
        if self.tx_type != 0 {
            out.push(self.tx_type);
        }
        Header {
            list: true,
            payload_length,
        }
        .encode(&mut out);
        if let Some(root) = &self.post_state {
            root.encode(&mut out);
        } else {
            status.encode(&mut out);
        }
        self.cumulative_gas_used.encode(&mut out);
        self.bloom.encode(&mut out);
        self.logs.encode(&mut out);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpecialError {
    /// geth `state_processor.go:894-897`.
    #[error("signing tx nonce mismatch: state={state} tx={tx}")]
    NonceMismatch { state: u64, tx: u64 },
    /// Before Byzantium geth writes an intermediate state root into the receipt. `TIPSigning` and
    /// `TIPXDCX` come after Byzantium on every network, so xone does not build that receipt.
    #[error("receipt of a special transaction before Byzantium needs an intermediate root")]
    PreByzantium,
    /// EIP-7851 on the routes that skip the EVM, from the XDC devnet row
    /// [`crate::spec::XdcRules::set_self_delegate`]: the sender holds `0xef0101 || delegate`
    /// ([`holds_retired_key`]), as EIP-3607 refuses it in the EVM.
    #[error("sender key retired: {0} holds an 0xef0101 delegation")]
    SenderKeyRetired(Address),
}

/// EIP-7851: an account holding `code` has retired its ECDSA key when `code` is the indicator
/// `0xef0101 || delegate`.
pub fn holds_retired_key(code: &[u8]) -> bool {
    crate::self_delegate::retired_delegate(code).is_some()
}

/// A log with only an address: no topics, no data (geth builds `types.Log{Address, BlockNumber}`).
fn minimal_log(address: Address) -> Log {
    Log {
        address,
        data: LogData::default(),
    }
}

/// Apply a sign transaction (a [`crate::route::Route::SignTx`]): no EVM, no gas, the sender's nonce
/// goes up by one, and one log `{Address: 0x89}` is emitted. `state_nonce` is the sender's nonce
/// before the transaction (0 for an account that does not exist) and must equal the transaction's.
/// The log has no topics and no data: the `Sign` event of the contract never fires, as the geth
/// comment at `state_processor.go:899-905` records. `cumulative_gas_used` is the block's running
/// total, passed through (`gp.Used()`, `state_processor.go:236`). Returns the sender's new nonce,
/// the only state change, and the receipt.
pub fn apply_sign_tx(
    spec: &ChainSpec,
    number: u64,
    state_nonce: u64,
    tx_nonce: u64,
    cumulative_gas_used: u64,
) -> Result<(u64, Receipt), SpecialError> {
    if !spec.byzantium.is_active(number) {
        return Err(SpecialError::PreByzantium);
    }
    if state_nonce != tx_nonce {
        return Err(SpecialError::NonceMismatch {
            state: state_nonce,
            tx: tx_nonce,
        });
    }
    let receipt = Receipt::new(
        0,
        true,
        cumulative_gas_used,
        0,
        vec![minimal_log(BLOCK_SIGNERS)],
    );
    Ok((state_nonce + 1, receipt))
}

/// Apply an XDCx empty transaction (a [`crate::route::Route::XdcxEmpty`]): no state change at all,
/// not even the nonce, and one log `{Address: to}` (geth `ApplyEmptyTransaction`, which the
/// ADR-009 working assumption adopts: xOne runs no XDCx engine).
pub fn apply_empty_tx(
    spec: &ChainSpec,
    number: u64,
    to: Address,
    cumulative_gas_used: u64,
) -> Result<Receipt, SpecialError> {
    if !spec.byzantium.is_active(number) {
        return Err(SpecialError::PreByzantium);
    }
    Ok(Receipt::new(
        0,
        true,
        cumulative_gas_used,
        0,
        vec![minimal_log(to)],
    ))
}

/// The `TIPSigning` block rule: at exactly the block where `IsTIPSigning` first holds
/// (`EffectiveTIPSigningBlock().Cmp(number) == 0`, `params/config.go:3307`), before the first
/// transaction of the block, contract 0x89 is self-destructed and removed. The sequence in geth is
/// `IntermediateRoot(false)`, `SelfDestruct(0x89)`, `Finalise(true)`, `IntermediateRoot(true)`
/// (`state_processor.go:321-327`). The first root is discarded: it only opens the trie for the
/// path database, so the rule as a state change is the removal alone, and the parent root with that
/// removal applied is the root the second call returns. Returns the account to remove (its code and
/// storage go with it); removing an absent account is a no-op, as `SelfDestruct` is.
pub fn tip_signing_wipe(spec: &ChainSpec, number: u64) -> Option<Address> {
    (spec.effective.tip_signing == ForkBlock::At(number)).then_some(BLOCK_SIGNERS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;

    #[test]
    fn post_state_is_the_first_receipt_field() {
        let root = b256!("1111111111111111111111111111111111111111111111111111111111111111");
        let mut r = Receipt::new(0, true, 21000, 21000, vec![]);
        r.post_state = Some(root);
        let enc = r.encode();
        let status_only = Receipt::new(0, true, 21000, 21000, vec![]).encode();
        assert_ne!(enc, status_only);
        assert!(enc.windows(32).any(|w| w == root.as_slice()));
    }
}
