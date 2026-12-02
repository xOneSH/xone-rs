//! Probes of a TRC21 `apply(token)` call and an XDCX listing `apply(token)` call
//! (geth `ValidateXDCZApplyTransaction` / `ValidateXDCXApplyTransaction` in
//! `core/token_validator.go`).
//!
//! geth runs them in three places, each on its own copy of a state:
//!
//! * block import (`StateProcessor.Process`, `core/state_processor.go`): before the transaction,
//!   on a copy of the state the block has built so far, gated on the receiver window at the
//!   block's number. A failed probe makes the block invalid ([`check_in_block`]);
//! * the miner (`miner/worker.go`, `commitTransactions`): on the head state, gated on the window
//!   at the head's number; a failed probe skips the account (the producer drops a transaction
//!   the in-block check refuses, with its sender's later ones);
//! * the pool (`legacypool.validateTx`): on a copy of the pool's head state, gated on the window
//!   at the head's number; a failed probe refuses the transaction ([`check_at_head`]).
//!
//! In every case the probe calls see the chain's current header (`chain.CurrentHeader()` in
//! `CallContractWithState`), which during import is the parent of the block. `eth_call`,
//! `eth_estimateGas`, `eth_simulateV1` and the tracers never run the probes.
//!
//! The probes share one state copy: the balance probe's slot write and everything its call
//! writes (the fake caller's nonce, any storage the token writes) are seen by the second probe.

use crate::{overlay::Overlay, tx::Tx, Env, ExecError};
use alloy_primitives::{address, Address, Bytes, B256, U256};
use revm::{
    context::{result::ExecutionResult, ContextSetters, TxEnv},
    context_interface::JournalTr,
    handler::Handler,
    inspector::NoOpInspector,
    primitives::TxKind,
};
use xone_chainspec::{smc_addresses, ChainSpec};
use xone_evm::{
    fees::block_author,
    handler::{build_evm_inspected, XdcHandler},
    spec::{rules_at, XdcBlock, XdcRules},
};
use xone_primitives::Header;
use xone_state::{
    system_contracts::{mapping_slot, trc21_issuer},
    StateRead,
};

/// `apply(address)`, geth `common.XDCZApplyMethod` / `XDCXApplyMethod` (`0xc6b32f34`).
const APPLY: [u8; 4] = [0xc6, 0xb3, 0x2f, 0x34];
/// `balanceOf(address)`.
const BALANCE_OF: [u8; 4] = [0x70, 0xa0, 0x82, 0x31];
/// `minFee()`.
const MIN_FEE: [u8; 4] = [0x24, 0xec, 0x75, 0x90];
/// `decimals()`.
const DECIMALS: [u8; 4] = [0x31, 0x3c, 0xe5, 0x67];

/// Address written and then queried, geth `ValidateBalanceSlot`.
const PROBE_HOLDER: Address = address!("0000000000000000000000000000000000000123");
/// Fixed stand-in for geth's `rand.Intn(1000000000)`; the canonical result does not depend on
/// the exact value.
const PROBE_VALUE: U256 = U256::from_limbs([1_234_567_890, 0, 0, 0]);
/// geth `common.BasePrice` credited to the fake caller of the probe.
const FAKE_CALLER: Address = address!("0000000000000000000000000000000000000001");
const FAKE_BALANCE: U256 = U256::from_limbs([1_000_000_000_000_000_000, 0, 0, 0]);
const PROBE_GAS: u64 = 1_000_000;

enum Kind {
    /// TRC21 issuer apply: `balanceOf` at slot 0 and `minFee` at slot 1.
    Trc21,
    /// XDCX listing apply: `balanceOf` at slot 0 and `decimals()`.
    Listing,
}

/// Whether `t` is an `apply(token)` call to the TRC21 issuer or the XDCX listing contract
/// (geth `IsXDCZApplyTransaction` / `IsXDCXApplyTransaction`).
pub fn is_apply_tx(spec: &ChainSpec, t: &Tx) -> bool {
    classify(spec, t).is_some()
}

/// Whether the probes run for `t` with the receiver window taken at `window`.
pub(crate) fn applies(spec: &ChainSpec, window: u64, t: &Tx) -> bool {
    spec.is_tip_xdcx_receiver(window) && is_apply_tx(spec, t)
}

fn classify(spec: &ChainSpec, t: &Tx) -> Option<(Kind, Address)> {
    let data = t.data.as_ref();
    if data.len() != 36 || data[..4] != APPLY {
        return None;
    }
    let to = t.to?;
    let token = token_of(data);
    // geth treats a zero SMC address as absent, so a call to the zero address never matches
    let (issuer, listing) = (issuer_smc(spec), listing_smc(spec));
    if !issuer.is_zero() && to == issuer {
        return Some((Kind::Trc21, token));
    }
    if !listing.is_zero() && to == listing {
        return Some((Kind::Listing, token));
    }
    None
}

fn token_of(data: &[u8]) -> Address {
    let mut word = [0u8; 32];
    word.copy_from_slice(&data[4..36]);
    Address::from_word(B256::from(word))
}

/// The TRC21 issuer of the chain (geth `config.TRC21IssuerSMC`). Chain 5551 uses the mainnet
/// address, as geth's devnet preset does for chain 551; `smc_addresses` does not yet list 5551.
fn issuer_smc(spec: &ChainSpec) -> Address {
    if let Some(a) = spec.trc21_issuer {
        return a;
    }
    let (trc21, _, _, _) = smc_addresses(spec.chain_id);
    if !trc21.is_zero() {
        trc21
    } else if spec.chain_id == 5551 {
        address!("8c0faeb5C6bEd2129b8674F262Fd45c4e9468bee")
    } else {
        Address::ZERO
    }
}

fn listing_smc(spec: &ChainSpec) -> Address {
    let (_, listing, _, _) = smc_addresses(spec.chain_id);
    if !listing.is_zero() {
        listing
    } else if spec.chain_id == 5551 {
        address!("DE34dD0f536170993E8CFF639DdFfCF1A85D3E53")
    } else {
        Address::ZERO
    }
}

/// The block environment of the probe calls: geth `NewEVMBlockContext(chain.CurrentHeader(),
/// chain, nil)`, so the coinbase is the header's author (`engine.Author`, zero when it cannot be
/// recovered), and the fork rules are those of that header.
pub(crate) struct ProbeHead {
    rules: XdcRules,
    block: XdcBlock,
}

impl ProbeHead {
    pub(crate) fn of(spec: &ChainSpec, h: &Header) -> Result<Self, ExecError> {
        let rules = rules_at(spec, h.number, h.timestamp, h.difficulty)?;
        let block = XdcBlock {
            number: h.number,
            timestamp: h.timestamp,
            beneficiary: block_author(spec, h).unwrap_or(Address::ZERO),
            gas_limit: h.gas_limit,
            difficulty: h.difficulty,
            base_fee: h
                .base_fee
                .map(u64::try_from)
                .transpose()
                .map_err(|_| ExecError::Unsupported("base fee above 2^64"))?,
            prevrandao: Some(h.mix_digest),
            excess_blob_gas: h.excess_blob_gas,
            blob_base_fee: None,
            slot_num: h.slot_number.unwrap_or(0),
        };
        Ok(Self { rules, block })
    }
}

/// The block-import check: the probes for `t` on a copy of `overlay` (the state the block has
/// built so far), called with `head` (the parent of the block). The caller gates on
/// [`applies`] at the block's number. The text of a failed probe is the reason the block is
/// invalid.
pub(crate) fn check_in_block<S: StateRead, E: Env>(
    spec: &ChainSpec,
    head: &ProbeHead,
    overlay: &Overlay<'_, S, E>,
    t: &Tx,
) -> Result<(), String> {
    let Some((kind, token)) = classify(spec, t) else {
        return Ok(());
    };
    let mut scratch = overlay.throwaway();
    match kind {
        Kind::Trc21 => {
            probe_balance(spec, head, &mut scratch, token)?;
            probe_min_fee(spec, head, &mut scratch, token)
        }
        Kind::Listing => {
            probe_balance(spec, head, &mut scratch, token)?;
            probe_decimals(spec, head, &mut scratch, token)
        }
    }
}

/// The pool's check (geth `legacypool.validateTx` with a nil block number): the receiver window
/// at `head`'s number, the probes on a copy of `view` (the state after `head`), called with
/// `head`. `Ok` for a transaction that is not an apply call or outside the window.
pub fn check_at_head<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    env: &E,
    head: &Header,
    t: &Tx,
) -> Result<(), String> {
    if !applies(spec, head.number, t) {
        return Ok(());
    }
    let ctx = ProbeHead::of(spec, head).map_err(|e| e.to_string())?;
    check_in_block(spec, &ctx, &Overlay::new(view, env), t)
}

fn probe_balance<S: StateRead, E: Env>(
    spec: &ChainSpec,
    head: &ProbeHead,
    scratch: &mut Overlay<'_, S, E>,
    token: Address,
) -> Result<(), String> {
    scratch.set_slot(
        token,
        B256::from(mapping_slot(PROBE_HOLDER.into_word(), 0).to_be_bytes::<32>()),
        PROBE_VALUE,
    );
    match view_call(
        spec,
        head,
        scratch,
        token,
        call_data(&BALANCE_OF, Some(PROBE_HOLDER)),
    ) {
        Ok(v) if v == PROBE_VALUE => Ok(()),
        Ok(_) => Err(format!("invalid balance slot. Token: {token}")),
        Err(e) => Err(format!(
            "cannot get balance at slot 0 . Token: {token} . Err: {e}"
        )),
    }
}

fn probe_min_fee<S: StateRead, E: Env>(
    spec: &ChainSpec,
    head: &ProbeHead,
    scratch: &mut Overlay<'_, S, E>,
    token: Address,
) -> Result<(), String> {
    scratch.set_slot(token, trc21_issuer::min_fee_slot(), PROBE_VALUE);
    match view_call(spec, head, scratch, token, call_data(&MIN_FEE, None)) {
        Ok(v) if v == PROBE_VALUE => Ok(()),
        Ok(_) => Err(format!("invalid minFee slot. Token: {token}")),
        Err(e) => Err(format!(
            "cannot get minFee at slot 1 . Token: {token}. Err: {e}"
        )),
    }
}

fn probe_decimals<S: StateRead, E: Env>(
    spec: &ChainSpec,
    head: &ProbeHead,
    scratch: &mut Overlay<'_, S, E>,
    token: Address,
) -> Result<(), String> {
    match view_call(spec, head, scratch, token, call_data(&DECIMALS, None)) {
        // the ABI return type is `uint8`; a larger word does not unpack
        Ok(v) if v > U256::from(u8::MAX) => Err(format!(
            "cannot get token decimal. Token: {token} . Err: improperly encoded uint8 value"
        )),
        Ok(_) => Ok(()),
        Err(e) => Err(format!(
            "cannot get token decimal. Token: {token} . Err: {e}"
        )),
    }
}

/// The single return word the way geth's ABI unpacker reads it: the output must be a whole
/// number of 32-byte words, and the value is the first word.
fn first_word(output: &[u8]) -> Result<U256, String> {
    if output.is_empty() {
        return Err(
            "abi: attempting to unmarshal an empty string while arguments are expected".into(),
        );
    }
    if !output.len().is_multiple_of(32) {
        return Err(format!(
            "abi: improperly formatted output ({} bytes)",
            output.len()
        ));
    }
    Ok(U256::from_be_slice(&output[..32]))
}

fn call_data(sel: &[u8; 4], arg: Option<Address>) -> Bytes {
    let mut d = Vec::with_capacity(if arg.is_some() { 36 } else { 4 });
    d.extend_from_slice(sel);
    if let Some(a) = arg {
        d.extend_from_slice(a.into_word().as_slice());
    }
    Bytes::from(d)
}

/// geth `RunContract` and `CallContractWithState` on the shared probe state: the fake caller is
/// given `common.BasePrice`, the token's fee capacity is read from that state, the call runs as a
/// message (no nonce check, no fee, a 1,000,000 gas pool), and what it writes stays on `scratch`
/// for the next probe, as `ApplyMessage` leaves it on geth's copy.
fn view_call<S: StateRead, E: Env>(
    spec: &ChainSpec,
    head: &ProbeHead,
    scratch: &mut Overlay<'_, S, E>,
    to: Address,
    data: Bytes,
) -> Result<U256, String> {
    scratch.override_account(FAKE_CALLER, Some(FAKE_BALANCE), None, None, None, None);
    let token_fee = trc21_issuer::capacities(&View(scratch), trc21_issuer::issuer(spec))
        .get(&to)
        .copied();
    let mut evm = build_evm_inspected(
        scratch.throwaway(),
        spec,
        head.rules.clone(),
        &head.block,
        None,
        NoOpInspector,
    );
    evm.ctx.cfg.disable_nonce_check = true;
    evm.ctx.cfg.disable_eip3607 = true;
    evm.ctx.cfg.disable_block_gas_limit = true;
    // geth `vm.Config{NoBaseFee: true}` with zero fee fields: no fee-cap check, BASEFEE unchanged
    evm.ctx.cfg.disable_base_fee = true;
    evm.ctx.chain.token_fee = token_fee;
    evm.ctx.set_tx(TxEnv {
        tx_type: 0,
        caller: FAKE_CALLER,
        gas_limit: PROBE_GAS,
        gas_price: 0,
        gas_priority_fee: None,
        kind: TxKind::Call(to),
        value: U256::ZERO,
        data,
        nonce: 0,
        chain_id: None,
        ..TxEnv::default()
    });
    let result = XdcHandler::<Overlay<'_, S, E>, NoOpInspector>::default()
        .run(&mut evm)
        .map_err(|e| e.to_string())?;
    // keep the call's writes, reverted or not, on the shared copy
    let state = evm.ctx.journaled_state.finalize();
    let balances: std::collections::BTreeMap<Address, xone_primitives::WideBalance> = state
        .iter()
        .map(|(a, acct)| {
            (
                *a,
                crate::account_true_balance(acct, evm.ctx.journaled_state.side.get(a)),
            )
        })
        .collect();
    let db = evm.ctx.journaled_state.db_and_state_mut().0;
    db.commit(state, |a, _| balances[a].clone(), false)
        .map_err(|e| e.to_string())?;
    std::mem::swap(scratch, db);
    let output = match result {
        ExecutionResult::Success { output, .. } => output.into_data(),
        ExecutionResult::Revert { output, .. } => {
            return Err(format!("execution reverted: {output}"));
        }
        ExecutionResult::Halt { reason, .. } => {
            return Err(format!("execution halted: {reason:?}"));
        }
    };
    first_word(&output)
}

struct View<'a, 'b, S, E>(&'a Overlay<'b, S, E>);

impl<S: StateRead, E: Env> StateRead for View<'_, '_, S, E> {
    fn account(&self, a: Address) -> Option<xone_state::Account> {
        Overlay::account(self.0, a)
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.0.slot(a, k)
    }
}

#[cfg(test)]
mod selector_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use alloy_primitives::keccak256;

    #[test]
    fn apply_and_view_selectors_match_the_abi() {
        assert_eq!(&keccak256(b"apply(address)")[..4], APPLY);
        assert_eq!(&keccak256(b"balanceOf(address)")[..4], BALANCE_OF);
        assert_eq!(&keccak256(b"minFee()")[..4], MIN_FEE);
        assert_eq!(&keccak256(b"decimals()")[..4], DECIMALS);
    }

    #[test]
    fn the_return_word_is_read_the_way_the_abi_unpacker_reads_it() {
        let mut two = [0u8; 64];
        two[31] = 1;
        two[63] = 2;
        assert_eq!(first_word(&two), Ok(U256::from(1u64)));
        assert!(first_word(&[]).is_err());
        assert!(first_word(&[0u8; 31]).is_err());
        assert!(first_word(&[0u8; 33]).is_err());
        assert_eq!(first_word(&[0u8; 32]), Ok(U256::ZERO));
    }

    #[test]
    fn a_call_to_the_zero_address_never_matches_when_the_smc_is_absent() {
        let mut spec = xone_chainspec::devnet();
        spec.chain_id = 99999;
        spec.trc21_issuer = None;
        assert!(issuer_smc(&spec).is_zero());
        let mut data = APPLY.to_vec();
        data.extend_from_slice(Address::repeat_byte(0x44).into_word().as_slice());
        let t = Tx {
            ty: 0,
            chain_id: Some(99999),
            nonce: 0,
            gas_price: U256::from(1u64),
            priority_fee: None,
            gas: 100_000,
            to: Some(Address::ZERO),
            value: U256::ZERO,
            data: Bytes::from(data),
            access_list: vec![],
            from: Address::repeat_byte(0x11),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        };
        assert!(!is_apply_tx(&spec, &t));
    }

    #[test]
    fn apply_predicates_follow_the_destination_and_the_selector() {
        let spec = xone_chainspec::devnet();
        let issuer = issuer_smc(&spec);
        let listing = listing_smc(&spec);
        assert!(!issuer.is_zero());
        assert!(!listing.is_zero());
        let token = Address::repeat_byte(0x44);
        let mut data = APPLY.to_vec();
        data.extend_from_slice(token.into_word().as_slice());
        let tx = |to: Address, data: Bytes| Tx {
            ty: 0,
            chain_id: Some(spec.chain_id),
            nonce: 0,
            gas_price: U256::from(1u64),
            priority_fee: None,
            gas: 100_000,
            to: Some(to),
            value: U256::ZERO,
            data,
            access_list: vec![],
            from: Address::repeat_byte(0x11),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        };
        assert!(is_apply_tx(&spec, &tx(issuer, Bytes::from(data.clone()))));
        assert!(is_apply_tx(&spec, &tx(listing, Bytes::from(data.clone()))));
        assert!(!is_apply_tx(
            &spec,
            &tx(Address::repeat_byte(0x99), Bytes::from(data.clone()))
        ));
        assert!(!is_apply_tx(
            &spec,
            &tx(issuer, Bytes::from(APPLY.to_vec()))
        ));
        // a chain with no configured issuer must not match (geth treats a zero SMC as absent)
        let mut z = xone_chainspec::devnet();
        z.chain_id = 99999;
        z.trc21_issuer = None;
        assert!(!is_apply_tx(&z, &tx(issuer, Bytes::from(data))));
    }
}

#[cfg(test)]
mod block_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use crate::{execute_simulated, run_block, trace_unsealed, Env, SimFlags, TraceKind};
    use alloy_primitives::{keccak256, Bytes};
    use std::collections::BTreeMap;
    use xone_consensus::{
        chain::{BlockReader, HeaderView, SignTx},
        verify::Body,
    };
    use xone_primitives::{Header, WideBalance};
    use xone_state::Account;

    #[derive(Default)]
    struct Mem {
        accounts: BTreeMap<Address, Account>,
        slots: BTreeMap<(Address, B256), U256>,
        codes: BTreeMap<B256, Bytes>,
    }

    impl StateRead for Mem {
        fn account(&self, a: Address) -> Option<Account> {
            self.accounts.get(&a).cloned()
        }
        fn storage(&self, a: Address, k: B256) -> U256 {
            self.slots.get(&(a, k)).copied().unwrap_or(U256::ZERO)
        }
        fn root_with(&self, _: &xone_state::StateDiff) -> Result<B256, xone_state::Missing> {
            Ok(B256::ZERO)
        }
    }
    impl BlockReader for Mem {
        fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
            None
        }
        fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
            None
        }
    }
    impl Env for Mem {
        fn hash_of(&self, _: u64) -> Option<B256> {
            None
        }
        fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
            vec![]
        }
        fn code(&self, h: B256) -> Option<Bytes> {
            self.codes.get(&h).cloned()
        }
        fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn burn(&self, _: u64) -> Option<U256> {
            None
        }
    }

    /// A token that answers `balanceOf` from `balances_slot`, `minFee` from slot 1, and
    /// `decimals` as 18 (or reverts that selector when `decimals` is false).
    fn token_code(balances_slot: u8, decimals: bool) -> Bytes {
        token_code_with(balances_slot, decimals, &[], &[0x60, 0x01], &[0x60, 0x01])
    }

    /// [`token_code`] with hooks: `bal_pre` runs first in `balanceOf`, and the value `balanceOf`
    /// (`bal_gate`) or `minFee` (`min_gate`) returns is multiplied by what the gate pushes.
    fn token_code_with(
        balances_slot: u8,
        decimals: bool,
        bal_pre: &[u8],
        bal_gate: &[u8],
        min_gate: &[u8],
    ) -> Bytes {
        // Two-pass assembly: first collect body with 2-byte jump placeholders, then patch.
        let mut code = Vec::new();
        let mut patches: Vec<(usize, &'static str)> = Vec::new();
        let mut labels: BTreeMap<&'static str, usize> = BTreeMap::new();
        let jump = |code: &mut Vec<u8>, patches: &mut Vec<(usize, &'static str)>, name| {
            code.push(0x61); // PUSH2
            patches.push((code.len(), name));
            code.extend_from_slice(&[0, 0]);
            code.push(0x57); // JUMPI
        };

        // selector = shr(0xe0, calldataload(0))
        code.extend_from_slice(&[0x60, 0x00, 0x35, 0x60, 0xe0, 0x1c]);

        code.extend_from_slice(&[0x80, 0x63]); // DUP1 PUSH4
        code.extend_from_slice(&BALANCE_OF);
        code.push(0x14); // EQ
        jump(&mut code, &mut patches, "bal");

        code.extend_from_slice(&[0x80, 0x63]);
        code.extend_from_slice(&MIN_FEE);
        code.push(0x14);
        jump(&mut code, &mut patches, "min");

        if decimals {
            code.extend_from_slice(&[0x80, 0x63]);
            code.extend_from_slice(&DECIMALS);
            code.push(0x14);
            jump(&mut code, &mut patches, "dec");
        }

        code.extend_from_slice(&[0x60, 0x00, 0x60, 0x00, 0xfd]); // revert

        labels.insert("bal", code.len());
        code.push(0x5b); // JUMPDEST
        code.push(0x50); // POP selector
        code.extend_from_slice(bal_pre);
        // key = calldataload(4); mstore(0, key); mstore(32, slot); return sload(keccak256(0, 64))
        code.extend_from_slice(&[0x60, 0x04, 0x35, 0x60, 0x00, 0x52]);
        code.extend_from_slice(&[0x60, balances_slot, 0x60, 0x20, 0x52]);
        code.extend_from_slice(&[0x60, 0x40, 0x60, 0x00, 0x20]); // SHA3
        code.push(0x54); // SLOAD
        code.extend_from_slice(bal_gate);
        code.push(0x02); // MUL
        code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]); // RETURN

        labels.insert("min", code.len());
        code.push(0x5b);
        code.push(0x50);
        code.extend_from_slice(&[0x60, 0x01, 0x54]); // SLOAD(1)
        code.extend_from_slice(min_gate);
        code.push(0x02); // MUL
        code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);

        if decimals {
            labels.insert("dec", code.len());
            code.push(0x5b);
            code.push(0x50);
            code.extend_from_slice(&[0x60, 0x12]); // 18
            code.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
        }

        for (at, name) in patches {
            let dest = labels[name];
            code[at] = u8::try_from(dest >> 8).expect("jump dest");
            code[at + 1] = u8::try_from(dest & 0xff).expect("jump dest");
        }
        Bytes::from(code)
    }

    fn apply_data(token: Address) -> Bytes {
        let mut d = APPLY.to_vec();
        d.extend_from_slice(token.into_word().as_slice());
        Bytes::from(d)
    }

    fn apply_tx(from: Address, to: Address, token: Address) -> Tx {
        Tx {
            ty: 0,
            chain_id: Some(5551),
            nonce: 0,
            gas_price: U256::from(1u64),
            priority_fee: None,
            gas: 200_000,
            to: Some(to),
            value: U256::ZERO,
            data: apply_data(token),
            access_list: vec![],
            from,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        }
    }

    fn deploy(mem: &mut Mem, token: Address, code: Bytes) {
        let hash = keccak256(&code);
        mem.accounts.insert(
            token,
            Account {
                nonce: 1,
                code_hash: hash,
                ..Account::default()
            },
        );
        mem.codes.insert(hash, code);
    }

    fn genesis_parent() -> (Header, Header) {
        let parent = Header {
            number: 0,
            gas_limit: 50_000_000,
            timestamp: 1,
            ..Header::default()
        };
        let header = Header {
            number: 1,
            gas_limit: 50_000_000,
            timestamp: 3,
            parent_hash: parent.hash(),
            ..Header::default()
        };
        (parent, header)
    }

    /// Block import of `header` on `mem` with one apply transaction, the probes on.
    fn import(
        spec: &ChainSpec,
        mem: &Mem,
        parent: &Header,
        header: &Header,
        tx: &Tx,
    ) -> Result<(), String> {
        let body = Body {
            transactions: vec![tx.unsigned_raw()],
            uncles: vec![],
            withdrawals: None,
        };
        run_block(
            spec,
            mem,
            header,
            Address::repeat_byte(0xcb),
            &body,
            Some(&[tx.from]),
            None,
            parent,
            mem,
            None,
            None,
            true,
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    fn run(
        spec: &ChainSpec,
        mem: &Mem,
        from: Address,
        to: Address,
        token: Address,
    ) -> Result<(), String> {
        let (parent, header) = genesis_parent();
        import(spec, mem, &parent, &header, &apply_tx(from, to, token))
    }

    fn funded(from: Address) -> Mem {
        let mut mem = Mem::default();
        mem.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        mem
    }

    /// The check described in the remaining work: a token whose balances live at slot 5 must
    /// make the block invalid; a standard slot-0 layout must pass.
    #[test]
    fn an_apply_of_a_token_with_balances_at_slot_five_is_refused() {
        let spec = xone_chainspec::devnet();
        assert!(spec.is_tip_xdcx_receiver(1));
        let issuer = issuer_smc(&spec);
        let from = Address::repeat_byte(0x11);
        let token = Address::repeat_byte(0x44);
        let mut mem = Mem::default();
        mem.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );

        deploy(&mut mem, token, token_code(5, true));
        let err = run(&spec, &mem, from, issuer, token).expect_err("slot-5 token must fail");
        assert!(
            err.contains("invalid balance slot") || err.contains("cannot get balance"),
            "unexpected error: {err}"
        );

        let mut ok = mem;
        deploy(&mut ok, token, token_code(0, true));
        run(&spec, &ok, from, issuer, token).expect("standard layout must pass");
    }

    #[test]
    fn an_xdcx_listing_apply_is_refused_when_decimals_reverts() {
        let spec = xone_chainspec::devnet();
        let listing = listing_smc(&spec);
        let from = Address::repeat_byte(0x11);
        let token = Address::repeat_byte(0x55);
        let mut mem = Mem::default();
        mem.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        deploy(&mut mem, token, token_code(0, false));
        let err = run(&spec, &mem, from, listing, token).expect_err("missing decimals must fail");
        assert!(
            err.contains("cannot get token decimal"),
            "unexpected error: {err}"
        );

        let mut ok = Mem::default();
        ok.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        deploy(&mut ok, token, token_code(0, true));
        run(&spec, &ok, from, listing, token).expect("listing apply of a standard token must pass");
    }

    #[test]
    fn an_apply_of_a_bad_token_is_accepted_outside_the_receiver_window() {
        // Mainnet's receiver window is closed well before this height.
        let spec = xone_chainspec::mainnet();
        assert!(!spec.is_tip_xdcx_receiver(80_370_900));
        let issuer = issuer_smc(&spec);
        let from = Address::repeat_byte(0x11);
        let token = Address::repeat_byte(0x44);
        let mut mem = Mem::default();
        mem.accounts.insert(
            from,
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(18))),
                ..Account::default()
            },
        );
        deploy(&mut mem, token, token_code(5, true));
        let parent = Header {
            number: 80_370_899,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_000,
            ..Header::default()
        };
        let header = Header {
            number: 80_370_900,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_002,
            parent_hash: parent.hash(),
            extra_data: xone_primitives::ExtraFieldsV2 {
                round: 5,
                quorum_cert: xone_primitives::QuorumCert {
                    proposed_block_info: xone_primitives::BlockInfo {
                        hash: parent.hash(),
                        round: 4,
                        number: 80_370_899,
                    },
                    signatures: vec![],
                    gap_number: 80_370_000,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        let mut tx = apply_tx(from, issuer, token);
        tx.chain_id = Some(50);
        import(&spec, &mem, &parent, &header, &tx)
            .expect("outside the window the block stays valid");
    }

    /// geth calls the probes with `chain.CurrentHeader()`, the parent of the block being
    /// imported: NUMBER is the parent's and COINBASE its author (zero for an unsealed genesis).
    /// This token answers only under the parent's environment.
    #[test]
    fn the_probe_calls_run_under_the_parent_header() {
        let spec = xone_chainspec::devnet();
        let (parent, header) = genesis_parent();
        assert!(spec.is_tip_xdcx_receiver(header.number));
        let issuer = issuer_smc(&spec);
        let from = Address::repeat_byte(0x11);
        let token = Address::repeat_byte(0x44);
        // NUMBER ISZERO COINBASE ISZERO AND
        let gate = [0x43, 0x15, 0x41, 0x15, 0x16];
        let mut mem = funded(from);
        deploy(&mut mem, token, token_code_with(0, true, &[], &gate, &gate));
        import(
            &spec,
            &mem,
            &parent,
            &header,
            &apply_tx(from, issuer, token),
        )
        .expect("the probes see the parent header");

        // the same token gated on the block's own number is refused
        let mut own = funded(from);
        // NUMBER PUSH1 1 EQ
        let gate = [0x43, 0x60, 0x01, 0x14];
        deploy(&mut own, token, token_code_with(0, true, &[], &gate, &gate));
        let err = import(
            &spec,
            &own,
            &parent,
            &header,
            &apply_tx(from, issuer, token),
        )
        .expect_err("a token that answers only at the block's number fails the probe");
        assert!(
            err.contains("invalid balance slot"),
            "unexpected error: {err}"
        );
    }

    /// geth runs `balanceOf` and then `minFee` on one state copy, so the second call sees what
    /// the first wrote. This token's `balanceOf` sets slot 7 and its `minFee` answers only when
    /// slot 7 is set.
    #[test]
    fn the_second_probe_runs_on_the_state_the_first_left() {
        let spec = xone_chainspec::devnet();
        let issuer = issuer_smc(&spec);
        let from = Address::repeat_byte(0x11);
        let token = Address::repeat_byte(0x44);
        let mut mem = funded(from);
        // PUSH1 1 PUSH1 7 SSTORE / PUSH1 7 SLOAD
        let code = token_code_with(
            0,
            true,
            &[0x60, 0x01, 0x60, 0x07, 0x55],
            &[0x60, 0x01],
            &[0x60, 0x07, 0x54],
        );
        deploy(&mut mem, token, code);
        run(&spec, &mem, from, issuer, token).expect("minFee sees the write balanceOf made");

        // without the write the same minFee answers zero and the block is refused
        let mut bare = funded(from);
        deploy(
            &mut bare,
            token,
            token_code_with(0, true, &[], &[0x60, 0x01], &[0x60, 0x07, 0x54]),
        );
        let err = run(&spec, &bare, from, issuer, token).expect_err("minFee answers zero");
        assert!(
            err.contains("invalid minFee slot"),
            "unexpected error: {err}"
        );
    }

    /// `eth_simulateV1` executes messages (`internal/ethapi/simulate.go`) and never calls the
    /// apply validators: an apply of a bad token inside the window simulates.
    #[test]
    fn simulate_does_not_run_the_apply_probes() {
        let spec = xone_chainspec::devnet();
        let (parent, header) = genesis_parent();
        let issuer = issuer_smc(&spec);
        let from = Address::repeat_byte(0x11);
        let token = Address::repeat_byte(0x44);
        let mut mem = funded(from);
        deploy(&mut mem, token, token_code(5, true));
        let tx = apply_tx(from, issuer, token);
        assert!(import(&spec, &mem, &parent, &header, &tx).is_err());
        let body = Body {
            transactions: vec![tx.unsigned_raw()],
            uncles: vec![],
            withdrawals: None,
        };
        execute_simulated(
            &spec,
            &mem,
            &header,
            Address::repeat_byte(0xcb),
            &body,
            &[from],
            &parent,
            &mem,
            SimFlags::default(),
        )
        .expect("a simulated apply of a bad token runs");
    }

    fn signing_key() -> k256::ecdsa::SigningKey {
        k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap()
    }

    fn key_address() -> Address {
        let p = signing_key().verifying_key().to_encoded_point(false);
        Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
    }

    /// An EIP-155 legacy transaction signed by [`signing_key`].
    fn signed_legacy(t: &Tx) -> Bytes {
        use alloy_rlp::Encodable;
        let chain = t.chain_id.unwrap();
        let fields = |p: &mut Vec<u8>| {
            t.nonce.encode(p);
            t.gas_price.encode(p);
            t.gas.encode(p);
            t.to.unwrap().encode(p);
            t.value.encode(p);
            t.data.encode(p);
        };
        let wrap = |payload: Vec<u8>| {
            let mut out = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: payload.len(),
            }
            .encode(&mut out);
            out.extend(payload);
            out
        };
        let mut unsigned = Vec::new();
        fields(&mut unsigned);
        chain.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        let hash = keccak256(wrap(unsigned));
        let (sig, id) = signing_key()
            .sign_prehash_recoverable(hash.as_slice())
            .unwrap();
        let b = sig.to_bytes();
        let mut signed = Vec::new();
        fields(&mut signed);
        (u64::from(id.to_byte()) + chain * 2 + 35).encode(&mut signed);
        U256::from_be_slice(&b[..32]).encode(&mut signed);
        U256::from_be_slice(&b[32..]).encode(&mut signed);
        Bytes::from(wrap(signed))
    }

    /// geth's tracers replay a block with `ApplyTransactionWithEVM` (`eth/tracers/api.go`) and
    /// never call the apply validators: a trace of such a block runs.
    #[test]
    fn a_trace_replay_does_not_run_the_apply_probes() {
        let spec = xone_chainspec::devnet();
        let (parent, header) = genesis_parent();
        let issuer = issuer_smc(&spec);
        let from = key_address();
        let token = Address::repeat_byte(0x44);
        let mut mem = funded(from);
        deploy(&mut mem, token, token_code(5, true));
        let tx = apply_tx(from, issuer, token);
        assert!(import(&spec, &mem, &parent, &header, &tx).is_err());
        let raw = signed_legacy(&tx);
        assert_eq!(crate::tx::decode(&raw, spec.chain_id).unwrap().from, from);
        let body = Body {
            transactions: vec![raw],
            uncles: vec![],
            withdrawals: None,
        };
        trace_unsealed(
            &spec,
            &mem,
            &header,
            Address::repeat_byte(0xcb),
            &body,
            &parent,
            &mem,
            TraceKind::Opcodes,
        )
        .expect("a trace replay of an apply of a bad token runs");
    }

    /// The pool's check: the window at the head's number, the probes on the head state, called
    /// with the head header.
    #[test]
    fn the_head_check_uses_the_head_window_state_and_header() {
        let spec = xone_chainspec::devnet();
        let issuer = issuer_smc(&spec);
        let from = Address::repeat_byte(0x11);
        let token = Address::repeat_byte(0x44);
        let head = Header {
            number: 1,
            gas_limit: 50_000_000,
            timestamp: 3,
            ..Header::default()
        };
        assert!(spec.is_tip_xdcx_receiver(head.number));
        let tx = apply_tx(from, issuer, token);

        let mut bad = funded(from);
        deploy(&mut bad, token, token_code(5, true));
        let err = check_at_head(&spec, &bad, &bad, &head, &tx).expect_err("slot-5 token");
        assert!(
            err.contains("invalid balance slot"),
            "unexpected error: {err}"
        );

        // a token that answers only at the head's number passes
        let mut at_head = funded(from);
        // NUMBER PUSH1 1 EQ
        let gate = [0x43, 0x60, 0x01, 0x14];
        deploy(
            &mut at_head,
            token,
            token_code_with(0, true, &[], &gate, &gate),
        );
        check_at_head(&spec, &at_head, &at_head, &head, &tx).expect("the head's environment");

        // a transaction that is not an apply call is never probed
        let mut other = tx.clone();
        other.to = Some(Address::repeat_byte(0x99));
        check_at_head(&spec, &bad, &bad, &head, &other).expect("not an apply call");
    }

    /// Outside the receiver window at the head's number the pool does not probe.
    #[test]
    fn the_head_check_is_a_no_op_outside_the_window() {
        let spec = xone_chainspec::mainnet();
        let head = Header {
            number: 80_370_900,
            gas_limit: 50_000_000,
            timestamp: 1_900_000_002,
            ..Header::default()
        };
        assert!(!spec.is_tip_xdcx_receiver(head.number));
        let from = Address::repeat_byte(0x11);
        let token = Address::repeat_byte(0x44);
        let mut mem = funded(from);
        deploy(&mut mem, token, token_code(5, true));
        let mut tx = apply_tx(from, issuer_smc(&spec), token);
        tx.chain_id = Some(50);
        check_at_head(&spec, &mem, &mem, &head, &tx).expect("outside the window");
    }
}
