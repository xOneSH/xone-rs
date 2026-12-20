//! The XDC transaction rules on evm2: who receives the fee, a TRC21 token fee, special
//! transactions, and the EIP-7623 floor under a 68-gas calldata price.
//!
//! evm2 runs them through its own extension points, without a patch: an EVM type family
//! ([`XdcTypes`]) whose per-EVM extension ([`XdcExt`]) carries what the transaction needs, and
//! transaction-handler hooks ([`XdcHooks`]) registered for every transaction type
//! ([`xdc_tx_registry`]):
//!
//! - `settle_transaction`: the sender's refund as evm2's, then the fee to the block author or,
//!   after `TIPTRC21Fee`, to the coinbase owner, as [`fees::credit`] on revm; none for a special
//!   transaction (to 0x89 or 0x90); no refund to a TRC21 sender, who paid nothing.
//! - `before_execution`: a TRC21 sender is not charged.
//! - `adjust_intrinsic_gas`: the EIP-7623 floor from the stock schedule (geth `FloorDataGas` does
//!   not read the 68-gas calldata price).
//!
//! The base-fee and balance checks are features of the version, set per transaction by
//! [`crate::evm2_engine`]. Ethereum rules carry no [`XdcTx`]; their settlement is evm2's
//! `default_settle_gas`, written out here so that it can be recorded.
//!
//! Every hook that moves fee value records it in [`FeeLedger`]: the wide-balance guard
//! ([`crate::wide_guard`]) needs what the transaction burned (taken from the sender, paid to
//! nobody) or minted (paid without being taken from a loaded account: a TRC21 token fee).

use crate::{fees, spec::XdcRules};
use ::evm2::{
    ethereum::{
        charge_upfront, eip1559, eip2930, eip4844, eip7702, finalize_gas, legacy, TxEnvelope,
    },
    evm::{
        handler::{GasSettlement, TxHandlerHooks},
        registry::{handler, HandlerResult, TxRegistry},
    },
    BaseEvmConfigSelector, Evm, EvmFeatures, EvmTypesHost, SpecId, TxResult,
};
use alloy_primitives::{Address, U256};

/// The evm2 type family of the api path: evm2's base types with [`XdcExt`]. The XDC precompile
/// provider ([`crate::evm2_precompiles`]) runs on it.
#[allow(missing_copy_implementations, missing_debug_implementations)]
pub struct XdcTypes(());

impl EvmTypesHost for XdcTypes {
    type ConfigSelector = BaseEvmConfigSelector;
    type SpecId = SpecId;
    type Tx = TxEnvelope;
    type EvmExt = XdcExt;
    type MessageExt = ();
    type MessageResultExt = ();
    type TxEnvExt = ();
    type TxResultExt = FeeLedger;
    type BlockEnvExt = ();
    type Host<'a> = Evm<'a, Self>;
}

/// What the hooks need of the transaction (`tx`, `None` under Ethereum rules), what they
/// moved (`ledger`).
#[derive(Debug, Default)]
pub struct XdcExt {
    pub(crate) tx: Option<XdcTx>,
    pub(crate) ledger: FeeLedger,
    /// Hold the fee recipient's credit back in [`FeeLedger::deferred`] instead of paying it, as
    /// revm's `defer_fee`: the parallel path's speculations do not all write the block author.
    pub(crate) defer_fee: bool,
    /// EIP-8141 (`XdcRules::proof_frames`): the profile whose protocol verifiers are
    /// claim-only. evm2 has no claim-only verifier (revm `XdcPrecompiles::with_claim_only`), so
    /// a CALL opcode that reaches one sets `verifier_call` and the transaction runs on revm.
    pub(crate) claim_only: Option<crate::frame::Profile>,
    /// A CALL opcode reached a claim-only verifier: evm2's result is dropped. Shared, so that the
    /// caller reads it once the transaction no longer borrows the EVM.
    pub(crate) verifier_call: std::rc::Rc<std::cell::Cell<bool>>,
    /// EIP-8131 (devnet row): the floor added for the transaction's authorizations and blob
    /// versioned hashes ([`crate::gas::eip8131_floor_extra`]); 0 without the row.
    pub(crate) floor_extra: u64,
}

/// The fee value one transaction's hooks moved, outside the EVM's own transfers.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FeeLedger {
    /// Taken from the sender up front.
    pub charged: U256,
    /// Paid back to the sender or credited to the fee recipient.
    pub paid: U256,
    /// The fee recipient's credit held back (`XdcExt::defer_fee`): who receives what. It is not
    /// in `paid`, so the guard counts it as burned until the caller pays it.
    pub deferred: Option<(Address, U256)>,
}

impl FeeLedger {
    /// `(burned, minted)`: what was taken and paid to nobody, and what was paid without being
    /// taken.
    pub fn net(&self) -> (U256, U256) {
        (
            self.charged.saturating_sub(self.paid),
            self.paid.saturating_sub(self.charged),
        )
    }
}

fn credit(host: &mut Evm<'_, XdcTypes>, who: Address, amount: U256) -> HandlerResult<()> {
    host.state_mut().account(&who)?.add_balance(amount);
    let l = &mut host.ext_mut().ledger;
    l.paid = l.paid.saturating_add(amount);
    Ok(())
}

/// One XDC transaction's fee rules.
#[derive(Debug)]
pub struct XdcTx {
    pub(crate) rules: XdcRules,
    pub(crate) to: Option<Address>,
    /// The coinbase owner (`TIPTRC21Fee`); `None` burns the fee there, as on revm.
    pub(crate) fee_owner: Option<Address>,
    /// A TRC21 token fee: the sender is neither charged nor refunded.
    pub(crate) token_fee: bool,
    /// The EIP-7623 floor in place of evm2's, when the calldata price is not the stock one.
    pub(crate) floor_gas: Option<u64>,
}

/// The XDC transaction-handler hooks.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct XdcHooks;

impl TxHandlerHooks<XdcTypes> for XdcHooks {
    fn adjust_intrinsic_gas(
        host: &mut Evm<'_, XdcTypes>,
        _: &TxEnvelope,
        _: &mut u64,
        _: &mut u64,
        floor_gas: &mut u64,
    ) -> HandlerResult<()> {
        if let Some(f) = host.ext().tx.as_ref().and_then(|x| x.floor_gas) {
            *floor_gas = f;
        }
        *floor_gas = floor_gas.saturating_add(host.ext().floor_extra);
        Ok(())
    }

    fn before_execution(
        host: &mut Evm<'_, XdcTypes>,
        _: &TxEnvelope,
        caller: Address,
        upfront_fee: U256,
    ) -> HandlerResult<()> {
        if host.ext().tx.as_ref().is_some_and(|x| x.token_fee) {
            return Ok(());
        }
        let before = host.state_mut().account(&caller)?.balance();
        charge_upfront(host, caller, upfront_fee)?;
        let after = host.state_mut().account(&caller)?.balance();
        let l = &mut host.ext_mut().ledger;
        l.charged = l.charged.saturating_add(before.saturating_sub(after));
        Ok(())
    }

    fn settle_transaction(
        host: &mut Evm<'_, XdcTypes>,
        _: &TxEnvelope,
        gas: GasSettlement<XdcTypes>,
    ) -> HandlerResult<TxResult<XdcTypes>> {
        // EIP-7851: the transaction's message ended; write its pending indicators
        crate::evm2_self_delegate::write_pending(host, gas.result.is_success())?;
        let x = host.ext_mut().tx.take();
        let (caller, price, limit) = (gas.caller, gas.gas_price, gas.gas_limit);
        let result = finalize_gas(host, gas)?;
        if host.feature(EvmFeatures::FEE_CHARGE) {
            let used = result.tx_gas_used();
            if !x.as_ref().is_some_and(|x| x.token_fee) {
                let refund = U256::from(limit.saturating_sub(used)) * price;
                credit(host, caller, refund)?;
            }
            let beneficiary = host.block().beneficiary;
            let fee = match &x {
                Some(x) => fees::credit(
                    &x.rules,
                    x.to,
                    beneficiary,
                    x.fee_owner,
                    price.saturating_to(),
                    host.block().basefee.saturating_to(),
                    used,
                ),
                // evm2 `default_settle_gas`: the base fee is burned from London on
                None => {
                    let price = if host.spec_id().enables(SpecId::LONDON) {
                        price.saturating_sub(host.block().basefee)
                    } else {
                        price
                    };
                    Some((beneficiary, U256::from(used) * price))
                }
            };
            if let Some((who, amount)) = fee {
                if host.ext().defer_fee {
                    host.ext_mut().ledger.deferred = Some((who, amount));
                } else {
                    credit(host, who, amount)?;
                }
            }
        }
        host.ext_mut().tx = x;
        let mut result = result;
        result.ext = host.ext().ledger;
        Ok(result)
    }
}

/// evm2's Ethereum transaction registry for `spec`, with [`XdcHooks`] in every handler.
///
/// Built on each call, not cached: a thread-local cache keyed by the spec (removed) was
/// measured against this, 12 swap and 10 XDC interleaved pairs, and its effect on the whole run
/// (cpu and wall) was within noise, so it is not worth a cache that is never invalidated.
// ponytail: rung 1, nothing cached. A per-engine registry is the next step if building shows up in
// a profile.
pub(crate) fn xdc_tx_registry(spec: SpecId) -> TxRegistry<XdcTypes, TxResult<XdcTypes>> {
    type T = XdcTypes;
    type H = XdcHooks;
    let mut r = TxRegistry::new().with_handler(
        0,
        TxEnvelope::as_legacy,
        handler(
            legacy::prepare_with_hooks::<T, H>,
            legacy::execute_prepared::<T, H>,
        ),
    );
    if spec.enables(SpecId::BERLIN) {
        r.register(
            1,
            TxEnvelope::as_eip2930,
            handler(
                eip2930::prepare_with_hooks::<T, H>,
                eip2930::execute_prepared::<T, H>,
            ),
        );
    }
    if spec.enables(SpecId::LONDON) {
        r.register(
            2,
            TxEnvelope::as_eip1559,
            handler(
                eip1559::prepare_with_hooks::<T, H>,
                eip1559::execute_prepared::<T, H>,
            ),
        );
    }
    if spec.enables(SpecId::CANCUN) {
        r.register(
            3,
            TxEnvelope::as_eip4844,
            handler(
                eip4844::prepare_with_hooks::<T, H>,
                eip4844::execute_prepared::<T, H>,
            ),
        );
    }
    if spec.enables(SpecId::PRAGUE) {
        r.register(
            4,
            TxEnvelope::as_eip7702,
            handler(
                eip7702::prepare_with_hooks::<T, H>,
                eip7702::execute_prepared::<T, H>,
            ),
        );
    }
    r
}

#[cfg(test)]
mod registry_tests {
    use super::*;

    /// A registry holds the handler types its spec enables, no more and no fewer. The order walks
    /// every fork boundary that changes the handler set (Berlin, London, Cancun, Prague) in both
    /// directions, so a boundary written with the wrong spec is caught.
    #[test]
    fn a_registry_holds_the_handlers_its_spec_enables() {
        use SpecId::*;
        let order = [
            OSAKA, ISTANBUL, BERLIN, LONDON, MERGE, SHANGHAI, CANCUN, PRAGUE, OSAKA, PRAGUE,
            CANCUN, SHANGHAI, LONDON, BERLIN, ISTANBUL, FRONTIER, PRAGUE, BERLIN, CANCUN, LONDON,
            ISTANBUL,
        ];
        for spec in order {
            let r = xdc_tx_registry(spec);
            let want = [
                (0u8, true),
                (1, spec.enables(BERLIN)),
                (2, spec.enables(LONDON)),
                (3, spec.enables(CANCUN)),
                (4, spec.enables(PRAGUE)),
            ];
            for (ty, on) in want {
                assert_eq!(r.contains(ty), on, "{spec:?}: transaction type {ty}");
            }
            assert!(!r.contains(5), "{spec:?}: no handler for type 5");
        }
    }
}
