//! EIP-8141 public mempool simulation of a frame transaction's validation prefix: the frames up
//! to the one that approves payment run on an overlay of the head state under the trace rules of
//! [`xone_evm::frame_sim::PrefixRules`], and nothing is kept.

use alloy_primitives::{Address, B256, U256};
use xone_chainspec::ChainSpec;
use xone_evm::{
    frame::FrameTx,
    frame_exec::{run_prefix, RunError},
    frame_sim::PrefixRules,
    handler::build_evm_inspected,
    spec::{rules_at, XdcBlock},
};
use xone_state::{Account, StateRead};

use crate::{overlay::Overlay, Env};

/// The head a prefix is simulated on top of: the block the transaction would be mined in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SimHead {
    pub number: u64,
    pub timestamp: u64,
    pub gas_limit: u64,
    pub base_fee: u128,
}

/// A borrowed state view, as a sized [`StateRead`].
pub struct DynView<'a>(pub &'a dyn StateRead);

impl StateRead for DynView<'_> {
    fn account(&self, address: Address) -> Option<Account> {
        self.0.account(address)
    }
    fn storage(&self, address: Address, slot: B256) -> U256 {
        self.0.storage(address, slot)
    }
}

/// Runs the first `len` frames of `f` on `view` and returns the first public mempool rule they
/// break, as text. `deploy` is the index of the prefix's `deploy` frame.
pub fn simulate_prefix<V: StateRead, E: Env>(
    spec: &ChainSpec,
    view: &V,
    env: &E,
    head: &SimHead,
    f: &FrameTx,
    len: usize,
    deploy: Option<usize>,
) -> Result<(), String> {
    let checked = xone_evm::frame::validate(f).map_err(|e| e.to_string())?;
    let rules =
        rules_at(spec, head.number, head.timestamp, U256::ZERO).map_err(|e| e.to_string())?;
    let block = XdcBlock {
        number: head.number,
        timestamp: head.timestamp,
        beneficiary: Address::ZERO,
        gas_limit: head.gas_limit,
        difficulty: U256::ZERO,
        base_fee: Some(u64::try_from(head.base_fee).map_err(|_| "base fee above 2^64".to_owned())?),
        prevrandao: Some(B256::ZERO),
        excess_blob_gas: None,
        blob_base_fee: None,
        slot_num: 0,
    };
    let overlay = Overlay::new(view, env);
    let inspector = PrefixRules::new(f.sender, deploy, Default::default());
    let mut evm = build_evm_inspected(overlay, spec, rules, &block, None, inspector);
    evm.ctx.chain.token_fee = None;
    let pre = evm.precompiles.addresses();
    evm.inspector.set_precompiles(pre);
    for (a, w) in env.wide_balances() {
        evm.ctx.journaled_state.side.insert(a, w);
    }
    let run = run_prefix(&mut evm, f, &checked, len);
    // a broken rule explains a failed run better than the failure does
    if let Some(v) = evm.inspector.violation() {
        return Err(v.to_owned());
    }
    match run {
        Ok(_) => Ok(()),
        Err(RunError::Invalid(e)) => Err(e.to_string()),
        Err(RunError::Evm(e)) => Err(format!("{e:?}")),
    }
}
