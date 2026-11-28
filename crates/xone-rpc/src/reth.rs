//! Reth `reth_*` extension methods that are cheap on this storage (#2089):
//! `reth_getBalanceChangesInBlock`, the post-block balance of every account whose balance changed
//! in the block (reth `crates/rpc/rpc/src/reth.rs` `try_balance_changes_in_block`; a missing
//! account has balance 0). Served only when the API list names `reth`. Not served: the chain
//! notification subscriptions and `reth_getBlockExecutionOutcome` (they need a reorg-aware stream
//! or a re-execution; `eth_subscribe` and `debug_traceBlock*` cover the use).

use crate::{
    json::wide_q,
    server::{Cost, Ctx, Registry},
    types::{Params, R},
};
use serde_json::{Map, Value};
use xone_primitives::WideBalance;

pub fn register(r: &mut Registry) {
    r.add(
        "reth_getBalanceChangesInBlock",
        Cost::C2,
        balance_changes_in_block,
    );
}

pub(crate) fn balance_changes_in_block(c: &Ctx, p: &Params) -> R {
    let (n, hash) = crate::eth::state_block(c, p, 0)?;
    let (_, diff) = crate::xdc::balance_diff(c, n, hash)?;
    let mut out = Map::new();
    for (a, _, after) in diff {
        // a deleted account has balance 0, as reth's `unwrap_or_default` on a missing account
        let after = after.unwrap_or_else(WideBalance::default);
        out.insert(crate::erigon::key(a), wide_q(&after));
    }
    Ok(Value::Object(out))
}
