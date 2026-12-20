//! Reconstruct missing parent state for traces by replaying from a retained ancestor.

use std::sync::atomic::{AtomicBool, Ordering};

use alloy_primitives::B256;
use xone_consensus::verify::Body;
use xone_executor::execute_unsealed;
use xone_primitives::Header;
use xone_rpc::{reexec, types::RpcError};
use xone_state::{Missing, OverlayRead};
use xone_sync::{bootstrap::retention::Class, chain::ChainRead};

use super::{
    core::{Core, Dyn},
    hist::HistEnv,
};

/// Runs `f` on the post-state of `parent` (the parent of `header`), reconstructing it
/// from a retained ancestor when it is not held locally. Nothing is written to the store.
pub fn with_parent<R>(
    core: &Core,
    header: &Header,
    reexec: u64,
    cancel: &AtomicBool,
    f: impl FnOnce(&Dyn<'_>, &Header, &HistEnv<'_>) -> R,
) -> Result<R, RpcError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(RpcError::server("request cancelled"));
    }
    if header.number == 0 {
        return Err(RpcError::server("cannot trace the genesis parent"));
    }
    let parent_hash = header.parent_hash;
    let parent_number = header.number.saturating_sub(1);
    let parent_header = core
        .hist
        .read()
        .header_by_hash(parent_hash)
        .map(|h| h.into_owned())
        .ok_or_else(|| RpcError::server("parent header not found"))?;

    let plan = reexec::plan(
        (parent_number, parent_hash),
        reexec,
        |n, h| has_state(core, n, h),
        |h| {
            core.hist
                .read()
                .header_by_hash(h)
                .map(|x| (x.number, x.parent_hash))
        },
        |n| core.hist.read().hash_at(n),
        || cancel.load(Ordering::Relaxed),
    )
    .map_err(reexec::Error::into_rpc)?;

    if plan.replay.is_empty() {
        return with_hash(core, parent_hash, |view, hist| {
            Ok(f(view, &parent_header, hist))
        });
    }

    let ancestor = plan.ancestor.1;
    let replay = plan.replay;
    with_hash(core, ancestor, |base, hist| {
        let mut diffs = Vec::new();
        for (number, hash) in &replay {
            if cancel.load(Ordering::Relaxed) {
                return Err(RpcError::server("request cancelled"));
            }
            let h = core
                .hist
                .read()
                .header_by_hash(*hash)
                .map(|x| x.into_owned())
                .ok_or_else(|| RpcError::server(format!("block {number} not found")))?;
            let body = body_of(core, &h, *hash)?;
            let parent = core
                .hist
                .read()
                .header_by_hash(h.parent_hash)
                .map(|x| x.into_owned())
                .ok_or_else(|| RpcError::server("parent header not found"))?;
            let ov = OverlayRead {
                base,
                diffs: diffs.clone(),
            };
            // the fee recipient is the seal's signer on XDPoS (V1 headers carry a zero coinbase)
            let author = xone_evm::fees::block_author(&core.spec, &h).unwrap_or(h.coinbase);
            let out = execute_unsealed(&core.spec, &ov, &h, author, &body, &parent, hist).map_err(
                |e| RpcError::server(format!("historical replay failed at {number}: {e}")),
            )?;
            if out.state_root != h.state_root {
                return Err(RpcError::server(format!(
                    "state root mismatch at {number}: got {}, want {}",
                    out.state_root, h.state_root
                )));
            }
            diffs.push(out.diff);
        }
        let ov = OverlayRead { base, diffs };
        Ok(f(&Dyn(&ov), &parent_header, hist))
    })
}

fn has_state(core: &Core, number: u64, hash: B256) -> bool {
    if core.hist.read().hash_at(number) != Some(hash) {
        return false;
    }
    if let Some(h) = core.held() {
        if h.is_within(Class::State, number).is_err() {
            return false;
        }
    }
    let mut ok = false;
    let _ = core.chain.reader().with_state(hash, &mut |_| {
        ok = true;
    });
    ok
}

fn body_of(core: &Core, header: &Header, hash: B256) -> Result<Body, RpcError> {
    core.body(header.number, hash)
        .ok_or_else(|| RpcError::server(format!("block body not found at {}", header.number)))
}

fn with_hash<R>(
    core: &Core,
    hash: B256,
    f: impl FnOnce(&Dyn<'_>, &HistEnv<'_>) -> Result<R, RpcError>,
) -> Result<R, RpcError> {
    // no lock across the replay, as `RpcState::with_block`
    let env = HistEnv::new(&core.hist);
    if let Some(view) = core.owned_state(hash) {
        let out = f(&Dyn(&view), &env);
        if view.read_failed() {
            return Err(RpcError::server(Missing::ReadFailed.to_string()));
        }
        return out;
    }
    let mut f = Some(f);
    let mut out = None;
    core.chain
        .reader()
        .with_state(hash, &mut |s| {
            if let Some(f) = f.take() {
                out = Some(f(&Dyn(s), &env));
            }
        })
        .map_err(|e| RpcError::server(e.to_string()))?;
    out.ok_or_else(|| RpcError::internal("state not read"))?
}
