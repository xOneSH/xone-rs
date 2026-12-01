//! `xone db reward-backfill`: write the `Rewards` rows of epoch switches imported before
//! `--store-reward` was on. Each row comes from the same executor path an import takes
//! (`rewards_record`), run again on the archive state of the block's parent and the stored
//! signing window, so it equals what an import with the flag on writes.

use xone_db::mdbx::T;
use xone_state::StateRead;

use crate::{
    re_execute::NoRoot,
    services::core::{reward_row, Core, Dyn},
};

/// What a run did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Rows written.
    pub written: u64,
    /// Paying blocks whose row existed and was left alone.
    pub skipped: u64,
}

fn due(core: &Core, h: &xone_primitives::Header) -> Result<bool, String> {
    let x = &core.spec.xdpos;
    Ok(if x.subnet {
        xone_consensus::v2::subnet_snapshot::is_epoch_switch(h.number, x.epoch)
    } else {
        match x.v2.as_ref() {
            Some(v) if h.number > v.switch_block => {
                xone_consensus::v2::epoch_switch::of_header(v, x.epoch, h)
                    .map_err(|e| format!("block {}: {e}", h.number))?
                    .0
            }
            _ => h
                .number
                .is_multiple_of(xone_consensus::reward::v1::checkpoint_period(&core.spec)),
        }
    })
}

/// Fills the rows of `from..=to`. Existing rows stay unless `overwrite`. Resumable: a row is
/// written in its own transaction, and a second run skips the rows of the first.
pub fn run(core: &Core, from: u64, to: u64, overwrite: bool) -> Result<Report, String> {
    if !core.archive {
        return Err("reward-backfill needs an archive datadir (--gcmode archive): it recomputes each reward on the state of the parent block, and a pruned state does not hold it".into());
    }
    let floor = core.served_from();
    let window = core.spec.xdpos.epoch.saturating_mul(2);
    xone_executor::set_store_reward(true);
    let r = fill(core, from.max(1), to, overwrite, floor, window);
    xone_executor::set_store_reward(false);
    r
}

fn fill(
    core: &Core,
    from: u64,
    to: u64,
    overwrite: bool,
    floor: u64,
    window: u64,
) -> Result<Report, String> {
    let mut rep = Report::default();
    for n in from..=to {
        let (h, hash, parent) = {
            let hist = core.hist.read();
            let hash = hist
                .hash_at(n)
                .ok_or(format!("block {n}: header not stored"))?;
            let h = hist
                .header_by_hash(hash)
                .ok_or(format!("block {n}: header not stored"))?
                .into_owned();
            let parent = hist
                .header_by_hash(h.parent_hash)
                .ok_or(format!("block {}: header not stored", n - 1))?
                .into_owned();
            (h, hash, parent)
        };
        if !due(core, &h)? {
            continue;
        }
        if !overwrite
            && core
                .chain
                .with_store(|s| s.consensus(T::Rewards, n))
                .is_some()
        {
            rep.skipped += 1;
            continue;
        }
        if floor > n.saturating_sub(window) {
            return Err(format!("block {n}: bodies or receipts below block {floor} are pruned, and the reward window of this block starts below it"));
        }
        let body = core
            .body(n, hash)
            .ok_or(format!("block {n}: body not stored"))?;
        let author = xone_evm::fees::block_author(&core.spec, &h).unwrap_or(h.coinbase);
        let mut out = None;
        let held = core
            .with_history(n - 1, h.parent_hash, &mut |s: &dyn StateRead| {
                let hist = core.hist.read();
                out = Some(xone_executor::execute_unsealed(
                    &core.spec,
                    &NoRoot(Dyn(s)),
                    &h,
                    author,
                    &body,
                    &parent,
                    &*hist,
                ));
            })
            .map_err(|e| format!("block {n}: {e}"))?;
        if !held {
            return Err(format!(
                "block {n}: the state of block {} is not held (not an archive, or not canonical)",
                n - 1
            ));
        }
        let out = out
            .ok_or(format!("block {n}: not run"))?
            .map_err(|e| format!("block {n}: {e} (the reward needs the state of the parent and the bodies and receipts of its window)"))?;
        let Some(rec) = out.reward else { continue };
        let row = reward_row(out.hash, &rec);
        core.chain
            .with_store_mut(|s| s.put_consensus(T::Rewards, n, &row))
            .map_err(|e| format!("block {n}: {e}"))?;
        rep.written += 1;
    }
    Ok(rep)
}
