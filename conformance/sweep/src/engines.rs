//! Differential replay: every case on revm and on evm2 through `xone_evm::api::run_tx_on`.
//!
//! A case counts as agreeing only when both engines return the same [`Outcome`]. A case evm2
//! cannot run yet (`ExecError::Unsupported`) is listed with its reason and never counted as a
//! pass; a case one engine runs and the other rejects is a divergence. A case evm2 hands to revm
//! (the wide-balance guard) is compared all the same, on revm's result, and counted.

use crate::{case::Case, compare, engine_diff, replay_on, replay_routed, Outcome, ReplayError};
use std::collections::BTreeMap;
use xone_evm::api::Engine;

/// What one case did on the two engines.
#[derive(Debug)]
pub enum Verdict {
    /// Same outcome on both. `archive` is the first field where that outcome differs from the
    /// archive, if any (the same on both engines, so not an engine divergence).
    Agree { archive: Option<String> },
    /// Both engines refused the transaction (`Rejected`), with their own messages.
    BothRejected { revm: String, evm2: String },
    /// evm2 does not carry what the case needs yet.
    Unsupported(String),
    /// revm itself cannot replay the case (missing block hash, unknown network, ...).
    NotCovered(String),
    /// The engines disagree.
    Diverge(String),
    /// A sign or XDCx empty transaction: it never reaches an engine, so there is nothing to diff.
    NoEngine,
}

/// Whether the case's transaction goes to the EVM at all (geth `RouteTransaction`).
fn reaches_engine(c: &Case) -> bool {
    use std::str::FromStr;
    use xone_evm::route::{route, Route};
    let Ok(net) = xone_chainspec::Network::from_str(&c.network) else {
        return true;
    };
    let Ok(rules) = xone_evm::spec::rules(&net.spec(), c.block.number) else {
        return true;
    };
    let to = c.tx.to.as_deref().map(crate::db::addr);
    !matches!(route(&rules, to), Route::SignTx | Route::XdcxEmpty)
}

fn run(e: Engine, c: &Case) -> Result<Outcome, ReplayError> {
    replay_on(e, c, &|_| {})
}

pub fn verdict(c: &Case) -> Verdict {
    verdict_routed(c).0
}

/// [`verdict`], with the wide-balance guard's reason when evm2 handed the case to revm.
pub fn verdict_routed(c: &Case) -> (Verdict, Option<xone_evm::wide_guard::WideTrigger>) {
    if !reaches_engine(c) {
        return (Verdict::NoEngine, None);
    }
    let a = run(Engine::Revm, c);
    let mut fallback = None;
    let b = replay_routed(Engine::Evm2, c, &|_| {}, &mut fallback);
    (judge(c, a, b), fallback)
}

fn judge(c: &Case, a: Result<Outcome, ReplayError>, b: Result<Outcome, ReplayError>) -> Verdict {
    match (a, b) {
        // revm itself cannot replay it: nothing to compare evm2 with
        (Err(e @ (ReplayError::Unsupported(_) | ReplayError::MissingBlockHash(_))), _) => {
            Verdict::NotCovered(e.to_string())
        }
        (Ok(a), Ok(b)) => match engine_diff(&a, &b) {
            Some(d) => Verdict::Diverge(d),
            None => Verdict::Agree {
                archive: compare(c, &a),
            },
        },
        (_, Err(ReplayError::Unsupported(m))) => Verdict::Unsupported(m),
        (Err(ReplayError::Rejected(x)), Err(ReplayError::Rejected(y))) => {
            Verdict::BothRejected { revm: x, evm2: y }
        }
        (Ok(_), Err(e)) => Verdict::Diverge(format!("revm ran it, evm2: {e}")),
        (Err(e), Ok(_)) => Verdict::Diverge(format!("evm2 ran it, revm: {e}")),
        (Err(x), Err(y)) => Verdict::Diverge(format!("revm: {x}; evm2: {y}")),
    }
}

/// Totals over a set of cases.
#[derive(Debug, Default)]
pub struct Report {
    pub cases: usize,
    pub agree: usize,
    /// Agreeing cases whose shared outcome differs from the archive.
    pub agree_off_archive: Vec<String>,
    pub both_rejected: usize,
    /// Sign and XDCx empty transactions, which no engine runs.
    pub no_engine: usize,
    pub unsupported: BTreeMap<String, usize>,
    pub not_covered: Vec<String>,
    pub diverge: Vec<String>,
    /// Cases evm2 handed to revm, by the guard's reason.
    pub wide_fallbacks: BTreeMap<String, usize>,
}

pub fn report<'a>(cases: impl IntoIterator<Item = &'a Case>) -> Report {
    let mut r = Report::default();
    for c in cases {
        r.cases += 1;
        let id = format!("{} ({})", c.name, c.tx.hash);
        let (v, fallback) = verdict_routed(c);
        if let Some(t) = fallback {
            *r.wide_fallbacks.entry(t.name().into()).or_default() += 1;
        }
        match v {
            Verdict::Agree { archive } => {
                r.agree += 1;
                if let Some(a) = archive {
                    r.agree_off_archive.push(format!("{id}: {a}"));
                }
            }
            Verdict::BothRejected { .. } => r.both_rejected += 1,
            Verdict::NoEngine => r.no_engine += 1,
            Verdict::Unsupported(m) => *r.unsupported.entry(m).or_default() += 1,
            Verdict::NotCovered(m) => r.not_covered.push(format!("{id}: {m}")),
            Verdict::Diverge(d) => r.diverge.push(format!("{id}: {d}")),
        }
    }
    r
}
