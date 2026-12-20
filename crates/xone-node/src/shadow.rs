//! `xone db shadow-replay`: run stored canonical blocks under a candidate chain spec and
//! report what the candidate rules would change (Tempo `--shadow-replay`).
//!
//! Each block runs twice on the same parent state: a **control** arm with the datadir's spec,
//! which must reproduce the stored receipts (else the replay stops: the shipped rules do not
//! reproduce the chain), and a **shadow** arm with the candidate spec. The control result is
//! carried into the next block for both arms, so one difference does not cause false differences
//! in later blocks. Per transaction the arms are compared on status, halt reason, return data and
//! logs; per block on the net state change, without the balances of the senders and the fee
//! recipient (gas-only differences are counted, not reported). Nothing is written.
//!
//! An expectations file (`--expect`, see [`Expectations`]) names the differences a fork is meant
//! to make; a finding one of its rules matches is `expected`, every other finding is unexplained.

use std::collections::BTreeSet;

use alloy_primitives::{keccak256, Address, B256};
use xone_chainspec::ChainSpec;
use xone_state::StateDiff;

use crate::big_block::{merge_into, Over};
use crate::services::core::{Core, Dyn};

const REEXEC: u64 = 1 << 40;

/// One difference between the arms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub number: u64,
    /// `None`: a block-level finding (the shadow arm refused the block, or the state differs).
    pub tx: Option<(usize, B256)>,
    /// `block`, `status`, `halt`, `output`, `logs` or `state`.
    pub kind: &'static str,
    pub detail: String,
    /// The transaction's target; `None` for a creation and for a block-level finding.
    pub to: Option<Address>,
    /// The id of the expectation rule that explains this finding, if one does.
    pub rule: Option<String>,
}

impl Finding {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "block": self.number,
            "txIndex": self.tx.map(|t| t.0),
            "txHash": self.tx.map(|t| format!("{:#x}", t.1)),
            "to": self.to.map(|a| format!("{a:#x}")),
            "kind": self.kind,
            "detail": self.detail,
            "rule": self.rule.as_deref().unwrap_or("unexplained"),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Summary {
    pub blocks: u64,
    pub txs: u64,
    /// Transactions whose only difference is the gas they used.
    pub gas_only: u64,
    /// Blocks where the candidate gives the same rules and precompiles as the chain (the
    /// candidate fork is already active, or not yet different): the control arm runs, the shadow
    /// arm does not.
    pub same_rules: u64,
    pub findings: Vec<Finding>,
}

impl Summary {
    /// The findings no expectation rule explains.
    pub fn unexplained(&self) -> usize {
        self.findings.iter().filter(|f| f.rule.is_none()).count()
    }

    pub fn json(&self) -> serde_json::Value {
        let mut by: std::collections::BTreeMap<&str, usize> = Default::default();
        let mut rules: std::collections::BTreeMap<&str, usize> = Default::default();
        for f in &self.findings {
            match &f.rule {
                None => *by.entry(f.kind).or_default() += 1,
                Some(r) => *rules.entry(r.as_str()).or_default() += 1,
            }
        }
        serde_json::json!({"summary": {
            "blocks": self.blocks, "txs": self.txs, "gasOnly": self.gas_only,
            "sameRules": self.same_rules,
            "findings": self.unexplained(),
            "expected": self.findings.len() - self.unexplained(),
            "byKind": by, "byRule": rules,
        }})
    }
}

/// One rule of an expectations file: the findings it matches are intended by the fork. Every key
/// but `id` is a matcher and all given matchers must hold; a rule with no matcher is refused,
/// since it would hide every finding.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    pub id: String,
    /// Why the fork makes this difference (documentation, not matched).
    #[serde(default)]
    pub why: String,
    /// The finding kind: `block`, `status`, `halt`, `output`, `logs` or `state`.
    pub kind: Option<String>,
    /// The transaction target.
    pub to: Option<Address>,
    /// `true`: contract creations; `false`: not creations. Block-level findings match neither.
    pub create: Option<bool>,
    pub from_block: Option<u64>,
    pub to_block: Option<u64>,
    /// A text the finding's detail contains.
    pub detail: Option<String>,
}

impl Rule {
    fn matches(&self, f: &Finding) -> bool {
        self.kind.as_deref().is_none_or(|k| k == f.kind)
            && self.to.is_none_or(|a| f.to == Some(a))
            && self
                .create
                .is_none_or(|c| f.tx.is_some() && (f.to.is_none() == c))
            && self.from_block.is_none_or(|b| f.number >= b)
            && self.to_block.is_none_or(|b| f.number <= b)
            && self.detail.as_deref().is_none_or(|d| f.detail.contains(d))
    }
}

/// The expectations of one fork (`conformance/shadow/<fork>.toml`): `[[rule]]` tables.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expectations {
    #[serde(default, rename = "rule")]
    pub rules: Vec<Rule>,
}

impl Expectations {
    pub fn parse(text: &str) -> Result<Self, String> {
        let e: Self = toml::from_str(text).map_err(|e| format!("expectations: {e}"))?;
        let mut seen = BTreeSet::new();
        for r in &e.rules {
            if r.id.trim().is_empty() {
                return Err("expectations: a rule has an empty id".into());
            }
            if !seen.insert(r.id.as_str()) {
                return Err(format!("expectations: rule id {:?} is used twice", r.id));
            }
            let kinds = ["block", "status", "halt", "output", "logs", "state"];
            if let Some(k) = r.kind.as_deref().filter(|k| !kinds.contains(k)) {
                return Err(format!("expectations: rule {:?}: unknown kind {k:?}", r.id));
            }
            if r.kind.is_none()
                && r.to.is_none()
                && r.create.is_none()
                && r.from_block.is_none()
                && r.to_block.is_none()
                && r.detail.is_none()
            {
                return Err(format!(
                    "expectations: rule {:?} has no matcher and would explain every finding",
                    r.id
                ));
            }
        }
        Ok(e)
    }

    /// Marks each finding the first matching rule explains.
    pub fn apply(&self, findings: &mut [Finding]) {
        for f in findings {
            f.rule = self
                .rules
                .iter()
                .find(|r| r.matches(f))
                .map(|r| r.id.clone());
        }
    }
}

/// A candidate spec: a fork table of one network (`--chainspec` format) or a geth genesis JSON
/// (Ethereum rules). Its chain id must be the datadir's.
pub fn load_candidate(json: &str, chain_id: u64) -> Result<ChainSpec, String> {
    let spec = xone_chainspec::load_custom(json)
        .or_else(|e| {
            ChainSpec::from_genesis_json(json).map_err(|g| format!("{e}; as a genesis: {g}"))
        })
        .map_err(|e| format!("candidate spec: {e}"))?;
    if spec.chain_id != chain_id {
        return Err(format!(
            "candidate spec is for chain {}, the datadir is chain {chain_id}",
            spec.chain_id
        ));
    }
    Ok(spec)
}

/// The net state change of a block, without the balances of `skip`.
fn net(d: &StateDiff, skip: &BTreeSet<Address>) -> StateDiff {
    let mut d = d.clone();
    for (a, acc) in d.accounts.iter_mut() {
        if let (true, Some(x)) = (skip.contains(a), acc.as_mut()) {
            x.balance = Default::default();
        }
    }
    d
}

fn first_state_difference(c: &StateDiff, s: &StateDiff) -> Option<String> {
    let addrs: BTreeSet<&Address> = c.accounts.keys().chain(s.accounts.keys()).collect();
    for a in addrs {
        let (x, y) = (c.accounts.get(a), s.accounts.get(a));
        if x != y {
            return Some(format!("account {a:#x}: control {x:?}, shadow {y:?}"));
        }
    }
    let keys: BTreeSet<&(Address, B256)> = c.storage.keys().chain(s.storage.keys()).collect();
    for k in keys {
        let (x, y) = (c.storage.get(k), s.storage.get(k));
        if x != y {
            return Some(format!(
                "storage {:#x} slot {}: control {x:?}, shadow {y:?}",
                k.0, k.1
            ));
        }
    }
    (c.wiped != s.wiped).then(|| "wiped accounts differ".into())
}

/// Why `step` stopped.
enum StepErr {
    /// The control arm does not reproduce the chain.
    Control(String),
    /// The block cannot be replayed (not stored).
    Skip(String),
}

impl From<String> for StepErr {
    fn from(s: String) -> Self {
        Self::Skip(s)
    }
}

impl StepErr {
    fn message(self) -> String {
        match self {
            Self::Control(s) | Self::Skip(s) => s,
        }
    }
}

/// One block: the control arm on `base` plus `all` (it must reproduce the stored receipts), the
/// shadow arm under `candidate`, the findings into `sum`. On success `all` holds the control
/// result and `parent` is the block, ready for the next one.
#[allow(clippy::too_many_arguments)]
fn step(
    core: &Core,
    candidate: &ChainSpec,
    base: &Dyn<'_>,
    hist: &crate::services::hist::HistEnv<'_>,
    all: &mut StateDiff,
    parent: &mut xone_primitives::Header,
    n: u64,
    sum: &mut Summary,
) -> Result<(), StepErr> {
    let (h, hash) = {
        let g = core.hist.read();
        let hash = g.hash_at(n).ok_or(format!("block {n}: not stored"))?;
        let h = g
            .header_by_hash(hash)
            .ok_or(format!("block {n}: header not stored"))?
            .into_owned();
        (h, hash)
    };
    let (Some(body), Some(stored)) = (core.body(n, hash), core.receipts(n, hash)) else {
        return Err(format!("block {n}: body or receipts not stored").into());
    };
    let ov = Over {
        base: &Dyn(base.0),
        diff: all,
    };
    let author = xone_evm::fees::block_author(&core.spec, &h).unwrap_or(h.coinbase);
    let c = xone_executor::execute_unsealed(&core.spec, &ov, &h, author, &body, parent, hist)
        .map_err(|e| StepErr::Control(format!("block {n}: the control arm fails: {e}")))?;
    if c.receipt_encodings != stored {
        return Err(StepErr::Control(format!(
            "block {n}: the control arm does not reproduce the stored receipts"
        )));
    }
    sum.blocks += 1;
    sum.txs += body.transactions.len() as u64;
    if same_rules(&core.spec, candidate, &h) {
        sum.same_rules += 1;
        merge_into(all, &c.diff);
        *parent = h;
        return Ok(());
    }
    let hashes: Vec<B256> = body.transactions.iter().map(keccak256).collect();
    match xone_executor::execute_unsealed(candidate, &ov, &h, author, &body, parent, hist) {
        Err(e) => sum.findings.push(Finding {
            number: n,
            tx: None,
            kind: "block",
            detail: format!("the shadow arm refuses the block: {e}"),
            to: None,
            rule: None,
        }),
        Ok(s) => {
            for (i, txh) in hashes.iter().enumerate() {
                let (cr, sr) = (&c.receipts[i], s.receipts.get(i));
                let Some(sr) = sr else { break };
                let to = body
                    .transactions
                    .get(i)
                    .and_then(|t| {
                        xone_executor::tx::decode_stored(t, core.spec.chain_id, None).ok()
                    })
                    .and_then(|t| t.to);
                let mut push = |kind, detail: String| {
                    sum.findings.push(Finding {
                        number: n,
                        tx: Some((i, *txh)),
                        kind,
                        detail,
                        to,
                        rule: None,
                    });
                };
                if cr.success != sr.success {
                    push(
                        "status",
                        format!(
                            "control success {}, shadow success {}",
                            cr.success, sr.success
                        ),
                    );
                } else if c.halts.get(i) != s.halts.get(i) {
                    push(
                        "halt",
                        format!("control {:?}, shadow {:?}", c.halts.get(i), s.halts.get(i)),
                    );
                } else if c.outputs.get(i) != s.outputs.get(i) {
                    push("output", "return data differs".into());
                } else if cr.logs != sr.logs {
                    push(
                        "logs",
                        format!("control {} logs, shadow {}", cr.logs.len(), sr.logs.len()),
                    );
                } else if cr.gas_used != sr.gas_used {
                    sum.gas_only += 1;
                }
            }
            // gas differences move the senders' and the fee recipient's balances
            let mut skip: BTreeSet<Address> = [author, h.coinbase].into();
            for t in &body.transactions {
                if let Ok(tx) = xone_executor::tx::decode_stored(t, core.spec.chain_id, None) {
                    skip.insert(tx.from);
                }
            }
            if let Some(d) = first_state_difference(&net(&c.diff, &skip), &net(&s.diff, &skip)) {
                sum.findings.push(Finding {
                    number: n,
                    tx: None,
                    kind: "state",
                    detail: d,
                    to: None,
                    rule: None,
                });
            }
        }
    }
    merge_into(all, &c.diff);
    *parent = h;
    Ok(())
}

/// The candidate changes nothing at block `h`: the EVM rules and the precompile set are the
/// chain's (blocks where the candidate fork is already active are skipped).
fn same_rules(chain: &ChainSpec, candidate: &ChainSpec, h: &xone_primitives::Header) -> bool {
    let at = |s: &ChainSpec| {
        xone_evm::spec::rules_at(s, h.number, h.timestamp, h.difficulty)
            .ok()
            .map(|r| {
                let row = xone_evm::precompiles::row(s, &r, h.number);
                (r, row)
            })
    };
    matches!((at(chain), at(candidate)), (Some(a), Some(b)) if a == b)
}

fn header_at(core: &Core, n: u64) -> Result<xone_primitives::Header, String> {
    let h = core.hist.read();
    let hash = h.hash_at(n).ok_or(format!("block {n}: not stored"))?;
    h.header_by_hash(hash)
        .ok_or(format!("block {n}: header not stored"))
        .map(|h| h.into_owned())
}

/// Replays `from..=to` (from at least 1) under `candidate`.
pub fn run(core: &Core, candidate: &ChainSpec, from: u64, to: u64) -> Result<Summary, String> {
    if from == 0 || from > to {
        return Err("--from must be at least 1 and not above --to".into());
    }
    if to > core.head().0 {
        return Err(format!("block {to} is above the head {}", core.head().0));
    }
    let first = header_at(core, from)?;
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let mut out: Result<Summary, String> = Ok(Summary::default());
    crate::services::reexec::with_parent(core, &first, REEXEC, &cancel, |base, parent, hist| {
        let mut all = StateDiff::default();
        let mut parent = parent.clone();
        let mut sum = Summary::default();
        for n in from..=to {
            if let Err(e) = step(
                core,
                candidate,
                base,
                hist,
                &mut all,
                &mut parent,
                n,
                &mut sum,
            ) {
                out = Err(e.message());
                return;
            }
        }
        out = Ok(sum);
    })
    .map_err(|e| e.message)?;
    out
}

/// Why one live block was not replayed.
#[derive(Debug, PartialEq, Eq)]
pub enum LiveError {
    /// The control arm did not reproduce the chain: the live replay stops.
    Control(String),
    /// The block could not be replayed (its parent state is not held): counted, the replay goes on.
    Skipped(String),
}

/// Live mode: block `n`, a new canonical block, on the state of its parent under
/// `candidate`. The findings, marked by `expect`, are returned; nothing is written.
pub fn live_block(
    core: &Core,
    candidate: &ChainSpec,
    expect: &Expectations,
    n: u64,
) -> Result<Summary, LiveError> {
    let skipped = |e: String| LiveError::Skipped(e);
    let header = header_at(core, n).map_err(skipped)?;
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let mut out: Option<Result<Summary, StepErr>> = None;
    crate::services::reexec::with_parent(core, &header, REEXEC, &cancel, |base, parent, hist| {
        let mut all = StateDiff::default();
        let mut parent = parent.clone();
        let mut sum = Summary::default();
        out = Some(
            step(
                core,
                candidate,
                base,
                hist,
                &mut all,
                &mut parent,
                n,
                &mut sum,
            )
            .map(|()| sum),
        );
    })
    .map_err(|e| LiveError::Skipped(e.message))?;
    match out {
        Some(Ok(mut sum)) => {
            expect.apply(&mut sum.findings);
            Ok(sum)
        }
        Some(Err(StepErr::Control(e))) => Err(LiveError::Control(e)),
        Some(Err(StepErr::Skip(e))) => Err(LiveError::Skipped(e)),
        None => Err(LiveError::Skipped(format!(
            "block {n}: parent state not read"
        ))),
    }
}

/// Findings printed per summary window; the counters carry the rest.
const PRINT_PER_WINDOW: u32 = 20;
/// Replayed blocks per summary line.
const WINDOW: u64 = 1000;

/// What the live worker does with one new block, and its log.
pub struct LiveWorker {
    candidate: ChainSpec,
    expect: Expectations,
    window: Summary,
    printed: u32,
    suppressed: u64,
}

impl LiveWorker {
    pub fn new(candidate: ChainSpec, expect: Expectations) -> Self {
        Self {
            candidate,
            expect,
            window: Summary::default(),
            printed: 0,
            suppressed: 0,
        }
    }

    /// Replays block `n`; `false` when the control arm failed and the replay must stop.
    pub fn block(&mut self, core: &Core, n: u64) -> bool {
        let r = live_block(core, &self.candidate, &self.expect, n);
        self.record(n, r)
    }

    /// Counts and logs the outcome of block `n`; `false` when the control arm failed and the
    /// replay must stop.
    pub fn record(&mut self, n: u64, r: Result<Summary, LiveError>) -> bool {
        use crate::observe::metrics::SHADOW_TALLIES as T;
        use std::sync::atomic::Ordering::Relaxed;
        match r {
            Ok(sum) => {
                T.block(
                    sum.txs,
                    sum.gas_only,
                    sum.findings.iter().map(|f| (f.kind, f.rule.is_some())),
                );
                for f in sum.findings.iter().filter(|f| f.rule.is_none()) {
                    if self.printed < PRINT_PER_WINDOW {
                        self.printed += 1;
                        eprintln!("shadow-replay: {}", f.json());
                    } else {
                        self.suppressed += 1;
                    }
                }
                self.window.blocks += sum.blocks;
                self.window.txs += sum.txs;
                self.window.gas_only += sum.gas_only;
                self.window.same_rules += sum.same_rules;
                self.window.findings.extend(sum.findings);
                if self.window.blocks >= WINDOW {
                    self.summary_line();
                }
                true
            }
            Err(LiveError::Skipped(why)) => {
                T.skipped.fetch_add(1, Relaxed);
                eprintln!("shadow-replay: block {n} not replayed: {why}");
                true
            }
            Err(LiveError::Control(why)) => {
                T.stopped.store(1, Relaxed);
                eprintln!(
                    "shadow-replay: stopped: {why}; the shipped rules do not reproduce this chain, \
                     so a candidate cannot be compared"
                );
                false
            }
        }
    }

    fn summary_line(&mut self) {
        let w = std::mem::take(&mut self.window);
        let mut line = w.json();
        line["suppressed"] = self.suppressed.into();
        eprintln!("shadow-replay: {line}");
        self.printed = 0;
        self.suppressed = 0;
    }
}

/// Live mode: a hook that queues each new canonical block for one worker thread, which
/// replays it under the candidate and keeps the counters. Import does not wait. A worker that is
/// behind replays only the newest queued block (the others count as skipped), so it never lags
/// the head. Nothing is written to the store.
pub fn live_hook(
    core: &std::sync::Arc<Core>,
    candidate: ChainSpec,
    expect: Expectations,
) -> std::sync::Arc<dyn crate::hooks::LiveHooks> {
    use std::sync::atomic::Ordering::Relaxed;
    let (tx, rx) = std::sync::mpsc::channel::<u64>();
    let weak = std::sync::Arc::downgrade(core);
    let _ = std::thread::Builder::new()
        .name("shadow-replay".into())
        .spawn(move || {
            let mut w = LiveWorker::new(candidate, expect);
            while let Ok(mut n) = rx.recv() {
                while let Ok(newer) = rx.try_recv() {
                    crate::observe::metrics::SHADOW_TALLIES
                        .skipped
                        .fetch_add(1, Relaxed);
                    n = newer;
                }
                let Some(core) = weak.upgrade() else { return };
                if !w.block(&core, n) {
                    return;
                }
            }
        });
    struct Hook(std::sync::Mutex<std::sync::mpsc::Sender<u64>>);
    impl crate::hooks::LiveHooks for Hook {
        fn on_block(&self, ev: crate::hooks::ChainEvent<'_>) {
            if !ev.removed {
                let _ = self
                    .0
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .send(ev.number);
            }
        }
    }
    std::sync::Arc::new(Hook(std::sync::Mutex::new(tx)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(n: u64, kind: &'static str, to: Option<u8>, detail: &str) -> Finding {
        Finding {
            number: n,
            tx: Some((0, B256::ZERO)),
            kind,
            detail: detail.into(),
            to: to.map(Address::repeat_byte),
            rule: None,
        }
    }

    /// a finding is explained by the first rule whose matchers all hold; the others stay
    /// unexplained, and the summary counts both.
    #[test]
    fn rules_explain_the_findings_they_match() {
        let e = Expectations::parse(
            r#"
            [[rule]]
            id = "modexp"
            why = "EIP-7883 reprices MODEXP"
            kind = "status"
            to = "0x0101010101010101010101010101010101010101"
            from_block = 10
            to_block = 20

            [[rule]]
            id = "new-opcode"
            kind = "status"
            create = true
            detail = "shadow success true"
            "#,
        )
        .unwrap();
        let mut fs = vec![
            finding(15, "status", Some(1), "control success true"),
            finding(25, "status", Some(1), "control success true"),
            finding(15, "logs", Some(1), "x"),
            finding(
                5,
                "status",
                None,
                "control success false, shadow success true",
            ),
            finding(
                5,
                "status",
                Some(2),
                "control success false, shadow success true",
            ),
        ];
        e.apply(&mut fs);
        let got: Vec<_> = fs.iter().map(|f| f.rule.as_deref()).collect();
        assert_eq!(got, [Some("modexp"), None, None, Some("new-opcode"), None]);
        let sum = Summary {
            findings: fs,
            ..Summary::default()
        };
        let j = sum.json();
        assert_eq!(j["summary"]["findings"], 3);
        assert_eq!(j["summary"]["expected"], 2);
        assert_eq!(j["summary"]["byRule"]["modexp"], 1);
        assert_eq!(j["summary"]["byKind"]["status"], 2);
        assert_eq!(sum.findings[1].json()["rule"], "unexplained");
        assert_eq!(sum.findings[0].json()["rule"], "modexp");
    }

    /// a control failure stops the live replay and sets the stopped gauge; a block that
    /// could not be replayed is counted and the replay goes on.
    #[test]
    fn a_control_failure_stops_the_live_replay() {
        use crate::observe::metrics::SHADOW_TALLIES as T;
        use std::sync::atomic::Ordering::Relaxed;
        let spec = xone_chainspec::apothem();
        let mut w = LiveWorker::new(spec, Expectations::default());
        let skipped = T.skipped.load(Relaxed);
        assert!(w.record(5, Err(LiveError::Skipped("no parent state".into()))));
        assert!(T.skipped.load(Relaxed) > skipped);
        assert!(!w.record(6, Err(LiveError::Control("receipts differ".into()))));
        assert_eq!(T.stopped.load(Relaxed), 1);
        T.stopped.store(0, Relaxed);
    }

    /// a rule that would explain everything, a repeated id, an unknown kind or key, and a
    /// block-level finding under `create` are all refused or left alone.
    #[test]
    fn bad_expectations_are_refused() {
        let no_matcher = Expectations::parse("[[rule]]\nid = \"all\"\nwhy = \"x\"\n").unwrap_err();
        assert!(no_matcher.contains("no matcher"), "{no_matcher}");
        let twice = Expectations::parse(
            "[[rule]]\nid = \"a\"\nkind = \"state\"\n[[rule]]\nid = \"a\"\nkind = \"logs\"\n",
        )
        .unwrap_err();
        assert!(twice.contains("used twice"), "{twice}");
        let kind = Expectations::parse("[[rule]]\nid = \"a\"\nkind = \"gas\"\n").unwrap_err();
        assert!(kind.contains("unknown kind"), "{kind}");
        assert!(Expectations::parse("[[rule]]\nid = \"a\"\nkind = \"state\"\nfoo = 1\n").is_err());
        assert!(Expectations::parse("[[rule]]\nid = \" \"\nkind = \"state\"\n").is_err());
        assert_eq!(Expectations::parse("").unwrap(), Expectations::default());
        let e = Expectations::parse("[[rule]]\nid = \"c\"\ncreate = true\n").unwrap();
        let mut block = Finding {
            tx: None,
            ..finding(1, "block", None, "refused")
        };
        e.rules[0].matches(&block).then(|| unreachable!());
        block.rule = Some("keep".into());
        e.apply(std::slice::from_mut(&mut block));
        assert_eq!(block.rule, None);
    }
}
