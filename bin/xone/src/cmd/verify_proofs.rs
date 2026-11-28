//! `xone verify stateless --state proofs` (#2613): the witness of a block built from the
//! endpoint's `eth_getProof` and `eth_getCode`, for endpoints with no `debug_executionWitness`
//! (geth-XDC).
//!
//! Trace first, then batch: a `debug_traceBlockByNumber` with the `prestateTracer` names the
//! accounts and slots the block accesses; they are fetched with batched `eth_getProof` at the
//! parent block, and every proof is checked against the parent's state root
//! ([`xone_sync::proofs`]) before a node is used. The block is then executed on the witness those
//! nodes make. What the first pass missed (the fee recipient, a withdrawal, a read the tracer does
//! not list) shows as a missing node; it is fetched one at a time, and counted in the report.
//!
//! What proofs cannot give: the XDPoS inputs of a block that needs them (masternodes, rewards at
//! an epoch's last block) and a trie node that only a deletion exposes (the sibling that a branch
//! collapses into): no key names it. Such a block is `missing_witness`, and `detail` says which.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Duration;

use alloy_primitives::{hex, Address, Bytes, B256, KECCAK256_EMPTY};
use serde_json::{json, Value};
use xone_chainspec::ChainSpec;
use xone_executor::stateless::{ExtWitness, Miss};
use xone_primitives::Header;
use xone_rpc_client::Client;
use xone_sync::proofs::{prestate_accesses, verify_account_proof, verify_code};

use super::verify_stateless::{call, fetch_header, first, is_timeout, judge, throttle};

/// Addresses per `eth_getProof` batch, and slots per call.
const BATCH: usize = 20;
const SLOTS_PER_CALL: usize = 64;
/// Fetch and run again at most this often for one block.
const ROUNDS: u32 = 1024;

#[derive(Default)]
pub(super) struct Stats {
    /// "ok", or why the first pass was skipped.
    trace: String,
    traced_accounts: u64,
    traced_slots: u64,
    proofs: u64,
    codes: u64,
    /// Codes read from the `--data-dir` cache instead of the endpoint.
    code_cache_hits: u64,
    lazy_accounts: u64,
    lazy_slots: u64,
    lazy_codes: u64,
    lazy_headers: u64,
    rounds: u32,
}

impl Stats {
    pub(super) fn to_json(&self) -> Value {
        json!({
            "trace": self.trace,
            "traced_accounts": self.traced_accounts,
            "traced_slots": self.traced_slots,
            "proofs": self.proofs,
            "codes": self.codes,
            "code_cache_hits": self.code_cache_hits,
            "lazy": {
                "accounts": self.lazy_accounts, "slots": self.lazy_slots,
                "codes": self.lazy_codes, "headers": self.lazy_headers,
            },
            "rounds": self.rounds,
        })
    }
}

enum Fail {
    /// A proof or code that does not verify: `proof_invalid`.
    Invalid(String),
    /// Data that cannot be had: `missing_witness`.
    Missing(String),
    /// The endpoint did not answer: `fetch_timeout` or `fetch_error`.
    Fetch(String),
    /// The run ended in an error that is not a missing input.
    Exec(String),
}

/// Batches to the endpoints in order; calls that failed are asked of the next endpoint. A busy
/// endpoint (HTTP 429/503, JSON-RPC -32005) is asked again with a wait that doubles to 2 s.
fn call_batch(cs: &[Client], items: &[(&str, Value)]) -> Vec<Result<Value, String>> {
    let mut out: Vec<Result<Value, String>> = items
        .iter()
        .map(|_| Err("no endpoint".to_string()))
        .collect();
    for c in cs {
        let mut pending: Vec<usize> = (0..items.len()).filter(|i| out[*i].is_err()).collect();
        if pending.is_empty() {
            break;
        }
        let mut wait = Duration::from_millis(100);
        for attempt in 0..8 {
            let sub: Vec<(&str, Value)> = pending.iter().map(|i| items[*i].clone()).collect();
            for _ in &sub {
                throttle();
            }
            let last = attempt == 7;
            let busy = |e: &xone_rpc_client::Error| {
                matches!(
                    e,
                    xone_rpc_client::Error::Http { status: 429 | 503 }
                        | xone_rpc_client::Error::Rpc { code: -32005, .. }
                )
            };
            match c.batch(&sub) {
                Err(e) if busy(&e) && !last => {}
                Err(e) => {
                    for i in &pending {
                        out[*i] = Err(e.to_string());
                    }
                    break;
                }
                Ok(answers) => {
                    let mut again = Vec::new();
                    for (i, a) in pending.iter().zip(answers) {
                        match a {
                            Err(e) if busy(&e) && !last => again.push(*i),
                            Err(e) => out[*i] = Err(e.to_string()),
                            Ok(v) => out[*i] = Ok(v),
                        }
                    }
                    if again.is_empty() {
                        break;
                    }
                    pending = again;
                }
            }
            std::thread::sleep(wait);
            wait = (wait * 2).min(Duration::from_secs(2));
        }
    }
    out
}

fn q(n: u64) -> String {
    format!("0x{n:x}")
}

/// The verified material of one block.
struct Gathered {
    root: B256,
    tag: String,
    nodes: Vec<Bytes>,
    seen_nodes: HashSet<B256>,
    codes: HashMap<B256, Bytes>,
    cache_hits: u64,
    /// Accounts whose proof is in, with their code hash (`None`: absent).
    accounts: HashMap<Address, Option<B256>>,
    code_owner: HashMap<B256, Address>,
    slots: HashSet<(Address, B256)>,
    /// Oldest first; the last is the parent.
    headers: Vec<Header>,
}

impl Gathered {
    fn add_nodes(&mut self, nodes: Vec<Bytes>) {
        for n in nodes {
            if self.seen_nodes.insert(alloy_primitives::keccak256(&n)) {
                self.nodes.push(n);
            }
        }
    }

    /// Fetches and verifies the proofs of `want`; the slots and accounts already in are skipped.
    fn fetch_proofs(
        &mut self,
        wits: &[Client],
        want: &BTreeMap<Address, BTreeSet<B256>>,
        count: &mut u64,
    ) -> Result<(), Fail> {
        let mut calls: Vec<(Address, Vec<B256>)> = Vec::new();
        for (a, slots) in want {
            let new: Vec<B256> = slots
                .iter()
                .copied()
                .filter(|s| !self.slots.contains(&(*a, *s)))
                .collect();
            if new.is_empty() && self.accounts.contains_key(a) {
                continue;
            }
            if new.is_empty() {
                calls.push((*a, Vec::new()));
            }
            for chunk in new.chunks(SLOTS_PER_CALL) {
                calls.push((*a, chunk.to_vec()));
            }
        }
        for group in calls.chunks(BATCH) {
            let items: Vec<(&str, Value)> = group
                .iter()
                .map(|(a, slots)| {
                    (
                        "eth_getProof",
                        json!([
                            format!("{a:#x}"),
                            slots.iter().map(|s| format!("{s:#x}")).collect::<Vec<_>>(),
                            self.tag
                        ]),
                    )
                })
                .collect();
            for ((a, slots), ans) in group.iter().zip(call_batch(wits, &items)) {
                let v = ans.map_err(|e| {
                    if is_timeout(&e) {
                        Fail::Fetch(format!("eth_getProof {a:#x}: {e}"))
                    } else {
                        Fail::Missing(format!("eth_getProof {a:#x}: {e}"))
                    }
                })?;
                let ok = verify_account_proof(self.root, *a, &v, slots).map_err(Fail::Invalid)?;
                *count += 1;
                self.accounts
                    .insert(*a, ok.account.as_ref().map(|x| x.code_hash));
                if let Some(acc) = &ok.account {
                    if acc.code_hash != KECCAK256_EMPTY {
                        self.code_owner.insert(acc.code_hash, *a);
                    }
                }
                for (s, _) in &ok.slots {
                    self.slots.insert((*a, *s));
                }
                self.add_nodes(ok.nodes);
            }
        }
        Ok(())
    }

    /// The code of every account in `who` that has some and is not yet in.
    fn fetch_codes(
        &mut self,
        wits: &[Client],
        who: &[Address],
        count: &mut u64,
    ) -> Result<(), Fail> {
        let need: Vec<(Address, B256)> = who
            .iter()
            .filter_map(|a| match self.accounts.get(a) {
                Some(Some(h)) if *h != KECCAK256_EMPTY && !self.codes.contains_key(h) => {
                    Some((*a, *h))
                }
                _ => None,
            })
            .collect();
        // what the cache holds needs no call (every file is checked against its hash on read)
        let mut missing = Vec::new();
        for (a, h) in need {
            match super::code_cache::get(&h) {
                Some(code) => {
                    self.codes.insert(h, code.into());
                    self.cache_hits += 1;
                }
                None => missing.push((a, h)),
            }
        }
        for group in missing.chunks(BATCH) {
            let items: Vec<(&str, Value)> = group
                .iter()
                .map(|(a, _)| ("eth_getCode", json!([format!("{a:#x}"), self.tag])))
                .collect();
            for ((a, h), ans) in group.iter().zip(call_batch(wits, &items)) {
                let v = ans.map_err(|e| Fail::Missing(format!("eth_getCode {a:#x}: {e}")))?;
                let code = hex::decode(v.as_str().unwrap_or("").trim_start_matches("0x"))
                    .map_err(|e| Fail::Invalid(format!("code of {a:#x}: {e}")))?;
                verify_code(*h, &code)
                    .map_err(|e| Fail::Invalid(format!("code of {a:#x}: {e}")))?;
                super::code_cache::put(h, &code);
                self.codes.insert(*h, code.into());
                *count += 1;
            }
        }
        Ok(())
    }

    /// Headers down to block `n`, each linked to the one above it by hash.
    fn fetch_headers_to(
        &mut self,
        spec: &ChainSpec,
        rpcs: &[Client],
        n: u64,
        count: &mut u64,
    ) -> Result<(), Fail> {
        while self
            .headers
            .first()
            .is_some_and(|h| h.number > n && h.number > 0)
        {
            let below = self.headers[0].number - 1;
            let h = fetch_header(spec, rpcs, below).map_err(Fail::Missing)?;
            if h.hash() != self.headers[0].parent_hash {
                return Err(Fail::Invalid(format!(
                    "the header of block {below} does not link to block {}",
                    below + 1
                )));
            }
            self.headers.insert(0, h);
            *count += 1;
        }
        Ok(())
    }
}

/// Runs one block on proofs. Returns the verdict and its detail.
pub(super) fn proofs_block(
    spec: &ChainSpec,
    rpcs: &[Client],
    wits: &[Client],
    header: &Header,
    body: &xone_consensus::verify::Body,
    st: &mut Stats,
) -> (&'static str, String) {
    match run(spec, rpcs, wits, header, body, st) {
        Ok(v) => v,
        Err(Fail::Invalid(e)) => ("proof_invalid", e),
        Err(Fail::Missing(e)) => ("missing_witness", e),
        Err(Fail::Exec(e)) => ("exec_error", e),
        Err(Fail::Fetch(e)) => (
            if is_timeout(&e) {
                "fetch_timeout"
            } else {
                "fetch_error"
            },
            e,
        ),
    }
}

fn run(
    spec: &ChainSpec,
    rpcs: &[Client],
    wits: &[Client],
    header: &Header,
    body: &xone_consensus::verify::Body,
    st: &mut Stats,
) -> Result<(&'static str, String), Fail> {
    let n = header.number;
    let parent = fetch_header(spec, rpcs, n - 1).map_err(Fail::Fetch)?;
    if parent.hash() != header.parent_hash {
        return Err(Fail::Exec(format!(
            "the endpoint's block {} is not the parent the block names",
            n - 1
        )));
    }
    let mut g = Gathered {
        root: parent.state_root,
        tag: q(n - 1),
        nodes: Vec::new(),
        seen_nodes: HashSet::new(),
        codes: HashMap::new(),
        cache_hits: 0,
        accounts: HashMap::new(),
        code_owner: HashMap::new(),
        slots: HashSet::new(),
        headers: vec![parent],
    };
    // first pass: what the block accesses, by the prestate tracer
    let mut want: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
    st.trace = match first(wits, "debug_traceBlockByNumber", |c| {
        call(
            c,
            "debug_traceBlockByNumber",
            json!([q(n), {"tracer": "prestateTracer"}]),
        )
        .map(Some)
    }) {
        Err(e) => format!("unavailable: {e}"),
        Ok(v) => match prestate_accesses(&v) {
            Ok(m) => {
                want = m;
                "ok".into()
            }
            Err(e) => format!("unreadable: {e}"),
        },
    };
    st.traced_accounts = want.len() as u64;
    st.traced_slots = want.values().map(|s| s.len() as u64).sum();
    // the block's author and coinbase receive fees whatever the trace says
    let author = xone_evm::fees::block_author(spec, header).unwrap_or(header.coinbase);
    want.entry(author).or_default();
    want.entry(header.coinbase).or_default();
    g.fetch_proofs(wits, &want, &mut st.proofs)?;
    let who: Vec<Address> = want.keys().copied().collect();
    let r = g.fetch_codes(wits, &who, &mut st.codes);
    st.code_cache_hits = g.cache_hits;
    r?;
    let xdpos = (!spec.ethereum_rules).then(xone_executor::witness::XdposInputs::default);
    let mut asked: HashSet<String> = HashSet::new();
    for round in 0..ROUNDS {
        st.rounds = round + 1;
        let w = ExtWitness {
            headers: g.headers.clone(),
            codes: g.codes.values().cloned().collect(),
            state: g.nodes.clone(),
            xdpos: xdpos.clone(),
        };
        let e = match xone_executor::stateless::execute(spec, header, body, &w) {
            Ok(out) => return Ok(judge(Ok(out), header)),
            Err(e) => e,
        };
        let Some(miss) = Miss::parse(&e) else {
            return Ok(judge(Err(e), header));
        };
        // the same miss twice: what was fetched did not give it
        if !asked.insert(format!("{miss:?}")) {
            return Err(Fail::Missing(format!(
                "{e} (still missing after it was fetched)"
            )));
        }
        match miss {
            Miss::Account(a) => {
                st.lazy_accounts += 1;
                let m = BTreeMap::from([(a, BTreeSet::new())]);
                g.fetch_proofs(wits, &m, &mut 0)?;
            }
            Miss::Slot(a, s) => {
                st.lazy_slots += 1;
                let m = BTreeMap::from([(a, BTreeSet::from([s]))]);
                g.fetch_proofs(wits, &m, &mut 0)?;
            }
            Miss::Code(h) => {
                st.lazy_codes += 1;
                let Some(a) = g.code_owner.get(&h).copied() else {
                    return Err(Fail::Missing(format!(
                        "{e} (no fetched account has this code hash)"
                    )));
                };
                let r = g.fetch_codes(wits, &[a], &mut 0);
                st.code_cache_hits = g.cache_hits;
                r?;
            }
            Miss::Header(num) => {
                st.lazy_headers += 1;
                g.fetch_headers_to(spec, rpcs, num, &mut 0)?;
            }
            Miss::PostState => {
                return Err(Fail::Missing(
                    "the post-state root needs a trie node that a deletion exposes (the sibling a branch collapses into); eth_getProof cannot name it, use --state witness for this block".into(),
                ))
            }
            Miss::Xdpos(m) => {
                return Err(Fail::Missing(format!(
                    "XDPoS input not available from proofs: {m}; use --state witness for this block"
                )))
            }
        }
    }
    Err(Fail::Missing(format!(
        "still missing data after {ROUNDS} fetches"
    )))
}
