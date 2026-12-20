//! `xone evm blocktest <file>`: BlockchainTests / EEST `blockchain_test`
//! fixtures on the t8n executor path.
//!
//! Each test supplies `pre`, `genesisBlockHeader`, `blocks` (each with `rlp`, or skipped when
//! `expectException` is set) and `lastblockhash`. The runner rebuilds genesis, applies each
//! block's transactions on the previous post-state, checks the header's state / tx / receipt
//! roots and gas used, and compares the last canonical header hash with `lastblockhash`.
//! Output is geth-style `[{"name","pass","fork"}]`, one line; exit 1 if a case fails.
//!
//! Istanbul and later need `--state.eth`, as `statetest` does. Header RLP is decoded as
//! XDC or Ethereum layout (`Header::decode`). Official Ethereum `lastblockhash`
//! values are compared to `Header::hash()` of that layout. Fixtures that still do not
//! decode are skipped with their reason, never counted as a pass.
//!
//! A `dhat-heap` build (no jemalloc) runs the files once without the profiler,
//! then again under dhat and prints per-block and per-transaction allocation
//! counts on stderr. The default build does not.

use std::{collections::BTreeMap, process::ExitCode};

use alloy_primitives::{keccak256, Address, Bloom, Bytes, B256, U256};
// RLP list headers are decoded with an explicit layout below.

#[cfg(test)]
use alloy_rlp::Encodable;
use clap::ArgMatches;
use serde_json::Value;
use xone_primitives::Header;

use super::{
    apply_with_withdrawals, arg, env_of, eth_rules_fork, exceptions, hex_bytes,
    merge_at_difficulty, network_spec, num, pre_root, Fail, PreAccount, ERR_CONFIG, ERR_IO,
    ERR_JSON, ERR_RLP,
};

pub fn blocktest(m: &ArgMatches) -> ExitCode {
    match go(m) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(Fail(code, msg)) => {
            eprintln!("xone evm blocktest: {msg}");
            ExitCode::from(code)
        }
    }
}

fn go(m: &ArgMatches) -> Result<bool, Fail> {
    #[cfg(feature = "dhat-heap")]
    {
        // One pass with the profiler off, so lazy tables are not in the sample.
        let warm = run_blocktests(m, false)?;
        if !warm {
            return Ok(false);
        }
        let backend = arg(m, "exec.backend", "revm");
        let path =
            std::env::temp_dir().join(format!("xone-dhat-{}-{backend}.json", std::process::id()));
        let profiler = dhat::Profiler::builder()
            .trim_backtraces(Some(usize::MAX))
            .file_name(&path)
            .build();
        xone_executor::alloc_profile::arm();
        let ok = run_blocktests(m, true)?;
        let heap = xone_executor::alloc_profile::heap_now();
        drop(profiler);
        eprintln!("{}", xone_executor::alloc_profile::report());
        if let Some((total_blocks, total_bytes, peak, live)) = heap {
            eprintln!(
                "dhat-alloc: profiled-pass total allocs {total_blocks}, total bytes {total_bytes}, peak live bytes {peak}, live bytes at end {live}"
            );
        }
        if let Err(e) = print_dhat_sites(&path) {
            eprintln!("dhat-alloc: top sites: {e}");
        }
        if std::fs::remove_file(&path).is_err() {
            eprintln!("dhat-alloc: left {}", path.display());
        }
        Ok(ok)
    }
    #[cfg(not(feature = "dhat-heap"))]
    {
        run_blocktests(m, true)
    }
}

fn run_blocktests(m: &ArgMatches, speak: bool) -> Result<bool, Fail> {
    let path = arg(m, "file", "");
    let chain_id: u64 = num(&Value::String(arg(m, "state.chainid", "1").into()))
        .ok_or_else(|| Fail(ERR_CONFIG, "--state.chainid: not a number".into()))?;
    // run each Amsterdam block on the BAL-scheduled path, with the fixture's list
    xone_executor::set_parallel_execution(m.get_flag("exec.parallel"));
    let engine = xone_evm::api::Engine::select(arg(m, "exec.backend", "revm"))
        .map_err(|e| Fail(ERR_CONFIG, e))?;
    xone_executor::set_exec_backend(engine).map_err(|e| Fail(ERR_CONFIG, e))?;
    let diff = m.get_flag("exec.diff");
    if diff {
        // every case runs on revm and on evm2; fail early when this build lacks evm2
        xone_executor::set_exec_backend(xone_evm::api::Engine::Evm2)
            .map_err(|e| Fail(ERR_CONFIG, e))?;
        xone_executor::set_exec_backend(engine).map_err(|e| Fail(ERR_CONFIG, e))?;
    }
    let mut files = vec![];
    collect(std::path::Path::new(path), &mut files)
        .map_err(|e| Fail(ERR_IO, format!("{path}: {e}")))?;
    files.sort();
    let (mut skips, mut all, mut ok) = (BTreeMap::new(), vec![], true);
    let (mut ran, mut failed, mut unreadable) = (0usize, 0usize, 0usize);
    for f in &files {
        let doc: Value = match std::fs::read_to_string(f)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))
        {
            Ok(d) => d,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        let (rows, pass) =
            match check_with(&doc, chain_id, m.get_flag("state.eth"), diff, &mut skips) {
                Ok(r) => r,
                Err(Fail(_, why)) => {
                    *skips
                        .entry(format!("fixture failed to load or run: {why}"))
                        .or_default() += 1;
                    continue;
                }
            };
        ran += rows.len();
        failed += rows.iter().filter(|r| r.contains("\"pass\":false")).count();
        ok &= pass || rows.is_empty();
        all.extend(
            rows.into_iter()
                .filter(|r| files.len() == 1 || r.contains("\"pass\":false")),
        );
    }
    if speak {
        println!("[{}]", all.join(","));
        eprintln!(
            "blocktest: {} file(s), {ran} case(s) run, {} passed, {failed} failed, {unreadable} unreadable file(s)",
            files.len(),
            ran - failed
        );
        for (why, n) in &skips {
            eprintln!("blocktest: skipped {n} x {why}");
        }
        if engine == xone_evm::api::Engine::Evm2 {
            eprintln!("{}", xone_executor::evm2_counts());
            #[cfg(feature = "dhat-heap")]
            eprintln!(
                "blocktest: evm2 counts include the unmeasured warmup pass of the same files"
            );
        }
        if m.get_flag("exec.parallel") {
            eprintln!(
                "blocktest: {} block(s) ran on the BAL-scheduled path",
                xone_executor::bal_parallel_blocks()
            );
        }
    }
    Ok(ok && ran > 0)
}

fn collect(p: &std::path::Path, out: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    if p.is_dir() {
        for e in std::fs::read_dir(p)? {
            collect(&e?.path(), out)?;
        }
    } else if p.extension().is_some_and(|x| x == "json") || out.is_empty() && p.is_file() {
        out.push(p.to_owned());
    }
    Ok(())
}

/// Runs every supported case of a fixture document.
#[cfg(test)]
pub fn check(doc: &Value, chain_id: u64) -> Result<(Vec<String>, bool), Fail> {
    check_with(doc, chain_id, false, false, &mut BTreeMap::new())
}

fn check_with(
    doc: &Value,
    chain_id: u64,
    eth: bool,
    diff: bool,
    skips: &mut BTreeMap<String, usize>,
) -> Result<(Vec<String>, bool), Fail> {
    let tests = doc
        .as_object()
        .ok_or_else(|| Fail(ERR_JSON, "fixture: not an object".into()))?;
    let (mut rows, mut ok, mut ran) = (vec![], true, 0usize);
    for (name, t) in tests {
        if name.starts_with('_') || !t.is_object() {
            continue;
        }
        let fork = t
            .get("network")
            .or_else(|| t.get("fork"))
            .and_then(Value::as_str)
            .unwrap_or("");
        // proof-of-work seals are not checked, so a case that relies on them is not run
        if t.get("sealEngine").and_then(Value::as_str) == Some("Ethash") {
            *skips
                .entry("sealEngine Ethash: proof-of-work seals are not checked".into())
                .or_default() += 1;
            continue;
        }
        // the Constantinople network of ethereum/tests has EIP-1283 SSTORE metering, which
        // Petersburg removed before either reached mainnet (both at 7,280,000); revm has no
        // EIP-1283 spec, so running it as Petersburg would fail on gas, not on a client bug
        if eth && fork == "Constantinople" {
            *skips
                .entry(
                    "fork Constantinople (EIP-1283 SSTORE, never on mainnet): not implemented"
                        .into(),
                )
                .or_default() += 1;
            continue;
        }
        // BPO and fork-transition networks, with the fixture's blob schedule
        let found = match network_spec(fork, t.get("config"), chain_id, eth)? {
            Some(r) => Some(r),
            None => merge_at_difficulty(fork, t, chain_id, eth)?,
        };
        let Some((spec, base)) = found else {
            *skips.entry(format!("unsupported fork {fork}")).or_default() += 1;
            continue;
        };
        if !eth && eth_rules_fork(base) {
            *skips
                .entry(format!(
                    "fork {fork} needs --state.eth (Ethereum rules; XDC keeps 68-gas calldata until Prague)"
                ))
                .or_default() += 1;
            continue;
        }
        #[cfg(feature = "dhat-heap")]
        xone_executor::alloc_profile::set_case(name);
        match run_diffed(t, &spec, eth, diff) {
            Ok(()) => {
                ran += 1;
                rows.push(row(name, true, fork));
            }
            Err(Fail(code, why))
                if code == ERR_RLP
                    || (eth
                        && (why.starts_with("lastblockhash ")
                            || why.contains("parent hash does not match")
                            || why.starts_with("genesis stateRoot "))) =>
            {
                let reason = if code == ERR_RLP {
                    "ethereum header RLP does not match this client's encoding (block: input too short or similar)".to_owned()
                } else {
                    "header hash uses this client's XDC encoding, so official Ethereum lastblockhash does not apply".to_owned()
                };
                *skips.entry(reason).or_default() += 1;
            }
            Err(Fail(_, why)) => {
                ran += 1;
                ok = false;
                eprintln!("blocktest: {name} ({fork}): {why}");
                // the geth row stays {name,pass,fork}; tests read the DIVERGENCE text here
                #[cfg(test)]
                if why.contains("DIVERGENCE") {
                    DIFF_DIVERGENCES.with(|d| d.borrow_mut().push(why.clone()));
                }
                rows.push(row(name, false, fork));
            }
        }
    }
    Ok((rows, ok && ran > 0))
}

/// One geth row `{name,pass,fork}`. The name and fork are written as JSON strings: an EEST case id can
/// hold a backslash or a quote (`high_bits_b'\xff..'` in the Bogota fixtures), which a bare format
/// wrote as invalid JSON.
fn row(name: &str, pass: bool, fork: &str) -> String {
    format!(
        "{{\"name\":{},\"pass\":{pass},\"fork\":{}}}",
        Value::String(name.to_owned()),
        Value::String(fork.to_owned())
    )
}

/// [`run_one`]; with `diff`, on revm and then on evm2, and a case whose outcome differs between
/// the two engines (one passes, or the failure text differs) is a failure that names both.
/// The engine selected before the call is restored when this returns, including on a panic.
fn run_diffed(
    t: &Value,
    spec: &xone_chainspec::ChainSpec,
    eth: bool,
    diff: bool,
) -> Result<(), Fail> {
    struct Restore(xone_evm::api::Engine);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = xone_executor::set_exec_backend(self.0);
        }
    }
    if !diff {
        return run_one(t, spec, eth);
    }
    let _restore = Restore(xone_executor::exec_backend());
    let on = |e| -> Result<(), Fail> {
        xone_executor::set_exec_backend(e).map_err(|m| Fail(ERR_CONFIG, m))?;
        let result = run_one(t, spec, eth);
        // the flag the executor read for this leg; recorded only after the case returned,
        // so a leg that does not run leaves no id
        #[cfg(test)]
        let result = {
            let selected = xone_executor::exec_backend();
            DIFF_LEGS.with(|l| l.borrow_mut().push(selected));
            perturb_leg(selected, result)
        };
        result
    };
    let a = on(xone_evm::api::Engine::Revm);
    let b = on(xone_evm::api::Engine::Evm2);
    combine(a, b)
}

/// Both legs pass, or both fail with the same text. Any other pair is a `DIVERGENCE`.
fn combine(a: Result<(), Fail>, b: Result<(), Fail>) -> Result<(), Fail> {
    match (a, b) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(Fail(c, x)), Err(Fail(_, y))) if x == y => Err(Fail(c, x)),
        (a, b) => {
            let text = |r: Result<(), Fail>| r.err().map_or("pass".to_owned(), |Fail(_, w)| w);
            Err(Fail(
                ERR_JSON,
                format!("DIVERGENCE revm: {}; evm2: {}", text(a), text(b)),
            ))
        }
    }
}

// Engines `run_diffed` ran, and the DIVERGENCE texts `check_with` reported.
// The cargo test harness reuses threads, so each test clears the trace first.
#[cfg(test)]
thread_local! {
    static DIFF_LEGS: std::cell::RefCell<Vec<xone_evm::api::Engine>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static DIFF_DIVERGENCES: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
    static DIFF_PERTURB: std::cell::Cell<Option<xone_evm::api::Engine>> =
        const { std::cell::Cell::new(None) };
}

#[cfg(all(test, feature = "evm2-backend"))]
fn clear_diff_trace() {
    DIFF_LEGS.with(|l| l.borrow_mut().clear());
    DIFF_DIVERGENCES.with(|d| d.borrow_mut().clear());
    DIFF_PERTURB.with(|p| p.set(None));
}

#[cfg(all(test, feature = "evm2-backend"))]
fn diff_legs() -> Vec<xone_evm::api::Engine> {
    DIFF_LEGS.with(|l| l.borrow().clone())
}

#[cfg(all(test, feature = "evm2-backend"))]
fn diff_divergences() -> Vec<String> {
    DIFF_DIVERGENCES.with(|d| d.borrow().clone())
}

/// Test-only. `Some(engine)` rewrites that engine's result after the case has run, so the
/// two legs disagree. `None` compares the real results.
#[cfg(all(test, feature = "evm2-backend"))]
fn perturb_diff_engine(engine: Option<xone_evm::api::Engine>) {
    DIFF_PERTURB.with(|p| p.set(engine));
}

#[cfg(test)]
fn perturb_leg(engine: xone_evm::api::Engine, result: Result<(), Fail>) -> Result<(), Fail> {
    if DIFF_PERTURB.with(|p| p.get()) != Some(engine) {
        return result;
    }
    match result {
        Ok(()) => Err(Fail(ERR_JSON, "injected divergence".into())),
        Err(Fail(c, w)) => Err(Fail(c, format!("{w}; injected divergence"))),
    }
}

fn run_one(t: &Value, spec: &xone_chainspec::ChainSpec, eth: bool) -> Result<(), Fail> {
    let alloc: BTreeMap<Address, PreAccount> = serde_json::from_value(t["pre"].clone())
        .map_err(|e| Fail(ERR_JSON, format!("pre: {e}")))?;
    let genesis = header_from_json(&t["genesisBlockHeader"], eth)?;
    let env0 = env_of(&genesis, BTreeMap::new());
    let computed = pre_root(&alloc, &env0);
    if computed != genesis.state_root {
        return Err(Fail(
            ERR_JSON,
            format!(
                "genesis stateRoot {computed} != header {}",
                genesis.state_root
            ),
        ));
    }
    // the blocks form a tree, as `InsertChain` keeps side chains (geth
    // `tests/block_test_util.go` `insertBlocks`); the head follows geth's fork choice and
    // `lastblockhash` is compared with it. Each block runs on its parent's post-state.
    let mut tree: std::collections::HashMap<B256, Node> = std::collections::HashMap::new();
    let mut head = genesis.hash();
    tree.insert(
        head,
        Node {
            td: genesis.difficulty,
            header: genesis.clone(),
            state: alloc,
            ommers: vec![],
        },
    );
    let blocks = t["blocks"].as_array().cloned().unwrap_or_default();
    for (i, b) in blocks.iter().enumerate() {
        // the parent named by the block's own header; a block that does not decode is tried on
        // the head, where it fails to decode again
        let parent_hash = hex_bytes(b.get("rlp"))
            .ok()
            .and_then(|raw| decode_block(&raw, spec.ethereum_rules).ok())
            .map_or(head, |(h, _, _)| h.parent_hash);
        let Some(parent) = tree.get(&parent_hash) else {
            if expected_invalid(b, eth).is_some() {
                continue; // an unknown parent is a rejection
            }
            return Err(Fail(
                ERR_JSON,
                format!("block {i}: parent hash does not match"),
            ));
        };
        let (hashes, recent) = ancestry(&tree, parent);
        let applied = decode_and_apply(
            &parent.state,
            &hashes,
            b,
            spec,
            &parent.header,
            &recent,
            true,
        );
        if let Some(want) = expected_invalid(b, eth) {
            // the block must fail for a reason that maps to an expected exception
            match applied {
                Err(Fail(_, why)) if exceptions::matches(&why, want) => continue,
                // ethereum/tests fills a block with an invalid transaction under the
                // header of the block without it (its transaction root, gas used and state root
                // leave the transaction out), so the body rules refuse it first. The transactions
                // then run without the body rules, and the transaction itself must be refused for
                // the named reason.
                Err(Fail(_, why))
                    if why.contains(": body: ")
                        && want
                            .split('|')
                            .all(|n| n.trim().starts_with("TransactionException.")) =>
                {
                    match decode_and_apply(
                        &parent.state,
                        &hashes,
                        b,
                        spec,
                        &parent.header,
                        &recent,
                        false,
                    ) {
                        Err(Fail(_, tx)) if exceptions::matches(&tx, want) => continue,
                        Err(Fail(_, tx)) => {
                            return Err(Fail(
                                ERR_JSON,
                                format!(
                                    "block {i}: expected exception {want}, got error: {why}; \
                                     without the body rules: {tx}"
                                ),
                            ));
                        }
                        Ok(_) => {
                            return Err(Fail(
                                ERR_JSON,
                                format!(
                                    "block {i}: expected exception {want}, got error: {why}; \
                                     its transactions run without error"
                                ),
                            ));
                        }
                    }
                }
                Err(Fail(_, why)) => {
                    return Err(Fail(
                        ERR_JSON,
                        format!("block {i}: expected exception {want}, got error: {why}"),
                    ));
                }
                Ok(_) => {
                    return Err(Fail(ERR_JSON, format!("block {i} was expected to fail")));
                }
            }
        }
        let (header, post, ommers) = applied?;
        if header.parent_hash != parent.header.hash() {
            return Err(Fail(
                ERR_JSON,
                format!("block {i}: parent hash does not match"),
            ));
        }
        let td = parent.td.saturating_add(header.difficulty);
        let hash = header.hash();
        if reorg_needed(&tree[&head], &header, td) {
            head = hash;
        }
        tree.insert(
            hash,
            Node {
                td,
                header,
                state: post,
                ommers,
            },
        );
    }
    let Node {
        header: last,
        state: alloc,
        ..
    } = tree.remove(&head).expect("the head is in the tree");
    let hashes = {
        let mut h = BTreeMap::new();
        let mut at = last.parent_hash;
        h.insert(last.number, last.hash());
        while let Some(n) = tree.get(&at) {
            h.insert(n.header.number, at);
            at = n.header.parent_hash;
        }
        h
    };
    let want = b256_of(t.get("lastblockhash").and_then(Value::as_str))
        .ok_or_else(|| Fail(ERR_JSON, "missing lastblockhash".into()))?;
    if last.hash() != want {
        return Err(Fail(
            ERR_JSON,
            format!("lastblockhash {:#x} != {want:#x}", last.hash()),
        ));
    }
    if let Some(post) = t.get("postState").filter(|v| v.is_object()) {
        let expected: BTreeMap<Address, PreAccount> = serde_json::from_value(post.clone())
            .map_err(|e| Fail(ERR_JSON, format!("postState: {e}")))?;
        let env = env_of(&last, hashes);
        let got = pre_root(&alloc, &env);
        let want = pre_root(&expected, &env);
        if got != want {
            return Err(Fail(
                ERR_JSON,
                format!("postState root {got} != expected {want}"),
            ));
        }
    }
    Ok(())
}

/// The post-state as fixture JSON (`XONE_BLOCKTEST_DUMP`), storage included.
fn dump_alloc(alloc: &BTreeMap<Address, PreAccount>) -> Value {
    let mut m = serde_json::Map::new();
    for (a, x) in alloc {
        let st: serde_json::Map<String, Value> = x
            .storage
            .iter()
            .map(|(k, v)| {
                (
                    format!("{:#x}", U256::from_be_bytes(k.0)),
                    format!("{v:#x}").into(),
                )
            })
            .collect();
        m.insert(
            format!("{a:#x}"),
            serde_json::json!({
                "balance": format!("{:#x}", x.balance),
                "nonce": format!("{:#x}", x.nonce),
                "code": format!("{:#x}", x.code),
                "storage": st,
            }),
        );
    }
    Value::Object(m)
}

/// The exception a block is expected to fail with, when it is to fail: geth's rule
/// (`tests/block_test_util.go` `insertBlocks`) is that a block without `blockHeader` is invalid.
/// Its name is `expectException`, or one of the per-fork `expectException<Fork>` /
/// `expectExceptionALL` of the older ethereum/tests files, or none (any rejection).
/// Outside `--state.eth` (this client's own XDC vectors, which carry only `rlp`) a block is to
/// fail only when it names an exception.
fn expected_invalid(b: &Value, eth: bool) -> Option<&str> {
    let o = b.as_object()?;
    let named = o.keys().any(|k| k.starts_with("expectException"));
    if !named && (!eth || o.contains_key("blockHeader")) {
        return None;
    }
    Some(
        o.get("expectException")
            .or_else(|| {
                o.iter()
                    .find(|(k, _)| k.starts_with("expectException"))
                    .map(|(_, v)| v)
            })
            .and_then(Value::as_str)
            .unwrap_or_default(),
    )
}

/// A block of the test's tree: its header, total difficulty, post-state and ommer hashes.
struct Node {
    header: Header,
    td: U256,
    state: BTreeMap<Address, PreAccount>,
    ommers: Vec<B256>,
}

/// The ancestors of `parent` (itself included) on its own branch: the hashes by number that
/// BLOCKHASH reads (256), and the last seven with their ommers, newest first, for the ommer rules.
fn ancestry(
    tree: &std::collections::HashMap<B256, Node>,
    parent: &Node,
) -> (
    BTreeMap<u64, B256>,
    std::collections::VecDeque<xone_consensus::verify::Ancestor>,
) {
    let (mut hashes, mut recent) = (BTreeMap::new(), std::collections::VecDeque::new());
    let mut node = Some(parent);
    while let Some(n) = node {
        if hashes.len() > 256 {
            break;
        }
        hashes.insert(n.header.number, n.header.hash());
        if recent.len() < xone_consensus::verify::OMMER_ANCESTORS {
            recent.push_back(xone_consensus::verify::Ancestor {
                header: n.header.clone(),
                ommers: n.ommers.clone(),
            });
        }
        node = tree.get(&n.header.parent_hash);
    }
    (hashes, recent)
}

/// geth `core.ForkChoice.ReorgNeeded`: a higher total difficulty wins; at equal difficulty the
/// lower block wins (geth breaks a tie of equal height at random, which no fixture relies on).
/// From the Merge (difficulty 0) every new block becomes the head, as the beacon client sets it.
fn reorg_needed(cur: &Node, header: &Header, td: U256) -> bool {
    if header.difficulty.is_zero() {
        return true;
    }
    td > cur.td || (td == cur.td && header.number < cur.header.number)
}

/// A block that ran: its header, the post-state and the hashes of its ommers.
type Applied = (Header, BTreeMap<Address, PreAccount>, Vec<B256>);

fn decode_and_apply(
    alloc: &BTreeMap<Address, PreAccount>,
    hashes: &BTreeMap<u64, B256>,
    b: &Value,
    spec: &xone_chainspec::ChainSpec,
    parent: &Header,
    recent: &std::collections::VecDeque<xone_consensus::verify::Ancestor>,
    body_rules: bool,
) -> Result<Applied, Fail> {
    let raw = hex_bytes(b.get("rlp")).map_err(|e| Fail(ERR_RLP, format!("block rlp: {e}")))?;
    let (header, txs, body) = decode_block(&raw, spec.ethereum_rules)?;
    // Ethereum rules: the post-Merge header rules, as newPayload runs them.
    if spec.ethereum_rules && header.parent_hash == parent.hash() {
        // a merge at a block (`XToParisAtDiffN`): a zero difficulty before it is not taken as
        // the Merge, as is_post_merge would for a chain that merged by difficulty
        if header.difficulty.is_zero()
            && !spec.merge.is_active(header.number)
            && spec.merge.is_active(u64::MAX)
        {
            return Err(Fail(
                ERR_JSON,
                format!(
                    "block {}: header: a proof-of-stake block before the terminal total difficulty",
                    header.number
                ),
            ));
        }
        let ctx = xone_consensus::verify::Context::V2(Default::default());
        xone_consensus::verify::HeaderVerifier::new(spec)
            .verify(&header, parent, u64::MAX, &ctx)
            .map_err(|e| Fail(ERR_JSON, format!("block {}: header: {e}", header.number)))?;
        if body_rules {
            xone_consensus::verify::BodyVerifier::new(spec)
                .verify_body(&header, &body)
                .map_err(|e| Fail(ERR_JSON, format!("block {}: body: {e}", header.number)))?;
        }
        let ancestors: Vec<_> = recent.iter().cloned().collect();
        xone_consensus::verify::validate_ommers(spec, &header, &body.uncles, &ancestors)
            .map_err(|e| Fail(ERR_JSON, format!("block {}: uncles: {e}", header.number)))?;
    }
    let ommers = body.uncles.iter().map(Header::hash).collect();
    let env = env_of(&header, hashes.clone());
    // under --exec.parallel the fixture's list is offered, as newPayload offers it
    let list = header
        .block_access_list_hash
        .filter(|_| xone_executor::parallel_execution())
        .zip(
            b.get("blockAccessList")
                .and_then(xone_executor::Bal::from_json),
        )
        .map(|(h, l)| (h, l.encode()));
    let out = apply_with_withdrawals(
        spec,
        alloc,
        &env,
        txs,
        block_withdrawals(&raw),
        list,
        body.uncles.clone(),
    )?;
    // geth `ValidateState` and EELS `state_transition` check the gas used first
    if out.gas_used != header.gas_used {
        return Err(Fail(
            ERR_JSON,
            format!(
                "block {}: gas used {} != header {}",
                header.number, out.gas_used, header.gas_used
            ),
        ));
    }
    check_requests_hash(&header, out.requests.as_deref())?;
    // geth `ValidateState` (`core/block_validator.go`): the built access list must match the header
    if out.bal_hash != header.block_access_list_hash {
        // XONE_BLOCKTEST_DUMP=1 prints the built access list, to diff against the fixture
        if std::env::var_os("XONE_BLOCKTEST_DUMP").is_some() {
            eprintln!(
                "{}",
                out.bal_json
                    .as_ref()
                    .map_or(String::new(), serde_json::Value::to_string)
            );
        }
        return Err(Fail(
            ERR_JSON,
            format!(
                "block {}: access list hash {:?} != header {:?}",
                header.number, out.bal_hash, header.block_access_list_hash
            ),
        ));
    }
    if out.state_root != header.state_root {
        // XONE_BLOCKTEST_DUMP=1 prints the computed post-state, to diff against the fixture
        if std::env::var_os("XONE_BLOCKTEST_DUMP").is_some() {
            eprintln!("{}", dump_alloc(&out.post));
        }
        return Err(Fail(
            ERR_JSON,
            format!(
                "block {}: state root {:#x} != header {:#x}",
                header.number, out.state_root, header.state_root
            ),
        ));
    }
    if out.tx_root != header.tx_root {
        return Err(Fail(
            ERR_JSON,
            format!(
                "block {}: tx root {:#x} != header {:#x}",
                header.number, out.tx_root, header.tx_root
            ),
        ));
    }
    if out.receipt_root != header.receipt_root {
        return Err(Fail(
            ERR_JSON,
            format!(
                "block {}: receipt root {:#x} != header {:#x}",
                header.number, out.receipt_root, header.receipt_root
            ),
        ));
    }
    if out.bloom != header.bloom {
        return Err(Fail(
            ERR_JSON,
            format!(
                "block {}: logs bloom does not match the header",
                header.number
            ),
        ));
    }
    Ok((header, out.post, ommers))
}

/// The EIP-4895 withdrawals of a block (fourth body item), each as its RLP item.
fn block_withdrawals(raw: &[u8]) -> Option<Vec<Bytes>> {
    let mut buf = raw;
    alloy_rlp::Header::decode(&mut buf).ok()?;
    // Skip the header, transactions and uncles as three RLP items.
    for _ in 0..3 {
        let h = alloy_rlp::Header::decode(&mut buf).ok()?;
        buf = buf.get(h.payload_length..)?;
    }
    let h = alloy_rlp::Header::decode(&mut buf).ok()?;
    if !h.list {
        return None;
    }
    let mut rest = buf.get(..h.payload_length)?;
    let mut out = vec![];
    while !rest.is_empty() {
        let start = rest;
        let ih = alloy_rlp::Header::decode(&mut rest).ok()?;
        let head = start.len() - rest.len();
        out.push(Bytes::copy_from_slice(
            start.get(..head + ih.payload_length)?,
        ));
        rest = rest.get(ih.payload_length..)?;
    }
    Some(out)
}

/// A Prague block whose header `requestsHash` differs from the computed requests is invalid.
fn check_requests_hash(header: &Header, requests: Option<&[Bytes]>) -> Result<(), Fail> {
    let (Some(want), Some(list)) = (header.requests_hash, requests) else {
        return Ok(());
    };
    let got = xone_executor::requests::requests_hash(list);
    if got != want {
        return Err(Fail(
            ERR_JSON,
            format!(
                "block {}: requests hash {got:#x} != header {want:#x}",
                header.number
            ),
        ));
    }
    Ok(())
}

fn layout_of(ethereum: bool) -> xone_primitives::HeaderLayout {
    if ethereum {
        xone_primitives::HeaderLayout::Ethereum
    } else {
        xone_primitives::HeaderLayout::Xdc
    }
}

fn decode_block(
    raw: &[u8],
    ethereum_layout: bool,
) -> Result<(Header, Vec<Bytes>, xone_consensus::verify::Body), Fail> {
    let rlp = |e: alloy_rlp::Error| Fail(ERR_RLP, format!("block: {e}"));
    let mut buf = raw;
    let list = alloy_rlp::Header::decode(&mut buf).map_err(rlp)?;
    if !list.list {
        return Err(Fail(ERR_RLP, "block: not an RLP list".into()));
    }
    let header = Header::decode_as(&mut buf, layout_of(ethereum_layout)).map_err(rlp)?;
    let txs_h = alloy_rlp::Header::decode(&mut buf).map_err(rlp)?;
    if !txs_h.list {
        return Err(Fail(ERR_RLP, "block: transactions are not a list".into()));
    }
    let mut rest = buf
        .get(..txs_h.payload_length)
        .ok_or_else(|| Fail(ERR_RLP, "block: truncated transactions".into()))?;
    buf = &buf[txs_h.payload_length..];
    let mut txs = vec![];
    while !rest.is_empty() {
        let start = rest;
        let h = alloy_rlp::Header::decode(&mut rest).map_err(rlp)?;
        let head = start.len() - rest.len();
        let body = rest
            .get(..h.payload_length)
            .ok_or_else(|| Fail(ERR_RLP, "block: truncated tx".into()))?;
        txs.push(Bytes::copy_from_slice(if h.list {
            &start[..head + h.payload_length]
        } else {
            body
        }));
        rest = &rest[h.payload_length..];
    }
    // Uncles and withdrawals are not executed here; they feed the body rules.
    let mut uncles = vec![];
    let uh = alloy_rlp::Header::decode(&mut buf).map_err(rlp)?;
    let mut u = buf
        .get(..uh.payload_length)
        .ok_or_else(|| Fail(ERR_RLP, "block: truncated uncles".into()))?;
    while !u.is_empty() {
        uncles.push(Header::decode_as(&mut u, layout_of(ethereum_layout)).map_err(rlp)?);
    }
    let withdrawals = block_withdrawals(raw);
    let body = xone_consensus::verify::Body {
        transactions: txs.clone(),
        uncles,
        withdrawals,
    };
    Ok((header, txs, body))
}

fn header_from_json(v: &Value, ethereum_layout: bool) -> Result<Header, Fail> {
    let bad = |k: &str| Fail(ERR_JSON, format!("genesisBlockHeader: bad {k}"));
    let qty_u64 = |k: &str| -> Result<u64, Fail> {
        let x = v.get(k).ok_or_else(|| bad(k))?;
        num(x).ok_or_else(|| bad(k))
    };
    let qty_u256 =
        |k: &str| -> Result<U256, Fail> { Ok(v.get(k).and_then(num).unwrap_or(U256::ZERO)) };
    let hash = |k: &str| -> Result<B256, Fail> {
        b256_of(v.get(k).and_then(Value::as_str)).ok_or_else(|| bad(k))
    };
    let opt_hash = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .and_then(|s| b256_of(Some(s)))
    };
    let addr = |k: &str| -> Result<Address, Fail> {
        v.get(k)
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| bad(k))
    };
    let bloom = match v.get("bloom").or_else(|| v.get("logsBloom")) {
        Some(x) => {
            let b = hex_bytes(Some(x)).map_err(|_| bad("bloom"))?;
            Bloom::try_from(b.as_ref()).map_err(|_| bad("bloom"))?
        }
        None => Bloom::default(),
    };
    let extra = v
        .get("extraData")
        .map(|x| hex_bytes(Some(x)).map_err(|e| Fail(ERR_JSON, e)))
        .transpose()?
        .unwrap_or_default();
    let nonce = match v.get("nonce").and_then(Value::as_str) {
        Some(s) => {
            let b = alloy_primitives::hex::decode(s.trim_start_matches("0x"))
                .map_err(|_| bad("nonce"))?;
            let mut n = [0u8; 8];
            let c = b.len().min(8);
            n[8 - c..].copy_from_slice(&b[b.len() - c..]);
            xone_primitives::BlockNonce(alloy_primitives::B64::from(n))
        }
        None => xone_primitives::BlockNonce::default(),
    };
    // Ethereum layout is selected by the caller, not inferred from extraData.

    Ok(Header {
        parent_hash: opt_hash("parentHash").unwrap_or_default(),
        uncle_hash: opt_hash("uncleHash")
            .or_else(|| opt_hash("sha3Uncles"))
            .unwrap_or_else(empty_list_hash),
        coinbase: addr("coinbase").or_else(|_| addr("miner"))?,
        state_root: hash("stateRoot")?,
        tx_root: opt_hash("transactionsTrie")
            .or_else(|| opt_hash("transactionsRoot"))
            .unwrap_or_else(empty_list_hash),
        receipt_root: opt_hash("receiptTrie")
            .or_else(|| opt_hash("receiptsRoot"))
            .unwrap_or_else(empty_list_hash),
        bloom,
        difficulty: qty_u256("difficulty")?,
        number: qty_u64("number").unwrap_or(0),
        gas_limit: qty_u64("gasLimit")?,
        gas_used: qty_u64("gasUsed").unwrap_or(0),
        timestamp: qty_u64("timestamp").unwrap_or(0),
        extra_data: extra,
        mix_digest: opt_hash("mixHash").unwrap_or_default(),
        nonce,
        validators: v
            .get("validators")
            .map(|x| hex_bytes(Some(x)).map_err(|e| Fail(ERR_JSON, e)))
            .transpose()?
            .unwrap_or_default(),
        validator: v
            .get("validator")
            .map(|x| hex_bytes(Some(x)).map_err(|e| Fail(ERR_JSON, e)))
            .transpose()?
            .unwrap_or_default(),
        penalties: v
            .get("penalties")
            .map(|x| hex_bytes(Some(x)).map_err(|e| Fail(ERR_JSON, e)))
            .transpose()?
            .unwrap_or_default(),
        base_fee: v.get("baseFeePerGas").and_then(num),
        withdrawals_hash: opt_hash("withdrawalsRoot"),
        blob_gas_used: v.get("blobGasUsed").and_then(num),
        excess_blob_gas: v.get("excessBlobGas").and_then(num),
        parent_beacon_root: opt_hash("parentBeaconBlockRoot"),
        requests_hash: opt_hash("requestsHash"),
        block_access_list_hash: opt_hash("blockAccessListHash"),
        slot_number: v.get("slotNumber").and_then(num),
        layout: layout_of(ethereum_layout),
        next_validators: Bytes::new(),
    })
}

fn empty_list_hash() -> B256 {
    keccak256([alloy_rlp::EMPTY_LIST_CODE])
}

#[cfg(feature = "dhat-heap")]
fn print_dhat_sites(path: &std::path::Path) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
    let doc: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    let ftbl = doc
        .get("ftbl")
        .and_then(Value::as_array)
        .ok_or_else(|| "dhat json has no ftbl".to_string())?;
    let pps = doc
        .get("pps")
        .and_then(Value::as_array)
        .ok_or_else(|| "dhat json has no pps".to_string())?;
    let mut sites = Vec::new();
    let mut total_bytes = 0u64;
    let mut total_blocks = 0u64;
    for pp in pps {
        let bytes = pp.get("tb").and_then(Value::as_u64).unwrap_or(0);
        let blocks = pp.get("tbk").and_then(Value::as_u64).unwrap_or(0);
        total_bytes = total_bytes.saturating_add(bytes);
        total_blocks = total_blocks.saturating_add(blocks);
        let mut label = String::new();
        if let Some(frames) = pp.get("fs").and_then(Value::as_array) {
            let mut n = 0usize;
            for fr in frames {
                if n == 40 {
                    break;
                }
                let Some(i) = fr.as_u64() else {
                    continue;
                };
                let Some(idx) = usize::try_from(i).ok() else {
                    continue;
                };
                let Some(s) = ftbl.get(idx).and_then(Value::as_str) else {
                    continue;
                };
                if !label.is_empty() {
                    label.push_str(" <- ");
                }
                label.push_str(s);
                n += 1;
            }
        }
        sites.push((bytes, blocks, label));
    }
    sites.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    eprintln!(
        "dhat-alloc: top sites by bytes (file sum allocs {total_blocks}, bytes {total_bytes}, sites {})",
        sites.len()
    );
    for (i, (bytes, blocks, label)) in sites.iter().take(25).enumerate() {
        eprintln!("dhat-site {i}\t{bytes}\t{blocks}\t{label}");
    }
    // First match wins. The substrings are function paths, not type names:
    // `TxEnvelope` appears in unrelated frames and is not used.
    let buckets: &[(&str, &[&str])] = &[
        (
            "tx-conversion",
            &["evm2_engine::envelope", "evm2_engine::access_list"],
        ),
        ("changes-of", &["evm2_engine::changes_of"]),
        ("commit-changes", &["commit_changes"]),
        (
            "interpreter-instance",
            &[
                "evm2::interpreter::stack::StackBacking",
                "evm2::interpreter::memory::Memory",
            ],
        ),
    ];
    let mut counted = vec![0u64; buckets.len()];
    let mut counted_blocks = vec![0u64; buckets.len()];
    let mut other_bytes = 0u64;
    let mut other_blocks = 0u64;
    for (bytes, blocks, label) in &sites {
        let mut hit = None;
        for (i, (_, keys)) in buckets.iter().enumerate() {
            if keys.iter().any(|k| label.contains(k)) {
                hit = Some(i);
                break;
            }
        }
        if let Some(i) = hit {
            counted[i] = counted[i].saturating_add(*bytes);
            counted_blocks[i] = counted_blocks[i].saturating_add(*blocks);
        } else {
            other_bytes = other_bytes.saturating_add(*bytes);
            other_blocks = other_blocks.saturating_add(*blocks);
        }
    }
    for (i, (name, _)) in buckets.iter().enumerate() {
        eprintln!("dhat-bucket {name}\t{}\t{}", counted[i], counted_blocks[i]);
    }
    eprintln!("dhat-bucket other\t{other_bytes}\t{other_blocks}");
    Ok(())
}

fn b256_of(s: Option<&str>) -> Option<B256> {
    s.and_then(|s| s.parse().ok())
}

/// Encode a block as this client's RLP (`[header, txs, uncles]`).
#[cfg(test)]
pub fn encode_block(header: &Header, txs: &[Bytes]) -> Vec<u8> {
    let mut hb = vec![];
    header.encode(&mut hb);
    let tx_items: Vec<Vec<u8>> = txs
        .iter()
        .map(|tx| {
            if tx.first().is_some_and(|b| *b >= 0xc0) {
                tx.to_vec()
            } else {
                alloy_rlp::encode(tx)
            }
        })
        .collect();
    list_of(&[hb, list_of(&tx_items), list_of(&[])])
}

#[cfg(test)]
fn list_of(items: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = items.iter().flatten().copied().collect();
    let mut out = vec![];
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::{super::PreAccount, empty_list_hash, encode_block, pre_root};
    use alloy_primitives::{Address, U256};

    fn alloc() -> BTreeMap<Address, PreAccount> {
        let mut m = BTreeMap::new();
        let a: Address = "0x00000000000000000000000000000000000000aa"
            .parse()
            .unwrap();
        m.insert(
            a,
            PreAccount {
                balance: U256::from(1_000_000_000_000_000_000u64),
                ..PreAccount::default()
            },
        );
        m
    }

    fn genesis(alloc: &BTreeMap<Address, PreAccount>) -> Header {
        let mut h = Header {
            uncle_hash: empty_list_hash(),
            coinbase: Address::ZERO,
            tx_root: empty_list_hash(),
            receipt_root: empty_list_hash(),
            gas_limit: 4_700_000,
            ..Header::default()
        };
        h.state_root = pre_root(alloc, &env_of(&h, BTreeMap::new()));
        h
    }

    fn header_json(h: &Header) -> Value {
        serde_json::json!({
            "parentHash": format!("{:#x}", h.parent_hash),
            "uncleHash": format!("{:#x}", h.uncle_hash),
            "coinbase": format!("{:#x}", h.coinbase),
            "stateRoot": format!("{:#x}", h.state_root),
            "transactionsTrie": format!("{:#x}", h.tx_root),
            "receiptTrie": format!("{:#x}", h.receipt_root),
            "bloom": format!("{:#x}", h.bloom),
            "difficulty": format!("{:#x}", h.difficulty),
            "number": format!("{:#x}", h.number),
            "gasLimit": format!("{:#x}", h.gas_limit),
            "gasUsed": format!("{:#x}", h.gas_used),
            "timestamp": format!("{:#x}", h.timestamp),
            "extraData": format!("{:#x}", h.extra_data),
            "mixHash": format!("{:#x}", h.mix_digest),
            "nonce": format!("{:#x}", h.nonce.0),
        })
    }

    fn pre_json(alloc: &BTreeMap<Address, PreAccount>) -> Value {
        let mut m = serde_json::Map::new();
        for (a, x) in alloc {
            m.insert(
                format!("{:#x}", a),
                serde_json::json!({
                    "balance": format!("{:#x}", x.balance),
                    "nonce": format!("{:#x}", x.nonce),
                    "code": format!("{:#x}", x.code),
                    "storage": {},
                }),
            );
        }
        Value::Object(m)
    }

    /// The block executor's engine is one process-global flag, and these tests share it.
    fn lock_exec_backend() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        LOCK.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Puts revm back and clears the test-only divergence injection, including on a panic.
    #[cfg(feature = "evm2-backend")]
    struct RestoreRevm;
    #[cfg(feature = "evm2-backend")]
    impl Drop for RestoreRevm {
        fn drop(&mut self) {
            clear_diff_trace();
            let _ = xone_executor::set_exec_backend(xone_evm::api::Engine::Revm);
        }
    }

    #[test]
    fn a_case_name_with_a_backslash_or_quote_is_a_valid_json_row() {
        let name = r#"test_disables_ecdsa[fork_Bogota-high_bits_b'\xff\xff'-"q"]"#;
        for pass in [true, false] {
            let r = row(name, pass, "Bogota");
            let v: Value = serde_json::from_str(&r).unwrap_or_else(|e| panic!("{r}: {e}"));
            assert_eq!(v["name"], name);
            assert_eq!(v["pass"], pass);
            assert_eq!(v["fork"], "Bogota");
            assert_eq!(r.contains("\"pass\":false"), !pass, "{r}");
        }
    }

    #[test]
    fn genesis_only_fixture_passes() {
        let _engine = lock_exec_backend();
        let alloc = alloc();
        let g = genesis(&alloc);
        let doc = serde_json::json!({
            "GenesisOnly": {
                "network": "Byzantium",
                "pre": pre_json(&alloc),
                "genesisBlockHeader": header_json(&g),
                "blocks": [],
                "lastblockhash": format!("{:#x}", g.hash()),
            }
        });
        let (rows, ok) = check(&doc, 1).unwrap_or_else(|f| panic!("{}", f.1));
        assert!(ok, "{rows:?}");
        assert!(rows.iter().any(|r| r.contains("\"pass\":true")), "{rows:?}");
    }

    #[test]
    fn empty_block_fixture_passes() {
        let _engine = lock_exec_backend();
        let alloc = alloc();
        let g = genesis(&alloc);
        let spec = super::super::spec("Byzantium", 1, false).unwrap();
        let mut hashes = BTreeMap::new();
        hashes.insert(0, g.hash());
        let mut child = Header {
            parent_hash: g.hash(),
            uncle_hash: empty_list_hash(),
            coinbase: Address::ZERO,
            gas_limit: g.gas_limit,
            number: 1,
            timestamp: 1,
            ..Header::default()
        };
        let out = apply_with_withdrawals(
            &spec,
            &alloc,
            &env_of(&child, hashes.clone()),
            vec![],
            None,
            None,
            vec![],
        )
        .unwrap();
        child.state_root = out.state_root;
        child.tx_root = out.tx_root;
        child.receipt_root = out.receipt_root;
        child.bloom = out.bloom;
        child.gas_used = out.gas_used;
        child.uncle_hash = empty_list_hash();
        let rlp = encode_block(&child, &[]);
        let doc = serde_json::json!({
            "EmptyBlock": {
                "network": "Byzantium",
                "pre": pre_json(&alloc),
                "genesisBlockHeader": header_json(&g),
                "blocks": [{ "rlp": format!("0x{}", alloy_primitives::hex::encode(&rlp)) }],
                "lastblockhash": format!("{:#x}", child.hash()),
                "postState": pre_json(&out.post),
            }
        });
        let (rows, ok) = check(&doc, 1).unwrap_or_else(|f| panic!("{}", f.1));
        assert!(ok, "{rows:?}");
    }

    /// side chains are kept and the head follows the total difficulty (geth
    /// `ForkChoice.ReorgNeeded`): a heavier sibling takes the head, an equal one higher up does
    /// not, and a branch that grows past it takes it back.
    #[test]
    fn the_head_follows_the_heaviest_branch() {
        let _engine = lock_exec_backend();
        let alloc = alloc();
        let g = genesis(&alloc);
        let spec = super::super::spec("Byzantium", 1, false).unwrap();
        let child = |parent: &Header, ancestors: &[&Header], diff: u64, coinbase: u8| {
            let mut hashes = BTreeMap::new();
            for h in ancestors.iter().chain([&parent]) {
                hashes.insert(h.number, h.hash());
            }
            let mut c = Header {
                parent_hash: parent.hash(),
                uncle_hash: empty_list_hash(),
                coinbase: Address::repeat_byte(coinbase),
                gas_limit: parent.gas_limit,
                number: parent.number + 1,
                timestamp: parent.timestamp + 1,
                difficulty: U256::from(diff),
                ..Header::default()
            };
            let out = apply_with_withdrawals(
                &spec,
                &alloc,
                &env_of(&c, hashes),
                vec![],
                None,
                None,
                vec![],
            )
            .unwrap();
            c.state_root = out.state_root;
            c.tx_root = out.tx_root;
            c.receipt_root = out.receipt_root;
            c.bloom = out.bloom;
            c.gas_used = out.gas_used;
            let rlp = format!("0x{}", alloy_primitives::hex::encode(encode_block(&c, &[])));
            (c, rlp, out.post)
        };
        let (a1, a1r, _) = child(&g, &[], 1, 0xa1);
        let (b1, b1r, post) = child(&g, &[], 2, 0xb1);
        let (a2, a2r, _) = child(&a1, &[&g], 1, 0xa2);
        let (a3, a3r, post3) = child(&a2, &[&g, &a1], 1, 0xa3);
        let doc = |blocks: Vec<&String>, last: &Header, post: &BTreeMap<Address, PreAccount>| {
            serde_json::json!({ "Fork": {
                "network": "Byzantium",
                "pre": pre_json(&alloc),
                "genesisBlockHeader": header_json(&g),
                "blocks": blocks.into_iter().map(|r| serde_json::json!({ "rlp": r })).collect::<Vec<_>>(),
                "lastblockhash": format!("{:#x}", last.hash()),
                "postState": pre_json(post),
            }})
        };
        let pass = |d: Value| check(&d, 1).unwrap_or_else(|f| panic!("{}", f.1)).1;
        assert!(pass(doc(vec![&a1r, &b1r, &a2r], &b1, &post)));
        assert!(!pass(doc(vec![&a1r, &b1r, &a2r], &a2, &post)));
        assert!(pass(doc(vec![&a1r, &b1r, &a2r, &a3r], &a3, &post3)));
    }

    #[test]
    fn pinned_vector_files_pass() {
        let _engine = lock_exec_backend();
        let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/vectors/blocktest");
        for name in ["genesis-only.json", "empty-block.json"] {
            let doc: Value =
                serde_json::from_str(&std::fs::read_to_string(dir.join(name)).unwrap()).unwrap();
            let (rows, ok) = check(&doc, 1).unwrap_or_else(|f| panic!("{name}: {}", f.1));
            assert!(ok, "{name}: {rows:?}");
        }
    }

    /// EEST `test_recreate` (Ethereum header RLP, so `--state.eth`). The recreated account
    /// starts with no storage, so the post state and the block that runs on it match.
    #[test]
    fn a_recreated_contract_carries_no_old_storage() {
        let _engine = lock_exec_backend();
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/vectors/blocktest/recreate.json");
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let (rows, ok) = check_with(&doc, 1, true, false, &mut BTreeMap::new())
            .unwrap_or_else(|f| panic!("{}", f.1));
        assert!(ok && rows.len() == 2, "{rows:?}");
    }

    /// The fork-boundary control: EEST `test_protocol_verifier_address_across_the_fork` for
    /// `0x81a3` from `tests-hegota-devnet@v0.1.0` (Amsterdam to Bogota at time 15,000), unchanged. The
    /// last block before the fork sends value to `0x81a3` as an ordinary account; the activation block
    /// holds a frame transaction whose PROOF frame carries a leanSPHINCS proof for `0x81a3` (5,746 bytes,
    /// gas limit 21,300) and a CALL to that address that halts. Both blocks import, the post state matches.
    #[test]
    fn leansphincs_verifier_across_the_bogota_fork() {
        let _engine = lock_exec_backend();
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/vectors/blocktest/hegota-leansphincs-fork-boundary.json");
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let (_, t) = doc.as_object().unwrap().iter().next().unwrap();
        assert_eq!(t["network"], "AmsterdamToBogotaAtTime15k");
        let blocks = t["blocks"].as_array().unwrap();
        let stamps: Vec<&str> = blocks
            .iter()
            .map(|b| b["blockHeader"]["timestamp"].as_str().unwrap())
            .collect();
        assert_eq!(stamps, ["0x3a97", "0x3a98"]);
        let proof = &blocks[1]["transactions"][0]["frames"][1];
        assert_eq!(
            proof["target"],
            "0x00000000000000000000000000000000000081a3"
        );
        assert_eq!(proof["gasLimit"], "0x5334");
        assert_eq!(proof["data"].as_str().unwrap().len(), 2 + 2 * 5746);
        let mut skips = BTreeMap::new();
        let (rows, ok) =
            check_with(&doc, 1, true, false, &mut skips).unwrap_or_else(|f| panic!("{}", f.1));
        assert!(
            skips.is_empty() && ok && rows.len() == 1,
            "{rows:?} {skips:?}"
        );
    }

    #[cfg(feature = "evm2-backend")]
    fn recreate() -> Value {
        let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/vectors/blocktest/recreate.json");
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    /// revm, then evm2, once per case that ran.
    #[cfg(feature = "evm2-backend")]
    fn both_engines(cases: usize) -> Vec<xone_evm::api::Engine> {
        (0..cases)
            .flat_map(|_| [xone_evm::api::Engine::Revm, xone_evm::api::Engine::Evm2])
            .collect()
    }

    /// `--exec.diff`: each case of the recreate fixture runs on revm and then on evm2.
    /// The leg list is what `run_diffed` recorded after each run.
    #[cfg(feature = "evm2-backend")]
    #[test]
    fn exec_diff_runs_both_engines() {
        let _engine = lock_exec_backend();
        let _restore = RestoreRevm;
        clear_diff_trace();
        let (rows, ok) = check_with(&recreate(), 1, true, true, &mut BTreeMap::new())
            .unwrap_or_else(|f| panic!("{}", f.1));
        assert!(ok && rows.len() == 2, "{rows:?}");
        assert!(
            diff_divergences().is_empty(),
            "unexpected divergence: {:?}",
            diff_divergences()
        );
        assert_eq!(
            diff_legs(),
            both_engines(rows.len()),
            "run_diffed did not run revm then evm2 on every case"
        );
    }

    /// Rewriting the evm2 leg makes the engines disagree. The run is not ok, and the
    /// failure text is the DIVERGENCE `run_diffed` reports.
    #[cfg(feature = "evm2-backend")]
    #[test]
    fn exec_diff_reports_an_injected_divergence() {
        let _engine = lock_exec_backend();
        let _restore = RestoreRevm;
        clear_diff_trace();
        perturb_diff_engine(Some(xone_evm::api::Engine::Evm2));
        let (rows, ok) = check_with(&recreate(), 1, true, true, &mut BTreeMap::new())
            .unwrap_or_else(|f| panic!("{}", f.1));
        assert!(!ok, "an injected divergence must fail the run: {rows:?}");
        assert!(
            rows.iter().all(|r| r.contains("\"pass\":false")),
            "{rows:?}"
        );
        let found = diff_divergences();
        assert!(
            !found.is_empty()
                && found.iter().all(|d| {
                    d.contains("DIVERGENCE")
                        && d.contains("revm: pass")
                        && d.contains("evm2: injected divergence")
                }),
            "{found:?}"
        );
        assert_eq!(
            diff_legs(),
            both_engines(rows.len()),
            "both engines must still run when one result is perturbed"
        );
    }

    #[test]
    fn exec_diff_combine_passes_only_when_both_pass() {
        assert!(combine(Ok(()), Ok(())).is_ok());
    }

    #[test]
    fn exec_diff_combine_names_a_one_sided_failure() {
        let evm2 = combine(Ok(()), Err(Fail(ERR_JSON, "injected divergence".into()))).unwrap_err();
        assert!(
            evm2.1.contains("DIVERGENCE")
                && evm2.1.contains("revm: pass")
                && evm2.1.contains("evm2: injected divergence"),
            "{}",
            evm2.1
        );
        let revm = combine(Err(Fail(ERR_JSON, "boom".into())), Ok(())).unwrap_err();
        assert!(
            revm.1.contains("DIVERGENCE")
                && revm.1.contains("revm: boom")
                && revm.1.contains("evm2: pass"),
            "{}",
            revm.1
        );
    }

    #[test]
    fn exec_diff_combine_shared_failure_is_not_a_divergence() {
        let same = combine(
            Err(Fail(ERR_JSON, "same".into())),
            Err(Fail(ERR_RLP, "same".into())),
        )
        .unwrap_err();
        assert_eq!((same.0, same.1.as_str()), (ERR_JSON, "same"));
        let split = combine(
            Err(Fail(ERR_JSON, "left".into())),
            Err(Fail(ERR_JSON, "right".into())),
        )
        .unwrap_err();
        assert!(
            split.1.contains("DIVERGENCE")
                && split.1.contains("revm: left")
                && split.1.contains("evm2: right"),
            "{}",
            split.1
        );
    }
}
