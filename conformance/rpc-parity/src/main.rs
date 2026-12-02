//! `rpc-parity`: replays every recorded geth-XDC request (`conformance/vectors/rpc/<network>/`) against
//! the `xone-rpc` handlers over a chain backed by the replay of the blocks the harness holds, and
//! diffs the answer with the recorded one. A row is one of
//!
//! * `equal`: the same JSON (hex case aside);
//! * `differ`: both answered, the JSON differs (the diff is in the report, with JSON pointers);
//! * `not-backed`: the data the answer needs does not exist here (state above the replayed tip, a
//!   network that was not replayed, the executor, the consensus engine for V2). Never skipped silently:
//!   the reason is in the report;
//! * `allowlisted`: the oracle's value is node-local (head, peers, pool, clock), with the reason.
//!
//! Usage: `rpc-parity [--network apothem|net2040|all] [--out DIR] [--tip N]`. Exit 1 on a `differ`.

mod backing;
mod diff;

use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};
use xone_rpc::{server::Limits, server::Rpc};

/// Methods whose answer is a function of the node, the clock or the live head, not of the chain
/// at a recorded block. Each is recorded once at the head and cannot be replayed (reason required).
const NODE_LOCAL: &[(&str, &str)] = &[
    ("eth_blockNumber", "the live head of the oracle node"),
    ("eth_gasPrice", "the oracle's gas price oracle at its head"),
    ("eth_syncing", "the oracle's sync state"),
    ("eth_feeHistory", "relative to the oracle's live head"),
    ("net_peerCount", "the oracle's peer set"),
    ("net_listening", "the oracle's listener"),
    (
        "web3_clientVersion",
        "the build stamp of the oracle (geth-XDC); xOne returns its own, one stamp function",
    ),
    ("admin_nodeInfo", "the oracle's identity"),
    ("admin_peers", "the oracle's peer set"),
    (
        "eth_getBalance",
        "only the `latest` call is live; block-keyed calls are compared",
    ),
    (
        "eth_getBlockByNumber",
        "only `latest` and the unknown-block probe are live; block-keyed calls are compared",
    ),
    (
        "eth_getBlockSignersByNumber",
        "only the unknown-block probe is live",
    ),
    ("XDPoS_getSnapshot", "only the unknown-block probe is live"),
    ("XDPoS_getSigners", "only the `latest` call is live"),
    (
        "eth_maxPriorityFeePerGas",
        "the oracle's tip oracle over its live head's last 20 blocks",
    ),
    (
        "eth_accounts",
        "the oracle's keystore; xOne holds no user keys and answers [] (ASD-STE100 rule 3)",
    ),
    (
        "rpc_modules",
        "the oracle's --http.api list; xOne lists the namespaces its listener serves",
    ),
    (
        "eth_getHeaderByNumber",
        "only `latest` is live; block-keyed calls are compared",
    ),
];

struct Row {
    method: String,
    block: Option<u64>,
    status: &'static str,
    note: String,
    diffs: Vec<String>,
}

fn vectors_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/rpc")
}

fn classify(
    rpc: &Rpc,
    line: &Value,
    backing: &backing::Backing,
) -> (&'static str, String, Vec<String>) {
    let req = &line["request"];
    let method = req["method"].as_str().unwrap_or("");
    let want = &line["response"];
    if want.get("omitted").is_some() {
        return (
            "not-backed",
            "the oracle's response was over 1 MiB and is not recorded".into(),
            vec![],
        );
    }
    let class = line["class"].as_str().unwrap_or("");
    // These answer the same on every chain: the registry and a geth decoding quirk.
    let chain_free = [
        "nosuch_method",
        "xdpos_getSigners",
        "eth_getMasternodes",
        "eth_pendingTransactions",
    ]
    .contains(&method);
    if let Some(why) = backing.network_unbacked().filter(|_| !chain_free) {
        return ("not-backed", why, vec![]);
    }
    if let Some(why) = backing
        .unbacked(line)
        .filter(|_| !chain_free && class == "live")
    {
        return ("not-backed", why, vec![]);
    }
    if class == "live" {
        // The oracle node does not serve the method at all: nothing to compare.
        let live_comparable = [
            "eth_chainId",
            "net_version",
            "XDPoS_networkInformation",
            "XDPoS_getLatestPoolStatus",
            "eth_config",
            "nosuch_method",
            "xdpos_getSigners",
            "eth_pendingTransactions",
        ];
        // eth_protocolVersion is not compared any more: the pinned geth-XDC answers -32601, and
        // xone serves it as Nethermind, Reth, Erigon and Besu do on net2040
        if !live_comparable.contains(&method) {
            if want["error"]["code"] == -32601 && !method.is_empty() {
                return ("not-backed", format!("the oracle node answers -32601 for {method} (namespace not enabled on the archive)"), vec![]);
            }
            let why = NODE_LOCAL
                .iter()
                .find(|(m, _)| *m == method)
                .map_or("node-local", |(_, r)| *r);
            return ("allowlisted", why.to_owned(), vec![]);
        }
    } else if want["error"]["code"] == -32601 && method != "xdpos_getSigners" {
        return ("not-backed", format!("the oracle node answers -32601 for {method} (namespace not enabled on the archive)"), vec![]);
    }
    if class != "live" && !chain_free {
        if let Some(why) = backing.unbacked(line) {
            return ("not-backed", why, vec![]);
        }
    }
    let got: Value = match rpc
        .handle_bytes(req.to_string().as_bytes())
        .and_then(|b| serde_json::from_slice(&b).ok())
    {
        Some(v) => v,
        None => {
            return (
                "differ",
                "no response".into(),
                vec!["/: no response".into()],
            )
        }
    };
    if let Some(m) = got["error"]["message"]
        .as_str()
        .filter(|m| m.starts_with("not backed"))
    {
        return ("not-backed", m.to_owned(), vec![]);
    }
    let mut d = vec![];
    // The `id` is the request's, `jsonrpc` constant: the body of the answer is what is compared.
    for k in ["result", "error"] {
        diff::diff(&want[k], &got[k], &format!("/{k}"), &mut d);
    }
    if d.is_empty() {
        ("equal", String::new(), d)
    } else if method == "XDPoS_getBlockInfoByEpochNum"
        && d.iter()
            .all(|x| x == "/result/consensusVersion: extra, geth has none")
    {
        // XDPoSChain v3 added `EpochConsensusVersion` to `EpochNumInfo`; the recording
        // predates it. Every other field is still compared.
        (
            "allowlisted",
            "recorded before XDPoSChain v3 added consensusVersion to EpochNumInfo".into(),
            d,
        )
    } else if method == "XDPoS_getBlockInfoByEpochNum" && want["result"]["hash"] == ZERO_HASH {
        v1_epoch_row(rpc, line, &got, backing.tip, d)
    } else if method == "eth_getCandidateStatus" {
        // The archives that recorded these answers read the second argument as a block number (the
        // reported epoch is number / 900). geth xdc.23 and the public Apothem node (v3.0.0) read it as an
        // epoch and echo it (F-2026-20640; pinned by `audit_f20640_*` in xone-rpc). The
        // recording is of the old reading and cannot be redone from a public node, which holds no state
        // at the recorded heads.
        (
            "allowlisted",
            "recorded by a build that read the epoch argument as a block number; xOne reads it as an epoch as geth xdc.23 does".into(),
            d,
        )
    } else {
        ("differ", String::new(), d)
    }
}

const ZERO_HASH: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// Apothem's V1 epoch length.
const V1_EPOCH: u64 = 900;

/// The `XDPoS_getBlockInfoByEpochNum` rows of a V1 epoch recorded from the conformance pin,
/// as (recorded block, epoch). The pin answers a V1 epoch from `api_extended.go:273-280`: zero
/// `hash`, `firstBlock = round = epoch * Epoch`, `lastBlock = firstBlock + Epoch - 1`. xOne answers
/// as XDPoSChain v3 and the public Apothem RPC do (`CalculateBlockInfoByV1EpochNum`,
/// `consensus/XDPoS/api.go:812-835`): `epoch * Epoch + 1 ..= epoch * Epoch + Epoch`, the hash of
/// the first block, no `round`, `consensusVersion` `"v1"`. Only these rows are allowlisted, and
/// only when both sides are exactly those two objects; any other difference is a `differ`.
const V1_EPOCH_ROWS: &[(u64, u64)] = &[
    (0, 0),
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 0),
    (16, 0),
    (17, 0),
    (76, 0),
    (122, 0),
    (899, 0),
    (900, 1),
    (901, 1),
    (917, 1),
    (1756, 1),
    (1772, 1),
    (1787, 1),
    (1799, 1),
];

/// A pin-recorded V1 row of `XDPoS_getBlockInfoByEpochNum` (zero `hash`): allowlisted when it
/// is one of [`V1_EPOCH_ROWS`] and the answers are exactly the pin and XDPoSChain v3 objects;
/// `not-backed` when the epoch starts above the replayed tip (XDPoSChain v3 then answers
/// `epoch not reached`, the pin answered without the block); else `differ`.
fn v1_epoch_row(
    rpc: &Rpc,
    line: &Value,
    got: &Value,
    tip: u64,
    d: Vec<String>,
) -> (&'static str, String, Vec<String>) {
    let epoch = line["request"]["params"][0].as_u64();
    let block = line["block"].as_u64();
    let (Some(e), Some(b)) = (epoch, block) else {
        return ("differ", "V1 epoch row without an epoch or block".into(), d);
    };
    let first = e * V1_EPOCH;
    let pin = json!({"firstBlock": first, "hash": ZERO_HASH, "lastBlock": first + V1_EPOCH - 1, "round": first});
    if line["response"]["result"] != pin {
        return ("differ", "not the pin's V1 object".into(), d);
    }
    if first + 1 > tip {
        let reached = got["error"]["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("epoch not reached"));
        return if reached && got["result"].is_null() {
            (
                "not-backed",
                format!("epoch {e} starts at block {}, above the replayed tip {tip}: xOne answers epoch not reached, the pin answered without the block", first + 1),
                vec![],
            )
        } else {
            ("differ", String::new(), d)
        };
    }
    if !V1_EPOCH_ROWS.contains(&(b, e)) {
        return (
            "differ",
            format!("V1 row ({b}, epoch {e}) is not in V1_EPOCH_ROWS"),
            d,
        );
    }
    let hash = rpc
        .handle_bytes(
            json!({"jsonrpc": "2.0", "id": 1, "method": "eth_getBlockByNumber", "params": [format!("{:#x}", first + 1), false]})
                .to_string()
                .as_bytes(),
        )
        .and_then(|r| serde_json::from_slice::<Value>(&r).ok())
        .map(|r| r["result"]["hash"].clone());
    let v3 = json!({"firstBlock": first + 1, "hash": hash, "lastBlock": first + V1_EPOCH, "consensusVersion": "v1"});
    if got["error"].is_null() && got["result"] == v3 && v3["hash"].is_string() {
        (
            "allowlisted",
            "V1 epoch recorded from the conformance pin (zero hash, firstBlock = round = epoch*900); xOne answers as XDPoSChain v3 (CalculateBlockInfoByV1EpochNum)".into(),
            d,
        )
    } else {
        ("differ", "not the XDPoSChain v3 V1 object".into(), d)
    }
}

/// The backing of a `prestate.py` line: its header over the state its call read.
fn prestate(net: &str, v: &Value) -> Result<backing::Backing, String> {
    let network = match net {
        "apothem" => xone_chainspec::Network::Apothem,
        "net2040" => xone_chainspec::Network::Net2040,
        other => return Err(format!("no chain spec for {other}")),
    };
    let raw: alloy_primitives::Bytes = v["header"]
        .as_str()
        .ok_or("no header")?
        .parse()
        .map_err(|e| format!("header: {e}"))?;
    let n = v["block"].as_u64().ok_or("no block")?;
    backing::Backing::prestate(network, n, &raw, &v["prestate"])
}

fn run_network(net: &str, out: &Path, tip: u64) -> Result<(usize, usize), String> {
    let dir = vectors_dir().join(net);
    if !dir.is_dir() {
        return Err(format!(
            "no vectors for {net}: run conformance/vectors/rpc/build/build.py {net}"
        ));
    }
    let backing = backing::Backing::load(net, tip)?;
    let rpc = Rpc::new(backing.backend(), Limits::default());
    let mut files: Vec<_> = fs::read_dir(&dir)
        .map_err(|e| e.to_string())?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    files.sort();
    let mut rows = vec![];
    for f in files
        .iter()
        .filter(|f| f.extension().is_some_and(|e| e == "jsonl"))
    {
        for l in fs::read_to_string(f).map_err(|e| e.to_string())?.lines() {
            let v: Value = serde_json::from_str(l).map_err(|e| format!("{}: {e}", f.display()))?;
            // a call recorded with the state it read (prestate.py) replays on that state alone
            let (status, note, diffs) = if v.get("prestate").is_some() {
                match prestate(net, &v) {
                    Ok(b) => classify(&Rpc::new(b.backend(), Limits::default()), &v, &b),
                    Err(e) => ("differ", e, vec![]),
                }
            } else {
                classify(&rpc, &v, &backing)
            };
            rows.push(Row {
                method: v["request"]["method"].as_str().unwrap_or("").to_owned(),
                block: v["block"].as_u64(),
                status,
                note,
                diffs,
            });
        }
    }
    let mut table: BTreeMap<&str, ([usize; 4], BTreeSet<u64>)> = BTreeMap::new();
    for r in &rows {
        let e = table.entry(r.method.as_str()).or_default();
        e.0[["equal", "differ", "not-backed", "allowlisted"]
            .iter()
            .position(|s| *s == r.status)
            .unwrap_or(1)] += 1;
        if let (Some(b), "equal" | "differ") = (r.block, r.status) {
            e.1.insert(b);
        }
    }
    println!(
        "\n== {net} (replayed tip {})\n{:<42} {:>6} {:>6} {:>6} {:>10} {:>11}",
        backing.tip, "method", "blocks", "equal", "differ", "not-backed", "allowlisted"
    );
    let mut tot = [0usize; 4];
    for (m, (c, bl)) in &table {
        println!(
            "{m:<42} {:>6} {:>6} {:>6} {:>10} {:>11}",
            bl.len(),
            c[0],
            c[1],
            c[2],
            c[3]
        );
        for i in 0..4 {
            tot[i] += c[i];
        }
    }
    println!(
        "{:<42} {:>6} {:>6} {:>6} {:>10} {:>11}",
        "TOTAL", "", tot[0], tot[1], tot[2], tot[3]
    );
    let report = json!({
        "tool": "xone-rpc-parity",
        "network": net,
        "oracle_pin": fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../PIN")).unwrap_or_default().trim(),
        "replayed_tip": backing.tip,
        "summary": {"equal": tot[0], "differ": tot[1], "not_backed": tot[2], "allowlisted": tot[3]},
        "methods": table.iter().map(|(m, (c, bl))| json!({"method": m, "blocks_compared": bl.len(), "equal": c[0], "differ": c[1], "not_backed": c[2], "allowlisted": c[3]})).collect::<Vec<_>>(),
        "rows": rows.iter().map(|r| json!({"method": r.method, "block": r.block, "status": r.status, "note": r.note, "diffs": r.diffs})).collect::<Vec<_>>(),
    });
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    fs::write(
        out.join(format!("{net}.json")),
        serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    for r in rows.iter().filter(|r| r.status == "differ").take(12) {
        println!(
            "DIFFER {} @{:?}: {}",
            r.method,
            r.block,
            r.diffs
                .iter()
                .take(2)
                .cloned()
                .collect::<Vec<_>>()
                .join(" | ")
        );
    }
    Ok((tot[1], tot[0]))
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut net, mut out, mut tip) = (
        "all".to_owned(),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("report"),
        1800u64,
    );
    while let Some(a) = args.next() {
        match a.as_str() {
            "--network" => net = args.next().unwrap_or_default(),
            "--out" => out = args.next().map(PathBuf::from).unwrap_or(out),
            "--tip" => tip = args.next().and_then(|t| t.parse().ok()).unwrap_or(tip),
            _ => {
                eprintln!(
                    "usage: rpc-parity [--network apothem|net2040|all] [--out DIR] [--tip N]"
                );
                std::process::exit(2);
            }
        }
    }
    let nets: Vec<&str> = if net == "all" {
        vec!["apothem", "net2040"]
    } else {
        vec![net.as_str()]
    };
    let mut differ = 0;
    for n in nets {
        match run_network(n, &out, tip) {
            Ok((d, _)) => differ += d,
            Err(e) => {
                eprintln!("{n}: {e}");
                std::process::exit(2);
            }
        }
    }
    std::process::exit(i32::from(differ > 0));
}
