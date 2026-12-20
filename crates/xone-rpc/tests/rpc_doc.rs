// The pages describe the default build; `pq-devnet` adds the devnet-only `eth_getPqRoleKey`,
// `eth_getPqAccount` and `eth_getPqPrecompiles`.
#![cfg(not(feature = "pq-devnet"))]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `docs/rpc/methods.md` is generated from the registries of `policy::registry`, so it
//! covers every served method and fails when one is added or removed
//! (`UPDATE_DOCS=1 cargo test -p xone-rpc --test rpc_doc` rewrites it). The same registries
//! give `docs/rpc/openrpc.json`, an OpenRPC document of the served method contract.

use xone_rpc::{
    policy,
    server::{Cost, Limits},
};

/// The `--http.api` / `--ws.api` names, in the order of the document.
const NAMESPACES: &[(&str, &str)] = &[
    (
        "eth",
        "Ethereum methods, the XDC extensions served under `eth_`, and the state-heal status",
    ),
    (
        "xdc",
        "the `xdc_` prefix geth-XDC serves for the eth block-chain methods",
    ),
    ("net", "network identity and peer count"),
    ("web3", "client version"),
    ("txpool", "the transaction pool"),
    (
        "admin",
        "node and peer administration (never enabled by default)",
    ),
    (
        "perm",
        "node and account allowlist permissioning (IPC by default, never on public HTTP unless listed)",
    ),
    ("debug", "raw data and tracers (never enabled by default)"),
    ("xdpos", "XDPoS consensus state (`XDPoS_` methods)"),
    ("ots", "Otterscan methods (never enabled by default)"),
    (
        "overlay",
        "Erigon and Nethermind `overlay_*`: past blocks re-run with replaced contract code, never stored (never enabled by default)",
    ),
    (
        "erigon",
        "Erigon extension methods explorers call: headers, blocks by timestamp, logs, receipts, balance changes, forks, node info (never enabled by default)",
    ),
    (
        "proof",
        "Nethermind `proof_*`: transactions, receipts, calls and account proofs with their Merkle-Patricia proofs",
    ),
    (
        "flashbots",
        "Reth relay block validation `flashbots_validateBuilderSubmissionV*`: a builder's block executed on its parent state, never stored (never enabled by default)",
    ),
    (
        "health",
        "Nethermind `health_nodeStatus`: the `/readyz` verdict and its causes",
    ),
    (
        "miner",
        "block production knobs: start, stop, minimum tip, gas limit target (never enabled by default)",
    ),
    (
        "personal",
        "`personal_listAccounts` only (`[]`: no RPC accounts; never enabled by default)",
    ),
    (
        "trace",
        "Parity-style flat call traces (never enabled by default)",
    ),
];

fn class(c: Cost, l: &Limits) -> String {
    let i = match c {
        Cost::C0 => 0,
        Cost::C1 => 1,
        Cost::C2 => 2,
        Cost::C3 => 3,
    };
    format!("{c:?} ({} units, {} s)", c.units(), l.deadline[i].as_secs())
}

fn render() -> String {
    let l = Limits::default();
    let mut s = String::from(
        "# JSON-RPC methods\n\n\
Generated from the method registries (`crates/xone-rpc/src/policy.rs`) by \
`crates/xone-rpc/tests/rpc_doc.rs`; do not edit by hand \
(`UPDATE_DOCS=1 cargo test -p xone-rpc --test rpc_doc` rewrites it). Scope and parity notes: \
`spec/rpc/scope-adr-008.md`.\n\n\
A listener serves only the namespaces of its `--http.api`, `--ws.api` (or IPC) list. `eth_subscribe` and `eth_unsubscribe` (`newHeads`, `logs`, \
`newPendingTransactions`, `syncing`, `transactionReceipts`, `newPersistedHeads`, `newFinalizedHeads`, `txLifecycle`, `xdposEvents`, `executionWitnesses`) are served on WebSocket and IPC only. \
With the `admin` namespace, so are `admin_peerEvents` and Nethermind's `admin_subscribe(name, args?)` / `admin_unsubscribe(id)` \
(the same kinds, plus `peerEvents`; `args` may be a JSON string, as Nethermind sends it). \
With the `debug` namespace, geth's `debug_subscribe(\"traceChain\", start, end, config?)` / `debug_unsubscribe(id)` (and `debug_subscribe(\"executionWitnesses\")`, the same stream as `eth_subscribe`) \
stream one `debug_subscription` notification `{block, traces}` per block, each admitted as a one-block `debug_traceChain`.\n\n\
Class is the ADR-007 cost class: the token-bucket units the call takes and its deadline.\n\n\
Errors every method can return:\n\n\
| Code | Meaning |\n|---|---|\n\
| -32700 | parse error |\n\
| -32600 | invalid request (envelope, batch or body too large) |\n\
| -32601 | method not found, or its namespace is not enabled on this listener |\n\
| -32602 | invalid params |\n\
| -32603 | internal error |\n\
| -32005 | limit exceeded (rate bucket, class concurrency, node busy); `data` is the retry delay |\n\
| -32000 | server error, including the typed unsupported-history error for data outside the retained window |\n",
    );
    for (ns, what) in NAMESPACES {
        let reg = policy::registry(&[(*ns).to_owned()]).unwrap();
        let names = reg.names();
        s += &format!("\n## `{ns}`: {what}\n\n| Method | Class |\n|---|---|\n");
        for n in names {
            let (c, _) = reg.get(n).unwrap();
            s += &format!("| `{n}` | {} |\n", class(*c, &l));
        }
    }
    s
}

#[test]
#[allow(clippy::disallowed_methods)] // test-only doc bless switch, never in a shipped path
fn rpc_reference_is_current() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/rpc/methods.md");
    let want = render();
    if std::env::var_os("UPDATE_DOCS").is_some() {
        std::fs::write(path, &want).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap_or_else(|_| String::new()),
        want,
        "run UPDATE_DOCS=1 cargo test -p xone-rpc --test rpc_doc"
    );
}

#[test]
fn every_registered_method_is_in_a_documented_namespace() {
    let all: Vec<String> = NAMESPACES.iter().map(|(n, _)| (*n).to_owned()).collect();
    let full = policy::registry(&all).unwrap();
    let doc = render();
    for n in full.names() {
        assert!(doc.contains(&format!("`{n}`")), "{n} is not documented");
    }
}

/// One OpenRPC method object: the name, the namespace, the cost class and the positional
/// parameters the arity table declares (`arg0`, `arg1`, ...; required up to the minimum). A method
/// the arity table does not list has no declared parameters (`x-xone-params: unchecked`).
fn openrpc_method(name: &str, ns: &str, c: Cost) -> serde_json::Value {
    use serde_json::json;
    let (params, unchecked) = match xone_rpc::arity::arity(name) {
        Some((min, max)) => (
            (0..max)
                .map(|i| json!({"name": format!("arg{i}"), "required": i < min, "schema": {}}))
                .collect::<Vec<_>>(),
            false,
        ),
        None => (vec![], true),
    };
    let mut m = json!({
        "name": name,
        "summary": format!("{ns} namespace, class {c:?}"),
        "params": params,
        "result": {"name": "result", "schema": {}},
        "x-xone-namespace": ns,
        "x-xone-class": format!("{c:?}"),
    });
    if unchecked {
        m["x-xone-params"] = json!("unchecked");
    }
    m
}

/// `docs/rpc/openrpc.json`: OpenRPC 1.2.6 over the registries, one method per line so a diff reads.
fn render_openrpc() -> String {
    use serde_json::json;
    let mut methods = vec![];
    let mut seen = std::collections::HashSet::new();
    for (ns, _) in NAMESPACES {
        let reg = policy::registry(&[(*ns).to_owned()]).unwrap();
        for n in reg.names() {
            // `rpc_modules` is in every namespace's registry: listed once, under `rpc`; a method
            // two namespaces serve (`miner_start` with `admin` and `miner`) once, under the first
            if n == "rpc_modules" || n == "rpc.discover" || !seen.insert(n) {
                continue;
            }
            let (c, _) = reg.get(n).unwrap();
            methods.push(openrpc_method(n, ns, *c));
        }
    }
    methods.push(openrpc_method(
        "rpc_modules",
        "rpc",
        policy::registry(&["eth".to_owned()])
            .unwrap()
            .get("rpc_modules")
            .map(|(c, _)| *c)
            .unwrap(),
    ));
    methods.push(openrpc_method("rpc.discover", "rpc", Cost::C0));
    let errors = json!([
        {"code": -32700, "message": "parse error"},
        {"code": -32600, "message": "invalid request"},
        {"code": -32601, "message": "method not found, or its namespace is not enabled on this listener"},
        {"code": -32602, "message": "invalid params"},
        {"code": -32603, "message": "internal error"},
        {"code": -32005, "message": "limit exceeded"},
        {"code": -32000, "message": "server error, including the typed unsupported-history error"},
    ]);
    let mut s = String::from("{\n\"openrpc\": \"1.2.6\",\n");
    s += &format!(
        "\"info\": {},\n",
        json!({"title": "xOneRS JSON-RPC", "version": "1", "description": "Generated from the method registries by crates/xone-rpc/tests/rpc_doc.rs; parameter and result schemas are not declared yet."})
    );
    s += &format!("\"x-xone-errors\": {errors},\n\"methods\": [\n");
    let lines: Vec<String> = methods.iter().map(|m| m.to_string()).collect();
    s += &lines.join(",\n");
    s += "\n]\n}\n";
    s
}

#[test]
#[allow(clippy::disallowed_methods)] // test-only doc bless switch, never in a shipped path
fn openrpc_document_is_current() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/rpc/openrpc.json");
    let want = render_openrpc();
    if std::env::var_os("UPDATE_DOCS").is_some() {
        std::fs::write(path, &want).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap_or_else(|_| String::new()),
        want,
        "run UPDATE_DOCS=1 cargo test -p xone-rpc --test rpc_doc"
    );
}

#[test]
fn openrpc_lists_exactly_the_registered_methods_with_their_arity() {
    let all: Vec<String> = NAMESPACES.iter().map(|(n, _)| (*n).to_owned()).collect();
    let full = policy::registry(&all).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&render_openrpc()).unwrap();
    assert_eq!(doc["openrpc"], "1.2.6");
    let methods = doc["methods"].as_array().unwrap();
    let mut names: Vec<&str> = methods
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    let before = names.len();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), before, "a method is listed twice");
    assert_eq!(names, full.names(), "the document and the registry differ");
    for m in methods {
        let name = m["name"].as_str().unwrap();
        let params = m["params"].as_array().unwrap();
        match xone_rpc::arity::arity(name) {
            Some((min, max)) => {
                assert_eq!(params.len(), max, "{name}");
                assert_eq!(
                    params.iter().filter(|p| p["required"] == true).count(),
                    min,
                    "{name}"
                );
            }
            None => assert_eq!(m["x-xone-params"], "unchecked", "{name}"),
        }
    }
}

fn root() -> std::path::PathBuf {
    std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/rpc")
}

fn curl_example(name: &str) -> String {
    let params = match xone_rpc::arity::arity(name) {
        Some((_min, 0)) => "[]".to_owned(),
        Some((min, _max)) => {
            let args: Vec<String> = (0..min).map(|i| format!("\"<arg{i}>\"")).collect();
            format!("[{}]", args.join(", "))
        }
        None => "[]".to_owned(),
    };
    format!(
        "curl -sS -X POST \"$XONE_RPC\" -H 'content-type: application/json' \\\n  --data '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"{name}\",\"params\":{params}}}'\n"
    )
}

fn render_namespace(ns: &str, what: &str) -> String {
    let l = Limits::default();
    let reg = policy::registry(&[ns.to_owned()]).unwrap();
    let mut s = format!(
        "# `{ns}` JSON-RPC\n\n{what}. Generated by `crates/xone-rpc/tests/rpc_doc.rs`; do not edit by hand \
(`UPDATE_DOCS=1 cargo test -p xone-rpc --test rpc_doc`). See also [methods.md](methods.md) and [openrpc.json](openrpc.json).\n\n\
The curl examples are request templates. Replace `$XONE_RPC` with the node's endpoint. Recorded net2040 answers belong in a later pass of the JSON-RPC reference issue.\n\n\
Common errors: -32700 parse; -32600 invalid request; -32601 method not found or namespace disabled; -32602 invalid params; -32603 internal; -32005 limit exceeded; -32000 server error, including unsupported history.\n"
    );
    for n in reg.names() {
        if n == "rpc_modules" || n == "rpc.discover" {
            continue;
        }
        let (c, _) = reg.get(n).unwrap();
        s += &format!("\n## `{n}`\n\n- Class: {}\n", class(*c, &l));
        match xone_rpc::arity::arity(n) {
            Some((_min, 0)) => {
                s += "- Parameters: none\n";
            }
            Some((min, max)) => {
                s += &format!("- Parameters: {min} required, at most {max} (positional)\n");
                for i in 0..max {
                    let req = if i < min { "required" } else { "optional" };
                    s += &format!("  - `arg{i}` ({req})\n");
                }
            }
            None => s += "- Parameters: not arity-checked (see the method handler)\n",
        }
        if n.starts_with("debug_executionWitness") {
            s += "- Result: `{state, codes, keys, headers}` as geth and reth serve it. On an XDC chain the answer also has an `xdpos` object: `masternodes` and `standbys` (block number to address list or null), `burns` (block number to hex amount or null), `wide` (address to big-endian hex balance above 2^256), `headers` (block hash to `{number, parentHash, miner, epochSwitch}`) and the sign transactions of the reward window as `signs` (block hash to `[{sender, signed, ok}]`). Under Ethereum rules the object is absent and the answer is unchanged. `xone_executor::stateless` reads it.\n";
        } else if n == "debug_getStatelessInput" {
            s += "- Result: hex of the EIP-8025 `StatelessInput` as schema-prefixed SSZ (schema id `0x1501`, Amsterdam revision 1; spec section \"SSZ encoding\" of EIP-8025). Ethereum rules and Amsterdam blocks only; the witness is the one `debug_executionWitness` serves. The `executionWitnesses` stream is not served yet.\n";
        } else if n == "flashbots_validateBuilderSubmissionV6" {
            s += "- Result: `null` when the block is valid and pays the proposer, as V5. V6 is the Gloas (EIP-7732) submission: the payload also carries `block_access_list` (EIP-7928; its keccak is the header commitment) and `slot_number` (EIP-7843), and `execution_requests` may carry the EIP-8282 `builder_deposits` (type 0x03) and `builder_exits` (type 0x04). Names as in ethereum/consensus-specs `4285d8aeeb2da9b19fa0eb2c80240671601be2ba`, `specs/gloas/beacon-chain.md`: lines 1002-1032 (`ExecutionPayload`), 466-475 (`BlockAccessList`), 1034-1048 (`ExecutionRequests`), 752-768 (`BuilderDepositRequest`, `BuilderExitRequest`), 2159-2178 (`get_execution_requests_list`).\n";
        } else if n == "admin_quit" {
            s += "- Result: `\"stopping\"`; once that reply (the whole batch reply in a batch) has been written and flushed, the node runs the clean stop of SIGTERM (every service in order, database flushed, unclean-stop record removed, exit 0). Served over IPC or to a JWT-authenticated HTTP/WS caller only (else `-32601`). `arg0` is an optional `force` bool: without it a validator inside its signing window (`xone_restartWindow` `idleSeconds` under 30) is refused with `-32000`. A repeated call answers the same. See [restart.md](../ops/restart.md).\n";
        } else {
            s += "- Result: JSON-RPC result for this method (shape is method-specific)\n";
        }
        s += "- Errors: the common set above; `-32000` when the block or state is outside the retained window\n\nExample:\n\n```sh\n";
        s += &curl_example(n);
        s += "```\n";
    }
    // cryo extractor note and OpenEthereum stateDiff shape. Kept in the
    // generator so UPDATE_DOCS=1 does not drop the appendix from trace.md.
    if ns == "trace" {
        s += TRACE_EXTRACTOR_NOTE;
    }
    if ns == "eth" {
        s += PENDING_BLOCK_NOTE;
    }
    s
}

const PENDING_BLOCK_NOTE: &str = r#"
## The `pending` tag (`--rpc.pending-block`)

`--rpc.pending-block` (config `[limits] rpc_pending_block`) sets what a `pending` block tag
answers. The default is `full`.

| Request with `pending` | `full` (default) | `empty` | `none` |
|---|---|---|---|
| `eth_getBlockByNumber` and the other block reads | the head's next block with the executable pool transactions, run; `hash`, `nonce` and `miner` are `null` | the head's next header (number, time, base fee) with no transactions, nothing run: the head's state root, the empty transaction and receipt roots and uncle hash, gas used 0; `hash`, `nonce` and `miner` are `null` | `null` |
| `eth_getBalance`, `eth_getCode`, `eth_getStorageAt` | the head state after the pending block's transactions | the head state | the head state (as `latest`) |
| `eth_getTransactionCount` | the pool's next nonce of the sender, else the pending state's nonce | the head state's nonce | the head state's nonce (as `latest`) |
| `eth_call`, `eth_estimateGas`, `eth_createAccessList` | on the pending state, under the pending header | on the head state, under the pending header (next number, time and base fee) | on the head state, under the head header (as `latest`) |
| GraphQL `pending { transactionCount transactions }` | the pool's pending transactions | `0` and `[]` | `0` and `[]` |
| GraphQL `pending { account call estimateGas }` | the head state | the head state | the head state |
| `eth_newPendingTransactionFilter`, `eth_subscribe` `newPendingTransactions` | installs; each transaction the pool makes executable, as a hash (or an object when asked) | installs; `eth_getFilterChanges` returns `[]` and the subscription sends nothing | installs; `eth_getFilterChanges` returns `[]` and the subscription sends nothing |
| `eth_newFilter`, `eth_getLogs` with `pending` as `fromBlock` or `toBlock` | `-32602` `pending logs are not supported` | `-32602` `pending logs are not supported` | `-32602` `pending logs are not supported` |

`full` builds the block on the first `pending` request after a new head or a new pool admission
and reuses it for at most one second. `empty` and `none` never read or run pool transactions.
"#;

const TRACE_EXTRACTOR_NOTE: &str = r#"
## Extractor compatibility (cryo)

`ci/extractor-compat.sh` (weekly and on RPC changes, `.github/workflows/extractor.yml`) runs cryo
`80eedf5` against a dev node after a fixed transaction set (transfer, token create and transfer,
self-destructing create, a revert) and compares the row counts with
`ci/extractor-compat.expected.json`. All 26 datasets that read a block range decode: `blocks`,
`transactions`, `logs`, `traces`, `contracts`, `native_transfers`, `address_appearances`, the
`state_diffs` and `state_reads` groups, `vm_traces`, `geth_calls`, the `geth_state_diffs` group,
`geth_opcodes`, `four_byte_counts`, `erc20_transfers`, `erc20_approvals`, `erc721_transfers`.
Datasets that need addresses or calls (`balances`, `codes`, `nonces`, `slots`, `erc20_balances`,
`erc20_metadata`, `erc20_supplies`, `erc721_metadata`, `eth_calls`, `trace_calls`,
`javascript_traces`) are not run yet: they need an address or call list the script does not
build, and read `eth_*` and `debug_trace*` methods the listed datasets already cover.

`stateDiff` is the OpenEthereum shape: each field is `"="`, `{"+": v}`, `{"-": v}` or
`{"*": {"from", "to"}}`, nonces are hex quantities, and `trace` is `[]` when it was not asked for.
"#;

fn render_rpc_readme() -> String {
    let mut s = String::from(
        "# JSON-RPC reference\n\n\
Generated index of the served methods. The currency tests in `crates/xone-rpc/tests/rpc_doc.rs` fail when a method is added or removed.\n\n\
- [All methods](methods.md)\n\
- [OpenRPC document](openrpc.json)\n\
- [Post-quantum methods](pq.md)\n\n\
## Namespaces\n\n",
    );
    for (ns, what) in NAMESPACES {
        s += &format!("- [`{ns}`]({ns}.md): {what}\n");
    }
    s
}

#[test]
#[allow(clippy::disallowed_methods)]
fn namespace_pages_and_index_are_current() {
    let dir = root();
    let mut files = vec![("README.md".to_owned(), render_rpc_readme())];
    for (ns, what) in NAMESPACES {
        files.push((format!("{ns}.md"), render_namespace(ns, what)));
    }
    if std::env::var_os("UPDATE_DOCS").is_some() {
        std::fs::create_dir_all(&dir).unwrap();
        for (name, body) in &files {
            std::fs::write(dir.join(name), body).unwrap();
        }
    }
    for (name, body) in files {
        let path = dir.join(&name);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap_or_default(),
            body,
            "run UPDATE_DOCS=1 cargo test -p xone-rpc --test rpc_doc ({name})"
        );
    }
}
