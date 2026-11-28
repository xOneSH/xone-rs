# RPC scope (ADR-008 working assumption) and quotas (XB-22)

ADR-008 is in `docs/adr/ADR-008-rpc-scope.md`; this page lists the served methods and the quotas, the working scope of issue #42 with ADR-009 (#23): **no XDCx namespaces**. The fleet enables `eth,net,web3,admin,debug,txpool,XDPoS` (`ItWorksinMyLocal/join.sh:686`). Everything else is `-32601`.

## Served

| namespace | methods |
| --- | --- |
| `eth` | `chainId, config (EIP-7910: three nulls, every XDC fork is block-gated, as the archive), capabilities (the retained floors, #222), blockNumber, syncing, mining, coinbase, gasPrice, maxPriorityFeePerGas, accounts and pendingTransactions (always empty: no user keys), feeHistory, getHeaderBy{Number,Hash}, getUncleByBlock{Number,Hash}AndIndex (no uncles on XDPoS: null), getRawTransactionByHash, getRawTransactionByBlock{Number,Hash}AndIndex, getBlockByNumber, getBlockByHash, getBlockTransactionCountBy{Number,Hash}, getUncleCountByBlock{Number,Hash}, getBlockReceipts, getTransactionByHash, getTransactionBy{Block...}AndIndex, getTransactionReceipt, getBalance, getTransactionCount, getCode, getStorageAt, getProof, call, estimateGas, getLogs, sendRawTransaction`, the XDC extensions, `eth_subscribe` (`newHeads`, `logs`, `newPendingTransactions`, `syncing`) and `eth_unsubscribe` on WebSocket and IPC |
| `net` | `version, listening, peerCount` |
| `web3` | `clientVersion` (the build's one stamp function) and `sha3` (Keccak-256 of one hex byte string, #1214) |
| `txpool` | `status, content, contentFrom, inspect` |
| `rpc` | `modules`: the namespaces of the transport and `rpc`, each at `1.0` (geth `RPCService.Modules`) |
| `admin` | `nodeInfo, peers, datadir, addPeer, addTrustedPeer, removePeer, removeTrustedPeer` |
| `debug` | `verbosity, vmodule` (runtime log level, GAP-0012; `vmodule` takes this node's `target=level,..` form, not geth's file pattern), `getRawHeader, getRawBlock, getRawReceipts, getRawTransaction, traceTransaction, traceBlockByNumber, traceBlockByHash, traceBlock (raw RLP), traceCall` with `callTracer`, `prestateTracer`, `4byteTracer`, `noopTracer`, `flatCallTracer` and `muxTracer` (config `onlyTopCall`, `withLog`, `diffMode`; mux: tracer name to config); output as geth (`eth/tracers/api.go:175` `txTraceResult{txHash, result}`; `tracers/native/call.go`, `prestate.go`, `4byte.go`, `noop.go`, `mux.go`) |
| `xdc` | off unless the API list names it. The methods of the oracle `BlockChainAPI` that this node serves under `eth_` (`xone-rpc/src/xdc.rs` alias table: the same handlers) and `xdc_getStateHealStatus`; `eth_getStateHealStatus` joins `eth`. The idle answer only (GAP-0058) |
| `XDPoS` | the 14 methods of `xdpos-namespace.md` |
| `trace` | off unless listed (class C3): `block, transaction, get, filter, call` in the Parity format over the flat call tracer (#181). `filter` takes `{fromBlock, toBlock, fromAddress, toAddress, mode, after, count}`; the range is bounded like `eth_getLogs` (`logs_blocks`) because every block re-executes; `mode` is `intersection` (default) or `union`. `call(call, types, block)` answers `{output, stateDiff, trace, vmTrace}` for the `trace` and `stateDiff` types (`stateDiff` is `null` unless asked for, `crates/xone-rpc/src/trace.rs:256-310`); `vmTrace` is accepted and left `null`. `replayTransaction` and `replayBlockTransactions` are served (#1028). `callMany` is not served |

## Decisions

The in-or-out decisions are in [ADR-008](../../docs/adr/ADR-008-rpc-scope.md).

## Quotas (ADR-007 Q12-Q14, section 4)

`server::Limits` holds the table's defaults; the node overrides them from `[limits]`.

* Classes: C0 `eth_chainId`, `blockNumber`, `net_*`, `web3_clientVersion`, `txpool_status`, `admin_{nodeInfo,add*,remove*}`, `XDPoS_networkInformation`, `getLatestPoolStatus`, `syncing`, `mining`, `coinbase`, `gasPrice`; C2 `getLogs`, `estimateGas`, `getBlockReceipts`, `feeHistory`, `txpool_content`, `txpool_inspect`; C3 `debug_trace*`; everything else C1 (the default for an unknown method). Cost units 1, 5, 20, 100.
* A bucket per connection and one per transport, 400 burst, 200 per second; a batch costs the sum of its parts; at most 100 items; a run of read-only members (reads, calls, traces; not sends, filters, subscriptions or admin calls) of at most `batch_parallel` (4) members runs at once, every other member alone and in order, answers in request order (#493); body 5 MiB; response 20 MiB (`-32003`).
* Class concurrency 32 / 8 / 2 for C1 / C2 / C3 (C0 is bounded by the transport's in-flight limit); deadline 2 s / 10 s / 10 s / 30 s; the cancel flag is set on timeout and when the connection drops.
* HTTP: 256 connections (a 257th is closed), 64 in flight, 128 waiting (a 129th is `429` `Retry-After` and `-32005`). WebSocket: 128 connections, 8 in flight per connection (the connection is not read while full), out-buffer 1,024 messages. IPC: 16 connections, 8 in flight.
* A reject is `-32005 limit exceeded`; `data` is the seconds until the bucket holds the cost. Under load shedding (`Rpc::shed`, set by the node's watchdog) C2 and C3 answer `-32005` with `data: "node busy"`.
* Subscriptions: a subscriber whose queue is full is dropped, never waited for; closing a connection removes all of its subscriptions. There is no replay: events published while a client is away are not delivered (the documented gap). Logs of reorged-out blocks are published first with `removed: true`.
* `xone-node::TokenBucket` cannot be imported (`xone-node` ranks above `xone-rpc` in `ci/layering.py`), so `server::Bucket` repeats its arithmetic; `ponytail:` the primitive now lives in `xone-primitives::limits` (rank 0), so `server::Bucket` can be replaced by it.

## Machine-readable contract (#280)

`docs/rpc/openrpc.json` is an OpenRPC 1.2.6 document of every method the registries serve, with its namespace, cost class and positional parameters from the arity table (`crates/xone-rpc/src/arity.rs`); a method that the arity table does not list is marked `x-xone-params: unchecked`. It is generated by `crates/xone-rpc/tests/rpc_doc.rs` (`UPDATE_DOCS=1`), and a test fails when it and the registries differ. Parameter and result schemas, and an optional `rpc.discover` method, are not done.

## Additional listeners (#492)

`rpc_endpoints` of the config file (no flag) lists further HTTP or WebSocket listeners: `kind` (`http` or `ws`), `addr`, `port` (not 0), `api`, `vhosts`, `origins` (the CORS list of an `http` endpoint, the origin check of a `ws` one) and `rpc_prefix`. Each is its own `Rpc` with the default quotas: it serves only its own namespaces, and a saturated listener takes nothing from another. If one listener cannot bind, the ones started before it are released and the start fails. A listener has no JWT secret yet.
