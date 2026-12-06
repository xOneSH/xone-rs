# Changelog

> 2026-11-14: the Rust client is renamed from xOne to xOneRS, matching xOneTS, xOneC and xOnePy. The version stamp now starts with `xOneRS/`. The binary `xone`, the `xone-*` crates and the repository name are unchanged. Entries below keep the name of their time.

## v0.2.14 - 2026-12-06

- **Same source as v0.2.13, built for linux/arm64 as well as linux/amd64.** v0.2.11, v0.2.12 and v0.2.13 were published for linux/amd64 only, so Arm64 hosts and the xone.sh Browser Node Lab stayed on v0.2.10, which stops Apothem snap sync at required block 83665617 (#4244). v0.2.14 is commit `fd8b836` (v0.2.13) with only the workspace version changed. It ships `xone-rs-v0.2.14-linux-arm64` and the `aarch64` musl tarball next to the amd64 files. The changes since v0.2.10 are listed under Unreleased below; they are all in this release.

## Unreleased

- **Apothem snap sync no longer stops on the required block 83665617 when no peer serves it.** The pivot check asks the source, then up to 8 other peers on the same chain, for the header at each `--eth.requiredblocks` height below the downloaded headers. Peers that are themselves snap-synced keep no headers that far below the tip, so the sync ended with `required block 83665617: neither the source nor 0 other peer(s) on our chain serve it`. Now a required height below the downloaded headers that no peer serves is logged and left unchecked, as geth does for a peer that has not reached the height, provided at least one other distinct node id (the 64-byte enode public key, not a connection or the short log id) confirms the source's header at the low end of the downloaded headers. One node that reconnects counts once, and the source's own id never counts. With no such second peer the pivot is retried with another source, for up to the pivot wait (15 minutes), and then ends with `required block 83665617 could not be checked`. A hash that a peer serves and that is not the required one still ends the sync. A required height inside the downloaded headers that the run lacks is handled the same way.

- **`xone upgrade run` switches after a node that predates the halt exit code.** A node up to v0.2.12 stops at `--halt.block` and exits 0, the same as a stop below it, so a supervisor that switches only on exit 6 left the staged upgrade in place and had no previous binary to roll back to. An exit 0 now counts as the halt when the head the node left in its datadir (read from the chain manifest after it exited) is at or above the halt block. An exit 6 still switches without reading the datadir. An exit 0 below the halt block, or with no readable head, keeps the plan staged, and a failing exit never switches.
- **`debug_accountRange`, `debug_dumpBlock` and `debug_storageRangeAt` read one page of rows, not the whole state, and stop when the request is cancelled.** Each call used to copy every account and every slot of the block into memory, sort them, and (for each of up to 256 accounts) scan all slots for that account's. A few parallel calls on a node with a large state could hold the debug permits and gigabytes of memory long after the 10 second deadline had answered the client. The methods now walk the flat state from the start key and stop at the page size, so the work follows the rows returned, and the cancel flag is checked on every row. Output is unchanged: same order, same `nextKey`, same mid-block view for `debug_storageRangeAt` with a transaction index. The same walk serves `parity_listStorageKeys` and the dev-mode state dump.
- **`eth_call` and `eth_createAccessList` keep the sender's true balance on XDC, as geth-XDC does.** A call whose sender cannot pay `gas * price + value` is answered with `insufficient funds for gas * price + value` again, instead of running with the maximum balance; the RPC parity sweep against geth-XDC is back to no differences. The historical sender balance patch of XDC mainnet block execution is unchanged.
- **The historical sender balance patch of XDC mainnet is applied.** For 60 blocks from 9,073,579 to 9,147,459, XDPoSChain sets one sender's balance to a fixed amount of XDC before its EVM transaction (`applyHistoricalBalanceBypass`). xOneRS had no such patch, so a full sync from genesis would refuse or fork at those blocks. The table is the canonical one; it applies under XDC rules on the EVM route only.
- **A STATICCALL frame is read-only on XDC only from `TIPXDCXCancellationFee`.** XDPoSChain (v2.7 and v3) runs the callee of a STATICCALL with `readOnly = false` before that fork (mainnet 38,383,838, Apothem 23,779,191), so a write inside it succeeds. xOneRS kept every STATICCALL frame static and halted such a callee. No mainnet or Apothem block is known to depend on it. A chain without a `tipXDCXCancellationFeeBlock` row (official XDC-Subnet genesis, whose client has the fork at 0) stays read-only at every height. Ethereum rules are unchanged.
- **A blob sidecar that is already stored is not replaced, and a bad cell reply blames the peer that delivered the proofs.** On eth/72 a sidecar arrives without blobs, so its proofs are not checked when it is stored. A second delivery for the same transaction hash replaced the first, and cells from an honest peer then failed against proofs a different peer had chosen, so the honest peer was disconnected. The first delivery now stays, with the peer that sent it. When cells fail against stored proofs, the stored entry is removed (the proofs can be fetched again) and the peer that delivered the proofs is disconnected; the peer that sent the cells is disconnected only when it also sent the proofs.
- **Standard-trace file pruning deletes only names this node generates, and a stem that is empty or contains a NUL byte is refused.** Keeping the 16 newest `*.json` files in the traces directory could remove an unrelated file an operator had placed there. Prune now matches only `0x{hash}-{number}.json` and `0x{hash}-{number}-bad.json`. Path separators and `..` in the stem were already refused.
- **`mev_simBundle` keeps the block gas limit in the simulated header.** Before, a node
  that capped simulation gas below the parent's gas limit also lowered the header's gas limit,
  so the GASLIMIT opcode returned the cap. The cap now bounds only the total gas of the bundle,
  and GASLIMIT reads the header gas limit.
- **An XDC-Subnet gap snapshot releases masternodes that signed in the last 150 blocks.** The official subnet HookPenalty removes from the penalties every sender of a sign transaction (for a block that is a multiple of 15) in the window from the gap minus 149. xOneRS passed an empty set, so a penalised masternode stayed in the subnet snapshot penalties and the follower could refuse the official header.
- **A one-block epoch no longer makes the next checkpoint block invalid.** The V2 reward window of such an epoch is empty (`start = end + 1`). XDPoSChain pays nothing and keeps the block; xOneRS refused the window as not contiguous and could not execute the block. The empty window is now accepted and pays nothing.
- **A one-block previous epoch gives an empty penalty list to the parole count, as on XDPoSChain.** GetPreviousPenaltyByHash binary-searches below the current epoch switch and never reads the block just before it, and a search start below block 0 skips the search; either way it returns an empty list. xOneRS returned the real list of that epoch switch, so after TIPUpgradePenalty a node penalised in every epoch could be released by xOneRS and not by XDPoSChain, and the next epoch-switch header failed with a penalty mismatch. Both cases now give an empty list.
- **The MDBX store's whole-state copy counter is test-only.** The counter and its `state_copies` accessor, added to prove a snap or proof request is served from the shared state view, are now built only under `cfg(test)` inside `xone-sync`, with no Cargo feature. A release build no longer carries the atomic counter or its increment on the state-rows path. The node tests that proved the single copy now check that one shared view survives every request at a block, and a `xone-sync` test covers the counter itself.
- **The `debug_traceCallMany` and `debug_traceSequence` item cap is configurable.** The 1,000-item cap is now `--rpc.trace.maxitems` (`[limits] rpc_trace_max_items`), with the same default. A request with more items is still refused with `-32602` (`too many items`) before any execution; 0 lifts the cap, as for the other RPC limits.
- **A V2 tiered epoch at or below the first reward checkpoint still writes the MintedRecord account.** HookReward on XDPoSChain skips only the block after the V2 switch. xOneRS also returned no reward when the block number was at or below the V1 reward period, so a network that starts V2 at genesis (or a low block) with a tiered-reward fork already active omitted the 0x9a account at the first epoch switch and wrote the onset at a later epoch. The period skip is now only for V1 blocks. When the V2 signing-window walk reaches genesis before two epoch switches, the window is empty (as GetSigningTxCount is) and the tiered hook still records a zero mint, the burn sum, and increments the account nonce.
- **A TRC21 or XDCX apply transaction is checked before it runs.** After the XDCX receiver window opens, a leader can include `apply(token)` to the TRC21 issuer or the XDCX listing contract. XDPoSChain probes `balanceOf` and `minFee` (and `decimals` for a listing apply) on a copy of the pre-transaction state and refuses the block when the token's layout is wrong, or when those calls revert. xOneRS ran the call as an ordinary transaction and accepted the block. The same probes now run on a throwaway copy of the state, and a failed probe makes the block invalid. As in XDPoSChain, the probe calls run under the parent header (its number, time, author and fork rules), and the second probe runs on the state the first one left, including whatever the first call wrote. The transaction pool now refuses an apply transaction whose token fails the probes on the head state, and the block producer drops one, with that sender's later transactions. `eth_call`, `eth_estimateGas`, `eth_simulateV1` and the tracers never run the probes, as in XDPoSChain. The probe reads a return value the way the ABI unpacker does (a whole number of 32-byte words, first word, `decimals` within a byte), and a call to the zero address never counts as an apply call. Outside the receiver window the check does nothing.
- **`debug_traceCallMany` and `debug_traceSequence` cap the item list and check the response size as results are written.** Before, a request could carry any number of items (each run at the call gas cap) and every result was kept, then encoded, with no `response_bytes` check. A list longer than 1,000 items is now refused with `-32602` (`too many items`) before any execution. Results are written into a size-checked buffer the same way `debug_traceBlockByNumber` is, and a reply above `--rpc.batch-response-max-size` is `-32003` (`response too large`).
- **`debug_standardTraceBlockToFile` and `debug_standardTraceBadBlockToFile` stream each transaction to a capped 0600 file.** Before, the methods built the whole block trace in memory, made a second JSON copy, and wrote it under the datadir with no size limit, default permissions and no cleanup. Each transaction is now written as it is produced. The file is created with mode 0600, a file larger than 16 times `--rpc.batch-response-max-size` is refused (`-32003`, "trace file too large"), and at most 16 generated standard-trace files are kept in the traces directory.
- **Block import drops the history read lock before notifying subscribers.** Import used to pass a temporary read of the tip into publish, so the read guard lived for the whole fan-out, including a second history read for finalized-head notifications. A writer waiting on that lock could stall import, and a second read on the same thread could deadlock. The tip is now cloned and the guard is dropped first.
- **Polling filter queues and the WebSocket out buffer are bounded by bytes, not only by
  message count.** Each queue also caps buffered payloads at 4 MiB. A polling filter that
  exceeds the count or the byte cap is dropped and its buffered messages are released at
  once, instead of being held until the next poll or the five-minute idle sweep. A
  WebSocket connection that is over the cap is treated as a slow consumer: further
  notifications are refused and the subscription is dropped; messages already queued
  stay available for the client to read, up to the cap.
- **A JavaScript tracer cannot pin the debug worker with an unbounded loop, and
  `timeout` / `stepBudget` no longer exceed the server caps.** A `debug_trace*`
  tracer built with `--features js-tracer` now runs Boa with a loop, recursion
  and stack limit. The caller's `timeout` is capped at the C3 class deadline
  (30 s by default) and `stepBudget` at 10,000,000 steps. Every tracer hook
  checks the request deadline and cancel flag; a looping `result`, `setup` or
  top-level programme returns an error instead of holding a C3 permit until
  restart.
- **`eth_sendRawTransaction` refuses a transaction to the XDC BlockSigners or
  RandomizeSMC contract.** A call whose `to` is `0x89` or `0x90` is rejected
  with the canonical client's message, before the pool sees it. Contract
  creation and any other destination are unchanged. `eth_sendRawTransactionSync`
  uses the same admission path.
- **snap/1 `GetTrieNodes` on a disk-state node no longer rebuilds a trie for a missing path.** A path
  at the head root that the stored trie rows lack (for example an absent 64-nibble account path) is
  answered with an empty node. It used to rebuild the whole account trie, or a whole storage trie, in
  memory to look for it. Only a store with no trie rows (a `chain.rlp` import) still rebuilds, and that
  rebuild, like the account-history walk for a path set below the window, now stops at 1,000,000 rows
  and answers empty instead of holding the serving task.
- **`--rpc.rangelimit` now also bounds `debug_getModifiedAccountsByNumber` and
  `debug_getModifiedAccountsByHash`.** A span whose `to - from` exceeds the limit is refused
  with the same `-32602` / `exceed maximum block range` wording as `eth_getLogs`. A span equal
  to the limit is still served; `0` remains no limit. The per-block walk also stops when the
  request is cancelled. The `--rpc.rangelimit` help and the `[limits] rpc_range_limit` field
  description now name these methods as well.
- **`mev_simBundle` answers -32602 when payout fee or gas overflow, and stops a
  bundle before a transaction whose gas limit exceeds the gas left.** Before,
  `baseFee` times the 30 000-gas payout cost times the refund count wrapped, and
  every transaction ran before the gas limit was checked. Overflow is refused as
  `payout fee overflow`. A short result list is reported as
  `bundle gas limit exceeded: N`.
- **`eth_getLogs`, `overlay_getLogs` and `eth_getLogsWithProof` answer -32602 for a non-string
  `fromBlock`, `toBlock` or `blockHash`.** Before, they dropped the value and silently answered for
  the head. `eth_getLogsWithProof` now also refuses `"pending"`, as `eth_getLogs` already does;
  before, it resolved `"pending"` to the head.
- **snap/1 answers and `eth_getProof` / `eth_getMultiProof` share one read view of an in-memory state.**
  Each snap/1 request, each proof call and each execution witness used to copy the whole state first.
  They now borrow one view per block, built on the first request at that block and replaced when a
  request arrives at another block. Proofs and snap/1 answers are unchanged, and so are the RPC and wire
  formats. The view is kept in memory until a request at another block replaces it. A node on disk state
  has no such view and is unaffected.
- **GraphQL `sendRawTransaction` now applies the JSON-RPC admission checks.** A caller
  with `--rpc.acl` needs `eth_sendRawTransaction` in their policy as well as `graphql`.
  The mutation uses the same fee cap, EIP-155 unprotected-transaction rule, and
  forward-only admission as `eth_sendRawTransaction`. GraphQL byte parsing and its
  line and column errors are unchanged.
- **Snap sync with `--snap.pins` now follows a refreshed pins file, and stops cleanly when the pivot passes the pinned epoch.** A pins file is good for one epoch (about 30 minutes on XDC mainnet), but a state download re-pivots across many epochs. The pins were read once at start, so the first re-pivot into a later epoch ended the sync with an anchor error. Now the file is read again at each pivot: a refresh (for example by a script that appends the latest epoch-switch block) is used without a restart. A pin that is already held stays when the new file no longer lists its block number. A file that cannot be read, parsed or has no entries keeps the pins already held. When the pivot is past the newest pinned epoch and the file was not refreshed, sync stops with a message that says to add the latest epoch-switch block to the pins file and start again with the same command. With `--state.disk` the downloaded rows and cursors are flushed at that stop and the download resumes from where it stopped; without it the rows are held in memory and the message says they are lost. The trust root is still the operator's file: the epoch-switch headers between the pinned epoch and the pivot are not verified, so a pivot that no pin reaches is refused. No flag or default changes.

- **An RPC batch that costs more than the bucket burst is charged in full.** Before, the cost was clamped to the burst, so a 100-call C1 batch (500 units) was admitted for 400 on the default per-client bucket. Now such a batch is still admitted from a full bucket, but the bucket goes into debt for the whole cost and the client waits it off at the configured rate. Only the per-client bucket of the default client scope carries the debt. The per-connection bucket (`--rpc.bucket.scope transport`, IPC, Engine API) still charges at most its burst, and a new connection starts with a fresh burst, as before. The shared bucket is charged at most its burst, so the work admitted across many clients can exceed the global rate by up to the largest batch cost over the global burst (2.5 times at the defaults in client scope; up to 25 times with C3 batches in transport scope, where the global burst is 400); each client stays held to its own rate. Further, a batch refused by a class limit is given back, and eviction keeps indebted clients. `--rpc.bucket.rate`, `--rpc.bucket.burst` and the two `--rpc.bucket.global.*` values are limited to 1..1000000000 (CLI and config file; `rate * 1000` used to overflow). The `--rpc.bucket.global.*` help now says the bucket is shared per transport: HTTP and WebSocket each have their own.

- **The default RPC rate limit is per client, not one bucket for the whole transport.** Before, every
  HTTP request was charged to its connection's bucket and to one transport-wide bucket with the same
  limits (200 units/s, burst 400), so all clients together got about 40 C1 calls/s or 10 `eth_getLogs`/s,
  and a client that opened a connection per request was not limited by its connection at all. Now
  `--rpc.bucket.rate` and `--rpc.bucket.burst` bind each client (a principal of `--rpc.acl`, else the
  remote IP of an HTTP or WebSocket connection; IPv6 by /64; at most 65,536 clients tracked). All clients
  together are bound by the new `--rpc.bucket.global.rate` (default 2000) and `--rpc.bucket.global.burst`
  (default 4000). `--rpc.bucket.scope transport` keeps the per-connection bucket and makes the global bucket
  `--rpc.bucket.rate`/`--rpc.bucket.burst`, so all clients together get the old limit (a refusal by the
  global bucket is now given back to the connection's bucket). New counter
  `xone_rpc_bucket_refused_total{scope}` (`client`: the per-client or, in transport scope, the
  per-connection bucket; `global`). **On upgrade,** a node that raised `--rpc.bucket.rate` and
  `--rpc.bucket.burst` to lift the limit must also raise `--rpc.bucket.global.rate` and
  `--rpc.bucket.global.burst`, or use `--rpc.bucket.scope transport`. Behind a reverse proxy all clients
  share one address and one per-client bucket. `bench/rpc/compare.py` counts a request that failed on
  both nodes as `both_failed`, not as equal.
- **A value or fee field wider than 256 bits no longer makes a sign or XDCx empty transaction
  invalid.** XDPoSChain decodes these fields at any width and applies a transaction to 0x89 (sign
  route, from TIPSigning) or 0x91-0x94 (empty route, inside the TIPXDCX receiver window) without
  reading them, so the block is valid; xOneRS refused it at decode. Such a field now decodes to those
  targets; to any other target, or when the target takes the EVM route in its block, the transaction
  is still refused. Known gap: a legacy transaction before EIP-1559 to a TRC21 token with a gas price
  wider than 256 bits (and a value of at most 256 bits) is accepted by XDPoSChain but still refused at
  decode here.

- **A fee field wider than 128 bits no longer makes a block invalid.** A legacy, access-list or
  dynamic-fee transaction to a TRC21 token may carry a gas price, fee cap or tip above 2^128:
  XDPoSChain keeps the full value and charges the token at the token price, so the block is valid.
  xOneRS refused such a transaction at decode and stopped at that block. The fee fields are now kept
  at 256 bits through decode, receipts and RPC output (`eth_getTransactionByHash`, receipts, GraphQL
  `gasPrice` / `maxFeePerGas` / `maxPriorityFeePerGas`, which were cut to 64 bits). A transaction
  that is not a token call with such a fee still fails its funds check.

- **BLOBBASEFEE (0x4a) pushes 0 on XDC networks.** From the Cancun block (mainnet 98,802,000,
  Apothem 71,551,800) XDPoSChain pushes a constant 0, as XDC runs no blob fee market. xOneRS pushed
  the EIP-7516 value 1, so a call that reads the opcode stored a different value and used different
  gas. Ethereum networks keep the EIP-7516 value.

- **`xone db prune` opens the datadir as its own network.** It used to resolve XDC mainnet and refuse
  every other datadir (an Apothem datadir: `initialised for chain 51 ... refusing to use it for chain
  50`). It now takes the network the datadir's chain marker records, or `--network` (XDC) /
  `--chain` (Ethereum). A datadir with no marker needs one of the flags.

- **`xone account ledger-address` and `ledger-sign` are listed only in a `ledger` build.** A default
  build hides them from `--help`, the command pages and the manual page (shell completions still
  offer them), and still refuses them with the rebuild hint.

- **`xone-custody` is built only with the `pkcs11` feature again.** A default build (and the release
  build) no longer produces the reference custody service. Cloud KMS builds are `--features
  pkcs11,aws-kms` or `--features pkcs11,gcp-kms`.

- **`engine_getClientVersionV1` reports the client code `XO`.** The two-letter `code` was `XR`
  (v0.2.11 and earlier); it is now `XO` for xOneRS. `name`, `version` and `commit` are unchanged.
  A consensus client or dashboard that matched on `XR` needs the new code.

- **`XDPoS_getBlockInfoByEpochNum` answers a V1 epoch as XDPoSChain does.** For an epoch below the V2
  switch epoch the answer is now the `XDPoS_calculateBlockInfoByV1EpochNum` object: `firstBlock` is
  `epoch*900+1`, `lastBlock` is `epoch*900+900`, `hash` is the hash of `firstBlock`, there is no `round`,
  and `consensusVersion` is `"v1"`. This is what the public Apothem RPC (XDPoSChain v3.0.0) answers.
  It replaces the earlier object of this cycle (zero `hash`, `firstBlock` and `round` `epoch*900`). An
  epoch whose first block is above the head answers `epoch not reached: ...`. A node that does not hold
  the first block of the epoch (snap sync below the pivot) answers `block N not found`.

- **`xone-custody` authenticates callers; new `--signer.token-file` and `unix:` signer URLs.** The
  reference custody service now listens by default on `unix:<state-dir>/custody.sock` (mode 0600, in
  a 0700 directory it owns), and a plain loopback TCP listener needs `--auth-token-file`
  (mutual TLS stays available). It signs only the
  domains a producing node sends (transaction, EIP-7702 authorization and p2p domains get HTTP 403),
  refuses a fence more than 10 minutes ahead of its clock, caps concurrent connections at 32, gives
  each request 5 seconds, survives accept errors, refuses an oversized `Content-Length` instead of
  panicking, checks the PKCS#11 module path, keeps the PIN in zeroizing memory and logs the HSM back
  in after a lost session. The node sends a bearer token from `--signer.token-file` and accepts
  `--signer.remote unix:/abs/path`. The service logs to stderr. Authentication is its only
  control: whoever reaches the socket or holds the token can sign any transaction. It stays a
  reference/test implementation. See
  `docs/ops/remote-signer.md`.

- **`eth_getHeaderByNumber` below the history floor says `"class":"Header"`.** The `4444 pruned history
  unavailable` error used to name `Body`, because the method read the whole block. It now checks header
  retention only, so a retained header answers even when its body is pruned.
- **Block import metrics on every import path, and per-block gauges.** `xone_block_import_seconds`
  and `xone_txs_executed_total` now also count the blocks of a staged (catch-up or follower) run,
  where they stayed at zero before. New series: `xone_block_gas_used` and
  `xone_block_import_last_seconds` (the last imported block), the counter
  `xone_block_import_gas_total`, and `xone_head_block_received_timestamp_seconds` (when the current
  head first reached the node, by `engine_newPayload` or p2p, whichever came first). See
  `docs/ops/monitoring.md`, "Block import metrics".

- **`XDPoS_getBlockInfoByEpochNum` answers an epoch before the V2 switch as the pinned geth-XDC does.**
  For an epoch below the V2 switch epoch the answer is the pinned geth-XDC object: `hash` is
  `0x0000000000000000000000000000000000000000000000000000000000000000`, `firstBlock` and `round` are
  `epoch*900`, and `lastBlock` is `epoch*900+899` (plus `consensusVersion: "v1"`). It is not the
  `-32000 input epoch number < v2 begin epoch number` error that the mainnet public RPC returns. A
  script that detects a V1 epoch by that error text must check for the zero `hash`, or compare the
  epoch with the V2 switch epoch (equivalently, `firstBlock` below the V2 switch block), instead.
  Epochs from the V2 switch on are unchanged.

- **Snap sync: the health check is HTTP `eth_syncing`; clearer hints; JWT secrets checked at start.**
  During a snap download WS stays closed and `eth_blockNumber` is an error until the state is
  installed, so a health check uses HTTP `eth_syncing` (see `docs/ops/monitoring.md`, "Health checks
  during snap sync"). With peers connected but no usable pivot (for example a snap/1 peer whose
  pivot failed), the repeating `no usable peer for a pivot` line now lists the same three fixes as
  the no-peer line. A JWT secret file that others can read now stops the start at once instead of
  when the RPC server opens after the download, and the error names the flag that gave the file
  (`--rpc.jwtsecret` or `--authrpc.jwtsecret`; an `--authrpc.jwtsecret` on an XDC network was
  reported as `--rpc.jwtsecret`). The sync-status RPC: `eth_syncing` counters belong to the current
  download and start with the phase that fills them; a pivot move keeps them and only a fresh
  download starts them again (all `0x0` while there is no pivot, no healed nodes before the heal
  phase; `highestBlock` is `0x0` until a pivot is chosen), the startup line lists all six served methods,
  notifications get no answer, the host, JWT and ACL checks run before the body is read, chunked
  bodies are read as they arrive (another transfer coding is `501`), a refused body that is not
  read is drained briefly before the close so the answer is not lost to a reset, a connection over the limit
  gets `503`, a failing `accept` backs off, and an unknown `--http.api` namespace is warned about
  once. The Engine API port of a snap sync gets the same `503`, accept backoff, chunked bodies and
  `501`; there, too, a chunked request without a valid JWT is answered `401` before any of its
  body is read. On both ports a kept body's buffer holds at most about twice the bytes received,
  however large a chunk is announced.

- **The HTTP RPC port answers sync status during snap sync.** With `--syncmode snap` and
  `--http`, the `--http.addr`/`--http.port` listener now binds at start instead of after the state
  download. Until the state is installed it answers `eth_syncing` (stage, highest block, accounts,
  slots, codes and heal nodes so far), `eth_chainId`, `net_version`, `net_peerCount`,
  `net_listening` and `web3_clientVersion`; every other method, `eth_blockNumber` included, returns
  JSON-RPC error `-32000` saying the state is still downloading, so nothing answers from a partial
  state (snap sync still never serves from a partially downloaded state). The `--http.vhosts`, `--http.corsdomain`, `--http.rpcprefix`, `--rpc.jwtsecret` and
  `--rpc.acl` rules apply. WS stays closed, and with `--http.tls.cert` HTTP stays closed until the
  install. The "no snap/1 server" log line now lists what to do: test the named snap server with
  `xone p2p check <enode>` (an unreachable one usually means blocked outbound TCP or a resolver that
  rewrites the seed name), name a reachable one, or start with `--syncmode full` on a new datadir.
  Snap sync never falls back to full sync by itself. Test plan: `docs/ops/test-plan-v0.2.11.md`.

- **A JWT secret file that others can read or write is refused on Unix.** On Unix,
  `--rpc.jwtsecret`, `--authrpc.jwtsecret` and `<datadir>/jwt.hex` must be mode 0600 or 0400; a group-
  or world-readable or writable file stops the start. The error names the path, the mode and
  `chmod 600`, never the secret. When the node creates a missing authrpc secret, it still writes mode
  0600. There is no opt-out. A node whose JWT file is not 0600 or 0400 will now refuse to start.

- **`--signer.tls-ca` is the only trust root, and `--signer.allow-http` is refused on public mainnets.**
  When `--signer.tls-ca` is set, only that file is trusted (the public webpki roots are not loaded).
  `--signer.allow-http` is refused on XDC mainnet (chain id 50, including the default profile) and
  Ethereum mainnet (chain id 1). Loopback `http://` still works without the flag. Testnets and `--dev`
  keep the override. A node that already sets `--signer.allow-http` on mainnet, or `--signer.tls-ca`
  while the signer certificate chains only to a public CA, will now refuse to start.

- **Release checksums are signed with minisign; the GPG signature step is removed.** `ci/release.sh` signs
  `SHA256SUMS` as `SHA256SUMS.minisig` with the primary release key (`XONE_MINISIGN_SECRET`, a file in a
  caller-made temp directory) and verifies it with the pinned primary public key before it finishes. It no
  longer needs `XONE_RELEASE_KEY` and no longer writes `SHA256SUMS.sig`. `XONE_UNSIGNED=1` works only with
  `XONE_DRY_RUN=1` and a scratch `XONE_DIST`; any other unsigned run stops with `unsigned non-dry-run refused`.
  `SHA256SUMS` is final when it is signed: it also lists the raw installer binaries
  (`xone-rs-vX.Y.Z-linux-amd64`, `-linux-arm64`). `ci/publish.sh` no longer writes into `dist/`: it checks
  `sha256sum -c` and `minisign -V` with the pinned primary key, refuses anything that does not verify (and a
  dry-run directory), and uploads `dist/` unchanged with the `.minisig`. The Docker image gets only the
  version tag and `latest`, never a commit tag; the commit is in `org.opencontainers.image.revision`. The apt
  `Release` file stays unsigned (packager GPG is deferred) even when `XONE_RELEASE_KEY` is set.

- **The v0.2.10 Docker image now has its registry digest in these notes.** The published v0.2.10 notes said the
  registry manifest digest was pending; it is `sha256:11749b5f921f525ccea2a27e3bac66322583c08c686baba2e3f8b73fc046aebb`
  (`docker.io/xonesh/xone:0.2.10`, the v0.2.10 build of 29 Nov 2026). Pull by digest with
  `docker pull docker.io/xonesh/xone@sha256:11749b5f921f525ccea2a27e3bac66322583c08c686baba2e3f8b73fc046aebb`. This is the
  registry manifest digest, so it differs from the local image ID printed by `docker images`.

## v0.2.10 - 2026-11-29

State-table schema 6 (packed trie branches, below): a v0.2.6, v0.2.7 or v0.2.8 datadir (schema 5) opens as is and
is upgraded; after that a schema-5 build refuses it.

- **Licence.** xOneRS is AGPL-3.0-or-later, copyright xOneSH, and xOneSH also offers it under a commercial license
  (see `LICENSE` and `LICENSING.md`). `crates/xone-xdcx-precompiles` stays LGPL-3.0-or-later. This is the first
  release whose metadata, image labels and notices all carry these terms; the v0.2.9 binaries were built from a tree
  that still declared GPL-3.0-or-later. This entry lists the changes since v0.2.8.

- **Docker image (linux/amd64 only).** `docker.io/xonesh/xone:0.2.10` (the v0.2.10 build of 29 Nov 2026), registry manifest
  digest `sha256:11749b5f921f525ccea2a27e3bac66322583c08c686baba2e3f8b73fc046aebb`. The digest is that of the registry
  manifest, not the local image ID.

- **`--syncmode beam` runs full sync, and says so.** Beam sync was never wired into the node:
  the value ran a full sync while ethstats showed `beam`. The unused `xone_sync::beam` module and `docs/ops/beam.md`
  are removed. `beam` is still accepted, prints `--syncmode beam is not implemented: syncing in full mode`, and is
  stored and reported as `full`. Help and completions no longer offer it. Use `--syncmode snap` for a fast start.

- **Hoodi Amsterdam is scheduled at 1797361944 (Tue, 15 Dec 2026, 19:12:24 UTC).** The built-in
  `--chain hoodi` spec and fork id now activate Amsterdam at that time (EIP-2124 hash `0x3ae0b2e6`, next
  0). There is no Amsterdam blob-schedule entry: BPO2 stays in force, as in Besu #12058 and geth #36247.

- **The client identifies as `xone`.** The build stamp, and with it the devp2p Hello client id,
  `web3_clientVersion` and the ethstats `node`/`client`, now starts with `xone/v…` instead of `xOneRS/v…`, so
  client-diversity trackers count the binary, the image and the site under one name. `engine_getClientVersionV1`
  answers `name: "xone"` (`code` stays `XR`). `ci/qualify-artifact.sh` accepts both prefixes until v0.4.0.
- **`xone bench sync` makes and times witnesses with `--witness.keep` / `--witness.precompute`.** After the
  timed import it makes and keeps the witness of the last 64 blocks and prints the time per witness and of the head's
  `debug_executionWitness` executed, from memory and from the datadir. Figures for Apothem and net2040 vectors are in
  `docs/ops/execution-witness.md`; a disk-state datadir stops with a hint to use `--state.disk=false`.
- **`--witness.keep <n>`: execution witnesses kept in the datadir.** Each witness made for a new head is also
  written to a new `Witnesses` table of `chain.mdbx` (last `<n>` blocks), so `debug_executionWitness` still answers
  after a restart. The flag makes the witnesses by itself; `--witness.precompute <n>` is unchanged. The table is
  additive (no schema bump; an older datadir gets it empty on first open). New metric `xone_witness_store_hits_total`.
  `xone db stats` shows the table and skips it on a datadir that has none yet. Not measured: head-block latency and
  import overhead.
- **`xone verify stateless --state proofs`: up to 1,024 fetches per block.** The limit was 64. On Apothem the
  block after an epoch switch needs about 130 lazy account fetches and stopped at `missing_witness`; with the new
  limit a 31-block range across the switch (blocks 85,875,285 to 85,875,315, from an xOneRS node) verified `ok`.
- **`xone verify stateless`: https endpoints and a contract-code cache.** `xone-rpc-client` now speaks
  `https://` with rustls (ring, webpki roots; the stack the workspace already uses, no OpenSSL), and
  `--tls-ca file.pem` trusts a private CA. With `--state proofs` and `--data-dir`, fetched contract code is kept in
  `<data-dir>/codes` (`--code-cache-mb`, default 256, 0 = off): content-addressed, checked against its hash on every
  read, size-bounded with least-recently-used eviction; the report counts `code_cache_hits`.
- **`xone verify stateless --follow`.** Keeps verifying as the head moves (`--poll` seconds between looks),
  carrying the seal check, the links and the progress pointer across passes. A block that is not `ok` ends the run
  with exit 1 and the pointer before it. A reorg below the last block checked is found by hash: the run goes back to
  the last block it shares with the endpoint (within 256), prints a `reorg` line, lowers the pointer and verifies the
  blocks again. It does not wait for finality.
- **`xone verify stateless`: V1 recent-signer and turn rules.** The seal check of a V1 header now also refuses
  the creator of the parent block (with more than one masternode, outside a checkpoint) and a difficulty that does not
  match the turn rule (`len - Hop`), as geth `verifySeal` does, using `xone_consensus::v1::turn`. The M2
  co-signature, time rules and re-election of checkpoints are still not checked.
- **`xone verify stateless --state proofs`.** Builds the witness from the endpoint's `eth_getProof` and
  `eth_getCode` instead of `debug_executionWitness`, so geth-XDC endpoints can be checked: a `prestateTracer` trace
  names the accounts and slots, batched `eth_getProof` fetches them at the parent block, and every proof is verified
  against the parent state root (`xone_sync::proofs`). Accesses the trace missed are fetched one at a time and counted
  in the report. New verdict `proof_invalid`. Blocks that need XDPoS inputs, or a trie node that only a deletion
  exposes, are `missing_witness` with the reason. `Client::batch` (JSON-RPC batch) and `xone_executor::stateless::Miss`
  (the missing input, read from the error) are new.
- **`xone verify stateless`: `--data-dir`, `--block-list`, `--rps`.** A progress file `progress.json` (temp
  file and rename) moves only over a contiguous run of `ok` blocks; the next run resumes after it without `--anchor`,
  and checks its hash against the endpoint. `--block-list` verifies listed blocks only and is reported unanchored
  (`"anchored": false`: no link or seal check is possible). `--rps` limits the calls per second of all workers. A
  JSON-RPC `-32005` "limit exceeded" from the endpoint is retried like HTTP 429.
- **`xone verify stateless` checks the seals of the fetched headers.** On by default (`--no-seal-check` turns
  it off): V1 seals must come from a masternode of the epoch, V2 headers pass the light client's checks (quorum
  certificate, round, gap, epoch switch, leader signature). The epoch's masternodes are read from its opening header,
  found by walking back from `--anchor`, so the anchor hash stays the only trusted value. New verdicts `seal_invalid`
  (a header that links but was not made by the validators) and `seal_unchecked` (a header before it was refused);
  each report line has a `seal` field. A wrong `--anchor` is now exit 2. `Light::in_memory` and `Light::install_at`
  let a verifier start mid-epoch without a datadir.
- **`xone verify stateless`.** Checks a range of blocks from RPC endpoints without a datadir: it fetches each
  block and its `debug_executionWitness`, executes the block on the witness only, compares the state root, receipts
  root, gas used and bloom with the header, and checks the parent-hash links from a trusted `--anchor`. Parallel
  workers, one JSON line per block (`ok`, `root_mismatch`, `missing_witness`, `fetch_timeout`, `fetch_error`,
  `exec_error`, `chain_break`), exit 1 on a failed block. Witness mode only; see `docs/ops/verify-stateless.md`.
  Fix: on XDC, `debug_executionWitness` and the stateless executor now use the block's seal signer as the EVM
  coinbase, as import does. A witness recorded with the header's `coinbase` field lacked the signer's account and
  fee state, so it could not reproduce an XDC block.

- **Live shadow replay.** `--shadow-replay <candidate.json>` (with `--shadow-replay.expect <rules.toml>`)
  runs each new block a second time under a candidate fork table on a worker thread and counts the differences:
  `xone_shadow_blocks_total`, `xone_shadow_findings_total{kind}`, `xone_shadow_expected_total`,
  `xone_shadow_gas_only_total`, `xone_shadow_skipped_total`, `xone_shadow_stopped`. Nothing is written; the replay
  stops if the shipped rules do not reproduce a block. See `docs/ops/shadow-replay.md`.

- **Shadow replay expectations.** `xone db shadow-replay --expect <file.toml>` marks the findings that the
  rules of a fork's expectations file explain, counts them as `expected` and leaves the rest `unexplained`;
  `--fail-on-unexplained` exits 1 on any unexplained finding. Each finding now carries its transaction target and
  rule. See `docs/ops/shadow-replay.md`.

- **Witness cache metrics.** New series `xone_witness_cache_hits_total`, `xone_witness_cache_misses_total`
  and `xone_witness_record_seconds` for `--witness.precompute`; `docs/ops/execution-witness.md` describes the cache
  and what it does not do yet (memory only, no measurement).

- **Address-appearance index.** New opt-in `--ots.index` (default off) indexes the senders, targets and log
  emitters of each block so `ots_searchTransactionsBefore/After` read only the blocks that touch an address, paged
  with bounded cursor reads; a background backfill fills it from the blocks the datadir holds. New
  `--ots.index.frames` also traces each block and indexes call-frame `from`/`to` (internal calls), and
  `trace_filter` with an address then re-executes only those blocks. New `xone db ots-index build [--ots.index.frames]
  [--rebuild]` builds or rebuilds the index of a stopped datadir with progress output; a rerun continues where it
  stopped. No measurement on a real chain yet.

- **State-table schema 6: packed trie branches.** A `TrieNodes` branch whose children are all hashes or
  empty is stored as its 16-bit child mask and the hashes (about 17 bytes less per branch) and read back as its
  RLP. A v0.2.6/v0.2.7 datadir (schema 5) opens as it is and takes marker 6; from then on a schema-5 build refuses
  it (`OpenError::Schema`), so keep the new binary once it has opened a datadir. A fresh Apothem snap datadir
  stores 55.0 M of its 215.3 M TrieNodes rows packed (`xone db trie-stored`), about 0.9 GB fewer value bytes,
  but at the same block its TrieNodes pages and datadir size equal those of a schema-5 build (5.09 M leaf pages,
  32.2 GB): no disk saving is measured yet. State root and `eth_getProof` equal to geth.

- **`xone db trie-stored`.** Prints how `TrieNodes` is stored: its layout, its rows, the rows stored as
  packed branches and the bytes of the stored values, read-only, as one JSON line.

- **Engine API: missing consensus client.** Under Ethereum rules the node now warns when no consensus
  client drives it: 30 s after start with no Engine API call, or 120 s without `engine_forkchoiceUpdated`, repeated
  every 5 min, naming refused JWTs when the secret does not match (as geth and reth). `/readyz` adds the reason
  `no_consensus_client`; new series `xone_engine_auth_failures_total` and `xone_engine_consensus_client_missing`;
  new alert `XoneConsensusClientMissing`. XDC chains are unchanged.

## v0.2.8 - 2026-11-27

State-table schema 5, as v0.2.7: a v0.2.6 or v0.2.7 datadir opens as is.

- **Engine API sync.** An empty datadir no longer stalls when new heads arrive during its first backfill: a new head
  that replaced the walk of the previous head left a hole in the cached headers, and the node stopped executing
  (pq-devnet-0: at block 5056) until a restart. The backfill now fetches the missing header and goes on, and logs a
  warning when a job makes no progress for 60 s.
- **P2P.** `--bootnodes` takes `enr:` records; `--discovery.v4=false` and any `enr:` bootnode start a discv5-only
  node. `--identity` goes into the client name on the p2p hello, `web3_clientVersion` and
  ethstats, as geth's NodeName.
- **Conformance.** A run of `tests-glamsterdam-devnet@v8.1.4` (the pq-devnet-0 EL pin) is recorded; its 2 Amsterdam
  differences come from the EIP-8037 `tx.gas` cap that the fixtures predate and cannot reach a devnet block.
- **Repository.** `SECURITY.md` with the report channel and response times; weekly dependency-update pull requests.
  

## v0.2.7 - 2026-11-26

State-table schema 5, as v0.2.6: a datadir from v0.2.5 or older is refused (fresh snap sync).

- **Snap.** The node waits for a snap/1 server with no time limit instead of exiting after 15 minutes, logs a hint
  every 120 s, and a failed gap walk back retries a fresh pivot.
- **RPC.** `admin_nodeInfo` returns the signed ENR as geth does.
- **Ops.** Hive nightly gate suites; the operator book builds and publishes without Actions.

## v0.2.6 - 2026-11-26

**Datadir break: the state-table schema is now 5.** A v0.2.6 binary refuses a datadir written by
v0.2.5 or older and exits with a clear error; it does not migrate. Moving a node to v0.2.6 means a fresh
snap sync into an empty datadir. Keep the old binary to roll back.

- **Snap sync.** Gap pools work without an archive RPC: the pivot's 0x88 state is walked back. A silent
  peer is dropped fast for gap pools. Split large accounts fetched in parallel at the held-slot bound,
  bytecodes beside storage ranges, parallel heal checks, key-ordered chunks,
  wide-account scans in 16 key ranges, snap/1 serving between xone-rs nodes, the
  follower keeps the snap peer sessions, disk account rows keep the storage root.
- **State.** Variable-length TrieNodes path keys: the trie node table of a fresh Apothem datadir went from 27 to 21 GiB.
- **Correctness.** All 189,210 EEST cases and all 155,257 ethereum/tests cases pass with an empty allowlist:
  EIP-7610, the DAO fork, pre-Merge difficulty and ommer rules.
- **Operations.** A status line while the head does not move; explicit signer handover wait.

## v0.2.0 - 2026-11-22

Second release of xOneRS, 1,820 commits after v0.1.0. The workspace version is 0.2.0. The state-table schema
is now 3 (see Details): a version 2 datadir opens and migrates, an older build refuses a version 3
datadir. Back up the binary before a swap.

### Highlights since v0.1.0

- **Restart.** Bodies and receipts get their own held floor on restart, which fixes the
  "no index row for Receipts" crash loop of a restarted snap node. A disk-state reopen keeps the sign
  transactions above the checkpoint. A datadir upgrade backfills the masternode set.
- **Snap sync.** snap/2 access-list catch-up (`--snap.v2`), `--snap.beacon`, a source-peer failure takes a
  fresh pivot, metrics served while the download runs, waves when shards outnumber peers.
- **Amsterdam / EIP-7928.** Payloads carry the block access list and slot number; BAL-driven state prefetch.
- **XDPoS.** Subnet snapshots and `NextEpochPenalties`; the gap of the next block is signed in a
  timeout at an epoch-switch round (F-2026-19612); QC signature recovery stops at the first bad batch.
- **RPC.** Large parity batch: XDPoSChain v3 epoch, signing-count, token-stats and owner methods, eth
  parity methods, ots, erigon and parity namespaces; GetReceipts served in linear time.
- **Operations.** `--snapshot.interval`, `--snapshot.background-verify`, `--p2p.maxupload`, Grafana
  dashboard pack, reproducible-build check.

### Details

- **Block access lists are stored.** The raw EIP-7928 list of an executed Amsterdam block is
  written with the block into the new `BlockAccessLists` table (key `block || hash`), so
  `engine_getPayloadBodiesBy*V2` and `debug_getRawBlockAccessList` need no re-execution after the 256-block
  memory cache has moved on or after a restart. The list is dropped with its block on an unwind and with
  the state window on a prune. The state-table schema is now 3: a version 2 datadir opens, gets the empty
  table and the new marker, and keeps every row; an older build refuses a version 3 datadir.

- **Required blocks, `--eth.requiredblocks`.** A peer that serves another hash than the
  required one at a required height is disconnected (reason 0x03, 15 s), and a header chain, a
  block or a snap pivot chain through another hash is refused with a typed error. Apothem carries
  the built-in entry 83,665,617 (the first block after the September 2026 reset); an operator
  entry at the same height replaces it. Counter `xone_peers_required_block_refused_total`.

- **`--state.disk`, part 3 of 3.** With `--syncmode snap` the proven ranges are written straight
  into the store's state tables with their cursors (a crash resumes the download), the root is
  streamed from the tables, and the install writes the rest and builds the trie rows: no state in
  memory, no state in the checkpoint.

- **`--state.disk`, part 2 of 3.** The account and storage tries are rows of a new table
  `TrieNodes` (by position), loaded on demand and flushed in the block's transaction with a `trieroot`
  marker; a start rebuilds them from the flat tables when the marker is not the head's root.

- **`--state.disk`, part 1 of 3.** The head state is read from the MDBX tables behind
  bounded caches instead of a copy of every row in memory; checkpoints and the snap install write no
  state rows with the flag. Off by default. `docs/ops/disk-state.md`.

## v0.1.0 - 2026-11-12

First release of xOneRS (the Rust client, called xOne until 2026-11-14) for XDC Network. The workspace version is 0.1.0.

### What is in it

- **Client.** Rust crates for primitives, chainspec, consensus (XDPoS V1 and V2), EVM, state,
  executor, database, networking, snap sync, node, RPC, signer and block builder. One binary, `xone`.
  The version stamp (`xOneRS/v<semver>-<commit8>-<DDMMYYYY>/<os>-<arch>/rustc<version>`) comes from one
  function that `xone --version`, `web3_clientVersion`, the P2P hello and ethstats all use.
- **Sync modes.** Full, snap, fast (an alias of snap, as in geth-XDC), minimal (snapshot import with
  a pinned anchor) and archive. Snap and fast verify the pivot state root and the epoch-switch anchor
  before they execute.
- **Producer.** XDPoS V2 block producer: votes, timeouts, QC and TC, sibling block on a head with no
  QC, signer with a safety record.
- **RPC.** Eth, net, web3 and XDPoS namespaces. Follower nodes answer a typed error below their
  retained window.

### Proof on a live network (net2040, 2026-11-12)

Build `xOne/v0.1.0` (built 12 Nov 2026). Details: `docs/ops/net2040-sync-modes.md`, section "Resync
2026-11-12, third run", and the gate E producer qualification issue.

- Every node type (snap, fast, minimal, archive, full) synced to the tip and equal to the archive
  node on blocks, receipts, balances, code, storage and masternodes inside its window.
- Each of snap, fast and minimal sealed 3 of 3 eligible turns on a borrowed seat, each block equal on
  the archive node:

  | Node | Seat | Seals |
  | --- | --- | --- |
  | snap | 0xc33a | 780010, 780023, 780036 |
  | fast | 0x00ce | 780063, 780076, 780089 |
  | minimal | 0x00ce | 780114, 780127, 780140 |

- The full node held seat 0xa0ea for the whole day with 0 missed turns.

Three seals per node are a smoke test, not reliability evidence.

### Known gaps

- signer: the ADR-010 quiet window is 0 on every chain except 50 and 51, so the fence is
  inactive on net2040 and private chains.
- net: a snap-synced node reports total difficulty counted from its pivot in Status, so peers
  rank it last.
- conformance: EVM oracle gaps (weak difficulty-56.4M vector, BALANCE mask undetectable, missing
  Amsterdam, TRC21-token, BLS-P256 and EIP-7702 vectors).
- rpc: the typed unsupported-history refusal reports the head as pivot on snap, fast and
  minimal nodes.
- rpc: `eth_subscribe` newHeads and logs return an id but deliver no notification.
- ethstats: a node started with `--minimal` reports syncMode "full".
- producer: no sibling when the head's round is at or above ours; the taken-off block's
  transactions are not re-injected (Gate D case A1).
