# JSON-RPC methods

Generated from the method registries (`crates/xone-rpc/src/policy.rs`) by `crates/xone-rpc/tests/rpc_doc.rs`; do not edit by hand (`UPDATE_DOCS=1 cargo test -p xone-rpc --test rpc_doc` rewrites it). Scope and parity notes: `spec/rpc/scope-adr-008.md`.

A listener serves only the namespaces of its `--http.api`, `--ws.api` (or IPC) list. `eth_subscribe` and `eth_unsubscribe` (`newHeads`, `logs`, `newPendingTransactions`, `syncing`, `transactionReceipts`, `newPersistedHeads`, `newFinalizedHeads`, `txLifecycle`, `xdposEvents`, `executionWitnesses`) are served on WebSocket and IPC only. With the `admin` namespace, so are `admin_peerEvents` and Nethermind's `admin_subscribe(name, args?)` / `admin_unsubscribe(id)` (the same kinds, plus `peerEvents`; `args` may be a JSON string, as Nethermind sends it). With the `debug` namespace, geth's `debug_subscribe("traceChain", start, end, config?)` / `debug_unsubscribe(id)` (and `debug_subscribe("executionWitnesses")`, the same stream as `eth_subscribe`) stream one `debug_subscription` notification `{block, traces}` per block, each admitted as a one-block `debug_traceChain`.

Class is the ADR-007 cost class: the token-bucket units the call takes and its deadline.

Errors every method can return:

| Code | Meaning |
|---|---|
| -32700 | parse error |
| -32600 | invalid request (envelope, batch or body too large) |
| -32601 | method not found, or its namespace is not enabled on this listener |
| -32602 | invalid params |
| -32603 | internal error |
| -32005 | limit exceeded (rate bucket, class concurrency, node busy); `data` is the retry delay |
| -32000 | server error, including the typed unsupported-history error for data outside the retained window |

## `eth`: Ethereum methods, the XDC extensions served under `eth_`, and the state-heal status

| Method | Class |
|---|---|
| `eth_accounts` | C0 (1 units, 2 s) |
| `eth_baseFee` | C1 (5 units, 10 s) |
| `eth_blobBaseFee` | C1 (5 units, 10 s) |
| `eth_blockNumber` | C0 (1 units, 2 s) |
| `eth_call` | C1 (5 units, 10 s) |
| `eth_callBundle` | C3 (100 units, 30 s) |
| `eth_callMany` | C3 (100 units, 30 s) |
| `eth_cancelBundle` | C0 (1 units, 2 s) |
| `eth_cancelPrivateTransaction` | C0 (1 units, 2 s) |
| `eth_capabilities` | C0 (1 units, 2 s) |
| `eth_chainId` | C0 (1 units, 2 s) |
| `eth_coinbase` | C0 (1 units, 2 s) |
| `eth_config` | C0 (1 units, 2 s) |
| `eth_createAccessList` | C2 (20 units, 10 s) |
| `eth_estimateGas` | C2 (20 units, 10 s) |
| `eth_etherbase` | C0 (1 units, 2 s) |
| `eth_feeHistory` | C2 (20 units, 10 s) |
| `eth_fillTransaction` | C2 (20 units, 10 s) |
| `eth_gasPrice` | C2 (20 units, 10 s) |
| `eth_gasPriceHistogram` | C2 (20 units, 10 s) |
| `eth_getAccount` | C2 (20 units, 10 s) |
| `eth_getAccountInfo` | C1 (5 units, 10 s) |
| `eth_getAccountWithProof` | C2 (20 units, 10 s) |
| `eth_getBalance` | C1 (5 units, 10 s) |
| `eth_getBlockAccessList` | C3 (100 units, 30 s) |
| `eth_getBlockAccessListByBlockHash` | C3 (100 units, 30 s) |
| `eth_getBlockAccessListByBlockNumber` | C3 (100 units, 30 s) |
| `eth_getBlockAccessListRaw` | C3 (100 units, 30 s) |
| `eth_getBlockByHash` | C1 (5 units, 10 s) |
| `eth_getBlockByNumber` | C1 (5 units, 10 s) |
| `eth_getBlockFinalityByHash` | C1 (5 units, 10 s) |
| `eth_getBlockFinalityByNumber` | C1 (5 units, 10 s) |
| `eth_getBlockReceipts` | C2 (20 units, 10 s) |
| `eth_getBlockSignersByHash` | C1 (5 units, 10 s) |
| `eth_getBlockSignersByNumber` | C1 (5 units, 10 s) |
| `eth_getBlockTransactionCountByHash` | C1 (5 units, 10 s) |
| `eth_getBlockTransactionCountByNumber` | C1 (5 units, 10 s) |
| `eth_getCandidateStatus` | C1 (5 units, 10 s) |
| `eth_getCandidates` | C1 (5 units, 10 s) |
| `eth_getCheckpointFromEpoch` | C1 (5 units, 10 s) |
| `eth_getCode` | C1 (5 units, 10 s) |
| `eth_getFilterChanges` | C1 (5 units, 10 s) |
| `eth_getFilterChangesWithProof` | C2 (20 units, 10 s) |
| `eth_getFilterLogs` | C2 (20 units, 10 s) |
| `eth_getFilterLogsWithProof` | C2 (20 units, 10 s) |
| `eth_getHeaderByHash` | C1 (5 units, 10 s) |
| `eth_getHeaderByNumber` | C1 (5 units, 10 s) |
| `eth_getLogs` | C2 (20 units, 10 s) |
| `eth_getLogsWithProof` | C2 (20 units, 10 s) |
| `eth_getMasternodes` | C1 (5 units, 10 s) |
| `eth_getMultiProof` | C2 (20 units, 10 s) |
| `eth_getOwnerByCoinbase` | C1 (5 units, 10 s) |
| `eth_getProof` | C2 (20 units, 10 s) |
| `eth_getRawBlockAccessList` | C3 (100 units, 30 s) |
| `eth_getRawTransactionByBlockHashAndIndex` | C1 (5 units, 10 s) |
| `eth_getRawTransactionByBlockNumberAndIndex` | C1 (5 units, 10 s) |
| `eth_getRawTransactionByHash` | C1 (5 units, 10 s) |
| `eth_getRewardByHash` | C1 (5 units, 10 s) |
| `eth_getStakerROI` | C1 (5 units, 10 s) |
| `eth_getStakerROIMasternode` | C1 (5 units, 10 s) |
| `eth_getStateHealStatus` | C0 (1 units, 2 s) |
| `eth_getStorageAt` | C1 (5 units, 10 s) |
| `eth_getStorageValues` | C1 (5 units, 10 s) |
| `eth_getTokenStats` | C1 (5 units, 10 s) |
| `eth_getTransactionAndReceiptProof` | C2 (20 units, 10 s) |
| `eth_getTransactionByBlockHashAndIndex` | C1 (5 units, 10 s) |
| `eth_getTransactionByBlockNumberAndIndex` | C1 (5 units, 10 s) |
| `eth_getTransactionByHash` | C1 (5 units, 10 s) |
| `eth_getTransactionBySenderAndNonce` | C2 (20 units, 10 s) |
| `eth_getTransactionCount` | C1 (5 units, 10 s) |
| `eth_getTransactionReceipt` | C1 (5 units, 10 s) |
| `eth_getUncleByBlockHashAndIndex` | C1 (5 units, 10 s) |
| `eth_getUncleByBlockNumberAndIndex` | C1 (5 units, 10 s) |
| `eth_getUncleCountByBlockHash` | C1 (5 units, 10 s) |
| `eth_getUncleCountByBlockNumber` | C1 (5 units, 10 s) |
| `eth_getWork` | C0 (1 units, 2 s) |
| `eth_hashrate` | C0 (1 units, 2 s) |
| `eth_maxPriorityFeePerGas` | C2 (20 units, 10 s) |
| `eth_mining` | C0 (1 units, 2 s) |
| `eth_newBlockFilter` | C1 (5 units, 10 s) |
| `eth_newFilter` | C1 (5 units, 10 s) |
| `eth_newPendingTransactionFilter` | C1 (5 units, 10 s) |
| `eth_pendingTransactions` | C0 (1 units, 2 s) |
| `eth_protocolVersion` | C0 (1 units, 2 s) |
| `eth_resend` | C0 (1 units, 2 s) |
| `eth_sendBundle` | C0 (1 units, 2 s) |
| `eth_sendPrivateRawTransaction` | C0 (1 units, 2 s) |
| `eth_sendPrivateTransaction` | C0 (1 units, 2 s) |
| `eth_sendRawTransaction` | C1 (5 units, 10 s) |
| `eth_sendRawTransactionConditional` | C1 (5 units, 10 s) |
| `eth_sendRawTransactionSync` | C0 (1 units, 2 s) |
| `eth_sign` | C0 (1 units, 2 s) |
| `eth_signTransaction` | C0 (1 units, 2 s) |
| `eth_signTypedData` | C0 (1 units, 2 s) |
| `eth_simulateV1` | C3 (100 units, 30 s) |
| `eth_snapshot` | C0 (1 units, 2 s) |
| `eth_submitHashrate` | C0 (1 units, 2 s) |
| `eth_submitWork` | C0 (1 units, 2 s) |
| `eth_syncing` | C0 (1 units, 2 s) |
| `eth_uninstallFilter` | C1 (5 units, 10 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `xdc`: the `xdc_` prefix geth-XDC serves for the eth block-chain methods

| Method | Class |
|---|---|
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |
| `xdc_blockNumber` | C0 (1 units, 2 s) |
| `xdc_call` | C1 (5 units, 10 s) |
| `xdc_capabilities` | C0 (1 units, 2 s) |
| `xdc_chainId` | C0 (1 units, 2 s) |
| `xdc_config` | C0 (1 units, 2 s) |
| `xdc_createAccessList` | C2 (20 units, 10 s) |
| `xdc_estimateGas` | C2 (20 units, 10 s) |
| `xdc_getAccountInfo` | C1 (5 units, 10 s) |
| `xdc_getAccountWithProof` | C2 (20 units, 10 s) |
| `xdc_getBalance` | C1 (5 units, 10 s) |
| `xdc_getBalanceChanges` | C2 (20 units, 10 s) |
| `xdc_getBlockByHash` | C1 (5 units, 10 s) |
| `xdc_getBlockByNumber` | C1 (5 units, 10 s) |
| `xdc_getBlockExecutionOutcomes` | C3 (100 units, 30 s) |
| `xdc_getBlockFinalityByHash` | C1 (5 units, 10 s) |
| `xdc_getBlockFinalityByNumber` | C1 (5 units, 10 s) |
| `xdc_getBlockReceipts` | C2 (20 units, 10 s) |
| `xdc_getBlockSignersByHash` | C1 (5 units, 10 s) |
| `xdc_getBlockSignersByNumber` | C1 (5 units, 10 s) |
| `xdc_getCandidateStatus` | C1 (5 units, 10 s) |
| `xdc_getCandidates` | C1 (5 units, 10 s) |
| `xdc_getCheckpointFromEpoch` | C1 (5 units, 10 s) |
| `xdc_getCode` | C1 (5 units, 10 s) |
| `xdc_getFilterChangesWithProof` | C2 (20 units, 10 s) |
| `xdc_getFilterLogsWithProof` | C2 (20 units, 10 s) |
| `xdc_getHeaderByHash` | C1 (5 units, 10 s) |
| `xdc_getHeaderByNumber` | C1 (5 units, 10 s) |
| `xdc_getLogsWithProof` | C2 (20 units, 10 s) |
| `xdc_getMasternodes` | C1 (5 units, 10 s) |
| `xdc_getProof` | C2 (20 units, 10 s) |
| `xdc_getRewardByHash` | C1 (5 units, 10 s) |
| `xdc_getStakerROI` | C1 (5 units, 10 s) |
| `xdc_getStakerROIMasternode` | C1 (5 units, 10 s) |
| `xdc_getStateHealStatus` | C0 (1 units, 2 s) |
| `xdc_getStorageAt` | C1 (5 units, 10 s) |
| `xdc_getStorageValues` | C1 (5 units, 10 s) |
| `xdc_getTransactionAndReceiptProof` | C2 (20 units, 10 s) |
| `xdc_getUncleByBlockHashAndIndex` | C1 (5 units, 10 s) |
| `xdc_getUncleByBlockNumberAndIndex` | C1 (5 units, 10 s) |
| `xdc_getUncleCountByBlockHash` | C1 (5 units, 10 s) |
| `xdc_getUncleCountByBlockNumber` | C1 (5 units, 10 s) |
| `xdc_simulateV1` | C3 (100 units, 30 s) |

## `net`: network identity and peer count

| Method | Class |
|---|---|
| `net_listening` | C0 (1 units, 2 s) |
| `net_peerCount` | C0 (1 units, 2 s) |
| `net_version` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `web3`: client version

| Method | Class |
|---|---|
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |
| `web3_clientVersion` | C0 (1 units, 2 s) |
| `web3_sha3` | C0 (1 units, 2 s) |

## `txpool`: the transaction pool

| Method | Class |
|---|---|
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |
| `txpool_besuPendingTransactions` | C2 (20 units, 10 s) |
| `txpool_besuStatistics` | C0 (1 units, 2 s) |
| `txpool_besuTransactions` | C2 (20 units, 10 s) |
| `txpool_content` | C2 (20 units, 10 s) |
| `txpool_contentFrom` | C1 (5 units, 10 s) |
| `txpool_diagnose` | C1 (5 units, 10 s) |
| `txpool_getLifecycle` | C1 (5 units, 10 s) |
| `txpool_inspect` | C2 (20 units, 10 s) |
| `txpool_newPropagationStats` | C1 (5 units, 10 s) |
| `txpool_propagationStats` | C1 (5 units, 10 s) |
| `txpool_status` | C0 (1 units, 2 s) |

## `admin`: node and peer administration (never enabled by default)

| Method | Class |
|---|---|
| `admin_acceptNonReservedPeers` | C0 (1 units, 2 s) |
| `admin_addPeer` | C0 (1 units, 2 s) |
| `admin_addTrustedPeer` | C0 (1 units, 2 s) |
| `admin_banPeer` | C0 (1 units, 2 s) |
| `admin_bannedPeers` | C0 (1 units, 2 s) |
| `admin_chainStatus` | C0 (1 units, 2 s) |
| `admin_changeLogLevel` | C0 (1 units, 2 s) |
| `admin_clearTxPool` | C1 (5 units, 10 s) |
| `admin_clearTxpool` | C1 (5 units, 10 s) |
| `admin_dataDir` | C0 (1 units, 2 s) |
| `admin_datadir` | C0 (1 units, 2 s) |
| `admin_disableValidatorKey` | C1 (5 units, 10 s) |
| `admin_dropNonReservedPeers` | C1 (5 units, 10 s) |
| `admin_enableValidatorKey` | C1 (5 units, 10 s) |
| `admin_exportChain` | C1 (5 units, 10 s) |
| `admin_exportEraHistory` | C1 (5 units, 10 s) |
| `admin_exportHistory` | C1 (5 units, 10 s) |
| `admin_generateLogBloomCache` | C0 (1 units, 2 s) |
| `admin_importChain` | C2 (20 units, 10 s) |
| `admin_importEraHistory` | C1 (5 units, 10 s) |
| `admin_importHistory` | C1 (5 units, 10 s) |
| `admin_importValidatorKey` | C2 (20 units, 10 s) |
| `admin_isBlockProcessingPaused` | C0 (1 units, 2 s) |
| `admin_isStateRootAvailable` | C1 (5 units, 10 s) |
| `admin_listValidatorKeys` | C1 (5 units, 10 s) |
| `admin_logging` | C0 (1 units, 2 s) |
| `admin_logsRemoveCache` | C0 (1 units, 2 s) |
| `admin_logsRepairCache` | C0 (1 units, 2 s) |
| `admin_nodeInfo` | C0 (1 units, 2 s) |
| `admin_pauseBlockProcessing` | C1 (5 units, 10 s) |
| `admin_peerDiagnostics` | C0 (1 units, 2 s) |
| `admin_peers` | C1 (5 units, 10 s) |
| `admin_prune` | C0 (1 units, 2 s) |
| `admin_removePeer` | C0 (1 units, 2 s) |
| `admin_removePendingTransaction` | C1 (5 units, 10 s) |
| `admin_removeTrustedPeer` | C0 (1 units, 2 s) |
| `admin_resumeBlockProcessing` | C1 (5 units, 10 s) |
| `admin_rotateValidatorKey` | C2 (20 units, 10 s) |
| `admin_rpcEndpoints` | C0 (1 units, 2 s) |
| `admin_setGasCeil` | C0 (1 units, 2 s) |
| `admin_setGasFloor` | C0 (1 units, 2 s) |
| `admin_setMinTip` | C1 (5 units, 10 s) |
| `admin_setSolc` | C0 (1 units, 2 s) |
| `admin_startHTTP` | C0 (1 units, 2 s) |
| `admin_startNetwork` | C0 (1 units, 2 s) |
| `admin_startRPC` | C0 (1 units, 2 s) |
| `admin_startWS` | C0 (1 units, 2 s) |
| `admin_stopHTTP` | C0 (1 units, 2 s) |
| `admin_stopNetwork` | C0 (1 units, 2 s) |
| `admin_stopRPC` | C0 (1 units, 2 s) |
| `admin_stopWS` | C0 (1 units, 2 s) |
| `admin_syncDiagnostics` | C0 (1 units, 2 s) |
| `admin_txPoolGeneration` | C0 (1 units, 2 s) |
| `admin_unbanPeer` | C0 (1 units, 2 s) |
| `admin_verifyTrie` | C1 (5 units, 10 s) |
| `miner_start` | C0 (1 units, 2 s) |
| `miner_stop` | C0 (1 units, 2 s) |
| `net_enode` | C0 (1 units, 2 s) |
| `net_localAddress` | C0 (1 units, 2 s) |
| `net_localEnode` | C0 (1 units, 2 s) |
| `net_services` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |
| `xone_clearSigner` | C2 (20 units, 10 s) |
| `xone_restartWindow` | C0 (1 units, 2 s) |
| `xone_setSigner` | C2 (20 units, 10 s) |

## `perm`: node and account allowlist permissioning (IPC by default, never on public HTTP unless listed)

| Method | Class |
|---|---|
| `perm_addAccountsToAllowlist` | C0 (1 units, 2 s) |
| `perm_addNodesToAllowlist` | C0 (1 units, 2 s) |
| `perm_getAccountsAllowlist` | C0 (1 units, 2 s) |
| `perm_getNodesAllowlist` | C0 (1 units, 2 s) |
| `perm_reloadPermissionsFromFile` | C0 (1 units, 2 s) |
| `perm_removeAccountsFromAllowlist` | C0 (1 units, 2 s) |
| `perm_removeNodesFromAllowlist` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `debug`: raw data and tracers (never enabled by default)

| Method | Class |
|---|---|
| `debug_accountAt` | C2 (20 units, 10 s) |
| `debug_accountInfoAt` | C2 (20 units, 10 s) |
| `debug_accountRange` | C2 (20 units, 10 s) |
| `debug_batchSendRawTransaction` | C2 (20 units, 10 s) |
| `debug_blockProfile` | C0 (1 units, 2 s) |
| `debug_chainConfig` | C0 (1 units, 2 s) |
| `debug_chaindbCompact` | C0 (1 units, 2 s) |
| `debug_chaindbProperty` | C1 (5 units, 10 s) |
| `debug_clearTxpool` | C1 (5 units, 10 s) |
| `debug_codeByHash` | C1 (5 units, 10 s) |
| `debug_config` | C0 (1 units, 2 s) |
| `debug_cpuProfile` | C0 (1 units, 2 s) |
| `debug_dbAncient` | C1 (5 units, 10 s) |
| `debug_dbAncients` | C1 (5 units, 10 s) |
| `debug_dbGet` | C1 (5 units, 10 s) |
| `debug_deleteChainSlice` | C1 (5 units, 10 s) |
| `debug_discoveryV4Table` | C1 (5 units, 10 s) |
| `debug_dumpBlock` | C2 (20 units, 10 s) |
| `debug_executionWitness` | C3 (100 units, 30 s) |
| `debug_executionWitnessByBlockHash` | C3 (100 units, 30 s) |
| `debug_freeOSMemory` | C0 (1 units, 2 s) |
| `debug_gcStats` | C0 (1 units, 2 s) |
| `debug_getAccessibleState` | C1 (5 units, 10 s) |
| `debug_getBadBlocks` | C1 (5 units, 10 s) |
| `debug_getBlockRlp` | C1 (5 units, 10 s) |
| `debug_getChainLevel` | C1 (5 units, 10 s) |
| `debug_getConfigValue` | C0 (1 units, 2 s) |
| `debug_getFromDb` | C1 (5 units, 10 s) |
| `debug_getModifiedAccountsByHash` | C2 (20 units, 10 s) |
| `debug_getModifiedAccountsByNumber` | C2 (20 units, 10 s) |
| `debug_getRawBlock` | C1 (5 units, 10 s) |
| `debug_getRawBlockAccessList` | C3 (100 units, 30 s) |
| `debug_getRawExecutionRequests` | C3 (100 units, 30 s) |
| `debug_getRawHeader` | C1 (5 units, 10 s) |
| `debug_getRawReceipts` | C1 (5 units, 10 s) |
| `debug_getRawTransaction` | C1 (5 units, 10 s) |
| `debug_getRawTransactions` | C1 (5 units, 10 s) |
| `debug_getStatelessInput` | C3 (100 units, 30 s) |
| `debug_getSyncStage` | C0 (1 units, 2 s) |
| `debug_getTrieFlushInterval` | C0 (1 units, 2 s) |
| `debug_goTrace` | C0 (1 units, 2 s) |
| `debug_insertReceipts` | C0 (1 units, 2 s) |
| `debug_intermediateRoots` | C3 (100 units, 30 s) |
| `debug_memStats` | C0 (1 units, 2 s) |
| `debug_metrics` | C1 (5 units, 10 s) |
| `debug_migrateReceipts` | C0 (1 units, 2 s) |
| `debug_mutexProfile` | C0 (1 units, 2 s) |
| `debug_preimage` | C1 (5 units, 10 s) |
| `debug_printBlock` | C1 (5 units, 10 s) |
| `debug_replayBadBlock` | C0 (1 units, 2 s) |
| `debug_replayBlock` | C0 (1 units, 2 s) |
| `debug_resetHead` | C0 (1 units, 2 s) |
| `debug_resyncWorldState` | C0 (1 units, 2 s) |
| `debug_seedHash` | C0 (1 units, 2 s) |
| `debug_setBlockProfileRate` | C0 (1 units, 2 s) |
| `debug_setGCPercent` | C0 (1 units, 2 s) |
| `debug_setHead` | C0 (1 units, 2 s) |
| `debug_setMemoryLimit` | C0 (1 units, 2 s) |
| `debug_setMutexProfileFraction` | C0 (1 units, 2 s) |
| `debug_setTrieFlushInterval` | C0 (1 units, 2 s) |
| `debug_simulateV1` | C3 (100 units, 30 s) |
| `debug_stacks` | C1 (5 units, 10 s) |
| `debug_standardTraceBadBlockToFile` | C3 (100 units, 30 s) |
| `debug_standardTraceBlockToFile` | C3 (100 units, 30 s) |
| `debug_startCPUProfile` | C0 (1 units, 2 s) |
| `debug_startGoTrace` | C0 (1 units, 2 s) |
| `debug_stateRootWithUpdates` | C1 (5 units, 10 s) |
| `debug_stopCPUProfile` | C0 (1 units, 2 s) |
| `debug_stopGoTrace` | C0 (1 units, 2 s) |
| `debug_storageRangeAt` | C2 (20 units, 10 s) |
| `debug_sync` | C0 (1 units, 2 s) |
| `debug_traceBadBlock` | C3 (100 units, 30 s) |
| `debug_traceBlock` | C3 (100 units, 30 s) |
| `debug_traceBlockByHash` | C3 (100 units, 30 s) |
| `debug_traceBlockByNumber` | C3 (100 units, 30 s) |
| `debug_traceBlockFromFile` | C3 (100 units, 30 s) |
| `debug_traceCall` | C3 (100 units, 30 s) |
| `debug_traceCallMany` | C3 (100 units, 30 s) |
| `debug_traceChain` | C3 (100 units, 30 s) |
| `debug_traceSequence` | C3 (100 units, 30 s) |
| `debug_traceTransaction` | C3 (100 units, 30 s) |
| `debug_traceTransactionByBlockAndIndex` | C3 (100 units, 30 s) |
| `debug_traceTransactionByBlockhashAndIndex` | C3 (100 units, 30 s) |
| `debug_traceTransactionInBlockByHash` | C3 (100 units, 30 s) |
| `debug_traceTransactionInBlockByIndex` | C3 (100 units, 30 s) |
| `debug_verbosity` | C0 (1 units, 2 s) |
| `debug_vmodule` | C0 (1 units, 2 s) |
| `debug_writeBlockProfile` | C0 (1 units, 2 s) |
| `debug_writeMemProfile` | C0 (1 units, 2 s) |
| `debug_writeMutexProfile` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `xdpos`: XDPoS consensus state (`XDPoS_` methods)

| Method | Class |
|---|---|
| `XDPoS_calculateBlockInfoByV1EpochNum` | C1 (5 units, 10 s) |
| `XDPoS_discard` | C0 (1 units, 2 s) |
| `XDPoS_getBlockInfoByEpochNum` | C1 (5 units, 10 s) |
| `XDPoS_getBlockInfoByV2EpochNum` | C1 (5 units, 10 s) |
| `XDPoS_getCandidates` | C1 (5 units, 10 s) |
| `XDPoS_getConfig` | C0 (1 units, 2 s) |
| `XDPoS_getDuties` | C1 (5 units, 10 s) |
| `XDPoS_getEpochNumbersBetween` | C1 (5 units, 10 s) |
| `XDPoS_getEvidence` | C1 (5 units, 10 s) |
| `XDPoS_getLatestPoolStatus` | C0 (1 units, 2 s) |
| `XDPoS_getLiveness` | C1 (5 units, 10 s) |
| `XDPoS_getMasternodes` | C1 (5 units, 10 s) |
| `XDPoS_getMasternodesByNumber` | C1 (5 units, 10 s) |
| `XDPoS_getMissedRoundsInEpochByBlockNum` | C1 (5 units, 10 s) |
| `XDPoS_getRewardByAccount` | C1 (5 units, 10 s) |
| `XDPoS_getSigners` | C1 (5 units, 10 s) |
| `XDPoS_getSignersAtHash` | C1 (5 units, 10 s) |
| `XDPoS_getSigningTxCountByEpoch` | C3 (100 units, 30 s) |
| `XDPoS_getSnapshot` | C1 (5 units, 10 s) |
| `XDPoS_getSnapshotAtHash` | C1 (5 units, 10 s) |
| `XDPoS_getV2BlockByHash` | C1 (5 units, 10 s) |
| `XDPoS_getV2BlockByHeader` | C1 (5 units, 10 s) |
| `XDPoS_getV2BlockByNumber` | C1 (5 units, 10 s) |
| `XDPoS_networkInformation` | C0 (1 units, 2 s) |
| `XDPoS_proposals` | C0 (1 units, 2 s) |
| `XDPoS_propose` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `ots`: Otterscan methods (never enabled by default)

| Method | Class |
|---|---|
| `ots_getApiLevel` | C0 (1 units, 2 s) |
| `ots_getBlockDetails` | C2 (20 units, 10 s) |
| `ots_getBlockDetailsByHash` | C2 (20 units, 10 s) |
| `ots_getBlockTransactions` | C2 (20 units, 10 s) |
| `ots_getContractCreator` | C2 (20 units, 10 s) |
| `ots_getHeaderByNumber` | C1 (5 units, 10 s) |
| `ots_getInternalOperations` | C3 (100 units, 30 s) |
| `ots_getTransactionBySenderAndNonce` | C2 (20 units, 10 s) |
| `ots_getTransactionError` | C3 (100 units, 30 s) |
| `ots_hasCode` | C1 (5 units, 10 s) |
| `ots_searchTransactionsAfter` | C2 (20 units, 10 s) |
| `ots_searchTransactionsBefore` | C2 (20 units, 10 s) |
| `ots_traceTransaction` | C3 (100 units, 30 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `overlay`: Erigon and Nethermind `overlay_*`: past blocks re-run with replaced contract code, never stored (never enabled by default)

| Method | Class |
|---|---|
| `overlay_callConstructor` | C3 (100 units, 30 s) |
| `overlay_getLogs` | C3 (100 units, 30 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `erigon`: Erigon extension methods explorers call: headers, blocks by timestamp, logs, receipts, balance changes, forks, node info (never enabled by default)

| Method | Class |
|---|---|
| `erigon_blockNumber` | C0 (1 units, 2 s) |
| `erigon_forks` | C0 (1 units, 2 s) |
| `erigon_getBalanceChangesInBlock` | C2 (20 units, 10 s) |
| `erigon_getBlockByTimestamp` | C2 (20 units, 10 s) |
| `erigon_getBlockReceiptsByBlockHash` | C2 (20 units, 10 s) |
| `erigon_getHeaderByHash` | C1 (5 units, 10 s) |
| `erigon_getHeaderByNumber` | C1 (5 units, 10 s) |
| `erigon_getLatestLogs` | C3 (100 units, 30 s) |
| `erigon_getLogs` | C2 (20 units, 10 s) |
| `erigon_getLogsByHash` | C2 (20 units, 10 s) |
| `erigon_nodeInfo` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `reth`: Reth extension method `reth_getBalanceChangesInBlock` (never enabled by default)

| Method | Class |
|---|---|
| `reth_getBalanceChangesInBlock` | C2 (20 units, 10 s) |
| `reth_getBlockExecutionOutcome` | C0 (1 units, 2 s) |
| `reth_jit` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `proof`: Nethermind `proof_*`: transactions, receipts, calls and account proofs with their Merkle-Patricia proofs

| Method | Class |
|---|---|
| `proof_call` | C3 (100 units, 30 s) |
| `proof_getProofWithMeta` | C2 (20 units, 10 s) |
| `proof_getTransactionByHash` | C2 (20 units, 10 s) |
| `proof_getTransactionReceipt` | C2 (20 units, 10 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `mev`: `mev_sendBundle`, refused: this node relays no bundles to a builder

| Method | Class |
|---|---|
| `mev_sendBundle` | C0 (1 units, 2 s) |
| `mev_simBundle` | C3 (100 units, 30 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `flashbots`: Reth relay block validation `flashbots_validateBuilderSubmissionV*`: a builder's block executed on its parent state, never stored (never enabled by default)

| Method | Class |
|---|---|
| `flashbots_validateBuilderSubmissionV1` | C0 (1 units, 2 s) |
| `flashbots_validateBuilderSubmissionV2` | C0 (1 units, 2 s) |
| `flashbots_validateBuilderSubmissionV3` | C3 (100 units, 30 s) |
| `flashbots_validateBuilderSubmissionV4` | C3 (100 units, 30 s) |
| `flashbots_validateBuilderSubmissionV5` | C3 (100 units, 30 s) |
| `flashbots_validateBuilderSubmissionV6` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `health`: Nethermind `health_nodeStatus`: the `/readyz` verdict and its causes

| Method | Class |
|---|---|
| `health_nodeStatus` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `miner`: block production knobs: start, stop, minimum tip, gas limit target (never enabled by default)

| Method | Class |
|---|---|
| `miner_changeTargetGasLimit` | C0 (1 units, 2 s) |
| `miner_getExtraData` | C0 (1 units, 2 s) |
| `miner_getMinGasPrice` | C0 (1 units, 2 s) |
| `miner_getMinPriorityFee` | C0 (1 units, 2 s) |
| `miner_setEtherbase` | C0 (1 units, 2 s) |
| `miner_setExtra` | C0 (1 units, 2 s) |
| `miner_setExtraData` | C0 (1 units, 2 s) |
| `miner_setGasLimit` | C0 (1 units, 2 s) |
| `miner_setGasPrice` | C1 (5 units, 10 s) |
| `miner_setMinGasPrice` | C1 (5 units, 10 s) |
| `miner_setMinPriorityFee` | C1 (5 units, 10 s) |
| `miner_start` | C0 (1 units, 2 s) |
| `miner_stop` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `parity`: the `parity_` reads Nethermind and Erigon serve: block receipts, storage keys, pending transactions, peers, enode (never enabled by default)

| Method | Class |
|---|---|
| `parity_clearEngineSigner` | C0 (1 units, 2 s) |
| `parity_enode` | C0 (1 units, 2 s) |
| `parity_getBlockReceipts` | C2 (20 units, 10 s) |
| `parity_listStorageKeys` | C2 (20 units, 10 s) |
| `parity_netPeers` | C1 (5 units, 10 s) |
| `parity_pendingTransactions` | C2 (20 units, 10 s) |
| `parity_setEngineSigner` | C0 (1 units, 2 s) |
| `parity_setEngineSignerSecret` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `personal`: `personal_listAccounts` only (`[]`: no RPC accounts; never enabled by default)

| Method | Class |
|---|---|
| `personal_listAccounts` | C0 (1 units, 2 s) |
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |

## `trace`: Parity-style flat call traces (never enabled by default)

| Method | Class |
|---|---|
| `rpc.discover` | C0 (1 units, 2 s) |
| `rpc_modules` | C0 (1 units, 2 s) |
| `trace_block` | C3 (100 units, 30 s) |
| `trace_blockOpcodeGas` | C3 (100 units, 30 s) |
| `trace_call` | C3 (100 units, 30 s) |
| `trace_callMany` | C3 (100 units, 30 s) |
| `trace_filter` | C3 (100 units, 30 s) |
| `trace_get` | C3 (100 units, 30 s) |
| `trace_rawTransaction` | C3 (100 units, 30 s) |
| `trace_replayBlockTransactions` | C3 (100 units, 30 s) |
| `trace_replayTransaction` | C3 (100 units, 30 s) |
| `trace_simulateV1` | C3 (100 units, 30 s) |
| `trace_transaction` | C3 (100 units, 30 s) |
| `trace_transactionOpcodeGas` | C3 (100 units, 30 s) |
