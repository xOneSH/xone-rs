//! Positional argument counts of the served methods, as the pinned geth-XDC oracle declares them
//! (`internal/ethapi/api.go`, `eth/filters/api.go`, `eth/api_debug.go` at `conformance/PIN`).
//! geth `rpc/json.go` `parsePositionalArguments`: more arguments than parameters is
//! "too many arguments, want at most N"; a missing non-pointer parameter is "missing value for
//! required argument N". Methods not listed here are not checked (XDC namespaces whose
//! signatures are pinned elsewhere).

use crate::types::RpcError;

/// `(required, at most)` for `method`.
pub fn arity(method: &str) -> Option<(usize, usize)> {
    Some(match method {
        "admin_listValidatorKeys" => (0, 0),
        "admin_importValidatorKey" | "admin_rotateValidatorKey" => (2, 2),
        "admin_disableValidatorKey" | "admin_enableValidatorKey" => (1, 1),
        "XDPoS_getDuties" | "xdc_getValidatorDuties" => (0, 2),
        "XDPoS_getLiveness" => (0, 1),
        "XDPoS_getEvidence" => (0, 1),
        "web3_clientVersion"
        | "net_listening"
        | "net_peerCount"
        | "net_version"
        | "eth_chainId"
        | "eth_blockNumber"
        | "eth_gasPrice"
        | "eth_syncing"
        | "eth_baseFee"
        | "eth_blobBaseFee"
        | "eth_mining"
        | "eth_coinbase"
        | "eth_protocolVersion"
        | "eth_hashrate"
        | "eth_getWork"
        | "debug_memStats"
        | "personal_listAccounts"
        | "eth_config"
        | "eth_capabilities"
        | "admin_datadir"
        | "admin_logging"
        | "admin_rpcEndpoints"
        | "txpool_content"
        | "txpool_status"
        | "txpool_propagationStats"
        | "txpool_newPropagationStats"
        | "txpool_inspect"
        | "rpc_modules"
        | "rpc.discover"
        | "debug_getBadBlocks"
        | "debug_chainConfig"
        | "admin_syncDiagnostics"
        | "admin_peerDiagnostics"
        | "perm_getNodesAllowlist"
        | "miner_start"
        | "miner_stop"
        | "admin_startNetwork"
        | "admin_stopNetwork"
        | "admin_dropNonReservedPeers"
        | "admin_acceptNonReservedPeers"
        | "admin_chainStatus"
        | "admin_pauseBlockProcessing"
        | "admin_resumeBlockProcessing"
        | "admin_isBlockProcessingPaused"
        | "admin_prune"
        | "xone_restartWindow"
        | "xone_clearSigner" => (0, 0),
        "xone_setSigner" => (1, 3),
        "perm_addNodesToAllowlist" | "perm_removeNodesFromAllowlist" => (1, 1),
        "admin_removePendingTransaction" => (1, 1),
        "admin_setGasFloor" => (1, 1),
        "admin_setGasCeil" => (1, 1),
        "admin_setMinTip" => (1, 2),
        "web3_sha3" => (1, 1),
        "txpool_getLifecycle" | "txpool_diagnose" => (1, 1),
        "eth_getBalance" | "eth_getCode" | "eth_getTransactionCount" => (1, 2),
        "eth_getStorageAt" => (2, 3),
        "eth_getProof" => (2, 3),
        "eth_getAccountWithProof" | "xdc_getAccountWithProof" => (2, 4),
        "eth_getMultiProof" => (1, 2),
        // `fullTx bool` is not a pointer: required
        "eth_getBlockByNumber" | "eth_getBlockByHash" => (2, 2),
        "eth_getUncleCountByBlockNumber"
        | "eth_getUncleCountByBlockHash"
        | "eth_getBlockTransactionCountByNumber"
        | "eth_getBlockTransactionCountByHash"
        | "eth_getBlockReceipts"
        | "eth_getTransactionByHash"
        | "eth_getTransactionReceipt"
        | "eth_sendRawTransaction"
        | "eth_getLogs"
        | "eth_getLogsWithProof"
        | "xdc_getLogsWithProof"
        | "eth_getFilterLogsWithProof"
        | "xdc_getFilterLogsWithProof"
        | "eth_getFilterChangesWithProof"
        | "xdc_getFilterChangesWithProof"
        | "eth_getBlockAccessList"
        | "eth_getRawBlockAccessList"
        | "debug_getRawHeader"
        | "debug_getRawBlock"
        | "debug_getRawBlockAccessList"
        | "debug_getRawTransactions"
        | "debug_getRawExecutionRequests" => (1, 1),
        "debug_setHead" => (1, 1),
        "debug_chaindbProperty" => (0, 1),
        "debug_stateRootWithUpdates" => (1, 2),
        "eth_sendTransaction" | "eth_fillTransaction" => (1, 1),
        "eth_getTransactionByBlockNumberAndIndex" | "eth_getTransactionByBlockHashAndIndex" => {
            (2, 2)
        }
        "eth_call" | "eth_estimateGas" => (1, 4),
        "eth_simulateV1" | "eth_callMany" => (1, 2),
        "eth_callBundle" => (1, 1),
        "mev_simBundle" | "debug_getConfigValue" => (1, 2),
        "eth_sendRawTransactionSync" => (1, 2),
        "eth_getCheckpointFromEpoch" => (1, 1),
        "debug_traceCall" => (2, 3),
        "debug_traceSequence" | "debug_traceCallMany" => (1, 3),
        "debug_traceBlock"
        | "debug_traceBadBlock"
        | "debug_standardTraceBlockToFile"
        | "debug_standardTraceBadBlockToFile"
        | "debug_intermediateRoots" => (1, 2),
        "debug_traceChain" => (2, 3),
        "debug_codeByHash" => (1, 2),
        "debug_preimage" => (1, 1),
        "debug_executionWitness"
        | "debug_executionWitnessByBlockHash"
        | "debug_getStatelessInput" => (1, 1),
        "debug_accountRange" => (2, 6),
        "debug_storageRangeAt" => (5, 5),
        "debug_accountAt" => (3, 3),
        "debug_dumpBlock" => (1, 1),
        "debug_printBlock" => (1, 1),
        "debug_getAccessibleState" => (2, 2),
        "debug_dbGet" => (1, 1),
        "debug_dbAncients" => (0, 0),
        "debug_dbAncient" => (2, 2),
        "debug_getTrieFlushInterval" => (0, 0),
        "debug_setTrieFlushInterval" => (1, 1),
        "debug_getModifiedAccountsByNumber" | "debug_getModifiedAccountsByHash" => (1, 2),
        "admin_startHTTP" => (0, 5),
        "admin_startWS" => (0, 4),
        "admin_stopHTTP" | "admin_stopWS" => (0, 0),
        "admin_exportChain" => (1, 3),
        "admin_importChain" => (1, 1),
        "trace_block" | "trace_transaction" | "trace_filter" => (1, 1),
        "trace_get" => (2, 2),
        "trace_replayTransaction" | "trace_replayBlockTransactions" => (2, 2),
        "trace_call" => (2, 5),
        "trace_callMany" => (1, 2),
        "debug_simulateV1" | "trace_simulateV1" => (1, 3),
        "trace_rawTransaction" => (2, 2),
        "ots_getInternalOperations"
        | "ots_getTransactionError"
        | "ots_traceTransaction"
        | "ots_getContractCreator" => (1, 1),
        "erigon_getHeaderByNumber"
        | "erigon_getHeaderByHash"
        | "erigon_getLogsByHash"
        | "reth_getBalanceChangesInBlock" => (1, 1),
        "erigon_forks" | "erigon_blockNumber" => (0, 1),
        "ots_getTransactionBySenderAndNonce" => (2, 2),
        "overlay_callConstructor" => (2, 2),
        "overlay_getLogs" => (1, 2),
        "eth_getTransactionBySenderAndNonce" => (2, 2),
        // geth `TransactionAPI`, Reth `eth_getAccount`, Erigon PoW stubs
        "eth_sign" | "eth_signTypedData" | "eth_getAccount" | "eth_submitHashrate" => (2, 2),
        "eth_signTransaction" => (1, 1),
        "eth_resend" => (1, 3),
        "eth_submitWork" => (3, 3),
        // geth `HandlerT`, `DebugAPI`, tracers `API`; Nethermind and Besu debug extras
        "debug_traceBlockFromFile" => (1, 2),
        "debug_traceTransactionByBlockAndIndex"
        | "debug_traceTransactionByBlockhashAndIndex"
        | "debug_traceTransactionInBlockByHash"
        | "debug_traceTransactionInBlockByIndex" => (2, 3),
        "debug_clearTxpool" | "debug_chaindbCompact" | "debug_freeOSMemory" | "debug_gcStats" => {
            (0, 0)
        }
        "debug_setGCPercent" | "debug_setMemoryLimit" | "debug_seedHash" | "debug_resetHead" => {
            (1, 1)
        }
        "debug_batchSendRawTransaction" => (1, 1),
        "debug_stacks" => (0, 1),
        "debug_discoveryV4Table" | "debug_metrics" | "health_nodeStatus" => (0, 0),
        "proof_getTransactionByHash" | "proof_getTransactionReceipt" | "proof_call" => (1, 2),
        "proof_getProofWithMeta" => (2, 3),
        "XDPoS_getBlockInfoByV2EpochNum"
        | "XDPoS_calculateBlockInfoByV1EpochNum"
        | "XDPoS_getSigningTxCountByEpoch"
        | "eth_getTokenStats"
        | "debug_getBlockRlp" => (1, 1),
        "eth_getOwnerByCoinbase" | "XDPoS_propose" | "eth_sendRawTransactionConditional" => (2, 2),
        "XDPoS_getV2BlockByHeader" => (1, 2),
        "XDPoS_discard" => (1, 1),
        "XDPoS_proposals" | "XDPoS_getConfig" => (0, 0),
        "eth_etherbase" => (0, 0),
        "perm_getAccountsAllowlist" | "perm_reloadPermissionsFromFile" => (0, 0),
        "perm_addAccountsToAllowlist" | "perm_removeAccountsFromAllowlist" => (1, 1),
        // Reth
        "trace_transactionOpcodeGas" | "trace_blockOpcodeGas" => (1, 1),
        // Besu, Nethermind, Reth, geth
        "txpool_besuStatistics"
        | "txpool_besuTransactions"
        | "net_localEnode"
        | "net_enode"
        | "net_localAddress"
        | "net_services"
        | "admin_dataDir"
        | "admin_clearTxpool"
        | "admin_stopRPC"
        | "miner_getMinGasPrice"
        | "miner_getMinPriorityFee"
        | "miner_getExtraData" => (0, 0),
        "txpool_besuPendingTransactions" => (0, 2),
        "admin_changeLogLevel" => (1, 2),
        "admin_verifyTrie" => (0, 1),
        "debug_config" | "eth_snapshot" => (0, 0),
        "debug_getChainLevel" => (1, 1),
        "debug_getFromDb" => (2, 2),
        "debug_deleteChainSlice" => (1, 2),
        "admin_exportHistory" => (1, 3),
        "admin_importHistory" => (1, 4),
        "admin_exportEraHistory" => (1, 3),
        "admin_importEraHistory" => (1, 4),
        "admin_startRPC" => (0, 5),
        "admin_isStateRootAvailable" => (0, 1),
        "miner_setGasPrice"
        | "miner_setMinGasPrice"
        | "miner_setMinPriorityFee"
        | "miner_setGasLimit"
        | "miner_changeTargetGasLimit"
        | "miner_setExtra"
        | "miner_setEtherbase" => (1, 1),
        // Erigon, Nethermind
        "ots_getHeaderByNumber"
        | "erigon_getBlockReceiptsByBlockHash"
        | "erigon_getLogs"
        | "erigon_getBalanceChangesInBlock" => (1, 1),
        "erigon_getBlockByTimestamp" | "erigon_getLatestLogs" => (1, 2),
        "erigon_nodeInfo" | "parity_enode" | "parity_netPeers" => (0, 0),
        "parity_getBlockReceipts" => (1, 1),
        "parity_pendingTransactions" => (0, 1),
        "parity_listStorageKeys" => (2, 4),
        "debug_accountInfoAt" => (3, 3),
        "debug_getSyncStage" | "debug_stopCPUProfile" | "debug_stopGoTrace" => (0, 0),
        "debug_cpuProfile" | "debug_blockProfile" | "debug_mutexProfile" | "debug_goTrace" => {
            (2, 2)
        }
        "debug_startCPUProfile"
        | "debug_startGoTrace"
        | "debug_writeBlockProfile"
        | "debug_writeMutexProfile"
        | "debug_writeMemProfile"
        | "debug_setBlockProfileRate"
        | "debug_setMutexProfileFraction" => (1, 1),
        "ots_searchTransactionsBefore" | "ots_searchTransactionsAfter" => (3, 3),
        "eth_createAccessList" => (1, 3),
        // `rewardPercentiles []float64` is not a pointer: required
        "eth_feeHistory" => (3, 3),
        "eth_gasPriceHistogram" => (0, 3),
        "testing_buildBlockV1" => (4, 4),
        "testing_commitBlockV1" => (3, 3),
        _ => return None,
    })
}

/// geth decodes the arguments it was given in order and reports a missing one after them
/// (`parsePositionalArguments`): a malformed first argument of these methods is reported even when
/// a later one is missing.
fn first_argument_error(method: &str, args: &[serde_json::Value]) -> Option<RpcError> {
    use crate::types::{arg_err, parse_address, parse_hash};
    let s = args.first()?.as_str()?;
    match method {
        "eth_getBlockByHash" | "eth_getTransactionByBlockHashAndIndex" => parse_hash(s).err(),
        "eth_getStorageAt" | "eth_getProof" => parse_address(s).err(),
        _ => None,
    }
    .map(|e| arg_err(0, e))
}

/// The arity check of `method` against its positional arguments.
pub fn check(method: &str, args: &[serde_json::Value]) -> Result<(), RpcError> {
    let n = args.len();
    let Some((min, max)) = arity(method) else {
        return Ok(());
    };
    if n > max {
        return Err(RpcError::invalid_params(format!(
            "too many arguments, want at most {max}"
        )));
    }
    if n < min {
        if let Some(e) = first_argument_error(method, args) {
            return Err(e);
        }
        return Err(RpcError::invalid_params(format!(
            "missing value for required argument {n}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_follow_the_oracle() {
        let n = |k: usize| vec![serde_json::Value::Null; k];
        assert!(check("eth_chainId", &n(0)).is_ok());
        assert!(check("eth_chainId", &n(1)).is_err());
        assert!(check("eth_getBalance", &n(1)).is_ok());
        assert!(check("eth_getBalance", &n(3)).is_err());
        assert_eq!(
            check("eth_getBlockByNumber", &n(1)).map_err(|e| e.to_value()["message"].clone()),
            Err("missing value for required argument 1".into())
        );
        assert!(check("eth_feeHistory", &n(2)).is_err());
        assert!(check("XDPoS_getSigners", &n(9)).is_ok());
        // a malformed first argument comes before the missing second one (geth decodes in order)
        let msg = |m: &str, a: serde_json::Value| {
            check(m, a.as_array().unwrap()).map_err(|e| e.to_value()["message"].clone())
        };
        assert_eq!(
            msg("eth_getBlockByHash", serde_json::json!(["0x12"])),
            Err("invalid argument 0: hex string has length 2, want 64 for common.Hash".into())
        );
        assert_eq!(
            msg(
                "eth_getBlockByHash",
                serde_json::json!([format!("{:#x}", alloy_primitives::B256::ZERO)])
            ),
            Err("missing value for required argument 1".into())
        );
    }

    #[test]
    fn a_transaction_index_is_a_hex_quantity_not_a_tag() {
        use crate::eth::parse_index;
        assert_eq!(parse_index("0x0").ok(), Some(0));
        assert_eq!(parse_index("0x1f").ok(), Some(31));
        for bad in [
            "latest", "pending", "earliest", "0", "12", "0x", "0x01", "0xg",
        ] {
            assert!(parse_index(bad).is_err(), "{bad}");
        }
    }
}
