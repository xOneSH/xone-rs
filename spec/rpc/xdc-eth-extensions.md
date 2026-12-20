# XDC `eth_*` extensions and the JSON shapes

Oracle: geth-XDC at `conformance/PIN`. Code: `crates/xone-rpc/src/{xdc_ext,json,eth}.rs`.

## Extensions (`internal/ethapi/api_xdc.go`)

| method | geth | answer |
| --- | --- | --- |
| `eth_getBlockSignersByHash` / `ByNumber` | `:58`, `:72` | unknown block, or no masternodes: `[]` with no error. Else the signers of `rpcOutputBlockSigners` (`:292-338`): recovered seals, never the sign transactions. V1: the M2 `validator` seal, then the M1 creator seal in `extraData`; V2: the creator seal in `validator`. Duplicates dropped; with no recoverable seal, the miner field |
| `eth_getBlockFinalityByHash` / `ByNumber` | `:86`, `:100` | `0` for an unknown block or no masternodes. `100` for a canonical V2 block at or below the QC-committed block (`isCommittedV2Block`, F-2026-19638); else `len(signers) * 100 / len(masternodes)`, integer division (`:341-378`). A JSON number |
| `eth_getCandidateStatus(coinbase, epoch)` | `:131` | `{status, capacity, success, epoch}`. The `epoch` argument is an epoch (`rpc.BlockNumber`: a quantity or a tag), read as `eth_getCheckpointFromEpoch` does (`GetCheckpointFromEpoch`, `:144`; F-2026-20640): epochs 0 and 1 have checkpoint 0, a V1 epoch `E * (epoch - 1)`, a V2 epoch its round-based switch block, a tag the epoch of the head; `epoch` in the answer is the epoch itself. Candidate: `status "PROPOSED"` and `capacity` from 0x88; masternode of the checkpoint header: `"MASTERNODE"` (`capacity -1` when it is not a candidate). `capacity` is a JSON number of any size (`*big.Int`), written by `json::bigint`/`render`. No checkpoint block, no candidates or no masternodes: `success false` |
| `eth_getCandidates(epoch)` | `:232` | `{candidates: [{address, capacity, owner}], success, epoch}` sorted by capacity, descending; `epoch` is read as for `eth_getCandidateStatus` (`:235`) |
| `eth_getMasternodes` | `:114` | **a decoding quirk, kept**: the Go method takes a `*types.Block`, so over RPC every string argument is `-32602 invalid argument 0: json: cannot unmarshal string into Go value of type types.Block` (50 of 50 archive calls). xOne answers the same error |

`eth_mining` and `eth_coinbase` reflect the live validator state (`ChainApi::mining_as`): xOneGo `8733eb54`. The archive node does not serve them (`-32601`).

## Header, block, transaction, receipt, log

`header_json` is `RPCMarshalHeader` (`internal/ethapi/api.go:996`): `number, hash, parentHash, nonce, mixHash, sha3Uncles, logsBloom, stateRoot, miner, difficulty, extraData, gasLimit, gasUsed, timestamp, transactionsRoot, receiptsRoot` and, always, **`validators`, `validator`, `penalties`**; then `baseFeePerGas, withdrawalsRoot, blobGasUsed, excessBlobGas, parentBeaconBlockRoot, requestsHash, blockAccessListHash, slotNumber` when set. A block adds `size` (the length of the block RLP), `transactions` (hashes, or objects when full) and `uncles` (hashes) and, after Shanghai, `withdrawals` (always `[]` on XDC) (`RPCMarshalBlock`, `:1048`). There is no `totalDifficulty` at this pin.

A transaction is `newRPCTransaction` (`:1110`): `type, from, gas, gasPrice, hash, input, nonce, to, value, v, r, s`, the location fields (`null` in the pool), `chainId` for typed and EIP-155 legacy, `yParity` and `accessList` for typed, `maxFeePerGas`/`maxPriorityFeePerGas` for type 2; a mined type 2 transaction's `gasPrice` is `min(tip + baseFee, feeCap)` (`:1204`). The sender is recovered from the signature (`xone_executor::tx::decode`).

A receipt is `MarshalReceipt` (`:1612`): `status` or `root`, `contractAddress` `null` unless the transaction creates (`keccak(rlp([from, nonce]))[12..]`), `effectiveGasPrice` (0 for the 0x89 sign transaction), `logs` with `logIndex` counted over the block.

## `xdc` input

`parse_address` accepts `0x`, `0X`, `xdc`, `XDC` (any case of the three letters) and exactly 40 hex digits (`common/types.go:695-707`). It is the only address parser, so every method that takes an address accepts it: `eth_getBalance`, `getCode`, `getStorageAt`, `getTransactionCount`, `eth_call` (`from`, `to`), `getLogs` (`address`), `eth_getCandidateStatus`, `XDPoS_getRewardByAccount`. Output addresses are always `0x`, lower case.

## Errors

`-32700` parse error, `-32600` invalid request (batch empty or over 100: `batch too large`, one error object), `-32601` method not found, `-32602` invalid params, `-32603` internal, `-32000` handler errors (`header not found`, the unsupported-history error, `request timed out`), `3` for `execution reverted` with the output in `data`, `-32003` response too large, `-32005` `limit exceeded` (ADR-007, `data` is the seconds to wait or `"node busy"`). A notification (no `id`) gets no reply; a batch reply keeps the order and ids of the batch and omits notifications.

## The `xdc` namespace

geth-XDC registers `ethapi.NewBlockChainAPI` a second time under `xdc` (`eth/backend.go`), so each `BlockChainAPI` method answers under both names. `xone-rpc/src/xdc.rs` holds one alias table (xdc name, eth twin) that moves the handlers; the transaction, filter and gas-price methods are other services in geth and have no `xdc_` name. `xdc` is a namespace of `--http.api`, `--ws.api`; it is off unless listed, and listing it does not open `eth_`. `getStateHealStatus` is served as `xdc_` and `eth_`: `{enabled, inProgress, mode: "snap-heal", targetRoot, trienodePending, bytecodePending, healStartUnix, lastError}`; this node answers the idle shape (recorded from $XONE_ARCHIVE_SSH, `conformance/vectors/rpc/xdc_getStateHealStatus_idle.json`). The oracle HTTP endpoints do not list `xdc`, so `xdc_` itself is checked against the oracle source, and `eth_getStateHealStatus` against the recording.

## `eth_getAccountInfo`, `eth_getStakerROI`, `eth_getStakerROIMasternode` (part)

`getAccountInfo(address, block)` is `{address, balance, codeSize, codeHash, nonce, storageHash}` (`api_xdc.go:516`); a missing account has zero `codeHash` and `storageHash`. `getStakerROI()` is the configured-reward estimate (`api_xdc.go:581`): `reward * 1e18 / 2 * epochsPerYear / (1e7 * 1e18 * masternodes) * 100`, 0 below two epochs; `masternodes` is the V2 `maxMasternodes` of the current round, else 18; $XONE_ARCHIVE_SSH answers 4.055555555555555 (recorded in `xone-rpc` `roi_tests`). `getStakerROIMasternode(addr)` (`internal/ethapi/api.go:2556`, `eth/api_backend.go:526`) refuses the zero address. Otherwise it reads `rewards[addr]` of the stored `Rewards` row of the previous checkpoint (the voters' amounts that geth recomputes), sums the voters' stake at the current checkpoint (`validatorsState` `voters`), and answers `100 / (stake / (voterReward / 2 * epochsPerYear))` with the epoch length taken from block times as `GetEpochDuration` does. A masternode with no entry in that row answers `0`; a node with no row for that checkpoint (no `--store-reward`) keeps the error `GetStakerROIMasternode: voter reward data not available in this client`. All three are also served as `xdc_`.

## `eth_getStorageValues`, `eth_getRewardByHash` (part 2)

`getStorageValues({address: [slot, ..]}, block)` answers `{address: [word, ..]}` with 32-byte words (vector from $XONE_ARCHIVE_SSH at 0x20000: `conformance/vectors/rpc/eth_getStorageValues_0x88_block_131072.json`); a request with no slot in all (`{}` or every list empty) is `-32602 empty request`, more than 1024 slots in all `-38026 too many slots (max 1024)` (XDPoSChain `clientLimitExceededError`). `getRewardByHash(hash)` reads the reward files of `--store-reward`; this node writes none, so it answers `{}` as $XONE_ARCHIVE_SSH does for every block (also at epoch checkpoints). With `--store-reward` the node keeps the reward record of each paying block it imports (table `Rewards`) and `getRewardByHash` answers it; blocks imported before the flag, and a node without the flag, answer `{}`. Both are also served as `xdc_`.

## `eth_getTransactionAndReceiptProof`, `XDPoS_getV2BlockByHash` (part 3)

`getTransactionAndReceiptProof(hash)` is `{blockHash, txRoot, receiptRoot, key, txProofKeys, txProofValues, receiptProofKeys, receiptProofValues}` (`api_xdc.go:469`): `key` is `rlp(index)` (`0x01`, `0x80` for index 0), each proof lists the nodes on the path root first with their keccak hashes (the root always, then nodes of 32 bytes or more), and the roots equal the header's `transactionsRoot` and `receiptsRoot`. `null` for a transaction that is not canonical. `xone-rpc/src/proof.rs` builds the proof over `alloy-trie` and equals $XONE_ARCHIVE_SSH byte for byte on block 838067 (`conformance/vectors/rpc/eth_getTransactionAndReceiptProof_block_838067.json`: raw transactions, raw receipts and the oracle answer). `XDPoS_getV2BlockByHash(hash)` has the shape of `getV2BlockByNumber`. `XDPoS_getConfig` is served by XDPoSChain only: $XONE_ARCHIVE_SSH answers `-32601`, so it is not added.
| `eth_getCheckpointFromEpoch` | `api_xdc.go:539` | `epoch` (a quantity string or tag; a bare number does not decode) | `[checkpoint, epoch]`. Epochs 0 and 1: checkpoint 0. V1 epochs: `Epoch * (epoch - 1)`. From `V2.SwitchEpoch`: the round-based switch block (`GetCheckpointByEpochNumber`). A tag (`latest`, `pending`, `finalized`, `safe`) is the head's epoch (`GetCurrentEpochSwitchBlock`: `SwitchEpoch + round / Epoch` in V2). A failed lookup is `[0, epoch]`, not an error. The deployed Apothem and net2040 archives answer -32601, so no archive vector exists; the tests follow the pinned source |
