# Controlling block production on `xone --dev` (#672)

A `--dev` node (chain 1337) serves these methods on each RPC transport it has enabled. Other nodes
do not register them.

| Method | Params | Result |
|---|---|---|
| `evm_setAutomine` | `[false]` or `[true]` | `true`. `false` stops the node from proposing blocks on its own. |
| `evm_mine` | `[]` or `[count]` (1..=1000, number or hex) | `"0x0"` once `count` new blocks of this node are on the head. |
| `evm_increaseTime` | `[seconds]` (at most one year per call) | the total offset in seconds; every later block time moves forward by it (#738). |
| `evm_setNextBlockTimestamp` | `[unix seconds]` | `true`; the next block gets exactly this time and later blocks continue from it. It must be at least the mine period after the head (#738). |
| `anvil_dropTransaction` | `[hash]` | the hash when the pool held it, `null` when not; an error for a mined transaction, which stays (#744). Later nonces of the same sender become queued. |
| `anvil_dropAllTransactions` | `[]` | how many transactions were removed from the pool (#744). |
| `xone_devMiningStatus` | `[]` | `{automine, pending, sealed, timeOffset, nextTimestamp}` |

```sh
curl -s -H 'content-type: application/json' localhost:8545 \
  -d '{"jsonrpc":"2.0","id":1,"method":"evm_setAutomine","params":[false]}'
curl -s -H 'content-type: application/json' localhost:8545 \
  -d '{"jsonrpc":"2.0","id":1,"method":"evm_mine","params":[3]}'
```

The XDPoS timing rules still apply. Consecutive blocks are at least the mine period apart, so
`evm_mine` with `count` blocks takes about `count` periods. A block that was being sealed when
automine was turned off can still land. If the transport's request deadline passes first, the
call fails and the blocks it asked for stay queued (`pending`); they are made anyway. Turning
automine back on resumes normal production. Consensus rules, the safety record and the block
format are unchanged: a paused producer only stops proposing.

The clock only moves forward, and block times always stay valid for XDPoS (at least the parent
time plus the period). Only the dev node's producer uses the moved clock.

A dropped transaction is gone from `eth_getTransactionByHash` and the `txpool_*` methods. No
event is sent for it: a `newPendingTransactions` subscriber that already saw its hash sees
nothing more, as for a replaced transaction.

Not yet supported: snapshots and reverts, state overrides and impersonation. Each has its own
issue.

## Transaction order (`--dev.order`)

`--dev.order fees` (default) packs blocks by tip, like a real producer. `--dev.order fifo` packs
them in arrival order instead, so tests get deterministic ordering regardless of gas price. Each
sender's nonces still go in order, and transactions below the base fee are still left out. The
option is refused without `--dev`.

## Fixture allocations (`--dev.alloc`)

`--dev.alloc fixture.json` merges a geth-style `alloc` object into the dev genesis before its hash
is computed:

```json
{ "0x1111111111111111111111111111111111111111":
  { "balance": "0x2a", "nonce": "7", "code": "0x6001600055", "storage": { "0x01": "0x05" } } }
```

Code, storage, nonce and balance are readable over RPC from block 0. The file is checked whole
before the datadir is created: at most 4 MiB, 1000 accounts, 49152 code bytes and 10000 slots per
account, and no entry may replace a protocol contract, a validator or a funded account. The same
fixture (with the same `--dev.seed`, accounts and period) gives the same genesis hash; the banner
and the connection file (`allocDigest`) carry the keccak digest of the file.

## Snapshots (`evm_snapshot`, `evm_revert`)

`evm_snapshot` records the head and returns an id; `evm_revert(id)` takes the chain back to it
(state, nonces, balances) and returns `true`, or `false` for an unknown or used id. The snapshot
and all later ones are used up. Transactions of the removed blocks do not return to the pool.
The producer seals the same heights again with a new, empty safety record: the dev key exists
only in this process, so the abandoned blocks exist nowhere else. Limits: only while the chain
is V1 (below block 2700) and within the retained state window.

## Reset (`anvil_reset`)

`anvil_reset()` takes the node back to its genesis fixture: the chain to block 0 (the
`--dev.alloc` and funded accounts as at start), the pool emptied, snapshots, time offset and
next timestamp cleared, automine on. Fork options are refused. Same limits as `evm_revert`.

## Anvil and Hardhat names (#2240)

The same dev registry also answers the Anvil and Hardhat names of these controls.

| Method | Same as / result |
|---|---|
| `anvil_setAutomine` | `evm_setAutomine` |
| `anvil_increaseTime` | `evm_increaseTime` |
| `anvil_setNextBlockTimestamp` | `evm_setNextBlockTimestamp` |
| `anvil_snapshot`, `anvil_revert` | `evm_snapshot`, `evm_revert` |
| `hardhat_reset` | `anvil_reset` |
| `hardhat_dropTransaction`, `hardhat_dropAllTransactions` | the `anvil_` drops |
| `anvil_mine`, `hardhat_mine` | `[count?]`: `null` once `count` blocks (default 1) are on the head. A non-zero interval is refused; call `evm_increaseTime` between calls. |
| `anvil_getAutomine`, `hardhat_getAutomine` | whether automine is on |
| `anvil_removePoolTransactions` | `[address]`: drops every pool transaction of the sender; `null` |
| `anvil_setTime`, `evm_setTime` | `[unix seconds]`: moves the dev clock to that time; the new offset. The clock never goes back. |
| `anvil_getGenesisTime` | the genesis block time |
| `anvil_getIntervalMining` | the mine period in seconds |
| `anvil_rollback` | `[depth?]` (default 1): the chain back by `depth` blocks, as `evm_revert` (V1 part only) |
| `anvil_reorg` | `[depth, [[tx, blockOffset], ...]?]`: back `depth` blocks, then `depth` new blocks; each tx (raw hex, or an object sent unsigned) goes into the block at its offset |
| `eth_sendUnsignedTransaction` | `[tx]`: `eth_sendTransaction` from any `from`, impersonated for that call |
| `anvil_dealERC20` / `anvil_setERC20Balance` | `[owner, token, amount]`: finds the balance mapping slot (probe with a state override, Solidity and Vyper layouts, base slots 0-127) and writes it for the next block; error, nothing written, when no slot answers |
| `anvil_setERC20Allowance` | `[owner, spender, token, amount]`: the same for the allowance mapping |
| `anvil_setMiningPaused` / `anvil_getMiningPaused` | `[bool]`: automine off / on |
| `hardhat_dumpState`, `hardhat_loadState`, `hardhat_autoImpersonateAccount`, `anvil_setNextBlockPrevRandao` | aliases of the `anvil_*` methods and of `hardhat_setPrevRandao` (#2600) |
| `anvil_metadata`, `hardhat_metadata` | `{clientVersion, chainId, instanceId, latestBlockNumber, latestBlockHash, forkedNetwork}`; Anvil's also has `snapshots` |
| `anvil_nodeInfo` | head number, time and hash, and `environment` `{baseFee, chainId, gasLimit, gasPrice}` |
| `anvil_setMinGasPrice`, `hardhat_setMinGasPrice` | the pool's minimum tip; `null` |
| `anvil_setBlockGasLimit`, `evm_setBlockGasLimit` | sets the producer's gas floor and ceiling; `true` |
| `anvil_mine_detailed` | `[count?]`: as `anvil_mine`, answering the new blocks with full transactions (#2269) |
| `anvil_dumpState` | the head state as Anvil's `SerializableState` (`accounts` with `nonce`, `balance`, `code`, `storage`), gzip, hex. At most 10,000 accounts. |
| `anvil_loadState` | `[bytes]`: a dump (gzip or plain JSON) queued as state fixtures, so it is in the next block (see below); `true` |
| `anvil_autoImpersonateAccount` | `[bool]`: every `eth_sendTransaction` sender is impersonated; `anvil_reset` turns it off. |
| `anvil_setBlockTimestampInterval` | `[seconds]`: each later block is that long after its parent; not below the mine period |
| `anvil_removeBlockTimestampInterval` | `true` when an interval was set |
| `anvil_enableTraces`, `anvil_setLoggingEnabled`, `hardhat_setLoggingEnabled` | accepted without effect (`enableTraces` does nothing in Anvil either; the node log follows `--verbosity` and `admin_changeLogLevel`); `null` |

`eth_sendTransaction` (impersonated senders): an omitted `gas` is estimated on the head, an omitted
price is the suggested price (`eth_gasPrice`). The node signs nothing: the transaction carries the dummy
signature `r = s = 1`, and the dev chain records its signing hash with the impersonated account,
so it executes, and is shown and traced, as that account (#2270). The record is saved with the
fixture patches (`producer/dev_senders.json`), so a chain resumed with `--dev.seed` reads the same
senders. No other node records or reads one.

Refused with a reason, because an XDPoS dev chain fixes them at start: `anvil_setCoinbase` and
`hardhat_setCoinbase` (the validator key), `anvil_setChainId` (genesis),
`anvil_setIntervalMining` and `evm_setIntervalMining` (`--dev.period`), and
`anvil_setNextBlockBaseFeePerGas` and `hardhat_setNextBlockBaseFeePerGas` (chain rules), `anvil_setRpcUrl`
(the fork source is fixed by `--dev.fork`), and `hardhat_setPrevRandao` (XDPoS headers carry no
randomness).

## State fixtures (#2257)

`anvil_setBalance`, `anvil_setNonce` (also `evm_setAccountNonce`), `anvil_setCode` and
`anvil_setStorageAt` (and the `hardhat_*` names) change chain state in the **next block**. The
producer applies the pending values before that block's first transaction, as an irregular state
change of the block, so its state root covers them. A zero storage value clears the slot.
`anvil_addBalance` adds to the balance the account has when the block applies it, or to a balance
set earlier in the same batch. Until that block, `eth_getBalance` and the other reads at `latest`
return the old values; with automine on, that is at most one `--dev.period`. Each setter returns
the digest of the pending fixtures.

The patches are kept in the producer directory (`producer/dev_patches.json`). A `--dev.seed`
resume loads them, so patched blocks trace and execute again the same way. `evm_revert`,
`anvil_rollback` and `anvil_reset` drop the patches of the blocks they take away. The patches exist
only on the dev node that made them, and nothing applies them on any other node.

## Fork at a transaction (`--dev.fork-tx`, #2602)

`xone --dev --dev.fork <url> --dev.fork-tx <hash>` pins the parent of the transaction's block.
At start, xone runs the earlier transactions of that block on the pinned state, with the source chain's rules (XDC fee routing, special transactions and precompiles) and the block's own environment.
It then compares each receipt with the source's `eth_getTransactionReceipt` (status, gas used, cumulative gas, logs). The first difference stops the start and names the transaction.
After that, RPC reads and `eth_call` see the state just before the transaction. Add `--dev.fork-tx-after` to see the state just after it.

The source must serve `debug_getRawBlock` (or `debug_getBlockRlp`), `eth_getTransactionByHash` and `eth_getTransactionReceipt`.
The transaction is stored in `dev/fork.json`, so a restart reuses it, and a different transaction on the same datadir is refused.
The source chain must be a built-in one (XDC mainnet, Apothem, the XDC devnets, or Ethereum mainnet, Sepolia or Hoodi).
Block-end operations (rewards, withdrawals, system calls) do not run, because they come after the last transaction.
