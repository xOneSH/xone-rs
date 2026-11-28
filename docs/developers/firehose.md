# Firehose (`--vmtrace firehose`, #2665)

`xone --vmtrace firehose` prints the StreamingFast Firehose 3.0 console protocol on stdout, so a `firehose-ethereum` reader can run xone as its node:

```
FIRE INIT 3.0 xone <version>
FIRE BLOCK <num> <hash> <parent num> <parent hash> <lib> <timestamp ns> <base64 sf.ethereum.type.v2.Block>
```

To write the lines to a file instead of stdout, use `--vmtrace.jsonconfig '{"path":"/data/firehose.log"}'`.

## How it works

Each canonical block is executed again on a background thread, with the call tracer (with logs) and the prestate tracer in diff mode. Import never waits for this thread.
If the queue of 1024 blocks is full, a block is dropped and counted in `xone_firehose_blocks_dropped_total`. Printed blocks are counted in `xone_firehose_blocks_total`.
`lib` is the XDPoS committed block. When there is none yet, it is the block number minus 200, as in geth's tracer.

## What each block holds

- The header, the uncles and the withdrawals.
- For each transaction: its fields and receipt.
- Each transaction's call tree, with type, caller, address, value, gas, input, output, failure and revert state, and logs.
- The balance, nonce, storage and code changes of each transaction, attached to its root call.
- Ordinals that follow execution order.

## Limits compared with the reference (streamingfast/go-ethereum `firehose-fh3.0`)

- State changes are attached to the root call, not to the call that made them, and their reason is `REASON_UNKNOWN`.
- Gas changes, keccak preimages, system calls and block-level balance changes (XDPoS rewards, withdrawals) are not emitted.
- `executed_code` is set for calls to an account that has code in the parent state or that the block created.

Every line was checked with protoc against `proto/sf/ethereum/type/v2/type.proto` of streamingfast/firehose-ethereum: each `FIRE BLOCK` payload of a `--dev` chain decodes, and its number and hash match the line.
