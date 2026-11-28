# xone bench

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Offline benchmarks on a scratch datadir (--datadir and the network flags).

Usage: xone bench <COMMAND>

Commands:
  sync        Replay a geth block file (or a directory of era1 files, --chain) into the datadir as the follower imports (group commit, runs of 192 blocks) and print blocks/s, Mgas/s, bytes written per block and the per-stage time of the blocks --from..--to. Blocks below --from are imported untimed. With --witness.keep or --witness.precompute (memory state only) it then makes and keeps the witness of the last 64 blocks, after the timed import, and prints the time per witness and of debug_executionWitness for the head executed, from memory and from the datadir (#2614).
  big-block   Run heavy payloads built from real history (reth-bb, #2582): each payload is the transactions of --merge consecutive stored blocks, run as segments with their own headers on the earlier segments' state, then one state root over the merged diff. Checks every receipt and that root against the stored ones and prints Mgas/s, tx/s and the execute / state-root split per payload. Nothing is written; exit 1 on a mismatch.
  cold-sload  Execute blocks of cold SLOADs on a datadir written by xone db bloat (#2589): each block is calls that read slots no earlier block of the run read, up to the block gas limit. Every block runs on the head state and nothing is committed. Prints one JSON object: open time, p50/p99/max block time, Mgas/s, slots read and bytes read from disk. Takes its own --datadir; the network flags are not used.
  build       Build a block on the datadir's head many times and print p50/p99 build time, gas and transactions per block, and the time in pool selection, execution and state root (#2590). The pool is filled with signed transactions from generated senders funded in a read overlay; nothing is committed, so every iteration builds on the same parent from the same pool.
  help        Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
