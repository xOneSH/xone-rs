# xone bench sync

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Replay a geth block file (or a directory of era1 files, --chain) into the datadir as the follower imports (group commit, runs of 192 blocks) and print blocks/s, Mgas/s, bytes written per block and the per-stage time of the blocks --from..--to. Blocks below --from are imported untimed. With --witness.keep or --witness.precompute (memory state only) it then makes and keeps the witness of the last 64 blocks, after the timed import, and prints the time per witness and of debug_executionWitness for the head executed, from memory and from the datadir.

Usage: xone bench sync [OPTIONS] <file|dir>

Arguments:
  <file|dir>


Options:
      --from <block>


      --to <block>


      --exec.backend <revm|evm2>
          Engine of the block executor's transactions. revm (default) as before; evm2 runs each plain EVM transaction on evm2 1.0.0 (needs a build with `--features evm2-backend`, a startup error otherwise). System calls, EIP-8141 frame transactions, traced runs and transactions evm2 refuses stay on revm; the counts are printed after the figures.

          [default: revm]
          [possible values: revm, evm2]

  -h, --help
          Print help
```
