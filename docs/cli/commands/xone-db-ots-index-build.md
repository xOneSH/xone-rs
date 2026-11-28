# xone db ots-index build

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Build or rebuild the --ots.index database of a stopped datadir (<datadir>/xone/otsindex) so it covers block 1 to the head, instead of waiting for the background backfill at the next start. Keeps what is already covered: it adds the blocks above the covered range, then the blocks below it, and a rerun continues where an earlier run stopped. --rebuild drops every row first. Indexes the transaction senders, targets and log emitters of each block; with --ots.index.frames it also traces each block and indexes the from and to of every call frame, which needs the parent state of each block, so on a pruned datadir it stops at the first block it cannot trace and exits 1 (the blocks written before it stay). Changing --ots.index.frames drops the rows, as it does at node start. Prints progress to stderr, a summary line to stdout. The node must be stopped.

Usage: xone db ots-index build [OPTIONS]

Options:
      --datadir <dir>


      --ots.index.frames
          Also index call-frame from/to (internal calls, trace_filter), as the node flag of the same name.

      --rebuild
          Drop every row first and index all blocks again.

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis).

      --chainspec <file>
          Fork table of a private chain (as --chainspec).

  -h, --help
          Print help
```
