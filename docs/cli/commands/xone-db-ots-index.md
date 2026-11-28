# xone db ots-index

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
The address-appearance index behind --ots.index (#2663).

Usage: xone db ots-index <COMMAND>

Commands:
  build  Build or rebuild the --ots.index database of a stopped datadir (<datadir>/xone/otsindex) so it covers block 1 to the head, instead of waiting for the background backfill at the next start. Keeps what is already covered: it adds the blocks above the covered range, then the blocks below it, and a rerun continues where an earlier run stopped. --rebuild drops every row first. Indexes the transaction senders, targets and log emitters of each block; with --ots.index.frames it also traces each block and indexes the from and to of every call frame, which needs the parent state of each block, so on a pruned datadir it stops at the first block it cannot trace and exits 1 (the blocks written before it stay). Changing --ots.index.frames drops the rows, as it does at node start. Prints progress to stderr, a summary line to stdout. The node must be stopped.
  help   Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
