# xone import-era-cl

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Import post-merge history from consensus-layer .era files (<network>-<era>-<root>.era, as served by beacon-node era mirrors) in a directory into the datadir of an Ethereum network (--chain). The execution payload of each signed beacon block is rebuilt into an execution block whose hash must match the payload's block hash and link to its parent; each block then goes through the node's block validation and durable commit. Beacon signatures and states are not checked. Pre-merge slots carry no execution payload and are skipped.

Usage: xone import-era-cl [OPTIONS] <dir>

Arguments:
  <dir>


Options:
      --from <block>


      --to <block>
          Last block included (0 or omitted: no bound).

  -h, --help
          Print help
```
