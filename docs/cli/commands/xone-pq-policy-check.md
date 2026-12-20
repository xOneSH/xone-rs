# xone pq policy-check

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Check the xonePqPolicy row of a genesis file against this build's PQ scheme table with the same function the node runs at start: every scheme id known, no stateful account scheme, every scheme at or above minCategory, epoch-aligned activation heights in order, no pqOnly, never on chain id 50 or 51. Prints the policyHash and the row; exit 1 with the reason when the node would refuse it or the genesis has no row. Runs in every build.

Usage: xone pq policy-check <genesis.json>

Arguments:
  <genesis.json>
          Genesis file that carries config.xonePqPolicy

Options:
  -h, --help
          Print help
```
