# xone bench big-block

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run heavy payloads built from real history (reth-bb, #2582): each payload is the transactions of --merge consecutive stored blocks, run as segments with their own headers on the earlier segments' state, then one state root over the merged diff. Checks every receipt and that root against the stored ones and prints Mgas/s, tx/s and the execute / state-root split per payload. Nothing is written; exit 1 on a mismatch.

Usage: xone bench big-block [OPTIONS] --from <block>

Options:
      --from <block>
          First block of the first payload (at least 1).

      --merge <k>
          Stored blocks per payload.

          [default: 4]

      --count <c>
          Payloads, one after another.

          [default: 1]

  -h, --help
          Print help
```
