# xone db inspect-trie

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Shape of the persisted state tries (#525), read-only and streamed: account-trie nodes per depth with their bytes, storage-trie totals, and the contracts with the largest storage tries. Memory is bounded by --top whatever the state size; works while the node runs.

Usage: xone db inspect-trie [OPTIONS]

Options:
      --datadir <dir>


      --top <n>
          Contracts ranked by storage-trie bytes

          [default: 20]

      --json
          One JSON document instead of the table

  -h, --help
          Print help
```
