# xone db dump

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write the head state as geth dump --iterative JSONL, the input of xone init-state (#2688): a {"root"} line, then one account per line in hashed-key order with balance, nonce, root, codeHash, code and storage. Keyed by address and slot where the preimage is stored, else by the hashed key. Read-only; one read transaction (stop the node for a large state).

Usage: xone db dump [OPTIONS]

Options:
      --datadir <dir>


      --out <file>
          Write here instead of stdout.

      --start <hash>
          First hashed account key (from the next: line of an earlier run).

      --limit <n>
          Stop after n accounts and print the next key; 0 or unset is no limit.

      --nocode
          Leave out contract code.

      --nostorage
          Leave out storage.

  -h, --help
          Print help
```
