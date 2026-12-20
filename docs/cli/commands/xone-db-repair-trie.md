# xone db repair-trie

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Compare the stored TrieNodes rows with the rows rebuilt from HashedAccounts and HashedStorages and report each wrong, missing or stale row as JSON. Read-only unless --repair: then, only when the rebuilt root equals the head header's state root, rewrite the wrong and missing rows and delete the stale ones. The rebuild runs in a scratch database (about the size of the hashed state). Takes the datadir lock: the node must be stopped. Exit 1 when rows differ and --repair is not given, or when the hashed state does not give the head root. A datadir with no TrieNodes row and no trieroot marker keeps the trie in memory (--state.disk off): it is reported as memory_state with exit 0, and nothing is rebuilt or written. TrieNodes rows of an older layout (schema before 5, or legacy path keys) are refused.

Usage: xone db repair-trie [OPTIONS]

Options:
      --datadir <dir>


      --repair
          Write the fixes (default: report only).

      --workers <n>
          Rebuild threads (default the cores less one, at most 10).

      --scratch <dir>
          Directory under which the scratch database is made, as a child xone-repair-trie-<pid>.tmp (default <datadir>/xone). Only that child is removed at the end; the directory and its other files are kept.

  -h, --help
          Print help
```
