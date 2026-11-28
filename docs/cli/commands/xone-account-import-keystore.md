# xone account import-keystore

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Copy an existing encrypted keystore file (V3) into the keystore unchanged, after checking it unlocks with --password and its address matches. No raw key needed; an address already present is refused.

Usage: xone account import-keystore [OPTIONS] <keystore-file>

Arguments:
  <keystore-file>


Options:
      --password <file>
          File whose first line is the password (mode 0600). Without it the password is typed at the terminal, hidden (twice for a new password); a non-terminal input needs this flag.

      --datadir <dir>


      --keydir <dir>
          Keystore directory (default <datadir>/keystore).

  -h, --help
          Print help
```
