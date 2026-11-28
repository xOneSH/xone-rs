# xone account verify-backup

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Check that a keystore file (a backup) unlocks with its password and holds the expected address. Decrypts in memory only; writes no key file, safety record or transaction.

Usage: xone account verify-backup [OPTIONS] <keystore-file>

Arguments:
  <keystore-file>


Options:
      --password <file>
          File whose first line is the password (mode 0600). Without it the password is typed at the terminal, hidden (twice for a new password); a non-terminal input needs this flag.

      --address <address>
          Expected address; a different key fails.

  -h, --help
          Print help
```
