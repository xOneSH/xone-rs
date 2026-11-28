# xone account delete

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Remove one keystore file after a verified backup, only when the node is stopped. Default is a dry run; --apply performs the removal. The signer safety record is not touched.

Usage: xone account delete [OPTIONS] --address <address> --backup <dir>

Options:
      --address <address>
          Exact account to remove; no default, no prefix match.

      --backup <dir>
          Directory made by `account export`; it is verified against its manifest and must contain this address's current key file.

      --apply
          Actually remove the key file. Without this flag the command only reports what it would do.

      --datadir <dir>


      --keydir <dir>
          Keystore directory (default <datadir>/keystore).

  -h, --help
          Print help
```
