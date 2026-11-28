# xone account safety-export

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write an EIP-3076-style XDC slashing-protection interchange document (`xdc-1`) from the datadir's signer safety record. No private keys or passwords are included.

Usage: xone account safety-export [OPTIONS] <file>

Arguments:
  <file>
          Path of the interchange JSON file to write (mode 0600).

Options:
      --address <address>
          Expected signer identity; a mismatch is refused.

      --datadir <dir>


      --keydir <dir>
          Keystore directory (default <datadir>/keystore).

  -h, --help
          Print help
```
