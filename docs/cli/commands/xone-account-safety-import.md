# xone account safety-import

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Import an XDC slashing-protection interchange document into the datadir's signer safety record. Wrong genesis roots and lower history are refused; a successful import never weakens existing watermarks. Stop the node first.

Usage: xone account safety-import [OPTIONS] <file>

Arguments:
  <file>
          Path of the interchange JSON file to read.

Options:
      --address <address>
          Signer identity to import when the document lists several.

      --datadir <dir>


      --keydir <dir>
          Keystore directory (default <datadir>/keystore).

  -h, --help
          Print help
```
