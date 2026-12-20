# xone invariants

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Check the rules of the XDC system contracts (0x88 validator, 0x89 block signer, 0x90 randomize) at one block through view calls over a node's RPC; each rule has an ID and its contract source and is reported pass or fail with the values read. Exit 1 when one fails, 2 when the node cannot be read.

Usage: xone invariants [OPTIONS]

Options:
      --rpc <url>
          The node RPC: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)

          [default: http://127.0.0.1:8545]

      --block <number|hash|tag>
          The block to check; its hash pins every read

          [default: latest]

      --json
          Print one JSON object

  -h, --help
          Print help
```
