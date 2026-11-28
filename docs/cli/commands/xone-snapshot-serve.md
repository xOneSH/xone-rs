# xone snapshot serve

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Serve a finalized snapshot and its signed manifest over HTTP, with a bearer token, Range resume and a concurrent-download limit (#1199). Plaintext is allowed only on loopback.

Usage: xone snapshot serve [OPTIONS] --in <file> --listen <addr> --token-file <file> --chain-id <id> --anchor <n=0xhash> --state-root <0xhash>

Options:
      --in <file>
          Finalized .xsnap file to serve.

      --listen <addr>
          Listen address, for example 127.0.0.1:9780.

      --token-file <file>
          Bearer token and HMAC key (one line).

      --chain-id <id>


      --anchor <n=0xhash>
          Anchor number and hash, <number>=<0x hash>.

      --state-root <0xhash>


      --pins <file>


      --max <n>
          Concurrent /snapshot downloads (default 2).

  -h, --help
          Print help
```
