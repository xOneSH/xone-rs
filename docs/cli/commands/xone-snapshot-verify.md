# xone snapshot verify

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Verify a snapshot against the pins (anchor, checksums, trailer, proofs, state root) and install nothing. Touches no datadir; exit 0 only when every check passes.

Usage: xone snapshot verify [OPTIONS] --in <file|url> --pins <file> --network <network>

Options:
      --in <file|url>
          Local snapshot file, or an https:// URL (http:// is only allowed on loopback).

      --checksum <sha256:hex>
          Required for a URL: SHA-256 of the completed file (sha256:<64 hex>). An interrupted download resumes into the same dest; a wrong checksum is refused.

      --pins <file>


      --staging <dir>
          Directory for the temporary copy of the chunks read (default: the system temporary directory).

      --max-age-cap <seconds>


      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040, qnet]

  -h, --help
          Print help
```
