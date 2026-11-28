# xone snapshot import

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Verify a snapshot against the pins and install it into an empty datadir; an interrupted run resumes. --seed fetches closed XSEG history chunks from one or more HTTP seeds first (#195).

Usage: xone snapshot import [OPTIONS] --datadir <dir>

Options:
      --datadir <dir>


      --in <file|url>
          Local snapshot file, or an https:// URL (http:// is only allowed on loopback). Required unless --seed or --fallback-providers is set.

      --download.max-size <size>
          Largest snapshot archive to download, in bytes or with a K, M, G or T suffix (default 2TiB); it applies when the server declares no length (a declared length is the limit otherwise).

      --fallback-providers <url>
          Allowlisted HTTPS checkpoint providers (#1201). Used when --in is omitted or that source is unavailable. Plaintext HTTP is only allowed on loopback.

      --checkpoint <0xhash>
          Pinned checkpoint hash. When set, only a provider that advertises this hash is accepted.

      --quorum <n>
          Minimum agreeing providers when no pin is set (default: majority of the allowlist).

      --discover
          Follow extra provider URLs advertised by the allowlist (off by default).

      --token-file <file>
          Bearer token and HMAC key used to verify a provider's signed manifest.

      --seed <url>
          HTTP seed base URL (repeatable). Chunks are assigned round-robin, verified by keccak256, and a seed that sends one bad chunk is dropped. Plaintext HTTP is only allowed on loopback.

      --checksum <sha256:hex>
          Required for a URL: SHA-256 of the completed file (sha256:<64 hex>). An interrupted download resumes into the same dest; a wrong checksum is refused.

      --pins <file>


      --staging <dir>
          Directory for the buffer of the chunks already checked (default: <datadir>/xone/snapshot.part). It may sit on another filesystem; a run with the same --staging resumes from it.

      --datadir.staging <dir>
          Same as --staging (issue #520).

      --max-age-cap <seconds>


      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040]

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis)

      --chainspec <file>
          Fork table of a private chain (as --chainspec)

  -h, --help
          Print help
```
