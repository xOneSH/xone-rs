# xone snapshot checkpoint

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Query an allowlist of HTTPS checkpoint providers, compare their signed anchors, and print the pinned or quorum-matching checkpoint (#1201). Dynamic discovery is off by default. A health response alone cannot select a checkpoint.

Usage: xone snapshot checkpoint [OPTIONS] --fallback-providers <url>

Options:
      --fallback-providers <url>
          Allowlisted HTTPS provider base URL (repeatable). Plaintext HTTP is only allowed on loopback.

      --checkpoint <0xhash>
          Pinned checkpoint hash.

      --quorum <n>
          Minimum agreeing providers when no pin is set (default: majority of the allowlist).

      --discover
          Follow extra provider URLs advertised by the allowlist (off by default).

      --token-file <file>
          Bearer token and HMAC key used to verify a provider's signed manifest.

  -h, --help
          Print help
```
