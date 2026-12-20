# xone pq derive-seed

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Derive a deterministic curve-free ERC-8499 HKDF("HBKD/v1") post-quantum seed and restore fingerprint along the ERC-8517/8519 non-BLS path (m/5326/3600/<index>/0/<alg>). Refuses stateful leanXMSS restoration unless a valid EIP-8559 version 6 --interchange file is supplied. Prints only public metadata (path, scheme, fingerprint); never prints secret bytes.

Usage: xone pq derive-seed [OPTIONS] --seed-file <file>

Options:
      --seed-file <file>
          Hex or raw master seed file (at least 16 bytes)

      --scheme <name>
          PQ scheme: ml-dsa-65, slh-dsa-128s, or lean-xmss

          [default: ml-dsa-65]

      --index <n>
          Account/validator index

          [default: 0]

      --interchange <file>
          EIP-8559 version 6 interchange JSON file (required for stateful lean-xmss)

  -h, --help
          Print help
```
