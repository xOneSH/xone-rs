# xone pq migration-check

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Read-only per-address post-quantum ECDSA-closure rehearsal: queries xone_pqAccountStatus, verifies code/nonce consistency at the requested block, and prints expected vs actual closure for classical transactions, EIP-7702 authorizations, and ECRECOVER without sending any transaction.

Usage: xone pq migration-check [OPTIONS] --address <addr>

Options:
      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

      --address <addr>
          Address to check

      --block <n>
          Block number (decimal or 0x hex) or tag (latest)

          [default: latest]

      --require-closed
          Exit non-zero unless verdict is old-path-closed

  -h, --help
          Print help
```
