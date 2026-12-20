# xone pq vault sweep

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
vaultSweepPQ: sweep the vault balance to --sweep-to.

Usage: xone pq vault sweep [OPTIONS] --vault <addr> --sweep-to <addr> --owner-pk <hex|@file>

Options:
      --vault <addr>
          The PQOwnerVault address

      --sweep-to <addr>
          Destination of the balance

      --owner-pk <hex|@file>
          The owner PQ public key, hex or @file

      --scheme <id>
          Scheme id of the owner PQ key (default 0x2, ML-DSA-65)

          [default: 0x2]

      --signature <hex|@file>
          The owner PQ signature over the printed digest, hex or @file; without it the calldata carries an empty signature

      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

      --json
          Print one JSON object

  -h, --help
          Print help
```
