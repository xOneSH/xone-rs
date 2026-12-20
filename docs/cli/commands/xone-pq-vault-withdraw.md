# xone pq vault withdraw

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
vaultWithdrawAndSweepPQ: withdraw one 0x88 stake record into the vault and sweep it to --sweep-to.

Usage: xone pq vault withdraw [OPTIONS] --vault <addr> --withdraw-block <n> --withdraw-index <n> --sweep-to <addr> --owner-pk <hex|@file>

Options:
      --vault <addr>
          The PQOwnerVault address

      --withdraw-block <n>
          Block of the stake record

      --withdraw-index <n>
          Index of the stake record

      --sweep-to <addr>
          Destination of the withdrawn balance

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
