# xone pq vault upload-kyc

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
vaultUploadKYCPQ: upload the KYC string of the vault's candidate on 0x88.

Usage: xone pq vault upload-kyc [OPTIONS] --vault <addr> --owner-pk <hex|@file>

Options:
      --vault <addr>
          The PQOwnerVault address

      --kyc <text>
          The KYC string

      --kyc-file <file>
          Read the KYC string from this file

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
