# xone pq exit-path2

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Build the requestExitPath2 calldata for PQRegistry 0x...009b (Exit Path 2 of a legacy 0x88 owner after the ECDSA freeze) and print the digest the owner's PQ key signs (tag XDC-PQ-V05-EXIT-PATH2, with the current exit nonce of the owner). Reads only; holds no key and sends nothing. Anyone may relay the signed calldata. Reports when the owner key does not match ownerPqHash or the registry is not frozen yet.

Usage: xone pq exit-path2 [OPTIONS] --legacy-owner <addr> --candidate <addr> --action <resign|withdraw> --sweep-to <addr> --owner-pk <hex|@file>

Options:
      --legacy-owner <addr>
          The legacy 0x88 owner whose PQ owner key authorises the exit

      --candidate <addr>
          The candidate the exit applies to

      --action <resign|withdraw>
          resign (0x88 resign of the candidate) or withdraw (0x88 withdraw of one stake record)

          [possible values: resign, withdraw]

      --sweep-to <addr>
          Destination of the withdrawn balance; not the zero address

      --withdraw-block <n>
          withdraw: block of the stake record (default 0)

      --withdraw-index <n>
          withdraw: index of the stake record (default 0)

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
