# xone pq v05

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Read-only, in every build: the v0.5 standalone PQRegistry 0x...009b of a running chain at one block: slot-0 configuration (epochLen, gapLen, freezeBlock, deadline1Block), latestCommittedEpoch, and the v0.5 migration stage from eth_getPqMigrationStage (unknown on a node that does not serve it). With --address, that address's owner and voter PQ key hashes, candidate record (active, pending, retired, effective key for the epoch), nonce, PQOwnerVault and Exit Path 2 nonce. With --epoch or --keys-root, the PQKeysRoot of that epoch (default latestCommittedEpoch). With --key-hash, whether that key hash is retired. Exit 2 when the node cannot be read or has no PQRegistry at 0x...009b.

Usage: xone pq v05 [OPTIONS]

Options:
      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

      --block <number|latest>
          Block to read, decimal or 0x hex (default latest); every read is pinned to it

      --address <addr>
          Also read this owner, voter or candidate address

      --epoch <n>
          Epoch for the effective candidate key and PQKeysRoot (default latestCommittedEpoch)

      --keys-root
          Also read the PQKeysRoot of the epoch

      --key-hash <hash>
          Also report whether this key hash is in retiredKeys

      --json
          Print one JSON object

  -h, --help
          Print help
```
