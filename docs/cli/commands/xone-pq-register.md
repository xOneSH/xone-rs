# xone pq register

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Register the validator's three ML-DSA-65 role keys (seal, vote, timeout) in the PQ role-key registry 0x...5051 of a running chain: read targetEpoch(), sign each proof of possession, send register(role, key, pop) from the ECDSA key, wait for the receipts and read the records back (MATCH per role). A role already registered is skipped. Registry calls pass --rpc.txfeecap on a PQ chain.

Usage: xone pq register [OPTIONS] --keystore <file> --password <file> --pq.keyfile <file>

Options:
      --keystore <file>
          ECDSA keystore of the validator (the sender)

      --password <file>
          Password file of the ECDSA keystore and the PQ keystores

      --pq.keyfile <file>
          The <prefix>-seal.json ML-DSA-65 keystore (0600); its -vote.json and -timeout.json siblings are read too, as --mine.pq-key

      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

  -h, --help
          Print help
```
