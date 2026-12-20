# xone pq revoke

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Revoke one role key of the validator (seal, vote or timeout) in the PQ role-key registry 0x...5051 of a running chain, for a lost or stolen key: the current key of the role signs revoke(role, auth), the ECDSA key sends it, and the key stops counting from targetEpoch(). The candidate and its other role keys are unchanged; a revoked role stays revoked. A role already revoked is reported and nothing is sent. Registry calls pass --rpc.txfeecap on a PQ chain.

Usage: xone pq revoke [OPTIONS] --keystore <file> --password <file> --pq.keyfile <file> --role <role>

Options:
      --keystore <file>
          ECDSA keystore of the validator (the sender)

      --password <file>
          Password file of the ECDSA keystore and the PQ keystores

      --pq.keyfile <file>
          The <prefix>-seal.json ML-DSA-65 keystore (0600); the key of --role is read from it or its -vote.json and -timeout.json siblings

      --role <role>
          The role whose current key is revoked

          [possible values: seal, vote, timeout]

      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

  -h, --help
          Print help
```
