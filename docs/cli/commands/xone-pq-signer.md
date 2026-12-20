# xone pq signer

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
The reference remote signer for --signer.remote on a PQ devnet: one process holds the validator's ECDSA key and its three ML-DSA-65 role keys (seal, vote, timeout) and serves the signing envelope on a Unix socket (mode 0600, in a directory of this user closed to others). It signs secp256k1 for the node's domains and ML-DSA-65 only for xone/vote-v2, xone/timeout-v2 and xone/seal-v2, under one fence persisted in --state-dir. The node then runs with --signer.remote unix:<socket> and no --mine.pq-key. Refused on chain ids 1, 50 and 51.

Usage: xone pq signer [OPTIONS] --keystore <file> --password <file> --pq.keyfile <file> --socket <path> --state-dir <dir> --chainid <n>

Options:
      --keystore <file>
          ECDSA keystore of the validator

      --password <file>
          Password file of the ECDSA keystore and the PQ keystores

      --pq.keyfile <file>
          The <prefix>-seal.json ML-DSA-65 keystore (0600); its -vote.json and -timeout.json siblings are read too, as --mine.pq-key

      --socket <path>
          Unix socket to serve; its directory must belong to this user and be closed to group and others

      --state-dir <dir>
          Directory of the fence file (created 0700)

      --chainid <n>
          Chain id of the devnet, as the operator types it; 1, 50 and 51 are refused. The signer does not check it against the node: the guard is the node, which reads no PQ keys from a remote signer on chain ids 50 and 51

      --init-fence
          First start only: write a fence file at 0 when there is none

  -h, --help
          Print help
```
