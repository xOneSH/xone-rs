# xone pq send

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Sign and send one type 0x50 transaction on a PQ devnet from the account of the ECDSA --keystore with its PQ --key (any scheme xone pq account-keygen makes). The account's entry in the registry 0x...5050 picks the mode: none sends mode 0, which registers the key; the same key sends mode 1; another key is refused. The registry entry and the nonce are read at the pending block (the head state on a node that builds no pending block). The secp256k1 part signs keccak256(M_c), the PQ part M_c || sender (pure, empty context); the encoding, the recovered sender and the devnet verifier of the scheme are checked before the send. Waits for the receipt and fails unless its status is 0x1. Refused on chain ids 1, 50 and 51.

Usage: xone pq send [OPTIONS] --keystore <file> --password <file> --key <file> --to <address>

Options:
      --keystore <file>
          ECDSA keystore of the account (the sender)

      --password <file>
          Password file of the ECDSA keystore and the PQ key

      --key <file>
          The PQ account key (xone-pq-2, mode 0600)

      --scheme <id|name>
          Refuse to send unless the key is of this scheme

      --to <address>
          Recipient

      --value <wei>
          Amount in wei, decimal or 0x hex (default 0)

      --data <hex>
          Call data (default empty)

      --gas <n>
          Gas limit (default: eth_estimateGas of the 0x50 call plus a fifth)

      --max-fee <wei>
          maxFeePerGas (default: eth_gasPrice)

      --priority-fee <wei>
          maxPriorityFeePerGas (default: the fee cap)

      --no-wait
          Print the hash and do not wait for the receipt

      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

  -h, --help
          Print help
```
