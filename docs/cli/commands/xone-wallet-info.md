# xone wallet-info

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Print the wallet_addEthereumChain (EIP-3085) descriptor of a running node after checking over its RPC that it serves the intended chain; a mismatch exports nothing (exit 2). Credentials, query and fragment never enter the exported URL.

Usage: xone wallet-info [OPTIONS]

Options:
      --rpc <url>
          The node's RPC, used only for the check: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)

          [default: http://127.0.0.1:8545]

      --public-url <url>
          The RPC URL the wallet should use (default: --rpc)

      --chain-id <n>


      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040, qnet]

  -h, --help
          Print help
```
