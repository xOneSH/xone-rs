# xone wait-ready

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Wait for a running node to be ready (RPC up, right network, not syncing) with a deadline; exit 0 ready, 1 timeout, 2 wrong network.

Usage: xone wait-ready [OPTIONS]

Options:
      --rpc <url>
          The node RPC: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)

          [default: http://127.0.0.1:8545]

      --readyz <url>
          Also require this /readyz endpoint to answer 200

      --chain-id <n>


      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040, qnet]

      --timeout <secs>
          [default: 300]

      --interval <secs>
          [default: 2]

      --json
          Print the final status as one JSON line

  -h, --help
          Print help
```
