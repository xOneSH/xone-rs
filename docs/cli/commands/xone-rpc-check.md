# xone rpc check

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Read-only check of an RPC endpoint before an application uses it: chain id (--network or --chain-id), client version, modules, and each required method probed without parameters. A wrong chain is exit 2; an unreachable endpoint or a missing required method is exit 1 and no ready report. Credentials in the URL are neither sent nor printed (#621).

Usage: xone rpc check [OPTIONS]

Options:
      --rpc <url>
          [default: http://127.0.0.1:8545]

      --chain-id <n>


      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040]

      --require <m1,m2>
          Methods the application needs (default: the usual read and send set)

  -h, --help
          Print help
```
