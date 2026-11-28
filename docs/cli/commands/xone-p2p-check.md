# xone p2p check

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Probe the given peers once each and say why each is or is not usable: bad enode, unresolved name, port refused or unreachable, handshake failed, incompatible protocol, or ok (#660). Only the listed peers are dialled; nothing is written. Exit 0 when at least one peer is ok.

Usage: xone p2p check [OPTIONS] [enode]...

Arguments:
  [enode]...
          enode URLs to probe

Options:
      --network <network>
          also probe this network's built-in bootnodes

          [possible values: mainnet, apothem, devnet, devnet551, net2040]

      --datadir <dir>
          also probe the datadir's static-nodes.json and trusted-nodes.json

      --timeout <seconds>
          deadline of each step of each probe

          [default: 5]

  -h, --help
          Print help
```
