# xone p2p body

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Dial one peer, fetch the header of the block (by number or hash), then its body (GetBlockBodies), and print the transactions, uncles and withdrawals as JSON (#2690). Exit 1 when the peer does not answer or does not have the body.

Usage: xone p2p body [OPTIONS] --enode <enode> <number|hash>

Arguments:
  <number|hash>
          block number, or 0x block hash

Options:
      --enode <enode>
          the peer to ask

      --chain <name>
          Ethereum network of the peer

          [possible values: mainnet, sepolia, hoodi]

      --network <name>
          XDC network of the peer (default mainnet)

          [possible values: mainnet, apothem, devnet, devnet551, net2040]

      --timeout <secs>
          deadline of each step

          [default: 10]

      --rlp
          also print the RLP as hex

  -h, --help
          Print help
```
