# xone p2p header

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Dial one peer, complete the eth Status of the chain, ask it for one block header (GetBlockHeaders) and print the decoded header as JSON with its hash and the response time (#2690). Exit 1 when the peer does not answer or does not have the block.

Usage: xone p2p header [OPTIONS] --enode <enode> <number|hash>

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
