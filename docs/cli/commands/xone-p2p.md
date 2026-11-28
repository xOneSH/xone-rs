# xone p2p

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
devp2p tools: node keys, enode URLs and a discovery-only bootnode (issue #178).

Usage: xone p2p <COMMAND>

Commands:
  key       Node key tools.
  header    Dial one peer, complete the eth Status of the chain, ask it for one block header (GetBlockHeaders) and print the decoded header as JSON with its hash and the response time (#2690). Exit 1 when the peer does not answer or does not have the block.
  body      Dial one peer, fetch the header of the block (by number or hash), then its body (GetBlockBodies), and print the transactions, uncles and withdrawals as JSON (#2690). Exit 1 when the peer does not answer or does not have the body.
  check     Probe the given peers once each and say why each is or is not usable: bad enode, unresolved name, port refused or unreachable, handshake failed, incompatible protocol, or ok (#660). Only the listed peers are dialled; nothing is written. Exit 0 when at least one peer is ok.
  bootnode  Run discv4 only (no chain, no RLPx) until killed, like geth cmd/bootnode.
  help      Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
