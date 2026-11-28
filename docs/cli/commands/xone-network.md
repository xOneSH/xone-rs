# xone network

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Private XDPoS network tools (issue #223).

Usage: xone network <COMMAND>

Commands:
  init        Write genesis.json, forks.json and per-node config.toml, node key, static nodes and masternode key for a local private network.
  shadowfork  Write a private network like init whose genesis holds the head state of a stopped source datadir (#2587): every account, its code and storage, except the protocol contracts, which come from the devnet genesis so the 0x88 candidate list names the local masternodes. New chain id; static peers only, no bootnodes. Refuses a running source (datadir lock) and chain ids 50 and 51. Every account and slot needs its stored preimage. To fork at an earlier block, unwind a copy of the source first (xone db unwind).
  up          Start every node of a generated private network as one workspace (#665). A failed process is reported in an aggregate result; the others stay running.
  status      Show which workspace nodes are running.
  down        Stop only the processes this workspace started. Data is retained unless --purge.
  help        Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
