# Shadow fork (`xone network shadowfork`, #2587)

This command makes a disposable private XDPoS network that starts from the head state of a stopped
mainnet, Apothem or other datadir. It has a new chain id and local masternode keys, so fork rules,
epoch switches and rewards run for real over real contracts and balances, and nothing reaches the
source network.

```
xone network shadowfork --source /data/apothem --out /data/sf --masternodes 4 --chain-id 7777
xone network up --out /data/sf
```

What it does:

1. Takes the source's datadir lock, so a running source is refused (its head would move during the
   read). Chain ids 50 and 51 are refused.
2. Reads the head state like `xone db dump`: every account with its balance, nonce, code and storage.
   Every account and slot needs its stored preimage, and a missing one stops the command.
3. Writes the files of `xone network init` (genesis.json, forks.json, and per node config.toml, a
   node key, static peers and `validator.key`). The genesis alloc is the source state plus the devnet
   protocol contracts: 0x88 lists the local masternodes as candidates (each its own owner, with a
   10,000,000 XDC cap), and the other protocol contracts and the funded dev account come from the
   devnet genesis, not the source. Nodes use static peers only, with no discovery and no bootnodes.

To fork at an earlier block, copy the source and unwind the copy first (`xone db unwind`).

## Disk and memory

The genesis is a JSON file that holds the whole source state, and each node loads it into memory
once when it first starts. That works for Apothem-sized and test states. For XDC mainnet, plan for
the JSON (several times the state size) and for one state copy per node.

## Not yet

- The fork rules come from the devnet table. To rehearse a candidate fork, edit `forks.json`
  before the first start, for example by setting the fork block.
- Mainnet-sized states. These need a genesis that installs state rows directly instead of JSON
  (hard links or reflinks of the source state per node).
- Imported keys. To mine, import `node<k>/validator.key` into a keystore, as for `network init`.
