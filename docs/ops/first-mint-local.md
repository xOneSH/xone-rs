# First mint, local

What this proves: an xone producer seals blocks that a geth-XDC follower imports, on a private two-node loopback devnet, from V1 into V2, with the sign transactions geth expects, and a `kill -9` of the producer neither double-signs nor skips its next turn. **No public network, no real key**: the validator key is a throwaway made by `ops/devnet/gen.py` (`cast wallet new`), and `--mine` on chain id 50 (mainnet) is refused without `--mine.mainnet` (typed refusal `ProducerError::PublicNetwork`); since Gate D it is allowed on Apothem (51), where a real seat still needs the owner's approval. Gate E (a borrowed seat on net2040, then Apothem) needs the owner's mint approval and is not run here.

## Setup

- `xone` built from this branch; `geth-xdc` 1.17.10-xdc.21 built from the pin tree (`conformance/PIN`, `6fc8e8c2`).
- `ops/devnet/gen.py --short-epoch` makes the chain (`prove.sh` passes the flag; without it the epoch is mainnet's 900, and the supply, stake and reward are XDC mainnet's either way, [devnet.md section 4a](devnet.md#4a-tokenomics-xdc-mainnets-by-default)): the pinned devnet genesis with `epoch 30, gap 10`, V2 switch block 30 (`SwitchEpoch 1`), **one masternode** (the throwaway key) in the V1 checkpoint list and as the only candidate of the 0x88 contract. It also writes `forks.json`, the fork table for `xone --chainspec` (the node had only built-in networks; `--chainspec` takes the table of a private chain, refused for ids 50 and 51). The genesis hash is the same on both clients.
- Why the first epoch: the V1 double validation (M2) is assigned from checkpoint headers that are multiples of 900 (`double_validation.go`), so a short-epoch V1 chain cannot run past its first epoch; the devnet switches to V2 there.
- xone: `xone --datadir D --chainspec forks.json --override.genesis genesis.json --networkid 5551 --mine --keystore keystore.json --password password --port 30311 --nodiscover --nat extip:127.0.0.1`. geth: `--syncmode full --nodiscover --netrestrict 127.0.0.0/8`, `admin.addPeer(xone enode)` over IPC.
- `ops/devnet/prove.sh WORKDIR XONE GETH` runs it all and prints the transcript below.

## Transcript (prove.sh, 2026-11-12)

```
gen: {"address": "0xaa785fbef816aa01a9ad9c1d2090816f29782d7c", "genesis": "0x5d7702511b5c53ac67ff31c8079fdc66775e4d8438a02b1a0641dbc124600d7b", "stateRoot": "0xfa71e55dc6cb69abad36081cf952d4e5903da945
[00:35:53] start xone producer
[00:35:59] geth admin.addPeer(xone) -> true
[00:36:16] head 12 (V1)
[00:36:18] kill -9 xone (pid 3059021) in a V1 slot
[00:36:19] restarted xone (pid 3063294)
[00:37:07] head 38 (V2)
[00:37:09] kill -9 xone (pid 3063294) in a V2 round
[00:37:10] restarted xone (pid 3080871)
[00:37:54] geth head 59
--- xone producer log (lines of interest)
producer: validator 0xaA785fbEf816AA01A9Ad9C1d2090816f29782d7c, safety record at round 0
producer: validator 0xaA785fbEf816AA01A9Ad9C1d2090816f29782d7c, safety record at round 0
producer: finishing the block 14 that was being signed
producer: sign transaction 0xd9a8bee1e22bbe8c43381a28deea72d727d7739981e2b845c4a89db021c5fe40 for block 15
producer: sign transaction 0x29fa69c28124cd437b96ba35e113c7d2d2c422303a03972f3603b548b000d17d for block 30
producer: validator 0xaA785fbEf816AA01A9Ad9C1d2090816f29782d7c, safety record at round 9
producer: sign transaction 0x0e5b99479af64d0fa0791a672c677a5ab6edc184f76806963684d8eb49dfe4c7 for block 45
producer: block 60 (round 30) not produced: reward: no second epoch switch below block 60
--- every block number xone sealed, with the number of times: (must all be 1, or 2 when a restart finished a pending block)
59 heights sealed 1 time(s)
--- geth: head, V2 rounds, sign transactions in the chain
"block 16 to=0x..89 nonce=0 gas=200000 gasPrice=0\nblock 31 to=0x..89 nonce=1 gas=200000 gasPrice=0\nblock 46 to=0x..89 nonce=2 gas=200000 gasPrice=0"
"geth head=59 0x1dc256fddd924bb0fb35cfbaf6d75c989951d578a2a8e6096df63b742c9945bf"
--- xone head
producer: block 59 0x1dc256fddd924bb0fb35cfbaf6d75c989951d578a2a8e6096df63b742c9945bf sealed and sent
--- geth warnings about invalid blocks / bad blocks:
0
```

Reading it:

- 59 blocks sealed by xone, each height once, geth head 59 equal to xone's last sealed block hash; geth logged 0 invalid or bad blocks. Blocks 1 to 30 are V1 (block 30 is the V1 checkpoint and the switch block), 31 to 59 are V2 (rounds 1 to 29), each committed by the 3-chain rule one round later, by the node's own BFT machine: the producer's vote goes through the same safety unit.
- Sign transactions: blocks 15, 30 and 45 are sign blocks; the transactions are in geth's blocks 16, 31 and 46 (to 0x89, gas 200,000, gas price 0, nonces 0, 1, 2).
- **kill -9 in a V1 slot** (head 12, 0.9 s after block 13): the restart found `pending.rlp` (block 14 was written to disk, its seal decided and persisted, not yet imported), signed the same bytes again (the unit returns the same signature for the same intent), imported it and sent it: "finishing the block 14 that was being signed". No second block 14; the next turn (block 15) was on time.
- **kill -9 in a V2 round** (head 38): the record came back at round 9 and the producer continued at the next round. This kill landed between blocks, not in the short window between seal and import (milliseconds: a V2 block needs no wait), so the V2 pending path is covered by the same code and by the unit tests (`crates/xone-builder/tests/producer_unit.rs`: a restart keeps the mined round; a retry signs the same bytes), not by this transcript.
- The chain stops at block 59: the first V2 reward is at the second V2 epoch switch (block 60) and its window needs two earlier epoch switches (`reward::v2::locate`, geth `engine_v2_hooks.go:681-728`), which a chain with a single V1 checkpoint does not have. The producer logs `block 60 (round 30) not produced: reward: no second epoch switch below block 60` and does not seal an invalid block. On a chain with two V1 checkpoints before the switch this does not arise; with a short epoch that cannot be made here (see Why the first epoch).

## What is not covered

- The 72 h soak of Gate D, 4 to 14 validators, partitions: not run. The quiet window of ADR-010 section 8 applies here too (`ChainSpec::quiet_window`, 20 s on the devnets since the ADR-010 quiet window issue): the first signature comes that long after the node hears gossip; mainnet is refused.
- The leader-side sibling proposal after a timeout, and a validator that joins mid-V2: not tested on a devnet. The producer tick with a cold state cache at an epoch switch is recorded below.
- net2040 borrowed seat and Apothem: Gate E, owner approval needed.
- The V1 M2 co-signature after the first epoch, and the V1 penalty list before TIPSigning: not built in the producer (`producer.rs` refuses that era). The verifier has the rule (`spec/consensus/v1-penalties.md`). The checkpoint M2 list of more than one masternode is built, so a V2 switch at 900 (`network init --switch-block 900`) runs V1 to block 900 with any number of masternodes.


## Producer tick with a cold state cache

Measured on 16 November 2026 on a Linux build host (Linux 6.12.113+ x86_64), a `main` build (`xOneRS/v0.1.0`, built 15 Nov 2026, linux-x86_64, rustc1.94.0). No public network and no real key: `xone --dev` (chain id 1337, one throwaway validator from `--dev.seed`; the `--dev` quiet window is 0).

Command:

```
xone --dev --dev.period 1 --dev.seed 'cold598-#598' \
  --datadir <datadir> \
  --http --http.addr 127.0.0.1 --http.port 18545 \
  --authrpc.addr 127.0.0.1 --authrpc.port 18551 \
  --port 31303 --discovery.port 31304 --nodiscover --nat none --maxpeers 0
```

The `--dev` chain keeps the pinned devnet XDPoS numbers (epoch 900, gap 450, V2 from block 2700), so block 900 is the first V1 epoch switch. The node sealed up to that block in 899.3 s, was stopped (the in-memory warm-parent cache is empty at a restart), and was started again from the same datadir and seed.

```
state: head 900 loaded from the tables in 13 ms (memory, 900 blocks of changesets)
producer: round 901 skipped: cold-state (parent 0xd9390a83113c81d0fb9cd2fa467ca7c65f9de5ad34f5facff3d5e4d20898faba); prefetch is off the tick path
producer: block 901 0xcf1aa25ad5f10655bb1c62f03a22ae3853a887b592e98222baa764df33893072 sealed and sent (seal 0 ms, import 2 ms)
```

Reading it (times are IST Asia/Calcutta, 16 November 2026):

- Restart at 01:22:06.311. Head 900 (the epoch switch) was already canonical; the first eligible turn after the switch is block 901.
- The state of head 900 loaded from the tables in 13 ms.
- At 01:22:06.427 the first tick skipped round 901 with typed reason `cold-state` and started a prefetch off the tick path. It did not wait on the parent state.
- At 01:22:06.481, 54.0 ms later, the same round sealed (seal 0 ms, import 2 ms). The tick budget is one mine period (1 s) after slot open; 54.0 ms is inside it.
- The same skip-then-seal pattern held for the next three turns, each still inside the 1 s budget:

| Block | Skip (IST) | Seal (IST) | Skip to seal | Seal / import |
| --- | --- | --- | --- | --- |
| 901 | 01:22:06.427 | 01:22:06.481 | 54.0 ms | 0 ms / 2 ms |
| 902 | 01:22:07.032 | 01:22:07.086 | 54.1 ms | 0 ms / 2 ms |
| 903 | 01:22:08.039 | 01:22:08.092 | 53.1 ms | 0 ms / 1 ms |
| 904 | 01:22:09.045 | 01:22:09.250 | 205.7 ms | 0 ms / 2 ms |

A fifth skip (round 905) was logged at 01:22:10.002; the process was then stopped, so that turn has no seal time. The parent of the first skip is block 900 (`0xd9390a83113c81d0fb9cd2fa467ca7c65f9de5ad34f5facff3d5e4d20898faba`).

## Join bundle for a new follower

`ops/xone-join-bundle.sh export NETDIR BUNDLE [--host IP]` turns a `xone network init`
directory into a bundle of public files only: `genesis.json`, `forks.json`, `peers.txt` (enode
URLs) and a `MANIFEST` with the chain id, the genesis hash (from `xone checkconfig`) and a sha256
for every file. No node key or validator key is read into it. On the follower,
`import BUNDLE DIR --expect-genesis 0x…` (the hash from the network operator, over another
channel) checks every digest and recomputes the genesis hash. Only if all match does it write
`DIR` with `data/static-nodes.json` and a follower `config.toml` (no mining). An altered or
mismatched bundle writes nothing. Observed on 14 November 2026: a follower made this way
connected to all three nodes of a local network with the same genesis.
