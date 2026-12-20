# Private devnet: genesis, masternodes, followers and upgrades

How to make a private XDPoS network with `xone network init`, where its genesis and fork table come from, how to start the masternodes and join non-validator followers, and how its upgrade schedule compares with XDC mainnet. This runs locally only. No public network, no real key. `--mine` is refused on chain id 50.

## 1. Make the network

```
xone network init --out NET --masternodes 3 --period 2 --chain-id 5578 --base-port 30561 --v2 --upgrades mainnet \
  --treasury 0x<an address you hold>
```

| Flag | Default | Meaning |
|---|---|---|
| `--masternodes` | 4 | 1 to 100. Each gets a fresh validator key and node key. |
| `--period` | 2 | Block period in seconds (XDPoS `period` and V2 `minePeriod`). |
| `--chain-id` | 1337 | Use your own chain id. Never 50 or 51. |
| `--base-port` | 30303 | node k listens on p2p `base-port + k - 1`. |
| `--v2` | off | V2 from the genesis block (`switchBlock` 0). Same as `--switch-block 0`. |
| `--switch-block` | 2700 | The V2 switch block: 0 or 900. With 900, blocks 1 to 900 run V1 (the producer builds the checkpoint M2 list at 900 from the 0x90 state, as import checks it) and V2 starts at 901. **Use 0 or 900 with more than one masternode.** With the default 2700 a V1 chain of more than one masternode stops after block 900: later V1 blocks need an M2 co-signature, which the producer does not build. A value above 900 is refused. |
| `--upgrades` | all | The upgrade schedule (section 4). `devnet` gives the old default, the pinned geth-XDC devnet schedule. |
| `--pq` | off | `pq-devnet` builds only, with `--upgrades private-latest` (section 4): the PQ rows `pqBlock` 1801 and `pqConsensusBlock` 2700 in `genesis.json` (they are the switch: the genesis carries no `pqDevnet` flag, as a genesis that sets it beside the rows is refused), an ML-DSA-65 keystore per masternode and role in `pq/<address>-{seal,vote,timeout}.json` (mode 0600, password in `pq/password`), and the PQ role-key registry (0x...5051) prefilled with their keys. Each `config.toml` then names the seal key (`mine.pq-key`) and that password; import `validator.key` with the same password. |
| `--keys DIR` | off | Key sets made beforehand instead of fresh ones: `DIR/v<i>/validator.key` (hex secp256k1 secret, `0x` optional) for masternode `i` from 0, copied to `node<i+1>/validator.key`; a `DIR/v<masternodes>` set is refused. With `--pq` also `DIR/password` (mode 0600; a node refuses a password file others can read) and `DIR/pq/<address>-{seal,vote,timeout}.json` (`xone-pq-2` ML-DSA-65 keystores, `<address>` lower-case hex with or without `0x`), each opened with the password and copied to `pq/` as is; their public keys fill the registry. |
| `--treasury ADDR` | required | The account that holds XDC mainnet's total supply less the 0x88 stakes and the test funds (section 4a). Never the zero address, mainnet's supply holder or mainnet's foundation wallet. Not needed by `network shadowfork`. |
| `--foundation ADDR` | the devnet genesis's | The foundation wallet (XDPoS `foudationWalletAddr`) that receives 10% of each reward. Never the zero address. |
| `--rewards` | mainnet | `mainnet`: mainnet's epoch reward and V2 tier rewards. `devnet`: opt-in, not mainnet-like (section 4a). |
| `--faucet ADDR[:WEI]` | none | With `--upgrades private-latest`: one more funded account in the genesis, `0x` or `xdc` address, at most 1,000,000 XDC (10^24 wei, the default when `:WEI` is left out), carved from the treasury. More is refused before any file is written. |

What it writes to `NET/`:

| File | Content |
|---|---|
| `genesis.json` | The system contracts 0x68, 0x88, 0x89, 0x90 and 0x99 (code and storage) of the pinned geth-XDC devnet genesis (`crates/xone-chainspec/genesis/devnet.json`) with your chain id and period, the masternodes in the V1 checkpoint list (`extraData` = 32 zero bytes, the addresses, 65 zero bytes), and the masternodes as the 0x88 candidates (slot 8 array; each its own owner, at mainnet's minimum stake). The balances are XDC mainnet's (section 4a): the treasury, 0x88 holding the stakes, and the funded dev account at the test cap; the devnet's own funded accounts are not copied. |
| `forks.json` | The fork table for xOne: the `devnet` row of `crates/xone-chainspec/generated/forks.json` (generated from geth-XDC `params/config.go` at the pin), with your chain id, period, V2 switch and upgrade schedule, plus the genesis hash and state root. xOne nodes read the upgrade blocks and the XDPoS section from this file (`chainspec = ...` in `config.toml`): with a chainspec the node builds its spec from it (`crates/xone-node/src/datadir.rs:782`, `load_custom`) and takes only the PQ rows from the genesis (`datadir.rs:791`). Without one, a custom chain id reads both from `genesis.json` (`datadir.rs:437`, `ChainSpec::from_genesis_json`). |
| `static-nodes.json` | The enode of every node, on 127.0.0.1. |
| `node<k>/config.toml` | `override_genesis`, `chainspec`, `no_discover = true`, and every port from `--base-port` (B): node k has p2p B+k-1, HTTP B+100+k-1, metrics B+200+k-1, WS B+300+k-1, authrpc B+400+k-1 and pprof B+500+k-1. B+500+masternodes must stay under 65536. |
| `node<k>/validator.key` | The masternode private key, hex, mode 0600. Throwaway. |
| `node<k>/data/nodekey`, `node<k>/data/static-nodes.json` | The p2p identity and peers. |

The command prints the genesis hash. Give that hash to followers over a separate channel.

The same inputs give the same bytes, except the keys, which are random on each run.

**Before you publish the genesis, check the reward schedule.** The command prints a `WARN ... reward schedule gap` line for each fork row that turns on a tiered reward or a penalty before a V2 config that pays or penalises, and when the flat `reward` is never paid. `xone init` and node start print the same lines; `--chainspec.strict` refuses the chain instead. QNet 5051 was launched with such a gap (no reward from block 1,400 to round 50,000). The `private-latest` profile has the same gap: its round-0 V2 config pays 0, so TIPFixedReward (1400) and TIPProportionalReward (1900) pay nothing until round 50,000.

## 2. Start the masternodes

Import each validator key into an encrypted keystore, then start the node with `--mine`:

```
umask 077; head -c 24 /dev/urandom | base64 > NET/node1/pw
xone account import --password NET/node1/pw --datadir NET/node1/data NET/node1/validator.key
xone --config NET/node1/config.toml --port 30561 --http.port 8561 --ws.port 9561 --authrpc.port 7561 \
  --metrics --metrics.port 6561 --mine --keystore NET/node1/data/keystore/UTC--...--<addr> \
  --password NET/node1/pw --miner.etherbase 0x<addr> --identity devnet-mn1
```

The nodes of one host never share a port: every listener comes from `--base-port` (test `every_node_port_comes_from_the_base_port_without_collisions`), and the HTTP and metrics ports match the PQ lab script. Add `--ethstats <name>:<secret>@<server>:443` to report to a stats server. Pass the secret from the environment, never from a file in the repo.

The first block comes about 120 s after start: the signer fence waits for its quiet window and 3 peers (`docs/adr/ADR-010-signer-safety.md`). The log says `fence clock paused` / `the fence is closed` until then. This is expected.

Stopping every masternode at once and starting them again also resumes: `network init` sets `mining.cold_start = true` (`--miner.coldstart`) in each `config.toml`, so while no signer gossips the fence counts connected time with 3 peers (ADR-010 section 16). The PQ lab script (`labs/pq/devnet/pq-devnet.sh`) starts its nodes without `--config`, so it passes the same `--miner.coldstart` (with `--chainspec NET/forks.json`) on the command line. Do not set it on a network whose keys you do not hold alone; it is refused on chain ids 50 and 51. Start the nodes in any order with the same command: the first signer whose fence opens re-sends its timeout of the stalled round on every timer, and the others count those copies as live gossip, so their fences open within a few timeout periods (ADR-010 section 16.1). `--miner.handover 0` is not needed for this.

## 3. Join a non-validator follower

```
ops/xone-join-bundle.sh export NET BUNDLE                      # public files only, never a key
ops/xone-join-bundle.sh import BUNDLE FOLLOWER --expect-genesis 0x<hash> --p2p-port 30571 --http-port 8571
xone --config FOLLOWER/config.toml --port 30571 --http.port 8571 --ws.port 9571 --authrpc.port 7571 --metrics.port 6571
```

`export` writes `genesis.json`, `forks.json`, `peers.txt` and a `MANIFEST` (chain id, genesis hash, sha256 of each file). Use `--host IP` for a follower on another machine. `import` checks every digest, recomputes the genesis hash, compares it with `--expect-genesis`, and only then writes the follower directory (`mine = false`).

Stop a node with `systemctl stop <unit>` or by its exact PID. A node keeps its datadir. To start again from genesis, make a new network (section 6 removes the old one).

## 4. Upgrades and XDC mainnet

`--upgrades` chooses which upgrades the network runs:

- **`devnet`** (the default before 8 Dec 2026; pass `--upgrades devnet` to get it): the pinned geth-XDC devnet schedule, byte-identical to earlier releases. It is **not** mainnet-like. It has no Shanghai, it runs Cancun and EIP-1559 at 25,000 without Shanghai, and it runs Prague at 50,000, which mainnet does not have. TIPRandomize starts only at 3,464,000, and the XDCx receiver is never turned off.
- **`mainnet`**: every upgrade that mainnet has at a real block, **in mainnet order**, 100 blocks apart, and nothing that mainnet does not have. The XDPoS reward (5000) and the V2 config (the newest mainnet round: `timeoutPeriod` 60, `timeoutSyncThreshold` 3, `certificateThreshold` 0.667, `maxMasternodes` 108) come from mainnet. The steps come from the mainnet row of the generated fork table, so a re-pin that adds a mainnet upgrade adds a step.
- **`all`** (default): `mainnet`, then Prague at 1100 and Osaka at 1200. Mainnet does not run these. Use it to test the client ahead of mainnet. It is not mainnet-like.
- **`private-latest`**: every fork the client supports, at staggered heights inside the first two epochs, so a new network crosses each transition. V1 runs to block 900 (the V2 switch). Homestead to Byzantium start at blocks 1 to 4, as on mainnet. `genesis.json` carries every row of the profile (the rows left off are absent), so a node started from the genesis alone runs the same schedule as one with `--chainspec` (test `private_latest_genesis_alone_reads_as_genesis_with_the_fork_table`). gas50x and XDCx miner disable start at the V2 switch block 900, as on mainnet; no other fork is on an epoch switch (900, 1800, 2700) or a gap block (450, 1350, 2250). TIPFixedReward (1400) is paid at the checkpoint 1800 and TIPProportionalReward (1900) from the checkpoint 2700. The order is XDC mainnet's, then Apothem's, then Ethereum's, with mainnet's same-height groups kept together; XDPoS has one source, the devnet row of the fork table, and keeps the devnet values, not mainnet's: `timeoutPeriod` 10 (mainnet 60) and the V2 configs at rounds 0 and 50,000, written into both `forks.json` and `genesis.json`; the epoch reward and the tier rewards of those configs are mainnet's (section 4a) unless `--rewards devnet` keeps the devnet's. Left off: the placeholder rows validator order, signing-tx bound, parole dedup and TIPEpochHalving. The test `the_private_latest_profile_sets_every_fork_in_order_off_switch_and_gap_blocks` fails when a supported row is unset, the order breaks or a row lands on a switch or gap block; `the_private_latest_schedule_is_exactly_the_agreed_one` checks every row of the table below.

The XDC gas price tiers of mainnet come with the profile: from block 1400 (`gas2500xBlock`) a pool refuses a transaction under 625 gwei, 50 times the 12.5 gwei base price (`transaction gas price under xdc tier minimum`). Ask `eth_gasPrice` instead of sending a fixed price.

V2 epochs switch by round, so a timeout moves a switch below its block multiple. A switch that lands below 2700 (for example at 2694) stays classical, and with `--pq` hybrid QCs start at the next switch (about 3600). Run to about 3700 to see hybrid QCs in every case. The four-masternode harness runs this path in process: `cargo test -p xone-node --features pq-devnet --lib v1_harness -- --nocapture` seals V1 to the checkpoint at 900, V2 from 901 with transfers across Amsterdam at 1750, the epoch switches at 1800 and 2700, and checks every QC from block 2701 is hybrid (about 65 s for that run, 30 s for the classical one to 1810).

| `private-latest` block | Upgrades |
|---|---|
| 1, 2, 3, 4 | Homestead and TIP2019, EIP-150, EIP-155 and EIP-158, Byzantium |
| 100, 200, 300 | TIPSigning, TIPRandomize, TIPIncreaseMasternodes |
| 400 | denylist, TIPNoHalvingMNReward, TIPTRC21Fee, TIPXDCX, XDCx lending, XDCx cancellation fee (and effective Istanbul and Petersburg) |
| 600 | Constantinople, Petersburg, Istanbul, Berlin, London, Shanghai, Merge marker |
| 900 | V2 switch (last V1 block), gas50x, XDCx miner disable (as mainnet at its V2 switch) |
| 1000, 1100, 1200 | XDCx receiver disable, EIP-1559, Cancun |
| 1400 | dynamic gas limit, gas2500x, TIPFixedReward, TIPUpgradePenalty (Apothem group) |
| 1500, 1650, 1750 | Prague, Osaka, Amsterdam |
| 1900 | TIPProportionalReward (paid from the checkpoint 2700; TIPFixedReward is paid at 1800) |
| 1801 (`--pq`) | `pqBlock` (block 1801, not 1800): PQ verify precompiles; signers may register keys from here to the gap block 2250 (the generator prefills them) |
| 2700 (`--pq`) | `pqConsensusBlock`: hybrid QCs from the first epoch switch at or after 2700 (an epoch multiple, so the one row on a switch) |

| Step block (`mainnet`, `all`) | Upgrades | Mainnet block | `devnet` |
|---|---|---|---|
| 0 | Homestead, EIP-150/155/158, Byzantium | 1 to 4 | 0 |
| 100 | TIP2019 | 1 | effective 0 |
| 200 | TIPSigning | 3,000,000 | effective 0 |
| 300 | TIPRandomize | 3,464,000 | 3,464,000 |
| 400 | TIPIncreaseMasternodes | 5,000,000 | off |
| 500 | TIPNoHalvingMNReward, TIPTRC21Fee, TIPXDCX, XDCx lending, XDCx cancellation fee (and effective Istanbul and Petersburg), denylist | 38,383,838 | effective 0 |
| 600 | Constantinople, Petersburg, Istanbul, Berlin, London, Shanghai, Merge marker | 76,321,000 | 0, no Shanghai |
| 700 | gas50x, XDCx miner disable | 80,370,000 | effective 0 |
| 800 | XDCx receiver disable | 80,370,900 | never |
| 900 | EIP-1559 | 98,800,200 | 25,000 |
| 1000 | Cancun | 98,802,000 | 25,000 |
| 1100 (`all` only) | Prague | not scheduled | 50,000 |
| 1200 (`all` only) | Osaka | not scheduled | off |

What still differs from mainnet, by design:

- **V2 switch.** Mainnet switched at 80,370,000, after London. A devnet switches at 0 (`--v2`), 900 (`--switch-block 900`, `private-latest`) or 2700, so the V2 rules run before or around the other steps. A multi-masternode devnet must switch at 0 or 900 (section 1).
- **Placeholder rows.** Amsterdam, validator order, signing-tx bound and parole dedup are at geth's 99,999,999,999 placeholder on mainnet. Only `private-latest` schedules Amsterdam (1750); no profile schedules the others.
- **Devnet-only XDC rows.** TIPProportionalReward and TIPUpgradePenalty, with the V2 config round 50,000 that carries their penalty values, exist only in the `devnet` and `private-latest` profiles (`private-latest` keeps the devnet XDPoS values except the rewards). Its tier rewards are mainnet's (0) unless `--rewards devnet`. `mainnet` and `all` turn them off.
- **Foundation wallet, treasury and masternodes** are the operator's own (`--foundation`, `--treasury`); the supply and stakes are mainnet's amounts (section 4a). No mainnet state.
- **geth-XDC peers.** The schedule is in `forks.json`, which only xOne reads (`private-latest` also writes it into `genesis.json`, with rows geth-XDC does not know). A geth-XDC node reads `genesis.json`, which for the other profiles does not carry these rows, so it uses its compiled-in defaults and can disagree from the first step on (not tested). Use `--upgrades mainnet|all` (the default is `all`) for xOne-only networks, and `--upgrades devnet` for a network with geth-XDC peers.

## 4a. Tokenomics: XDC mainnet's by default

Every generated chain uses XDC mainnet's tokenomics unless an opt-in flag says otherwise: `xone network init` (every `--upgrades` profile, with and without `--pq` and `--v2`), `xone --dev`, `ops/devnet/gen.py` and `ops/devnet/gen-gate-d.py`. The numbers are read from the repo files at build or run time (`crates/xone-chainspec/src/tokenomics.rs`, `ops/devnet/tokenomics.py`), not typed; the test `crates/xone-node/tests/tokenomics.rs` reads them from the same files and checks each profile to the wei, and `ci/tests/test_devnet_gen_tokenomics.py` checks the two Python generators.

| Item | Generated chain | Mainnet source |
|---|---|---|
| Total supply (sum of `alloc`) | 37,500,000,000 XDC, exactly | sum of `alloc` in `crates/xone-chainspec/genesis/mainnet.json` |
| Treasury | `--treasury` holds the supply less the 0x88 stakes and the test funds (`xone --dev`: its validator) | mainnet's holder `mainnet.json:94-95` (never used as a treasury) |
| 0x88 balance | N x 10,000,000 XDC for N genesis masternodes, each a candidate at the minimum stake | `mainnet.json:69` (3 candidates, `:37`) |
| Masternode minimum stake (0x88 slot 11) | 10,000,000 XDC | `mainnet.json:40` |
| Voter minimum (0x88 slot 12) | 25,000 XDC | `mainnet.json:41` |
| 0x68, 0x89, 0x90, 0x99 balances | 0 (code and storage kept) | `mainnet.json` alloc |
| Epoch, reward checkpoint | 900, 900 | `mainnet.json:12`, `:14` |
| Epoch reward | 5,000 XDC per checkpoint (`reward * 10^18` wei before halving) | `mainnet.json:13`, `crates/xone-consensus/src/reward/v1.rs:85` |
| V2 tier rewards (masternode, protector, observer) | 0 in every V2 config | `crates/xone-chainspec/generated/forks.json:541-661` (every mainnet V2 row) |
| Reward split | owner 90%, voter 0%, foundation 10% (consensus constants, the same on every chain) | `crates/xone-consensus/src/reward/mod.rs:27-29` |
| Foundation wallet | `--foundation`, default the devnet genesis's; never zero | mainnet's `mainnet.json:16` |

**Test funds cap.** Test keys get funds only from the treasury: at most 1,000,000 XDC (10^24 wei) per test account and 10,000,000 XDC (10^25 wei, about 0.027% of the supply) for all test accounts together. The test accounts are the funded dev account (`network init`: 1,000,000 XDC), `--faucet` (default 1,000,000 XDC), `xone --dev`'s `--dev.accounts` x `--dev.balance` (default 1 x 1,000,000 XDC) and the balances of a `--dev.alloc` fixture. More is refused with an error before any file is written, for example `--faucet ADDR:10000000000000000000000001` or `--dev.accounts 11 --dev.balance 1000000000000000000000000`. With the cap fully used (`--dev.accounts 10 --dev.balance 1000000000000000000000000`) the supply is still 37,500,000,000 XDC.

**Opt-in, not mainnet-like.** None of these is a default; each says so in its output:

| Flag | Tool | What changes | Where it says so |
|---|---|---|---|
| `--rewards devnet` | `network init --upgrades devnet` or `private-latest` | the devnet fork table's epoch reward (7,125 XDC) and V2 tier rewards (from round 50,000), for upgrade tests | `tokenomics` note in `forks.json`, a `tokenomics: NOT mainnet-like` line |
| `--short-epoch` | `gen.py`, `gen-gate-d.py` | epoch 30, gap 10, V2 from block 30, the same reward per 30-block checkpoint (30 times mainnet's issuance per block); `prove.sh` and `gate-d.sh` pass it | `tokenomics` in `forks.json` (`gen.py`) or `chain.json` (`gen-gate-d.py`) and in the printed JSON |
| `--tier-rewards` | `gen-gate-d.py` | the Reward 2.0 tier row (63.4196 / 50.7357 / 25.3678) from round 0; `gate-d.sh` passes it | `tokenomics` in `chain.json` and the printed JSON |

Whether an opt-in profile may keep the 7,125 devnet reward or the Reward 2.0 rows is an owner decision; the default is mainnet's either way. A shadow fork (`network shadowfork`) keeps the source chain's balances and is not covered. geth-XDC on chain id 5551 (`gen.py`) adds its own devnet V2 config of round 50,000 (`gen.py` comment); a `gen.py` chain run past round 50,000 with a geth-XDC peer is not covered.

## 5. Verified run

On 6 Dec 2026, on one build host, loopback only. Build: this branch on main of 6 Dec 2026.

```
xone network init --out NET --masternodes 3 --period 2 --chain-id 5578 --base-port 30561 --v2 --upgrades all
```

The 3 masternodes ran with `--mine` and one follower joined with the join bundle (`--expect-genesis`). Genesis `0xd3c48fcfbdd263ca77ae5ab19d8b0096c3b24cf2375e9b5ab772dd7f0430de40`. The first block was sealed 120 s after start (fence window). All four nodes passed block 1200 with the same hash at block 1200 (`0x5ad6ab83…74cbfe`). There were 0 restarts and 0 error lines.

| Boundary | Check on the follower (block before → boundary block) |
|---|---|
| 100 to 800 (XDC TIP steps) | crossed; the follower stayed at the masternodes' head at each 100-block mark |
| 600 Shanghai | `eth_call` of PUSH0: `invalid opcode: PUSH0` at 599 → runs at 600 |
| 900 EIP-1559 | `baseFeePerGas` null at 899 → `0x2e90edd00` (12.5 gwei) at 900; same hashes on masternode and follower |
| 1000 Cancun | TLOAD and MCOPY: `invalid opcode` at 999 → run at 1000 |
| 1100 Prague | BLS12-381 G1ADD precompile 0x0b with empty input: `0x` (no precompile) at 1099 → `precompiled contract failed` at 1100 |
| 1200 Osaka | CLZ: `invalid opcode: CLZ` at 1199 → runs at 1200 |

`--upgrades mainnet` writes the same steps 100 to 1000, without Prague and Osaka (test `mainnet_upgrades_follow_mainnet_order`).

## 6. Tear down

A devnet holds only throwaway keys. When the tests are done, remove all of it:

1. Write down the final state for the record: the head number and hash of every node (`eth_getBlockByNumber latest`) and the restart count of each unit (`systemctl show -p NRestarts`).
2. Stop every node: `systemctl stop <unit>` for each masternode and follower (a transient `systemd-run` unit is removed when it stops), or stop each node by its exact PID. Check that no node of the network still runs.
3. Delete the network directory, the bundle and each follower directory (`rm -rf -- NET BUNDLE FOLLOWER`). This deletes the validator keys, the keystores, the password files and the chain data. Nothing of a devnet can be used on mainnet, Apothem or another devnet.
4. Delete any binary you copied for the test.

## 7. Test devnets of 6 Dec 2026 (removed)

Two devnets ran on one build host, on loopback only, and were removed after the tests (section 6). Both used one build of main from that day.

| Devnet | Made with | Nodes | Ran | Final state | Result |
|---|---|---|---|---|---|
| default schedule | `network init --masternodes 3 --v2 --period 2 --chain-id 5577` (`--upgrades devnet`, then the default) | 3 masternodes, 2 followers (join bundle) | 18:47 to 21:30 IST | all 5 at block 3222, same hash, 0 restarts | pass: producer rotation in V2, followers stay at the masternodes' head |
| all upgrades | `network init --masternodes 3 --v2 --period 2 --chain-id 5578 --upgrades all` | 3 masternodes, 1 follower | 19:47 to 20:35 IST | all 4 past block 1200, same hash, 0 restarts, 0 errors | pass: every boundary of section 5 |

While setting up the follower join, a sort-order bug was found in `ops/xone-join-bundle.sh` (the manifest file order depended on the locale) and fixed.

## Debuginfo and the known-fix check

Build a devnet binary with symbols: `cargo build --profile devnet -p xone`. Then `ci/devnet-manifest.sh build target/devnet/xone <outdir>` writes the stripped `xone`, its `xone.debug` (linked by debuglink, for gdb) and `manifest.json` with the commit and the sha256 of both. The `release` profile stays stripped. Nothing is uploaded.

To see which node lacks a fix, write one `<node> <commit8>` per line (the commit is in `xone --version`) and run `ci/devnet-manifest.sh check <file>`. It prints each node, its commit and the issues from `ci/known-fixes.txt` it lacks, and exits 1 if any node lacks one. Add a line to that file when a fix must reach every node.
