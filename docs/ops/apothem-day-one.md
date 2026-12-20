# Apothem day one: the runs that wait for the embargo

Three issues wait for Apothem: the 3728 item (the live `--follow --follow.derive-pool` acceptance run), the 4224 item (the Apothem
census run) and the 3931 item (rung 2 of the [mainnet signing ladder](mainnet-signing-ladder.md)). This page fixes the order,
the commands, the one local node the first two need, the owner's go points and the abort rules. **Nothing here has
run on Apothem.** Apothem is embargoed until 16 Dec 2026 00:05 IST: no connection, no node, no datadir and no test
before then.

`scripts/apothem-day-one.sh` runs the read-only steps of the 3728 item and the 4224 item, one per call. It refuses to start before the
embargo ends (`TZ=Asia/Kolkata date`), talks to a loopback RPC only, never starts or stops a node, and never stakes,
registers or signs. The 3931 item is not scripted: it needs the owner at every step.

## Order

| # | Step | Needs the owner's go | Issue |
|---|---|---|---|
| 0 | Owner names the host and says go. `df -h` on the datadir volume: under 5% free, stop. | yes | all |
| 1 | Start the local test node (below) and wait until it is at the head. | no, after step 0 | the 3728 item, the 4224 item |
| 2 | `scripts/apothem-day-one.sh --datadir D --out R 3728` (node running, about 2 hours) | no, after step 0 | the 3728 item |
| 3 | Stop the node (SIGTERM, wait for exit). | no, after step 0 | the 4224 item |
| 4 | `scripts/apothem-day-one.sh --datadir D --out R 4224` (node stopped) | no, after step 0 | the 4224 item |
| 5 | Delete the datadir and the dump when the owner has the record. | no | |
| 6 | Rung 2 seat soak, 14 days, on its own installer-created node. | yes, every part | the 3931 item |

Steps 2 and 4 are one call each, so a failure stops the sequence at the failed step. Step 6 does not use the test
node, and can start in parallel once the owner approves it. Do not start it before 16 Dec 2026 00:05 IST.

## The local test node (steps 1 to 4)

```
xone --network apothem --datadir D --syncmode snap \
  --http --http.addr 127.0.0.1 --http.port 8545 --http.api eth,net,web3,debug,XDPoS \
  --metrics --metrics.addr 127.0.0.1 --metrics.port 6060
```

- **Sync mode:** `snap`. Both runs need only the head state and the last blocks, and a full sync of about 85 million
  blocks is not measured here. Without `--snap.pins` on a non-mainnet network the pivot's switch header comes from the
  connected peers, with a warning in the log (`xone --help`, `--snap.pins`). The datadir holds state from the pivot on:
  it cannot serve `debug_executionWitness` or `eth_getProof` for an old block, which is why step 2 runs live.
- **APIs:** `eth` (for `eth_getProof`), `debug` (for `debug_getRawHeader`, `debug_getRawBlock`,
  `debug_executionWitness`), `net`, `web3` and `XDPoS`. HTTP on loopback only. The public endpoints answer
  `debug_getRawHeader` and `eth_getProof` with -32601, so a node of our own is the only source.
- **Not set:** `--mine`, `--keystore`, `--password`, `--miner.etherbase`, and `--ethstats`. This node does not sign and
  does not report to a stats board unless the owner says so.
- **Disk:** not measured at the Apothem head. Known points: 1.7 GB at block 1,066,000 and 20 GB at 767,000 on the
  net2040 history ([apothem-follow.md](apothem-follow.md)); the memory-state page counts about 158 M storage slots
  ([disk-state.md](disk-state.md)). Plan 200 GB free on the datadir volume and another 120 GB where the dump goes
  (twice the 60 GB cap of step 4, which the script checks). These are planning caps. Write down `du -sh D` after the
  sync, so the next run has a number.
- **Time to the head:** not measured. Do not start step 2 until `eth_syncing` is `false` and the head block is under
  a minute old.

## Step 2: the 3728 item, the live follow run

```
scripts/apothem-day-one.sh --datadir D --out R 3728
```

What it does, in order: checks the embargo, that `--rpc` (default `http://127.0.0.1:8545`) is loopback and chain id 51,
and that `debug_getRawHeader` and `eth_getProof` are served. V2 epochs are counted in rounds, so a switch block is
not a multiple of 900 (on Apothem it often falls at block%900 between 760 and 795), while the gap block of a switch is
fixed by its block number: `n - n%900 - 450`, so it lies behind the previous switch. The script scans back from the head
for the latest switch S1 (a block whose header carries `validators`), takes the hash of S1 from the node as the anchor,
and runs

```
xone verify stateless --network apothem --rpc http://127.0.0.1:8545 --anchor <hash of S1> --from <S1+1> \
  --follow --follow.derive-pool --workers 4 --rps 20 --data-dir R/3728-data --report R/3728-report.jsonl
```

When the verifier starts it walks back from the anchor by parent hash and keeps the state roots of the two newest gap
blocks at or below it, so the first switch after S1 is checked against the pool of its gap block G
(`S1 - S1%900 + 900 - 450`) although G is behind the anchor; later gap blocks are verified in the run. The node keeps the
`--history.state` window (default 4096 blocks, minimum 3213), so G, at most about 1.5 epochs old, has state. While the
verifier runs, the script counts switch blocks (headers with `validators`) after S1 up to `verified_through`, stops the
verifier once the third one is verified, and passes only when every report line is `ok`, `progress.json` says
`seal_checked: true`, and standard error holds `penalties: header-trusted`. Expect about 90 minutes of run; the cap is
`--max-minutes` (default 240). `--epoch` and `--gap` (default epoch/2) exist for a private chain.

The anchor comes from the node that is checked. Before the owner calls the run accepted, compare the anchor hash and
the final `hash` of `progress.json` with an independent source (a public RPC's `eth_getBlockByNumber`, which the
public endpoints do serve). That comparison is done by hand, after the run, outside the script.

Record: `R/3728-record.txt`. The owner closes the 3728 item on a pass.

## Step 4: the 4224 item, the census run

```
scripts/apothem-day-one.sh --datadir D --out R 4224
```

The node must be stopped: the script refuses when the RPC still answers, because `xone db dump` reads in one
transaction. It then runs `xone db dump --datadir D --nostorage --out R/state.jsonl` under `/usr/bin/time -v` and a
file size limit of `--max-dump-gb` (default 60), and `python3 labs/pq/ecrecover_census.py R/state.jsonl --out
R/census.json` under `/usr/bin/time -v`. `R/4224-record.txt` gets the date, host, build, the dump's account count and
size, the peak memory and time of both programs, and the class counts. The block number and hash come from `xone db metadata` (`head.number`, `head.hash`), and the script refuses a datadir
whose chain id is not 51.

Limits to write beside the numbers: a snap-synced datadir may lack preimages, so the dump is then keyed by hashed
account and the top-N lists hold hashes, and `held_in_0x88` cannot be filled (`--nostorage` leaves it out in any
case). The classes are "not observed on this chain", never "safe" ([threat model](../pq/threat-model.md) section 5).
The record stays internal: no post, no issue comment with the numbers. The owner may instead waive this box and
close the 4224 item.

## Step 6: the 3931 item, the rung 2 seat soak

The owner approves the run, registers and stakes the candidate for the installer-created account, and names the pinned
release. The installer starts the node (not by hand) and later runs `update` mid-epoch. The collector is
`ops/devnet/rung2_collect.py WORK RPC_URL METRICS_URL DATADIR VALIDATOR FROM_BLOCK 900 [LABEL]`, once a day and around
every restart; the template, the `kill -9` and upgrade rows, and the pass rule are in
[rung2-run-record.md](rung2-run-record.md). The support-matrix cell changes only by the owner's decision. Nobody but
the owner stakes, registers or signs, and this script never does.

## Abort rules

1. Before 16 Dec 2026 00:05 IST nothing starts. The script refuses and creates no directory.
2. `df -h` under 5% free on the datadir volume, or the datadir above 150 GB: stop the node, tell the owner.
3. Any RPC URL that is not loopback is refused. No step dials a public endpoint, except the by-hand anchor comparison.
4. Step 2 stops at the first block that is not `ok` (a `root_mismatch`, `seal_invalid`, `proof_invalid` or
   `seal_unchecked` is a finding, not noise). Keep `R/3728-report.jsonl` and the `.err` file. Rerun once after a
   `fetch_timeout`; after the same failure twice, stop and open an issue with the block number.
5. Step 4 aborts when the dump passes its size limit, when the census exits with anything but 0 or 3, or when disk is
   below twice the dump cap. Exit 3 (code missing) is recorded as an incomplete census.
6. The node is never left running unattended past the run. Stopping it is the owner's go from step 0.
7. A forged or missing signature, double sign or `xone_forensics_proofs_total` above 0 in step 6 ends the soak at once.

## Rehearsal on a local devnet, 2026-12-07

`--rehearse-devnet NETDIR` replaces Apothem with a private chain and skips the date gate; it refuses chain id 50 and 51 and
any non-loopback RPC. Run: four xone masternodes from `xone network init --masternodes 4 --v2 --period 1`
(chain id 5578, edited to epoch 30 and gap 10 so three switches take two minutes, `--http.api eth,net,web3,debug,XDPoS`),
release build v0.2.13, loopback only, throwaway keys. Step 3728 crossed 3 switches (anchor at block 60, verified through
159, 99 blocks `ok`, `seal_checked: true`, `penalties: header-trusted`). Step 4224 refused while a node answered, then
ran on the stopped node's datadir (17 accounts, 14 MB peak memory). Pass `--epoch 30` there; the default is 900.
A first rehearsal with the verifier's default 20 workers ended in `debug_executionWitness: HTTP 429` (the node's debug
limiter) while it caught up on a backlog, so the script passes `--workers 4 --rps 20`. It is a devnet result: Apothem's
speed, disk and memory are not measured.
