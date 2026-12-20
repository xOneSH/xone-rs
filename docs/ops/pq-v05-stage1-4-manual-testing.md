# QNet 5051: manual testing guide for the v0.5 Stage 1 to 4 post-quantum migration

This guide shows an operator how to check, by hand, the v0.5 post-quantum (PQ) migration on XDC
QNet (chain 5051): Stage 1 registration, Stage 2 hybrid consensus, Stage 3 ECDSA freeze, and the
Stage 4 pure-PQ cutover set by `pqV05Stage4Block`. It also shows how to schedule Stage 4 on a
running chain without wiping any datadir, and how to roll that change back.

Everything below was checked against `main` as merged on 19 Dec 2026, with the binary
`xone/v0.2.21`, built with `--release --features pq-devnet,rlpx-pq`. The guide
describes devnet behaviour only. It makes no claim about XDC mainnet or Apothem.

Related pages: [v0.5 PQRegistry migration note](../rpc/pq-v05-migration.md),
[QNet 5051: add a validator](qnet5051-add-validator.md), [QNet 5051 run record](qnet-run-record.md),
[error codes](errors.md), `xone pq v05` ([CLI page](../cli/commands/xone-pq-v05.md)).

## Contents

1. [Prerequisites and build](#1-prerequisites-and-build)
2. [Validator role keys: one candidate key for all three roles](#2-validator-role-keys-one-candidate-key-for-all-three-roles)
3. [Genesis and fork schedule](#3-genesis-and-fork-schedule)
4. [Manual checks for each stage](#4-manual-checks-for-each-stage)
5. [Scheduling Stage 4 on a running chain without a wipe](#5-scheduling-stage-4-on-a-running-chain-without-a-wipe)
6. [Vault and onboarding checks after the freeze](#6-vault-and-onboarding-checks-after-the-freeze)
7. [JSON-RPC examples](#7-json-rpc-examples)
8. [Rollback and troubleshooting](#8-rollback-and-troubleshooting)
9. [Pre-PQ and post-PQ transaction transfer matrix in Stage 4](#9-pre-pq-and-post-pq-transaction-transfer-matrix-in-stage-4)

## 1. Prerequisites and build

- A checkout of the repository at the revision you want to test (this guide: `main` as merged on 19 Dec 2026).
- Rust toolchain as pinned by the repository, and Python 3 with `curl` and `jq` for the RPC checks.
- For a local network: 4 validator nodes and 1 RPC node, each with its own datadir. The examples use
  `http://127.0.0.1:8545` as the RPC of the node you query. Replace it with your node's RPC URL.

Build the binary with both PQ features. Chain 5051 is refused by a build without them.

```bash
cargo build --release --features pq-devnet,rlpx-pq --bin xone
./target/release/xone --version
# xone/v0.2.21-<revision>-<date>/linux-x86_64/...
```

Check the genesis you will start from. The QNet genesis in the repository is
`crates/xone-chainspec/genesis/qnet.json`, with its fork table
`crates/xone-chainspec/genesis/qnet-forks.json`. A private chain 5051 started with its own genesis
file passes that file with `--override.genesis` and its fork table with `--chainspec`.

```bash
xone --datadir ./data-check --override.genesis genesis-5051.json --chainspec chainspec-5051.json \
  --networkid 5051 checkconfig
# chain id: 5051
# genesis hash: 0xe643d6e60b45c61f5ccfa496b0f42ecf4bafe5d3b3dec01dd3d684137e633580
```

`checkconfig` writes nothing and binds no port. Exit `0` means a start would pass the configuration
checks, `2` means an invalid setting, and `1` means a chain mismatch or an invalid genesis.

The genesis hash of `qnet.json` on `main` (19 Dec 2026) is
`0xe643d6e60b45c61f5ccfa496b0f42ecf4bafe5d3b3dec01dd3d684137e633580`. It holds the v0.5
`PQRegistry` runtime at `0x000000000000000000000000000000000000009b` (17,788 bytes). On a running
node, confirm the same value:

```bash
curl -s -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getBlockByNumber","params":["0x0",false]}' \
  http://127.0.0.1:8545 | jq -r .result.hash
```

Start each node with the PQ flags it needs. A validator also needs its ECDSA keystore and its PQ
seal key file:

```bash
xone --datadir ./node-0/data \
  --override.genesis genesis-5051.json --chainspec chainspec-5051.json --networkid 5051 \
  --http --http.addr 127.0.0.1 --http.port 8545 --http.api eth,net,web3,XDPoS \
  --mine --miner.etherbase <validator address> \
  --keystore <validator keystore file> --password <password file> \
  --mine.pq-key ./node-0/pq-role-seal.json
```

On QNet the hybrid RLPx handshake runs in `strict` mode by default, and weaker modes are refused.

## 2. Validator role keys: one candidate key for all three roles

`xone pq keygen --out <prefix> --password <password file>` writes three ML-DSA-65 key files:
`<prefix>-seal.json`, `<prefix>-vote.json` and `<prefix>-timeout.json`. Each one holds a
different key. `--mine.pq-key` takes the `<prefix>-seal.json` file and reads the
`-vote.json` and `-timeout.json` files next to it.

The v0.5 `PQRegistry` at `0x…009b` stores **one** candidate PQ key per validator. That single key
(ML-DSA-65, scheme `0x2`) is used for the seal, vote and timeout roles. So on a v0.5 chain the three
files must hold the same key: the key registered as the candidate key.

For a key directory that uses the prefix `pq-role`:

```bash
# keep copies of the original vote and timeout files first
cp -p v/pq-role-vote.json    v/pq-role-vote.pre-v05.json
cp -p v/pq-role-timeout.json v/pq-role-timeout.pre-v05.json
cp v/pq-role-seal.json v/pq-role-vote.json
cp v/pq-role-seal.json v/pq-role-timeout.json
chmod 600 v/pq-role-seal.json v/pq-role-vote.json v/pq-role-timeout.json
sha256sum v/pq-role-seal.json v/pq-role-vote.json v/pq-role-timeout.json   # all three equal
```

Register that seal key as the candidate key on `0x…009b` before `freezeBlock` (see
[Stage 1](#stage-1-registration-on-0x009b)).

**If the vote or timeout file holds a different key**, the validator signs votes and timeouts with a
key that `0x…009b` does not hold for it. Those signatures are refused, the chain cannot collect
enough votes, and it stalls when PQ votes start to count (on the current QNet schedule this showed at
block 120). The fix is to align the files as above and restart the validator.

Note: `xone pq register`, `xone pq status` and `xone pq revoke` work on the legacy role-key
registry `0x…5051`. They do not register keys on the v0.5 `PQRegistry` at `0x…009b`.

## 3. Genesis and fork schedule

The stage rows live in the genesis `config` object. Values in `qnet.json` on `main` (19 Dec 2026):

| Key | Value | Meaning |
|---|---|---|
| `pqBlock` | `1` | PQ precompiles active from block 1 |
| `pqVerifyBlock` | `1` | generic `PQ_VERIFY` precompile at `0x0101` active from block 1 |
| `pqConsensusBlock` | `120` | hybrid ECDSA + ML-DSA-65 consensus from block 120 |
| `pqV05Stage1Block` | `120` | Stage 1: PQ registration open, ECDSA still active |
| `pqV05Stage2Block` | `300` | Stage 2: hybrid consensus (PQ and ECDSA) |
| `pqV05Stage3Block` | `480` | Stage 3: ECDSA freeze |
| `pqV05Stage4Block` | not set | Stage 4: pure PQ. Absent or `null` means never |

Rules checked when the node loads the genesis:

- Each row is a JSON integer, at least `1`. A string or `0` is refused.
- Order: Stage 1 <= Stage 2 <= Stage 3 <= Stage 4. A Stage 4 block before Stage 3 is refused
  (`invalid pqV05Stage4Block: 400 (must be at or after pqV05Stage3Block 480)`).
- A scheduled Stage 3 needs `pqVerifyBlock` active at or before it.
- The rows are read only by a `pq-devnet` build, and are refused on chain ids 50 and 51 and on a
  genesis with Ethereum rules.
- `pqV05Stage4Block` goes in the genesis `config`. Do not put it in the `--chainspec` fork table:
  that file refuses it (`unknown field `pqV05Stage4Block`").

The registry settings are in slot 0 of `0x…009b` in the genesis allocation, not in `config`. On
`qnet.json`: `epochLen` 60, `gapLen` 30, `freezeBlock` 480 (the same block as Stage 3) and
`deadline1Block` 720. Read them with `eth_getPqV05Registry` or `xone pq v05 --rpc <url>`.

Stage 4 is decided per epoch for votes and timeouts: an epoch is pure PQ when its switch block is at
or after `pqV05Stage4Block`. A seal is decided by its own block number. So choose a Stage 4 block
on an epoch boundary (a multiple of 60 on QNet). Then the stage name, the votes and the seals all
change at the same block. The loader also accepts a block that is not on an epoch boundary, but then
votes and seals can switch at different blocks for part of one epoch.

## 4. Manual checks for each stage

Set the RPC once:

```bash
RPC=http://127.0.0.1:8545
rpc() { curl -s -H 'content-type: application/json' \
  --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" "$RPC"; }
```

### Stage 0: before block 120

```bash
rpc eth_getPqMigrationStage '["latest"]' | jq .result
# "stage": "inactive", "stageIndex": "0x0"
rpc eth_chainId '[]' | jq -r .result     # "0x13bb" (5051)
```

### Stage 1: registration on 0x…009b

From block 120 (`pqV05Stage1Block`) until `freezeBlock` (480), each validator registers its PQ keys
on `0x…009b`:

1. `registerOwnerPQ(uint16 schemeId, bytes pk, bytes popSig)`, sent by the validator's ECDSA
   account. On this genesis each validator is its own `0x88` owner.
2. `registerCandidatePQ(...)`, which needs three signatures: the candidate's ECDSA signature, the
   candidate PQ key's proof of possession, and the owner's registered PQ key.

Both calls use the registry nonce of the subject (slot 4), read just before each call. When the owner
is the candidate, `registerOwnerPQ` uses nonce 0 and `registerCandidatePQ` uses nonce 1.

Check each validator address `<V>`:

```bash
rpc eth_getPqV05Account "["<V>","latest"]" | jq '.result | {ownerPqHash, candidate: .candidate.effective}'
# ownerPqHash is not null, and candidate.effective holds the registered ML-DSA-65 key

rpc eth_getPqRoleKey "["<V>", 0, <epoch>]" | jq .result
# {"state":"active","algId":"0x2", ...}   role 0 = seal, 1 = vote, 2 = timeout
```

On a chain that schedules `pqV05Stage1Block`, `eth_getPqRoleKey` reads `0x…009b` and returns the
same candidate key for the seal, vote and timeout roles. `algId` `0x2` is ML-DSA-65.

Check the per-epoch key root. It is committed at gap blocks from Stage 1 on:

```bash
rpc eth_getPqKeysRoot '[]' | jq .result
# "pqKeysRoot" is not null once the first epoch is committed; "latestCommittedEpoch" > 0
```

Check the stage:

```bash
rpc eth_getPqMigrationStage '["latest"]' | jq -r .result.stage
# stage1Registration (from block 120), or stage2Hybrid once block 300 is reached
```

### Stage 2: hybrid consensus (stage2Hybrid)

From block 300, consensus is hybrid: ECDSA and ML-DSA-65.

```bash
rpc eth_getPqMigrationStage '["latest"]' | jq .result
# "stage": "stage2Hybrid", "stageIndex": "0x2"

rpc eth_blockNumber '[]' | jq -r .result; sleep 6; rpc eth_blockNumber '[]' | jq -r .result
# the head moves forward by about 3 blocks in 6 seconds (2-second blocks)

rpc net_peerCount '[]' | jq -r .result    # each node has peers; check every node
```

In the validator logs, look for BFT commits that keep pace with new blocks:

```text
producer: committed block <n> round <r>
producer: bft vote: round <r> block <n> hash 0x...
```

If metrics are turned on (`--metrics`), `xone_pq_votes_total{result="counted"}` grows while
hybrid votes are counted. Without metrics, use the commit log lines and the moving head.

### Stage 3: ECDSA freeze (stage3EcdsaFreeze)

From block 480 (`pqV05Stage3Block`, equal to `freezeBlock`):

```bash
rpc eth_getPqMigrationStage '["latest"]' | jq .result
# "stage": "stage3EcdsaFreeze", "stageIndex": "0x3"
rpc eth_getPqV05Registry '["latest"]' | jq .result
# "freezeBlock": "0x1e0" (480), "deadline1Block": "0x2d0" (720)
```

- Legacy ECDSA registration on `0x…009b` (`registerOwnerPQ`, `registerCandidatePQ`) reverts
  from `freezeBlock`.
- Blocks keep finalizing every 2 seconds. Check the head twice, a few seconds apart, on every node,
  and look for `producer: committed block` lines.
- After `deadline1Block` (720), an epoch switch leaves pool members without a valid PQ vote key out
  of the next masternode set. `XDPoS_getMasternodes` shows the set.

Without `pqV05Stage4Block`, the chain stays in Stage 3.

## 5. Scheduling Stage 4 on a running chain without a wipe

`pqV05Stage4Block` is a fork row in the genesis `config`. It is not part of the genesis state, so
adding it does not change the genesis hash or the datadir's chain marker. A running chain can take
it with a restart and no wipe.

Do this on every node, with the same genesis file content on each.

1. **Pick the cutover block.** Read the head, add enough blocks for the edit and restart (for example
   20 to 30 minutes, about 600 to 900 blocks at 2 seconds), and round up to the next multiple of 60:

   ```bash
   rpc eth_blockNumber '[]' | jq -r .result    # hex head
   ```

2. **Back up the genesis file** and record its checksum:

   ```bash
   cp -p genesis-5051.json genesis-5051.pre-stage4.json
   sha256sum genesis-5051.json genesis-5051.pre-stage4.json
   ```

3. **Add the row** to `config`. Change nothing else:

   ```bash
   python3 - <<'PY'
   import json, os
   p, s4 = "genesis-5051.json", 7200          # your chosen multiple of 60
   g = json.load(open(p))
   cfg = g["config"]
   assert "pqV05Stage4Block" not in cfg
   assert s4 % 60 == 0 and s4 > cfg["pqV05Stage3Block"]
   cfg["pqV05Stage4Block"] = s4
   tmp = p + ".tmp"
   json.dump(g, open(tmp, "w"), indent=1)
   os.replace(tmp, p)
   print({k: v for k, v in cfg.items() if k.startswith("pq")})
   PY
   ```

4. **Pre-flight with `checkconfig`** for each node's datadir, with the same flags the node starts
   with:

   ```bash
   xone --datadir ./node-0/data --override.genesis genesis-5051.json \
     --chainspec chainspec-5051.json --networkid 5051 checkconfig
   # chain id: 5051
   # genesis hash: 0xe643d6e60b45c61f5ccfa496b0f42ecf4bafe5d3b3dec01dd3d684137e633580
   # datadir: ./node-0/data (matches its chain marker)
   ```

   The genesis hash must be the same as before the edit, and the datadir must match its chain
   marker. If not, restore the backup (see [Rollback](#8-rollback-and-troubleshooting)).

5. **Restart every node before the cutover block**, one after another, and wait for each to rejoin.

6. **Check after the restart, before the cutover:**

   - all nodes are up, and the head moves forward again (a short pause right after a restart is
     normal while peers reconnect);
   - block 0 hash is unchanged;
   - `eth_getPqMigrationStage` still shows `stage3EcdsaFreeze`.

   `eth_getPqMigrationStage` does **not** return a `stage4Block` field on `main` (19 Dec 2026). Its
   result has `chainId`, `block`, `stage`, `stageIndex`, `stage1Block`, `stage2Block` and
   `stage3Block`. To confirm the scheduled Stage 4 block, read it from the genesis file:

   ```bash
   jq .config.pqV05Stage4Block genesis-5051.json
   ```

7. **Check at and after the cutover block:**

   ```bash
   rpc eth_getPqMigrationStage '["latest"]' | jq .result
   # "stage": "stage4PurePq", "stageIndex": "0x4"
   rpc eth_getPqMigrationStage '["<hex block before cutover>"]' | jq -r .result.stage
   # stage3EcdsaFreeze
   ```

   Then check that the head keeps moving on every node and that the logs keep showing
   `producer: committed block` lines. In Stage 4 a PQ signature is required and ECDSA is no longer
   required for consensus verification.

## 6. Vault and onboarding checks after the freeze

These checks apply from Stage 3 on. They use the `0x88` validator contract
(`0x0000000000000000000000000000000000000088`) and `PQRegistry` (`0x…009b`).

- **Newcomer onboarding.** A new owner and candidate pair can join after the freeze through
  `onboardPQNewcomer` on `0x…009b`, which creates a `PQOwnerVault`. Read the vault address:

  ```bash
  rpc eth_getPqV05Account "["<candidate>","latest"]" | jq -r .result.vault
  xone pq v05 --rpc "$RPC" --address <candidate> --json
  ```

  The vault then acts on `0x88` with PQ signatures from the owner key. `xone pq vault` builds the
  calldata for `vaultVotePQ`, `vaultUnvotePQ`, `vaultUploadKYCPQ`,
  `vaultResignPQ`, `vaultWithdrawAndSweepPQ` and `vaultSweepPQ`. It reads only, holds no key and
  sends nothing.
- **Legacy owner exit (Exit Path 2).** A legacy `0x88` owner that registered its owner PQ key before
  the freeze can resign or withdraw through `requestExitPath2`. `xone pq exit-path2` builds the
  calldata and prints the digest the owner PQ key signs. A withdraw is possible only after the
  `0x88` withdraw lock has passed.
- **Negative checks.** A stranger that tries to onboard a newcomer naming a legacy owner or
  candidate, or to exit with the wrong owner, must get a reverted transaction.

## 7. JSON-RPC examples

```bash
# migration stage at the latest block
curl -s -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getPqMigrationStage","params":["latest"]}' "$RPC"

# role key of a validator: role 0 seal, 1 vote, 2 timeout; epoch as a JSON number
curl -s -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getPqRoleKey","params":["<V>",1,5]}' "$RPC"

# latest committed PQKeysRoot
curl -s -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getPqKeysRoot","params":[]}' "$RPC"

# registry configuration
curl -s -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getPqV05Registry","params":["latest"]}' "$RPC"

# one owner, voter or candidate on 0x...009b
curl -s -H 'content-type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_getPqV05Account","params":["<V>","latest"]}' "$RPC"
```

The same reads are available from the CLI: `xone pq v05 --rpc "$RPC" --keys-root --json` and
`xone pq v05 --rpc "$RPC" --address <V> --json`.

| Stage | `stage` | `stageIndex` |
|---|---|---|
| Before Stage 1 | `inactive` | `0x0` |
| Stage 1 | `stage1Registration` | `0x1` |
| Stage 2 | `stage2Hybrid` | `0x2` |
| Stage 3 | `stage3EcdsaFreeze` | `0x3` |
| Stage 4 | `stage4PurePq` | `0x4` |

## 8. Rollback and troubleshooting

**Rollback of a Stage 4 schedule.** If `checkconfig` fails, a node does not start, or the checks
after the restart fail, and the chain has not reached the Stage 4 block yet:

1. Stop the change: copy the backup back over the genesis file on every node.
   ```bash
   cp -p genesis-5051.pre-stage4.json genesis-5051.json
   sha256sum genesis-5051.json      # same as the backup checksum
   ```
2. Run `checkconfig` again for each datadir and confirm the genesis hash and the marker match.
3. Restart the nodes and check that the head moves forward and block 0 hash is unchanged.

Do not delete or wipe a datadir to roll back a Stage 4 schedule. The datadir is still valid for the
same genesis hash.

| Symptom | Likely cause | What to do |
|---|---|---|
| Start fails with `XONE-E003` | The datadir belongs to another chain id or genesis (stale `xone-chain.json` chain marker, or the wrong genesis file) | Start with the genesis the datadir was created with (`xone db stats` shows its marker), or use a new datadir for the other chain |
| Chain stalls around block 120 | Vote or timeout role key file differs from the registered candidate key | Align `-vote.json` and `-timeout.json` with `-seal.json` (section 2) and restart the validators |
| Registration transaction never gets a receipt, or "nonce too low" | The validator account also sends its own epoch-sign transactions, which can take the same nonce and evict the pending registration | Re-read the pending nonce, sign again and resend; then confirm with `eth_getPqV05Account` |
| `checkconfig` exits 1 with `invalid pqV05Stage4Block` | Stage 4 before Stage 3, a string value, or `0` | Use a JSON integer on an epoch boundary, at or after `pqV05Stage3Block` |
| `checkconfig` exits 1 with `unknown field `pqV05Stage4Block` | The row was added to the `--chainspec` fork table | Put the row in the genesis `config` instead |
| Stage stays `stage3EcdsaFreeze` past the planned cutover | Nodes were not restarted with the edited genesis, not every node has the row, or the row is missing | Check `jq .config.pqV05Stage4Block` on each node's genesis file and restart the nodes that missed it |

## 9. Pre-PQ and post-PQ transaction transfer matrix in Stage 4

This section records a live Stage 4 (`stage4PurePq`) transfer check on QNet 5051 (19 Dec 2026,
blocks `8634–8795`, binary `xone/v0.2.21`, gas price `625,001,000,000` wei).
Each case sends a 1-wei native transfer from a freshly funded ephemeral EOA to an ephemeral
recipient via `eth_sendRawTransaction`.

### Summary

- **Stage 4 freezes consensus ECDSA, not user EOA ECDSA.** Classical replay-protected transfers
  (`0x00` EIP-155, `0x01` EIP-2930, `0x02` EIP-1559) succeed in Stage 4.
- **Type `0x50` PQ account transactions are not active on QNet 5051.** The v0.5 genesis schedules
  `pqBlock: 1`, `pqVerifyBlock: 1`, `pqConsensusBlock: 120` and `pqV05Stage1..4Block`, but does
  not schedule `pqTxBlock`. Every valid type `0x50` transaction (modes `0` and `1`, across all
  reserved account schemes) is therefore rejected at the txpool fork gate until a chain sets
  `pqTxBlock`.
- **Amsterdam (`amsterdamBlock: 1750`, EIP-8037) new-account gas.** Sending a native transfer to a
  brand-new empty EOA with hardcoded `gas = 21,000` reverts on-chain (`status: 0x0`, observed at
  block `8635`) because account creation consumes EIP-8037 `NEW_ACCOUNT` state gas (`eth_estimateGas`
  returned `207,391`; actual `gasUsed` was `204,600`). Subsequent transfers to an existing EOA use
  the standard `21,000` gas. Always use `eth_estimateGas` when funding a new address.

### Pre-PQ (classical) transaction kinds

| Kind | Type | Result | Observed outcome / JSON-RPC error | Failure layer and cause |
|---|---|---|---|---|
| Legacy unprotected (`v=27/28`) | `0x00` | Fail | `-32000: only replay-protected (EIP-155) transactions allowed over RPC` | RPC admission (`--rpc.allow-unprotected-txs` is off by default) |
| Legacy EIP-155 (`chainId=5051`) | `0x00` | Pass | Block `8793`, `status: 0x1`, `gasUsed: 204,600`, `+1 wei` | Accepted (first transfer to new EOA includes EIP-8037 `NEW_ACCOUNT` state gas) |
| EIP-2930 access list | `0x01` | Pass | Block `8794`, `status: 0x1`, `gasUsed: 25,180`, `+1 wei` | Accepted (`berlinBlock: 0` and `eip1559Block: 1100` active) |
| EIP-1559 dynamic fee | `0x02` | Pass | Block `8795`, `status: 0x1`, `gasUsed: 21,000`, `+1 wei` | Accepted (`londonBlock: 0` and `eip1559Block: 1100` active) |
| EIP-4844 blob tx | `0x03` | Fail | `-32000: transaction type not supported: type 3 rejected, pool not yet in Cancun` | Txpool validation: blob txs require Ethereum rules (`ethereum_rules == true`), which is false on XDC chain 5051 even though `cancunBlock: 1200` is active |
| EIP-7702 set-code tx | `0x04` | Fail | `-32000: transaction type not supported: type 4 rejected, pool not yet in Prague` | Txpool validation: set-code txs on an XDC chain require `bogotaTime`, which is unset on chain 5051 even though `pragueBlock: 1500` is active |
| EIP-8141 frame tx | `0x06` | Fail | `-32000: invalid sender: invalid frame format: rlp` (and fork-gated at `bogotaTime`) | Txpool decode/validation: requires valid `Hegota0` frame RLP and `bogotaTime`, which is unset on chain 5051 (`type 6 rejected, pool not yet in Bogota`) |

### Post-PQ (type `0x50`) transaction kinds

`eth_estimateGas` for a type `0x50` call (`mode: 0x0`, `pqAlg: 0x2`) also returns
`-32000: failed with 50000000 gas: transaction type not supported: type 0x50 is not active at this block`.
`eth_getPqAccount` reports `"state": "classical"` for both validator and user EOAs because v0.5
validator keys live on `0x...009b`, not the `0x...5050` account registry.

| Scheme (`pqAlg`) | Modes tested | Wire size (m0 / m1) | Result | Observed JSON-RPC error | Failure layer and cause |
|---|---|---|---|---|---|
| ML-DSA-44 (`0x0008`) | `0`, `1` | 3,853 B / 2,539 B | Fail | `-32000: transaction type not supported: type 80 rejected, pool not yet at pqTxBlock` | Txpool fork gate (`pqTxBlock` is unset on 5051) |
| ML-DSA-65 (`0x0002`) | `0`, `1` | 5,382 B / 3,428 B | Fail | `-32000: transaction type not supported: type 80 rejected, pool not yet at pqTxBlock` | Txpool fork gate (`pqTxBlock` is unset on 5051) |
| ML-DSA-87 (`0x0003`) | `0`, `1` | 7,340 B / 4,746 B | Fail | `-32000: transaction type not supported: type 80 rejected, pool not yet at pqTxBlock` | Txpool fork gate (`pqTxBlock` is unset on 5051) |
| SLH-DSA-SHA2-128s (`0x0004`) | `0`, `1` | 8,007 B / 7,975 B | Fail | `-32000: transaction type not supported: type 80 rejected, pool not yet at pqTxBlock` | Txpool fork gate (`pqTxBlock` is unset on 5051) |
| Falcon-512 (`0x0009`) | `0`, `1` | 1,684 B / 785 B | Fail | `-32000: transaction type not supported: type 80 rejected, pool not yet at pqTxBlock` | Txpool fork gate (`pqTxBlock` is unset on 5051; `xone pq account-keygen` does not store Falcon keys yet) |
| Falcon-1024 (`0x000a`) | `0`, `1` | 3,194 B / 1,399 B | Fail | `-32000: transaction type not supported: type 80 rejected, pool not yet at pqTxBlock` | Txpool fork gate (`pqTxBlock` is unset on 5051) |
| leanXMSS-2L16 (`0x0006`, stateful) | `0` | 2,555 B | Fail | `-32000: transaction decode: pq algorithm 0x0006 is not an account signature scheme` | Strict codec decode: stateful XMSS is validator-only (`account: false`) |
| ML-DSA-65 (`0x0002`, mode `2`) | `2` | 3,428 B | Fail | `-32000: transaction decode: pq transaction mode 2 is refused` | Strict codec decode: only modes `0` (register) and `1` (hybrid) are permitted |

## 10. End-user PQ path (Ethereum-aligned profile vs. custom type `0x50`)

### Alignment with the Ethereum-aligned network profile

Per `docs/pq/eth-aligned-network-proposal.md`, end-user post-quantum adoption in xOneRS targets
the Ethereum-aligned roadmap rather than custom transaction types:

- **Primary end-user PQ path (WP / Hegotá-aligned):**
  - **EIP-8141 (`0x06`, `Profile::Hegota0`) frame accounts** using the native `0x81a3`
    `leanSPHINCS-144` verifier in a `PROOF` frame, a `VERIFY` frame checking
    `HASCLAIM(0x81a3, storage[0], TXPARAM 8)` and calling `APPROVE`, and a `SENDER` frame
    executing the call or value transfer, with `xdcFrameFeeRule: "burn"`.
  - **EIP-7702 (`0x04`)** set-code delegation for same-address EOA migration onto a PQ frame
    account.
  - **PQ verify precompiles** (`0x0113` ML-DSA-65 and `0x0115` SLH-DSA-SHA2-128s active from
    `pqBlock: 1`; EIP-8051 `0x0026` ML-DSA-87 when `pqFixedVerifyBlock` is scheduled) for smart
    accounts and vaults.
- **Custom type `0x50` priority:** Type `0x50` is xOne's own custom transaction type and has
  the **lowest priority**. It remains unscheduled (`pqTxBlock` unset) on QNet 5051 while
  validation and tooling focus on the WP-aligned EIP-8141 (`0x06`), EIP-7702 (`0x04`), and
  precompile paths.

### Live QNet 5051 check (19 Dec 2026, blocks `9725–9881`)

After scheduling `"bogotaTime": 1797660960` and `"xdcFrameFeeRule": "burn"` in
`genesis-5051-v05.json` (`--override.genesis`, no datadir wipe; `xone checkconfig` passed with
genesis hash `0xe643d6e60b45c61f5ccfa496b0f42ecf4bafe5d3b3dec01dd3d684137e633580` and matching
chain markers on all nodes), the following checks were executed once chain time passed
`bogotaTime` (block `9881`, timestamp `1797661282`):

| Check | Result | Observed outcome |
|---|---|---|
| Precompile `0x0113` (ML-DSA-65) valid signature (`eth_call`) | Pass | Returned `0x0000...0001` |
| Precompile `0x0113` (ML-DSA-65) 1-byte tampered signature (`eth_call`) | Pass (rejected) | Returned `0x0000...0000` |
| Deploy minimal `0x81a3` `leanSPHINCS-144` PQ frame account | Pass | Block `9727`, `status: 0x1`, `gasUsed: 381,549`; 41-byte runtime code (`HASCLAIM` + `APPROVE`) and `storage[0] = keccak256(pk)` verified on-chain |
| Plain-CALL value transfer to `VERIFY`-only frame account | Reverted (expected) | Block `9727`, `status: 0x0`; minimal `VERIFY`-only bytecode executes `TXPARAM`/`HASCLAIM` on fallback calls, so fund at `CREATE` time (`value > 0`) or add a receive branch |
| Type `0x04` EIP-7702 set-code tx (`eth_sendRawTransaction`) | Blocked (loader gap) | `-32000: transaction type not supported: type 4 rejected, pool not yet in Prague` |
| Type `0x06` EIP-8141 `Hegota0` `leanSPHINCS-144` frame tx (valid and 1-byte tampered) | Blocked (loader gap) | `-32000: transaction type not supported: type 6 rejected, pool not yet in Bogota` |

#### Loader gap identified when pairing `--chainspec` with `--override.genesis`

When a node is launched with both `--chainspec` and `--override.genesis`, `xone` loads the base
fork schedule from `--chainspec` and calls `ChainSpec::read_pq_rows_from_genesis()`
(`crates/xone-chainspec/src/networks.rs`) to merge `PQ_DEVNET_ROWS` from `--override.genesis`.
`read_pq_rows_from_genesis()` does not currently forward `bogotaTime`, `xdcFrameFeeRule`, or
`leanSphincsSet` (those keys are only parsed in `ChainSpec::from_genesis_json()` when running
without `--chainspec`), and silently ignores them during `xone checkconfig`. Forwarding those
three keys in `read_pq_rows_from_genesis()` is required to activate live EIP-7702 (`0x04`) and
EIP-8141 (`0x06`) on a `--chainspec`-backed devnet such as QNet 5051 without wiping datadirs.

The Bogota loader fix forwards `bogotaTime`, `xdcFrameFeeRule`, and `xoneLeanSphincsSet` in
`read_pq_rows_from_genesis()`, which resolves this loader gap. The re-run below confirms it on
live QNet 5051.

### Live QNet 5051 re-run after the Bogota loader fix (19 Dec 2026, blocks `14820–14978`)

The five QNet 5051 nodes were restarted on the `v0.2.21` build that includes the Bogota loader fix, without wiping any
datadir. `"bogotaTime"` was moved to the fresh future value `1797671130` (14:35:30 IST) and
`"xdcFrameFeeRule": "burn"` was kept. Block 0 stayed
`0xe643d6e60b45c61f5ccfa496b0f42ecf4bafe5d3b3dec01dd3d684137e633580`, and the migration stage
stayed `stage4PurePq` (`stageIndex: 0x4`). The checks below ran after chain time passed
`bogotaTime`:

| Check | Result | Observed outcome |
|---|---|---|
| Type `0x04` EIP-7702 set-code tx (`eth_sendRawTransaction`) | Pass | Block `14820`, tx `0xa7590422c0634337c4ffb38085436631f0f67c4b0d8334bd2e81284a8cad2c91`, `status: 0x1`, `gasUsed: 253,606`; the EOA code became the `0xef0100` delegation designator |
| Deploy fresh minimal `0x81a3` `leanSPHINCS-144` PQ frame account, funded with 5 XDC at `CREATE` | Pass | Block `14976`, tx `0x119d49bf21b570d896d4f1279c239792d1a89862221159a35b5823573f519f26`, `status: 0x1`, `gasUsed: 381,549`; account `0x1f662db9bf3aa5ce7a2f8164e228f1627eac358a`, runtime code and `storage[0] = keccak256(pk)` verified on-chain |
| Type `0x04` EIP-7702 re-delegation of the same EOA to the fresh frame account | Delegation applied; call reverted (expected) | Block `14977`, tx `0x432ec3ed47abc15aedb7e5b79a5058089e20012aa46816052c075969edd88aad`, `status: 0x0`, `gasUsed: 500,000`; the EOA code changed to `0xef0100` + `0x1f662db9...358a`, and the plain call into the `VERIFY`-only delegated code reverted, as in the row above |
| Type `0x06` EIP-8141 `Profile::Hegota0` `leanSPHINCS-144` frame tx (valid) | Pass | Block `14978`, tx `0xbdee622a1ac430501fbd5a8a62433e6d71d58f0277fbd29a753a882d5afac65f`, `status: 0x1`, `gasUsed: 384,672`; recipient balance increased by 1 wei and the frame account nonce moved from `1` to `2` |
| Type `0x06` EIP-8141 `Profile::Hegota0` `leanSPHINCS-144` frame tx (1-byte tampered signature) | Pass (rejected) | Refused at submission: `-32000: frame transaction rejected: validation prefix: invalid frame execution: proof frame claim does not hold` |
| Precompile `0x0115` (SLH-DSA-SHA2-128s) valid signature (`eth_call`) | Pass | Returned `0x0000...0001` |
| Precompile `0x0115` (SLH-DSA-SHA2-128s) 1-byte tampered signature (`eth_call`) | Pass (rejected) | Returned `0x0000...0000` |
| Precompile `0x0113` (ML-DSA-65) valid / 1-byte tampered signature (`eth_call`) | Pass | Returned `0x0000...0001` / `0x0000...0000` |

An earlier attempt in the same re-run (14:36 IST) failed to deploy the fresh frame account
because the deploy transaction's fee cap (`gasPrice * 2`) times its `800,000` gas limit came to
just over the node's 1 ether RPC fee cap (`tx fee (1.00 ether) exceeds the configured cap`).
The valid `0x06` then had no deployed sender. Setting the deploy fee cap to `gasPrice` fixed
it, as the `14976` row shows.
