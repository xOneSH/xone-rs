# QNet 5051: add a validator (GP5 or the legacy XDPoSChain client)

This page tells an operator how to add a new masternode to XDC QNet (chain 5051) from a local machine.
It was written from the first two additions on 9-10 Dec 2026 (a GP5 validator and the legacy
XDPoSChain `pq5051` client). Every command here was run on the live chain or on the chain-5052 devnet.

QNet is a hybrid post-quantum devnet. A 5051 masternode needs two keys:

- a secp256k1 (ECDSA) key: the validator address, the stake owner, the classical half of every signature;
- an ML-DSA-65 key: the post-quantum half of every seal, vote and timeout from block 2,700. It is
  registered on chain in the role-key registry at `0x0000000000000000000000000000000000005051`.

## 0. Read this first: quorum

A block needs more than `0.667 × N` votes, where N is the number of masternodes.

| masternodes | votes needed | can be down |
|---|---|---|
| 4 | 3 | 1 |
| 5 | 4 | 1 |
| 6 | 5 | 1 |

A new validator that cannot send and receive votes is a seat that never votes. With 5 masternodes,
one such seat is survivable (4 of 5 vote). With 6 masternodes and two such seats only 4 of 6 vote,
and **the chain stops**.

So, before you propose:

1. Your node must exchange consensus messages (votes, timeouts) with the other masternodes. It must
   peer directly with them, or every node between them must relay those messages. xOneRS releases
   up to v0.2.19 do not relay them, so a validator behind followers on those releases misses every
   turn. From v0.2.20 every xOneRS node on an XDPoS V2 chain, QNet included, verifies the votes,
   timeouts and sync info of its peers and relays the valid ones, whether or not it produces blocks.
   Run the followers between your node and the others on v0.2.20 or later, or peer directly.
2. Count the masternodes that vote today. After your addition, the voting ones must still be more
   than `0.667 × N`.
3. Use one account per validator. Never run one key in two processes.

## 1. Tools

- A client build with PQ signing:
  - GP5: `XDCIndia/go-ethereum` main, `go run build/ci.go install -static ./cmd/geth`.
  - Legacy client: `XDCIndia/XDPoSChain` branch `pq5051`, `make XDC` (binary `XDC`).
- `cast` from Foundry, for contract calls.
- `jq`.
- The 5051 genesis: `docs/xdc/qnet5051-genesis.json` in GP5 (it carries the XDPoS values the chain
  runs: reward 7125, timeoutPeriod 10, the round-50,000 V2 config). Do not use an older genesis with
  reward 5000; it splits from the chain at the first reward block after round 50,000 (block 50,360).
- The QNet peers: `ops/bootnodes/qnet.txt` in this repository. Every QNet node runs
  `--rlpx.pq strict` and `--nodiscover`, so peers are configured, not discovered.
- An RPC URL of a 5051 node that accepts transactions with a fee above 1 XDC (see step 4). Below,
  `RPC=<your 5051 RPC URL>`.

Commands below use GP5 (`geth`). The legacy client takes the same sub-commands and flags (`XDC`).

## 2. Make the keys (one directory per validator)

```bash
V=$HOME/qnet5051-validator-1           # a new directory for each validator
mkdir -p $V && chmod 700 $V
openssl rand -base64 33 | tr -d '\n' > $V/password && chmod 600 $V/password

geth account new       --datadir $V --password $V/password   # prints the validator address
VAL=0x<the address printed above>
KS=$(ls $V/keystore/*)
```

Then make the ML-DSA-65 keys with **one** of two paths. Do not mix them: the later steps name which
path each command belongs to.

**Path A: GP5 (one key for all three roles).** The GP5 tool makes one key, and the registry holds
that one key for all three roles.

```bash
geth account pq-keygen --datadir $V --password $V/password   # ML-DSA-65 key in $V/pqkeystore
PQ=$(ls $V/pqkeystore/*.json)
```

**Path B: xone (one key for each role).** Make the three keys with a `pq-devnet` build of xone. No
second client is needed for the keys, the registration or the node.

```bash
xone pq keygen --out $V/pq --password $V/password
# seal     .../pq-seal.json key-keccak256=0x…
# vote     .../pq-vote.json key-keccak256=0x…
# timeout  .../pq-timeout.json key-keccak256=0x…
PQ=$V/pq-seal.json    # xone reads the -vote.json and -timeout.json files next to it
```

Each file is `xone-pq-2` at mode 0600, and the command refuses to overwrite a file. The GP5 commands
(`geth account pq-register`, `geth account pq-check` and the `geth` node of step 5) take one key file;
do not point them at these role files.

Keep `$V` private and backed up. Never put a key or the password on a command line or in a log.

## 3. Fund the validator account

The validator account pays for its own stake and gas. The stake then belongs to the validator key,
and nobody else can resign it.

| item | amount |
|---|---|
| stake (`minCandidateCap`) | 10,000,000 XDC |
| 3 registry calls (about 7.14 M gas each at the 625 gwei base fee) | about 13.5 XDC |
| KYC upload and propose | under 1 XDC |
| margin for block-signing transactions | 50-100 XDC |

```bash
cast call --rpc-url $RPC 0x0000000000000000000000000000000000000088 'minCandidateCap()(uint256)'
# send 10,000,100 XDC to $VAL from a funded account (your own wallet; not shown here)
cast balance --ether --rpc-url $RPC $VAL
```

## 4. Register the ML-DSA-65 keys (Seal, Vote, Timeout)

Path A:

```bash
geth account pq-register --send --validator $VAL --rpc $RPC \
  --keystore $V/keystore --password $V/password --pq.keyfile $PQ
```

Path B:

```bash
xone pq register --keystore $KS --password $V/password --pq.keyfile $PQ --rpc $RPC
```

The command signs a proof of possession for each role and sends three `register(role, key, pop)`
transactions. It checks the target epoch before each send and runs `pq-check` at the end. Expected end:

```
Seal     k=0: active alg=2 epochs N– key-keccak256=… MATCH
Vote     k=0: active alg=2 epochs N– key-keccak256=… MATCH
Timeout  k=0: active alg=2 epochs N– key-keccak256=… MATCH
```

- A node with the default `--rpc.txfeecap 1` refuses these transactions ("tx fee exceeds the
  configured cap"). Use a node started with `--rpc.txfeecap 0`.
- The keys take effect at the target epoch printed by the command. Register **before** you propose,
  so that the keys are valid when the validator enters the masternode set. A masternode without
  keys in a hybrid epoch has every signature refused.

Check at any time. Path A:

```bash
geth account pq-check --validator $VAL --epoch <N> --rpc $RPC --pq.keyfile $PQ
```

Path B: `xone pq register` reads the three records back and prints `MATCH` for each role (a role that is
already registered is skipped), so run the same command again to check.

## 5. Run the node as a signer, at the head, before you propose

```bash
geth init --datadir $V/data qnet5051-genesis.json
L=ops/bootnodes/qnet.txt   # from this repository; one enode per line
{ echo "[Node.P2P]"
  printf 'StaticNodes = [%s]\n'  "$(grep ^enode $L | sed 's/.*/"&"/' | paste -sd,)"
  printf 'TrustedNodes = [%s]\n' "$(grep ^enode $L | sed 's/.*/"&"/' | paste -sd,)"; } > $V/p2p.toml

geth --config $V/p2p.toml --datadir $V/data --networkid 5051 --nodiscover --rlpx.pq strict \
  --syncmode full --port 30303 --http --http.addr 127.0.0.1 --http.port 8545 \
  --http.api eth,net,web3,XDPoS \
  --mine --miner.etherbase $VAL --unlock $VAL --password $V/password --keystore $V/keystore \
  --pq.keyfile $PQ --pq.password $V/password \
  --ethstats "<name>:<secret>@stats.xdcindia.com:443"
```

- Static and trusted peers come from the TOML file. GP5 and the legacy client ignore
  `static-nodes.json`; it is deprecated.
- Use an identifiable `--ethstats` name (`net-host-os-country-iptail` style) so the node shows on SkyNet.
- Run it as a service (systemd `Restart=on-failure`) and let it reach the head with peers before step 6.
- Path B: start the node with xone instead of the command above. Replace its account and PQ flags
  (`--unlock`, `--password`, `--keystore`, `--pq.keyfile`, `--pq.password`) with
  `--mine --keystore $KS --password $V/password --mine.pq-key $PQ` (one password opens the account and the three role files;
  xone reads the vote and timeout files next to `$PQ`). The other geth flags of that block do not apply to it.
- In the log you must see `XDPoS miner account unlocked` and `[PQ signer] ML-DSA-65 key loaded`.

## 6. Upload KYC and propose

```bash
cast send --rpc-url $RPC --keystore $KS --password-file $V/password --legacy \
  0x0000000000000000000000000000000000000088 'uploadKYC(string)' '<kyc reference>'

cast send --rpc-url $RPC --keystore $KS --password-file $V/password --legacy --value 10000000ether \
  0x0000000000000000000000000000000000000088 'propose(address)' $VAL

cast call --rpc-url $RPC 0x0000000000000000000000000000000000000088 'getCandidates()(address[])'
cast call --rpc-url $RPC 0x0000000000000000000000000000000000000088 'getCandidateOwner(address)(address)' $VAL
```

`propose` reverts without a KYC upload from the sender. The candidate owner must be `$VAL`.

## 7. Check that it joins and mints

The masternode set changes at an epoch switch. QNet switches epochs by **round**, not by block
number (900 rounds per epoch). The set for a switch is read at its gap round (450 rounds before), so
a propose that lands after the gap round joins one epoch later.

```bash
cast rpc --rpc-url $RPC XDPoS_getMasternodesByNumber '"latest"' | jq '{Number,Round,Masternodes,Penalty}'
```

After it joins:

- Its turn is the round where `round % 900 % N` equals its index in `Masternodes`.
- On each of its turns, a block with `miner == $VAL` and a 3,374-byte `validator` field must appear,
  with the same hash on every client.
- A missed turn costs the chain a 10 s timeout. If it misses turns, stop the node and resign (step 8).
- From round 50,000 a masternode that mines fewer than 5 blocks in an epoch, or sends fewer than 30
  block-signing transactions to `0x89`, is penalised for 5 epochs.

## 8. Resign and withdraw

```bash
cast send --rpc-url $RPC --keystore $KS --password-file $V/password --legacy \
  0x0000000000000000000000000000000000000088 'resign(address)' $VAL
# after the lock period:
cast call --rpc-url $RPC 0x0000000000000000000000000000000000000088 'getWithdrawBlockNumbers()(uint256[])' --from $VAL
cast send --rpc-url $RPC --keystore $KS --password-file $V/password --legacy \
  0x0000000000000000000000000000000000000088 'withdraw(uint256,uint256)' <blockNumber> <index>
```

## 9. Record of the first additions

| date | client | validator | result |
|---|---|---|---|
| 9 Dec 2026 | GP5 | `0x1e2016D196888907E9052DB934159bC7504B7131` | Registered (blocks 39,078-39,080), proposed (block 39,131), joined at round 39,604. Missed every turn: it received no votes through xOneRS followers, which did not relay them then. |
| 10 Dec 2026 | legacy XDPoSChain `pq5051` | `0x3aB53e79a62068C48be91F94D4d0Ac2B3CF9aa24` | Keys made, not proposed: with 6 masternodes and two seats that cannot vote, the chain would stop (section 0). |
