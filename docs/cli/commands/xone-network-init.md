# xone network init

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write genesis.json, forks.json and per-node config.toml, node key, static nodes and masternode key for a local private network.

Usage: xone network init [OPTIONS] --out <dir>

Options:
      --out <dir>


      --masternodes <n>
          [default: 4]

      --period <n>
          [default: 2]

      --chain-id <n>
          [default: 1337]

      --base-port <n>
          [default: 30303]

      --v2
          Start in XDPoS V2 (switchBlock 0) instead of V1 with the switch at block 2700. A V1 chain of more than one masternode stops after its first checkpoint, block 900 (later V1 blocks need an M2 co-signature), unless V2 starts there (--switch-block 900).

      --switch-block <block>
          The XDPoS V2 switch block: 0 (as --v2) or 900 (V1 for the first epoch, then V2). A later switch is refused: V1 blocks after the first epoch need an M2 co-signature, which the producer does not build.

      --upgrades <profile>
          Upgrade schedule. private-latest (default): the canonical WP v0.5 ladder on 900-block epochs through block 10,800, with mainnet tokenomics and a 420,000,000 genesis gas limit, as XDC mainnet's block 1. all: every upgrade XDC mainnet has, then Prague (1100) and Osaka (1200). mainnet: the mainnet upgrades only, in mainnet order, 100 blocks apart (block 100 to 1000), and none it lacks; XDPoS reward and V2 config from mainnet. devnet: the pinned geth-XDC devnet schedule (for geth-XDC peers). private-latest: the same canonical ladder, V1 to block 900 and V2 from 901.

          [default: private-latest]
          [possible values: devnet, mainnet, all, private-latest]

      --pq
          With --upgrades private-latest, in a pq-devnet build only: PQ precompiles, Bogota and WP v0.5 Stage 1 from block 5400 (pqBlock), hybrid QCs and WP v0.5 Stage 2 from block 6300 (pqConsensusBlock), an ML-DSA-65 keystore per masternode and role under NET/pq and the role-key registry prefilled with their keys.

      --pq-pair <pair>
          With --pq: the hybrid consensus pair. mldsa65 (default when left out): ML-DSA-65 role keys (id 0x0002), no policy row. mldsa87: ML-DSA-87 role keys (id 0x0003) and the registry prefilled with them, and the chain PQ policy row xonePqPolicy with pair ecdsa+mldsa87, account scheme [3], minCategory 5, registration 1800, hybrid 3600.

          [possible values: mldsa65, mldsa87]

      --keys <DIR>
          Key sets made beforehand instead of fresh ones: DIR/v<i>/validator.key (hex secp256k1 secret) for masternode i from 0; with --pq also DIR/password (mode 0600) and DIR/pq/<address>-{seal,vote,timeout}.json. A DIR/v<masternodes> set is refused.

      --pq-backup [<BLOCK>]
          With --pq: the SLH-DSA-SHA2-128s consensus backup. pqBackupSwitchBlock BLOCK (5400 when left out; a multiple of the epoch 900 after 6300) in the genesis config, an SLH-DSA-SHA2-128s keystore per masternode at NET/pq/<address>-backup.json (with --keys: DIR/pq/<address>-backup.json) and its commitment in the role-key registry. From the switch epoch votes and timeouts count only with the backup key, which the node picks up beside --mine.pq-key.

      --pq-v05
          With --pq, in a pq-devnet build only: a v0.5 network. the canonical WP v0.5 rows are kept (pqVerifyBlock and pqV05Stage1Block at 5400), the v0.5 PQRegistry 0x...009b is installed with each masternode's seal key as its candidate key, and the legacy role-key registry 0x...5051 is not installed.

      --faucet <ADDR[:WEI]>
          With --upgrades private-latest: one more funded genesis account, 0x or xdc address, at most 1,000,000 XDC (10^24 wei, the default when WEI is left out), carved from the treasury. A larger amount is refused before any file is written.

      --treasury <ADDR>
          Required: the operator account that holds XDC mainnet's total supply less the 0x88 stakes (10,000,000 XDC per masternode) and the test funds (the dev account and --faucet, at most 10,000,000 XDC together). Never the zero address or mainnet's supply holder or foundation wallet.

      --foundation <ADDR>
          The foundation wallet that receives 10% of each reward (XDPoS foudationWalletAddr). Default: the devnet genesis's. Never the zero address.

      --rewards <profile>
          Epoch reward and V2 tier rewards. mainnet (default): XDC mainnet's (5,000 XDC per 900-block checkpoint, tier rewards 0). devnet: opt-in for upgrade tests with --upgrades devnet or private-latest, the devnet fork table's (7,125 XDC, tier rewards from round 50,000); NOT mainnet-like, forks.json and the output say so.

          [default: mainnet]
          [possible values: mainnet, devnet]

  -h, --help
          Print help
```
