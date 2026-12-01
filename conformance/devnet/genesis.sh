#!/usr/bin/env bash
# Local devnet genesis (CL-grade payload builder): jwt.hex, EL genesis.json, CL config, genesis.ssz, interop keystores.
# No network access at run time. Steps 1-3 only write files; step 4-5 run two pinned binaries and
# need RUN_GENESIS_TOOL=yes (the owner's grant). Env: ROOT RUN N START_DELAY GENESIS_TIME FORCE RUN_GENESIS_TOOL.
set -euo pipefail

ROOT=${ROOT:-$HOME/xone-devnet-1494}
RUN=${RUN:-$ROOT/run}
N=${N:-64}                       # interop validators
START_DELAY=${START_DELAY:-600}  # seconds from now to genesis; start the nodes inside this window
CHAIN_ID=3151908
DEPOSIT=0x4242424242424242424242424242424242424242
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
HOODI=$HERE/../../crates/xone-chainspec/genesis/ethereum/hoodi.json   # source of the system-contract bytecode
TARBALL=$ROOT/dl-eth-beacon-genesis/eth-beacon-genesis_0.0.8_linux_amd64.tar.gz
TARSHA=73b5e33ed309e7bd98bd5f115b032a462b7ed8f1b67b204ac2000016c2f1856b   # GitHub asset digest, ethpandaops/eth-beacon-genesis v0.0.8
LH=$ROOT/bin/lighthouse
MNEMONIC="test test test test test test test test test test test junk"      # public, throwaway: 127.0.0.1 devnet only
CL=$RUN/cl-config

[ -f "$HOODI" ] || { echo "genesis.sh: $HOODI missing (run from a repo checkout)" >&2; exit 1; }
if [ -e "$RUN/genesis.json" ] && [ "${FORCE:-}" != 1 ]; then
  echo "genesis.sh: $RUN/genesis.json exists; FORCE=1 to replace it (genesis time changes, wipe the datadirs)" >&2; exit 1
fi
mkdir -p "$RUN" "$CL"; chmod 700 "$RUN"
GT=${GENESIS_TIME:-$(( $(date +%s) + START_DELAY ))}   # GENESIS_TIME pins it (the genesis hash depends on it)

# 1. JWT secret, 32 random bytes, hex, 0600 (kept if present: nodes already use it)
if [ ! -s "$RUN/jwt.hex" ]; then
  ( umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$RUN/jwt.hex" )
fi
chmod 600 "$RUN/jwt.hex"

# 2. EL genesis: Prague at genesis (Shanghai, Cancun, Prague at time 0), TTD 0. Osaka is not on:
#    Lighthouse v8.3.3 would need Fulu (PeerDAS columns) too; see README.
python3 -I - "$HOODI" "$RUN/genesis.json" "$GT" "$CHAIN_ID" "$DEPOSIT" <<'PY'
import json, sys
hoodi, out, gt, cid, dep = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
src = {k.lower(): v for k, v in json.load(open(hoodi))["alloc"].items()}
alloc = {}
# deposit contract (code + the 31 zero-hash slots of the empty tree), moved to 0x4242..42
alloc[dep] = src["0x00000000219ab540356cbb839cbe05303d7705fa"]
for a in ("0x000f3df6d732807ef1319fb7b8bb8522d0beac02",   # EIP-4788 beacon roots
          "0x0000f90827f1c53a10cb7a02335b175320002935",   # EIP-2935 history storage
          "0x00000961ef480eb55e80d19ad83579a64c007002",   # EIP-7002 withdrawal requests
          "0x0000bbddc7ce488642fb579f8b00f3a590007251"):  # EIP-7251 consolidation requests
    alloc[a] = src[a]
# prefunded test accounts: first three of the public "test ... junk" mnemonic, 1,000,000 ETH each
for a in ("0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266", "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
          "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"):
    alloc[a] = {"balance": hex(10**6 * 10**18)}
g = {
  "config": {
    "chainId": cid,
    "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0, "eip158Block": 0, "byzantiumBlock": 0,
    "constantinopleBlock": 0, "petersburgBlock": 0, "istanbulBlock": 0, "muirGlacierBlock": 0,
    "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
    "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": True,
    "shanghaiTime": 0, "cancunTime": 0, "pragueTime": 0,
    "depositContractAddress": dep,
    "blobSchedule": {
      "cancun": {"target": 3, "max": 6, "baseFeeUpdateFraction": 3338477},
      "prague": {"target": 6, "max": 9, "baseFeeUpdateFraction": 5007716},
    },
  },
  "nonce": "0x0", "timestamp": hex(gt), "extraData": "0x", "gasLimit": "0x2255100", "difficulty": "0x0",
  "mixHash": "0x" + "00" * 32, "coinbase": "0x" + "00" * 20, "baseFeePerGas": "0x3b9aca00",
  "alloc": alloc,
}
json.dump(g, open(out, "w"), indent=1)
PY

# 3. CL config (mainnet preset: the Lighthouse v8.3.3 release binary has no minimal preset).
#    Altair..Electra at epoch 0, Fulu and later never. GENESIS_DELAY 0: genesis time = MIN_GENESIS_TIME = EL timestamp.
cat > "$CL/config.yaml" <<YAML
PRESET_BASE: mainnet
CONFIG_NAME: xone-devnet-1494
MIN_GENESIS_ACTIVE_VALIDATOR_COUNT: $N
MIN_GENESIS_TIME: $GT
GENESIS_FORK_VERSION: 0x10000000
GENESIS_DELAY: 0
ALTAIR_FORK_VERSION: 0x20000000
ALTAIR_FORK_EPOCH: 0
BELLATRIX_FORK_VERSION: 0x30000000
BELLATRIX_FORK_EPOCH: 0
TERMINAL_TOTAL_DIFFICULTY: 0
TERMINAL_BLOCK_HASH: 0x0000000000000000000000000000000000000000000000000000000000000000
TERMINAL_BLOCK_HASH_ACTIVATION_EPOCH: 18446744073709551615
CAPELLA_FORK_VERSION: 0x40000000
CAPELLA_FORK_EPOCH: 0
DENEB_FORK_VERSION: 0x50000000
DENEB_FORK_EPOCH: 0
ELECTRA_FORK_VERSION: 0x60000000
ELECTRA_FORK_EPOCH: 0
FULU_FORK_VERSION: 0x70000000
FULU_FORK_EPOCH: 18446744073709551615
GLOAS_FORK_VERSION: 0x80000000
GLOAS_FORK_EPOCH: 18446744073709551615
HEZE_FORK_VERSION: 0x90000000
HEZE_FORK_EPOCH: 18446744073709551615
SECONDS_PER_SLOT: 6
SLOT_DURATION_MS: 6000
SECONDS_PER_ETH1_BLOCK: 6
MIN_VALIDATOR_WITHDRAWABILITY_DELAY: 256
SHARD_COMMITTEE_PERIOD: 256
ETH1_FOLLOW_DISTANCE: 16
PROPOSER_REORG_CUTOFF_BPS: 1667
ATTESTATION_DUE_BPS: 3333
AGGREGATE_DUE_BPS: 6667
SYNC_MESSAGE_DUE_BPS: 3333
CONTRIBUTION_DUE_BPS: 6667
INACTIVITY_SCORE_BIAS: 4
INACTIVITY_SCORE_RECOVERY_RATE: 16
EJECTION_BALANCE: 16000000000
MIN_PER_EPOCH_CHURN_LIMIT: 4
CHURN_LIMIT_QUOTIENT: 65536
MAX_PER_EPOCH_ACTIVATION_CHURN_LIMIT: 8
PROPOSER_SCORE_BOOST: 40
REORG_HEAD_WEIGHT_THRESHOLD: 20
REORG_PARENT_WEIGHT_THRESHOLD: 160
REORG_MAX_EPOCHS_SINCE_FINALIZATION: 2
DEPOSIT_CHAIN_ID: $CHAIN_ID
DEPOSIT_NETWORK_ID: $CHAIN_ID
DEPOSIT_CONTRACT_ADDRESS: $DEPOSIT
MAX_PAYLOAD_SIZE: 10485760
MAX_REQUEST_BLOCKS: 1024
EPOCHS_PER_SUBNET_SUBSCRIPTION: 256
MIN_EPOCHS_FOR_BLOCK_REQUESTS: 33024
TTFB_TIMEOUT: 5
RESP_TIMEOUT: 10
ATTESTATION_PROPAGATION_SLOT_RANGE: 32
MAXIMUM_GOSSIP_CLOCK_DISPARITY: 500
MESSAGE_DOMAIN_INVALID_SNAPPY: 0x00000000
MESSAGE_DOMAIN_VALID_SNAPPY: 0x01000000
SUBNETS_PER_NODE: 2
ATTESTATION_SUBNET_COUNT: 64
ATTESTATION_SUBNET_EXTRA_BITS: 0
ATTESTATION_SUBNET_PREFIX_BITS: 6
MAX_REQUEST_BLOCKS_DENEB: 128
MAX_REQUEST_BLOB_SIDECARS: 768
MIN_EPOCHS_FOR_BLOB_SIDECARS_REQUESTS: 4096
BLOB_SIDECAR_SUBNET_COUNT: 6
MAX_BLOBS_PER_BLOCK: 6
MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA: 128000000000
MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT: 256000000000
BLOB_SIDECAR_SUBNET_COUNT_ELECTRA: 9
TARGET_BLOBS_PER_BLOCK_ELECTRA: 6
MAX_BLOBS_PER_BLOCK_ELECTRA: 9
MAX_REQUEST_BLOB_SIDECARS_ELECTRA: 1152
WHISK_EPOCHS_PER_SHUFFLING_PHASE: 256
WHISK_PROPOSER_SELECTION_GAP: 2
NUMBER_OF_CUSTODY_GROUPS: 128
DATA_COLUMN_SIDECAR_SUBNET_COUNT: 128
MAX_REQUEST_DATA_COLUMN_SIDECARS: 16384
SAMPLES_PER_SLOT: 8
CUSTODY_REQUIREMENT: 4
VALIDATOR_CUSTODY_REQUIREMENT: 8
BALANCE_PER_ADDITIONAL_CUSTODY_GROUP: 32000000000
MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS: 4096
BLOB_SCHEDULE: []
MAX_REQUEST_PAYLOADS: 128
YAML
echo 0 > "$CL/deposit_contract_block.txt"
( umask 077; printf '%s\n' "$MNEMONIC" > "$RUN/mnemonic.txt" )
cat > "$RUN/mnemonics.yaml" <<YAML
- mnemonic: "$MNEMONIC"
  start: 0
  count: $N
  balance: 32000000000
  wd_address: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
  wd_prefix: "0x01"
YAML
echo "genesis.sh: wrote jwt.hex genesis.json cl-config/{config.yaml,deposit_contract_block.txt} mnemonics.yaml in $RUN (genesis time $GT)"

# 4. genesis.ssz and 5. interop keystores: run two pinned binaries, only with the owner's grant.
if [ "${RUN_GENESIS_TOOL:-}" != yes ]; then
  cat >&2 <<MSG
genesis.sh: STOP before genesis.ssz. Next steps run, with no network:
  - ethpandaops/eth-beacon-genesis v0.0.8 (extracted from $TARBALL, sha256 $TARSHA)
  - $LH account validator recover (N=$N keystores)
Set RUN_GENESIS_TOOL=yes once the owner has granted both.
MSG
  exit 3
fi
echo "$TARSHA  $TARBALL" | sha256sum -c -
mkdir -p "$RUN/tools" && tar -xzf "$TARBALL" -C "$RUN/tools"
"$RUN/tools/eth-genesis-state-generator" beaconchain --eth1-config "$RUN/genesis.json" \
  --config "$CL/config.yaml" --mnemonics "$RUN/mnemonics.yaml" --state-output "$CL/genesis.ssz"
"$LH" account validator recover --testnet-dir "$CL" --datadir "$RUN/lh-vc" --secrets-dir "$RUN/lh-vc/secrets" \
  --mnemonic-path "$RUN/mnemonic.txt" --first-index 0 --count "$N"
ls -l "$CL/genesis.ssz"
