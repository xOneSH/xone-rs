#!/bin/bash
# Hive entrypoint for the xOneRS client (the first adapter, completed for real Hive).
# Hive injects /genesis.json, optional /chain.rlp and /blocks/*.rlp, and HIVE_* env.

set -e

XONE="${XONE_BIN:-/usr/local/bin/xone}"
DATADIR="${XONE_DATADIR:-/xone-hive-datadir}"
LOG="${HIVE_LOGLEVEL:-3}"

if [ ! -x "$XONE" ]; then
    echo "xone binary not found at $XONE" >&2
    exit 1
fi
# discv4/discv5 do not inject a genesis. Use the image default so
# discovery can bind. When Hive injects /genesis.json, that file wins.
if [ ! -f /genesis.json ]; then
    if [ ! -f /default-genesis.json ]; then
        echo "Hive did not inject /genesis.json and the image has no default-genesis.json" >&2
        exit 1
    fi
    echo "Hive did not inject /genesis.json; using the image default genesis."
    cp /default-genesis.json /genesis.json
fi

mkdir -p "$DATADIR"

# Honour the exclusion manifest when a suite name is provided.
if [ -n "${HIVE_XONE_SUITE:-}" ] && [ -f /exclusions.json ]; then
    python3 - "$HIVE_XONE_SUITE" <<'PY'
import json, sys
suite = sys.argv[1]
data = json.load(open("/exclusions.json"))
excluded = data.get("exclude") or data.get("exclusions") or data.get("skip") or []
if isinstance(data, list):
    excluded = data
if not isinstance(excluded, list):
    excluded = []
if suite in excluded:
    print(f"suite {suite} is excluded by exclusions.json", file=sys.stderr)
    sys.exit(2)
PY
fi

mv /genesis.json /genesis-input.json
python3 /mapper.py < /genesis-input.json > /genesis.json
CHAIN_ID=$(python3 -c 'import json; print(json.load(open("/genesis.json"))["config"]["chainId"])')
echo "Mapped genesis for xOneRS, chain id $CHAIN_ID"

COMMON=(--datadir "$DATADIR" --override.genesis /genesis.json --verbosity "$LOG")

echo "Initializing datadir from genesis..."
"$XONE" "${COMMON[@]}" init /genesis.json

# Some imports are expected to fail (invalid last block). Do not abort the script.
set +e
if [ -f /chain.rlp ]; then
    echo "Importing /chain.rlp..."
    "$XONE" "${COMMON[@]}" import /chain.rlp
else
    echo "No /chain.rlp."
fi
if [ -d /blocks ]; then
    mapfile -t BLOCKS < <(ls /blocks/*.rlp 2>/dev/null | sort -n)
    if [ ${#BLOCKS[@]} -eq 0 ]; then
        echo "No /blocks/*.rlp."
    elif [ ${#BLOCKS[@]} -eq 1 ]; then
        echo "Importing ${BLOCKS[0]}..."
        "$XONE" "${COMMON[@]}" import "${BLOCKS[0]}"
    else
        echo "Importing $((${#BLOCKS[@]}-1)) blocks then the last one..."
        cat "${BLOCKS[@]:0:${#BLOCKS[@]}-1}" > /tmp/combined.rlp
        "$XONE" "${COMMON[@]}" import /tmp/combined.rlp
        "$XONE" "${COMMON[@]}" import "${BLOCKS[-1]}"
    fi
fi
set -e

# Hive Engine JWT (hivesim.ENGINEAPI_JWT_SECRET): 32 ASCII bytes of "secret".
# Owner-only from creation: v0.2.20 and earlier refuse an authrpc JWT secret file that
# others can read or write (later releases load it with a warning). The chmod also covers a file
# left by an earlier start. Other releases accept any mode, so this works for them too.
(umask 077 && echo "0x7365637265747365637265747365637265747365637265747365637265747365" > /jwtsecret)
chmod 600 /jwtsecret

FLAGS=(
    "${COMMON[@]}"
    --http --http.addr 0.0.0.0 --http.port 8545
    --http.api eth,net,web3,txpool,admin,debug,trace,testing
    --http.vhosts "*"
    --http.corsdomain "*"
    --authrpc.addr 0.0.0.0 --authrpc.port 8551
    --authrpc.vhosts "*"
    --authrpc.jwtsecret /jwtsecret
    --rpc.bucket.burst 1000000
    --rpc.bucket.rate 1000000
    --rpc.bucket.global.burst 1000000
    --rpc.bucket.global.rate 1000000
    --rpc.rangelimit 0
    --txpool.pricelimit 1
    --rpc.batch-response-max-size 67108864
    --ws --ws.addr 0.0.0.0 --ws.port 8546
    --ws.api eth,net,web3,txpool,admin,debug,trace,testing
    --ws.origins "*"
    --port 30303
    --discovery.port 30303
    --discovery.v4.standard
    --snap.offer2
)

IP=$(hostname -i 2>/dev/null | awk '{print $1}')
if [ -n "$IP" ]; then
    FLAGS+=(--nat "extip:${IP}")
else
    FLAGS+=(--nat none)
fi

if [ -n "${HIVE_DISCV5:-}" ] && [ "$HIVE_DISCV5" != "0" ]; then
    FLAGS+=(--discovery.v5)
fi

if [ -n "${HIVE_GRAPHQL_ENABLED:-}" ] && [ "$HIVE_GRAPHQL_ENABLED" != "0" ]; then
    FLAGS+=(--graphql)
fi

# Hive test setting only (geth's Hive client does the same); the client default stays safe and refuses unprotected txs.
if [ -n "${HIVE_ALLOW_UNPROTECTED_TX:-}" ] && [ "$HIVE_ALLOW_UNPROTECTED_TX" != "0" ]; then
    FLAGS+=(--rpc.allow-unprotected-txs)
fi

# The block executor's engine for this image (Dockerfile ARG exec_backend, evm2-diff.yaml). Only
# the node takes it: `xone import` above runs /chain.rlp and /blocks on revm whatever is set here.
if [ -n "${XONE_EXEC_BACKEND:-}" ]; then
    FLAGS+=(--exec.backend "$XONE_EXEC_BACKEND")
fi

if [ -n "${HIVE_BOOTNODE:-}" ]; then
    FLAGS+=(--bootnodes "$HIVE_BOOTNODE")
fi

if [ -n "${HIVE_NETWORK_ID:-}" ]; then
    FLAGS+=(--networkid "$HIVE_NETWORK_ID")
else
    FLAGS+=(--networkid "$CHAIN_ID")
fi

if [ ! -f /version.txt ]; then
    "$XONE" version > /version.txt 2>/dev/null || echo "xone" > /version.txt
fi

echo "Starting xone: ${FLAGS[*]}"
exec "$XONE" "${FLAGS[@]}"
