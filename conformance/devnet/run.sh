#!/usr/bin/env bash
# Local devnet (CL-grade payload builder): PRINTS the commands, runs nothing. Each needs the owner's grant. Env: ROOT RUN XONE_BIN.
set -euo pipefail
ROOT=${ROOT:-$HOME/xone-devnet-1494}
RUN=${RUN:-$ROOT/run}
B=$ROOT/bin
X=${XONE_BIN:-$B/xone}
cat <<EOT
# one-time init
$B/geth --datadir $RUN/geth init $RUN/genesis.json
$X --datadir $RUN/xone init $RUN/genesis.json

# run (127.0.0.1 only; start inside START_DELAY of genesis.sh)
systemd-run --unit devnet-geth --nice 10 -p MemoryMax=4G -p MemorySwapMax=0 -p OOMScoreAdjust=1000 \\
  $B/geth --datadir $RUN/geth --networkid 3151908 \\
  --http --http.addr 127.0.0.1 --http.port 18545 --authrpc.addr 127.0.0.1 --authrpc.port 18551 \\
  --authrpc.jwtsecret $RUN/jwt.hex --port 30313 --nodiscover --syncmode full
systemd-run --unit devnet-xone --nice 10 -p MemoryMax=4G -p MemorySwapMax=0 -p OOMScoreAdjust=1000 \\
  $X --datadir $RUN/xone --override.genesis $RUN/genesis.json --networkid 3151908 \\
  --http --http.addr 127.0.0.1 --http.port 18546 --authrpc.addr 127.0.0.1 --authrpc.port 18561 \\
  --authrpc.jwtsecret $RUN/jwt.hex --port 30314 --nodiscover
systemd-run --unit devnet-lh-bn --nice 10 -p MemoryMax=4G -p MemorySwapMax=0 -p OOMScoreAdjust=1000 \\
  $B/lighthouse bn --testnet-dir $RUN/cl-config --datadir $RUN/lh-bn \\
  --execution-endpoint http://127.0.0.1:18561 --execution-jwt $RUN/jwt.hex \\
  --http --http-address 127.0.0.1 --http-port 15052 --port 19000 --disable-enr-auto-update \\
  --enr-address 127.0.0.1 --disable-peer-scoring --target-peers 0 --enable-private-discovery
systemd-run --unit devnet-lh-vc --nice 10 -p MemoryMax=2G -p MemorySwapMax=0 -p OOMScoreAdjust=1000 \\
  $B/lighthouse vc --testnet-dir $RUN/cl-config --datadir $RUN/lh-vc --beacon-nodes http://127.0.0.1:15052 \\
  --init-slashing-protection --suggested-fee-recipient 0x0000000000000000000000000000000000000001

# stop
systemctl stop devnet-geth devnet-lh-bn devnet-lh-vc devnet-xone
EOT
