#!/usr/bin/env bash
# Join plan for one xOneRS node on hegota-devnet-N, on a fleet server. By default it only prints the plan.
#
#   conformance/hegota-devnet-1/join.sh --configs DIR --xone BIN --host-ip IP [--net devnet-1] [--base /root/hegota-devnet-1]
#                                       [--cl-image IMAGE] [--apply SSH_TARGET]
#
# Without --apply: prints every command, nothing runs anywhere. With --apply it runs the plan over ssh on
# SSH_TARGET (for a lab host through a jump host: --apply "<jump-host> ssh -p <port> <user>@<host-alias>"), and only when
# HEGOTA_JOIN_CONFIRM=<net> is set as well. Never point it at the key-generation host or at a host that runs an XDC validator you
# have not cleared. It starts two processes under nice: xone (EL) and one consensus client container (CL).
set -euo pipefail

net=devnet-1 base= configs= xone= ip= apply= cl_image=
el_p2p=30313 el_auth=8561 el_http=8555 el_metrics=6070 cl_p2p=9010 cl_http=5062
while [ $# -gt 0 ]; do
  case "$1" in
    --net) net=$2; shift 2 ;;
    --configs) configs=$2; shift 2 ;;
    --xone) xone=$2; shift 2 ;;
    --host-ip) ip=$2; shift 2 ;;
    --base) base=$2; shift 2 ;;
    --cl-image) cl_image=$2; shift 2 ;;
    --apply) apply=$2; shift 2 ;;
    *) echo "join.sh: unknown argument $1" >&2; exit 1 ;;
  esac
done
[ -n "$configs" ] && [ -n "$xone" ] && [ -n "$ip" ] || { echo "join.sh: --configs, --xone and --host-ip are required" >&2; exit 1; }
[[ $net =~ ^devnet-[0-9]+$ ]] || { echo "join.sh: --net must be devnet-N" >&2; exit 1; }
base=${base:-/root/hegota-$net}
cl_image=${cl_image:-ethpandaops/lighthouse:hegota-$net}
for f in genesis.json config.yaml enodes.txt bootstrap_nodes.txt genesis.ssz deposit_contract_block.txt; do
  [ -s "$configs/$f" ] || { echo "join.sh: $configs/$f missing (run fetch.sh)" >&2; exit 1; }
done
chain=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["config"]["chainId"])' "$configs/genesis.json")
bootnodes=$(grep -v '^\s*$' "$configs/enodes.txt" | paste -sd, -)
cl_boot=$(grep -o 'enr:[A-Za-z0-9_-]*' "$configs/bootstrap_nodes.txt" | paste -sd, -)
checkpoint="https://checkpoint-sync.hegota-$net.ethpandaops.io"
public_rpc="https://rpc.hegota-$net.ethpandaops.io"

plan=$(cat <<EOF
set -euo pipefail
# 0. Preflight: ports free, disk, nothing of ours already running.
for p in $el_p2p $el_auth $el_http $el_metrics $cl_p2p $cl_http; do ! ss -Hltn "sport = :\$p" | grep -q . || { echo "port \$p in use"; exit 1; }; done
df -h $(dirname "$base") | tail -1
mkdir -p $base/configs $base/el $base/cl $base/bin
# 1. Files (copied by join.sh before this runs): $base/configs/*, $base/bin/xone
openssl rand -hex 32 > $base/jwt.hex && chmod 600 $base/jwt.hex
# 2. EL: xOneRS, Ethereum profile from the published genesis (offline init first; strict keys).
nice $base/bin/xone --chainspec.strict --datadir $base/el init $base/configs/genesis.json
nohup nice $base/bin/xone --datadir $base/el --override.genesis $base/configs/genesis.json --networkid $chain \\
  --bootnodes $bootnodes --discovery.v4.standard --port $el_p2p --discovery.port $el_p2p --nat extip:$ip \\
  --authrpc.addr 127.0.0.1 --authrpc.port $el_auth --authrpc.jwtsecret $base/jwt.hex \\
  --http --http.addr 127.0.0.1 --http.port $el_http --http.api eth,net,web3 \\
  --metrics --metrics.addr 0.0.0.0 --metrics.port $el_metrics > $base/el/xone.log 2>&1 &
echo \$! > $base/el/xone.pid
# 3. CL: one consensus client in a container, checkpoint sync, paired over the engine API.
docker run -d --name xone-hegota-$net-cl --network host --restart no -v $base:$base $cl_image \\
  lighthouse bn --testnet-dir $base/configs --datadir $base/cl --execution-endpoint http://127.0.0.1:$el_auth \\
  --execution-jwt $base/jwt.hex --checkpoint-sync-url $checkpoint --boot-nodes $cl_boot \\
  --port $cl_p2p --http --http-address 127.0.0.1 --http-port $cl_http --enr-address $ip
# 4. Verify: head against the public RPC, then the dashboards.
sleep 60
curl -s -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_syncing","params":[]}' http://127.0.0.1:$el_http
curl -s -H 'content-type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' $public_rpc
EOF
)

echo "# hegota-$net join plan (chain $chain, $(grep -c . "$configs/enodes.txt") EL bootnodes, CL image $cl_image)"
echo "# configs: $(grep '^commit ' "$configs/PIN" 2>/dev/null || echo 'commit unknown')"
echo "$plan"
cat <<EOF
# After it syncs (not done by this script):
#  - Prometheus: add $ip:$el_metrics as a target on the monitoring host; check the series in Grafana.
#  - SkyNet / ethstats: register the node name per the fleet naming rule; a deploy is not done until both show it.
#  - Stop: kill \$(cat $base/el/xone.pid); docker rm -f xone-hegota-$net-cl
EOF

[ -z "$apply" ] && exit 0
[ "${HEGOTA_JOIN_CONFIRM:-}" = "$net" ] || { echo "join.sh: set HEGOTA_JOIN_CONFIRM=$net to apply" >&2; exit 1; }
# shellcheck disable=SC2086 # the target is a word list (the ssh command words, then the server)
tar -C "$configs" -cf - . | $apply "mkdir -p $base/configs && tar -C $base/configs -xf -"
# shellcheck disable=SC2086
$apply "mkdir -p $base/bin && cat > $base/bin/xone && chmod 755 $base/bin/xone" < "$xone"
# shellcheck disable=SC2086
printf '%s\n' "$plan" | $apply "bash -s"
