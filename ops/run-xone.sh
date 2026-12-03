#!/usr/bin/env bash
# run-xone.sh: launch an xone node on a fleet server. Same env contract as the xOneGo
# ops/deploy/run-xone.sh, so /etc/xone/<net>.env files keep working.
#
#   NETWORK=apothem ETHSTATS_SECRET=... ops/run-xone.sh
#
# Env (all optional except NETWORK):
#   NETWORK         apothem | xdcmainnet | xdcdevnet | net2040
#                   (mainnet, xdc-mainnet, devnet and xdc-devnet are accepted as aliases)
#                   net2040 (chain 2040) needs GENESIS; anything else is a custom chain:
#                   set GENESIS and CHAINID
#   BOOTNODES       comma-separated enode URLs; default: ops/bootnodes/<net>.txt next to this script
#                   (XONE_BOOTNODES_DIR overrides the directory)
#   DATADIR         default /data/xone/$NETWORK
#   NODENAME        default xone-<net>-<short hostname>
#   ETHSTATS_HOST   default stats.xdcindia.com:443
#   ETHSTATS_SECRET no default. Without it the node starts WITHOUT --ethstats and is
#                   invisible on the stats board; the script says so.
#   P2P_PORT 30303, HTTP_PORT 8545, AUTH_PORT 8551, SYNCMODE full, MAXPEERS 50
#   WS_PORT, METRICS_PORT  unset: xone's defaults; ops/xone-ports.sh env <instance> prints all
#                   five ports of a collision-free plan for several instances on one host
#   GENESIS, CHAINID  custom chains only
#   XONE_BIN        default xone
#   EXTRA_ARGS      extra flags, split on whitespace, never glob-expanded (e.g. "--mine --password /path/pw");
#                   a quote in it is refused: pass a value with spaces as an argument instead
#
# Arguments go to xone unchanged, after EXTRA_ARGS, with their exact boundaries:
#   NETWORK=apothem ops/run-xone.sh --config "/etc/my node.toml"
# Without NETWORK, arguments run xone directly with no preset and no datadir set-up, so
# `docker run <image> --version` works.
set -euo pipefail

if [ -z "${NETWORK:-}" ] && [ "$#" -gt 0 ]; then
  exec "${XONE_BIN:-xone}" "$@"
fi

NETWORK="${NETWORK:?set NETWORK=apothem|xdcmainnet|xdcdevnet|net2040}"
DATADIR="${DATADIR:-/data/xone/$NETWORK}"
ETHSTATS_HOST="${ETHSTATS_HOST:-stats.xdcindia.com:443}"
ETHSTATS_SECRET="${ETHSTATS_SECRET:-}"
SYNCMODE="${SYNCMODE:-full}"
P2P_PORT="${P2P_PORT:-30303}"; HTTP_PORT="${HTTP_PORT:-8545}"; AUTH_PORT="${AUTH_PORT:-8551}"
MAXPEERS="${MAXPEERS:-50}"
XONE_BIN="${XONE_BIN:-xone}"
EXTRA_ARGS="${EXTRA_ARGS:-}"

net=(); NET=$NETWORK
case "$NETWORK" in
  mainnet|xdc-mainnet|xdcmainnet) NET=xdcmainnet; net=(--xdcmainnet) ;;
  apothem)                        net=(--apothem) ;;
  devnet|xdc-devnet|xdcdevnet)    NET=xdcdevnet; net=(--xdcdevnet) ;;
  net2040)
    : "${GENESIS:?net2040: set GENESIS=/path/net2040-genesis.json}"
    net=(--override.genesis "$GENESIS" --networkid 2040) ;;
  *)
    : "${GENESIS:?custom network $NETWORK: set GENESIS=/path/genesis.json}"
    : "${CHAINID:?custom network $NETWORK: set CHAINID=<chain id>}"
    net=(--override.genesis "$GENESIS" --networkid "$CHAINID") ;;
esac
NODENAME="${NODENAME:-xone-$NET-$(hostname -s 2>/dev/null || echo node)}"

# Bootnodes: the caller's BOOTNODES, else the committed list for the preset (comments skipped).
if [ -z "${BOOTNODES:-}" ]; then
  f="${XONE_BOOTNODES_DIR:-$(dirname "$0")/bootnodes}/$NET.txt"
  if [ -f "$f" ]; then BOOTNODES=$(grep -E '^enode://' "$f" | paste -sd, - || true); fi
fi
[ -n "${BOOTNODES:-}" ] || echo "run-xone: no bootnodes for $NET (set BOOTNODES); the node relies on discovery and static-nodes.json" >&2


args=("${net[@]}" --datadir "$DATADIR" --syncmode "$SYNCMODE" --identity "$NODENAME"
  --port "$P2P_PORT" --discovery.port "$P2P_PORT" --maxpeers "$MAXPEERS"
  --http --http.port "$HTTP_PORT" --authrpc.port "$AUTH_PORT")
[ -z "${WS_PORT:-}" ] || args+=(--ws.port "$WS_PORT")
[ -z "${METRICS_PORT:-}" ] || args+=(--metrics.port "$METRICS_PORT")
[ -z "${BOOTNODES:-}" ] || args+=(--bootnodes "$BOOTNODES")
if [ -n "$ETHSTATS_SECRET" ]; then
  # the environment, not argv: /proc/<pid>/cmdline is readable by every local user, environ is not
  export XONE_ETHSTATS="$NODENAME:$ETHSTATS_SECRET@$ETHSTATS_HOST"
else
  echo "run-xone: ETHSTATS_SECRET is not set; starting without --ethstats (node will not show on the stats board)" >&2
fi

# The JWT secret is created on first start, readable by the node user only.
if [ ! -f "$DATADIR/jwt.hex" ]; then
  mkdir -p "$DATADIR"
  (umask 077; head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' > "$DATADIR/jwt.hex")
fi
args+=(--authrpc.jwtsecret "$DATADIR/jwt.hex")

echo "run-xone: network=$NETWORK node=$NODENAME datadir=$DATADIR" >&2
# EXTRA_ARGS is split on whitespace as in the xOneGo script, but never glob-expanded; quotes in it
# cannot be honoured, so they stop the start instead of reaching xone as literal characters
case "$EXTRA_ARGS" in
  *\"*|*\'*) echo "run-xone: EXTRA_ARGS holds a quote; pass a value with spaces as an argument to run-xone.sh" >&2; exit 2 ;;
esac
read -r -a extra <<< "$EXTRA_ARGS" || true
# XONE_SUPERVISE=1: not for validators. With a staged upgrade, `upgrade run` refuses a node with --mine
# (exit 78); upgrade a validator by stopping it at the halt height (ops/upgrade-rollback.md).
if [ "${XONE_SUPERVISE:-0}" = "1" ]; then
  exec "$XONE_BIN" upgrade run --datadir "$DATADIR" --bin "$XONE_BIN" -- "${args[@]}" "${extra[@]}" "$@"
fi
exec "$XONE_BIN" "${args[@]}" "${extra[@]}" "$@"
