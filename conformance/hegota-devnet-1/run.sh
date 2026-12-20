#!/usr/bin/env bash
# One command for the devnet-1 run: fetch the configs, check them against the binary, join one xOneRS EL plus one CL on a
# fleet server, follow the public head for an hour and bring the receipt back. Without --apply it stops after the
# offline checks and prints the join plan and the follow command; nothing runs on any server.
#
#   conformance/hegota-devnet-1/run.sh --net devnet-0 --xone target/release/xone --host-ip IP \
#       [--work /var/tmp/hegota-devnet-0] [--duration 3600] [--apply SSH_TARGET]
#
# --apply also needs HEGOTA_JOIN_CONFIRM=<net> (join.sh checks it). SSH_TARGET is a word list, for a lab host through a
# jump host: --apply "ssh <jump-host> ssh -p <port> <user>@<host-alias>". Never the key-generation host, never a host whose XDC validators are not
# cleared. The fleet server, the start time and the CL client are the owner's call (the run stays open until then).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
net=devnet-0 xone= ip= work= duration=3600 apply=
while [ $# -gt 0 ]; do
  case "$1" in
    --net) net=$2; shift 2 ;;
    --xone) xone=$2; shift 2 ;;
    --host-ip) ip=$2; shift 2 ;;
    --work) work=$2; shift 2 ;;
    --duration) duration=$2; shift 2 ;;
    --apply) apply=$2; shift 2 ;;
    *) echo "run.sh: unknown argument $1" >&2; exit 1 ;;
  esac
done
[ -n "$xone" ] && [ -n "$ip" ] || { echo "run.sh: --xone and --host-ip are required" >&2; exit 1; }
[[ $net =~ ^devnet-[0-9]+$ ]] || { echo "run.sh: --net must be devnet-N" >&2; exit 1; }
[[ $duration =~ ^[0-9]+$ ]] || { echo "run.sh: --duration must be seconds" >&2; exit 1; }
work=${work:-/var/tmp/hegota-$net}
base=/root/hegota-$net
configs=$work/configs
mkdir -p "$work"

# 1. Configs (read-only download, pinned by SHA256SUMS and PIN).
[ -s "$configs/PIN" ] || "$here/fetch.sh" --net "$net" --out "$configs"
# 2. Offline checks against the binary that will run: genesis hash, chain id, fork keys, bootnodes.
"$here/check.py" --configs "$configs" --xone "$xone" --receipt "$work/check.md"
genesis=$(tr -d '[:space:]' < "$configs/deposit_contract_block_hash.txt")
[[ $genesis =~ ^0x[0-9a-fA-F]{64}$ ]] || { echo "run.sh: no genesis hash in $configs/deposit_contract_block_hash.txt" >&2; exit 1; }
follow_args=(--net "hegota-$net" --el http://127.0.0.1:8555 --cl http://127.0.0.1:5062
  --public "https://rpc.hegota-$net.ethpandaops.io" --genesis-hash "$genesis" --datadir "$base/el"
  --log "$base/el/xone.log" --duration "$duration" --receipt "$base/receipt.md")
# 3. Join plan (printed; applied only with --apply and HEGOTA_JOIN_CONFIRM=<net>).
join=("$here/join.sh" --net "$net" --configs "$configs" --xone "$xone" --host-ip "$ip" --base "$base")
if [ -z "$apply" ]; then
  "${join[@]}"
  echo "# then, on the server: python3 - ${follow_args[*]} < conformance/hegota-devnet-1/follow.py"
  exit 0
fi
"${join[@]}" --apply "$apply"
# 4. Follow for the duration on the server (EL and CL ports stay on its loopback), then copy the receipt back.
set +e
# shellcheck disable=SC2086 # the target is a word list (the ssh command words, then the server)
$apply "nice python3 - $(printf '%q ' "${follow_args[@]}")" < "$here/follow.py" | tee "$work/follow.log"
status=${PIPESTATUS[0]}
set -e
# shellcheck disable=SC2086
$apply "cat $base/receipt.md" > "$work/receipt-$(date -u +%Y%m%dT%H%MZ).md" || true
echo "run.sh: follow exit $status (0 PASS, 1 FAIL, 2 EL not answering); receipt in $work; the node keeps running."
echo "run.sh: stop: $apply 'kill \$(cat $base/el/xone.pid); docker rm -f xone-hegota-$net-cl'"
exit "$status"
