#!/usr/bin/env bash
# Emit one observation even when a node or reference RPC is unavailable.
set -euo pipefail

if [[ ${1:-} == --header ]]; then
    echo 'utc,cl_head_slot,sync_distance,el_offline,cl_execution_number,cl_execution_hash,el_head_number,el_head_hash,lag_blocks,peer_count,el_rss_kib,el_peak_rss_kib,el_datadir_bytes,cl_datadir_bytes,disk_free_bytes'
    exit 0
fi

: "${CL_URL:?set CL_URL to the local Lighthouse API}"
: "${EL_URL:?set EL_URL to the local execution RPC}"
: "${HOODI_RPC:?set HOODI_RPC to an independent Hoodi execution RPC}"
: "${EL_DATA:?set EL_DATA to the xOneRS datadir}"
: "${CL_DATA:?set CL_DATA to the Lighthouse datadir}"
: "${EL_PID:?set EL_PID to the xOneRS service MainPID}"

get() {
    curl -fsS --max-time 10 "$1" | jq -ce 'select(type == "object")' || printf '{}'
}

rpc() {
    local url=$1 method=$2 params=$3
    curl -fsS --max-time 10 "$url" -H 'Content-Type: application/json' \
        --data "$(jq -nc --arg m "$method" --argjson p "$params" \
            '{jsonrpc:"2.0",id:1,method:$m,params:$p}')" \
        | jq -ce 'select(type == "object")' || printf '{}'
}

decimal() {
    if [[ $1 =~ ^0x[0-9a-fA-F]+$ ]]; then printf '%d' "$1"; fi
}

utc=$(date -u +%FT%TZ)
sync=$(get "${CL_URL%/}/eth/v1/node/syncing")
slot=$(jq -r '.data.head_slot // empty' <<< "$sync")
distance=$(jq -r '.data.sync_distance // empty' <<< "$sync")
offline=$(jq -r 'if .data.el_offline == null then empty else .data.el_offline end' <<< "$sync")
cl_hash=''
cl_number=''
if [[ $slot =~ ^[0-9]+$ ]]; then
    block=$(get "${CL_URL%/}/eth/v2/beacon/blocks/$slot")
    cl_hash=$(jq -r '.data.message.body | .execution_payload.block_hash // .signed_execution_payload_bid.message.block_hash // empty' <<< "$block")
    cl_number=$(jq -r '.data.message.body.execution_payload.block_number // empty' <<< "$block")
    # Gloas beacon blocks carry the bid hash without the execution block number.
    if [[ -z $cl_number && $cl_hash =~ ^0x[0-9a-fA-F]{64}$ ]]; then
        reference=$(rpc "$HOODI_RPC" eth_getBlockByHash "[\"$cl_hash\",false]")
        cl_number=$(decimal "$(jq -r --arg h "$cl_hash" '.result | select(.hash == $h) | .number // empty' <<< "$reference")")
    fi
fi

el=$(rpc "$EL_URL" eth_getBlockByNumber '["latest",false]')
el_number=$(decimal "$(jq -r '.result.number // empty' <<< "$el")")
el_hash=$(jq -r '.result.hash // empty' <<< "$el")
peers=$(decimal "$(rpc "$EL_URL" net_peerCount '[]' | jq -r '.result // empty')")
lag=''
if [[ $cl_number =~ ^[0-9]+$ && -n $el_number ]]; then lag=$((cl_number - el_number)); fi

rss=''
peak_rss=''
if [[ $EL_PID =~ ^[1-9][0-9]*$ && -r /proc/$EL_PID/status ]]; then
    IFS='|' read -r rss peak_rss < <(awk '$1 == "VmRSS:" {rss=$2} $1 == "VmHWM:" {peak=$2}
        END {printf "%s|%s\n", rss, peak}' "/proc/$EL_PID/status" 2>/dev/null) || true
fi
el_bytes=$(du -s -B1 -- "$EL_DATA" 2>/dev/null | awk '{print $1}' || true)
cl_bytes=$(du -s -B1 -- "$CL_DATA" 2>/dev/null | awk '{print $1}' || true)
free_bytes=$(df -B1 --output=avail -- "$EL_DATA" 2>/dev/null | awk 'NR == 2 {print $1}' || true)

jq -nr --args '$ARGS.positional | @csv' -- \
    "$utc" "$slot" "$distance" "$offline" "$cl_number" "$cl_hash" "$el_number" "$el_hash" \
    "$lag" "$peers" "$rss" "$peak_rss" "$el_bytes" "$cl_bytes" "$free_bytes"
