#!/usr/bin/env bash
# xone-tunnel.sh (#649): reach a remote node's private RPC through SSH, without exposing it.
#
#   ops/xone-tunnel.sh open user@host [--remote-port 8545] [--local-port 8545]
#   ops/xone-tunnel.sh list
#   ops/xone-tunnel.sh close user@host [--local-port 8545]
#
# The tunnel forwards 127.0.0.1:<local> on this machine to 127.0.0.1:<remote> on the host, so
# the node's RPC stays bound to loopback there. A local port already in use is refused before
# connecting (pick another with --local-port). Each tunnel is an SSH master with its own control
# socket in ${XDG_RUNTIME_DIR:-~/.cache}/xone-tunnels; close stops only that tunnel.
set -euo pipefail

DIR="${XONE_TUNNEL_DIR:-${XDG_RUNTIME_DIR:-$HOME/.cache}/xone-tunnels}"
SSH="${SSH:-ssh}"
die() { echo "xone-tunnel: $*" >&2; exit 1; }

cmd=${1:-}; shift || true
target=""; rport=8545; lport=""
while [ $# -gt 0 ]; do
  case "$1" in
    --remote-port) rport=${2:?}; shift ;;
    --local-port) lport=${2:?}; shift ;;
    -*) die "unknown option $1" ;;
    *) target=$1 ;;
  esac
  shift
done
lport=${lport:-$rport}
for p in "$rport" "$lport"; do [[ "$p" =~ ^[0-9]+$ ]] && [ "$p" -ge 1 ] && [ "$p" -le 65535 ] || die "bad port $p"; done
sock() { echo "$DIR/$(printf '%s' "$target" | tr -c 'A-Za-z0-9@._-' _)-$lport.sock"; }

in_use() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

case "$cmd" in
  open)
    [ -n "$target" ] || die "open user@host"
    mkdir -p "$DIR"; chmod 700 "$DIR"
    s=$(sock)
    [ ! -e "$s" ] || die "a tunnel to $target on local port $lport is already open (close it first)"
    in_use "$lport" && die "local port $lport is in use: pass --local-port <free port>"
    "$SSH" -f -N -M -S "$s" -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 \
      -L "127.0.0.1:$lport:127.0.0.1:$rport" "$target"
    echo "open: http://127.0.0.1:$lport -> $target 127.0.0.1:$rport (close: $0 close $target --local-port $lport)" ;;
  close)
    [ -n "$target" ] || die "close user@host"
    s=$(sock); [ -e "$s" ] || die "no tunnel of this helper to $target on local port $lport"
    "$SSH" -S "$s" -O exit "$target" 2>/dev/null || true
    rm -f "$s"; echo "closed: $target local port $lport" ;;
  list)
    shopt -s nullglob
    for s in "$DIR"/*.sock; do n=${s##*/}; echo "${n%.sock}"; done ;;
  *) sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
