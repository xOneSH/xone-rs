#!/usr/bin/env bash
# xone-firewall.sh (#647): print a reviewable firewall plan for an xone follower. Prints only;
# nothing is applied. Review it, then run the printed commands yourself.
#
#   ops/xone-firewall.sh                      # stock ports, ufw commands
#   ops/xone-firewall.sh apothem              # ports from /etc/xone/apothem.env
#   ops/xone-firewall.sh apothem --nft        # an nftables table instead of ufw
#
# Public: the P2P port, TCP and UDP (peers must reach it). Private: HTTP, WS, auth and metrics
# get no allow rule (they bind 127.0.0.1 by default; reach them through an SSH tunnel). The SSH
# port of the current session (from $SSH_CONNECTION, else sshd's Port, else 22) is allowed
# first, so applying the plan does not cut the session that applies it.
set -euo pipefail

inst=""; fmt=ufw
for a in "$@"; do
  case "$a" in
    --nft) fmt=nft ;;
    --ufw) fmt=ufw ;;
    -h|--help) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    -*) echo "xone-firewall: unknown option $a" >&2; exit 2 ;;
    *) inst=$a ;;
  esac
done

P2P_PORT=30303; HTTP_PORT=8545; WS_PORT=8546; AUTH_PORT=8551; METRICS_PORT=6060
env="${XONE_ENV_DIR:-/etc/xone}/$inst.env"
if [ -n "$inst" ]; then
  [ -r "$env" ] || { echo "xone-firewall: $env not readable" >&2; exit 1; }
  for k in P2P_PORT HTTP_PORT WS_PORT AUTH_PORT METRICS_PORT; do
    v=$(sed -n "s/^$k=\\([0-9][0-9]*\\)\$/\\1/p" "$env" | tail -1)
    [ -z "$v" ] || printf -v "$k" '%s' "$v"
  done
fi
ssh_port=${SSH_CONNECTION:+$(awk '{print $4}' <<<"$SSH_CONNECTION")}
if [ -z "$ssh_port" ]; then
  ssh_port=$(awk 'tolower($1) == "port" { print $2; exit }' /etc/ssh/sshd_config 2>/dev/null || true)
fi
ssh_port=${ssh_port:-22}

echo "# xone firewall plan${inst:+ for $inst}: review, then run as root"
echo "# public:  ssh $ssh_port/tcp (this session), p2p $P2P_PORT/tcp+udp"
echo "# private: http $HTTP_PORT, ws $WS_PORT, auth $AUTH_PORT, metrics $METRICS_PORT (no allow rule; use an SSH tunnel)"
if [ $fmt = ufw ]; then
  cat <<EOT
ufw allow $ssh_port/tcp comment 'ssh (keep first)'
ufw allow $P2P_PORT/tcp comment 'xone p2p'
ufw allow $P2P_PORT/udp comment 'xone discovery'
ufw default deny incoming
ufw default allow outgoing
ufw enable
EOT
else
  cat <<EOT
nft -f - <<'NFT'
table inet xone_fw {
  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    meta l4proto { icmp, ipv6-icmp } accept
    tcp dport $ssh_port accept comment "ssh (this session)"
    tcp dport $P2P_PORT accept comment "xone p2p"
    udp dport $P2P_PORT accept comment "xone discovery"
  }
}
NFT
EOT
fi
