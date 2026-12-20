#!/usr/bin/env bash
# Fetch the hegota-devnet-1 network configs from ethpandaops/hegota-devnets once they are published.
# Read-only: it downloads files and writes a receipt. It starts nothing.
#
#   conformance/hegota-devnet-1/fetch.sh [--net devnet-1] [--out DIR] [--wait SECONDS] [--ref BRANCH]
#
# Exit 0: configs fetched into DIR (default /var/tmp/hegota-devnet-1/configs) with SHA256SUMS and PIN.
# Exit 3: network-configs/<net> is not published yet (with --wait N, poll every N seconds instead).
# Exit 1: a download or a check failed.
set -euo pipefail

net=devnet-1 out=/var/tmp/hegota-devnet-1/configs wait=0 ref=master
repo=ethpandaops/hegota-devnets
while [ $# -gt 0 ]; do
  case "$1" in
    --net) net=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    --wait) wait=$2; shift 2 ;;
    --ref) ref=$2; shift 2 ;;
    *) echo "fetch.sh: unknown argument $1" >&2; exit 1 ;;
  esac
done
[[ $net =~ ^devnet-[0-9]+$ ]] || { echo "fetch.sh: --net must be devnet-N" >&2; exit 1; }
[[ $wait =~ ^[0-9]+$ ]] || { echo "fetch.sh: --wait must be seconds" >&2; exit 1; }

api() { # GET an api.github.com path; uses GH_TOKEN when set (rate limit), never prints it
  local h=()
  [ -n "${GH_TOKEN:-}" ] && h=(-H "Authorization: Bearer ${GH_TOKEN}")
  curl -sSfL --max-time 60 --retry 3 --retry-delay 5 -H 'Accept: application/vnd.github+json' "${h[@]}" "https://api.github.com/$1"
}

# The files a node needs; genesis.ssz and parsed/ are large and only a consensus client reads them.
need=(genesis.json config.yaml enodes.txt bootstrap_nodes.txt deposit_contract_block.txt deposit_contract_block_hash.txt genesis_validators_root.txt)
want=("${need[@]}" genesis.ssz el_enrs.txt deposit_contract.txt)

while :; do
  if listing=$(api "repos/$repo/contents/network-configs/$net/metadata?ref=$ref" 2>/dev/null); then
    break
  fi
  if [ "$wait" = 0 ]; then
    echo "fetch.sh: $repo network-configs/$net/metadata is not published on $ref (checked $(date -Is))"
    exit 3
  fi
  echo "fetch.sh: $net not published yet ($(date -Is)); next check in $wait s"
  sleep "$wait"
done

mkdir -p "$out"
commit=$(api "repos/$repo/commits?sha=$ref&path=network-configs/$net&per_page=1" | python3 -c 'import json,sys; c=json.load(sys.stdin)[0]; print(c["sha"], c["commit"]["committer"]["date"])')
for f in "${want[@]}"; do
  url=$(python3 -c 'import json,sys; f=sys.argv[1]; print(next((e["download_url"] for e in json.load(sys.stdin) if e["name"]==f), ""))' "$f" <<<"$listing")
  if [ -z "$url" ]; then
    printf '%s\n' "${need[@]}" | grep -qxF "$f" && { echo "fetch.sh: $net has no metadata/$f" >&2; exit 1; }
    continue
  fi
  curl -sSfL --max-time 300 --retry 3 -o "$out/$f.part" "$url"
  mv "$out/$f.part" "$out/$f"
done
(cd "$out" && sha256sum -- * | grep -v -e ' SHA256SUMS$' -e ' PIN$' > SHA256SUMS)
printf 'repo %s\nref %s\nnet %s\ncommit %s\nfetched %s\n' "$repo" "$ref" "$net" "$commit" "$(date -Is)" > "$out/PIN"
echo "fetch.sh: $net fetched into $out at $repo $commit"
