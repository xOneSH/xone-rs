#!/usr/bin/env bash
# head-watch.sh [--no-net-write]
# Read the Lighthouse branch heads, the image tag digests and the published network configs for every
# manifest entry, compare with networks.toml, re-run el-diff.sh for any head that moved, and write a
# dated record to records/watch-<UTC stamp>.md. Read-only towards every remote.
# Exit 0: nothing moved. Exit 10: a head, an image or a config differs from the manifest (a published
# config with no genesis pin in the manifest, a genesis.json whose sha256, chainId or timestamp differs,
# or a config.yaml whose DEPOSIT_CHAIN_ID differs from the genesis.json chainId or the manifest deposit_chain_id).
# Exit 1: the EL-facing diff found a differing path (open a code issue). Exit 2: a read failed.
# Env: PQ2_CACHE (default ~/.cache/pq-devnet-2) holds the blobless Lighthouse clone.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
m() { "$here/manifest.py" "$@"; }
cache=${PQ2_CACHE:-$HOME/.cache/pq-devnet-2}
lh=$cache/lighthouse.git
lh_url=$(m meta lighthouse_repo)
img_repo=$(m meta lighthouse_image_repo)
cfg_repo=$(m meta configs_repo)
cfg_dir=$(m meta configs_dir)
base_name=$(m meta diff_base)
mkdir -p "$cache" "$here/records"
[ -d "$lh" ] || git clone --bare --filter=blob:none --no-tags -q "$lh_url" "$lh"
# Configs: a blobless clone of the configs repo, so the listing needs no API call (no rate limit).
pq=$cache/configs.git
[ -d "$pq" ] || git clone --bare --filter=blob:none --no-tags -q "https://github.com/$cfg_repo.git" "$pq"
git -C "$pq" fetch -q origin HEAD || { echo "head-watch: configs fetch failed" >&2; exit 2; }
pq_head=$(git -C "$pq" rev-parse FETCH_HEAD)
cfgs=$(git -C "$pq" ls-tree --name-only "$pq_head" "$cfg_dir/" | sed "s|^$cfg_dir/||" | sort | tr '\n' ' ') || { echo "head-watch: config listing failed" >&2; exit 2; }
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out=$here/records/watch-$stamp.md
moved=0 diffbad=0
{
  echo "# pq-devnet-2 watch, $(date -u '+%Y-%m-%d %H:%M UTC') ($(TZ=Asia/Kolkata date '+%d %b %Y %H:%M IST'))"
  echo
  echo "| network | head (remote) | head (manifest) | image digest (registry) | image digest (manifest) | config |"
  echo "|---|---|---|---|---|---|"
} > "$out"
# genesis_check <config dir> <sha256> <chain id> <genesis time> <deposit chain id>: download
# metadata/genesis.json and config.yaml from the configs repo default branch head; print "verified ..." when
# the genesis matches the pins and DEPOSIT_CHAIN_ID equals the chainId and the manifest, else what differs.
genesis_check() {
  local g y dep
  g=$(mktemp) y=$(mktemp)
  if ! git -C "$pq" show "$pq_head:$cfg_dir/$1/metadata/genesis.json" > "$g" 2>/dev/null; then
    rm -f "$g" "$y"
    echo "published, genesis.json read failed"
    return
  fi
  if ! git -C "$pq" show "$pq_head:$cfg_dir/$1/metadata/config.yaml" > "$y" 2>/dev/null; then
    rm -f "$g" "$y"
    echo "published, config.yaml read failed"
    return
  fi
  if ! dep=$("$here/deposit_check.py" "$g" "$y"); then
    rm -f "$g" "$y"
    echo "$dep"
    return
  fi
  if [ "${dep##* }" != "$5" ]; then
    rm -f "$g" "$y"
    echo "MISMATCH deposit chain id: config.yaml ${dep##* } != manifest deposit_chain_id $5"
    return
  fi
  python3 -c '
import hashlib, json, sys
path, sha, chain, time = sys.argv[1:]
raw = open(path, "rb").read()
doc = json.loads(raw)
t = doc.get("timestamp", "0")
t = int(t, 16) if str(t).startswith("0x") else int(t)
bad = []
if hashlib.sha256(raw).hexdigest() != sha:
    bad.append("sha256 " + hashlib.sha256(raw).hexdigest()[:12])
if str(doc["config"].get("chainId")) != chain:
    bad.append("chainId " + str(doc["config"].get("chainId")))
if str(t) != time:
    bad.append("timestamp " + str(t))
print("verified (sha256, chainId, timestamp, deposit chain id)" if not bad else "MISMATCH " + ", ".join(bad))
' "$g" "$2" "$3" "$4"
  rm -f "$g" "$y"
}
extra=""
for n in $(m names); do
  branch=$(m get "$n" cl_branch)
  man_head=$(m get "$n" head_sha)
  tag=$(m get "$n" image_tag)
  man_dig=$(m get "$n" image_digest 2>/dev/null || echo null)
  head=$(git ls-remote "$lh_url" "refs/heads/$branch" | cut -f1)
  [ -n "$head" ] || { echo "head-watch: no remote head for $branch" >&2; exit 2; }
  dig=$(curl -fsS --max-time 20 "https://hub.docker.com/v2/repositories/$img_repo/tags/$tag" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("digest","null"))' 2>/dev/null || echo null)
  cdir=$(m get "$n" config_dir 2>/dev/null || echo "$n")
  cfg=absent
  case " $cfgs " in *" $cdir "*) cfg=published ;; esac
  if [ "$cfg" = published ]; then
    if pin=$(m get "$n" genesis_sha256 2>/dev/null); then
      cfg=$(genesis_check "$cdir" "$pin" "$(m get "$n" chain_id)" "$(m get "$n" genesis_time)" "$(m get "$n" deposit_chain_id 2>/dev/null || echo none)")
    else
      cfg="published, manifest has no genesis pin"
    fi
  fi
  mark=""
  [ "$head" = "$man_head" ] || { mark="$mark HEAD-MOVED"; moved=1; git -C "$lh" fetch -q --no-tags origin "+refs/heads/$branch:refs/watch/$branch"; }
  [ "$dig" = "$man_dig" ] || { mark="$mark IMAGE-MOVED"; moved=1; }
  case $cfg in verified*) ;; published*|MISMATCH*) mark="$mark CONFIG"; moved=1 ;; esac
  echo "| $n | ${head:0:8} | ${man_head:0:8} | ${dig:0:19} | ${man_dig:0:19} | $cfg$mark |" >> "$out"
  if [ "$head" != "$man_head" ]; then
    extra="$extra
### EL-facing diff, $base_name (manifest) -> $n (remote ${head:0:8})
"
    git -C "$lh" fetch -q --no-tags origin "+refs/heads/$base_name:refs/watch/$base_name" 2>/dev/null || true
    if r=$("$here/el-diff.sh" "$(m get "$base_name" head_sha)" "$head" --repo "$lh" 2>&1); then :; else [ $? -eq 1 ] && diffbad=1; fi
    extra="$extra
\`\`\`
$r
\`\`\`
"
  fi
done
echo "$extra" >> "$out"
echo >> "$out"
echo "Config directories read at $cfg_repo ${pq_head:0:8}: $cfgs" >> "$out"
# [[note]] entries have no Lighthouse branch. Record the pinned commits and whether the note
# text still contains them. A fetch failure is written down and does not fail the branch reads above.
notes=$(m notes 2>/dev/null || true)
if [ -n "$notes" ]; then
  {
    echo
    echo "## Notes"
    echo
    echo "Tentative pins from networks.toml. No branch is required for these."
    echo
  } >> "$out"
  for slug in $notes; do
    name=$(m note "$slug" name)
    pins=$(m note "$slug" pins 2>/dev/null || true)
    want=$(m note "$slug" sha256 2>/dev/null || true)
    body=$(mktemp)
    ncode=$(curl -q -sS --max-time 30 -A "head-watch/1.0 (read-only)" -o "$body" -w '%{http_code}' \
      "https://notes.ethereum.org/@ethpandaops/$slug/download" 2>/dev/null) || ncode=000
    if [ "$ncode" = 200 ]; then
      sha=$(sha256sum "$body" | cut -d' ' -f1)
      missing=""
      for p in $pins; do
        grep -q "$p" "$body" || missing="$missing $p"
      done
      mark=""
      if [ -n "$want" ] && [ "$sha" != "$want" ]; then mark="$mark SHA-MOVED"; moved=1; fi
      if [ -n "$missing" ]; then mark="$mark PIN-MOVED:$missing"; moved=1; fi
      echo "- \`$name\` (\`$slug\`) sha256 \`${sha:0:16}\` pins \`$pins\`${mark:- unchanged}" >> "$out"
    else
      echo "- \`$name\` (\`$slug\`) HTTP $ncode; pins \`$pins\` not compared" >> "$out"
    fi
    rm -f "$body"
  done
fi
echo "$out"
[ "$diffbad" -eq 0 ] || exit 1
[ "$moved" -eq 0 ] || exit 10
