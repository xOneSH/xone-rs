#!/usr/bin/env bash
# xone-images.sh (#657): reclaim disk from old xone container images after upgrades.
#
#   ops/xone-images.sh                 # preview: what would be removed and what is kept, and why
#   ops/xone-images.sh --apply         # remove the listed images
#   ops/xone-images.sh --keep 3        # keep the 3 newest unused images for rollback (default 2)
#
# Only images labelled org.opencontainers.image.title=xone (the label the xone Dockerfile sets)
# are considered: another application's images are never listed. Kept: every image a container
# uses (running or stopped), and the --keep newest of the rest, for rollback. Volumes, containers
# and the build cache are never touched. DOCKER (default docker; podman works) selects the CLI.
set -euo pipefail

DOCKER="${DOCKER:-docker}"; LABEL="org.opencontainers.image.title=xone"
keep=2; apply=0
while [ $# -gt 0 ]; do
  case "$1" in
    --apply) apply=1 ;;
    --keep) shift; [[ "${1:-}" =~ ^[0-9]+$ ]] || { echo "xone-images: --keep <n>" >&2; exit 1; }; keep=$1 ;;
    -h|--help) sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "xone-images: unknown argument $1" >&2; exit 1 ;;
  esac
  shift
done
command -v "$DOCKER" >/dev/null 2>&1 || { echo "xone-images: $DOCKER not found" >&2; exit 1; }

# image ids any container references (full ids), and the labelled images newest first
used=$("$DOCKER" ps -a --no-trunc --format '{{.ImageID}}' | sed 's/^sha256://' | sort -u)
images=$("$DOCKER" images --no-trunc --filter "label=$LABEL" --format '{{.ID}} {{.CreatedAt}}|{{.Repository}}:{{.Tag}}' \
  | sed 's/^sha256://' | sort -t' ' -k2,3r | awk '!seen[$1]++')

n=0; remove=()
while IFS= read -r line; do
  [ -n "$line" ] || continue
  id=${line%% *}; name=${line##*|}
  if grep -qx "$id" <<<"$used"; then
    echo "keep    ${id:0:12} $name (used by a container)"
  elif [ "$n" -lt "$keep" ]; then
    n=$((n + 1)); echo "keep    ${id:0:12} $name (rollback: newest $n of $keep)"
  else
    echo "remove  ${id:0:12} $name"; remove+=("$id")
  fi
done <<<"$images"

if [ ${#remove[@]} -eq 0 ]; then echo "nothing to remove"; exit 0; fi
if [ $apply = 0 ]; then echo "preview: ${#remove[@]} image(s) would be removed; add --apply"; exit 0; fi
for id in "${remove[@]}"; do
  # without --force: an image that gained a container since the listing is refused, not removed
  "$DOCKER" rmi "$id" >/dev/null || echo "xone-images: $id not removed" >&2
done
echo "removed ${#remove[@]} image(s); volumes and containers untouched"
