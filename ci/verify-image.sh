#!/usr/bin/env bash
# Check a built xone image before it is pushed anywhere (nothing is pushed here):
#   ci/verify-image.sh [image] [expected-version]      default image xone:<workspace version>
# 1. `<image> --version` prints a real stamp (no `unknown`, no `-dirty`), and `v<version>` when given.
# 2. `<image> --dev` starts as the non-root user, its RPC answers on chain id 1337 inside the
#    container, and its head advances by at least 3 blocks, so the image runs a chain, not only
#    prints a version.
# Needs docker only. Run it after `make docker` (or `docker load` of a built image).
set -euo pipefail
cd "$(dirname "$0")/.."
ver=$(python3 -I -c 'import tomllib;print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')
img=${1:-xone:$ver}
want=${2:-}
die() { echo "verify-image: $*" >&2; exit 1; }
command -v docker >/dev/null 2>&1 || die "docker is not installed"
docker image inspect "$img" >/dev/null 2>&1 || die "no such image: $img (make docker)"

out=$(docker run --rm "$img" --version) || die "$img --version failed"
[[ "$out" == xone/v* ]] || die "unexpected --version output: $out"
[[ "$out" != *unknown* && "$out" != *-dirty* ]] || die "stamp is not a clean release stamp: $out"
[ -z "$want" ] || [[ "$out" == xone/v$want-* ]] || die "stamp $out is not version $want"
echo "verify-image: --version ok: $out"

name=xone-verify-$$
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$name" "$img" --dev --dev.period 1 --http.addr 127.0.0.1 >/dev/null || die "dev start failed"
uid=$(docker exec "$name" id -u) || die "dev node exited right after start: $(docker logs "$name" 2>&1 | tail -5)"
[ "$uid" != 0 ] || die "the node runs as root"
docker exec "$name" /opt/xone/xone wait-ready --chain-id 1337 --timeout 60 --interval 1 --json >/dev/null \
  || die "dev node not ready: $(docker logs "$name" 2>&1 | tail -5)"
echo "verify-image: dev start ok (non-root uid $uid, chain id 1337, RPC ready)"
block() { docker exec "$name" /opt/xone/xone attach --rpc http://127.0.0.1:8545 --exec eth.blockNumber 2>/dev/null | tr -d '"[:space:]'; }
first=$(block) || die "eth.blockNumber failed"
for _ in $(seq 30); do
  now=$(block) || true
  [ -n "$now" ] && [ $((now)) -ge $((first + 3)) ] && break
  sleep 1
done
{ [ -n "$now" ] && [ $((now)) -ge $((first + 3)) ]; } || die "dev chain did not advance 3 blocks in 30 s (head $first -> ${now:-none})"
echo "verify-image: dev chain advances (head $((first)) -> $((now)))"
