#!/usr/bin/env bash
# xone-join-bundle.sh: hand a private network (from `xone network init`) to a new follower
# without any private key.
#
#   ops/xone-join-bundle.sh export NETDIR BUNDLE [--host IP]   # public files + checksummed manifest
#   ops/xone-join-bundle.sh import BUNDLE FOLLOWERDIR [--expect-genesis 0xHASH] [--p2p-port 30399] [--http-port 8599]
#
# The bundle holds genesis.json, forks.json, peers.txt (the enode URLs of the network's nodes:
# public keys and addresses; --host replaces 127.0.0.1 for a follower on another machine) and
# MANIFEST (version 1, chain id, genesis hash from `xone checkconfig`, sha256 of every file).
# Node keys and validator keys are never read into it; export refuses to write into NETDIR.
# import checks every digest, refuses extra or missing files, recomputes the genesis hash with
# `xone checkconfig` and compares it with the manifest (and --expect-genesis, the hash you got from
# the network's operator over another channel), and only then writes FOLLOWERDIR: the three files,
# data/static-nodes.json and a follower config.toml (no --mine). Nothing is written on a mismatch.
# XONE_BIN overrides the binary.
set -euo pipefail

xb=${XONE_BIN:-xone}
die() { echo "xone-join-bundle: $1" >&2; exit "${2:-1}"; }
cmd=${1:-}; src=${2:-}; dst=${3:-}; shift 3 2>/dev/null || die "usage: export NETDIR BUNDLE | import BUNDLE DIR" 2
host=""; expect=""; pport=30399; hport=8599
while [ $# -gt 0 ]; do case "$1" in --host) host=${2:?}; shift ;; --expect-genesis) expect=${2:?}; shift ;; --p2p-port) pport=${2:?}; shift ;; --http-port) hport=${2:?}; shift ;; *) die "unknown argument $1" 2 ;; esac; shift; done
ghash() { # ghash DIR(with genesis.json, forks.json) -> "chainid hash"
  local t out; t=$(mktemp -d)
  out=$("$xb" --datadir "$t/d" --chainspec "$1/forks.json" --override.genesis "$1/genesis.json" checkconfig 2>&1) || { rm -rf "$t"; die "xone checkconfig refused the genesis: $out"; }
  rm -rf "$t"
  echo "$(sed -n 's/^chain id: //p' <<<"$out") $(sed -n 's/^genesis hash: //p' <<<"$out")"
}
sum() { sha256sum "$1" | cut -c1-64; }

case "$cmd" in
  export)
    [ -f "$src/genesis.json" ] && [ -f "$src/forks.json" ] || die "$src is not a network init directory" 2
    [ -n "$host" ] && { [[ "$host" =~ ^[0-9.]+$|^[A-Za-z0-9.-]+$ ]] || die "bad --host" 2; }
    [ ! -e "$dst" ] || die "$dst exists" 2
    case "$(cd "$(dirname "$dst")" && pwd -P)/" in "$(cd "$src" && pwd -P)/"*) die "write the bundle outside $src" 2 ;; esac
    mkdir -p "$dst.part"; trap 'rm -rf "$dst.part"' EXIT
    cp "$src/genesis.json" "$src/forks.json" "$dst.part/"
    cat "$src"/node*/data/static-nodes.json | grep -o 'enode://[0-9a-f]\{128\}@[^"]*' | sort -u \
      | { if [ -n "$host" ]; then sed "s/@127\.0\.0\.1:/@$host:/"; else cat; fi; } > "$dst.part/peers.txt"
    [ -s "$dst.part/peers.txt" ] || die "no enode URLs found in $src/node*/data/static-nodes.json"
    read -r cid gh < <(ghash "$dst.part")
    printf '{"version":1,"chain_id":%s,"genesis_hash":"%s","files":{"genesis.json":"%s","forks.json":"%s","peers.txt":"%s"}}\n' \
      "$cid" "$gh" "$(sum "$dst.part/genesis.json")" "$(sum "$dst.part/forks.json")" "$(sum "$dst.part/peers.txt")" > "$dst.part/MANIFEST"
    mv "$dst.part" "$dst"; trap - EXIT
    echo "bundle $dst: chain $cid genesis $gh, $(wc -l < "$dst/peers.txt") peer(s); no private keys"
    echo "give the follower the bundle, and the genesis hash $gh over a second channel" ;;
  import)
    [ -f "$src/MANIFEST" ] || die "$src has no MANIFEST" 2
    [ ! -e "$dst" ] || die "$dst exists; import creates a new follower directory" 2
    m() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); v=d; [v:=v[k] for k in sys.argv[2:]]; print(v)' "$src/MANIFEST" "$@"; }
    [ "$(m version)" = 1 ] || die "unsupported MANIFEST version"
    [ "$(cd "$src" && ls -A | LC_ALL=C sort | tr '\n' ' ')" = "MANIFEST forks.json genesis.json peers.txt " ] || die "bundle must hold exactly MANIFEST, genesis.json, forks.json, peers.txt"
    for f in genesis.json forks.json peers.txt; do [ "$(sum "$src/$f")" = "$(m files "$f")" ] || die "$f was altered (digest differs from MANIFEST); nothing written"; done
    ! grep -qv '^enode://[0-9a-f]\{128\}@[A-Za-z0-9.-]*:[0-9]*$' "$src/peers.txt" || die "peers.txt holds something other than enode URLs"
    read -r cid gh < <(ghash "$src")
    [ "$gh" = "$(m genesis_hash)" ] && [ "$cid" = "$(m chain_id)" ] || die "genesis gives chain $cid $gh, MANIFEST says $(m chain_id) $(m genesis_hash); nothing written"
    [[ "$pport$hport" =~ ^[0-9]+$ ]] || die "ports are numbers" 2
    [ -z "$expect" ] || [ "$expect" = "$gh" ] || die "genesis $gh is not the expected $expect; nothing written"
    mkdir -p "$dst.part/data"; trap 'rm -rf "$dst.part"' EXIT
    cp "$src/genesis.json" "$src/forks.json" "$src/peers.txt" "$dst.part/"
    python3 -c 'import json,sys; print(json.dumps([l.strip() for l in open(sys.argv[1]) if l.strip()], indent=2))' "$src/peers.txt" > "$dst.part/data/static-nodes.json"
    final=$(cd "$(dirname "$dst")" && pwd -P)/$(basename "$dst")
    printf 'datadir = "%s/data"\noverride_genesis = "%s/genesis.json"\nchainspec = "%s/forks.json"\n\n[p2p]\nport = %s\nno_discover = true\n\n[http]\nenabled = true\nport = %s\n\n[mining]\nmine = false\n' "$final" "$final" "$final" "$pport" "$hport" > "$dst.part/config.toml"
    mv "$dst.part" "$dst"; trap - EXIT
    echo "follower $dst: chain $cid genesis $gh verified; start: xone --config $final/config.toml" ;;
  *) die "use export or import" 2 ;;
esac
