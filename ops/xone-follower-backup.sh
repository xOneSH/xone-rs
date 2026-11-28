#!/usr/bin/env bash
# xone-follower-backup.sh (#693): offline follower backup, and a restore rehearsal into a new
# directory before an upgrade.
#
#   ops/xone-follower-backup.sh backup   DATADIR OUTDIR    # node stopped; writes OUTDIR/chain.tar + MANIFEST
#   ops/xone-follower-backup.sh rehearse OUTDIR NEWDIR     # verify, restore into NEWDIR, check the chain
#
# backup refuses while xone holds DATADIR/LOCK and refuses a signer datadir (a keystore with files
# or a safety record): signers keep their safety state and are not backed up this way. Only chain
# data goes into the archive; nodekey, keystore, jwt.hex, *.toml and safety records are excluded by
# construction. MANIFEST records version 1, chain id and genesis hash from xone-chain.json, the
# archive size and sha256.
# rehearse checks the size and digest BEFORE extracting (a truncated or changed archive stops
# here), extracts into NEWDIR (must not exist) and checks that NEWDIR's xone-chain.json names the
# same chain. The original datadir is never written. Next: point a test node at NEWDIR
# (`xone --datadir NEWDIR ...`, with --nodiscover if you like) and watch it resume.
set -euo pipefail

die() { echo "xone-follower-backup: $1" >&2; exit "${2:-1}"; }
cmd=${1:-}; a=${2:-}; b=${3:-}
[ -n "$a" ] && [ -n "$b" ] || { sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 2; }
field() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"; }

case "$cmd" in
  backup)
    dd=$a; out=$b
    [ -f "$dd/xone-chain.json" ] || die "$dd is not an xone datadir (no xone-chain.json)" 2
    if [ -e "$dd/LOCK" ] && command -v flock >/dev/null && ! flock -n "$dd/LOCK" true 2>/dev/null; then die "$dd is in use: stop the node first"; fi
    if [ -n "$(ls -A "$dd/keystore" 2>/dev/null)" ] || [ -d "$dd/xone/safety" ] || [ -d "$dd/safety" ]; then
      die "refused: $dd holds signer material (keystore or safety record); back up a signer by hand"
    fi
    [ ! -e "$out" ] || [ -z "$(ls -A "$out")" ] || die "$out is not empty" 2
    mkdir -p "$out"
    trap 'rm -f "$out/chain.tar.part"; echo "xone-follower-backup: cancelled; nothing kept" >&2; exit 130' INT TERM
    tar -C "$dd" --exclude=./nodekey --exclude=./keystore --exclude=./jwt.hex --exclude='./*.toml' \
      --exclude=./LOCK --exclude=./safety --exclude=./xone/safety --exclude='./.resync-quarantine-*' -cf "$out/chain.tar.part" .
    mv "$out/chain.tar.part" "$out/chain.tar"
    printf '{"version":1,"chain_id":%s,"genesis_hash":"%s","size":%s,"sha256":"%s"}\n' \
      "$(field "$dd/xone-chain.json" chain_id)" "$(field "$dd/xone-chain.json" genesis_hash)" \
      "$(stat -c %s "$out/chain.tar")" "$(sha256sum "$out/chain.tar" | cut -c1-64)" > "$out/MANIFEST"
    echo "backup: $out/chain.tar ($(du -h "$out/chain.tar" | cut -f1)); custody files excluded. Next: $0 rehearse $out <newdir>" ;;
  rehearse)
    out=$a; nd=$b
    [ -f "$out/MANIFEST" ] && [ -f "$out/chain.tar" ] || die "$out has no MANIFEST and chain.tar" 2
    [ "$(field "$out/MANIFEST" version)" = 1 ] || die "unsupported MANIFEST version"
    [ ! -e "$nd" ] || die "$nd exists; the rehearsal restores into a new directory only" 2
    [ "$(stat -c %s "$out/chain.tar")" = "$(field "$out/MANIFEST" size)" ] || die "archive size differs from MANIFEST (truncated?); nothing restored"
    [ "$(sha256sum "$out/chain.tar" | cut -c1-64)" = "$(field "$out/MANIFEST" sha256)" ] || die "archive digest differs from MANIFEST; nothing restored"
    mkdir -p "$nd.part"
    trap 'rm -rf "$nd.part"; echo "xone-follower-backup: cancelled; $nd not created" >&2; exit 130' INT TERM
    tar -C "$nd.part" -xf "$out/chain.tar"
    [ "$(field "$nd.part/xone-chain.json" chain_id)" = "$(field "$out/MANIFEST" chain_id)" ] \
      && [ "$(field "$nd.part/xone-chain.json" genesis_hash)" = "$(field "$out/MANIFEST" genesis_hash)" ] \
      || { rm -rf "$nd.part"; die "restored chain marker does not match MANIFEST"; }
    mv "$nd.part" "$nd"
    echo "rehearsal: restored into $nd, chain $(field "$out/MANIFEST" chain_id) genesis $(field "$out/MANIFEST" genesis_hash)"
    echo "next: start a test node on $nd and check it resumes (xone sync-status); the original datadir was not touched" ;;
  *) die "use backup or rehearse" 2 ;;
esac
