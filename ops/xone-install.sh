#!/usr/bin/env bash
# Install, list and switch verified xone releases on one host.
#
#   xone-install.sh install --from DIR --version V [--no-activate]
#   xone-install.sh list
#   xone-install.sh use V [--format-unchanged | --backup DIR]
#
# DIR holds xone-V-linux-<arch>-musl.tar.gz, SHA256SUMS and SHA256SUMS.minisig (the files of ci/release.sh).
# SHA256SUMS.minisig is verified with minisign against the pinned primary public key
# keys/xone-release.minisign.pub, or the first key keys/xone-release-2026-v1.minisign.pub
# (v0.2.13 and earlier), both next to this script in the checkout.
# Each version lives in $XONE_ROOT/versions/V; $XONE_LINK (default /opt/xone) is a symlink to the active one.
# The link changes only by one atomic rename. No step touches a datadir, a unit or a key.
set -euo pipefail
ROOT=${XONE_ROOT:-/opt/xone-versions}
LINK=${XONE_LINK:-/opt/xone}
die() { echo "xone-install: $*" >&2; exit 1; }
say() { echo "xone-install: $*"; }

active() { [ -L "$LINK" ] && basename "$(readlink "$LINK")" || true; }

activate() { # activate <version>: atomic switch of the link
  local v=$1 d=$ROOT/versions/$1
  [ -x "$d/xone" ] || die "version $v is not installed"
  if [ -e "$LINK" ] && [ ! -L "$LINK" ]; then
    die "$LINK exists and is not a symlink; move it away first (mv $LINK $LINK.old)"
  fi
  ln -sfn "$d" "$LINK.new.$$"
  mv -T "$LINK.new.$$" "$LINK"
  say "active: $v ($LINK -> $d)"
  shadow_check
}

shadow_check() { # a different xone earlier on PATH wins over the active one
  local first; first=$(command -v xone 2>/dev/null || true)
  if [ -n "$first" ] && [ "$(readlink -f "$first")" != "$(readlink -f "$LINK/xone")" ]; then
    say "warning: $first shadows $LINK/xone"
    say "fix: export PATH=\"$LINK:\$PATH\"; hash -r"
  fi
}

cmd_install() {
  local from= v= act=1
  while [ $# -gt 0 ]; do case $1 in
    --from) from=${2:?}; shift 2 ;; --version) v=${2:?}; shift 2 ;; --no-activate) act=0; shift ;;
    *) die "unknown option $1" ;; esac; done
  [ -n "$from" ] && [ -n "$v" ] || die "usage: install --from DIR --version V"
  [[ $v =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]] || die "version '$v' is not X.Y.Z"
  local arch; arch=$(uname -m)
  local tgz=xone-$v-linux-$arch-musl.tar.gz
  [ -f "$from/$tgz" ] || die "no artifact for linux-$arch version $v in $from (looked for $tgz)"
  command -v minisign >/dev/null 2>&1 || die "minisign is not on PATH; install minisign to verify SHA256SUMS; nothing installed"
  local repo pub
  repo=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
  pub=$repo/keys/xone-release.minisign.pub
  [ -f "$pub" ] || die "pinned primary public key missing ($pub); nothing installed"
  [ -f "$from/SHA256SUMS" ] && [ -f "$from/SHA256SUMS.minisig" ] || die "SHA256SUMS or SHA256SUMS.minisig missing in $from"
  local ok=0 k
  for k in "$pub" "$repo/keys/xone-release-2026-v1.minisign.pub"; do
    [ -f "$k" ] || continue
    if minisign -V -q -p "$k" -m "$from/SHA256SUMS" -x "$from/SHA256SUMS.minisig" >/dev/null 2>&1; then ok=1; break; fi
  done
  [ "$ok" = 1 ] || die "bad signature on SHA256SUMS; nothing installed"
  (cd "$from" && grep -F " $tgz" SHA256SUMS | sha256sum -c - >/dev/null 2>&1) || die "checksum of $tgz does not match SHA256SUMS; nothing installed"
  mkdir -p "$ROOT/versions"
  stage=$(mktemp -d "$ROOT/.incoming.XXXXXX")
  trap 'rm -rf "${stage:-}"' EXIT
  tar -xzf "$from/$tgz" -C "$stage"
  local src=$stage/${tgz%.tar.gz}
  [ -x "$src/xone" ] || die "tarball has no xone binary"
  local stamp; stamp=$("$src/xone" --version 2>&1 | head -1)
  [[ $stamp == *"v$v-"* && $stamp != *unknown* && $stamp != *-dirty* ]] || die "stamp '$stamp' does not match version $v"
  sha256sum "$src/xone" | cut -d' ' -f1 > "$src/.sha256"
  echo "$stamp" > "$src/.stamp"
  local dest=$ROOT/versions/$v
  if [ -d "$dest" ]; then
    [ "$(cat "$dest/.sha256")" = "$(cat "$src/.sha256")" ] || die "version $v is installed with a different binary; refusing to replace it"
    say "version $v already installed (same hash)"
  else
    mv -T "$src" "$dest"
    say "installed $v: $stamp"
  fi
  [ "$act" = 1 ] && activate "$v" || true
}

cmd_list() {
  local a; a=$(active)
  [ -d "$ROOT/versions" ] || { say "no versions installed in $ROOT"; return 0; }
  for d in $(ls -1 "$ROOT/versions" | sort -V); do
    [ -f "$ROOT/versions/$d/.sha256" ] || continue
    printf '%s %s %s\n' "$([ "$d" = "$a" ] && echo '*' || echo ' ')" "$d" "$(cat "$ROOT/versions/$d/.sha256")"
  done
}

cmd_use() {
  local v=${1:-}; shift || true; local ok= bk=
  while [ $# -gt 0 ]; do case $1 in
    --format-unchanged) ok=1; shift ;; --backup) bk=${2:?}; shift 2 ;; *) die "unknown option $1" ;; esac; done
  [ -n "$v" ] || die "usage: use V [--format-unchanged | --backup DIR]"
  [ -f "$ROOT/versions/$v/.sha256" ] || die "version $v is not installed"
  [ "$(sha256sum "$ROOT/versions/$v/xone" | cut -d' ' -f1)" = "$(cat "$ROOT/versions/$v/.sha256")" ] || die "binary of $v does not match its recorded hash"
  local a; a=$(active)
  if [ -n "$a" ] && [ "$a" != "$v" ] && [ "$(printf '%s\n%s\n' "$a" "$v" | sort -V | head -1)" = "$v" ]; then
    # Older than the active version: a rollback. A newer datadir format is refused by the old binary
    # (ops/upgrade-rollback.md rule 1), so the operator must say the format is unchanged or give a backup.
    if [ -z "$ok" ] && { [ -z "$bk" ] || [ -z "$(ls -A "$bk" 2>/dev/null)" ]; }; then
      die "rollback $a -> $v refused: pass --format-unchanged (release notes say so) or --backup DIR with the pre-upgrade datadir backup (ops/upgrade-rollback.md, rule 1)"
    fi
  fi
  activate "$v"
}

c=${1:-}; shift || true
case $c in install) cmd_install "$@" ;; list) cmd_list ;; use) cmd_use "$@" ;;
  *) die "usage: xone-install.sh install|list|use (see the header of this file)" ;; esac
