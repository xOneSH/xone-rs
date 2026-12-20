#!/usr/bin/env bash
# Failing fixtures for ops/xone-install.sh: a throwaway minisign key and tiny ELF "releases".
set -euo pipefail
cd "$(dirname "$0")/.."
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
# The installer reads keys/xone-release.minisign.pub next to ops/ in the checkout.
# This fixture uses a throwaway key in a copy of that layout; it does not use the release key.
mkdir -p "$T/tree/ops" "$T/tree/keys" "$T/ms"
chmod 700 "$T/ms"
minisign -G -W -p "$T/tree/keys/xone-release.minisign.pub" -s "$T/ms/minisign.key" >/dev/null 2>&1
# a second, first-key fixture (keys/xone-release-2026-v1.minisign.pub): its signatures are accepted too
mkdir -p "$T/ms1"; chmod 700 "$T/ms1"
minisign -G -W -p "$T/tree/keys/xone-release-2026-v1.minisign.pub" -s "$T/ms1/minisign.key" >/dev/null 2>&1
cp ops/xone-install.sh "$T/tree/ops/xone-install.sh"
I=$T/tree/ops/xone-install.sh
arch=$(uname -m)
rel() { # rel <dir> <version> <stamp>: a signed release directory
  local n=xone-$2-linux-$arch-musl d=$1; mkdir -p "$T/b/$n" "$d"
  printf '#include <stdio.h>\nint main(void){puts("%s");return 0;}\n' "$3" > "$T/s.c"
  cc -o "$T/b/$n/xone" "$T/s.c"; tar -C "$T/b" -czf "$d/$n.tar.gz" "$n"
  (cd "$d" && sha256sum "$n.tar.gz" > SHA256SUMS && minisign -S -W -s "$T/ms/minisign.key" -m SHA256SUMS -x SHA256SUMS.minisig >/dev/null 2>&1)
}
export XONE_ROOT=$T/root XONE_LINK=$T/opt-xone
rel "$T/r1" 1.0.0 'xOne/v1.0.0-abcd1234-14112026/linux/rustc1'
rel "$T/r2" 1.1.0 'xOne/v1.1.0-abcd1235-15112026/linux/rustc1'
# missing minisign: clear error, nothing installed
msdir=$(dirname "$(command -v minisign)")
oldpath=$PATH
PATH=$(printf '%s' "$PATH" | tr ':' '\n' | grep -vxF "$msdir" | paste -sd:)
"$I" install --from "$T/r1" --version 1.0.0 >/dev/null 2>"$T/noms" && fail "missing minisign accepted"
PATH=$oldpath
grep -q 'minisign is not on PATH' "$T/noms" || fail "missing minisign error unclear: $(cat "$T/noms")"
[ ! -e "$XONE_ROOT/versions/1.0.0" ] || fail "state changed without minisign"
ok "install: missing minisign is a clear error"
"$I" install --from "$T/r1" --version 1.0.0 >/dev/null || fail "good release refused"
[ "$("$XONE_LINK/xone")" = 'xOne/v1.0.0-abcd1234-14112026/linux/rustc1' ] || fail "active binary"
ok "install: exact version installed and active"
# bad signature: nothing changes
cp -r "$T/r2" "$T/bad"; echo tamper >> "$T/bad/SHA256SUMS"
"$I" install --from "$T/bad" --version 1.1.0 >/dev/null 2>&1 && fail "bad signature accepted"
[ ! -e "$XONE_ROOT/versions/1.1.0" ] && [ "$(basename "$(readlink "$XONE_LINK")")" = 1.0.0 ] || fail "state changed after bad signature"
ok "install: bad signature makes no change"
# checksum mismatch
cp -r "$T/r2" "$T/bad2"; echo x >> "$T/bad2/xone-1.1.0-linux-$arch-musl.tar.gz"
"$I" install --from "$T/bad2" --version 1.1.0 >/dev/null 2>&1 && fail "bad checksum accepted"
ok "install: tarball that differs from SHA256SUMS refused"
# stamp that does not match the version
rel "$T/r3" 1.2.0 'xOne/v1.1.9-abcd1235-15112026/linux/rustc1'
"$I" install --from "$T/r3" --version 1.2.0 >/dev/null 2>&1 && fail "wrong stamp accepted"
ls "$XONE_ROOT"/.incoming.* >/dev/null 2>&1 && fail "staging directory left behind"
[ "$(basename "$(readlink "$XONE_LINK")")" = 1.0.0 ] || fail "previous binary lost"
ok "install: wrong stamp refused, previous binary kept, staging removed"
"$I" install --from "$T/r2" --version 1.1.0 >/dev/null || fail "second install"
L=$("$I" list)
grep -q '^\* 1.1.0 [0-9a-f]\{64\}$' <<<"$L" || fail "list without the active mark and hash: $L"
grep -q '^  1.0.0 [0-9a-f]\{64\}$' <<<"$L" || fail "list without the old hash: $L"
ok "list: exact hashes, active marked"
"$I" use 1.0.0 >/dev/null 2>&1 && fail "rollback without backup accepted"
[ "$(basename "$(readlink "$XONE_LINK")")" = 1.1.0 ] || fail "link changed by a refused rollback"
ok "use: rollback refused without --format-unchanged or a backup"
mkdir "$T/bk"; echo x > "$T/bk/f"
"$I" use 1.0.0 --backup "$T/bk" >/dev/null || fail "rollback with backup refused"
[ "$(basename "$(readlink "$XONE_LINK")")" = 1.0.0 ] || fail "link not switched"
"$I" use 1.1.0 >/dev/null || fail "roll forward refused"
ok "use: rollback with a backup and roll forward switch the link"
"$I" install --from "$T/r1" --version 1.0.0 --no-activate | grep -q 'already installed' || fail "repeat install"
ok "install: repeat is a no-op"
# a release signed by the first key installs; one signed by a key that is not pinned does not
rel "$T/r3" 1.2.0 'xOne/v1.2.0-abcd1236-16112026/linux/rustc1'
(cd "$T/r3" && minisign -S -W -s "$T/ms1/minisign.key" -m SHA256SUMS -x SHA256SUMS.minisig >/dev/null 2>&1)
"$I" install --from "$T/r3" --version 1.2.0 --no-activate >/dev/null || fail "release signed by the first key refused"
mkdir -p "$T/ms2"; chmod 700 "$T/ms2"; minisign -G -W -p "$T/other.pub" -s "$T/ms2/minisign.key" >/dev/null 2>&1
rel "$T/r4" 1.3.0 'xOne/v1.3.0-abcd1237-17112026/linux/rustc1'
(cd "$T/r4" && minisign -S -W -s "$T/ms2/minisign.key" -m SHA256SUMS -x SHA256SUMS.minisig >/dev/null 2>&1)
"$I" install --from "$T/r4" --version 1.3.0 --no-activate >/dev/null 2>&1 && fail "release signed by an unpinned key accepted"
ok "install: a signature by either pinned key is accepted, another key is not"
echo "xone-install: all fixtures pass"
