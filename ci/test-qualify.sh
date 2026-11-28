#!/usr/bin/env bash
# Failing fixtures for ci/qualify-artifact.sh (issue #62). The "binary" is a copy of the host's
# `true`-like shell script or ELF; the real stamp comes from `xone version` in a release build.
set -euo pipefail
cd "$(dirname "$0")/.."
Q=$PWD/ci/qualify-artifact.sh
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
arch=$(uname -m); n=xone-9.9.9-linux-$arch-musl
mk() { # mk <name> <stamp-line>  -> tarball with a binary printing <stamp-line>
  mkdir -p "$T/$1/$n"
  # a tiny ELF: compile a C program printing the stamp (the arch check needs a real ELF)
  printf '#include <stdio.h>\nint main(void){puts("%s");return 0;}\n' "$2" > "$T/$1/s.c"
  cc -o "$T/$1/$n/xone" "$T/$1/s.c"
  mkdir -p "$T/$1/dist"; tar -C "$T/$1" -czf "$T/$1/dist/$n.tar.gz" "$n"
}
mk good 'xone/v9.9.9-abcd1234-14112026/linux-x/rustc1'
mk nostamp 'hello'
G=$T/good/dist/$n.tar.gz
"$Q" qualify "$T/ledger" "$G" >/dev/null || fail "good tarball refused"
[ "$(wc -l < "$T/ledger")" = 1 ] || fail "ledger line"
ok "qualify: good tarball recorded"
"$Q" qualify "$T/l2" "$T/nostamp/dist/$n.tar.gz" >/dev/null 2>&1 && fail "binary without a stamp accepted"
[ ! -e "$T/l2" ] || fail "ledger written for a refused tarball"
ok "qualify: binary without a build stamp refused, nothing recorded"
echo 0000 > "$G.sha256"
"$Q" qualify "$T/l3" "$G" >/dev/null 2>&1 && fail "sha256 mismatch accepted"
rm "$G.sha256"
ok "qualify: tarball that differs from its .sha256 refused"
"$Q" publish "$T/ledger" "$G" >/dev/null || fail "qualified file refused"
ok "publish: qualified digest accepted"
mk good2 'xone/v9.9.9-ffff0000-14112026/linux-x/rustc1'
"$Q" publish "$T/ledger" "$T/good2/dist/$n.tar.gz" >/dev/null 2>&1 && fail "unqualified (rebuilt) file accepted"
ok "publish: a rebuilt file with a new digest refused"
# --- the corpus through the packaged binary (XONE_CORPUS) ---
# A fake binary: `version` prints the stamp; `evm t8n --output.basedir D` copies $FAKE_RESULT and $FAKE_ALLOC
# into D, or exits 1 when $FAKE_FAIL is set.
mkdir -p "$T/corp/fake/$n" "$T/corp/dist"
cat > "$T/corp/s.c" <<'C'
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int c, char **v) {
  if (c > 1 && !strcmp(v[1], "version")) { puts("xone/v9.9.9-abcd1234-14112026/linux-x/rustc1"); return 0; }
  if (getenv("FAKE_FAIL")) return 1;
  const char *d = 0;
  for (int i = 1; i + 1 < c; i++) if (!strcmp(v[i], "--output.basedir")) d = v[i + 1];
  if (!d) return 2;
  char cmd[4096];
  snprintf(cmd, sizeof cmd, "cp '%s' '%s/result.json' && cp '%s' '%s/alloc.json'", getenv("FAKE_RESULT"), d, getenv("FAKE_ALLOC"), d);
  return system(cmd) ? 3 : 0;
}
C
cc -o "$T/corp/fake/$n/xone" "$T/corp/s.c"
tar -C "$T/corp/fake" -czf "$T/corp/dist/$n.tar.gz" "$n"
mkdir -p "$T/corpus/case1"
for f in alloc env txs.rlp; do echo '{}' > "$T/corpus/case1/${f%.rlp}.json"; done; mv "$T/corpus/case1/txs.json" "$T/corpus/case1/txs.rlp"
echo '{"fork":"ConstantinopleFix","chainid":51}' > "$T/corpus/case1/args.json"
printf 'R' > "$T/corpus/case1/exp-result.json"; printf 'A' > "$T/corpus/case1/exp-alloc.json"
printf 'R' > "$T/r.json"; printf 'A' > "$T/a.json"; printf 'X' > "$T/bad.json"
CT=$T/corp/dist/$n.tar.gz
export FAKE_RESULT=$T/r.json FAKE_ALLOC=$T/a.json
XONE_CORPUS=$T/corpus "$Q" qualify "$T/lc" "$CT" >/dev/null || fail "corpus that matches was refused"
grep -q 'corpus=1$' "$T/lc" || fail "ledger line lacks the corpus count"
ok "corpus: packaged binary reproduces the expected files, ledger records corpus=1"
FAKE_RESULT=$T/bad.json XONE_CORPUS=$T/corpus "$Q" qualify "$T/ld" "$CT" >/dev/null 2>&1 && fail "differing result accepted"
FAKE_ALLOC=$T/bad.json XONE_CORPUS=$T/corpus "$Q" qualify "$T/ld" "$CT" >/dev/null 2>&1 && fail "differing alloc accepted"
FAKE_FAIL=1 XONE_CORPUS=$T/corpus "$Q" qualify "$T/ld" "$CT" >/dev/null 2>&1 && fail "failing binary accepted"
mkdir "$T/empty"; XONE_CORPUS=$T/empty "$Q" qualify "$T/ld" "$CT" >/dev/null 2>&1 && fail "empty corpus accepted"
[ ! -e "$T/ld" ] || fail "ledger written for a refused corpus run"
ok "corpus: a differing result, a differing alloc, a failing binary and an empty corpus are each refused, nothing recorded"
echo "test-qualify: PASS"
