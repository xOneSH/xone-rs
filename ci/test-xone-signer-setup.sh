#!/usr/bin/env bash
# Failing fixtures for ops/xone-signer-setup.sh (issue #685): a stub xone that records its calls.
set -euo pipefail
cd "$(dirname "$0")/.."
S=$PWD/ops/xone-signer-setup.sh
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
GOOD=0x1111111111111111111111111111111111111111
cat > "$T/xone" <<STUB
#!/usr/bin/env bash
echo "\$*" >> "$T/calls"
case "\$2" in
  verify-backup) [[ "\$*" == *"--address $GOOD"* ]] || exit 1 ;;
  import-keystore) [ -z "\${FAIL_IMPORT:-}" ] || exit 1 ;;
  roles) echo "node id: abcd"; [ -z "\${FAIL_ROLES:-}" ] || exit 1 ;;
esac
STUB
chmod +x "$T/xone"; : > "$T/ks"; : > "$T/pw"
run() { XONE=$T/xone "$S" --keystore "$T/ks" --password "$T/pw" --datadir "$T/dd" "$@"; }
out=$(run --address 0x2222222222222222222222222222222222222222 2>&1) && fail "wrong address accepted"
[[ $out == *"nothing configured"* ]] || fail "no refusal text: $out"
! grep -q "import-keystore\|roles" "$T/calls" || fail "a later step ran after a wrong address"
ok "an incorrect address stops before any import or report"
: > "$T/calls"
out=$(run --address "$GOOD" 2>&1) || fail "good address refused: $out"
! grep -q import-keystore "$T/calls" || fail "import ran without --apply"
[[ $out == *"# EXTRA_ARGS=--mine"* ]] || fail "no commented mint line"
[[ $out != *$'\n  EXTRA_ARGS=--mine'* ]] || fail "mint line is not commented out"
ok "without --apply nothing is imported; the mint line is only printed, commented out"
: > "$T/calls"; run --address "$GOOD" --apply >/dev/null 2>&1 || fail "apply refused"
grep -q "import-keystore" "$T/calls" || fail "apply did not import"
ok "--apply imports the encrypted file"
FAIL_IMPORT=1 run --address "$GOOD" --apply >/dev/null 2>&1 && fail "failed import accepted"
FAIL_ROLES=1 run --address "$GOOD" >/dev/null 2>&1 && fail "a roles problem accepted"
ok "a refused import and a roles problem both fail"
run --address 0xZZ >/dev/null 2>&1 && fail "bad address format accepted"
ok "a malformed address is refused"
