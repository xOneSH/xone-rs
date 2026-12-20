#!/usr/bin/env bash
# Proves the ADR-002 deny list fires: for each banned crate a throwaway workspace that depends on a
# local crate of that name must fail `cargo deny check bans` and name it; a second revm must fail;
# a clean control must pass. Path crates only, so it runs offline.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
work=target/ci-deny-fixtures; rm -rf "$work"; mkdir -p "$work"
fail=0
mk() { # name dir version
  mkdir -p "$2/src"; touch "$2/src/lib.rs"
  printf '[package]\nname = "%s"\nversion = "%s"\nedition = "2021"\n\n[workspace]\n' "$1" "$3" > "$2/Cargo.toml"
}
run() { # case dir
  cargo deny --offline --config "$root/deny.toml" --manifest-path "$2/app/Cargo.toml" check bans 2>&1
}
for crate in $(sed -n 's/^    { crate = "\([^"]*\)", reason.*/\1/p' deny.toml); do
  d="$work/$crate"; mk "$crate" "$d/dep" 0.0.0; mk app "$d/app" 0.0.0
  printf '\n[dependencies]\n%s = { path = "../dep", version = "0.0.0" }\n' "$crate" >> "$d/app/Cargo.toml"
  if out=$(run "$crate" "$d") ; then echo "FAIL  $crate: banned crate passed"; fail=1
  elif grep -qF "$crate" <<<"$out"; then echo "ok    $crate (fails)"
  else echo "FAIL  $crate: failed without naming it"; echo "$out" | tail -5; fail=1; fi
done
# two revm versions
d="$work/revm-twice"; mk revm "$d/a" 1.0.0; mk revm "$d/b" 2.0.0; mk app "$d/app" 0.0.0
printf '\n[dependencies]\nrevm-a = { package = "revm", path = "../a", version = "1" }\nrevm-b = { package = "revm", path = "../b", version = "2" }\n' >> "$d/app/Cargo.toml"
if out=$(run revm "$d"); then echo "FAIL  two revm versions passed"; fail=1; else echo "ok    two revm versions (fails)"; fi
# two evm2 versions
d="$work/evm2-twice"; mk evm2 "$d/a" 1.0.0; mk evm2 "$d/b" 2.0.0; mk app "$d/app" 0.0.0
printf '\n[dependencies]\nevm2-a = { package = "evm2", path = "../a", version = "1" }\nevm2-b = { package = "evm2", path = "../b", version = "2" }\n' >> "$d/app/Cargo.toml"
if out=$(run evm2 "$d"); then echo "FAIL  two evm2 versions passed"; fail=1; else echo "ok    two evm2 versions (fails)"; fi
# evm2 features (ADR-002 amendment 2026-12-05): default and the native-library features fail, default-features = false passes
mk2() { # dir: a stand-in evm2 with the feature names of evm2 1.0.0
  mk evm2 "$1" 1.0.0
  printf '\n[features]\ndefault = ["std", "gmp", "bn254-mcl", "p256-aws-lc-rs"]\nstd = []\ngmp = []\nbn254-mcl = []\np256-aws-lc-rs = []\nsecp256k1 = []\nblst = []\n' >> "$1/Cargo.toml"
}
for f in default gmp bn254-mcl p256-aws-lc-rs; do
  d="$work/evm2-feat-$f"; mk2 "$d/dep"; mk app "$d/app" 0.0.0
  if [ "$f" = default ]; then spec='path = "../dep", version = "1"'
  else spec="path = \"../dep\", version = \"1\", default-features = false, features = [\"std\", \"$f\"]"; fi
  printf '\n[dependencies]\nevm2 = { %s }\n' "$spec" >> "$d/app/Cargo.toml"
  if out=$(run "evm2-$f" "$d"); then echo "FAIL  evm2 feature $f passed"; fail=1
  elif grep -qF "$f" <<<"$out"; then echo "ok    evm2 feature $f (fails)"
  else echo "FAIL  evm2 feature $f failed without naming it"; echo "$out" | tail -5; fail=1; fi
done
d="$work/evm2-lean"; mk2 "$d/dep"; mk app "$d/app" 0.0.0
printf '\n[dependencies]\nevm2 = { path = "../dep", version = "1", default-features = false, features = ["std", "secp256k1", "blst"] }\n' >> "$d/app/Cargo.toml"
if run evm2-lean "$d" >/dev/null; then echo "ok    evm2 default-features = false (passes)"; else echo "FAIL  evm2 lean set failed"; run evm2-lean "$d" | tail -5; fail=1; fi
# control
d="$work/control"; mk fine "$d/dep" 0.0.0; mk app "$d/app" 0.0.0
printf '\n[dependencies]\nfine = { path = "../dep", version = "0.0.0" }\n' >> "$d/app/Cargo.toml"
if run control "$d" >/dev/null; then echo "ok    control (passes)"; else echo "FAIL  control failed"; run control "$d" | tail -5; fail=1; fi
[ "$fail" -eq 0 ] && echo "check-deny-fixtures: PASS" || { echo "check-deny-fixtures: FAIL"; exit 1; }
