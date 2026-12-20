#!/usr/bin/env bash
# Test for ci/check-cbom.sh, ci/gen-cbom.py and ci/validate-cbom.py: a clean run passes, each seeded
# drift fails with a message that names ci/crypto-assets.toml, an invalid CBOM fails the CycloneDX 1.7
# schema check, and two generator runs give identical bytes. PYTHON: an interpreter with fastjsonschema.
set -euo pipefail
cd "$(dirname "$0")/.."
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
target=$(python3 -c 'import tomllib;print(tomllib.load(open("ci/crypto-assets.toml","rb"))["scope"]["target"])')
# the release tree: the default build and the -pq build (ci/release.sh, ci/check-cbom.sh)
{ cargo tree --locked -p xone -e normal --prefix none --target "$target"
  cargo tree --locked -p xone -e normal --prefix none --target "$target" --features pq-devnet,rlpx-pq; } | sort -u > "$T/tree"
export CBOM_TREE=$T/tree

ci/check-cbom.sh >/dev/null || { echo "FAIL: clean tree does not pass" >&2; exit 1; }

# seed 1: aws-lc-rs version differs from the file, no source change
sed 's/^version = "1.19.0"/version = "1.18.0"/' ci/crypto-assets.toml > "$T/ver.toml"
if out=$(CRYPTO_ASSETS=$T/ver.toml CBOM_SKIP_GROUPS=1 ci/check-cbom.sh 2>&1); then echo "FAIL: version drift not found" >&2; exit 1; fi
echo "$out" | grep -q 'aws-lc-rs 1.18.0' && echo "$out" | grep -q 'ci/crypto-assets.toml' || { echo "FAIL: message: $out" >&2; exit 1; }
echo "ok: aws-lc-rs version drift fails"

# seed 2: the Compatible group list differs from the file, no source change
sed '0,/^groups = \["X25519MLKEM768", "X25519"/s//groups = ["X25519", "X25519MLKEM768"/' ci/crypto-assets.toml > "$T/grp.toml"
if out=$(CRYPTO_ASSETS=$T/grp.toml ci/check-cbom.sh 2>&1); then echo "FAIL: group drift not found" >&2; exit 1; fi
echo "$out" | grep -q 'ci/crypto-assets.toml' || { echo "FAIL: message: $out" >&2; exit 1; }
echo "ok: group list drift fails"

# seed 3: the whole [[asset]] block of blst is deleted: a tree pair with no row
python3 - "$T/miss.toml" <<'PY'
import re, sys
t = open("ci/crypto-assets.toml").read()
open(sys.argv[1], "w").write(re.sub(r'\[\[asset\]\]\n(?:(?!\[\[).*\n)*?crate = "blst"\n(?:(?!\[\[).*\n)*', "", t, count=1))
PY
if out=$(CRYPTO_ASSETS=$T/miss.toml CBOM_SKIP_GROUPS=1 ci/check-cbom.sh 2>&1); then echo "FAIL: missing row not found" >&2; exit 1; fi
echo "$out" | grep -q 'blst 0.3.17' && echo "$out" | grep -q 'no row' && echo "$out" | grep -q 'ci/crypto-assets.toml' || { echo "FAIL: message: $out" >&2; exit 1; }
echo "ok: missing blst row fails"

# seed 4: the version of one exempt entry differs from the tree
sed '/^crate = "sha1"$/{n;s/0.11.0/0.10.6/}' ci/crypto-assets.toml > "$T/ex.toml"
if out=$(CRYPTO_ASSETS=$T/ex.toml CBOM_SKIP_GROUPS=1 ci/check-cbom.sh 2>&1); then echo "FAIL: exempt version drift not found" >&2; exit 1; fi
echo "$out" | grep -q 'sha1 0.11.0' || { echo "FAIL: message: $out" >&2; exit 1; }
echo "ok: exempt version drift fails"

# seed 5: the generated CBOM no longer fits the schema: check-cbom.sh fails. The schema copy drops
# "cryptographic-asset" from the component type enum, so the unchanged generator output is invalid.
py=${PYTHON:-python3}
if ! "$py" -c 'import fastjsonschema' 2>/dev/null; then
  echo "skip: seeds 5-7 (CycloneDX 1.7 schema) need fastjsonschema for $py; pip install fastjsonschema==2.22.3"
else
mkdir "$T/schemas"; cp ci/schemas/cyclonedx/*.json "$T/schemas/"
python3 - "$T/schemas/bom-1.7.schema.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
e = d["definitions"]["component"]["properties"]["type"]["enum"]
e.remove("cryptographic-asset")
json.dump(d, open(sys.argv[1], "w"))
PY
if out=$(CBOM_SCHEMAS=$T/schemas CBOM_SKIP_GROUPS=1 ci/check-cbom.sh 2>&1); then echo "FAIL: invalid CBOM not found" >&2; exit 1; fi
echo "$out" | grep -q 'not valid CycloneDX 1.7' || { echo "FAIL: message: $out" >&2; exit 1; }
echo "ok: CBOM that fails the schema fails check-cbom"

# seed 6: invalid CBOMs against the vendored schemas: a bad component type, and a bad algorithm
# family (an enum behind a $ref into cryptography-defs.schema.json)
python3 ci/gen-cbom.py --tree "$T/tree" > "$T/good.json"
"$py" ci/validate-cbom.py "$T/good.json" >/dev/null || { echo "FAIL: generated CBOM is not valid" >&2; exit 1; }
python3 - "$T/good.json" "$T/type.json" "$T/family.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["components"][0]["type"] = "not-a-type"
json.dump(d, open(sys.argv[2], "w"))
d = json.load(open(sys.argv[1]))
ap = next(c["cryptoProperties"]["algorithmProperties"] for c in d["components"]
          if "algorithmProperties" in c.get("cryptoProperties", {}))
ap["algorithmFamily"] = "NOT-A-FAMILY"
json.dump(d, open(sys.argv[3], "w"))
PY
for f in type family; do
  if out=$("$py" ci/validate-cbom.py "$T/$f.json" 2>&1); then echo "FAIL: invalid CBOM ($f) accepted" >&2; exit 1; fi
  echo "$out" | grep -q 'not valid CycloneDX 1.7' || { echo "FAIL: message: $out" >&2; exit 1; }
done
echo "ok: bad component type and bad algorithm family (via \$ref) fail"

# seed 7: a $ref outside the vendored schemas is refused, not fetched
python3 - "$T/schemas/bom-1.7.schema.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
d["definitions"]["component"]["properties"]["type"] = {"$ref": "https://example.invalid/remote.schema.json"}
json.dump(d, open(sys.argv[1], "w"))
PY
if out=$("$py" ci/validate-cbom.py "$T/good.json" --schemas "$T/schemas" 2>&1); then echo "FAIL: remote \$ref accepted" >&2; exit 1; fi
echo "$out" | grep -q 'not a vendored schema' || { echo "FAIL: message: $out" >&2; exit 1; }
echo "ok: a \$ref outside ci/schemas/cyclonedx is refused"
fi

# determinism
python3 ci/gen-cbom.py --tree "$T/tree" > "$T/a.json"; python3 ci/gen-cbom.py --tree "$T/tree" > "$T/b.json"
cmp "$T/a.json" "$T/b.json" && echo "ok: identical bytes"

# root component is the xone package, not the first sorted crate
want=$(grep -m1 '^xone v' "$T/tree" | sed 's/^xone v//; s/ .*//')
grep -q "\"version\": \"$want\"" "$T/a.json" && grep -q "pkg:cargo/xone@$want" "$T/a.json" && echo "ok: root version $want" || { echo "FAIL: root version" >&2; exit 1; }
