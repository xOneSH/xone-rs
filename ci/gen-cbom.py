#!/usr/bin/env python3
"""CycloneDX 1.7 CBOM of bin/xone from ci/crypto-assets.toml (stdlib only, links no crypto crate).

  ci/gen-cbom.py --tree TREE.txt [--assets ci/crypto-assets.toml] [--lock Cargo.lock] [--target T]... [--pq-features F]   write the CBOM to stdout
  ci/gen-cbom.py --tree TREE.txt --check                                                 exit 1 on version drift or a missing row

TREE.txt is `cargo tree --locked -p xone -e normal --prefix none --target <scope.target>`, or the same with one
--target per release target (ci/release.sh); pass the same --target flags so the scope property names them. When TREE
also holds the tree of the -pq build, --pq-features names its features in the scope property.
The output has no timestamp and no random serial, and every array is sorted: same inputs,
same bytes. Field names may change when CISA publishes the CBOM minimum elements.
"""
import argparse, json, re, sys, tomllib

def read_tree(path):
    """(name, version) pairs of the closure, and the version of the xone package itself."""
    pairs, root = set(), None
    for line in open(path):
        m = re.match(r"([A-Za-z0-9_.-]+) v(\S+)", line)
        if m:
            pairs.add(m.groups())
            if m.group(1) == "xone":
                root = m.groups()
    return pairs, root[1] if root else "unknown"

def read_lock(path):
    return set(re.findall(r'name = "([^"]+)"\nversion = "([^"]+)"', open(path).read()))

def drift(assets, tree, lock):
    """One message per crate version that the expectations name and the lockfile does not have."""
    out = []
    for a in assets["asset"]:
        if "crate" not in a:
            continue
        pair, closure = (a["crate"], a["version"]), a["status"] != "lab"
        if pair not in (tree if closure else lock):
            where = "the bin/xone cargo tree" if closure else "Cargo.lock"
            out.append(f"{a['crate']} {a['version']} (asset {a['id']}) is not in {where}: update ci/crypto-assets.toml")
    return out

# Exact crate names that count as cryptography. A pattern such as `sha*` would also match `sharded-slab`.
CRYPTO_NAMES = set("""secp256k1 secp256k1-sys k256 p256 p384 ecdsa ed25519 ed25519-dalek x25519-dalek curve25519-dalek
blst c-kzg ark-bn254 ark-bls12-381 aes aes-gcm ctr chacha20 chacha20poly1305 hmac pbkdf2 scrypt sha1 sha2 sha3 sha3-asm
keccak keccak-asm tiny-keccak ripemd blake2 blake3 ring aws-lc-rs aws-lc-sys rustls ml-dsa ml-kem slh-dsa fips203 fips204
fips205 alloy-primitives alloy-trie""".split())

def complete(assets, tree):
    """One message per crypto (name, version) pair of the tree that has no non-lab asset row and no exempt entry.
    A lab row does not count: drift() checks it against Cargo.lock, not the tree."""
    listed = {(a["crate"], a["version"]) for a in assets["asset"] if "crate" in a and a["status"] != "lab"}
    listed |= {(e["crate"], e["version"]) for e in assets.get("exempt", []) if e.get("reason")}
    return [f"{n} {v} is in the bin/xone cargo tree and has no row or exempt entry: add one to ci/crypto-assets.toml"
            for n, v in sorted(tree) if n in CRYPTO_NAMES and (n, v) not in listed]

def props(a, keys):
    return [{"name": f"xone:{k}", "value": str(a[k])} for k in sorted(keys) if k in a]

def build(assets, tree, xone_version, targets=None, pq_features=None):
    libs, comps = {}, []
    for a in assets["asset"]:
        ref = f"crypto/{a['id']}"
        alg = {"primitive": a["primitive"], "parameterSetIdentifier": a["parameter_set"]}
        c = {"type": "cryptographic-asset", "bom-ref": ref, "name": a["algorithm"],
             "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": alg},
             "properties": props(a, ["protocol", "row", "status", "use", "xone_id"])}
        if "crate" in a:
            lib = f"pkg:cargo/{a['crate']}@{a['version']}"
            libs[lib] = {"type": "library", "bom-ref": lib, "name": a["crate"], "version": a["version"], "purl": lib,
                         **({"scope": "excluded"} if a["status"] == "lab" else {})}
            c["_dep"] = lib
        comps.append(c)
    for p in assets["policy"]:
        comps.append({"type": "cryptographic-asset", "bom-ref": f"crypto/{p['id']}", "name": f"xone-tls Policy::{p['name']}",
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
                          "type": "tls", "version": ", ".join(v.replace("TLSv", "").replace("_", ".") for v in p["tls_versions"]),
                          "cipherSuites": [{"name": "key-exchange-groups", "tlsGroups": list(p["groups"])}]}},
                      "properties": [{"name": "xone:row", "value": p["row"]}, {"name": "xone:status", "value": "active"}]})
    deps = {c["bom-ref"]: [c.pop("_dep")] for c in comps if "_dep" in c}
    deps.update({lib: [] for lib in libs})
    root = "pkg:cargo/xone@" + xone_version
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": root, "name": "xone", "version": xone_version},
                     "properties": [{"name": "xone:scope", "value": "cargo tree --locked -p xone -e normal " + " ".join(f"--target {t}" for t in targets or [assets["scope"]["target"]]) + ("" if not pq_features else f"; and the same with --features {pq_features}")}]},
        "components": sorted(list(libs.values()) + comps, key=lambda c: c["bom-ref"]),
        "dependencies": [{"ref": r, "dependsOn": sorted(d)} for r, d in sorted(deps.items())]
                        + [{"ref": root, "dependsOn": sorted(libs)}],
    }

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--assets", default="ci/crypto-assets.toml")
    ap.add_argument("--tree", required=True)
    ap.add_argument("--lock", default="Cargo.lock")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--pq-features", default=None, help="features of the -pq build whose tree TREE also holds (named in the scope property)")
    ap.add_argument("--target", action="append", help="targets of TREE (default scope.target); ci/release.sh passes its set")
    a = ap.parse_args()
    assets = tomllib.load(open(a.assets, "rb"))
    tree, ver = read_tree(a.tree)
    if a.check:
        bad = drift(assets, tree, read_lock(a.lock)) + complete(assets, tree)
        print("\n".join(bad), file=sys.stderr)
        sys.exit(1 if bad else 0)
    print(json.dumps(build(assets, tree, ver, a.target, a.pq_features), indent=2, sort_keys=True))
