#!/usr/bin/env python3
"""Only the leanXMSS crate and its hash may come from leanVM.

leanVM moved to a 192-bit field and a new proof system on its main branch. No xOneRS code reads that field: a node
takes the byte-hashing leanXMSS signer (`lean_xmss`) and its Keccak-256 (`keccak256`) from leanVM, nothing else. This
check keeps it so:

1. In every Cargo.lock of the tree, a package taken from a leanVM git source is `lean_xmss` or `keccak256`. A prover,
   a field, an aggregation or a VM package fails here, with the file and the package.
2. Among the workspace crates, only `crates/xone-pq-profile` names a leanVM git dependency in its manifest.

A change of the allowed set is a decision of the owner: edit ALLOWED_PACKAGES and ALLOWED_MANIFESTS in this file and say why.
Usage: ci/check-leanvm-deps.py [root]
"""
import pathlib
import re
import sys
import tomllib

ALLOWED_PACKAGES = {"lean_xmss", "keccak256"}
ALLOWED_MANIFESTS = {"crates/xone-pq-profile/Cargo.toml"}
SOURCE = re.compile(r"^git\+https://github\.com/(leanEthereum|AnilChinchawaleXDC)/leanVM[?#]", re.I)
MANIFEST_DEP = re.compile(r"git\s*=\s*\"https://github\.com/(leanEthereum|AnilChinchawaleXDC)/leanVM\"", re.I)
SKIP = {"target", ".git", "node_modules"}


def walk(root: pathlib.Path, name: str):
    for p in sorted(root.rglob(name)):
        if not (SKIP & set(p.relative_to(root).parts)):
            yield p


def check(root: pathlib.Path) -> list[str]:
    bad = []
    for lock in walk(root, "Cargo.lock"):
        rel = lock.relative_to(root)
        for pkg in tomllib.loads(lock.read_text()).get("package", []):
            if SOURCE.match(pkg.get("source", "")) and pkg["name"] not in ALLOWED_PACKAGES:
                bad.append(f"{rel}: package {pkg['name']} {pkg.get('version', '')} comes from leanVM; only {sorted(ALLOWED_PACKAGES)} may")
    for manifest in walk(root, "Cargo.toml"):
        rel = manifest.relative_to(root).as_posix()
        if rel.startswith(("labs/", "fuzz/")):
            continue  # lab tools have their own workspaces and lockfiles; check 1 covers what they take
        if MANIFEST_DEP.search(manifest.read_text()) and rel not in ALLOWED_MANIFESTS:
            bad.append(f"{rel}: names a leanVM git dependency; only {sorted(ALLOWED_MANIFESTS)} may")
    return bad


if __name__ == "__main__":
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[1])
    bad = check(root)
    for b in bad:
        print(b)
    print("leanVM dependencies: ok" if not bad else f"leanVM dependencies: {len(bad)} outside the allowed set")
    sys.exit(1 if bad else 0)
