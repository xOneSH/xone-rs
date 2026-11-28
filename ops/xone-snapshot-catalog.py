#!/usr/bin/env python3
"""xone-snapshot-catalog.py (#650): choose a snapshot from a trusted catalog and fetch it pinned.

  ops/xone-snapshot-catalog.py list  --catalog FILE|URL [--catalog-sha256 HEX] --network apothem
  ops/xone-snapshot-catalog.py fetch --catalog FILE|URL [--catalog-sha256 HEX] --network apothem \\
                                     --id ID --out snap.xsnap

Catalog (JSON, "version": 1): {"entries": [{"id", "network", "chain_id", "genesis_hash", "block",
"block_hash", "format", "url", "sha256", "size", "created"}]}. A catalog given by URL must be
pinned with --catalog-sha256; if it cannot be read or does not match, the tool stops and never
falls back to another source. `list` shows each entry for the network with its block, age, size,
digest, source host and whether it can be selected. Entries of another network or of a snapshot
format other than 1 (spec/bootstrap/snapshot-format.md) cannot be selected. `fetch` downloads to
OUT.part, checks size and the catalog's sha256, renames to OUT and prints the
`xone snapshot verify`/`import` commands: the pin (block hash) still comes from a source you
trust, not from this catalog. Nothing is imported automatically.
"""
import argparse, datetime, hashlib, json, os, sys, urllib.parse, urllib.request

SUPPORTED_FORMATS = {1}
NETWORKS = {"apothem": 51, "xdcmainnet": 50, "net2040": 2040}


def die(msg, code=1):
    print(f"xone-snapshot-catalog: {msg}", file=sys.stderr)
    sys.exit(code)


def load(src, pin):
    try:
        if src.startswith(("http://", "https://")):
            if not pin:
                die("a catalog URL needs --catalog-sha256 (the catalog is trusted only by its digest)", 2)
            raw = urllib.request.urlopen(src, timeout=30).read(4 << 20)
        else:
            raw = open(src, "rb").read()
    except Exception as e:  # no fallback to any other source
        die(f"catalog unavailable ({e}); stopping, no other source is used")
    if pin and hashlib.sha256(raw).hexdigest() != pin.lower():
        die("catalog digest does not match --catalog-sha256; stopping")
    try:
        cat = json.loads(raw)
    except ValueError as e:
        die(f"catalog is not JSON: {e}")
    if cat.get("version") != 1 or not isinstance(cat.get("entries"), list):
        die("unsupported catalog version")
    return cat["entries"]


def why_not(e, net):
    if e.get("network") != net or e.get("chain_id") != NETWORKS[net]:
        return f"network {e.get('network')}/{e.get('chain_id')}"
    if e.get("format") not in SUPPORTED_FORMATS:
        return f"format {e.get('format')} unsupported"
    if not (isinstance(e.get("sha256"), str) and len(e["sha256"]) == 64 and isinstance(e.get("size"), int)):
        return "no digest or size"
    if urllib.parse.urlparse(str(e.get("url", ""))).scheme not in ("https", "http", "file"):
        return "bad url"
    return None


def age(e):
    try:
        t = datetime.datetime.fromisoformat(str(e["created"]).replace("Z", "+00:00"))
        return f"{(datetime.datetime.now(datetime.timezone.utc) - t).days} d old"
    except (KeyError, ValueError):
        return "age unknown"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("cmd", choices=["list", "fetch"])
    ap.add_argument("--catalog", required=True)
    ap.add_argument("--catalog-sha256")
    ap.add_argument("--network", required=True, choices=sorted(NETWORKS))
    ap.add_argument("--id")
    ap.add_argument("--out")
    a = ap.parse_args()
    entries = load(a.catalog, a.catalog_sha256)
    if a.cmd == "list":
        for e in entries:
            bad = why_not(e, a.network)
            host = urllib.parse.urlparse(str(e.get("url", ""))).netloc or "local"
            print(f"{'ok ' if not bad else 'NO '} {e.get('id')}: block {e.get('block')} {age(e)}, "
                  f"{int(e.get('size') or 0) >> 20} MiB, sha256 {str(e.get('sha256'))[:16]}..., from {host}"
                  + (f"  [not selectable: {bad}]" if bad else ""))
        return
    if not a.id or not a.out:
        die("fetch needs --id and --out", 2)
    e = next((x for x in entries if x.get("id") == a.id), None) or die(f"no entry {a.id}")
    bad = why_not(e, a.network)
    if bad:
        die(f"entry {a.id} cannot be selected: {bad}")
    if os.path.exists(a.out):
        die(f"{a.out} exists", 2)
    part, h, n = a.out + ".part", hashlib.sha256(), 0
    try:
        with urllib.request.urlopen(e["url"], timeout=60) as r, open(part, "wb") as f:
            while n <= e["size"]:
                b = r.read(1 << 20)
                if not b:
                    break
                n += len(b); h.update(b); f.write(b)
    except Exception as ex:
        die(f"download failed ({ex}); {part} kept for inspection")
    if n != e["size"] or h.hexdigest() != e["sha256"].lower():
        os.remove(part)
        die(f"downloaded {n} bytes with a different size or digest than the catalog; removed")
    os.rename(part, a.out)
    print(f"fetched {a.out}: block {e['block']}, sha256 {e['sha256']} (matches the catalog)")
    print(f"next: xone snapshot verify --in {a.out} --pins PINS --network {a.network}")
    print(f"      xone snapshot import --datadir NEWDIR --in {a.out} --pins PINS --network {a.network}")
    print(f"PINS: '<number> <block hash>' from a source you trust (catalog says {e['block']} {e.get('block_hash')}; check it)")


if __name__ == "__main__":
    main()
