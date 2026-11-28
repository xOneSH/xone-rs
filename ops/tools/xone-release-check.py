#!/usr/bin/env python3
"""Compare the RUNNING node with the installed release (#689, #657 plan).

  xone-release-check.py version UNIT INSTALLED_BIN EXPECTED_VERSION [--rpc URL]
      running exe hash vs installed binary hash vs web3_clientVersion. Output per check: ok, STALE or incomplete.
  xone-release-check.py images [--keep N]
      Plan only: xone-labelled images not used by any container, minus the newest N (default 2). Prints `docker image rm`
      lines for you to run; images of other applications and every volume are never listed.
"""
import hashlib, json, os, subprocess, sys, urllib.request


def compare(running_hash, installed_hash, rpc_version, expected):
    r = []
    if running_hash is None:
        r.append(("incomplete", "running executable unreadable (no pid or no permission)"))
    elif installed_hash is None:
        r.append(("incomplete", "installed binary unreadable"))
    elif running_hash == installed_hash:
        r.append(("ok", "running executable equals the installed binary"))
    else:
        r.append(("STALE", "the process runs an older or replaced binary: restart the unit"))
    if rpc_version is None:
        r.append(("incomplete", "RPC web3_clientVersion unavailable"))
    elif expected in rpc_version:
        r.append(("ok", f"RPC reports {rpc_version}"))
    else:
        r.append(("STALE", f"RPC reports {rpc_version}, expected {expected}"))
    return r


def image_plan(images, in_use, keep=2):
    """images: [{'id','created','labels'}], newest first not assumed."""
    mine = sorted((i for i in images if i["labels"].get("org.opencontainers.image.title") == "xone"), key=lambda i: i["created"], reverse=True)
    kept = {i["id"] for i in mine[:keep]} | set(in_use)
    return [i["id"] for i in mine if i["id"] not in kept]


def sha(p):
    try:
        h = hashlib.sha256(open(p, "rb").read()); return h.hexdigest()
    except OSError:
        return None


def sh(*a):
    try:
        return subprocess.run(a, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return ""


def main(argv):
    if not argv or argv[0] not in ("version", "images"):
        print(__doc__); return 2
    if argv[0] == "version":
        unit, binp, exp = argv[1:4]
        pid = sh("systemctl", "show", "-p", "MainPID", "--value", unit).strip()
        rv = None
        try:
            rpc = argv[argv.index("--rpc") + 1] if "--rpc" in argv else "http://127.0.0.1:8545"
            rq = urllib.request.Request(rpc, b'{"jsonrpc":"2.0","id":1,"method":"web3_clientVersion","params":[]}', {"content-type": "application/json"})
            rv = json.load(urllib.request.urlopen(rq, timeout=5))["result"]
        except Exception:
            pass
        res = compare(sha(f"/proc/{pid}/exe") if pid not in ("", "0") else None, sha(binp), rv, exp)
        for s, m in res:
            print(f"{s:10} {m}")
        return 1 if any(s == "STALE" for s, _ in res) else 0
    keep = int(argv[argv.index("--keep") + 1]) if "--keep" in argv else 2
    imgs = []
    for l in sh("docker", "image", "ls", "--no-trunc", "--filter", "label=org.opencontainers.image.title=xone", "--format", "{{json .}}").splitlines():
        j = json.loads(l)
        lab = sh("docker", "image", "inspect", j["ID"], "--format", "{{json .Config.Labels}} {{.Created}}").rsplit(" ", 1)
        imgs.append({"id": j["ID"], "created": lab[1].strip(), "labels": json.loads(lab[0] or "{}")})
    inuse = sh("docker", "ps", "-a", "--no-trunc", "--format", "{{.ImageID}}").split()
    for i in image_plan(imgs, inuse, keep):
        print("docker image rm", i)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
