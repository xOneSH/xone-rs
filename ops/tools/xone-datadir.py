#!/usr/bin/env python3
"""Offline datadir operations for a stopped FOLLOWER (resync keeping the identity, backup and restore rehearsal). Custody files are never touched.

  xone-datadir.py resync-plan DIR [--yes]      list chain data and custody files; --yes moves chain data to DIR/.quarantine-<time>
  xone-datadir.py backup DIR OUT.tar.gz        chain data only, with MANIFEST.json (digests) written last, and OUT.sha256
  xone-datadir.py rehearse OUT.tar.gz NEWDIR   restore into a NEW empty directory and verify every digest; never touches a live datadir

Chain data: xone/, state/, xone-chain.json, mdbx files. Custody (never moved, never archived): nodekey, keystore/, safety/,
miner.password, jwt.hex, *.toml. Anything else is kept in place and listed. A datadir with a safety record
(an active or past signer) is refused: signer data moves only by an owner decision (ADR-010).
Nothing here starts a node or a validator.
"""
import hashlib, io, json, os, sys, tarfile, time

CHAIN = ("xone", "state", "xone-chain.json")
CUSTODY = ("nodekey", "keystore", "safety", "miner.password", "jwt.hex")


def classify(d):
    chain, custody, other = [], [], []
    for n in sorted(os.listdir(d)):
        if n.startswith(".quarantine-"):
            continue
        (chain if n in CHAIN or n.endswith((".mdbx", ".mdbx-lock")) else custody if n in CUSTODY or n.endswith(".toml") else other).append(n)
    return chain, custody, other


def check_follower(d):
    if not os.path.isdir(d):
        raise ValueError(f"{d} is not a directory")
    s = os.path.join(d, "safety")
    if os.path.exists(s) and os.listdir(s):
        raise ValueError(f"{d}/safety exists: a signer datadir is refused; ask the owner")


def resync(d, yes=False):
    check_follower(d)
    chain, custody, other = classify(d)
    q = os.path.join(d, f".quarantine-{int(time.time())}")
    if yes:
        os.mkdir(q)
        for n in chain:  # rename only: the data stays recoverable from the quarantine directory
            os.rename(os.path.join(d, n), os.path.join(q, n))
    return chain, custody, other, q


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def backup(d, out):
    check_follower(d)
    chain, _, _ = classify(d)
    man = {"version": 1, "time": int(time.time()), "files": {}}
    tmp = out + ".part"
    with tarfile.open(tmp, "w:gz") as tf:
        for n in chain:
            for root, _, fs in os.walk(os.path.join(d, n)) if os.path.isdir(os.path.join(d, n)) else [(d, [], [n])]:
                for f in fs:
                    p = os.path.join(root, f); rel = os.path.relpath(p, d)
                    man["files"][rel] = sha(p)
                    tf.add(p, rel)
        m = json.dumps(man, sort_keys=True).encode()
        ti = tarfile.TarInfo("MANIFEST.json"); ti.size = len(m); tf.addfile(ti, io.BytesIO(m))  # last member
    os.replace(tmp, out)
    open(out + ".sha256", "w").write(sha(out) + "\n")
    return man


def rehearse(arc, new):
    if os.path.exists(new) and os.listdir(new):
        raise ValueError(f"{new} is not empty")
    side = arc + ".sha256"
    if os.path.exists(side) and open(side).read().split()[0] != sha(arc):
        raise ValueError("archive digest differs from its .sha256; nothing restored")
    try:
        with tarfile.open(arc) as tf:
            names = tf.getnames()
            if not names or names[-1] != "MANIFEST.json":
                raise ValueError("MANIFEST.json is not the last member: truncated or foreign archive")
            os.makedirs(new, exist_ok=True)
            tf.extractall(new, filter="data")
    except (tarfile.TarError, EOFError, OSError) as e:
        raise ValueError(f"archive unreadable ({e}); nothing restored")
    man = json.load(open(os.path.join(new, "MANIFEST.json")))
    bad = [r for r, h in man["files"].items() if not os.path.exists(os.path.join(new, r)) or sha(os.path.join(new, r)) != h]
    if bad:
        raise ValueError("digest mismatch: " + ", ".join(bad[:5]))
    head = os.path.join(new, "xone/head.json")
    return {"files": len(man["files"]), "head": json.load(open(head)) if os.path.exists(head) else "head.json absent"}


def main(argv):
    if len(argv) < 2 or argv[0] not in ("resync-plan", "backup", "rehearse"):
        print(__doc__); return 2
    try:
        if argv[0] == "resync-plan":
            chain, custody, other, q = resync(argv[1], "--yes" in argv)
            print("chain data:", *chain); print("custody (kept):", *custody); print("other (kept):", *other)
            print(f"moved to {q}" if "--yes" in argv else "plan only; add --yes to move chain data aside. Start the follower yourself afterwards.")
        elif argv[0] == "backup":
            print(len(backup(argv[1], argv[2])["files"]), "files archived; custody files excluded")
        else:
            print(rehearse(argv[1], argv[2]))
    except (ValueError, FileNotFoundError) as e:
        print("xone-datadir:", e, file=sys.stderr); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
