#!/usr/bin/env python3
"""Provision a follower over SSH (#648): a verified inventory, then an upload, a checksum check and an unpack.

  xone-remote.py inventory [USER@]HOST [--dry-run]
  xone-remote.py provision [USER@]HOST --tarball xone-V-linux-x86_64.tar.gz --version V [--dry-run]

`provision` runs four steps and records each finished one in $XONE_HOME/remote/HOST.json (default /etc/xone/managed),
so an interrupted run resumes after the last finished step: 1 inventory, 2 upload the tarball over ssh stdin,
3 `sha256sum -c` on the host against the local digest, 4 unpack into /opt/xone.V. It never enables or starts a unit, never
touches an env file or key, and sends no secret: remote command lines hold only the version and fixed paths.

Stops when HOST has no entry in known_hosts or its key changed (ssh runs with StrictHostKeyChecking=yes, so a first-time
or changed key is never accepted here; add it yourself after checking the fingerprint). Then it runs
ops/tools/xone-preflight.py on the host by sending the script on stdin: no secret and no value is placed in a remote
command line. Nothing is installed or changed on the host.
"""
import hashlib, json, os, re, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def known(host, known_hosts=os.path.expanduser("~/.ssh/known_hosts")):
    h = host.split("@")[-1]
    return subprocess.run(["ssh-keygen", "-F", h, "-f", known_hosts], capture_output=True).returncode == 0


def remote_cmd(host):
    return ["ssh", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", host, "python3", "-I", "-", "all"]


def steps(host, tarball, version):
    """[(name, argv, stdin_path or None)]. `version` is checked: it is the only caller value in a remote command."""
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z._-]{0,31}", version):
        raise ValueError("version has characters outside [0-9A-Za-z._-]")
    d = hashlib.sha256(open(tarball, "rb").read()).hexdigest()
    t = f"/tmp/xone-{version}.tar.gz"
    base = ["ssh", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes", host]
    return [
        ("inventory", remote_cmd(host), os.path.join(HERE, "xone-preflight.py")),
        ("upload", base + [f"cat > {t}"], tarball),
        ("verify", base + [f"echo '{d}  {t}' | sha256sum -c -"], None),
        ("unpack", base + [f"install -d /opt/xone.{version} && tar -xzf {t} -C /opt/xone.{version} --strip-components=1"], None),
    ]


def run_steps(host, st, journal_path, runner=None):
    """Runs the steps not yet in the journal, in order; stops at the first failure and keeps the journal."""
    runner = runner or (lambda argv, stdin: subprocess.call(argv, stdin=open(stdin, "rb") if stdin else None))
    try:
        done = json.load(open(journal_path))["done"]
    except (OSError, ValueError, KeyError):
        done = []
    for name, argv, stdin in st:
        if name in done:
            continue
        if runner(argv, stdin) != 0:
            return name
        done.append(name)
        os.makedirs(os.path.dirname(journal_path), exist_ok=True)
        json.dump({"host": host, "done": done}, open(journal_path, "w"))
    return None


def main(argv):
    if len(argv) >= 2 and argv[0] == "provision":
        o = {a[2:]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--") and a != "--dry-run"}
        try:
            st = steps(argv[1], o["tarball"], o["version"])
        except (KeyError, ValueError, OSError) as e:
            print("xone-remote: provision needs --tarball and --version:", e, file=sys.stderr); return 2
        if "--dry-run" in argv:
            for n, a, i in st:
                print(n + ":", " ".join(a), f"< {i}" if i else "")
            return 0
        if not known(argv[1]):
            print(f"xone-remote: {argv[1]} is not in known_hosts. Stopped", file=sys.stderr); return 1
        j = os.path.join(os.environ.get("XONE_HOME", "/etc/xone/managed"), "remote", argv[1].split("@")[-1] + ".json")
        bad = run_steps(argv[1], st, j)
        print("failed at step " + bad + "; fix it and run again to resume" if bad else "provisioned: unpacked, not enabled and not started")
        return 1 if bad else 0
    if len(argv) < 2 or argv[0] != "inventory":
        print(__doc__); return 2
    host = argv[1]
    if "--dry-run" in argv:
        print(" ".join(remote_cmd(host)), "< ops/tools/xone-preflight.py"); return 0
    if not known(host):
        print(f"xone-remote: {host} is not in known_hosts. Verify its fingerprint, then `ssh-keyscan` or connect once by hand. Stopped", file=sys.stderr)
        return 1
    return subprocess.call(remote_cmd(host), stdin=open(os.path.join(HERE, "xone-preflight.py")))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
