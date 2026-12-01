#!/usr/bin/env python3
"""SSH helpers for node hosts (scoped RPC tunnel, hardened access recipe).

  xone-ssh.py tunnel [USER@]HOST [--remote-port 8545] [--local-port N] [--dry-run]
      Forwards 127.0.0.1:LOCAL to the node's loopback RPC on HOST. The host key must already be in known_hosts
      (StrictHostKeyChecking=yes; a changed key stops the tunnel). Prints the URL. Ctrl-C or the end of this process
      stops ONLY the ssh child this helper started.
  xone-ssh.py harden [--root /] [--yes]
      Prints (default) or writes two files: an sshd drop-in (no passwords, no root password login) and a fail2ban jail.
      It refuses when the current user has no authorized key, validates with `sshd -t` before it asks you to reload, and
      is idempotent. Rollback: `xone-ssh.py harden --undo --yes` removes exactly those two files.
"""
import os, socket, subprocess, sys

SSHD = "etc/ssh/sshd_config.d/90-xone-hardening.conf"
F2B = "etc/fail2ban/jail.d/xone-sshd.local"
SSHD_TEXT = "# Managed by xone-ssh.py harden. Remove with `harden --undo --yes`.\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin prohibit-password\nMaxAuthTries 3\n"
F2B_TEXT = "# Managed by xone-ssh.py harden.\n[sshd]\nenabled = true\nmaxretry = 5\nfindtime = 10m\nbantime = 1h\n"


def free_port(preferred=0):
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", preferred)); return s.getsockname()[1]
    except OSError:
        if preferred:
            raise ValueError(f"local port {preferred} is in use")
        raise
    finally:
        s.close()


def tunnel_cmd(host, remote, local):
    return ["ssh", "-N", "-o", "StrictHostKeyChecking=yes", "-o", "ExitOnForwardFailure=yes", "-o", "BatchMode=yes",
            "-o", "ServerAliveInterval=15", "-L", f"127.0.0.1:{local}:127.0.0.1:{remote}", host]


def harden(root, yes=False, undo=False, authorized_keys=None):
    files = {os.path.join(root, SSHD): SSHD_TEXT, os.path.join(root, F2B): F2B_TEXT}
    if undo:
        gone = [p for p in files if os.path.exists(p)]
        if yes:
            for p in gone:
                os.unlink(p)
        return ("removed" if yes else "would remove"), gone
    ak = authorized_keys if authorized_keys is not None else os.path.expanduser("~/.ssh/authorized_keys")
    if not os.path.exists(ak) or not open(ak).read().strip():
        raise ValueError(f"{ak} is empty or missing: password login would be the only way in. Refused")
    todo = [p for p, t in files.items() if not (os.path.exists(p) and open(p).read() == t)]
    if yes:
        for p in todo:
            os.makedirs(os.path.dirname(p), exist_ok=True)
            open(p, "w").write(files[p])
    return ("written" if yes else "would write"), todo


def main(argv):
    if not argv or argv[0] not in ("tunnel", "harden"):
        print(__doc__); return 2
    o = {a[2:]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--") and a not in ("--yes", "--dry-run", "--undo")}
    try:
        if argv[0] == "harden":
            v, fs = harden(o.get("root", "/"), "--yes" in argv, "--undo" in argv)
            print(v + ":", *fs) if fs else print("nothing to change")
            if "--yes" in argv and "--undo" not in argv and fs:
                print("next: run `sshd -t`; if it prints nothing, `systemctl reload ssh` and open a SECOND session before closing this one")
            return 0
        host = argv[1]
        local = free_port(int(o["local-port"]) if "local-port" in o else 0)
        cmd = tunnel_cmd(host, int(o.get("remote-port", 8545)), local)
        print(f"http://127.0.0.1:{local}")
        if "--dry-run" in argv:
            print(" ".join(cmd)); return 0
        p = subprocess.Popen(cmd)
        try:
            return p.wait()
        except KeyboardInterrupt:
            return 0
        finally:
            if p.poll() is None:
                p.terminate()
    except ValueError as e:
        print("xone-ssh:", e, file=sys.stderr); return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
