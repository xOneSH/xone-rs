#!/usr/bin/env python3
"""Install the container runtime on a supported host, only when asked (#632).

  xone-runtime-install.py                 plan: what is installed, what would run, why
  xone-runtime-install.py --yes           run the planned commands (needs root)

Plan only by default. A healthy install (docker and the compose plugin both answer) is left unchanged. A conflicting
package (podman-docker, a docker.io and docker-ce mix) stops the plan: remove the one you do not want yourself. Only
Ubuntu 22.04 and 24.04 get commands; other systems get a refusal naming the manual route. Joining the docker group is
never done here: the plan prints the command and says the new group applies after the next login.
"""
import os, subprocess, sys

APT = ["apt-get install -y docker.io docker-compose-v2"]


def plan(os_id, version, docker, compose, installed_pkgs):
    """Returns (status, lines, commands). status: ok | install | refuse."""
    if docker and compose:
        return "ok", ["docker and the compose plugin answer; nothing to do"], []
    pk = set(installed_pkgs)
    clash = sorted(pk & {"podman-docker"}) + (["docker.io + docker-ce"] if {"docker.io", "docker-ce"} <= pk else [])
    if clash:
        return "refuse", ["conflicting packages: " + ", ".join(clash) + ". Remove the one you do not want, then run again"], []
    if os_id != "ubuntu" or version not in ("22.04", "24.04"):
        return "refuse", [f"{os_id} {version}: no automatic route. Follow the engine vendor's install page for your system"], []
    cmds = ["apt-get update"] + APT
    return "install", ["missing: " + ", ".join(n for n, ok in (("docker", docker), ("compose plugin", compose)) if not ok),
                       "after install: `usermod -aG docker $USER`, then log in again; the group applies only to new sessions"], cmds


def sh(*a):
    try:
        return subprocess.run(a, capture_output=True, text=True, timeout=20).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def main(argv):
    osr = {}
    try:
        for l in open("/etc/os-release"):
            if "=" in l:
                k, v = l.rstrip().split("=", 1); osr[k] = v.strip('"')
    except OSError:
        pass
    pk = [p for p in ("podman-docker", "docker.io", "docker-ce") if sh("dpkg-query", "-W", "-f=${Status}", p).endswith("installed")]
    st, lines, cmds = plan(osr.get("ID", "?"), osr.get("VERSION_ID", "?"), bool(sh("docker", "--version")), bool(sh("docker", "compose", "version")), pk)
    print(st.upper()); print("\n".join(lines)); print("\n".join("  would run: " + c for c in cmds))
    if "--yes" in argv and st == "install":
        if os.geteuid() != 0:
            print("run as root for --yes", file=sys.stderr); return 1
        for c in cmds:
            if subprocess.call(c.split()) != 0:
                print("failed:", c, file=sys.stderr); return 1
    return 1 if st == "refuse" else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
