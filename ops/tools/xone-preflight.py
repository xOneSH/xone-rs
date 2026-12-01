#!/usr/bin/env python3
"""Read-only host preflight for an xone install: OS and reboot, clock sync, container runtime, storage mounts, combined resources.

  ops/tools/xone-preflight.py [os|reboot|runtime|clock|mount PATH|resources PATH|all PATH] [--json] [--expect-mount]

It never installs, restarts, mounts or changes anything. Exit 0: every check ok or warn.
Exit 1: a check failed. A value it cannot read is "unknown", never "ok".
"""
import json, os, re, shutil, subprocess, sys

# The release tarball is built on Ubuntu 22.04 (docs/ops/release.md); older glibc is not supported.
SUPPORTED = {"ubuntu": ("22.04", "24.04"), "debian": ("12",)}
# Measured ranges are not yet published: unknown stays unknown.
COMPONENTS = {"node": None, "monitoring": None}


def parse_os_release(text):
    d = {}
    for line in text.splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            d[k] = v.strip().strip('"')
    return d


def check_os(text):
    d = parse_os_release(text)
    i, v = d.get("ID", "?"), d.get("VERSION_ID", "?")
    if v in SUPPORTED.get(i, ()):
        return "ok", f"{i} {v} is supported"
    return "fail", f"{i} {v} is not supported; supported: " + ", ".join(f"{k} {'/'.join(x)}" for k, x in SUPPORTED.items())


def check_reboot(flag_exists, pkgs_text=""):
    # A reboot-required flag is a pending reboot. Pending package updates are a different state and
    # are not read here (that needs the package manager).
    if not flag_exists:
        return "ok", "no reboot pending (pending package updates are not checked)"
    pk = sorted({p for p in pkgs_text.split() if p})
    return "warn", "reboot required" + (f" by: {', '.join(pk)}" if pk else "") + "; this tool never reboots"


def check_runtime(docker_v, compose_v, socket_ok, in_group, conflicts):
    if not docker_v:
        return "fail", "docker is missing; install the engine from your distribution's docker instructions"
    out = [f"docker {docker_v}"]
    if not compose_v:
        return "fail", out[0] + "; the compose plugin is missing"
    out.append(f"compose {compose_v}")
    st = "ok"
    if conflicts:
        st = "warn"; out.append("conflicting packages: " + ", ".join(conflicts))
    if not socket_ok:
        st = "fail"; out.append("docker socket is not reachable")
    elif not in_group:
        st = "warn"; out.append("user is not in group docker; after `usermod -aG docker $USER` log in again")
    return st, "; ".join(out)


def check_clock(show_text, chrony_text=""):
    kv = dict(l.split("=", 1) for l in show_text.splitlines() if "=" in l)
    sync = kv.get("NTPSynchronized")
    m = re.search(r"System time\s*:\s*([0-9.]+) seconds (fast|slow)", chrony_text)
    off = f"; offset {m.group(1)} s {m.group(2)}" if m else "; offset unknown"
    if sync == "yes":
        return "ok", "clock is synchronized" + off + " (an existing time service is left as is)"
    if sync == "no":
        return "fail", "clock is not synchronized" + off + "; opt-in fix: install chrony (`apt install chrony`)"
    return "unknown", "synchronization state unreadable (timedatectl missing)"


def mount_of(path, mountinfo):
    best = None
    path = os.path.realpath(path)
    for line in mountinfo.splitlines():
        f = line.split()
        if len(f) < 10 or "-" not in f:
            continue
        mp = f[4].replace("\\040", " "); j = f.index("-")
        if path == mp or path.startswith(mp.rstrip("/") + "/"):
            if best is None or len(mp) >= len(best[0]):
                best = (mp, f[j + 1], f[j + 2])
    return best


def check_mount(path, mountinfo, expect_mount=False):
    m = mount_of(path, mountinfo)
    if not m:
        return "unknown", f"{path}: mount not found"
    mp, fs, dev = m
    if mp == "/":
        return ("fail" if expect_mount else "warn"), f"{path} is on the root filesystem ({fs} {dev}); chain data would fill the root disk"
    return "ok", f"{path} is on {dev} ({fs}) mounted at {mp}; add it to /etc/fstab by UUID to survive reboot"


def check_resources(path, free_bytes, mem_kb, monitoring=False):
    gib = free_bytes / 2**30
    names = [n for n in COMPONENTS if n == "node" or monitoring]
    need = {n: "unknown" for n in names}
    return "warn" if any(v == "unknown" for v in need.values()) else "ok", \
        f"free disk {gib:.1f} GiB, memory {mem_kb // 1024} MiB; needs: " + ", ".join(f"{n}={v}" for n, v in need.items()) + \
        " (no measured ranges yet; steady and peak disk not separated)"


def sh(*a):
    try:
        return subprocess.run(a, capture_output=True, text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return ""


def rd(p):
    try:
        return open(p).read()
    except OSError:
        return ""


def main(argv):
    js = "--json" in argv; em = "--expect-mount" in argv
    a = [x for x in argv if not x.startswith("--")] or ["all"]
    cmd, path = a[0], (a[1] if len(a) > 1 else "/var/lib/xone")
    r = {}
    if cmd in ("os", "all"):
        r["os"] = check_os(rd("/etc/os-release"))
    if cmd in ("reboot", "all"):
        r["reboot"] = check_reboot(os.path.exists("/var/run/reboot-required"), rd("/var/run/reboot-required.pkgs"))
    if cmd in ("runtime", "all"):
        dv = sh("docker", "version", "--format", "{{.Server.Version}}") or (sh("docker", "--version").split(" ")[2:3] or [""])[0].strip(",")
        cv = sh("docker", "compose", "version", "--short")
        grp = "docker" in sh("id", "-nG").split() or os.geteuid() == 0
        conf = ["podman-docker (docker command is podman)"] if "podman" in sh("docker", "--version").lower() else []
        r["runtime"] = check_runtime(dv, cv, os.path.exists("/var/run/docker.sock"), grp, conf)
    if cmd in ("clock", "all"):
        r["clock"] = check_clock(sh("timedatectl", "show", "-p", "NTPSynchronized"), sh("chronyc", "tracking"))
    if cmd in ("mount", "all"):
        r["mount"] = check_mount(path, rd("/proc/self/mountinfo"), em)
    if cmd in ("resources", "all"):
        p = path if os.path.exists(path) else "/"
        mem = int(re.search(r"MemTotal:\s+(\d+)", rd("/proc/meminfo")).group(1))
        r["resources"] = check_resources(path, shutil.disk_usage(p).free, mem, monitoring=True)
    if not r:
        print(__doc__); return 2
    if js:
        print(json.dumps({k: {"status": s, "detail": d} for k, (s, d) in r.items()}, indent=1))
    else:
        for k, (s, d) in r.items():
            print(f"{s.upper():7} {k}: {d}")
    return 1 if any(s == "fail" for s, _ in r.values()) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
