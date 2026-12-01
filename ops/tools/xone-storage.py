#!/usr/bin/env python3
"""Storage plans that print host commands for you to review (bind-mount ownership, volume extension). Nothing here formats or shrinks anything.

  xone-storage.py chown-plan DIR [--uid 10001] [--rootless USER] [--yes]
      Ownership of the new bind-mount directory DIR for the non-root image. Prints one non-recursive chown.
      --rootless maps the uid through /etc/subuid. Refuses broad system paths and a directory that holds node data.
      Only with --yes does it run that one chown.
  xone-storage.py lvm-plan MOUNT --grow-by GiB
      Read-only: finds the LVM volume under MOUNT, checks free space in its volume group and prints the grow commands
      (lvextend, then the filesystem grow). Ambiguous or non-LVM storage stops the plan.
"""
import json, os, subprocess, sys

BROAD = {"/", "/usr", "/etc", "/var", "/home", "/root", "/mnt", "/opt", "/bin", "/sbin", "/lib", "/boot", "/srv", "/data", "/tmp"}
NODE_FILES = ("safety", "nodekey", "xone", "jwt.hex", "LOCK")


def host_uid(uid, rootless=None, subuid_text=""):
    if not rootless:
        return uid
    for l in subuid_text.splitlines():
        u, start, n = l.split(":")
        if u == rootless:
            if uid >= int(n):
                raise ValueError("uid is outside the subuid range")
            return int(start) + uid - 1  # container uid 0 is the user; uid 1 maps to the range start
    raise ValueError(f"no /etc/subuid entry for {rootless}; rootless mapping is unknown")


def chown_plan(d, uid=10001, rootless=None, subuid_text=""):
    r = os.path.realpath(d)
    if r in BROAD or r.count("/") < 2:
        raise ValueError(f"{r} is a broad system path; use a dedicated directory such as /data/xone/apothem")
    if not os.path.isdir(r):
        raise ValueError(f"{r} is not a directory")
    held = [n for n in NODE_FILES if os.path.exists(os.path.join(r, n))]
    if held:
        raise ValueError(f"{r} holds node data ({', '.join(held)}); it may be in use. Stop the node and adopt it by hand")
    h = host_uid(uid, rootless, subuid_text)
    return r, h, [f"chown {h}:{h} {r}", f"chmod 0700 {r}"]


def mounts_for(lvs_json, source):
    """lvs_json: output of `lvs --reportformat json -o lv_name,vg_name,lv_path,lv_dm_path`."""
    rows = json.loads(lvs_json)["report"][0]["lv"]
    hit = [r for r in rows if source in (r["lv_path"], r["lv_dm_path"])]
    return hit


def lvm_plan(source, fstype, mount, lvs_json, vgs_json, grow_gib):
    hit = mounts_for(lvs_json, source)
    if len(hit) != 1:
        raise ValueError(f"{source}: {len(hit)} logical volumes match; the device is not LVM or is ambiguous. Stopped")
    lv = hit[0]
    vgs = [v for v in json.loads(vgs_json)["report"][0]["vg"] if v["vg_name"] == lv["vg_name"]]
    if len(vgs) != 1:
        raise ValueError("volume group is ambiguous. Stopped")
    free = int(float(vgs[0]["vg_free"].rstrip("Bb")))
    if free < grow_gib * 2**30:
        raise ValueError(f"volume group {lv['vg_name']} has {free // 2**30} GiB free; add a physical volume first (not planned here)")
    fsg = {"ext4": f"resize2fs {source}", "xfs": f"xfs_growfs {mount}"}.get(fstype)
    if not fsg:
        raise ValueError(f"filesystem {fstype} is not supported by this plan")
    return [f"# 1. Stop the node and take a backup first (see ops/upgrade-rollback.md). Keep datadir/xone/safety/ as it is.",
            f"# 2. Grow only; this plan has no shrink and no format step.",
            f"lvextend -L +{grow_gib}G {lv['vg_name']}/{lv['lv_name']}", fsg,
            f"# 3. Check: df -h {mount}; start the node; the chain head and node id must be unchanged."]


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout


def main(argv):
    if len(argv) < 2 or argv[0] not in ("chown-plan", "lvm-plan"):
        print(__doc__); return 2
    o = {a[2:]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--") and a != "--yes"}
    try:
        if argv[0] == "chown-plan":
            sub = open("/etc/subuid").read() if o.get("rootless") else ""
            r, h, cmds = chown_plan(argv[1], int(o.get("uid", 10001)), o.get("rootless"), sub)
            print("\n".join(cmds))
            if "--yes" in argv:
                os.chown(r, h, h); os.chmod(r, 0o700); print("done: only", r, "changed")
            return 0
        src, fs = sh("findmnt", "-no", "SOURCE,FSTYPE", "-T", argv[1]).split()[:2]
        print("\n".join(lvm_plan(src, fs, argv[1], sh("lvs", "--reportformat", "json", "-o", "lv_name,vg_name,lv_path,lv_dm_path"),
                                 sh("vgs", "--reportformat", "json", "--units", "b", "-o", "vg_name,vg_free"), int(o["grow-by"]))))
    except (ValueError, KeyError, OSError) as e:
        print("xone-storage:", e, file=sys.stderr); return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
