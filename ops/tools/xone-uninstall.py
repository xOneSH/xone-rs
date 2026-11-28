#!/usr/bin/env python3
"""Uninstall plan for a managed xone install (#635). Keeps data, keys and safety records.

  xone-uninstall.py plan  [--root /]      list what would be removed and what stays
  xone-uninstall.py apply [--root /] --yes   remove only the REMOVE list; stop the units yourself first

Removed: installed software and unit files. Kept, always: datadirs, /etc/xone (env files and keys), /var/lib/xone.
Deleting chain data is a separate operation and is not part of this tool. Other services are never touched.
"""
import glob, os, sys

REMOVE = ["usr/bin/xone", "usr/lib/xone", "usr/share/xone", "opt/xone", "usr/lib/systemd/system/xone@.service",
          "etc/systemd/system/xone@.service"]
KEEP = ["var/lib/xone", "etc/xone", "data/xone"]


def inventory(root="/"):
    j = lambda p: os.path.join(root, p)
    rm = [j(p) for p in REMOVE if os.path.lexists(j(p))]
    rm += sorted(glob.glob(j("etc/systemd/system/xone@*.service.d")))  # drop-ins of the managed unit only
    keep = [j(p) for p in KEEP if os.path.lexists(j(p))]
    return rm, keep


def apply(root="/"):
    import shutil
    rm, _ = inventory(root)
    for p in rm:
        shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
    return rm


def main(argv):
    if not argv or argv[0] not in ("plan", "apply"):
        print(__doc__); return 2
    root = argv[argv.index("--root") + 1] if "--root" in argv else "/"
    if argv[0] == "apply" and "--yes" not in argv:
        print("refused: add --yes after reading the plan"); return 1
    rm, keep = inventory(root)
    if argv[0] == "apply":
        apply(root)
    verb = "removed" if argv[0] == "apply" else "would remove"
    print("\n".join(f"{verb}: {p}" for p in rm) or "nothing to remove")
    print("\n".join(f"kept:   {p}" for p in keep))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
