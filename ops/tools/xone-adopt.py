#!/usr/bin/env python3
"""Adopt an existing manual install into the instance registry (#694). It records; it does not initialise or start anything.

  xone-adopt.py DATADIR --name NAME [--network apothem] [--service xone@NAME] [--yes]

Plan by default. Refused when: the datadir is missing or has no xone-chain.json (nothing to adopt), another registered
instance already owns the datadir or service, or a running process has the datadir on its command line.
With --yes it adds one registry entry through xone-instance.py. Chain data, node key and keystore are not touched.
"""
import importlib.util, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))


def inst():
    s = importlib.util.spec_from_file_location("xi", os.path.join(HERE, "xone-instance.py"))
    m = importlib.util.module_from_spec(s); s.loader.exec_module(m); return m


def running_users(datadir, proc="/proc"):
    d = os.path.realpath(datadir); hits = []
    for p in os.listdir(proc):
        if p.isdigit():
            try:
                cmd = open(f"{proc}/{p}/cmdline", "rb").read().split(b"\0")
            except OSError:
                continue
            if any(a.decode(errors="ignore").rstrip("/") == d or a.decode(errors="ignore") == f"--datadir={d}" for a in cmd) and int(p) != os.getpid():
                hits.append(int(p))
    return hits


def plan(datadir, name, network, service, xi, proc="/proc"):
    d = os.path.realpath(datadir)
    if not os.path.isdir(d) or not os.path.exists(os.path.join(d, "xone-chain.json")):
        raise ValueError(f"{d} has no xone-chain.json; this is not an xone datadir")
    for n, e in xi.load()["instances"].items():
        if os.path.realpath(e["datadir"]) == d or e.get("service") == service:
            raise ValueError(f"owned by instance {n}")
    if running_users(d, proc):
        raise ValueError(f"a running process uses {d}; stop it or adopt its service unit instead. No second process is started")
    return {"name": name, "network": network, "datadir": d, "service": service}


def main(argv):
    if not argv or "--name" not in argv:
        print(__doc__); return 2
    o = {a[2:]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--") and a != "--yes"}
    xi = inst()
    try:
        p = plan(argv[0], o["name"], o.get("network", "apothem"), o.get("service", f"xone@{o['name']}"), xi)
        print("would record:", p)
        if "--yes" in argv:
            xi.add(p["name"], network=p["network"], datadir=p["datadir"], service=p["service"]); print("recorded; data untouched")
        return 0
    except ValueError as e:
        print("xone-adopt:", e, file=sys.stderr); return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
