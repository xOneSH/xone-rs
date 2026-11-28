#!/usr/bin/env python3
"""Nightly xbench run (#3027): pinned competitors, a quiet-host guard, dated JSON and an index.

  nightly.py run       --xone PATH [--results DIR] [--cache DIR] [--max-load 1.0] [--dry-run]
  nightly.py reproduce [--xone PATH] [--trials 5] [--idle 30]    (bench/xbench/run.sh)

`run` downloads and verifies every binary of clients.toml (archive and binary sha256). When the
1-minute load average is above --max-load it records a skip and runs nothing. Otherwise it runs
`xbench.py local --trials 5 --n 1000 --idle 30` and writes <results>/<YYYY-MM-DD>/local.json,
binaries.txt and, when xOneRS regressed, regression.json. It also updates <results>/index.json.
A regression is a p50 or idle RSS of xOneRS more than 20 % worse than the median of the last 7
measured nights. This script never publishes anything and never opens an issue: it writes files.
Standard library only (Python 3.11+ for tomllib).
"""
import argparse
import datetime
import hashlib
import json
import os
import shutil
import statistics
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
XBENCH = os.path.join(HERE, "xbench.py")
CLIENTS = os.path.join(HERE, "clients.toml")
# xOneRS metrics checked for a regression; all are "lower is better"
WATCH = ("blockNumber_p50_ms", "call_p50_ms", "idle_rss_mb")
REGRESSION_PCT = 20.0
WINDOW = 7


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load_clients(path=CLIENTS):
    with open(path, "rb") as f:
        return tomllib.load(f)


class PinError(Exception):
    pass


def fetch(name, pin, cache):
    """The verified binary of `pin` under `cache`, downloading and unpacking when missing."""
    d = os.path.join(cache, f"{name}-{pin['version']}")
    binary = os.path.join(d, pin["binary"])
    if os.path.isfile(binary) and sha256(binary) == pin["binary_sha256"]:
        return binary
    os.makedirs(d, exist_ok=True)
    archive = os.path.join(d, os.path.basename(pin["url"]))
    if not (os.path.isfile(archive) and sha256(archive) == pin["archive_sha256"]):
        with urllib.request.urlopen(pin["url"], timeout=300) as r, open(archive + ".part", "wb") as f:
            shutil.copyfileobj(r, f)
        os.replace(archive + ".part", archive)
    got = sha256(archive)
    if got != pin["archive_sha256"]:
        raise PinError(f"{name}: archive sha256 {got} != pinned {pin['archive_sha256']}")
    if archive.endswith(".zip"):
        with zipfile.ZipFile(archive) as z:
            z.extractall(d)
    else:
        with tarfile.open(archive) as t:
            t.extractall(d, filter="data")
    if not os.path.isfile(binary):
        raise PinError(f"{name}: {pin['binary']} not in the archive")
    got = sha256(binary)
    if got != pin["binary_sha256"]:
        raise PinError(f"{name}: binary sha256 {got} != pinned {pin['binary_sha256']}")
    os.chmod(binary, 0o755)
    return binary


def load_skip(loadavg1, max_load):
    """The skip reason when the host is too busy for a run, else None."""
    if loadavg1 > max_load:
        return f"1-minute load average {loadavg1:.2f} is above {max_load:.2f}"
    return None


def summary(local):
    """index.json entry body of one xbench result: median per client."""
    out = {}
    for r in local.get("results", []):
        out[r["client"]] = r.get("median") or {"error": r.get("error", "no median")}
    return out


def update_index(index_path, entry):
    """Insert or replace the entry of entry['date']; keeps the list sorted by date."""
    try:
        with open(index_path) as f:
            idx = json.load(f)
    except (OSError, ValueError):
        idx = []
    idx = [e for e in idx if e.get("date") != entry["date"]] + [entry]
    idx.sort(key=lambda e: e["date"])
    tmp = index_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(idx, f, indent=2)
        f.write("\n")
    os.replace(tmp, index_path)
    return idx


def regressions(idx, date, client="xone", pct=REGRESSION_PCT, window=WINDOW):
    """Metrics of `client` on `date` more than `pct` % worse than the median of the `window`
    measured nights before it. Skipped nights and nights without the metric do not count."""
    prior = [e for e in idx if e["date"] < date and not e.get("skip")
             and isinstance(e.get("clients", {}).get(client), dict)][-window:]
    today = next((e for e in idx if e["date"] == date), None)
    if not prior or today is None or today.get("skip"):
        return []
    now = today["clients"].get(client) or {}
    out = []
    for m in WATCH:
        base = [e["clients"][client][m] for e in prior if m in e["clients"][client]]
        if m not in now or not base:
            continue
        med = statistics.median(base)
        if med <= 0:
            continue
        # rounded first, so exactly 20 % is not a regression through float error
        change = round((now[m] - med) / med * 100, 6)
        if change > pct:
            out.append({"metric": m, "value": now[m], "median_7": med,
                        "change_pct": round(change, 1)})
    return out


def run_xbench(clients, out, trials, idle, n):
    cmd = [sys.executable, XBENCH, "local"]
    for name, path in clients:
        cmd += ["--client", f"{name}={path}"]
    cmd += ["--trials", str(trials), "--idle", str(idle), "--n", str(n), "--out", out]
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL)
    with open(out) as f:
        return json.load(f)


def binaries_txt(clients, pins):
    lines = ["# binaries measured (sha256, bytes, source)"]
    for name, path in clients:
        src = pins[name]["url"] if name in pins else "build under test"
        lines.append(f"{sha256(path)} {os.path.getsize(path)} {name}: {src}")
    return "\n".join(lines) + "\n"


def cmd_run(a):
    pins = load_clients(a.clients)
    xone = a.xone or os.environ.get("XONE_BIN")
    if not xone or not os.path.isfile(xone):
        sys.exit("nightly: give the xOneRS binary under test with --xone or XONE_BIN")
    date = a.date or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    clients = [("xone", os.path.abspath(xone))]
    for name, pin in pins.items():
        clients.append((name, fetch(name, pin, a.cache)))
        print(f"nightly: {name} {pin['version']} sha256 ok", file=sys.stderr)
    load1 = os.getloadavg()[0] if a.load is None else a.load
    skip = load_skip(load1, a.max_load)
    plan = {"date": date, "load1": round(load1, 2), "skip": skip,
            "clients": {n: p for n, p in clients},
            "xbench": f"local --trials {a.trials} --n {a.n} --idle {a.idle}"}
    if a.dry_run:
        print(json.dumps(plan, indent=2))
        return 0
    day = os.path.join(a.results, date)
    os.makedirs(day, exist_ok=True)
    index = os.path.join(a.results, "index.json")
    if skip:
        with open(os.path.join(day, "skip.json"), "w") as f:
            json.dump({"date": date, "skip": skip, "loadavg": os.getloadavg()}, f, indent=2)
        update_index(index, {"date": date, "skip": skip, "load1": round(load1, 2)})
        print(f"nightly: skipped: {skip}", file=sys.stderr)
        return 0
    local = run_xbench(clients, os.path.join(day, "local.json"), a.trials, a.idle, a.n)
    with open(os.path.join(day, "binaries.txt"), "w") as f:
        f.write(binaries_txt(clients, pins))
    idx = update_index(index, {"date": date, "load1": round(load1, 2),
                               "loadavg_start": local["host"]["loadavg"], "clients": summary(local)})
    reg = regressions(idx, date)
    if reg:
        with open(os.path.join(day, "regression.json"), "w") as f:
            json.dump({"date": date, "client": "xone", "regressions": reg}, f, indent=2)
        print(f"nightly: xOneRS regression: {json.dumps(reg)}", file=sys.stderr)
        return 1
    return 0


def cmd_reproduce(a):
    pins = load_clients(a.clients)
    work = tempfile.mkdtemp(prefix="xbench-run-")
    try:
        clients = []
        if a.xone:
            clients.append(("xone", os.path.abspath(a.xone)))
        for name, pin in pins.items():
            clients.append((name, fetch(name, pin, work)))
        out = a.out or os.path.abspath(
            datetime.datetime.now(datetime.timezone.utc).strftime("xbench-%Y%m%dT%H%M%SZ.json"))
        local = run_xbench(clients, out, a.trials, a.idle, a.n)
        print(f"load {' '.join(local['host']['loadavg'])}, {local['host']['cores']} cores")
        for name, m in summary(local).items():
            print(f"{name:11} {json.dumps(m)}")
        print(f"raw JSON: {out}")
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("run", "reproduce"):
        p = sub.add_parser(name)
        p.add_argument("--xone")
        p.add_argument("--clients", default=CLIENTS)
        p.add_argument("--trials", type=int, default=5)
        p.add_argument("--idle", type=int, default=30)
        p.add_argument("--n", type=int, default=1000)
    r = sub.choices["run"]
    r.add_argument("--results", default=os.environ.get("XBENCH_RESULTS", "/var/lib/xbench/results"))
    r.add_argument("--cache", default=os.environ.get("XBENCH_CACHE", "/var/cache/xbench"))
    r.add_argument("--max-load", type=float, default=1.0)
    r.add_argument("--load", type=float, help=argparse.SUPPRESS)  # tests
    r.add_argument("--date")
    r.add_argument("--dry-run", action="store_true")
    sub.choices["reproduce"].add_argument("--out")
    a = ap.parse_args(argv)
    try:
        return cmd_run(a) if a.cmd == "run" else cmd_reproduce(a)
    except PinError as e:
        print(f"nightly: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
