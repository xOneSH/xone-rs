#!/usr/bin/env python3
"""Load and swap guard for test runs on a devnet validator host (docs/ops/devnet-host-capacity.md).

  test-guard.py check           exit 0 when the host has room for a test run, else 1 and the reasons
  test-guard.py watch           every --interval s; after --polls bad polls in a row run --stop
                                (default: stop xone-test.slice), so test runs stop before the ELs starve

Over when any of: 1-minute load above --load x CPUs, MemAvailable below --mem-free of MemTotal,
swap in use above --swap of SwapTotal. Exit 2: usage error or unreadable /proc.
"""
import argparse
import os
import shlex
import subprocess
import sys
import time


def meminfo(text):
    out = {}
    for line in text.splitlines():
        k, _, v = line.partition(":")
        if v.split():
            out[k] = int(v.split()[0])
    return out


def reasons(load1, ncpu, mem, lim):
    r = []
    if load1 > lim.load * ncpu:
        r.append(f"load {load1:.1f} above {lim.load:g} x {ncpu} CPUs")
    total, avail = mem.get("MemTotal", 0), mem.get("MemAvailable", 0)
    if total and avail < lim.mem_free * total:
        r.append(f"MemAvailable {avail // 1024} MiB below {lim.mem_free:.0%} of {total // 1024} MiB")
    swap = mem.get("SwapTotal", 0)
    used = swap - mem.get("SwapFree", swap)
    if swap and used > lim.swap * swap:
        r.append(f"swap used {used // 1024} MiB above {lim.swap:.0%} of {swap // 1024} MiB")
    return r


def sample(proc):
    with open(os.path.join(proc, "loadavg")) as f:
        load1 = float(f.read().split()[0])
    with open(os.path.join(proc, "meminfo")) as f:
        mem = meminfo(f.read())
    return load1, mem


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("mode", choices=["check", "watch"])
    p.add_argument("--load", type=float, default=1.5, help="max 1-minute load per CPU (1.5)")
    p.add_argument("--mem-free", type=float, default=0.15, help="min MemAvailable share (0.15)")
    p.add_argument("--swap", type=float, default=0.25, help="max swap-in-use share (0.25)")
    p.add_argument("--cpus", type=int, default=os.cpu_count() or 1)
    p.add_argument("--proc", default="/proc")
    p.add_argument("--interval", type=float, default=15)
    p.add_argument("--polls", type=int, default=2, help="bad polls in a row before --stop (2)")
    p.add_argument("--stop", default="systemctl stop xone-test.slice")
    p.add_argument("--max-polls", type=int, default=0, help="watch: stop after n polls (0: forever)")
    a = p.parse_args(argv)
    try:
        if a.mode == "check":
            load1, mem = sample(a.proc)
            r = reasons(load1, a.cpus, mem, a)
            for x in r:
                print(f"test-guard: over: {x}", file=sys.stderr)
            return 1 if r else 0
        bad = n = 0
        while True:
            load1, mem = sample(a.proc)
            r = reasons(load1, a.cpus, mem, a)
            bad = bad + 1 if r else 0
            if bad >= a.polls:
                print(f"test-guard: stopping test runs ({'; '.join(r)}): {a.stop}", flush=True)
                subprocess.run(shlex.split(a.stop), check=False)
                bad = 0
            n += 1
            if a.max_polls and n >= a.max_polls:
                return 0
            time.sleep(a.interval)
    except (OSError, ValueError, IndexError) as e:
        print(f"test-guard: cannot read {a.proc}: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
