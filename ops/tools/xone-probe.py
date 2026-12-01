#!/usr/bin/env python3
"""Opt-in bounded probes before a long bootstrap (storage and network). Both are explicit: nothing runs on its own.

  xone-probe.py storage DIR [--mb 64] [--seconds 10]     scratch-file write test on the volume that holds DIR
  xone-probe.py network URL [--max-bytes 8000000] [--timeout 10]   one GET to an endpoint you name

The storage probe creates ONE new file DIR/.xone-probe-<pid>.tmp, never opens an existing file, and removes it on
exit, Ctrl-C or error. Caps: 1024 MiB, 120 s. No qualification data is published yet, so results are measurements
only, without a verdict. Sync time also depends on the peers you reach, not only on disk and network.
"""
import os, socket, sys, time, urllib.error, urllib.request

MAX_MB, MAX_S = 1024, 120


def device_of(path):
    best = ("?", "")
    p = os.path.realpath(path)
    for l in open("/proc/self/mounts"):
        f = l.split()
        if p == f[1] or p.startswith(f[1].rstrip("/") + "/"):
            if len(f[1]) >= len(best[1]):
                best = (f[0], f[1])
    return best[0]


def storage(d, mb=64, seconds=10.0):
    mb, seconds = min(int(mb), MAX_MB), min(float(seconds), MAX_S)
    if not os.path.isdir(d):
        raise ValueError(f"{d} is not a directory")
    st = os.statvfs(d)
    if st.f_bavail * st.f_frsize < 2 * mb * 2**20:
        raise ValueError("free space is below twice the probe size; not started")
    path = os.path.join(d, f".xone-probe-{os.getpid()}.tmp")
    block = os.urandom(2**20)
    lat = []
    try:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        t0 = time.monotonic(); n = 0
        while n < mb and time.monotonic() - t0 < seconds:
            os.write(fd, block); n += 1
        os.fsync(fd)
        el = time.monotonic() - t0
        small = os.urandom(4096)
        t1 = time.monotonic()
        while len(lat) < 200 and time.monotonic() - t1 < min(seconds, 5):
            s = time.monotonic(); os.write(fd, small); os.fsync(fd); lat.append(time.monotonic() - s)
        os.close(fd)
    finally:
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass
    lat.sort()
    return {"device": device_of(d), "workload": f"sequential 1 MiB writes + fsync, then 4 KiB write+fsync",
            "limits": f"max {mb} MiB, {seconds:g} s", "written_mib": n, "seq_write_mib_s": round(n / el, 1) if el else None,
            "fsync_ms_p50": round(lat[len(lat) // 2] * 1000, 2) if lat else None,
            "fsync_ms_p99": round(lat[int(len(lat) * .99) - 1 if len(lat) > 1 else 0] * 1000, 2) if lat else None,
            "verdict": "none: no qualification data published"}


def network(url, max_bytes=8_000_000, timeout=10.0):
    t0 = time.monotonic()
    try:
        r = urllib.request.urlopen(url, timeout=timeout)
    except (urllib.error.URLError, socket.timeout, OSError) as e:
        return {"url": url, "state": "unreachable", "error": str(getattr(e, "reason", e))}
    ttfb = time.monotonic() - t0; n = 0
    try:
        while n < max_bytes and time.monotonic() - t0 < timeout:
            c = r.read(min(65536, max_bytes - n))
            if not c:
                break
            n += len(c)
    except (socket.timeout, OSError):
        pass
    el = max(time.monotonic() - t0 - ttfb, 1e-6)
    return {"url": url, "state": "reachable", "first_byte_ms": round(ttfb * 1000, 1), "bytes": n,
            "mbit_s": round(n * 8 / el / 1e6, 2), "limits": f"max {max_bytes} bytes, {timeout:g} s",
            "note": "this measures one endpoint; sync time also depends on peer availability"}


def main(argv):
    if len(argv) < 2 or argv[0] not in ("storage", "network"):
        print(__doc__); return 2
    o = {a[2:]: argv[i + 1] for i, a in enumerate(argv) if a.startswith("--")}
    try:
        r = storage(argv[1], o.get("mb", 64), o.get("seconds", 10)) if argv[0] == "storage" else \
            network(argv[1], int(o.get("max-bytes", 8_000_000)), float(o.get("timeout", 10)))
    except ValueError as e:
        print("xone-probe:", e, file=sys.stderr); return 1
    import json
    print(json.dumps(r, indent=1))
    return 0 if r.get("state") != "unreachable" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
