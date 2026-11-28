"""Measure announce/receive time versus the local canonical head flip (#1015, #1224).

Called by measure-head-lag.sh. Does not restate the earlier 0.28–0.58 s figure as a new result.

    XONE_RPC=http://127.0.0.1:8545 ops/bench/measure-head-lag.sh
    Optional: XONE_PEER_RPC for a second client on the same host, XONE_SAMPLES (default 16)

dt_peer_minus_local_s is the first time the peer reported the same or a higher
block, minus the first time the local node reported that block. A negative value
means the peer was already at or past the block when the local head flipped.
"""
from __future__ import annotations

import json
import sys
import time
import urllib.request


def call(url, method, params, timeout=10):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode())
    if data.get("error"):
        raise RuntimeError(data["error"])
    return data.get("result")


def head(url, clock=time.time):
    h = call(url, "eth_getBlockByNumber", ["latest", False])
    return int(h["number"], 16), h["hash"], clock()


def first_peer_at_or_past(peer_times, num):
    """Earliest recorded peer timestamp at a height >= num, if any."""
    times = [t for n, t in peer_times.items() if n >= num]
    return min(times) if times else None


def sample(rpc, peer, n, clock=time.time, sleep=time.sleep, wait_peer=8.0, window=None):
    """Yield sample rows as dicts. clock/sleep are injectable for tests."""
    last = None
    got = 0
    deadline = clock() + (window if window is not None else max(30, n * 15))
    local_times = {}
    peer_times = {}
    wait_until = {}
    while got < n and clock() < deadline:
        now = clock()
        # Poll the peer first so a leading height is already on record
        # when the local flip is evaluated (#1224).
        if peer:
            try:
                pnum, _, pt = head(peer, clock=clock)
                peer_times.setdefault(pnum, pt)
            except Exception as e:
                peer_err = f"error {e}"
            else:
                peer_err = None
        else:
            peer_err = None
        try:
            num, h, t = head(rpc, clock=clock)
        except Exception:
            sleep(0.05)
            continue
        if num not in local_times:
            local_times[num] = (h, t)
            if last is None or num > last:
                wait_until[num] = now + wait_peer
        # emit newly observed local heights that are ready
        for num in sorted(n_ for n_ in local_times if last is None or n_ > last):
            h, t = local_times[num]
            peer_num = ""
            dt = ""
            ready = True
            if peer:
                pt = first_peer_at_or_past(peer_times, num)
                if pt is not None:
                    peer_num = max(n_ for n_ in peer_times if n_ >= num)
                    dt = f"{pt - t:.3f}"
                elif clock() >= wait_until.get(num, 0):
                    peer_num = peer_err or "timeout"
                else:
                    ready = False
            if not ready:
                break
            got += 1
            last = num
            yield {
                "n": got,
                "local_block": num,
                "local_hash": h,
                "t_local": t,
                "peer_block": peer_num,
                "dt_peer_minus_local_s": dt,
            }
            if got >= n:
                return
        sleep(0.05)


def render(rpc, peer, n, rows):
    lines = [
        "# Head-lag sample",
        "",
        f"- rpc: `{rpc}`",
        f"- peer_rpc: `{peer or 'unset'}`",
        f"- samples: {n}",
        f"- started: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
        "",
        "| n | local block | local hash | t_local | peer block | dt_peer_minus_local_s |",
        "| ---: | ---: | --- | ---: | ---: | ---: |",
    ]
    for r in rows:
        lines.append(
            f"| {r['n']} | {r['local_block']} | `{r['local_hash']}` | {r['t_local']:.3f} | {r['peer_block']} | {r['dt_peer_minus_local_s']} |"
        )
    if not rows:
        lines += ["", "_No head flip observed in the wait window. This is not a measurement._"]
    return "\n".join(lines) + "\n"


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 3:
        print("usage: measure_head_lag.py RPC PEER SAMPLES", file=sys.stderr)
        return 2
    rpc, peer, n = argv[0], argv[1], int(argv[2])
    rows = list(sample(rpc, peer, n))
    sys.stdout.write(render(rpc, peer, n, rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
