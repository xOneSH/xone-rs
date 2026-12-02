#!/usr/bin/env python3
"""Loopback JSON-RPC latency of one `xone --dev` node.

One keep-alive HTTP connection on 127.0.0.1, `--n` sequential calls per method after a warm-up,
the RPC token bucket lifted. Prints one JSON object: p50 and p99 in milliseconds per method.

    bench/rpc/rpc_micro.py target/release/xone --n 2000
"""
import argparse
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

METHODS = {
    "eth_blockNumber": [],
    "eth_chainId": [],
    "eth_call": [{"to": "0x0000000000000000000000000000000000000004", "data": "0x68656c6c6f"}, "latest"],
}


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--n", type=int, default=2000)
    ap.add_argument("--warmup", type=int, default=500)
    a = ap.parse_args()
    dd = tempfile.mkdtemp(prefix="rpc-micro-")
    port = free_port()
    cmd = [a.binary, "--dev", "--datadir", dd, "--http", "--http.addr", "127.0.0.1",
           "--http.port", str(port), "--port", str(free_port()), "--authrpc.port", str(free_port()),
           "--nodiscover", "--maxpeers", "0", "--ipcdisable",
           "--rpc.bucket.burst", "100000000", "--rpc.bucket.rate", "100000000",
           "--rpc.bucket.global.burst", "100000000", "--rpc.bucket.global.rate", "100000000"]
    node = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        c = None
        for _ in range(200):
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.connect()
                break
            except OSError:
                c = None
                time.sleep(0.05)
        if c is None:
            sys.exit("rpc_micro: the node did not open its HTTP port")
        hdr = {"Content-Type": "application/json"}
        out = {}
        for m, params in METHODS.items():
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": params})
            ts = []
            for i in range(a.warmup + a.n):
                t = time.perf_counter()
                c.request("POST", "/", body, hdr)
                r = c.getresponse()
                data = r.read()
                dt = time.perf_counter() - t
                if r.status != 200 or b'"result"' not in data:
                    sys.exit(f"rpc_micro: {m} answered {r.status} {data[:200]!r}")
                if i >= a.warmup:
                    ts.append(dt * 1e3)
            out[m] = {"p50_ms": round(pct(ts, 0.5), 4), "p99_ms": round(pct(ts, 0.99), 4)}
        print(json.dumps(out))
    finally:
        node.terminate()
        try:
            node.wait(10)
        except subprocess.TimeoutExpired:
            node.kill()
        shutil.rmtree(dd, ignore_errors=True)


if __name__ == "__main__":
    main()
