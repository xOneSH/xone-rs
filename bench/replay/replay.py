"""Open-loop replay of a `--rpc.record` file (issue #197).
Run as: python3 -I replay.py RECORD.jsonl URL RATE_PER_S [--limit N]
Each line of RECORD is {"t", "transport", "method", "params"}. Request i is sent at start + i / RATE
whether or not earlier ones were answered (open loop: a slow server does not slow the offered load, so
queueing shows in the latency). Latency is measured from the scheduled send time, not from the actual
send, so a client that falls behind is counted, not hidden. Prints JSON: per method n, errors and
nearest-rank p50, p95, p99 and max in ms, plus the offered rate and the elapsed time.
State-changing methods (eth_sendRawTransaction, eth_sendRawTransactionSync, eth_sendTransaction) are
skipped and counted: a replay never submits a transaction.
"""
import json, math, sys, threading, time, urllib.request

SKIPPED = {"eth_sendRawTransaction", "eth_sendRawTransactionSync", "eth_sendTransaction"}


def pct(v, permille):
    return v[max(0, -(-permille * len(v) // 1000) - 1)]


def load(path, limit=None):
    out, skipped = [], 0
    with open(path) as f:
        for n, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
                m, p = r["method"], r.get("params")
            except (ValueError, KeyError, TypeError):
                raise SystemExit(f"{path}:{n}: not a record line")
            if m in SKIPPED:
                skipped += 1
            else:
                out.append((m, [] if p is None else p))
            if limit is not None and len(out) >= limit:
                break
    return out, skipped


def call(url, i, method, params, timeout):
    body = json.dumps({"jsonrpc": "2.0", "id": i, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return "error" not in json.loads(r.read())
    except Exception:
        return False


def replay(reqs, url, rate, timeout=30.0, clock=time.monotonic, sleep=time.sleep):
    if not (math.isfinite(rate) and rate > 0):
        raise ValueError("rate must be a positive number")
    lat, lock, threads = {}, threading.Lock(), []
    start = clock()

    def one(i, m, p, due):
        ok = call(url, i, m, p, timeout)
        ms = (clock() - due) * 1000.0
        with lock:
            e = lat.setdefault(m, [[], 0])
            e[0].append(ms)
            e[1] += 0 if ok else 1

    for i, (m, p) in enumerate(reqs):
        due = start + i / rate
        wait = due - clock()
        if wait > 0:
            sleep(wait)
        t = threading.Thread(target=one, args=(i, m, p, due))
        t.start()
        threads.append(t)
    for t in threads:
        t.join()
    res = {}
    for m, (v, errs) in sorted(lat.items()):
        v.sort()
        res[m] = {"n": len(v), "errors": errs, "p50": pct(v, 500), "p95": pct(v, 950), "p99": pct(v, 990), "max": v[-1]}
    return {"offered_per_s": rate, "elapsed_s": clock() - start, "sent": len(reqs), "methods": res}


if __name__ == "__main__":
    a = sys.argv[1:]
    if len(a) < 3:
        sys.exit(__doc__)
    limit = int(a[a.index("--limit") + 1]) if "--limit" in a else None
    reqs, skipped = load(a[0], limit)
    out = replay(reqs, a[1], float(a[2]))
    out["skipped_state_changing"] = skipped
    print(json.dumps(out, allow_nan=False))
