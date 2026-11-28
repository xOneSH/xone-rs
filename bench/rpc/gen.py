"""Generate a pinned RPC request set from a fixed block window (issue #2968).

Run as: python3 -I bench/rpc/gen.py URL --from N --to M [--out FILE] [--logs-span 100] [--max-calls 50]
        [--max-traces 10] [--seed-note TEXT]
Reads blocks N..M (inclusive) from URL, a node that has them, and writes one record per line in the
`--rpc.record` shape that bench/replay/replay.py reads: {"method", "params"}. Same node data and same
arguments give byte-identical output: nothing is random and the order is fixed (blocks, receipts,
calls, balances, logs, traces). Request kinds:
  eth_getBlockByNumber (full transactions), eth_getTransactionReceipt, eth_call (a transaction's own
  from, to and input, at its block), eth_getBalance (a transaction sender, at the first block of the
  window), eth_getLogs (consecutive spans of --logs-span blocks), debug_traceTransaction (callTracer;
  the first --max-traces transactions; 0 to leave them out).
Read-only: it calls eth_getBlockByNumber only. The output file is the thing to commit under
bench/rpc/requests/<network>/, with the window and the node's chain id in the README there.
"""
import argparse, hashlib, json, sys, urllib.request


def rpc(url, method, params, timeout=60.0):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise SystemExit(f"{method}: {out['error']}")
    return out["result"]


def build(get_block, first, last, logs_span=100, max_calls=50, max_traces=10):
    """The request list for blocks first..last; get_block(n) returns the block with full transactions."""
    if first < 1 or last < first:
        raise ValueError("need 1 <= from <= to")
    reqs, txs = [], []
    for n in range(first, last + 1):
        b = get_block(n)
        if b is None:
            raise SystemExit(f"block {n}: not found on the node")
        reqs.append(("eth_getBlockByNumber", [hex(n), True]))
        txs += [(n, t) for t in b["transactions"]]
    reqs += [("eth_getTransactionReceipt", [t["hash"]]) for _, t in txs]
    calls = [
        (n, t) for n, t in txs if t.get("to") and t.get("input", "0x") != "0x"
    ][:max_calls]
    for n, t in calls:
        obj = {"from": t["from"], "to": t["to"], "data": t["input"]}
        reqs.append(("eth_call", [obj, hex(n)]))
    for a in sorted({t["from"].lower() for _, t in txs})[:max_calls]:
        reqs.append(("eth_getBalance", [a, hex(first)]))
    lo = first
    while lo <= last:
        hi = min(lo + logs_span - 1, last)
        reqs.append(("eth_getLogs", [{"fromBlock": hex(lo), "toBlock": hex(hi)}]))
        lo = hi + 1
    for _, t in txs[:max_traces]:
        reqs.append(("debug_traceTransaction", [t["hash"], {"tracer": "callTracer"}]))
    return reqs


def main(argv):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("url")
    p.add_argument("--from", dest="first", type=int, required=True)
    p.add_argument("--to", dest="last", type=int, required=True)
    p.add_argument("--out", default="-")
    p.add_argument("--logs-span", type=int, default=100)
    p.add_argument("--max-calls", type=int, default=50)
    p.add_argument("--max-traces", type=int, default=10)
    a = p.parse_args(argv)
    chain = int(rpc(a.url, "eth_chainId", []), 16)
    reqs = build(
        lambda n: rpc(a.url, "eth_getBlockByNumber", [hex(n), True]),
        a.first, a.last, a.logs_span, a.max_calls, a.max_traces,
    )
    text = "".join(json.dumps({"method": m, "params": q}, sort_keys=True) + "\n" for m, q in reqs)
    if a.out == "-":
        sys.stdout.write(text)
    else:
        with open(a.out, "w") as f:
            f.write(text)
    kinds = {}
    for m, _ in reqs:
        kinds[m] = kinds.get(m, 0) + 1
    print(
        json.dumps({"chain_id": chain, "from": a.first, "to": a.last, "requests": len(reqs),
                    "by_method": kinds, "sha256": hashlib.sha256(text.encode()).hexdigest()}),
        file=sys.stderr,
    )


if __name__ == "__main__":
    main(sys.argv[1:])
