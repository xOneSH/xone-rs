"""Fetches the XDC mainnet fixtures of this directory from public JSON-RPC endpoints. Read-only,
one request (a batch of at most 10 calls) a second per endpoint. Every value is asked of every
endpoint given and must be identical on all of them, or the script stops and writes nothing.
Run with `python3 -I`.

    fetch_mainnet.py headers FIRST LAST OUT RPC,RPC[,...]   eth_getBlockByNumber(n, false)
    fetch_mainnet.py pool GAP OUT RPC,RPC[,...]             the 0x88 slots `gap_snapshot::build` reads at GAP

`headers` writes one object a line, the format of `fetch.py`; OUT ending in `.gz` is gzipped.
`pool` writes `{"block", "address", "slots": {slot: value}}`: the length of the `candidates` array
(slot 8), each entry of it, and the `cap` word of each non-zero candidate (geth `GetCandidates`,
`GetCandidateCap`). The public endpoints do not serve `eth_getProof`, so these are
`eth_getStorageAt` values, cross-checked, not proven against the state root.

Needs pycryptodome (Keccak-256). Never edit an output by hand: run this again.
"""
import gzip
import json
import sys
import time
import urllib.request

from Crypto.Hash import keccak

ADDR = "0x0000000000000000000000000000000000000088"
CANDIDATES, VALIDATORS_STATE = 8, 1
DROP = ("transactions", "uncles", "withdrawals", "size", "totalDifficulty")


def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json", "user-agent": "fixture-fetch"})
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.loads(r.read())
        except Exception as e:  # a busy gateway: wait and ask again
            if attempt == 5:
                raise
            time.sleep(2 ** attempt)


def batch(urls, calls):
    """The results of `calls` (method, params), asked of every URL; they must agree."""
    seen = None
    for url in urls:
        body = [{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)]
        got = sorted(post(url, body), key=lambda r: r["id"])
        if len(got) != len(calls) or any(r.get("result") is None for r in got):
            sys.exit("%s: %s" % (url, [r for r in got if r.get("result") is None][:1] or "short batch"))
        res = [r["result"] for r in got]
        for r in res:
            if isinstance(r, dict):
                for k in DROP:
                    r.pop(k, None)
        if seen is not None and res != seen:
            sys.exit("%s disagrees with %s on %s" % (url, urls[0], calls[0]))
        seen = res
        time.sleep(1.0)
    return seen


def headers(first, last, out, urls):
    rows, n = [], first
    while n <= last:
        nums = range(n, min(n + 10, last + 1))
        rows += batch(urls, [("eth_getBlockByNumber", [hex(b), False]) for b in nums])
        n += 10
    text = "".join(json.dumps(b, sort_keys=True, separators=(",", ":")) + "\n" for b in rows)
    if out.endswith(".gz"):
        with gzip.GzipFile(out, "wb", mtime=0) as f:
            f.write(text.encode())
    else:
        open(out, "w").write(text)


def k256(b):
    return int.from_bytes(keccak.new(digest_bits=256, data=b).digest(), "big")


def word(n):
    return n.to_bytes(32, "big")


def slot_hex(n):
    return "0x%064x" % n


def pool(gap, out, urls):
    at = hex(gap)
    read = lambda slots: [int(v, 16) for v in batch(urls, [("eth_getStorageAt", [ADDR, slot_hex(s), at]) for s in slots])]
    found = {}
    (n,) = read([CANDIDATES])
    found[CANDIDATES] = n
    base = k256(word(CANDIDATES))
    entries = [base + i for i in range(n)]
    for i in range(0, n, 10):
        for s, v in zip(entries[i:i + 10], read(entries[i:i + 10])):
            found[s] = v
    caps = [k256(word(found[s]) + word(VALIDATORS_STATE)) + 1 for s in entries if found[s] != 0]
    for i in range(0, len(caps), 10):
        for s, v in zip(caps[i:i + 10], read(caps[i:i + 10])):
            found[s] = v
    json.dump({"block": gap, "address": ADDR,
               "slots": {slot_hex(s): "0x%x" % v for s, v in sorted(found.items())}},
              open(out, "w"), indent=0, sort_keys=True)


if __name__ == "__main__":
    kind, a = sys.argv[1], sys.argv[2:]
    if kind == "headers":
        headers(int(a[0]), int(a[1]), a[2], a[3].split(","))
    elif kind == "pool":
        pool(int(a[0]), a[1], a[2].split(","))
    else:
        sys.exit(__doc__)
