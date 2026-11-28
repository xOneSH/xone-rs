# RPC comparison on a pinned request set (#2968)

Compares two JSON-RPC endpoints, for example xOneRS and geth-XDC, on the same request set at the same
chain height. Read-only. Run both nodes on one host, synced to the same block, with RPC on localhost,
and never against a validator or producer. State-changing methods are skipped by the replay.

1. Make the request set from a fixed block window of a node that has those blocks:

   ```sh
   python3 -I bench/rpc/gen.py http://127.0.0.1:8545 --from 100000 --to 100199 \
     --out bench/rpc/requests/<network>/requests.jsonl
   ```

   The same node data and arguments give the same file (nothing random; the order is fixed). The file
   holds `eth_getBlockByNumber` (full), `eth_getTransactionReceipt`, `eth_call` (a transaction's own
   input, at its block), `eth_getBalance` at the first block of the window, `eth_getLogs` over
   consecutive spans, and `debug_traceTransaction` (callTracer). stderr prints the counts and the
   file's sha256; record the window, the chain id and the sha256 next to the file.

2. Compare:

   ```sh
   python3 -I bench/rpc/compare.py http://127.0.0.1:8545 http://127.0.0.1:8546 \
     bench/rpc/requests/<network>/requests.jsonl --rate 50,100,200,400 --duration 30 \
     --out run.json --md run.md
   ```

   - Results first: each distinct request goes to both nodes; hex strings compare without case, and
     nothing else is normalised. A difference is listed per method and the exit status is 1.
   - Then timing at each `--rate` (open loop, latency from the scheduled send time): n, errors, p50,
     p95, p99 per method for A and B, and the A/B p95 ratio (`--md` writes the table for
     `bench/report/`).
   - `sustainable_per_s` is the highest listed rate with no errors and p99 within `--slo-ms`
     (default 1000) for each method and node.

3. Regression rule: `--baseline previous.json` (an earlier `--out`) fails with status 3 when A's p95 of
   a method at the same rate is more than `--threshold` (default 0.20) above the baseline.

Exit status: 0 ok, 1 results differ, 3 regression. Check: `python3 -I bench/rpc/test_compare.py`.

No number from this tool is a result until it is run on one host with both clients at the same height,
and recorded with the versions and the host.
