# Measure a running node

One command records the numbers that the bounded state prefetch issue (prefetch) and the resource budgets issue (resource budgets) need, before and after a window on a node that is running on the host the owner assigned. It only reads.

```
ops/bench/measure-node.sh <datadir> <rpc-url> <minutes> [--pid PID] [--log FILE] [--out DIR] [--samples N] [--with-host]
```

| Argument | Meaning |
| --- | --- |
| `datadir` | The node's datadir (its size is recorded before and after). |
| `rpc-url` | The node's HTTP RPC, for example `http://127.0.0.1:8545`. Only read calls are sent. |
| `minutes` | Length of the window between the two snapshots. `0` takes the two snapshots at once. |
| `--pid` or `XONE_PID` | The exact pid of the node, for I/O and memory. Without it the process rows say "skipped". |
| `--log` or `XONE_LOG` | The node's log file. Start the node with `--debug.logslowblock 0` so each imported block writes a `Slow block` line. Without it the import rows say "skipped". |
| `--out` | Output directory (default `./measure-out`). |
| `--samples` | Calls per method and phase (default 50). |
| `--with-host` | Also record the host name. Without it the files hold no host name, no datadir path and no RPC address, so they can be posted as they are. |

## What it records

- **RPC latency**: for each of `eth_blockNumber`, `eth_chainId`, `eth_getBlockByNumber` (latest, without and with transactions), `eth_getBlockReceipts` (latest), `eth_getBalance` and `eth_gasPrice`: n, p50, p95, p99, max and errors in milliseconds, in the "before" snapshot and in the "after" snapshot. Nearest-rank percentiles of successful calls only; each failed call is counted with its error reason and is left out of the percentiles.
- **Block import time**: from the `Slow block` lines written during the window only (lines already in the log at the start are skipped): count, transactions, gas, and p50, p95, p99 and max of `total_ms`, `execution_ms`, `commit_ms` and `verify_ms`.
- **I/O**: `rchar`, `wchar`, `read_bytes` and `write_bytes` of `/proc/<pid>/io` before and after, the difference and the rate per second.
- **Memory**: `VmRSS`, `RssAnon`, `RssFile` and the peak `VmHWM` of `/proc/<pid>/status`, before and after. Report them as three numbers, not as one: file-backed pages are page cache, not heap.
- Host (machine, CPUs, kernel; the name only with `--with-host`), the client version from `web3_clientVersion`, the head before and after, the datadir size.

Output: `<out>/measure-<unix time>.json` (schema `xone-measure-v1`) and `<out>/measure-<unix time>.md`.

## How to use it for the bounded state prefetch issue (prefetch)

1. Run a disk-state node (`--state.disk` per docs/ops/disk-state.md) on a datadir at a known height, with `--debug.logslowblock 0`, and let it import blocks.
2. Run the script for 30 minutes with the node as it is: this is the "before" result.
3. Stop the node by its exact pid, start the build with prefetch on the same datadir height and the same peers, run the script again for the same window: the "after" result.
4. Run once on a workload that gives prefetch nothing to do (an empty-block stretch) and report it too, as the issue asks.
5. Put the two JSON files and the two markdown summaries in the issue.

## How to use it for the resource budgets issue (resource budgets)

Run it for 24 hours (`1440` minutes) on each node type and network, from a fresh start, and take the RSS rows and the datadir growth from the JSON. The nightly soak and the `--profile low` target still need the owner's host and baseline.

## Check

`python3 -I -m unittest discover -s ci/tests -p test_ops_measure.py` runs the script against a stub RPC server, a fake `/proc` tree and a fixture log. `shellcheck ops/bench/measure-node.sh` is clean. No number is claimed by this tool.
