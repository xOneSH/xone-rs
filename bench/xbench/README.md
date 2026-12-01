# xbench

`xbench.py` measures execution-client micro-benchmarks: binary size, `version` wall time, cold
start of a dev-chain node to its first `eth_blockNumber` answer, idle RSS 30 s after start, and
loopback RPC p50/p99 of `eth_blockNumber` and of `eth_call` to the identity precompile `0x…04`.
It uses the Python standard library only and runs on Linux (it reads `/proc`). Copied from
the xone.sh site repository (`public/bench/xbench.py`); this copy is the one to change.

```
python3 bench/xbench/xbench.py local --client xone=./xone --client geth=./geth \
  --client reth=./reth --client nethermind=./nethermind --trials 3 --out four.json
python3 -m unittest discover -s bench/xbench/tests
```

The client name picks the start template. A name with a suffix uses the part before the first
`-` (`xone-before=...` runs the `xone` template). Every run records its exact command in
`runs[].cmd`. A client that gives no RPC answer within 60 s gets an `error` and the last 20 log
lines (`log_tail`), never a null median with no reason.

## Start commands

`{dd}` is a fresh temp datadir and `{http}`, `{p2p}`, `{auth}` are free loopback ports.

| client | command |
|---|---|
| xone | `xone --dev --datadir {dd} --http --http.addr 127.0.0.1 --http.port {http} --port {p2p} --authrpc.port {auth} --nodiscover --maxpeers 0 --ipcdisable --rpc.bucket.burst 100000000 --rpc.bucket.rate 100000000` |
| geth | `geth --dev --datadir {dd} --http --http.addr 127.0.0.1 --http.port {http} --port {p2p} --authrpc.port {auth} --nodiscover --maxpeers 0 --ipcdisable` |
| reth | `reth node --dev --datadir {dd} --http --http.addr 127.0.0.1 --http.port {http} --port {p2p} --discovery.port {p2p} --authrpc.port {auth} --disable-discovery --ipcdisable` |
| nethermind | `nethermind -c spaceneth -dd {dd} --JsonRpc.Enabled true --JsonRpc.Host 127.0.0.1 --JsonRpc.Port {http} --JsonRpc.EngineHost 127.0.0.1 --JsonRpc.EnginePort {auth} --Network.P2PPort {p2p} --Network.DiscoveryPort {p2p} --Network.MaxActivePeers 0 --Init.DiscoveryEnabled false --Init.WebSocketsEnabled false` |

Notes:

- xone rate-limits RPC by default, and geth and reth do not, so the xone template lifts the bucket.
- Nethermind has no `--dev` flag. `spaceneth` is its bundled single-node dev preset: a dev wallet,
  no sync and no discovery. It is read from `configs/` and `chainspec/` next to the binary, so run
  the binary from its unpacked release folder. The preset keeps state in memory
  (`Init.DiagnosticMode MemDb`), and its datadir size is not comparable with the other clients.
  The flags were checked against `nethermind --help` of 2.2.2.

## Reproduce with the pinned clients

```
bash bench/xbench/run.sh --xone target/release/xone            # --trials 5 --idle 30 by default
```

`run.sh` downloads geth, reth and nethermind as pinned in `clients.toml` into a temp folder. It
checks the sha256 of each archive and each unpacked binary, runs `xbench.py local`, prints the
medians, writes the raw JSON to the current folder and deletes the binaries.

## Nightly series

`nightly.sh` (with `nightly.py` doing the work) is the scheduled run:

```
XONE_BIN=/usr/local/bin/xone bench/xbench/nightly.sh --dry-run   # fetch and verify, print the plan
XONE_BIN=/usr/local/bin/xone bench/xbench/nightly.sh             # one night
```

- It fetches and verifies every pin. A sha256 mismatch stops the run with exit 3.
- It records a skip (`<date>/skip.json` and an index entry) and runs nothing when the 1-minute load
  average is above `--max-load` (1.0).
- Otherwise it runs `xbench.py local --trials 5 --n 1000 --idle 30` and writes
  `<results>/<date>/local.json` and `binaries.txt`. `<date>` is the UTC date: the 02:00 IST run
  lands on the previous UTC day.
- It updates `<results>/index.json`, a list sorted by date with the medians per client, or the
  skip reason.
- It flags a regression when an xOneRS `blockNumber_p50_ms`, `call_p50_ms` or `idle_rss_mb` is
  more than 20 % above the median of the last 7 measured nights. It then writes
  `<date>/regression.json` and exits 1, so the systemd unit shows as failed.
- One run at a time, enforced with `flock`.

The scheduler is `ops/bench/xbench-nightly.service` and `.timer` (02:00 IST) on one dedicated,
otherwise idle host. `.github/workflows/bench.yml` also has an `xbench-nightly` job (schedule and
`workflow_dispatch` with `nightly: true`) that keeps the results as a run artifact. A hosted runner
is not a quiet host, so that job is a smoke test of the scripts and not the series.

### Publishing (not done here)

Nothing in this folder publishes results or opens issues. Serving the series at
`xone.sh/bench/results/<date>/local.json` still needs:

1. A dedicated benchmark host, approved by the owner. It must not be a validator, producer or RPC
   fleet host. It needs `/opt/xoners/bench` from this repo and `/usr/local/bin/xone` from the
   release under test, and the timer enabled.
2. A publish step after each night that copies `<results>/<date>/` and `index.json` unchanged to
   the xone.sh site repository (`public/bench/results/`), as a PR or a commit to a `bench-data` branch. This
   needs a deploy key or token with write access to that repo only, kept on the bench host, and
   the site's Cloudflare deploy for that path.
3. For the regression rule to open or update a `perf` issue: a token that may write issues on
   this repo, and a `gh issue` call on a non-zero exit of `nightly.sh`. Today the run only writes
   `regression.json`.
4. Seven consecutive nights at load ≤ 1.0 before the series is linked from the site.
