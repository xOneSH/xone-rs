# Monitoring: Prometheus and Grafana

The node serves Prometheus text on `--metrics --metrics.addr A --metrics.port P` (default port
6060): `/metrics`, `/livez`, `/readyz`. The metric families are listed in
[spec/ops/metrics.md](../../spec/ops/metrics.md) and produced by
`crates/xone-node/src/observe/metrics.rs`.

## Shipped files

| File | Content |
|---|---|
| `ops/grafana/xone-overview.json` | Grafana dashboard "xOne overview" (uid `xone-overview`): head and head age, peers, import rate, syncing, required-block refusals, txpool, RPC in flight per ADR-007 class, queue depth and overflows, consensus round and QC round, round timeouts, missed eligible turns, storage, watchdog lag, dropped log lines. Variables: data source and instance. |
| `ops/grafana/dashboards/xone-sync.json` | "xOne sync and snap" (uid `xone-sync`): import stage time per second and lag (the batched sync commits issue split), committed blocks and gas, import latency, and the `xone_snap_*` series of the snap-sync metrics issue (phase, rows stored per second, pivot, pivot moves, snap peers, seconds since progress). |
| `ops/grafana/dashboards/xone-database.json` | "xOne database" (uid `xone-database`): commit time, rate and slowest commit, readers and the oldest reader, table size and rows, storage bytes, process disk I/O. |
| `ops/grafana/dashboards/xone-p2p.json` | "xOne p2p" (uid `xone-p2p`): peers, bytes and messages per protocol, handshakes by outcome, disconnects by reason and side, full queues, snap peers. |
| `ops/grafana/dashboards/xone-rpc.json` | "xOne RPC and Engine" (uid `xone-rpc`): requests, errors and p50/p95 latency per method, in flight, unknown methods, Engine `newPayload`/`forkchoiceUpdated` by status, `getBlobs` hit and miss, transaction pool. |
| `ops/grafana/dashboards/xone-state-growth.json` | "xOne state growth and resources" (uid `xone-state-growth`): table size, growth per day and rows, cache hit ratio, cgroup memory against its limit, disk I/O, watchdog lag, queue depth. |
| `ops/prometheus/alerts.yml` | Alert rules: head older than 30 s, fewer than 3 peers, missed eligible turns, queue overflow, snap sync stalled (phase set, nothing stored for 15 min), round timeouts, datadir filesystem under 15 % free or its capacity unknown (node_exporter, in the local stack), `/metrics` down. |
| `ops/prometheus/prometheus.yml` | Scrape config for the local stack (job `xone`). |
| `ops/grafana/docker-compose.yml` | Local Prometheus and Grafana with the data source and the dashboard provisioned. |

## Verify the path after install

`ops/check-monitoring.py [--node HOST:PORT] [--prometheus URL] [--job xone]` checks three things and exits 0 only if
all pass: the node serves `/metrics` with `xone_head_block_number`; Prometheus has an active target of the job on the
node's port and it is `up` (a job that scrapes another port is named, with the ports it scrapes); and
`xone_head_block_number` has a sample for that instance, so the dashboard is not empty. Per-stage gauges `xone_sync_stage_checkpoint` and `xone_sync_stage_lag` (label `stage`, one of `headers`, `bodies`, `senders`, `execution`, `finish`) are also exported; a scrape is read-only and does not advance the pipeline. It sends GET requests only
and changes nothing on the node or in Prometheus. Failing fixtures: `ci/test-check-monitoring.sh`.

## Local stack

1. Start the node with `--metrics --metrics.addr 0.0.0.0`.
2. Set the target in `ops/prometheus/prometheus.yml` if the node does not listen on
   `host.docker.internal:6060`.
3. Write a unique Grafana admin password to a file only you can read (it is git-ignored):
   `install -m 600 /dev/null ops/grafana/grafana_admin_password && openssl rand -base64 24 > ops/grafana/grafana_admin_password`.
   There is no default password: without this file `docker compose up` stops with
   "secret file not found".
4. `docker compose -f ops/grafana/docker-compose.yml up -d`
5. Open Grafana on http://127.0.0.1:3000 as `admin` with that password; the dashboard is
   "xOne overview". Prometheus alerts are on http://127.0.0.1:9090/alerts.

Both ports bind to 127.0.0.1 only. For remote access, keep them on loopback and use an SSH
tunnel (`ssh -L 3000:127.0.0.1:3000 host`) or an authenticated TLS reverse proxy; do not change
the bindings to `0.0.0.0`. Grafana's password is read from the file only on first start and is
then kept in the `grafana-data` volume, so `docker compose pull && docker compose up -d`
keeps the password and any user changes; change it later in the Grafana UI or with
`docker compose exec grafana grafana cli admin reset-admin-password <new>`. `docker compose
down -v` deletes the volumes and so resets it.

Several instances: `ops/prometheus/xone-targets.sh set <name> <host:port> [network]` writes
one file per instance under `ops/prometheus/targets/`, scraped with `node` and `network` labels
without a restart; `remove <name>` stops its scrape and `list` shows them. Targets are host:port
only, so credentials never reach a target or a label.

Monitoring data lives in the `prometheus-data` and `grafana-data` volumes, so
`docker compose down` / `up` and image upgrades keep dashboards and recent metrics; only
`docker compose down -v` deletes them, and removing the node or its package never touches them.
Prometheus keeps at most `PROMETHEUS_RETENTION_TIME` (default `15d`) and
`PROMETHEUS_RETENTION_SIZE` (default `5GB`) of samples, whichever limit is reached first.

To import into an existing Grafana, upload `ops/grafana/xone-overview.json` (and the files in `ops/grafana/dashboards/`) and choose the
Prometheus data source; load `ops/prometheus/alerts.yml` as a rule file in Prometheus and route
it through your Alertmanager.

## Disk alert

`XoneDiskAlmostFull` fires when the filesystem that holds the datadir has less than 15 % free
(`node_filesystem_avail_bytes / node_filesystem_size_bytes`), so space used by other software on
the same disk counts. It needs node_exporter: the local stack runs it (`node-exporter`, a
read-only view of the host root under `/host`), and the `node` job in
`ops/prometheus/prometheus.yml` labels the datadir filesystem `datadir="true"` with one
mountpoint regex (default `/host`, `/host/var/lib/xone` or `/host/data`); set it to your
datadir's mount. When no such series exists (node_exporter down, regex matches nothing),
`XoneDiskCapacityUnknown` fires instead of the disk looking healthy.
`cd ops/prometheus && promtool test rules alerts_test.yml` checks both rules with an xone target
and a node_exporter target on different instances.

## Check

`cargo test -p xone-node --test monitoring` fails when a dashboard or the alert rules name a
metric the node does not export, so a renamed family cannot leave a silent empty panel.

`ops/check-monitoring.py` also reads every dashboard file and fails when a panel queries a metric
the node's `/metrics` does not export.

## Verify the whole metrics path

After `docker compose up` of the monitoring stack, run
`ops/prometheus/xone-verify-metrics.sh --node http://127.0.0.1:6060 --prometheus http://127.0.0.1:9090 [--grafana http://127.0.0.1:3000]`.
It checks, read-only: the node serves `xone_*` metrics; Prometheus has an `xone` target and it
is `up` (a target on another port than the node's is named); Prometheus holds a
`xone_head_block_number` sample less than 2 minutes old, so an empty dashboard cannot pass;
optionally Grafana's health. Exit 0 only when every step passes.

## Alert delivery

Prometheus evaluates `ops/prometheus/alerts.yml`; delivery is opt-in through Alertmanager
(`docker compose -f ops/grafana/docker-compose.yml --profile alerts up -d`, loopback port 9093).
No receiver is enabled by default. To enable the webhook receiver: write its URL into
`ops/alertmanager/webhook_url` (`install -m 600`, gitignored), set `route.receiver: webhook` in
`ops/alertmanager/alertmanager.yml`, restart the profile, then run
`ops/alertmanager/xone-test-alert.sh`. It sends one synthetic `XoneTestAlert` and reports
`ok` when the receiver accepted it, or `FAIL` when it refused (wrong URL or credentials) or
nothing was routed; the URL is never printed.

## Turning monitoring on and off

`ops/xone-monitoring.sh plan` shows the ports (loopback 9090 and 3000), the disk budget
(Prometheus retention size/time, Grafana, images) and the current state without changing
anything. `enable` and `disable` show the same plan and ask first (`--yes` to skip; no answer or
Ctrl-C cancels with nothing changed). They start and stop only the `ops/grafana` compose project,
never the node. `disable` keeps the `prometheus-data` and `grafana-data` volumes, so a later
`enable` continues with the old history; `disable --purge --yes` deletes them. `enable` refuses
until `ops/grafana/grafana_admin_password` exists. State: `ops/grafana/.monitoring-state`
(`version=1`, git-ignored).

## Health webhooks without a monitoring stack

`ops/xone-health-watch.sh --webhook-file /etc/xone/health.url --instance apothem` polls
`/readyz` (default every 15 s) and posts one JSON event (`unhealthy`, `recovered`) per state
change once `--debounce` (default 3) probes agree. Delivery: at most 4 tries with 2/4/8 s
backoff, then the event is dropped and logged; only the latest event is pending, so a dead
endpoint cannot grow memory. It is a separate process that only reads `/readyz`, so it never
touches block import. The URL is read from a file and never printed; SIGTERM stops polling and
any pending retry.

## External devnet EL liveness

Run [the devnet liveness watcher](../../ops/devnet/liveness-watch.py) as a separate long-running
process from the EL and its validator services. Give it access to the validator unit's systemd
journal and to a private copy of the EL's Engine JWT secret. Keep the Engine and Beacon REST
listeners private. Choose a peer on the same devnet with an independent EL build and host.

```sh
python3 ops/devnet/liveness-watch.py --instance pq1-test-el \
  --rpc http://127.0.0.1:8545 --peer-rpc http://PEER_HOST:8545 \
  --beacon http://127.0.0.1:5052 --engine http://127.0.0.1:8551 \
  --jwt-file /etc/xone/engine.jwt --validator-unit lighthouse-vc.service \
  --webhook-file /etc/xone/health.url
```

Each minute the watcher checks the local head's age (120 seconds by default), compares its
execution height with the independent peer and the verified execution payload at the beacon
head (four blocks by default), issues an authenticated read-only `engine_exchangeCapabilities`
call, and checks the previous two minutes of validator logs for `No synced beacon nodes`.
An unavailable probe or an optimistic beacon head counts as a failure. Four consecutive failing
samples trigger an alert. For an unresponsive EL, this leaves time for probe timeouts and delivery
within the five-minute target. If the EL still answers RPC while its head has stopped advancing,
the head-age check waits for the age threshold before counting failures. At the default threshold
that signal alone can take about six minutes to alert. The watcher logs the alert and POSTs JSON with `instance`, `event` and `failures` to the webhook URL read from
the file. It retries failed delivery at the next poll and sends recovery when all active
signals clear.

For a pause drill, start the watcher with a healthy disposable devnet EL and a test webhook.
Record the time, send `kill -STOP "$TEST_EL_PID"`, and verify that the receiver gets an
`unhealthy` event with the `head` and `engine` failures within five minutes. Send
`kill -CONT "$TEST_EL_PID"` even if the drill fails, then confirm a `recovered` event after
the test EL catches up. Under the watcher's account, confirm journal access with
`journalctl -u lighthouse-vc.service -n 5`. Then run
`journalctl -u lighthouse-vc.service --since=-2min --grep 'No synced beacon nodes' -n 1`
to verify that the local journalctl supports PCRE2 filtering. It exits 1 if there are no
matches. Check stderr for permission or unsupported-option errors.

## Built-in node page

`--ui` (experimental) serves one read-only page with head, sync, peer count, gas price, last block gas, tx pool counts and the peer list. It is off by default and listens on `127.0.0.1:8756` (`--ui.addr`, `--ui.port`). It needs `--http`: the page and the JSON endpoints call the node's own HTTP RPC (the page also has a `/rpc` proxy) that forwards only a fixed list of read methods. A write method (for example `eth_sendRawTransaction` or `admin_addPeer`) and a batch call get a 403. A non-loopback `--ui.addr` is refused unless `--ui.allow-remote` is set; the page has no login, and with `--ui.allow-remote` any host that reaches it can read node status, the peer list (peer addresses and node ids) and the log tail. For a remote host, use an SSH tunnel. Every request must carry a `Host` header that is a loopback name or address (`localhost`, `127.0.0.0/8`, `[::1]`); with `--ui.allow-remote` an IP address or a name listed in `--ui.vhosts` is also accepted. Any other `Host`, and a `/rpc` or `/ui/api/` request whose `Origin` is not the page's own host, gets a 403, so a web page on another DNS name cannot read the node page. With `--ui` the node also keeps the last 2000 log lines in memory (none without `--ui`). Before a line is stored it is cut to 4 KiB and known secret shapes are masked on a best-effort basis: the `--ethstats` value and its secret, tokens, JWT and password file contents and paths as written, keystore paths, `password=`/`token=`/`secret=` values and URL user info. Other secret shapes can still appear, so treat the log tail as sensitive. The same read methods are served as GET-only JSON at `/ui/api/peers`, `/ui/api/txpool`, `/ui/api/blocks` and `/ui/api/logs`, and as a `text/event-stream` at `/ui/api/events` (a `status` event every 3 s, one `log` event per new line). The page uses the event stream and falls back to polling every 3 s. Other methods on `/ui/api/` get a 405; there is no CORS header.

## Local overview page

`ops/xone-dashboard.py --rpc http://127.0.0.1:8545 --datadir /data/xone/NAME` serves a read-only
page on http://127.0.0.1:8080/ with the datadir and free disk, client version, chain id, head
block and its age, sync state, peers and the next action. `/api/status` returns the same as JSON.
It listens on loopback by default, sends only read-only RPC methods, has no write endpoint and
holds no secret; it runs as a separate unprivileged process.

## RPC method metrics

`/metrics` carries, per RPC method the node serves (a fixed set, so the label count is bounded):
`xone_rpc_requests_total{method,outcome}` with outcome `ok`, `error` or `limited` (`-32005`, shed
or over a limit), and the histogram `xone_rpc_request_duration_seconds{method}` of the handler's
run time (buckets 1, 5, 10, 25, 50, 100 and 250 ms, 1, 5 and 30 s). Calls of methods the node does not serve add to
`xone_rpc_unknown_method_total` only. Request bodies, parameters and callers are never labels.
The Engine API listener (authrpc) records into the same families, so `engine_newPayloadV1` to `V6`,
`engine_forkchoiceUpdated*` and the other `engine_*` methods each have their own
`xone_rpc_request_duration_seconds{method}` series: the newPayload latency is
`histogram_quantile(0.5, rate(xone_rpc_request_duration_seconds_bucket{method=~"engine_newPayloadV.*"}[5m]))`.

## Block import metrics

`xone_block_import_seconds` is the wall time of one block import (execution, state root, commit,
history). Buckets: 5, 10, 20, 50, 100, 250 and 500 ms, 1, 2, 4, 8 and 16 s, then `+Inf`; a typical block
falls in the first three. Every imported block is recorded, whichever path imported it: a block
from `engine_newPayload`, a p2p `NewBlock`, a locally sealed block, and each block of a staged
(catch-up or follower) run. On a staged run the next block executes while the previous one
commits; a block's time there is its own execution plus its own commit plus its history, so the
overlap is not counted twice, and the pruning done once per run is not in any block's time.
`xone_gas_imported_total` counts the gas of imported blocks, so
`rate(xone_gas_imported_total[5m])` is gas per second. `xone_witness_record_seconds`
(`--witness.precompute`) keeps the buckets from 50 ms up.

| Series | Type | Meaning |
|---|---|---|
| `xone_block_gas_used` | gauge | Gas used by the last imported block (0 before the first). |
| `xone_block_import_last_seconds` | gauge | Import time of the last imported block, as recorded in `xone_block_import_seconds`. |
| `xone_block_import_gas_total` | counter | Gas of the blocks counted in `xone_block_import_seconds` (the same value as `xone_gas_imported_total`). `rate(xone_block_import_gas_total[5m]) / rate(xone_block_import_seconds_sum[5m])` is gas per second of import time. |
| `xone_block_state_reads` | histogram | Reads of one imported block by `kind`, from a cache or the database. |
| `xone_block_cache_hit_ratio` | histogram | Share of the reads of one imported block served from a cache, by `cache`. |
| `xone_bal_size_bytes` | histogram | RLP size of the EIP-7928 block access list kept with each imported block (a block without one is not counted). Buckets: 1, 4, 16, 64, 256 KiB, 1, 4 and 16 MiB, then `+Inf`. |
| `xone_bal_accounts_total` | counter | Accounts listed in those block access lists. Divide by `xone_bal_size_bytes_count` for accounts per block. |
| `xone_bal_storage_slots_total` | counter | Storage slots, written or read, listed in those block access lists. |
| `xone_head_block_received_timestamp_seconds` | gauge | Unix time, with milliseconds, at which the current head block first reached the node: its `engine_newPayload` or its p2p `NewBlock` or `NewBlockHashes` announcement, whichever came first. A head no one announced (a downloaded or locally sealed block) takes the time it became the head. Absent until the first head. |

The pair `xone_block_gas_used` and `xone_block_import_last_seconds` gives a per-block gas
against time scatter; `xone_head_block_received_timestamp_seconds` compared across nodes tells
which one had block N first, independent of scrape timing. Only blocks above the head are
remembered for the received time (at most 512), so a flood of announcements costs nothing.

`xone_txs_executed_total{type,status}` counts the transactions of imported blocks, from their receipts. `type` is `legacy`, `access_list`, `dynamic_fee`, `blob`, `set_code` or `other`; `status` is `success` or `failed` (a receipt does not tell a revert from an exceptional halt). The two panels on the sync dashboard show the rate by type and the failed rate.

## Disk-state warm start

With `--state.disk --state.warm-start`, a clean stop saves hot keys in `hot-keys.bin`. On a restart at
the same head, xOneRS uses those keys to load values from the database before block import starts.
The startup fill has a 15-second budget. Code-cache loads apply to the revm backend. Warm start
is off by default. See the [CLI flags](../cli/flags.md) for the flag behavior.

| Metric | Type | Meaning |
| --- | --- | --- |
| `xone_warm_start_keys` | gauge | Hashed account and storage-slot keys loaded into the disk-state caches at startup. |
| `xone_warm_start_codes` | gauge | Code hashes loaded into the revm code cache at startup. |
| `xone_warm_start_tries` | gauge | Kept storage tries loaded at startup. |
| `xone_warm_start_ms` | gauge | Milliseconds spent reading the hot-key file and filling the caches at startup. |
| `xone_warm_start_ignored_total` | counter | Files ignored at startup because they were stale, damaged, or unreadable. |

For a restart comparison, collect these metrics together with first-block import timings and peak memory
on the same replay. The gauges show the work done at startup, while the import metrics show how the next
blocks perform.

## Hegota feature metrics

A node whose chain schedules Bogota (`bogotaTime`: hegota-devnet-0, or an XDC lab chain that accepts frame
transactions) exports these families; a chain without `bogotaTime` (mainnet, Apothem) exports none of them.
Every label set is fixed.

| Family | Labels | What it counts |
|---|---|---|
| `xone_txs_executed_total{type="frame"}` | `status` | EIP-8141 frame transactions (type 6) of imported blocks, by receipt status. Elsewhere type 6 never occurs. |
| `xone_evm_frame_verify_total` | `verifier` (`0x81a1`, `0x81a3`), `outcome` | Proof frames evaluated natively on a protocol verifier: `valid`, `invalid`, `malformed` (input not the verifier's fixed length), `out_of_gas`. Every evaluation counts: block execution, payload builds, calls and the pool's direct evaluation. |
| `xone_evm_frame_verify_gas_total` | `verifier` | Gas those evaluations charged (21,200 for leanSPHINCS). |
| `xone_evm_setselfdelegate_writes_total` | none | EIP-7851 indicators written at the end of a successful transaction, on either engine. |
| `xone_txpool_frame_refused_total` | `reason` | Pool refusals of frame transactions by the rules of `crates/xone-builder/src/txpool/frame.rs` (14 reasons, `other` included). |
| `xone_requests_total`, `xone_requests_bytes_total` | `type` (`0x05`, `0x06`) | EIP-8483 registration requests of imported blocks: records (bytes over the width the registration runtime names; 140 and 104 when it names none, which is the devnet-0 size) and request-data bytes. |
| `xone_bal_payload_halvings_total` | none | Payload builds that shortened the body after an `AccessListTooLarge` refusal, keeping the longest prefix that still leaves room for the system-call item list (an EIP-8483 backlog drain at the EIP-7928 item cap). |

The verifier, indicator, refusal and halving counters are process-wide and count every execution, not only
imported blocks. The overview dashboard (`ops/grafana/xone-overview.json`) has five "Hegota" panels for them.
A node shows them in Grafana when Prometheus scrapes it and it is visible on SkyNet. The
hegota-devnet-0 node meets both conditions. Not exported yet: the EIP-8483 queue length (it needs the queue
pointers read at the system call) and import refusals for `AccessListTooLarge`.

## Peers per autonomous system

With `--p2p.asmap` and `--metrics`, `xone_peers_by_asn{asn="<number>"}` counts the connected peers in each autonomous system. A peer the map does not cover counts as `asn="none"`. At most 64 ASNs get their own series (the 64 with the most peers). The rest are summed as `asn="other"`, so the series count stays bounded. Without a map, the metric has no series. How to get and refresh the map: [asmap](asmap.md).

## Discovery packets and table latency

| Series | Labels | Meaning |
|---|---|---|
| `xone_discv4_messages_total` | `dir` (`in`, `out`), `type` (`ping`, `pong`, `findnode`, `neighbors`, `enrrequest`, `enrresponse`) | discv4 packets. `in` counts packets that decoded and passed the netrestrict and allowlist checks. |
| `xone_discv5_messages_total` | `dir`, `type` (`findnode`, `ping`, `talkreq`, `session`, `node_inserted`) | discv5 messages the node sends (`findnode`, `ping`) and the events it receives (`talkreq`, `session`, `node_inserted`). The discv5 library does not report its wire packets, so other types are not counted. |
| `xone_enr_client_total` | `client` (16 known names: `geth`, `nethermind`, `besu`, `erigon`, `reth`, `ethrex`, `nimbus`, `nimbus-eth1`, `xone`, `xdc`, `openethereum`, `parity`, `akula`, `silkworm`, `ethereumjs`, `py-evm`; any other name is `other`) | Node records first seen with an EIP-7636 `client` entry, by the declared name only (cleaned to lowercase letters, digits and `-`, 16 characters, then matched exactly); the version is never a label. The entry is self-declared. Counts a node id once while it is kept (at most 4096). |
| `xone_discv4_table_op_seconds` | `op` (`lookup`, `insert`, `revalidate`) | Histogram of the wall time of one routing-table operation. Buckets: 10 us to 50 ms. |

The label sets are fixed, so the series count does not grow with the peers. The counters are relaxed atomics, so they cost nothing measurable with the metrics port off. A rise of `in` `findnode` or `ping` with a flat peer count shows a discovery storm.

## Blob pool memory

On Ethereum-rules networks `xone_txpool_blob_bytes` is the sidecar bytes of the pooled blob transactions. They are held in memory, up to `--blobpool.datacap` (1G by default); `--blobpool.maxperaccount` (16) bounds one sender. A blob transaction over either limit is refused with `blob pool full` or `too many blob transactions`. XDC networks have no blob transactions and do not export the gauge.

## Snap-sync metrics

During `--syncmode snap` the node exports `xone_snap_phase` (0 idle, 1 accounts, 2 reconcile, 3 storage, 4 codes, 5 heal, 6 codes after heal, 7 verify, 8 access lists: the snap/2 catch-up of a store whose rows are complete but stale, which runs before accounts), the counters `xone_snap_accounts_total`, `xone_snap_slots_total`, `xone_snap_codes_total` and `xone_snap_heal_nodes_total` (rows stored by this process), `xone_snap_pivot_number`, `xone_snap_pivot_moves_total`, `xone_snap_peers` and `xone_snap_progress_timestamp_seconds` (Unix time of the last stored batch or phase change). `XoneSnapStalled` fires when the phase is not idle and that timestamp is 15 minutes old. It covers phase 8 too: the catch-up sets the timestamp when it starts. A phase that makes no stored batch for long, such as the codes phase on a large state, shows in its own counters; the 30 s `codes progress` log line still gives the fetched and remaining numbers.

## Health checks during snap sync

While `--syncmode snap` fills an empty datadir, the node's RPC server is not running yet: no state
method answers from a partial state. Until the state is installed:

- **Check HTTP `eth_syncing`.** The HTTP port (`--http.port`: 8625 on XDC networks, 8545 under
  Ethereum rules) answers JSON-RPC `POST` for `eth_syncing`, `eth_chainId`, `net_version`,
  `net_peerCount`, `net_listening` and `web3_clientVersion`. An `eth_syncing` object (`stage`,
  `pivotBlock`, `highestBlock`, `syncedAccounts`, `syncedStorage`, ...) means the node is up and
  downloading. The counters are those of the current download, each counted from the start of the
  phase that fills it (accounts from the accounts phase, storage, codes and healed nodes from their
  own phase). A pivot move (the log line `pivot moved to root ... kept N accounts`) keeps the
  store, so the counters keep counting; only a fresh download, with a new store, starts them
  again. While `stage` is `finding a snap/1 peer and a pivot`, `pivotBlock` and every counter are
  `0x0`, and `healedTrienodes` is `0x0` until the heal phase.
- **`highestBlock` is `0x0` until a pivot is chosen.** It is the larger of the local head and the
  pivot. Before a snap/1 peer gives a pivot, the node knows no block number above its own: an eth
  peer's handshake carries its head hash and total difficulty, not a number, and the node asks for
  headers only from the snap/1 peer that gives the pivot. With eth peers connected and no snap/1
  server, `highestBlock` stays `0x0`; `net_peerCount` shows the peers.
- **`eth_blockNumber` is an error until the install.** It returns JSON-RPC error `-32000` saying the
  state is still downloading, as every other method does. A check that needs a block number sees
  the node as down until snap sync finishes.
- **WS stays closed.** `--ws` opens only after the install, so a WS-only check (a connect to the WS
  port, or `eth_blockNumber` over WS) sees the node as down for the whole download, which can take
  hours.
- **GET probes answer 503.** `GET /`, `/liveness`, `/readiness` and `/health` of the table below
  answer `503 Service Unavailable` (`snap sync in progress`) until the install.
- **TLS.** With `--http.tls.cert` the HTTP port stays closed until the install: the sync-status RPC
  serves plain HTTP only.
- The `--http.vhosts`, `--http.corsdomain`, `--http.rpcprefix`, `--rpc.jwtsecret` and `--rpc.acl`
  rules apply as on the real server, and they are checked on the request head, before the body is
  read: a refused request with a large or chunked body gets its `401`, `403` or `404` at once; the
  node then shuts its side, reads off at most 64 KiB more for at most 1 s (so the client is not
  reset before it reads the answer), and closes. A notification (no `id`) gets `200` with an empty body; a chunked body is
  read as it arrives, up to 64 MiB in total; another `Transfer-Encoding` is `501 Not Implemented`;
  a batch over 1000 calls is one `-32600` error; over 64 open connections a new one gets `503` and
  is closed. The Engine API port of a snap sync under Ethereum rules answers `503` over 64
  connections the same way, and reads a chunked body the same way (another transfer coding is
  `501`).
- A JWT secret file that others can read stops the start at once, before the download, with an
  error that names the flag that gave it (`--rpc.jwtsecret` or `--authrpc.jwtsecret`).
- An unknown `--http.api` namespace is logged once as a warning at start: the sync-status RPC
  ignores it, but the HTTP RPC refuses to start with it after the install.
- The `xone_snap_*` series above are scrapeable on the metrics port meanwhile.

```sh
curl -s -X POST -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"eth_syncing","params":[]}' http://127.0.0.1:8625
```

## Health probes of other clients

A load balancer probe written for another client works against xOneRS unchanged. The probes on the HTTP JSON-RPC port pass the same Host, CORS and JWT checks as JSON-RPC.

| Probe | Port | Matches | Answer |
|---|---|---|---|
| `GET /` with no body and no query | RPC | geth | 200, empty body |
| `GET /liveness` | RPC | Besu | `{"status": "UP"}`, 200 |
| `GET /readiness?minPeers=1&maxBlocksBehind=2` | RPC | Besu | `UP` 200 or `DOWN` 503, with `checks.peers`, `checks.initialSync` (`{"status": false, "complete": false}`) until the node first stops syncing with a peer, and, while syncing, `checks.sync`. A `--dev` node has no peers, so ask with `minPeers=0`; its initial sync counts as done. |
| `GET /health` | RPC | Nethermind | HealthChecks report: `status` Healthy (200) or Unhealthy (503), `entries.node-health` with `IsSyncing`, `Errors` and the messages of `health_nodeStatus`. It uses the same causes as `/readyz`. |
| `GET /health` with `X-ERIGON-HEALTHCHECK: synced`, `min_peer_count<N>`, `check_block<N>`, `max_seconds_behind<N>` | RPC | Erigon | Each check is `HEALTHY`, `DISABLED` or `ERROR: …`; 500 when any check fails. |
| `POST /health` with `{"min_peer_count": N, "known_block": B}` | RPC | Erigon | `healthcheck_query`, `min_peer_count`, `check_block`, as above |
| `GET /debug/metrics/prometheus` | metrics | geth | The same Prometheus text as `/metrics` |

One difference from Erigon: a bare `GET /health`, with neither the Erigon header nor a body, gets the Nethermind report. Erigon answers that request with 500, because the empty body is not JSON.

## Metric names of other clients

Dashboards and alerts written for geth or Besu read their own series names. `--metrics.compat geth,besu`
adds those series to `/metrics` and `/debug/metrics/prometheus`, taking the values from the `xone_*`
gauges. It is off by default, so a default scrape gets no new series.

| `--metrics.compat` | series | same value as |
|---|---|---|
| `geth` | `chain_head_block`, `chain_head_header`, `chain_head_receipt` | `xone_head_block_number` |
| `geth` | `p2p_peers` | `xone_peers` |
| `geth` | `txpool_pending`, `txpool_queued` | `xone_txpool_pending`, `xone_txpool_queued` |
| `besu` | `ethereum_blockchain_height` | `xone_head_block_number` |
| `besu` | `ethereum_peer_count` | `xone_peers` |

geth's `chain_head_finalized` / `chain_head_safe` and Besu's finalized, safe and best-known gauges are not
served yet: the metrics snapshot does not carry those numbers. Any value other than `geth`, `besu` or
`none` is refused at start.

## Pausing block processing

With `admin` in the HTTP API list, Nethermind's `admin_pauseBlockProcessing` closes the import gate: sync and block production stop, as they do for a disk guard, and so does import through the Engine API (`engine_newPayload` and `engine_forkchoiceUpdated` answer `SYNCING` and write no block; the engine backfill waits), and `/readyz` reports `paused` (503). `admin_isBlockProcessingPaused` reads the state, and `admin_resumeBlockProcessing` reopens the gate so the node catches up. A pause does not survive a restart. A disk guard that closes the gate still counts as `degraded`, whether or not a pause is set.

`admin_verifyTrie(block)` recomputes the block's state root from the flat state and compares it with the header. It answers `Starting.` and writes the result to the node log (`verify trie: block N …: state root … matches`, or `MISMATCH` with both roots). The check holds the store for its whole run, so it starts only while block processing is paused, and only one runs at a time. Resume block processing after the result appears in the log.

With `debug` enabled, `debug_setHead` needs the same pause, and `debug_dbGet` reads one MDBX table. Nethermind's `debug_deleteChainSlice`, `debug_getChainLevel` and `debug_getFromDb` are not served (`-32601`).

## Consensus client (Ethereum rules)

Under `--chain mainnet`, `sepolia` or `hoodi`, the node follows the chain only while a consensus client calls the Engine API on the authrpc port (default `127.0.0.1:8551`) with the JWT secret (`--authrpc.jwtsecret`, default `<datadir>/jwt.hex`). The node watches for this:

- 30 s after start with no Engine API call, the log shows `engine: no consensus client seen on 127.0.0.1:8551 for 30 s; start one …`.
- 120 s without `engine_forkchoiceUpdated`, the log shows `engine: consensus client on … is online but sent no forkchoice update for N s; check its logs`.
- If the authrpc listener refused requests since the last warning, the line adds `N requests were refused at JWT authentication: the consensus client's JWT secret must match --authrpc.jwtsecret`.
- The warning repeats at most every 5 min. When updates come back, the log shows `… is driving the node again`.
- `/readyz` reports `no_consensus_client` (503) after 120 s without a forkchoice update.
- `xone_engine_consensus_client_missing` is 1 in that state, and the alert `XoneConsensusClientMissing` fires after 3 min. `xone_engine_auth_failures_total` counts refused JWTs.

XDC chains use XDPoS and have no consensus client, so none of this applies there. `--beacon.light` drives the node in process and is not watched.

### Capture an execution node stall on Linux

If the head and journal stop and local RPC times out while the process stays alive, save
the last head, the time of the last log line, and the execution and consensus client log
excerpts around the stall. Use a wait channel such as `futex_wait_queue` to locate parked
threads, then inspect their stacks to identify the code waiting on each lock. The stripped
release binary of a devnet freeze investigation yielded raw addresses.

For a diagnostic devnet run, build from the affected revision with the same target and
features as the affected node. Keep the release settings and override symbol stripping
and debug information. For a native build:

```sh
CARGO_PROFILE_RELEASE_STRIP=none CARGO_PROFILE_RELEASE_DEBUG=line-tables-only \
  cargo build --locked --release -p xone --bin xone
```

Keep the exact binary that runs on the node and record its version and checksum. Use its
own symbols for the trace. Addresses from an earlier build need that earlier build's
symbols, even if a later build used the same source revision.

Before restarting a stalled instance, capture the thread states, then attach GDB on the
node host if ptrace access is available. Attaching briefly pauses the process. Set
`pid` to the execution node PID and run:

```sh
umask 077
capture=$(mktemp -d)
date -u > "$capture/time.txt"
ps -L -p "$pid" -o pid,tid,stat,wchan:32,comm > "$capture/threads.txt"
gdb -nx -batch -p "$pid" \
  -ex 'set print frame-arguments none' \
  -ex 'thread apply all bt' \
  -ex 'detach' > "$capture/backtraces.txt" 2>&1
```

Use the thread IDs to match the wait channels to the callers in the backtraces.
Review the output and log excerpts for sensitive data before sharing them. Include
the binary version, whether the node was following or catching up, and whether the
local RPC probe timed out. Once the trace is saved, resume normal incident recovery.

## Heap profiles and continuous profiling

Both need a build with `--features profiling` (the default release binary has no profiler). Build with the `profiling` profile, `cargo build --profile profiling --features profiling -p xone`: the `release` profile strips symbols, so its profiles show addresses instead of function names.

- **Heap**: start the node with `_RJEM_MALLOC_CONF=prof:true,prof_active:false,lg_prof_sample:19`. jemalloc reads its options only at process start, and the binary forbids `unsafe`, so it cannot set them itself. `GET /debug/pprof/heap?seconds=N` on the `--pprof` listener turns allocation sampling on at the first request, waits N s (default 30), and answers the in-use heap as `profile.proto`. Later requests answer at once. Without the variable the endpoint answers 500 with this hint; a build without the profiler answers 501.
  `go tool pprof -http :0 http://127.0.0.1:6060/debug/pprof/heap?seconds=60` (or `pprof -top`) reads it. `inuse_space` shows the live bytes per allocation stack.
- **Push**: `--pprof.push.url http://pyroscope:4040` (and `--pprof.push.interval`, default 60 s, 10 to 3600) pushes a CPU profile of each interval to `POST <url>/ingest?name=xone{network=<chain id>,role=node|producer,version=<v>}&from&until&format=pprof`. Once heap sampling is on, the heap profile follows it. The `Authorization` header value comes only from `XONE_PPROF_PUSH_AUTH` (for example `Bearer <token>`, or `Basic <base64>` for Grafana Cloud). A failed push is logged once until a push works again.
- **Overhead**: the CPU sampler runs at 100 Hz all the time while pushing. Heap sampling takes one stack sample per 512 KiB allocated on average (`lg_prof_sample:19`). The project has not measured either on net2040 yet. On a local `--dev` node (2026-11-25) with a 10 s interval, a CPU push was 12 to 32 KB and a heap push about 1.4 KB.

## Slow-block line

`--debug.logslowblock <duration>` writes one warn record per imported block whose import took at least the duration (`0` logs every block, a negative value is off, the default). The message is one JSON line with the field names of geth's slow-block log, so one script can read the lines of several clients.

| Section | Fields |
|---|---|
| `block` | `number`, `hash`, `gas_used`, `tx_count` |
| `timing` | `execution_ms`, `state_read_ms` (database reads on a cache miss, including the wait for the parallel prefetch; summed over all reading threads for the whole import, so it can exceed `execution_ms` under `--exec.parallel` or a concurrent `eth_call`; code reads are not included), `state_hash_ms` (the state root, inside `execution_ms`), `commit_ms`, `total_ms`; xOne extras `verify_ms`, `senders_ms`, `history_ms` |
| `throughput` | `mgas_per_sec` |
| `state_reads` | `accounts`, `storage_slots`, `code`, `code_bytes`: every load of the block, cache hit or miss |
| `cache` | `account`, `storage`, `code`, each with `hits`, `misses`, `hit_rate` (percent, 0 to 100); `code` also has `hit_bytes`, `miss_bytes` |
| `state_writes` | `accounts`, `accounts_deleted`, `storage_slots`, `storage_slots_deleted`, `code`, `code_bytes`: counted from the block's state diff |
| `slow_txs` | `index`, `hash`, `gas_used`, `ms` of each transaction that took at least `--debug.logslowblock.tx <duration>` (off by default; at most 16, in block order); empty when off |

Account and storage counters need a disk-state node (`--state.disk`); they stay 0 otherwise. The code counters work on every node, memory state included: they are the change of the shared code cache over the import, so an `eth_call` that runs at the same time adds to them. A read of code the block deployed itself is not counted. `slow_txs` times come from the serial transaction loop, or, under `--exec.parallel`, from the speculation of each transaction (a re-run adds its time). The same read counters feed the histograms `xone_block_state_reads{kind}` (`account`, `storage_slot`, `code`; reads of one block, buckets 0, 10, 100, 1000, 10000, 100000, 1000000) and `xone_block_cache_hit_ratio{cache}` (`account`, `storage`, `code`; 0 to 1, buckets 0.5, 0.8, 0.9, 0.95, 0.99, 0.999, 1). They count every imported block, not only slow ones. A block with no read of a cache adds no ratio.

## Censorship detector

Off by default. `--txpool.censor.detect --txpool.censor.addresses 0xA,0xB --txpool.censor.blocks 5` makes the node track each pending pool transaction that comes from or goes to a watched address (at most 1024 at a time). A new block counts as a miss for a tracked transaction only when its unused gas (gas limit minus gas used) covers the gas limit of that transaction. A full block is not counted. A transaction the block included, or the pool dropped, is forgotten.

- After N misses (default 5) the node logs one warning with the transaction hash, sender, recipient, miss count and block number, and adds 1 to `xone_txpool_censorship_suspected_total`. The counter has no labels. A transaction is reported once.
- The detector only reads the pool and the head block. It changes neither. A miss is evidence, not proof: a low price, a nonce gap or a validator that has not seen the transaction gives the same result.
