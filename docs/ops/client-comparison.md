# Compare xone with other execution clients in Grafana

`ops/grafana/client-comparison.json` ("Client comparison", uid `client-comparison`) shows several execution clients side by side. It uses only series that any client gives, so xone, geth, reth, Nethermind and ethrex stand on equal terms. It does not use `xone_*` series. For xone's own series use the overview and the dashboard pack.

## The uniform observer

One observer measures every client the same way. Run one Lighthouse beacon node per execution client on the same network. Each beacon node times the `engine_newPayload` call it sends, so the time includes the same work for every client. The Lighthouse series is `execution_layer_request_times{method="new_payload"}`, a histogram (`_bucket`, `_sum`, `_count`).

This repository ships the dashboard and the scrape config only. It ships no observer binary of its own. What is left is a mixed-client devnet or mainnet-shadow run that fills the dashboard with real data.

## Series and exporters

| Panel | Series | Source |
| --- | --- | --- |
| newPayload average, p50, p95, p99 | `execution_layer_request_times_bucket`, `_sum`, `_count` | Lighthouse `--metrics`, port 5054 |
| Ggas/s | `eth_exe_block_head_gas_used` and the newPayload average | ethereum-metrics-exporter and Lighthouse |
| Head block, head lag | `eth_exe_block_most_recent_number` | ethereum-metrics-exporter, port 9091, standard JSON-RPC |
| Peers | `eth_exe_net_peer_count` | ethereum-metrics-exporter |
| RSS, CPU | `namedprocess_namegroup_memory_bytes`, `namedprocess_namegroup_cpu_seconds_total` | process-exporter, port 9256 |
| Disk used | `node_filesystem_size_bytes`, `node_filesystem_avail_bytes` | node_exporter, port 9100 |

The series names are the ones the lambdaclass/ethrex client-comparison dashboard (`metrics/provisioning/grafana/dashboards/common_dashboards/l1_client_comparison.json`) queries. xone serves the standard RPC the exporter needs, so no xone code is needed. RPC latency of other methods is not in this dashboard: no client-agnostic series exists for it.

## Fair-time formula

```
Ggas/s = head block gas used / average newPayload time
```

The average newPayload time is `rate(_sum) / rate(_count)` over the dashboard window. A client's own "Mgas/s" metric has a different scope for each client, so the dashboard does not use it. Gas-weighted means big blocks count for more than small ones.

## Setup

1. Give every target of one client the same `client` label. Copy the jobs in `ops/prometheus/client-comparison.scrape.yml` into your Prometheus config and change the target names.
2. Run `ethereum-metrics-exporter` against each execution client JSON-RPC URL.
3. For process-exporter, name each client process group by its client; the `client` label comes from the scrape config.
4. Provisioning: `ops/grafana/docker-compose.yml` mounts the file under `/var/lib/grafana/dashboards`. For another Grafana, copy the file into the directory that your dashboard provider reads (`ops/grafana/provisioning/dashboards/xone.yml` is an example).
5. Open "Client comparison". Set "Datadir mountpoint" to the filesystem of the datadirs (default `/`).

Check: `python3 -m json.tool ops/grafana/client-comparison.json`. The test `client_comparison_dashboard_uses_only_documented_series` in `crates/xone-node/tests/monitoring.rs` fails when a panel queries a series that this page does not name.
