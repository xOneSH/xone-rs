# PQ monitoring

These metrics show how a post-quantum rollout behaves on a devnet: how many peers still use the legacy RLPx transport, how many handshakes fail or are refused, how many TLS clients a listener refuses, and what the devnet PQ verify precompiles answer. The node exports them on its metrics endpoint (`--metrics`). The p2p families are in the `p2p` category of `--metrics.categories`, the TLS family in `rpc`, the precompile families in `chain`.

A family whose build feature is off is not exported at all, so a release build shows no PQ series that is always zero. `xone_tls_refusals_total` is in every build.

Every counter series in the table has a fixed label set and is on the scrape from start-up, at 0 until its first event. An alert on "any increase", such as `increase(xone_tls_refusals_total[10m]) > 0` or `increase(xone_p2p_rlpx_refusals_total{reason="pq_required"}[10m]) > 0`, therefore fires on the first event, once Prometheus has scraped the zero baseline. A first event before the first scrape after start-up shows as a series that starts above 0, and `increase()` does not count it.

## Shipped alerts

The [Prometheus rules](../../ops/prometheus/alerts.yml) use `increase()` over 10 minutes for
refusals, downgrades and verifier errors. They also treat a positive first sample as recent for
three minutes if the series had no prior samples in the preceding lookup window. That gives the
one-minute hold time a chance to elapse without treating a cumulative nonzero value as a permanent
alert. A restart that leaves no observable change between scrapes can still hide events.

| Metric and condition | Alert |
|---|---|
| `xone_p2p_peers_by_transport` reports legacy peers for 10 minutes while the node reports strict mode | `XonePqLegacyPeersInStrictMode` |
| `xone_p2p_rlpx_mode` reports strict mode at zero for 2 minutes on a reachable target labeled `pq_expected="true"` | `XonePqStrictModeLost` |
| `xone_p2p_rlpx_refusals_total` rises for `pq_required` or `invalid_pq_extension` | `XonePqRlpxRefusals` |
| `xone_p2p_rlpx_downgrade_total` rises | `XonePqRlpxDowngrades` |
| Failed handshakes exceed 10% of all `xone_p2p_rlpx_handshakes_total` over a five-minute rate window for 15 minutes | `XonePqRlpxHandshakeFailureRatio` |
| `xone_tls_refusals_total` rises on an endpoint labeled `pq_tls_expected="true"` | `XonePqTlsRefusals` |
| `xone_evm_pq_verify_total` rises for `malformed` or `out_of_gas` | `XonePqVerifyErrors` |

Set `pq_expected: "true"` on each scrape target that should run strict RLPx. Keep the `p2p` metrics
category enabled on those nodes. For a TLS listener that should be quiet, use metric relabeling to
set `pq_tls_expected: "true"` only on that endpoint's refusal series. For example, with
`tls_policy: pq-only` on the intended scrape targets, use this rule under `metric_relabel_configs`:

```yaml
- source_labels: [__name__, endpoint, tls_policy]
  regex: "xone_tls_refusals_total;rpc listener;pq-only"
  target_label: pq_tls_expected
  replacement: "true"
```

Run `cd ops/prometheus && promtool test rules alerts_test.yml` to replay the alert fixtures.
Refusals can rise during a planned rollout as peers and clients change policy.

## Exported metrics

| Metric | Labels | Build | Meaning and exact point of increment | What to alert on |
|---|---|---|---|---|
| `xone_p2p_peers_by_transport` | `transport="pq"\|"legacy"` | `rlpx-pq` | Gauge. Connected peers by negotiated RLPx transport: `pq` is a BEP-708 v5 (hybrid) session, `legacy` a v4 one. Read from the peer table at scrape time: a peer counts from the moment its session is registered (after Hello and Status) until the session ends. | `legacy > 0` on a devnet that should be all-v5. |
| `xone_p2p_rlpx_mode` | `mode="off"\|"compat"\|"on"\|"strict"` | `pq-devnet` | Gauge, one series per mode: 1 for the `--rlpx.pq` mode the node was started with, 0 for the other three, so the four values add up to 1. It reads the flag (`xone_net::rlpx::pq_mode`) at scrape time and changes nothing. `xone_p2p_pq_hybrid_enabled` is 1 for `compat`, `on` and `strict` alike; this gauge tells `strict` (no classical fallback) from `on`. | `mode="strict"` at 0 on a validator that should be strict. |
| `xone_p2p_rlpx_handshakes_total` | `kind="pq"\|"legacy"\|"failed"` | `rlpx-pq` | `pq` and `legacy`: an ECIES auth/ack handshake completed on that key schedule (one per side). `failed`: the ECIES auth/ack step of `Conn::connect`/`Conn::accept` returned an error (a timeout, a closed socket, a bad ECIES body, or one of the refusals below) or was dropped before it finished (the caller's timeout). | A rising `rate(...{kind="failed"})` against the `pq` and `legacy` rates. |
| `xone_p2p_rlpx_refusals_total` | `reason="pq_required"` | `rlpx-pq` | `--rlpx.pq strict` aborted a handshake that would end as v4: a v4 auth received, or a v4 ack to our v5 auth. Counted once per handshake, where the vendored ECIES code turns the BEP-708 abort into an error. Each one also counts as `kind="failed"`. | Any increase: a strict node is refusing peers. |
| `xone_p2p_rlpx_refusals_total` | `reason="invalid_pq_extension"` | `rlpx-pq` | A BEP-708 v5 tail that does not pass: the auth or ack body does not decode, a share has the wrong length, the ML-KEM encapsulation key is rejected, the ack names another group, or the X25519 output is all zero. Same point of increment as `pq_required`, and also counted as `kind="failed"`. | Any increase: a peer sends broken v5 handshakes. |
| `xone_p2p_rlpx_refusals_total` | `reason="hello"` | `rlpx-pq` | The ECIES handshake completed and the p2p Hello exchange after it then failed (the peer's first frame is not Hello, a Disconnect, a different node id, no shared eth version, a closed socket) or was dropped before it finished. | A rate well above zero. |
| `xone_p2p_rlpx_downgrade_total` | none | `rlpx-pq` | A v4 session with a peer whose ENR or Hello says it speaks v5 (BEP-708 stage 0: counted and logged, not dropped). | Any increase on an all-v5 devnet. |
| `xone_tls_refusals_total` | `endpoint="rpc listener"\|"custody listener"\|...\|"other"` | every build | A server-side TLS handshake failed: a TLS version, key exchange group or client certificate outside the listener's policy, or a timeout. Counted in `xone_tls::Refusals::report`; a peer that only closed or reset the connection (a port scan, a health check) is not counted. Every endpoint kind has a series from start-up, at 0 until its first refusal. Only endpoints in the node process are on the scrape: the `xone-custody` binary has no metrics export. | Any increase after you move a listener to `--rpc.tls.policy pq-only`: a client cannot follow ([rpc-tls.md](rpc-tls.md)). |
| `xone_evm_pq_verify_total` | `precompile="mldsa65"\|"slhdsa"`, `outcome="valid"\|"invalid"\|"malformed"\|"out_of_gas"` | `pq-devnet` (`xone-evm`) | One per call the EVM makes to 0x0113 (ML-DSA-65) or 0x0115 (SLH-DSA-SHA2-128s): a block, an `eth_call`, a gas estimate or a trace alike. `out_of_gas` when the charge is above the gas the call got (checked first); else `malformed` (input shorter than `pk ++ sig`, or the key or signature does not decode), `invalid` (decodes, does not verify) or `valid`. The output is 1 for `valid` and 0 for the other two. | `malformed` or `out_of_gas` from a contract that should send well-formed calls. |
| `xone_evm_pq_verify_gas_total` | `precompile="mldsa65"\|"slhdsa"` | `pq-devnet` (`xone-evm`) | Gas charged by each precompile, added for every call that did not run out of gas. | None; read it next to the call count. |
| `xone_pq_votes_total` | `result="counted"\|"refused"\|"invalid"` | `pq-devnet` or `pq-profiles-lab` (`xone-consensus`) | Signature items of the PQ quorum and timeout certificates this node checked, one per signature in the certificate. `counted`: the certificate verified. `refused`: turned away before any signature was checked (size cap, item count, no key row, no masternodes). `invalid`: the signatures or the signer set did not pass. | A steady `invalid` rate on a healthy devnet; any `refused` after the key rows are loaded. |
| `xone_pq_qc_bytes`, `xone_pq_tc_bytes` | none | same | Signature bytes of the last quorum or timeout certificate that verified. | A jump of more than the validator count times one signature. |
| `xone_pq_timeouts_total` | none | same | Timeout certificates that verified. A blank bootstrap certificate is not counted. | A rate above the round timeout schedule. |
| `xone_pq_leaflog_refusals_total` | `reason` (the leaf log's refusal names, plus `sign` and `no_key_for_keyset`) | `pq-profiles-lab` | Signatures the stateful signer withheld. A refusal is a safety stop (a leaf already used for another message, a leaf below the restore floor, a corrupt log), not a fault in the chain. | Any increase: read the log before restarting the signer. |
| `xone_pq_signer_leaves_unused`, `xone_pq_signer_last_round`, `xone_pq_signer_keyset_loaded` | `keyset_version` | `pq-profiles-lab` | Per loaded key set: leaves of its range with no record in the leaf log, the last round the range can sign (absent when the pair has no such limit), and 1 when a key is loaded. | `leaves_unused` near 0, or `last_round` within a day of the head round. |
| `xone_pq_signer_active_keyset` | none | `pq-profiles-lab` | Version of the key set that made the last signature; absent before the first one. | A version that is not the one the schedule names. |
| `xone_pq_time_to_qc_seconds` | none (histogram, buckets 0.25 s to 16 s) | `pq-devnet` or `pq-profiles-lab` (`xone-node`) | Time from the BFT machine entering a round to this node holding that round's quorum certificate, formed here or received in a sync info. A round that ends in a timeout is not observed. A measurement only: no decision reads it. In a PQ build it is kept for every V2 round, also on a chain without PQ rows. | p95 near or above the round time (2 s on the signature networks). |
| `xone_pq_next_keyset_switch_round` | none | `pq-profiles-lab` | First round of the next key set of the signature profile row after the head round the signer last saw, read from the genesis row (`nextKeysets`, `fromEpoch`). Absent when no later key set is scheduled or no profile signer runs. | `xone_pq_signer_last_round` of the active key set below this round: the range ends before the switch. |

`xone_p2p_pq_hybrid_enabled` (every build) is 1 when the build may negotiate the hybrid RLPx handshake.

## Ethstats `pq-transport` event

A `pq-devnet` build with `--ethstats` and `--rlpx.pq` other than `off` sends one extra ethstats event, `pq-transport`, right after `stats` in every report (on connect, then every 15 s). A node with `--rlpx.pq off`, and every build without `pq-devnet`, sends none, so the frames of a release build are the geth set, byte for byte. The fields are the metrics above, read at the same moment:

```json
{"emit":["pq-transport",{"id":"<node name>","at":1796789000,
  "rlpx":{"mode":"strict","group":"X25519MLKEM768","peersPq":4,"peersLegacy":0,
          "handshakes":{"pq":31,"legacy":0,"failed":0},
          "refusals":{"pq_required":3,"invalid_pq_extension":0,"hello":0},
          "downgrades":0},
  "build":{"rlpxPq":true}}]}
```

`at` is Unix seconds on the node. `mode` is `compat`, `on` or `strict`. `peersPq` and `peersLegacy` are `xone_p2p_peers_by_transport`, so `peersPq + peersLegacy` equals the `peers` of the `stats` event sent just before. `handshakes`, `refusals` and `downgrades` are the cumulative counters of the table above; they restart at 0 with the node. A board keeps the latest report per node; a node that sends none is Unknown, not classical. The event is a report by the node, not a measurement.

## Builds

- `rlpx-pq` on `xone-net`, `xone-node` and `bin/xone`: the BEP-708 RLPx v5 handshake ([docs/pq/hybrid-kem.md](../pq/hybrid-kem.md)).
- `pq-devnet` on `xone-evm`: the precompile families appear whenever the binary links `xone-evm` with this feature (`cargo build -p xone --features rlpx-pq,xone-evm/pq-devnet`). The precompiles run only on a custom devnet genesis with `"pqDevnet": true` in its `config`; every built-in network has it false ([docs/pq/precompile-devnet.md](../pq/precompile-devnet.md)).
- `pq-devnet` or `pq-profiles-lab` on `xone-consensus`: the `xone_pq_*` series appear in a build that links the feature. A default or release build has none of them and its scrape does not change. Two planned series are not exposed: `xone_pq_masternodes_registered` and `xone_pq_accounts_registered_total`. Both need a read of the PQ registry state at an epoch, which the consensus crate does not do today; adding that read is an open owner decision.

The counters only count. They change no handshake, no session, no precompile output and no gas.

## Example scrape

```
xone_p2p_peers_by_transport{transport="pq"} 4
xone_p2p_peers_by_transport{transport="legacy"} 1
xone_p2p_rlpx_handshakes_total{kind="failed"} 3
xone_p2p_rlpx_refusals_total{reason="pq_required"} 1
xone_tls_refusals_total{endpoint="rpc listener"} 2
xone_evm_pq_verify_total{precompile="mldsa65",outcome="valid"} 12
xone_pq_votes_total{result="counted"} 2870
xone_pq_votes_total{result="invalid"} 0
xone_pq_leaflog_refusals_total{reason="fenced"} 0
xone_pq_signer_leaves_unused{keyset_version="1"} 1048000
```
