# Tracing spans (`--tracing.otlp`)

`--tracing.otlp <url>` exports closed `tracing` spans as OTLP/HTTP JSON to a collector
(Jaeger, Tempo or any OTLP/HTTP endpoint). The URL is `http://` or `https://` with no
userinfo. An empty path becomes `/v1/traces`. A full export queue drops the span and
increments `xone_otlp_spans_dropped_total`; a slow collector cannot stall import or
consensus.

The spans use the tracing target `xone_trace` at `TRACE`. When `--tracing.otlp` is
unset, a log-only subscriber at the default verbosity does not enable that target, so
the spans are not created.

## Span names

A block import is one parent span with a child for each Slow-block phase:

| Name | When | Fields |
|---|---|---|
| `import` | One imported block (`Core::import`) | `number`, `hash` |
| `verify` | Header and QC check (`NodeCheck`) | |
| `senders` | Sender recovery of the body | |
| `execute` | Transaction execution and the state root | |
| `commit` | Store write (`Chain::insert` settle) | |
| `history` | History record, consensus rows, subscriptions and checkpoint after the commit | |

RPC and BFT:

| Name | When | Fields |
|---|---|---|
| `rpc` | One served JSON-RPC method | `method`, `class` (`C0`–`C3`). Parameters are not recorded. |
| `bft.vote` | A vote is handled on a validator | `round` |
| `bft.timeout` | A timeout is handled on a validator | `round` |
| `bft.qc` | A QC is formed or processed | `round` |

## Example

```
import              number=N  hash=0x…
├── verify
├── senders
├── execute
├── commit
└── history
rpc                 method=eth_call  class=C1
```
