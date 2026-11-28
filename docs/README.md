# xOneRS documentation

**Run a node:** [first node](ops/first-node.md) (role choice, install, first healthy head, application connection),
[support matrix](ops/support-matrix.md) (what is qualified per network and role), [troubleshooting](ops/troubleshooting.md),
[monitoring](ops/monitoring.md), [peer diversity with an asmap](ops/asmap.md). **Build apps:** [browser wallet and Remix](developers/browser-wallet.md). Reference: [flags](cli/flags.md), [JSON-RPC methods](rpc/README.md). The status table in
the [README](../README.md) and the support matrix come from one registry, `docs/ops/capabilities.json`, checked by `ci/check-onboarding.py`.

## Rebuild planning documents

The [rebuild plan in issue #1](https://github.com/XDCIndia/xOne/issues/1) is the baseline proposal. The documents here add a review of correctness, durability, performance and post-quantum migration requirements. Research was completed on **10 November 2026**; repository packaging was added on **11 November 2026**.

| Document | Purpose |
| --- | --- |
| [Architecture review](reviews/2026-11-10-architecture-scale-pq-review.md) | Critique, primary-source project comparisons, language trade-offs, latency boundaries, PQ migration tracks, proposed gates and issue candidates. |
| [Source register](reviews/2026-11-10-architecture-scale-pq-sources.json) | Forty primary references with access dates and implementation pinning policy. |
| [Process](process/README.md) | PR rule (ponytail ladder), engineering-philosophy assessment and over-engineering audit. |

## How to start

1. Read the review alongside issue #1 and the current repository instructions. Reconcile proposed changes with accepted ADRs; do not silently overwrite an existing decision.
2. Establish exact source pins, inspect existing issues/PRs, and verify findings before publishing dedicated issues.
3. Finish with the reconciled issue ledger, gate dependency graph and next three to five ready work items. Implementation is a later scope.

## First outcomes to establish

- Wide-balance and revm compatibility across the complete rule and revert matrix.
- Crash-safe publication across the database and static files.
- Monotonic signer safety across rollback, stale restore and failover.
- Comparable performance measurements and operation-specific latency targets.
- A cryptographic inventory that separates compatible readiness work from coordinated protocol migration.
