# Decision record: PQ peer discovery

Date: 12 Dec 2026

## Decision

Close the PQ peer discovery issue (signed endpoint records, no UDP) as out of scope. It is not built now. Reopen it only if a PQ transport identity is scoped in the PQ decision record.

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. Ethereum schedules no PQ discovery and no PQ transport. XDPoS PQ work is limited to the leanXMSS and ML-DSA-65 lab profiles, with no default and Mainnet on HOLD.
- Dependency: peer discovery needs the PQ devp2p TLS identity issue. That issue is open and has no implementation. Without a PQ node identity, discovery has nothing to sign and nothing to bind to.
- Scope: the active scope is A0/B0. It says "No production wiring, global ID or network change". Discovery is a network change.
- Not needed in the lab: B0 lab chains run on loopback with `--nodiscover` and static peers.
- Upstream status: section 4.3 of [`transport-identity.md`](../pq/proposals/transport-identity.md) keeps discv4 and DNS discovery classical. It also records why a PQ identity does not fit the ENR record (300 bytes) or the discv4 packet (1,280 bytes) limits at the pinned geth-XDC commit.

## What would reopen it

- A PQ transport identity is scoped in the PQ decision record.
- Ethereum schedules a PQ discovery or transport change in a fork.
- A multi-node lab need that static peers cannot meet, with the evidence written down.

## Links

- [`docs/pq/proposals/transport-identity.md`](../pq/proposals/transport-identity.md)
