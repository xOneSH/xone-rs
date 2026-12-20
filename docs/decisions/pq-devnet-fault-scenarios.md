# Decision record: PQ devnet fault scenarios and nightly run

Date: 12 Dec 2026. Status: decided. This record closes the tracker item that asked for correctness scenarios and a nightly CI run of the PQ devnet.

## Decision

Close as superseded. The work now exists on `main`: a tracked devnet script, an offline verdict engine with scenarios S1 to S10, and a profile smoke runner. The fault runs the item wanted belong to the B0 items of the active PQ scope. The large runs (21 and 108 nodes) are later and not authorized. The nightly CI job is not built.

## Why

- Harness: `labs/pq/devnet/pq-devnet.sh` has init, up, head, follow and down, a disk guard, loopback only, and a `--pq` switch.
- Scenarios: `labs/pq/devnet/pq_scenarios.py` gives a machine-checked verdict for S1 to S10, with tests.
- Active scope: `labs/pq/profile-smoke` is the runner for A0/B0 scope.
- Fault scenarios (restart, handoff, rotation, F8, F9) are B0 items. The launch of the devnet runs is on HOLD.
- Owner rule: XDPoS PQ has two lab profiles (leanXMSS and ML-DSA-65), no default, and Mainnet is on HOLD. A devnet run is not evidence. A new item that only repeats tracked work adds no value.
- Upstream: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. This item adds nothing to that. Draft EIPs outside a scheduled fork or the pinned Hegota devnet-0 scope are not adopted; for example [EIP-8483](https://eips.ethereum.org/EIPS/eip-8483) is a tool only.
- Nightly CI: GitHub Actions is on billing hold, so the job would not run.

## What would reopen it

- A fault scenario that S1 to S10 and the B0 items do not cover.
- GitHub Actions billing restored and the owner asks for a nightly run.
- The owner authorizes the devnet launch or the large runs and a gap shows in the scenario list.
