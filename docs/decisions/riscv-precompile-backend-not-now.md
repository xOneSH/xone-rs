# Decision record: a RISC-V precompile backend is "not now"

Date: 13 Dec 2026

## Decision

A RISC-V precompile backend is recorded as "not now". Ethereum mode does not adopt it. There is no EIP number, so there is no row in `docs/spec/eip-status.md`. The reason is added to `docs/research/zkvm-stateless-guest.md` (section "Why deferred").

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules.
- No EIP schedules a RISC-V precompile backend. `EIPS/eip-7773.md` (Glamsterdam) and `EIPS/eip-8081.md` (Hegota) on `ethereum/EIPs` `master` at commit `c589aaac4f1efe01237401e7e0be517eda256ce3` list none.
- It matches the zkVM deferral: there is no prover consumer yet.

## What would reopen it

A fork that schedules such a backend, or a named prover consumer (see the zkVM research page). Then the EVM maintainer opens a new issue.

## Links

- `docs/research/zkvm-stateless-guest.md`
