# ADR-001: Language of the core

* Status: **Proposed.** Recorded after the fact from the rebuild plan (B4, R1 to R5, Revision 1); the ADR record and acceptance issue. The code already follows it.
* Date: 2026-11-14
* Follows: `Cargo.toml:3` (Rust workspace), `rust-toolchain.toml`.

## Decision

1. **The core is Rust.** Execution, state, consensus, sync, networking and the node are Rust crates of one workspace (`crates/`).
2. **Go is the oracle and the fallback core.** geth-XDC at the pin of `conformance/PIN` is the reference for every rule. If Gate A had failed, the core would have stayed Go on geth packages (plan R5, option d). No gate of the gate DAG is closed yet; the fallback is not in use.
3. **No Go or C code inside the shipped binary.** Go programs live under `conformance/` and run on an analysis host. No C or C++ EVM through FFI (conduct rule C13, `CONTRIBUTING.md`).

## Why

One memory-safe language for the parts that hold keys and money; one reference that is independent of the code under test. A Rust core that shares no code with geth finds geth defects (`docs/security/audit-map.md`). The cost is a second implementation of every rule, paid for by the vectors of ADR-003.

## Consequences

- A dependency of the core is a Rust crate with a pin (ADR-002).
- A rule that only Go implements is read from geth source with `file:line` in `spec/`, then written again in Rust.

## Owner acceptance record

To accept, the owner replaces the Status line at the top with `Status: **Accepted**, <date>, <owner>` and fills this block. Until then the ADR is Proposed. Nobody but the owner changes the status line. If the owner refuses, this block names the issue that re-opens the decision.

| Item | Proposed value | Owner entry |
| --- | --- | --- |
| Language | Rust for the core; Go as oracle and fallback | accept / reject: ______ |
| No Go or C in the shipped binary | yes | accept / reject: ______ |
| Signed | | name, date: ______ |
