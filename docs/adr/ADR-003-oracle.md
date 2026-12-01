# ADR-003: Oracle

* Status: **Proposed.** Recorded after the fact from the rebuild plan (B4); the ADR record and acceptance issue. The code already follows it.
* Date: 2026-11-14
* Follows: `conformance/PIN` (geth-XDC `6fc8e8c2088b7f18264f5663036669d04fa7becf`), `conformance/exporter/`, `conformance/vectors/`, `conformance/harness/RUNS.md`.

## Decision

1. **The oracle is geth-XDC at one pinned commit.** The pin is one line in `conformance/PIN`. A change of the pin is its own pull request and runs every vector again.
2. **Golden vectors, written by pinned Go programs.** Go programs under `conformance/` (`exporter`, `vectors/evm/oracle`, `negative-gen`) read the archive node `$XONE_ARCHIVE_SSH` and the pinned geth code and write files under `conformance/vectors/`. The Rust tests read those files. A vector is never edited by hand.
3. **No FFI.** The Rust client does not link geth. A mismatch is a defect of one side, found by diff against the vector, and fixed in `crates/`.
4. **Replay on own state.** The harness (`conformance/harness`) re-executes blocks on the candidate's own accumulated state and compares independently computed roots. Replay on the oracle's prestate is diagnostic only (Revision 1 wording of G1).

## Why

An oracle that shares code with the candidate hides shared bugs. A sidecar of pinned Go programs gives the exact bytes of geth without linking it. A single pin makes a result repeatable.

## Consequences

- A rule has a `spec/` page with the geth `file:line` at the pin.
- Gate results record range, mismatches and commit in `conformance/harness/RUNS.md`.

## Owner acceptance record

To accept, the owner replaces the Status line at the top with `Status: **Accepted**, <date>, <owner>` and fills this block. Until then the ADR is Proposed. Nobody but the owner changes the status line. If the owner refuses, this block names the issue that re-opens the decision.

| Item | Proposed value | Owner entry |
| --- | --- | --- |
| Oracle | geth-XDC at the commit in `conformance/PIN` | accept / reject: ______ |
| Vectors by pinned Go programs, no FFI | yes | accept / reject: ______ |
| Signed | | name, date: ______ |
