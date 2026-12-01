# ADR-006: Snapshot distribution

* Status: **Proposed.** Recorded after the fact from the rebuild plan (B4); the ADR record and acceptance issue (trust binding: the authenticated bootstrap anchor issue, HTTPS fetch: the HTTPS snapshot import issue). The format is on main; the HTTPS fetch is not.
* Date: 2026-11-14
* Follows: `spec/bootstrap/snapshot-format.md`, `spec/bootstrap-anchor.md`, `docs/ops/snapshot.md`.

## Decision

1. **A snapshot is a file with a manifest.** The manifest holds the hash of every part. The same state gives the same bytes, so a publisher can name a snapshot by its hash (`spec/bootstrap/snapshot-format.md`).
2. **HTTPS plus a hash-pinned manifest.** The file travels over plain HTTPS from any mirror; trust does not come from the mirror.
3. **The manifest is bound to an anchor.** A file hash proves bytes, not the chain. The importer checks chain id, genesis hash, checkpoint, state root and the proof that the checkpoint is canonical (a QC and a 3-chain above it for V2, seals above it for V1) before it opens the state (`spec/bootstrap-anchor.md`). The operator gives one pin in a pins file (`docs/ops/snapshot.md`).
4. **No archive call during import.** An imported node never reads an archive to finish its state.

## Why

Mirrors are cheap and untrusted; a pin plus an anchor check is small and decides trust in one place.

## Consequences

- A snapshot of the wrong chain or a forged state is refused with a typed error.
- The built-in HTTPS fetch and the published pin list are open work.

## Owner acceptance record

To accept, the owner replaces the Status line at the top with `Status: **Accepted**, <date>, <owner>` and fills this block. Until then the ADR is Proposed. Nobody but the owner changes the status line. If the owner refuses, this block names the issue that re-opens the decision.

| Item | Proposed value | Owner entry |
| --- | --- | --- |
| HTTPS plus hash-pinned manifest | yes | accept / reject: ______ |
| Manifest bound to the anchor of Revision 1 section 6 | yes | accept / reject: ______ |
| Signed | | name, date: ______ |
