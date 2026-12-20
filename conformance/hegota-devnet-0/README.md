# hegota-devnet-0 Ethereum parity runner

Lab and test code only. One manifest (`manifest.toml`) and one runner (`parity.py`) for the
Ethereum `hegota-devnet-0` profile. No XDC network reads them. EIP-8355 stays out of Ethereum mode:
the runner refuses a manifest that turns it on.

```text
python3 conformance/hegota-devnet-0/parity.py run --out /var/tmp/hegota-receipt [--xone BIN --fixtures DIR]
cd conformance/hegota-devnet-0 && python3 -m unittest discover -s tests
```

## Statuses

| Status | Meaning |
|---|---|
| `pass` / `fail` | An executed check: a fixture run by `xone evm blocktest`, or a pinned digest that differs |
| `blocked` | A named input is missing: fixture release, image, genesis, container runtime, or the xOneRS request builder |
| `source-read` | Upstream bytes or text agree with the pin. Never an interop pass |

Every upstream test function at the pinned commit is one row. No row is skipped.

## What the rows check

- Contracts: the validator and builder predeploy bytes from `ethereum/sys-asm`, the EELS deploy
  file and the EIP-8483 text are byte-identical and match the pinned SHA-256. The EELS fork file
  carries the pinned address and request type.
- Fixtures: the upstream test source matches its pin and each function exists. A function runs only
  when the manifest pins a fixture release and xOneRS builds the EIP-8483 requests.
- Comparison: reference EL against xOneRS, both paired with the same CL, before the fork and at
  activation, with empty and nonempty queues. Those rows stay blocked. A local pairing of xOneRS
  with one consensus client, one EIP-8483 registration, and the requests hash is
  `receipts/pair-eip8483-2026-12-16.md`.
- Dependencies: the [leanVM dependency check](../../ci/check-leanvm-deps.py) checks that xOneRS
  takes only the leanXMSS and Keccak packages from leanVM. This local row records whether the
  package boundary passes. Aggregation measurements require a separate lab run.
- Clients: the `hegota-devnet-0` image tag digests. A pinned digest is `source-read`: the image was not run.

## Same-address wallet campaign

`receipts/same-address-wallet.md` records one lab run of a migrated, same-address leanSPHINCS wallet through ten stages on three nodes (two xOneRS databases and one independent client), driven by `labs/pq/e2e/same_address_wallet.py`. Lab, Ethereum profile, one wallet; no XDC claim.

## Pin drift: devnet notes read on 11 Dec 2026 at 14:13 IST

The notes (`https://notes.ethereum.org/@ethpandaops/hegota-devnet-0`, `/download` form) were read at
14:13 IST on 11 Dec 2026. That copy is committed as
`notes/hegota-devnet-0-2026-12-11-1413IST.md` (16,995 bytes), and its SHA-256 is
`devnet_notes_sha256` in `manifest.toml`. Nothing here says what earlier revisions of the notes
contained; they have been edited since the first read.

Against the notes as read at that time:

- The notes pin EIP-8483 at `spec@03b1c726`, the same text as `eip8483_commit`. The manifest
  keeps `05c188b0` as `eip8483_notes_commit` so that a re-pin can be diffed.
- The notes give validator `pq_data` as 72 bytes and builder `pq_data` as 36 bytes, and the provisional
  predeploys `0x0000A087E18201ADFAB5F03B33CB571F7E158344` (validator) and
  `0x00001d225e8c1148b8f9C412a514727f9808ee20` (builder). The manifest carries the same values from the
  EELS fork file.
- The notes as read at 14:13 IST still list the EELS pull request for EIP-8483 as open at
  `4463bdd`. It was merged into `eips/bogota/eip-8483` at 22:57 UTC on 10 Dec (04:27 IST on 11 Dec),
  merge commit `a8fb5d46`. Read again through the GitHub API at 15:02 IST on 11 Dec: the pull request is
  merged, the head of that branch is `a8fb5d46`, which is `eels_commit`, and the `sys-asm` pull request is
  still open at `fa4dbd67`, which is `sysasm_commit`.
- The live notes, read again at 15:02 IST (17,309 bytes, a different SHA-256), now list that pull request as
  merged at `7feee2ce`. That is the head of the pull request, not the merge commit `a8fb5d46` the
  manifest pins, so a re-pin should not count it as drift.
- The latest commit on EIPs master that touches `EIPS/eip-8483.md` was `03b1c726` at that read; it is now `c589aaac` (see Re-pin of 12 Dec 2026).
- The EELS reference-spec version in the test package (`5f4a00dd`, not the EIP pin) was read earlier
  on 11 Dec and not re-read at 14:13 IST.

Re-pin all rows when the `hegota-devnet-0` fixture release and genesis are published.

## Re-pin of 12 Dec 2026

Raw EIP text read at both commits; the previous values stay in `manifest.toml` as `*_previous`.

- EIP-8483 `03b1c726` to `c589aaac`: one added section, *Block access list size*. A full dequeue adds up to
  5,125 EIP-7928 items (validators) and 4,101 (builders), 9,226 in one block, with no block gas. That can pass the
  item buffer `ITEM_COST` leaves for system contracts, and `bal_items <= block_gas_limit // ITEM_COST` is a block-validity
  rule. Builders must leave room while a backlog drains. Early feasibility checks on `storage_reads` must allow the
  unpaid system-call reads. xOneRS already enforces the cap in `crates/xone-executor/src/lib.rs`
  (`AccessListTooLarge`). The builder change is in the follow-up of 13 Dec 2026, below.
- EIP-7851 `3e077bf4` to `7620737a`: (a) one transaction can install `0xef0100` by EIP-7702 authorization, sweep funds and
  run `SETSELFDELEGATE`; a top-level revert rolls back the sweep and the pending update and the account keeps
  `0xef0100`. (b) Wallets must not run `SETSELFDELEGATE` unless the new delegate can authorize spending without the
  account's protocol-level ECDSA authority; with EIP-8151 active, `ecRecover` returns empty output for a `0xef0101`
  account unless the account vouches for the exact `(hash, v, r, s)` input, so a wallet that checks only its one-time key
  through `ecRecover` locks its funds. Case `H0-7851-03` records that as an expected failure of that wallet pattern.
- `[[case]]` rows (`H0-8483-BAL-01..03`, `H0-7851-01..03`) carry stable IDs and the expected result. A row with
  a `test` passes or fails under `--run-cases`; a `finding` row is `source-read`. None is skipped.
- Reference EL digest now `sha256:7a4400eb...` (21,200-gas, 36-byte-key profile); the earlier `18e6a2c3...` is `digest_previous`.
- EIP-8141 and `ethereum/lean-sphincs` pins added. Open drafts are listed in `[[draft]]`, not implemented.
- Engine API row is `blocked`: no paired run has recorded the method versions the consensus client sends.
- Next reads: the ACDT call (14 Dec) and the ACDE call (17 Dec); re-read all pins after each.

## Follow-up of 13 Dec 2026

- Fixture release `tests-hegota-devnet@v0.1.0` read (sha256 matches `release_sha256`). The lowest block gas limit in
  `eip8483_pq_material_registration` is 141,999: the `below_cap` case of `bal_dequeues_at_item_cap.json`
  (cap 70 items, the block is invalid). Its `at_cap` case is valid at 142,000.
- `H0-8483-BAL-01`: a block that drains a full validator and a full builder backlog is refused at 141,999. The
  executor test `hegota_bal_dequeue.rs` runs that block (stand-in registration contracts that read 5,124 and
  4,100 slots) and checks the accept and refuse edge at 2,000 gas per item.
- `H0-8483-BAL-02`: the Engine API payload build halves the body when the executor refuses it with
  `AccessListTooLarge`. Before, a pool that filled the item cap while a backlog drained made the build fail.
