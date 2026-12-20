# Dormant backup record in a plain-EVM contract account (lab)

Prototype of `docs/pq/proposals/dormant-backup.md` section 3 as one contract account. Lab only: nothing here
ships, no fork row, no wire byte, and no reserved or never_active xOne id is used (the contract refuses ids
0, 1, 2, 3, 4 and 6 and every id except two lab labels, `0xFE01` for the hash family and `0xFE02` for the
lattice family).

| File | What |
| --- | --- |
| `account.runtime.hex` | runtime code, written by `../../dormant_backup/gen.py` (the test pins its keccak256) |
| `cases.json` | per case and step: caller, calldata length and keccak256, result (`ok` or the named revert), gas used; and the account's storage at the end |

```
python3 -I labs/pq/dormant_backup/gen.py write labs/pq/testdata/dormant-backup/account.runtime.hex
cargo test -p pq-lab --test dormant_backup -- --ignored write_fixtures --nocapture   # rewrites cases.json
cargo test -p pq-lab --test dormant_backup
```

## Rules checked (each is a test in `labs/pq/tests/dormant_backup.rs`)

- Record: `commitment = keccak256(alg_id (2 bytes) || pk)`, one per family (lattice slot `0x10`, hash slot `0x12`).
- First write final; a later different write for the same family leaves the commitment and sets only `contested_at` (slot `0x11` or `0x13`, the block number). The same value again changes nothing.
- The registration digest holds the chain id, the account, the alg id, the commitment and the account nonce. A call naming another chain reverts `WrongChain`; a signature made for another chain reverts `NotOwner`.
- A write counts only if the owner's own secp256k1 signature recovers to the owner. A delegate's signature, or the owner address with no signature, reverts `NotOwner`.
- The reveal has its own nonce (slot `4`), so a classical payment or write that lands first cannot invalidate a reveal signed earlier. A call too short to hold a signature reverts `BadSignature` (or `WrongKey`), never halts.
- Permanent only: there is no entry point that replaces or removes a commitment (any other selector reverts `BadSelector`); after the switch a write reverts `NotClassical` and a second reveal `AlreadyPQ`.
- Rotation = the account switches its signing key from ECDSA to the revealed PQ key; recovery = that reveal after the ECDSA key is lost. The reveal and the later PQ payments are checked by the lab leanSPHINCS EVM verifier (`../lean-sphincs/README.md`).
- Named reverts used: `WrongKey` (pk does not hash to the commitment), `NoRecord` (no record in that family), `NoVerifier` (lattice family has no verifier in the lab), `UnknownAlg`, `ZeroCommitment`, `BadSignature`, `NotOwner`, `WrongChain`, `NotClassical`, `AlreadyPQ`, `BadSelector`.

## Gas (lab, not a performance claim)

Method: `cargo test -p pq-lab --test dormant_backup -- --ignored write_fixtures --nocapture`; each step is one
transaction run in memory under the Bogota rules of this client (`revm` through `xone_evm`), gas is the
transaction's gas used as the harness reports it. Host: one Linux 6.8 machine, Intel Xeon E-2176G, 12 threads,
unoptimised test build (gas does not depend on that). Measured on the main branch tip of 7 Dec 2026 plus this change (the commit is recorded in the pull request).
One run; gas is deterministic here.

| Step | Gas used |
| --- | --- |
| first write of a hash-family commitment (two new storage slots: the record and the nonce) | 248,165 |
| first write of a lattice-family commitment (one new slot; the nonce slot already set) | 150,280 |
| later different write (sets `contested_at`) | 152,385 |
| the same commitment written again (no change) | 42,236 |
| classical payment from the account, record present | 51,593 |
| reveal of the committed key (PQ signature in calldata, lab verifier; includes the first write of the reveal-nonce slot) | 614,026 |
| PQ-signed payment after the switch | 514,520 |
| revert before or after the verifier (e.g. `WrongKey`, `BadSignature`) with a PQ signature in calldata | 514,520 |
| revert of a short ECDSA call (`NotOwner`, `WrongChain`, `UnknownAlg`) | 27,352 |

Per flow (sum of the transactions that succeeded; reverted attempts are listed in `cases.json`):
rotation 1,428,304 (write, classical payment, reveal, PQ payment); recovery 1,376,711 (write earlier, reveal, PQ payment).

The figure is the same 514,520 for every call that carries a full PQ signature, whether it reaches the
verifier or reverts first, so for these calls it looks set by the calldata size under these rules. That
reading is not checked here. The gas of the verifier call alone is in `../frame-account/README.md` and the
lab results; it is not repeated here.

## What this does not show

- It is not the protocol record: nothing reads it from state, no cutoff rule, no emergency fork, no transaction type `0x50`. Section 8 items on the cutoff and the forged first record are untouched.
- The account authenticates by signature inside an ordinary call, not as an EIP-8141 frame account; no frame transaction runs here, and no state root is compared, so no second client agrees with it.
- The two algorithm ids are lab labels. The EVM verifier is leanSPHINCS, whose parameter set is provisional; the lattice family has no verifier in the lab, so a lattice commitment can be written but not revealed.
- Not audited. No claim about security, quantum resistance or performance.
- A first record forged before a key break stays final (section 3, rule 5); the prototype has no seed-proof rule.
