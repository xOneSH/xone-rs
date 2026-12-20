# Timeline inputs: X, Y and Z

This page lists inputs. It sets no date, adopts no forecast and starts no activation. Activation rules are in [proposals/governance-activation.md](proposals/governance-activation.md). Every outside statement is not verified by us.

## Terms

Mosca's inequality asks whether a migration finishes in time: `X + Y < Z` must hold. The Dutch PQC Migration Handbook (AIVD, CWI, TNO, 2nd edition, December 2024, section 3.1 and Table 3.1) uses it. The handbook is not binding. Source: https://publications.tno.nl/publication/34643386/fXcPVHsX/TNO-2024-pqc-en.pdf (read 2026-12-07 through the issue record; not verified by us).

- **X**: how long a surface must stay protected.
- **Y**: how long XDC needs to migrate that surface.
- **Z**: how long until a machine that can break ECDSA exists.

## X, per surface

X is an assumption, one per surface. This page states none as a number. The last column is the row of [threat-model.md](threat-model.md) section 3 that says how long the exposure lasts.

| Surface | Why X is long or short | Source in the threat model |
|---|---|---|
| Accounts | A key is public from the first transaction. The window is "Permanent for every exposed account". | Section 3, row "Transaction signatures" |
| Validator votes and QC | Vote keys are exposed at every seal. A QC of old epochs stays believable as history. | Section 3, rows "V2 block proposer signature" and "V2 vote and QC", and section 4 item 3 |
| Timeout certificates | Bound to round and gap only. Not chain specific. | Section 3, row "V2 timeout and TC", and section 7 |
| Transport | A recorded handshake can be attacked later, for confidentiality only. | Section 6 |

## Y, inputs only

Y is not summed here. The items below are inputs for a later estimate by the owner.

1. **Author estimates.** None are recorded in public documents. The design documents list work items, not durations.
2. **Epoch lengths.** [apothem-activation.md](apothem-activation.md) section 2 puts each fork row at an epoch start and requires a registration window `W` of at least 2 epochs, with the length of `W` left to governance. The Apothem epoch is 900 blocks, as that document states.
3. **Past XDC mainnet forks.** Only forks with both a sourced public release date and a sourced activation block are listed. Each row is one input. Rows are not added up.

| Fork | Release date | Release source | Activation block | Activation block source | Activation date |
|---|---|---|---|---|---|
| EIP-1559 and Cancun support | 2026-01-07 (release `v2.6.8`) | https://github.com/XinFinOrg/XDPoSChain/releases/tag/v2.6.8 (GitHub release record, read 2026-12-07) | 98800200 | The same release note ("hardfork block 98800200"), and `eip1559Block` in `crates/xone-chainspec/generated/forks.json` | Not sourced here. It needs the block timestamp from a node and the choice of release date is the owner's. |

Other past mainnet forks are not listed: no release note read for this page gives both a release date and an activation block for them. This is a gap, not a result.

## Z

Open. No forecast is adopted.

The table in [threat-model.md](threat-model.md) section 1 is an input for scale only. A resource estimate is not a date. Dates from NIST IR 8547, the UK NCSC, the US federal executive order and the Singapore CSA are migration milestones for their own audiences. None is a forecast of Z. XDC is not bound by them ([standards.md](standards.md) section 6).

## Open for the owner

- Approve or change the evidence rule in [proposals/governance-activation.md](proposals/governance-activation.md) section 5a, and name who may declare an emergency (section 6, item 5 of that document).
- Choose which past forks count as Y inputs, and which date is the release date.
- Decide whether any XDC date is ever stated. This page states none.
