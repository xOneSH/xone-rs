# Decision record: where the 7188434f frame profile goes (frame profile issue)

Date: 12 Dec 2026. Decider: Opus, under the 12-07 owner delegation. Status: decided.

## Decision

Option (c). Delete the `7188434f` frame profile and archive its EIP-8250 and EIP-7906 vectors under `conformance/` with the pin. The matrix recommendation (b), a follow-on profile slot, is not taken. The profile deletion list is amended so it also deletes the `NONCE_MANAGER` handling, the `nonceKeys` parameter of `eth_getTransactionCount`, the pool keyed-nonce rules and `Mode::Assert`. Mode 5 stays reserved for EIP-8288, as the matrix records. Nothing else in this record changes `Hegota0` behaviour or any expected root.

## Why

- Owner rule: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. A Draft EIP outside a scheduled fork or the pinned Hegota devnet-0 scope is not adopted.
- EIP-8250 (keyed nonces), EIP-7906 (assertions), EIP-8272 (recent roots) and EIP-8288 are Drafts. None is in Hegota devnet-0. EIP-8272 also depends on the open draft ethereum/EIPs#12822.
- The pinned EIP-8141 text `2a8d5a46` requires `nonce_keys` to be empty and has no assertion mode. A follow-on slot would carry behaviour that the pinned text forbids.
- Keeping that code in a slot adopts unscheduled drafts. It also leaves code that can be selected by mistake, the concern in the deletion plan.
- Git history keeps the code. The archived vectors keep the hashes. Both are enough when a fork schedules these EIPs.

Pinned texts:
- https://github.com/ethereum/EIPs/blob/2a8d5a46/EIPS/eip-8141.md (current pin)
- https://github.com/ethereum/EIPs/blob/7188434f/EIPS/eip-8141.md (older text, ethereum/EIPs#12714)

## What would reopen it

- A scheduled fork or a Hegota devnet scope that includes EIP-8250, EIP-7906, EIP-8272 or EIP-8288.
- A change to the pinned EIP-8141 text that allows non-empty `nonce_keys` or adds an assertion mode.
- An owner decision to follow a draft ahead of Ethereum.

The work then starts from the archived vectors and the git history, on the new pin.

## Links

- Parent: the Hegota PQ adaptation tracker. Related: the profile deletion plan and the EIP-8288 issue.
- Matrix: `docs/pq-ethereum/frame-profile-matrix.md` (merged with the frame profile matrix proposal).
- The PQ decision record and the active A0/B0 scope hold in the docs under `docs/pq-ethereum/`.
