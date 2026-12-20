# Decision record: ML-DSA-65 key custody through a remote signer, HSM and Secure Enclave

Date: 12 Dec 2026

## Decision

Close the custody issue with a reason. The survey part is done, and the lab remote-signer envelope with a custody stub is on main. What remains is "devnet accepts remote-signer votes" plus HSM or Secure Enclave custody (tasks T23 and T24). That work needs hardware on a named host, and nobody has named one. It also needs a remote-signer protocol decision. It is outside the authorized B0 scope, and Mainnet is on HOLD, so production custody has no consumer yet.

## Why

- Done: the HSM survey is `docs/plans/pq/hsm-survey.md`. The lab envelope and custody stub is `labs/pq/tests/pq_remote_signer.rs`.
- Owner rule: work an issue only if it adds value, otherwise close it with a reason. Nothing is left that can be done without hardware.
- Scope: the active scope is A0 and B0. B0 covers in-node leanXMSS and ML-DSA-65 lab profiles, restart, handoff and rotation. It has no remote custody. The PQ decision record says: no default profile, Mainnet HOLD.
- Upstream: Ethereum mode is byte-exact with Ethereum and follows only what Ethereum schedules. No scheduled Ethereum fork and no item in the pinned Hegota devnet-0 scope asks for remote signer custody. So there is no upstream pull. This is an XDPoS lab matter only.
- A devnet 5051 run is not evidence, so a devnet vote test would not change this.

## What would reopen it

- B0 completes, and
- the owner names an HSM-equipped host, and
- the remote-signer protocol is decided.

## Links

- `docs/plans/pq/hsm-survey.md`
- `labs/pq/tests/pq_remote_signer.rs`
- `docs/plans/pq/validator-signer-spec.md`
