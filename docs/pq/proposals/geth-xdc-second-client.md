# Proposal text for the geth-XDC maintainers: a second client for the PQ specification

**Status: not sent. Who sends it is owner decision D-8.** This file is a draft text. It changes no code, no consensus rule and no wire byte, and it activates nothing. Nobody has contacted the geth-XDC maintainers with it. Before it is sent, the owner decides the sender, the channel and the final wording.

Pins: XinFinOrg/XDPoSChain `03a7b9fcc2f1` (geth-XDC reference); xOne `main` of 2026-12-07.

## Text

Subject: a draft specification for post-quantum votes, QC and TC, and a request for a second client

Hello,

xOne is an XDC execution client written in Rust. We are working on groundwork for post-quantum signatures on XDC. This is research and lab work. No post-quantum rule is active in any xOne release, there is no fork row for any network, and we have no date or height to propose.

**Why we write to you.** A change to the signatures of votes, timeouts, QC or TC changes block validity. A client that does not implement it rejects the first block that carries it and leaves the network. One client therefore cannot activate such a rule alone. We want the rule written down in a client-neutral form, and checked by a second, independent implementation, before anything runs on a shared network.

**What is in your code today.** At the pin above, vote signers are recovered with `ecrecover` (consensus/XDPoS/utils/utils.go:55-63 and consensus/XDPoS/engine_v2/engine.go:1000). The reference has no post-quantum rule, so any such rule would be new code on your side too.

**What we have written.** Three draft pages, marked DRAFT, with no fork row and not active on any network:

1. Votes, timeouts, QC and TC: byte layouts, signing domains, the hybrid signature encoding (a 65-byte secp256k1 signature followed by an ML-DSA-65 signature of 3,309 bytes), the low-S and `v` rules, strict decode, and a table of failure cases with results (`spec/consensus/pq-votes-qc-tc.md`).
2. The role-key registry: address, record layout, slot derivation, validity rule, and the rule for an unknown algorithm id (`spec/consensus/pq-registry.md`). The register, rotate and revoke interface is not yet defined.
3. The PQ transaction type: envelope, modes, signing bytes and failure cases (`spec/execution/pq-tx.md`).

Each page lists its gaps, including the domain bytes and interfaces that are not yet assigned.

**What we ask.**

1. Read the three pages and tell us where they are unclear, wrong or impossible to implement in geth-XDC.
2. Tell us whether the geth-XDC maintainers would implement the rule in principle, and what you would need first (a vote on scope, an audit, a reference vector set, a devnet).
3. If yes, run the vectors against geth-XDC when we publish them, and tell us which cases differ. Vectors are currently Rust tests only. An exported file with the commit of the oracle that produced it is not done yet.
4. Name a contact for the specification, so that a change to the text goes to both clients.

**What we do not ask.** We do not ask you to schedule, activate or ship anything, and we do not ask for a fork height. The first activation we describe is hybrid only: both signatures must verify, so a vote is never weaker than its ECDSA part. That is a design choice recorded in our notes; we make no claim about the security of the schemes, and the post-quantum libraries we use in the lab have not been independently audited.

**Open points we know about.** The byte cap for a certificate; the header format for nodes that do not know the new rule; the domain tag of the transaction; the interface of the registry; and the way a mixed network behaves between the first release and the activation height.

**Next step on our side.** After your first reaction we would export the vectors with the oracle commit, review the specification text with you, and plan a run of both clients on a private devnet with a mixed client set.

Thank you for reading.

## Notes for the owner (not part of the text)

- D-8 also covers who writes the specification and who governs XDC rule changes ([governance-activation.md](governance-activation.md) open question 1).
- The text names no private issue, pull request or host. Check it again before sending.
- The spec pages: `spec/consensus/pq-votes-qc-tc.md`, `spec/consensus/pq-registry.md`, `spec/execution/pq-tx.md`. They live in this repository's `spec/` tree; if that tree is not shared with the recipient, attach them.
- Not done: vector export, specification review, the two-client vector pass.
