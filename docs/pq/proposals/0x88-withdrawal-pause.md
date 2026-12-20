# Pause of 0x88 withdrawals (design note)

Status: design note only. No code, no fork height and no fork row exist. The row would be `Unscheduled`. The owner decides whether to use it. It does not activate anything.

## 1. Problem

The masternode voting contract at 0x88 authorises its paths by `msg.sender`, so by secp256k1 transaction signatures (`../inventory.md` row T19). The owner key controls `resign` and `withdraw`. Voters' keys control `unvote` and `withdraw`. These keys are exposed at their first transaction. If a secp256k1 key becomes forgeable, or one is stolen, an attacker can resign a candidate and withdraw its stake after the contract delay. The stakes are among the highest-value targets on the chain.

The access-control logic of 0x88 is unknown to us: the pinned geth-XDC tree has no Solidity source for it (row T19). Everything below that touches contract behaviour is an assumption to check against verified source or the deployed bytecode.

## 2. Facts this note relies on

- Vote path. The node keeps both signed votes of an equivocating signer locally. The pool drops the second vote and does not report it (`spec/consensus/v2-bft-vote-path.md`, "Not covered").
- Forensics. geth's vote-equivocation proof (`DetectEquivocationInVotePool`, `ProcessVoteEquivocation`) is not produced (`spec/consensus/v2-forensics.md`).
- Registry. The masternode set comes from 0x88 state (row T19, "y" in the consensus column).
- Upgrade. Fork blocks are constants in the client; there is no on-chain activation mechanism (row T21).

## 3. Proposal

A prepared fork row, `Unscheduled`, with a rule: for a bounded number of epochs after its activation, a call to 0x88 `withdraw` is refused. All other paths keep working. The row would be a consensus change in the execution layer, because the call result changes for the same state.

- No height. The row exists as a design only; no row is added to any chain spec or code.
- Use is an owner decision. The monitor canaries in `../apothem-activation.md` section 8.1 are planned inputs to that decision and do not start it.
- geth-XDC must carry the same rule. A node that does not would reach a different state on the first refused `withdraw` and fork off, so the row needs both clients and the same activation epoch before any use.
- A release that carries the row with no height changes no state until the owner sets a height.

## 4. Open questions for the owner

1. Epoch bound. How many epochs? Too short gives no time to react; too long locks honest owners out of their stake. No number is proposed.
2. Boundary behaviour. Does the pause start at an epoch start (as other governed rows do) or at a block? Is a `withdraw` in the activation block refused? What is the exact last paused block?
3. Pending withdrawals. A `resign` before the pause starts a contract delay. Does a withdrawal that is already due when the pause starts wait, or is it paid? Does the contract delay run during the pause?
4. Interaction with `resign` and `unvote`. Are they still allowed during the pause, so that an owner can leave the set? Or is a resign during the pause a signal of an attack to record? An attacker could use the open paths to start the delay for a later withdrawal.
5. Unpausing. Does the pause end by itself at the bound, or can the owner end it early or extend it? An extension needs another row. Who decides, and how is the decision made known to operators?
6. Contract behaviour. A refused call needs a defined result (revert, or the call is not included). This depends on the 0x88 code, which is unknown to us.
7. Second client. The same rule in geth-XDC, with shared vectors, before any use.

## 5. Not decided here

The epoch bound, the height, the activation epoch and whether to use the row. No performance, security or quantum-resistance claim is made by this note.
