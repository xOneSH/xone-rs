# Research: opt-in sender and deployer allowlists for private XDC networks and subnets (#2607)

Status: **design for review.** The scope is private networks and subnets only. XDC mainnet
(chain 50) and Apothem (chain 51) never get this; turning it on there would be a hard fork.
Implementation starts after this note is reviewed (issue workflow, step 2).

Model: the Avalanche subnet-evm allowlist precompiles, at avalanchego `c0deeb18`
`graft/subnet-evm`. The code is LGPL-3.0, so only its behaviour is described here and nothing is
copied.

## Today

- `--permissions.accounts <file>` (`crates/xone-node/src/permissions.rs`) is a local pool policy,
  Besu style. Block import ignores it. A validator with another file, or a block from another
  client, can include any sender.
- `crates/xone-builder/src/txpool/validate.rs` `denylist` checks the fixed XDC denylist on the
  pool side.
- No deployer allowlist exists. XDC-Subnet `5f9d7669` has only the fixed blacklist
  (`core/tx_pool.go` 590-596).

## Behaviour to copy (subnet-evm)

- Roles are stored in the precompile's own storage, one slot per address (key = the address
  left-padded to 32 bytes), with the value being the role:
  - 0 None (no slot)
  - 1 Enabled
  - 2 Admin
  - 3 Manager

  "Enabled" means role ≥ 1. An Admin may set any role. A Manager may only move an account
  between None and Enabled (`precompile/allowlist/role.go` `CanModify`).
- **Tx allowlist** (`0x0200000000000000000000000000000000000002`). When active, a transaction
  whose sender has no role fails as a consensus rule (`core/state_transition.go` 254-257). The
  pool refuses it too (`core/txpool/validation.go` 281-283).
- **Deployer allowlist** (`0x0200000000000000000000000000000000000000`). When active, a contract
  creation needs `tx.origin` to have a role, for top-level and nested creates alike
  (`params/hooks_libevm.go` 50-51).
- ABI (`IAllowList`):
  - `setAdmin(address)`, `setManager(address)`, `setEnabled(address)`, `setNone(address)`;
  - `readAllowList(address) returns (uint256)`;
  - a `RoleSet(role, account, sender, oldRole)` event.

  A setter called by an account that may not make that change reverts. A setter called in a
  static call reverts.
- Gas: one storage write per setter plus the event, and one storage read per `readAllowList`
  (subnet-evm `ModifyAllowListGasCost = WriteGasCostPerSlot`,
  `ReadAllowListGasCost = ReadGasCostPerSlot`, `precompile/allowlist/allowlist.go` 24-27). xone
  uses 20 000 and 2 100 (cold SSTORE / SLOAD) so the numbers follow the EVM schedule of the
  chain.
- Activation comes from genesis or from a timestamped upgrade entry, with initial admins,
  managers and enabled accounts (`precompile/contracts/txallowlist/config.go`).

## Design for xone

**Chain spec field** (custom genesis and `--chainspec` only; `crates/xone-chainspec/src/genesis.rs`):

```json
"xoneAllowlists": {
  "tx":       { "block": 0, "admins": ["0x…"], "managers": [], "enabled": ["0x…"] },
  "deployer": { "block": 0, "admins": ["0x…"], "managers": [], "enabled": [] }
}
```

- Each list is optional and switches on at its `block`. A later `"disable": <block>` entry turns
  it off; at that point the roles stay in storage and are no longer read.
- At the activation block, before the first transaction, the initial roles are written to the
  precompile's storage. The slot writes change the state root, so every node must agree on them.
- `ChainSpec` loading refuses the field when `chain_id` is 50 or 51, with an error naming the
  field. The built-in networks never carry it.

**Precompile** (`crates/xone-evm/src/precompiles.rs`): a stateful precompile at each of the two
addresses, registered only while its list is active. It reads and writes its own storage through
the EVM state, so journaling, reverts and the state root behave like an ordinary contract.

**Execution check** (`crates/xone-executor/src/tx.rs`):

- At the start of each transaction, while the tx list is active, a sender with role 0 makes the
  transaction invalid. The block is then invalid on import, as with a bad nonce; this is not a
  revert.
- While the deployer list is active, a create (top level, or `CREATE`/`CREATE2` at any depth)
  whose `tx.origin` has role 0 fails that create frame.
- Roles are read from the state as of that transaction, so an admin's `setEnabled` in
  transaction *i* lets the user transact from transaction *i + 1* of the same block.

**Pool check** (`crates/xone-builder/src/txpool/validate.rs`, next to `denylist`): refuse
admission when the sender's role at the head state is 0. Do the same for a create whose sender
has no deployer role. On each new head, re-check the pending transactions of senders whose role
changed, which the `RoleSet` logs of the block name.

**Exemptions**:

- XDPoS block-signing transactions (to 0x89) and randomize transactions (to 0x90) always pass
  both checks, as `permissions.rs` already does, so a validator without a role keeps sealing.
- The system transactions XDPoS applies at epoch switches pass as well.

**Interop rule**: every validator of a chain that sets `xoneAllowlists` must run a client that
implements it. A client without it would accept a block that xone rejects, and the chain would
split. `xone network` writes the field only when asked, and its generated README states this
rule. geth-XDC and XDC-Subnet do not implement it today.

## Tests for the implementation

1. A sender without a role is refused by the pool (`Error::NotAllowed`), and a block that
   carries its transaction fails import on every xone node.
2. An admin's `setEnabled(user)` transaction: the next transaction of `user`, in the same block
   or the next, is accepted.
3. A Manager cannot `setAdmin`; the call reverts and storage is unchanged.
4. An unlisted validator's 0x89 sign transaction is still accepted.
5. While the deployer list is active, a create by an unlisted origin fails, including a nested
   `CREATE2` from an enabled contract called by an unlisted EOA. A plain call by that EOA still
   works when only the deployer list is active.
6. A chain spec with the field and chain id 50 or 51 is refused at load.
7. Activation at block N writes exactly the initial roles, and the state root matches a fixture.

## Follow-ups (out of scope)

Fee manager, reward manager and native minter precompiles: separate items.
