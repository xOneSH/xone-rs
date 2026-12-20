# Chain PQ policy (`xonePqPolicy`)

The network owner names the post-quantum rules of a chain in one genesis `config` row. The node
checks the row against the scheme table of its own build (`xone_primitives::pq_scheme::SCHEMES`)
when it loads the genesis. A node that does not know a scheme the row names refuses to start. It
does not start and then refuse that scheme's transactions later, which would split the chain.

Status: steps W1, W2, W7 (check and status) and W8 (tests) of the policy work. The consensus switch
at a fork height (W4), the masternode key registry (W5) and the readiness gate (W6) are not built.
No built-in network carries the row.

## The row

```json
"xonePqPolicy": {
  "version": 1,
  "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
  "accounts":  { "schemes": [2, 3], "mode": "hybrid" },
  "minCategory": 3,
  "activation": { "registration": 1800, "hybrid": 3600, "pqOnly": null }
}
```

Every field is required. Only `activation.pqOnly` can be absent, and absent is the same as null.
An unknown field or value is refused.

## Rules checked at load (fail closed)

| Rule | Refusal |
|---|---|
| Chain id 50 or 51 | Refused in every build until the owner lifts the Mainnet hold or the Apothem embargo for it. |
| Build features | Refused in a build with neither `pq-devnet` nor the lab profile feature, because that build cannot enforce the row. |
| Ethereum rules, or a genesis paired with a `--chainspec` table | Refused. |
| `version` | Only 1. A policy change is a new fork entry with a new version. It is never an edit in place. |
| Scheme ids | Every id in `consensus` and `accounts` is in this build's table. If not, the error names the id. |
| Stateful scheme | Refused in `accounts`. leanXMSS (id 6) must never sign twice at one leaf. |
| `minCategory` | 1, 2, 3 or 5. Every scheme in the row has a NIST category at or above it. |
| No NIST category | leanXMSS has no category, so a policy refuses the `ecdsa+leanxmss` pair. Allowing it is an owner decision. |
| `accounts.schemes` | At least one id, strictly ascending, no repeats. |
| `pqOnly` | Refused as a mode and as a height until the owner decides on a PQ-only stage. |
| `aggregate` | Only `none`. The node has no aggregate prover or verifier. |
| Heights | `registration` and `hybrid` fall on epoch starts. `registration` is above the V2 switch block, and `hybrid` is at least two epochs after `registration`. |
| Other `xonePq*` keys | Any `config` key that starts with `xonePq` and is not a row this build reads stops the load. A later row is never skipped silently. |

A build released before this row does not know the key and skips it. Only builds that carry this
check enforce the row.

## `policyHash`

`policyHash` is keccak256 of the canonical encoding, with all integers big-endian:

```text
"xonePqPolicy" || u32 version || u16 consensus scheme id || u8 consensus mode || u8 aggregate
|| u16 n || n x u16 account scheme id || u8 accounts mode || u8 minCategory
|| u64 registration || u64 hybrid || u8 has_pq_only || [u64 pqOnly]
```

Modes are 0 for hybrid and 1 for pqOnly. Aggregate is 0 for none and 1 for leanVm. JSON key order,
spacing and number spelling do not change the hash. The test
`the_canonical_encoding_and_policy_hash_are_pinned` pins the hash of the example row above.

The hash is not part of any signed consensus message. The vote preimage still binds the chain, the
genesis, `forkId`, `profileId` and `keysetHash`, so the existing vectors keep their bytes. The
hash binds the policy to the chain in three places:

- the datadir marker (`xone.pq_policy`, schedule version 8). A changed policy on an existing
  datadir is a schedule change. It is refused at or after its registration height, and before that
  height it needs `--chainspec.update` as any other row does.
- RPC `xdc_pqPolicy`, which returns the row, `policyHash` and the head, or null.
- `xone pq status`, which shows the policy line under the block line.

## What it enforces now

- **Type `0x50` transactions** (`pq-devnet` build, from `registration`, and only where `pqTxBlock` has
  also been reached): the pool and block execution refuse a scheme id outside `accounts.schemes`.
  Below `registration` the scheme table decides. The datadir records the row from the same height,
  so a change below it never alters how a stored block is judged. Both use one check in
  `xone_executor::pq_devnet`, which runs before any PQ verify. A mode 1 transaction from an
  account registered under a scheme outside the list is refused too.
- **Consensus profile** (lab profile build): an `xonePqProfileLab` row beside the policy
  must name the same pair. The profile is the lab form of the policy's consensus pair.
- **Not enforced**: the PQ verify precompiles from `pqBlock` still verify every id of the table.
  Restricting them is a separate owner decision. The activation heights are checked and hashed,
  but nothing switches at them yet (W4).

## Tooling

- `xone pq policy-check <genesis.json>` runs the start-up check in every build and prints the
  `policyHash`. It exits 1 with the reason when the node would refuse the row.
- `xone pq status` and `xdc_pqPolicy` are described above.
