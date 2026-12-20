# Post-quantum JSON-RPC reference

Use positional JSON-RPC parameters. The listener must enable the namespace in the table.
These methods are for testing and integration. Treat fields and placeholder gas values as provisional.

| Method | Namespace | Build requirement |
|---|---|---|
| `eth_getPqAccount` | `eth` | `pq-devnet` |
| `eth_getPqPrecompiles` | `eth` | `pq-devnet` |
| `eth_getPqRoleKey` | `eth` | `pq-devnet` |
| `XDPoS_getPqSchedule` | `xdpos` | Default or `pq-devnet` |
| `xdc_pqPolicy` | `xdc` | Default or `pq-devnet` |

An unavailable method or disabled namespace returns `-32601`. Malformed arguments return
`-32602`. State reads can return `-32000` for a missing block or a block outside the retained
state window. See the [general error table](methods.md) for errors shared by all methods.

The account and role-key calls use the ordinary state block selector, including a block quantity,
tag, or EIP-1898 object. Omit the selector or pass null for `latest`.

## `eth_getPqAccount`

Parameters are a 20-byte hex address and optional block selector. This reads the account registry
at the selected state. The chain's PQ transaction fork controls use of the registry. The lookup
itself works on a chain without populated entries and returns `classical` when the address is absent.

The result contains `address` and `state`. For `hybrid`, it also contains `pqAlg` (hex quantity)
and `pqPublicKey` (hex data).

Captured on [chain 5051](https://rpc.xone.sh/5051) on 15 December 2026.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqAccount", "params": ["0x0000000000000000000000000000000000000000", "latest"]}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": {
    "address": "0x0000000000000000000000000000000000000000",
    "state": "classical"
  }
}
```

## `eth_getPqPrecompiles`

Pass an optional block number or tag. Omitted or null means `latest`. This reads the executor's
fork rules at that block number without reading historical account state. Invalid block arguments
return `-32602`, and a fork rule lookup failure returns `-32000`.

The result is an array. An empty array means no PQ verifier is active in the selected row.
The base row needs the chain's `pqBlock` to be reached. Additional verifiers require their
own fork rules, including `pqFixedVerifyBlock` for the fixed-layout row.
`name`, `address` and `input` identify the verifier and its layout. `algId`, `publicKeyBytes`,
`signatureBytes`, `baseGas` and `perWordGas` are hex quantities. `gasIsPlaceholder` is a boolean.
See [precompile activation and layouts](../pq/precompile-devnet.md).

Captured on [chain 5059](https://rpc.xone.sh/5059) on 15 December 2026.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqPrecompiles", "params": ["latest"]}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": [
    {
      "address": "0x0000000000000000000000000000000000000113",
      "algId": "0x2",
      "baseGas": "0x3e80",
      "gasIsPlaceholder": true,
      "input": "publicKey || signature || message",
      "name": "VERIFY_MLDSA65",
      "perWordGas": "0x6",
      "publicKeyBytes": "0x7a0",
      "signatureBytes": "0xced"
    },
    {
      "address": "0x0000000000000000000000000000000000000115",
      "algId": "0x4",
      "baseGas": "0xea60",
      "gasIsPlaceholder": true,
      "input": "publicKey || signature || message",
      "name": "VERIFY_SLHDSA_SHA2_128S",
      "perWordGas": "0x6",
      "publicKeyBytes": "0x20",
      "signatureBytes": "0x1eb0"
    }
  ]
}
```

## `eth_getPqRoleKey`

Parameters are the validator address, a numeric role (0 seal, 1 vote, 2 timeout, 3 sign transaction),
a numeric registry epoch, and an optional state block selector. Both role and epoch are JSON
integers. Use the registry's epoch index. A chain without `pq_devnet` returns `-32602`.

`state` is `unregistered`, `revoked` or `active`. An active result adds `algId` (hex quantity),
`publicKey` (hex data), and the `validFromEpoch` and `validToEpoch` hex quantities.

Captured on [chain 5051](https://rpc.xone.sh/5051) on 15 December 2026.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqRoleKey", "params": ["0x0000000000000000000000000000000000000000", 1, 0, "latest"]}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": {
    "state": "unregistered"
  }
}
```

## `XDPoS_getPqSchedule`

Call with no parameters. `chainId`, `head` and scheduled heights are hex quantities. Each
fork field is null when unscheduled. The fields are `pqBlock`, `pqConsensusBlock`, `pqStrictBlock`,
`pqTxBlock`, `pqFixedVerifyBlock`, and `pqBackupSwitchBlock`. `pqDevnetBuild` identifies whether
the binary has `pq-devnet`. `pqTxActiveNext` reports whether that build will apply PQ transaction
rules to the next block. Older nodes may omit fields, as in the example below.

Captured on [chain 5052](https://rpc.xone.sh/5052) on 15 December 2026.

```json
{"jsonrpc": "2.0", "id": 1, "method": "XDPoS_getPqSchedule", "params": []}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": {
    "chainId": "0x13bc",
    "head": "0x12336",
    "pqBackupSwitchBlock": null,
    "pqBlock": null,
    "pqConsensusBlock": null,
    "pqDevnetBuild": false,
    "pqStrictBlock": null,
    "pqTxActiveNext": false,
    "pqTxBlock": null
  }
}
```

## `xdc_pqPolicy`

Call with no parameters. The result is null if the genesis has no `xonePqPolicy` row. Otherwise,
it returns the checked policy and its `policyHash`, plus the current `head` as a JSON integer.
The policy includes `version`, `minCategory`, `consensus` (pair, scheme, mode, aggregate),
`accounts` (schemes and mode), and `activation` (registration, hybrid, and pqOnly heights).
This call reads the policy from the chain configuration.

Captured at head 0 on an isolated lab node (chain ID 9933) running the
`xone-rs-v0.2.21-linux-arm64-pq` release build.
The node used the Net2040 genesis with a custom chain ID and an explicit `xonePqPolicy` row.

```json
{"jsonrpc":"2.0","id":2,"method":"xdc_pqPolicy","params":[]}
```

```json
{
  "id": 2,
  "jsonrpc": "2.0",
  "result": {
    "accounts": {"mode": "hybrid", "schemes": [2, 3]},
    "activation": {"hybrid": 13500, "pqOnly": null, "registration": 11700},
    "consensus": {"aggregate": "none", "mode": "hybrid", "pair": "ecdsa+mldsa65", "scheme": 2},
    "head": 0,
    "minCategory": 3,
    "policyHash": "0xf4fa3184746e3a47a90a034e9a4bd27b2731c850ff7a68b8d1f26a5bcaffaaa9",
    "version": 1
  }
}
```

## v0.5 `PQRegistry` (`0x…009b`) views

A `pq-devnet` build also serves four read-only views of the standalone v0.5 `PQRegistry` at
`0x000000000000000000000000000000000000009b` and of the v0.5 migration stage. They read the
registry slots directly with the consensus reader, so the values follow the slot map of the
v0.5 registry specification. They do not read the legacy role-key registry `0x…5051` that
`eth_getPqRoleKey` reads. Block selectors are the ordinary ones; omitted or null means `latest`.
Epoch arguments are JSON integers or `0x` hex quantities. A hash the registry does not hold is
`null`. Quantities are `0x` hex.

| Method | Parameters | Result |
|---|---|---|
| `eth_getPqV05Registry` | `[block?]` | `address`, `block`, `deployed`, `epochLen`, `gapLen`, `freezeBlock`, `deadline1Block` (slot 0), `latestCommittedEpoch` (slot 8) |
| `eth_getPqV05Account` | `[address, epoch?, block?]` | `ownerPqHash` (slot 1), `voterPqHash` (slot 2), `candidate` (slot 3: `active`, `pending`, `retired`, `effective` for `epoch`), `nonce` (slot 4), `vault` (slot 5), `exitBridgeNonce` (slot 9) |
| `eth_getPqKeysRoot` | `[epoch?, block?]` | `epoch`, `pqKeysRoot` (slot 7), `latestCommittedEpoch`; without `epoch`, the latest committed epoch |
| `eth_getPqMigrationStage` | `[block?]` | `chainId`, `block`, `stage` (`inactive`, `stage1Registration`, `stage2Hybrid`, `stage3EcdsaFreeze`), `stageIndex` (0 to 3), `stage1Block`, `stage2Block`, `stage3Block` |

In `eth_getPqV05Account`, a candidate key is `schemeId`, `activationEpoch`, `keyHash` and
`publicKey`. The default `epoch` is `latestCommittedEpoch`. The effective key follows the
gap-block read rules: none when retired, else a pending rotation active at `epoch`, else the
active key if active at `epoch`. When the second argument is a block tag or an EIP-1898 object,
it is the block selector and `epoch` is the default.

`eth_getPqMigrationStage` reads the chain configuration, not state. `pending` is the next block.
It is `inactive` on every chain without the v0.5 stage rows.

```json
{"jsonrpc": "2.0", "id": 1, "method": "eth_getPqMigrationStage", "params": ["latest"]}
```

```json
{
  "id": 1,
  "jsonrpc": "2.0",
  "result": {
    "block": "0x64",
    "chainId": "0x539",
    "stage": "inactive",
    "stage1Block": null,
    "stage2Block": null,
    "stage3Block": null,
    "stageIndex": "0x0"
  }
}
```

## `eth_getPqV05Registry`

Parameters are an optional block selector. The result describes the v0.5 `PQRegistry` at
`0x…009b` in the selected state: `address`, `block`, `deployed`, the slot-0 configuration
(`epochLen`, `gapLen`, `freezeBlock`, `deadline1Block`) and slot-8 `latestCommittedEpoch`.
An empty registry reports the default `epochLen` `0x384` and `gapLen` `0x1c2`.

## `eth_getPqV05Account`

Parameters are a 20-byte address, an optional epoch, and an optional block selector. The result
holds `ownerPqHash` (slot 1), `voterPqHash` (slot 2), the slot-3 `candidate` record (`active`,
`pending`, `retired`, and `effective` for the epoch), `nonce` (slot 4), `vault` (slot 5) and
`exitBridgeNonce` (slot 9), plus the `address`, `block` and `epoch` read. A missing hash or
vault is `null`. The default epoch is `latestCommittedEpoch`. If the second argument is a block
tag or an EIP-1898 object, it is the block selector.

## `eth_getPqKeysRoot`

Parameters are an optional epoch and an optional block selector. The result holds `block`,
`epoch`, the slot-7 `pqKeysRoot` of that epoch (`null` if the epoch has no root) and
`latestCommittedEpoch`. Without an epoch, the latest committed epoch is used. A first argument
that is a block tag or an EIP-1898 object is the block selector.

## `eth_getPqMigrationStage`

Parameters are an optional block selector; `pending` means the next block. The result holds
`chainId`, `block`, `stage` (`inactive`, `stage1Registration`, `stage2Hybrid` or
`stage3EcdsaFreeze`), `stageIndex` (`0` to `3`), and the `stage1Block`, `stage2Block` and
`stage3Block` rows (`null` when unscheduled). The call reads the chain configuration, not state.

## `xone_pqAccountStatus`

`xone_pqAccountStatus(address, block?)` (served in every build) returns a per-address post-quantum exposure and ECDSA-closure report at `block` (default `latest`):

- `publicKeyExposed`: whether the address has sent a transaction (`nonce > 0`) or carries an EIP-7702/7851 delegation indicator.
- `code`: `kind` (`none`, `delegation`, `retired`, or `contract`) and optional `delegate`.
- `pqKey`: registered PQ account key when present, else `null`.
- `paths`: `open` or `closed` plus the governing chain rule for `classicalTransaction`, `eip7702Authorization`, and `ecrecover`.
- `verdict`: `classical`, `pq-key-added-old-path-open`, or `old-path-closed`.
- `undoNotes` and `chainSchedule`: reversibility notes and scheduled/not-scheduled chain-spec rows.
