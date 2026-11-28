# `eth_getMultiProof` (#789 / GAP-0353)

Class C2. One Merkle proof of several accounts at one block, from a single state-trie walk
(and one storage-trie walk per distinct account that named slots). The XDC account leaf
encoding, including a wide balance, is unchanged.

## Parameters

1. Array of objects (required): `{ "address": <20-byte hex>, "storageKeys": [<32-byte hex>, ...] }`.
   `storageKeys` may be omitted or empty. A repeated address is returned once per entry; the
   walks are still shared.
2. Block selector (optional, default `latest`): the same forms as `eth_getProof`.

## Limits (checked before any trie work)

| Limit | Default |
|---|---|
| Accounts in the request | 16 |
| Storage keys across every account | 256 |
| Proof-node bytes in the result | 1,048,576 |

An oversized request is `-32602` with the budget error and does not read state.

## Result

```
{
  "blockHash": <hash of the selected block>,
  "stateRoot": <header state root>,
  "accounts": [ /* one EIP-1186 object per request entry, same fields as eth_getProof */ ]
}
```

Every returned account proof verifies against that `stateRoot`, and every storage proof
against that account's `storageHash`. An absent account is an exclusion proof (empty
account fields, a proof that the key is missing). Unavailable or pruned state is the same
typed error as `eth_getProof`.
