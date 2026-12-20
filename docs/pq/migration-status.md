# Post-Quantum Account Migration Status

A post-quantum migration is complete only when every legacy ECDSA path for an address is closed, not merely when a post-quantum key is added.

## Hidden public key vs. closed ECDSA path

- **Hidden public key** (`publicKeyExposed: false`): the address has not revealed its secp256k1 public key on chain (`nonce == 0` and no EIP-7702/7851 delegation indicator). This only indicates the key has not been seen on chain; it does not prove the key was never exposed off chain.
- **Closed ECDSA path** (`verdict: "old-path-closed"`): chain rules actively reject all three legacy ECDSA routes for the address at the queried block:
  1. `classicalTransaction` — legacy/EIP-1559/EIP-4844 transactions originating from the EOA.
  2. `eip7702Authorization` — EIP-7702 delegation authorizations signed by the ECDSA key.
  3. `ecrecover` — precompile `0x01` signature recovery (used by ERC-2612 permits, multisigs, and off-chain approvals), restricted by EIP-8151 (`restrictedEcrecoverBlock` or `bogotaTime`).

## Verdicts

| Verdict | Meaning |
|---|---|
| `classical` | Standard EOA with no PQ key or delegation indicator; ECDSA paths remain open. |
| `pq-key-added-old-path-open` | A PQ key or EIP-7702/7851 indicator is present, but at least one legacy ECDSA path is still open at this block. |
| `old-path-closed` | All three legacy ECDSA paths (`classicalTransaction`, `eip7702Authorization`, `ecrecover`) are closed by active chain rules. |

## Reversibility (Undo notes)

- **Delegate (`0xef0100`, EIP-7702):** reversible by signing a new authorization pointing to the zero address while the ECDSA key is still active.
- **Retire (`0xef0101`, EIP-7851):** irreversible once `setSelfDelegateBlock` or `bogotaTime` is active.
- **Register (PQ registry):** adding a PQ key does not close classical ECDSA paths until the chain's closure rows activate.

## Querying and Rehearsing

Query a single address over JSON-RPC:

```bash
curl -s -X POST http://127.0.0.1:8545 -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","method":"xone_pqAccountStatus","params":["0x...","latest"],"id":1}'
```

Run the read-only dry-run rehearsal CLI (never sends transactions):

```bash
xone pq migration-check --rpc http://127.0.0.1:8545 --address 0x... --block latest
```
