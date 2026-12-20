# spamoor Hegota scenarios against one xOneRS node

**Status: lab, Ethereum profile, one node. Run of 14 Dec 2026 (IST): four of four scenarios completed with no bad block, no panic and frame transactions included. This is not a comparison with a reference client and not a statement about chains 5054 or 5055.** Open rows are under *Open*.

## Pins

| Input | Value |
|---|---|
| spamoor | `ethpandaops/spamoor` commit `e6bc9fb7deef1cdc728b9ece3b75bfb42b5c7f7b` (master, 11 Dec 2026, after ethpandaops/spamoor#332 and ethpandaops/spamoor#335), built with Go 1.27.3, executable SHA-256 `458d013880b5ebcfcb5c1bc61f21d91454980b0f0bbe77b71b5b1f16e2651b9a` |
| spamoor image (for Kurtosis) | `ethpandaops/spamoor:master-e6bc9fb@sha256:aeb2818c0065885d6b6d5ca6d3d96dee766f0b49a89c887e013a2f18fb9d4be1`, read from Docker Hub on 14 Dec 2026 (SOURCE-READ; not run) |
| xOneRS | a main build (commit omitted from this public copy), pq-lab static build, executable SHA-256 `e31a3c764e0003ac49fb1fc6607cb52d8e162351985c0e3d747938a85eb38ac1` |
| Genesis | `labs/pq/testdata/same-address-wallet/base-genesis.json` plus one funded account, SHA-256 `e41fd1e84545e1a306ce3e8941d66b4f1a299a50c73bc1575832d35a245ebcfe`; Bogota from block 0, chain id 1 |
| Driver | `labs/pq/spamoor/run.py`, SHA-256 `41c860d63c6e46a73f0e8190e1fb4775493af11421279063d57ccd1b1f864337` at the time of the run |
| Reference execution client | none |

Raw record: `labs/pq/results/2026-12-14/spamoor/receipt.json` (per scenario: command with the key masked, exit code, block range, counts, error summary).

## How it ran

One node, loopback, no peers, temporary data directory, blocks built through Engine `forkchoiceUpdatedV4`, `getPayloadV6`, `newPayloadV5` every 2 s. spamoor ran each scenario for 60 s with `-t 5 --max-wallets 8 --max-pending 40`, a fixed seed, against the node's HTTP RPC. Counts come from `eth_getBlockReceipts` over every block of the window. MEASURED.

## Results

| Scenario | spamoor exit | Blocks | Frame txs included | Receipt status 1 / 0 | Other txs | Bad blocks | Node panics |
|---|---:|---:|---:|---|---:|---:|---:|
| frametx | 0 | 35 | 144 | 120 / 24 | 2 | 0 | 0 |
| frametx-lean (deploy) | 0 | 39 | 119 | 119 / 0 | 17 | 0 | 0 |
| frametx-lean (migrate, EIP-7851) | 0 | 44 | 152 | 152 / 0 | 19 | 0 | 0 |
| frametx-fuzz (invalid ratio 0.2) | 0 | 42 | 42 | 16 / 26 | 4 | 0 | 0 |

- spamoor's own receipt check (`frametx`: 136 verified, `frametx-lean`: 137 and 103 verified): 0 mismatched, 0 without frame receipts. It runs at the end of its run, so it counts fewer than the table's window.
- `frametx-fuzz` refusals seen by spamoor (count of log lines of the run): "proof frame claim does not hold" 23, "VERIFY frame failed" 11, "nonce too high" 5, "insufficient funds for gas * price + value" 3, "one pending frame transaction per sender" 1. About a fifth of the stream carries a deliberate violation; the nonce and pending-sender refusals are pool policy after earlier refusals. Whether each refusal matches a reference client is not known.
- `frametx-lean` logged one warning: returning an account's balance to its owner was rejected with "nonce too high, expected 20, got 21".
- A first attempt with the node's default RPC token bucket stopped after the first scenario: the next spamoor run got `429` / `-32005 limit exceeded` while it was preparing wallets, and it panicked at start-up (spamoor's own handling). That is the node's per-client rate limit applied to a loopback load generator, not a transaction rejection. The driver now lifts the bucket for its lab node.

## Scenarios the issue lists, and what was found

- `frametx`, `frametx-lean` (default and migrate mode), `frametx-fuzz`: run, see above.
- `selfdelegate` (ethpandaops/spamoor#331): not in spamoor main. The pull request was closed on 9 Dec 2026 and its scenario is to move to a standalone plugin (ethpandaops/spamoor#336 enables plugins). Not run. EIP-7851 `SETSELFDELEGATE` is covered by the migrate mode of `frametx-lean` only.

## Open

- Same traffic on a reference execution client at the same spamoor commit, and the comparison of accepted and refused sets, receipts (`payer`, `frameReceipts`) and state roots. This is the differential check the issue asks for; nothing here shows xOneRS and another client agree.
- Chains 5054 and 5055 under their fee rules, and a peer-drop check (this node has no peers).
- A long `frametx-fuzz` run of a fixed duration beyond 60 s, and a Kurtosis run of `ops/integrations/kurtosis/hegota-devnet-0.yaml` (needs Docker and published hegota-devnet-0 images).
- spamoor's standalone selfdelegate plugin, once it exists.
