# System-contract invariants (`xone invariants`)

`xone invariants` checks the rules of the XDC system contracts at one block, through view calls
over a node's RPC. Every read (`eth_call`, `eth_getBalance`, `eth_getCode`) names the block by hash
(EIP-1898), so the result is for one state even while the node imports.

```
xone invariants --rpc http://127.0.0.1:8545 --block latest      # or a number, or a 0x hash
xone invariants --rpc http://127.0.0.1:8545 --block 0 --json
```

Exit 0: every rule holds. Exit 1: at least one rule fails. Exit 2: the node could not be read.
HTTP 429 from the node's RPC rate limit is retried with backoff.

| ID | Rule | Source |
|---|---|---|
| `XDC-SYS-CODE-88` / `-90` | the validator and randomize contracts have code | genesis alloc |
| `XDC-SYS-CODE-89` | the block-signer contract has code before TIPSigning and none from it (3,000,000 on mainnet and Apothem, 1,800 on net2040; a fork at block 0, as on devnet, never runs, so the code stays), chosen from `eth_chainId` and the block number; a chain without a built-in spec keeps the genesis rule | genesis alloc, `core.ApplyTIPSigningHardFork` |
| `XDC-VAL-COUNT` | `candidateCount()` equals the distinct non-zero entries of `getCandidates()` with `isCandidate` | `XDCValidator.sol` |
| `XDC-VAL-OWNER` | every active candidate has a non-zero `getCandidateOwner` | `XDCValidator.sol` |
| `XDC-VAL-MINCAP` | every active candidate's `getCandidateCap` is at least `minCandidateCap()` | `XDCValidator.sol` |
| `XDC-VAL-VOTERSUM` | a candidate's cap is the sum of `getVoterCap` over its distinct `getVoters` | `XDCValidator.sol` |
| `XDC-VAL-BALANCE` | the 0x88 balance covers the caps of the active candidates | `XDCValidator.sol` |

Each row of the output gives the rule, its source and the values read, for example
`candidateCount 3, listed 3, active 3`.

## CI

`ci/invariants.sh <xone>` starts a node on an empty datadir (no peers) for `mainnet`, `apothem` and
`devnet` and checks block 0; with `XONE_INVARIANTS_RPC=http://…` set it also checks the head of
that live node (an Apothem RPC). The nightly `invariants` job in `.github/workflows/ci.yml` runs it.

Known findings at genesis, not in the gate: the `net2040` genesis gives its candidates a cap of
50,000 XDC (under `minCandidateCap`) with voter caps of 10,000,000 XDC, and the `--dev` fixture
keeps `candidateCount` 125 from devnet with one listed candidate and `isCandidate` unset.
