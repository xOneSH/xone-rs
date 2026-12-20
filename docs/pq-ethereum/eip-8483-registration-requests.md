# EIP-8483 registration requests: execution side, Ethereum-rules Bogota only

Status: lab qualification. Updated 16 Dec 2026. On an Ethereum-rules chain, xOneRS makes the
two EIP-8483 system calls from the Bogota fork. No XDC network profile sets that fork, so no XDC
network runs them. The qualification work is tracked in the Ethereum parity tracker.

## Position

The execution client builds EIP-8483 registration requests on Ethereum-rules chains from Bogota.
On the hegota-devnet-0 contracts the execution client does not check a proof of possession: the
consensus layer does. The devnet-1 contracts (sys-asm#62 `bc5fa024`, EIPs#12927 `93d91e25`) do
check it: a registration `STATICCALL`s a separate leanXMSS verifier and reverts unless that call
returns 32 bytes equal to 1. A consolidation has no proof. The verifier address is inside those
contract bytes. It is not a constant of the node.
The [Hegotá devnet notes](https://notes.ethereum.org/@ethpandaops/hegota-devnet-0)
name an EL/CL candidate. Qualify it on an isolated Ethereum profile after
pinning the matched release. Keep all XDC fork profiles unchanged.

## Hegotá devnet candidate pins

At [EIP-8483 revision 03b1c726](https://github.com/ethereum/EIPs/blob/03b1c726/EIPS/eip-8483.md),
the input calldata includes a proof of possession. The dequeued record excludes it.

| Request | EIP-7685 type | Registration calldata | Dequeued record |
| --- | --- | ---: | ---: |
| Validator | `0x05` | 2,014 B | 140 B |
| Builder | `0x06` | 1,978 B | 104 B |

The notes pair this EIP revision with
[consensus-specs v1.7.0-beta.6](https://github.com/ethereum/consensus-specs/tree/v1.7.0-beta.6).
[An EELS change](https://github.com/ethereum/execution-specs/pull/4084) merged into the
EIP-8483 feature branch. [A sys-asm change](https://github.com/ethereum/sys-asm/pull/60)
is open. Record the released fixture, genesis, exact contract bytes and addresses,
and matching reference EL and CL builds before treating this candidate as a
network pin.

## What xOneRS produces today

EIP-7685 request types 0x00 to 0x04 (deposits, withdrawals, consolidations, and the Amsterdam
builder types), and from Bogota types 0x05 and 0x06: after the calls above, a system call to the
validator contract and then to the builder contract, each with no calldata. A contract with no
code, or a call that fails, makes the block invalid. The two accesses are in the block access list.

The EIP gives no addresses yet ("TBD"). xOneRS uses the provisional predeploys of the
`tests-hegota-devnet@v0.1.0` fixtures: validator `0x0000a087e18201adfab5f03b33cb571f7e158344`,
builder `0x00001d225e8c1148b8f9c412a514727f9808ee20`. They change when Ethereum fixes them.

Measured on 12 Dec 2026 with those fixtures (archive SHA-256
`481361a8c4e6accde005a3bf47bd14576a31c9dc331aa5d7bc9533c41a6e1f39`, a pre-release): the
EIP-8483 blockchain tests pass 125 of 125, and all Bogota blockchain tests pass 26,852 of 38,172
(2,346 before this change). The frame-transaction variants still fail; they need the current
EIP-8141 revision. This is a fixture count. It is not a paired run with a reference client and a
consensus client.

A local pairing with Heze at epoch 0 is recorded in
`conformance/hegota-devnet-0/receipts/pair-eip8483-2026-12-16.md` (devnet-0 contract, 2,014-byte
calldata). A chain with Heze at epoch 1 stopped at slot 32 before a Heze payload; that stop is
explained in `conformance/hegota-devnet-0/receipts/gloas-heze-backlog-2026-12-16.md`. It is not a
requests-hash comparison across the fork.

## Devnet-1 layout

Read 16 Dec 2026, source-read. The pins are in `conformance/hegota-devnet-0/manifest.toml` under
`[devnet1]`. The devnet-0 rows are unchanged.

| Request | Calldata | Dequeued record | Queue slots |
| --- | ---: | ---: | ---: |
| Validator registration | 2,394 B | 150 B | 5 |
| Consolidation | 128 B | 150 B | 5 |
| Builder registration | 2,352 B | 108 B | 4 |

Slot 0 is the inhibitor. Slot 1 is unused. The queue head is slot 2 and the tail is slot 3.
The lab tool's `Layout::Devnet1` builds these lengths with the 160-bit signer (40-byte key,
2,264-byte signature, any leaf). `Layout::Next` (`b65a0196`, 2,064 B / 190 B / six slots) remains
in the tool and is not this layout. See `docs/pq-ethereum/eip-8483-next-layout.md`.

The import counter `xone_requests_total` reads the record width from each registration runtime
(`PUSH1 width; MUL; PUSH0; RETURN`). The devnet-0 runtimes name 140 and 104, and a runtime that
names no width is counted the same way, so a devnet-0 import is unchanged. The devnet-1 runtimes
name 150 and 108. Dividing 2,100 bytes by 140 counts 15 records; the same bytes are 14 records
of 150.

Executor measurements on 16 Dec 2026 are in
`conformance/hegota-devnet-0/receipts/devnet1-gas-2026-12-16.md`. No public network was used.

## Historical numbering

The 4 Dec 2026 scope note recorded draft EIP values of `0x06` and `0x07`.
Lighthouse `pq-devnet-2` at `4c2f216` decoded `0x07`, `0x08` and `0x09`.
The 4 Dec config review found no active EIP-8483 row there. Preserve that
historical profile when qualifying the Hegotá candidate.

## Why not now

Building it is a new execution-layer feature: a system call per contract at block end, and
`requestsHash` ordering by type. That is a consensus change, not a flag. A wrong type number
makes `requestsHash` differ from every other client.

## Isolated conformance gate

1. Pin the complete matched profile and digest the fixtures, genesis and exact builds.
2. Compare both request queues across pre-fork, first active block, empty queues
   and a block with both types. Require identical ordered request bytes,
   `requestsHash`, Engine API results and consensus-layer state.
3. Verify that the new requests are absent from the XDC fork profiles and the
   historical Ethereum vectors retain their previous results.
4. Record the paired receipts and unresolved rows on the Ethereum parity tracker. This gate is open.
