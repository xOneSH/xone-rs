# pq-devnet-2: execution-client gap list

Source: <https://notes.ethereum.org/@ethpandaops/pq-devnet-2>, read 4 Dec 2026. Target genesis 8 Dec 2026.
Tracking issue: the pq-devnet-2 support issue.
Registration requests (EIP-8483): [design note](eip-8483-registration-requests.md), off.

pq-devnet-2 is a post-quantum test network for the consensus layer. Its signatures (leanXMSS,
aggregated with leanVM) are hash-based. This page lists what the execution client must do to run
on it. It makes no claim that xOneRS, or the network, resists quantum attacks.

Readiness gates, the manifest and the scripts for the three networks: [readiness](pq-devnet-2-readiness.md) and [runbook](pq-devnet-2-runbook.md).

## What the spec changes, and who owns it

| Change in the spec | Layer | xOneRS work |
|---|---|---|
| PQ seeds (leanXMSS, VRF) derived from the mnemonic by ERC-8517, path `m/5326/3600/<chain_id>/<role>/<i>`, `chain_id` = `DEPOSIT_CHAIN_ID` | VC / key tooling | None |
| ERC-8519 keystore (version 5, scheme `leanxmss`) replaces the version 4 BLS keystore | VC | None |
| `X_COMMITTEE_COUNTS: [16, 8, 4, 2, 1]`, 8 epochs each (consensus-specs `pq` @ `66f143ec`) | CL | None |
| `expiry_slot` to `expiry_epoch`, `PREREGISTRATION_EXPIRY_EPOCHS = 8192` | CL | None |
| Key files `.bin`, `.vrf`, `.xmss` and SSZ sizes | unchanged | None |
| Beacon genesis (`eth-beacon-genesis@3476158`, generator `@7883808`, branch `pq`) | CL genesis | None |
| Telemetry `eth.telemetry/0.5` behind `--telemetry-events=pq,cl` (pq-measurement-spec `@efdd060b`) | CL. No execution-client event required (pin reviewed 10 Dec 2026) | None required. Decided: leave the optional CL bandwidth profile out. |
| Three networks: gossipsub, waggle (EIP-8529), waggle announce-pull | CL transport | None |
| "Every execution client is geth" | EL | Scheduling ask, see gap 5 |
| Execution spec tests `tests@v21.0.3` | EL | Already the conformance pin (`conformance/statetest/RUNS.md`) |

At [the pinned telemetry revision](https://github.com/ethDreamer/pq-measurement-spec/tree/efdd060bd5814c10c31f2d1bef6e9a2e7fa8843c),
the [CL registry](https://github.com/ethDreamer/pq-measurement-spec/blob/efdd060bd5814c10c31f2d1bef6e9a2e7fa8843c/registry/cl.yaml)
lets the beacon client record an execution result in `eth.cl.object_stage`. The PQ and bandwidth event
registries also define no event for the execution client to emit.

The [optional bandwidth profile](https://github.com/ethDreamer/pq-measurement-spec/blob/efdd060bd5814c10c31f2d1bef6e9a2e7fa8843c/spec/bandwidth.md)
counts encoded Gossipsub payload copies at the CL receive and outbound queue boundaries and exports
them as OTLP metrics. xOneRS uses devp2p for execution traffic, so its existing traffic counters
cannot supply those measurements. Leaving the CL profile out would add zero lines of implementation
and zero dependencies. An EL bandwidth profile would first need a wire specification for devp2p.
Decision, 13 Dec 2026: no. xOneRS does not implement the optional bandwidth profile at `@efdd060b`. Revisit if the devnet note changes the telemetry pin or defines an EL event.

The spec names no execution-layer fork, fork time, Engine API change, EL genesis, bootnode or
extra-data rule. It gives only the Kurtosis network ID `3151908`; the public chain ID is not
published.

## Gaps that are ours

1. **Network data.** Chain ID, EL `genesis.json` and its sha256, and bootnodes for each of the three
   networks. Not published. No node change is needed to join: the node already runs a devnet as
   `--override.genesis <file> --networkid <id>` (as on pq-devnet-0 and pq-devnet-1). The preset
   is installer data (pinned metadata commit and genesis sha256) in the installer repository.
   Blocked on ethPandaOps publishing the files. Do not pin a provisional chain ID.
2. **Engine API call set.** The beacon node and state transition do not change, so no new method
   or version was expected. Captured in the 5 Dec 2026 local runs: five methods (`exchangeCapabilities`,
   `getClientVersionV1`, `forkchoiceUpdatedV4`, `newPayloadV5`, `getPayloadV6`), all `ok`, on all three
   networks. Records: the `pair-*-20261205T*.md` files in `conformance/pq-devnet-2/records/`, summarised in
   [readiness](pq-devnet-2-readiness.md). Those runs used the 5 Dec heads; the 7 Dec heads are
   unpaired (gap 3). The node side is pinned by the unit test
   `pq_devnet_call_set_is_offered_without_bogota` in `crates/xone-rpc/src/engine.rs`: at Amsterdam
   (the EL fork paired with Gloas) without Bogota scheduled, the five methods above and `getBlobsV2`
   are offered, and none of them is gated on Bogota. The Lighthouse side (the methods the beacon node
   calls) is still checked by `conformance/pq-devnet-2/engine-methods.sh`, not by
   this test.
3. **Local run.** Passed on all three networks on 5 Dec 2026 on a booked host (records as in gap 2),
   with `ethereum-package@pq`, the PQ Lighthouse image and xOneRS as an `el_type`. The 7 Dec heads
   (`e70361ce`, `1fe885c8`, `5dfc32f9`) need a re-pair on a host that meets the floor; the EL-facing diff
   against the 5 Dec baseline is 0 of 104 paths (record `watch-20261207T001019Z.md`). No live-network connection.
4. **Do not use `--beacon.light`.** It verifies a BLS sync committee, which a PQ chain does not
   have. Operator docs must say so for every pq-devnet.
5. **Inclusion.** Ask ethPandaOps to schedule xOneRS EL nodes beside geth. This is a first ask (the
   pq-devnet-1 table was all geth). It goes through the Founder after the gap 3 re-pair at the current heads.
6. **Attribution.** Extra data stays `xOne.Sh` (EL, set with `--builder.extradata`) and graffiti
   `xOne.sh` (CL), so Dora keeps attributing blocks. Installer data, no node change.

## Risks carried from pq-devnet-1

The pq-devnet-1 follower stall; newPayload INVALID without a prior forkchoiceUpdated, and the
sticky INVALID cache that keeps one wrong verdict until restart; Gloas anchor pivots; orphaned
proposals.

## Code changes for pq-devnet-2

None today. Every EL item above is either network data that is not yet published or a run that
needs an external image. Code changes follow only from a failure seen in gap 2 or gap 3.
