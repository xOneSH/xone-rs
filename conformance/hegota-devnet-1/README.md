# hegota-devnet-1 sync harness

Scripts to join ethpandaops **hegota-devnet-1** with one xOneRS node as soon as
`ethpandaops/hegota-devnets` publishes `network-configs/devnet-1`. Lab, Ethereum profile; no XDC network reads
this. Nothing here runs a node on the box or on a workstation: `join.sh` prints a plan, and starts processes only
with `--apply` on a fleet server and `HEGOTA_JOIN_CONFIRM=devnet-1`.

Status at 11:15 IST (UTC+5:30) on 15 Dec 2026: **devnet-1 not published** (`fetch.sh` exit 3; `network-configs`
holds only `devnet-0`, last commit `7a37676b` of 14 Dec 2026 13:31 UTC).

## Steps

```text
# 1. Wait for the configs (polls the GitHub API every 10 minutes; GH_TOKEN optional, never printed)
conformance/hegota-devnet-1/fetch.sh --wait 600 --out /var/tmp/hegota-devnet-1/configs

# 2. Offline checks against the xone binary that will run (scratch datadir, removed afterwards)
conformance/hegota-devnet-1/check.py --configs /var/tmp/hegota-devnet-1/configs --xone target/release/xone \
  --receipt /var/tmp/hegota-devnet-1/check.md

# 3. Print the join plan for a fleet server; read it, then re-run with --apply
conformance/hegota-devnet-1/join.sh --configs /var/tmp/hegota-devnet-1/configs --xone target/release/xone \
  --host-ip <server public IP>
HEGOTA_JOIN_CONFIRM=devnet-1 conformance/hegota-devnet-1/join.sh ... --apply "ssh <jump-host> ssh -p <port> <user>@<server>"
```

| Script | What it does | Writes |
|---|---|---|
| `fetch.sh` | Lists `network-configs/<net>/metadata`; exit 3 until it exists. Downloads genesis.json, config.yaml, enodes.txt, bootstrap_nodes.txt, the deposit block files, genesis.ssz | `SHA256SUMS`, `PIN` (configs commit) |
| `check.py` | SHA256SUMS; chain id equals `DEPOSIT_CHAIN_ID`; fork keys and `bogotaTime`; `xone --chainspec.strict init` accepts the genesis and its hash equals `deposit_contract_block_hash.txt` (deposit block 0); enode URLs | a Markdown receipt |
| `join.sh` | Plan: preflight ports and disk, JWT, `xone init`, xone EL with the bootnodes, one CL container with checkpoint sync, head check against the public RPC | nothing without `--apply` |

## Dry run on devnet-0 (MEASURED)

`fetch.sh --net devnet-0` fetched configs commit `932e19dd` (14 Dec 2026 10:50 UTC). `check.py` against an xone debug
build of the combined batch head: see [receipts/devnet-0-dry-run.md](receipts/devnet-0-dry-run.md). That is a config and genesis
check only; no node joined devnet-0 here.

## One-command run and the 1-hour receipt

`run.sh` chains the steps above for any published devnet (devnet-0 is live) and adds `follow.py`, which runs on the
server next to the node for the "done when" of the devnet-1 run: block 0 is the published genesis, the EL reaches the public head
and stays within 2 blocks of it for one hour, every sampled block hash equals the public node's at that height, the CL
reports itself synced, and no invalid-block evidence (`<datadir>/invalid`) or bad-block log line appears. It writes a
Markdown receipt (client version, genesis, head reached, peers, max lag, evidence) and exits 0 (PASS), 1 (FAIL) or 2
(EL not answering). It only reads.

```text
# dry: fetch, offline checks, print the plan and the follow command (nothing runs on a server)
conformance/hegota-devnet-1/run.sh --net devnet-0 --xone target/release/xone --host-ip <server public IP>
# the run, once the owner picks the server and the time (never the key-generation host):
HEGOTA_JOIN_CONFIRM=devnet-0 conformance/hegota-devnet-1/run.sh --net devnet-0 --xone target/release/xone \
  --host-ip <server public IP> --apply "ssh <jump-host> ssh -p <port> <user>@<server>"
```

The node keeps running after the receipt; `run.sh` prints the stop command. Prometheus on the monitoring host and the SkyNet / ethstats
entry stay manual steps (fleet rule). Dry run on the box, 16 Dec 2026 (MEASURED): devnet-0 configs `932e19dd`, every
offline check passed with genesis `0x5007c225…a758` (chain 705632405), the plan printed, nothing started.
Tests: `ci/tests/test_hegota_follow.py` (fake EL, public RPC and CL: pass, hash mismatch, never at head, wrong
genesis, CL syncing, bad-block evidence, EL down).

## OPEN

- Which fleet server runs it. A lab host with 140 GB free fits; the host that runs a long key generation must not be used.
  The server choice, the ports and the CL client are Anil's call at join time.
- CL image `ethpandaops/lighthouse:hegota-devnet-1` and the endpoints `checkpoint-sync.hegota-devnet-1.ethpandaops.io`
  and `rpc.hegota-devnet-1.ethpandaops.io` follow the devnet-0 pattern (both devnet-0 endpoints answered 200 at
  11:16 IST); UNVERIFIED for devnet-1 until published.
- Fork keys newer than `bogotaTime`: `check.py` runs `--chainspec.strict`, so an unknown key fails step 2 and needs a
  chainspec change before joining.
- Prometheus target on the monitoring host and the SkyNet / ethstats entry are manual steps after sync (fleet rule: a deploy is not
  done until both show the node).
