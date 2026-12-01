# Local devnet for the CL-grade payload builder (Prague at genesis, 127.0.0.1 only)

xOneRS, geth 1.17.10 and Lighthouse v8.3.3 on one throwaway chain (chain id 3151908, 6 s slots,
mainnet preset, N interop validators). Nothing here starts a daemon; `run.sh` only prints commands.

| file | what |
|---|---|
| `genesis.sh` | writes `$RUN` (default `~/xone-devnet-1494/run`): `jwt.hex` (0600), `genesis.json` (EL), `cl-config/config.yaml` + `deposit_contract_block.txt`, `mnemonics.yaml`; with the grant also `cl-config/genesis.ssz` and N keystores in `lh-vc/`. No network at run time. |
| `run.sh` | prints `geth init`, `xone init`, the four `systemd-run` units (geth, xone, lh-bn, lh-vc) and the stop command. |

Env for `genesis.sh`: `GENESIS_TIME` (unix time; default now+`START_DELAY`; the genesis hash depends on it), `N` (64), `START_DELAY` (600 s from now to genesis; start the nodes inside it), `ROOT`, `RUN`, `FORCE=1` (replace an existing `genesis.json`), `RUN_GENESIS_TOOL=yes` (steps 4-5).

`genesis.json`: Shanghai, Cancun, Prague at time 0, TTD 0, `blobSchedule` for cancun and prague, deposit contract
at `0x4242..42` (code and zero-hash slots copied from `crates/xone-chainspec/genesis/ethereum/hoodi.json`), EIP-4788, 2935, 7002 and 7251
contracts, and 10^6 ETH on the first three accounts of the public `test ... junk` mnemonic. Osaka is off: Lighthouse would need Fulu
(PeerDAS columns) as well, and a single-node devnet does not test that. The mnemonic is public: never use it off this machine.

`genesis.ssz`: `lcli new-testnet` is gone in Lighthouse v8.3.3 and no lcli release asset exists, so the pinned tool is
ethpandaops/eth-beacon-genesis v0.0.8 (`linux_amd64`, sha256 `73b5e33ed309e7bd98bd5f115b032a462b7ed8f1b67b204ac2000016c2f1856b`, the GitHub asset digest),
downloaded to `~/xone-devnet-1494/dl-eth-beacon-genesis/` and not run yet. Keys come from the mnemonic (EIP-2334), so the
Lighthouse VC keystores (`lighthouse account validator recover`) match the genesis validators.

## Grants (exact strings)

1. `RUN_GENESIS_TOOL=yes $DATA/xone-wt-eth-devnet/conformance/devnet/genesis.sh` (FORCE=1 first if `genesis.json` exists; runs eth-beacon-genesis and one `lighthouse account validator recover`)
2. `geth init` and `xone init` lines from `run.sh` (one-shot, no daemon)
3. the four `systemd-run --unit devnet-<geth|xone|lh-bn|lh-vc> ...` lines from `run.sh`, and the `systemctl stop devnet-geth devnet-lh-bn devnet-lh-vc devnet-xone` line

## Success

- xOneRS built at least 10 slots by `getPayload` (the beacon node logs `Prepared beacon block` and xOneRS head advances every 6 s).
- Finalization advances: `curl -s 127.0.0.1:15052/eth/v1/beacon/states/head/finality_checkpoints` shows `finalized.epoch` rising (about 3 epochs, 10 min).
- One xOneRS restart (`systemctl restart devnet-xone`) and the head keeps advancing with no invalid payload.
- `geth init` and `xone init` print the same genesis hash (xOneRS parse is checked offline by `devnet_1494_genesis_script_output_loads` and `xone checkconfig`).

## Genesis hash check (after the grant, before the run units)

With `GENESIS_TIME=1800000000` the EL genesis hash is `0x0a3376d3aaf6249d2d53b175d5d4de8b03af5a292eb7a14ab41501dbf23fa13d`
(asserted by the chainspec test and by `xone checkconfig`). With the default time the hash differs on every run: compare the
value `xone init` prints with the one `geth init` prints (`Successfully wrote genesis state ... hash=...`); they must be equal, else stop.
