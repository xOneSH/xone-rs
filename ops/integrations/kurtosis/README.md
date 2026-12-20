# Kurtosis ethereum-package

`xone_launcher.star` is the execution-client launcher for
[ethpandaops/ethereum-package](https://github.com/ethpandaops/ethereum-package), in the shape of
its other `src/el/<client>/` launchers. A public network (mainnet, sepolia, hoodi) uses
`--chain`; a devnet loads the package's geth genesis as is with `--override.genesis` and `init`
(a post-Merge Ethereum genesis takes xone's Ethereum rules path).

`xone.yaml` runs xone with each of the six consensus clients (Lighthouse, Teku, Prysm, Nimbus,
Lodestar, Grandine) beside one geth node, with assertoor's stability, block-proposal, transaction
and blob checks and spamoor load.

To use it before it is upstream: copy `xone_launcher.star` to
`src/el/xone/` in a package checkout, add `xone` to `EL_TYPE` in `src/package_io/constants.star`,
dispatch it in `src/el/el_launcher.star` like `ethrex`, then

```text
kurtosis run <package checkout> --args-file ops/integrations/kurtosis/xone.yaml
```

The upstream pull request and a public image are tracked in the public distribution tracker.

Kurtosis CLI 1.15.2 loads the package only up to commit `6886eac7` (2026-11-12) with the
`GpuConfig` argument of `src/zkboost/zkboost_launcher.star` removed; the launcher here ran on it
(see `conformance/engine/RUNS.md`, 2026-12-08). Do not set `port_publisher.nat_exit_ip` to
127.0.0.1 with two beacon nodes: they advertise an address the other cannot reach.

`hegota-devnet-0.yaml` is the Hegota devnet-0 shape from the ethPandaOps notes (participants_matrix, `gloas_fork_epoch: 0`,
`heze_fork_epoch: 1`, dora and spamoor) with xone among the execution clients and spamoor pinned by digest to run `frametx`,
`frametx-lean` (deploy and migrate) and `frametx-fuzz`. It has not been run through Kurtosis; the same scenarios ran against one
xone node with `labs/pq/spamoor/run.py` (`conformance/hegota-devnet-0/receipts/spamoor-xone.md`).
