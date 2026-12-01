# Kurtosis ethereum-package

`xone_launcher.star` is the execution-client launcher for
[ethpandaops/ethereum-package](https://github.com/ethpandaops/ethereum-package), in the shape of
its other `src/el/<client>/` launchers. A public network (mainnet, sepolia, hoodi) uses
`--chain`; a devnet genesis is mapped with `mapper.py` (the Hive adapter's mapper,
`conformance/hive/xoners/mapper.py`) and loaded with `--override.genesis` and `init`.

`xone.yaml` runs xone with each of the six consensus clients (Lighthouse, Teku, Prysm, Nimbus,
Lodestar, Grandine) beside one geth node, with assertoor's stability, block-proposal, transaction
and blob checks and spamoor load.

To use it before it is upstream: copy `xone_launcher.star` and `mapper.py` to
`src/el/xone/` in a package checkout, add `xone` to `EL_TYPE` in `src/package_io/constants.star`,
dispatch it in `src/el/el_launcher.star` like `ethrex`, then

```text
kurtosis run <package checkout> --args-file ops/integrations/kurtosis/xone.yaml
```

The upstream pull request and a public image are tracked in the public distribution tracker.
