# Light-follow RPC mode (withdrawn)

`--syncmode light` (or `--light`) is refused at startup in this release:

```
invalid value `light` for `syncmode`: light-follow is not implemented in this release: no header source feeds it; use --syncmode snap or full
```

The mode was documented as following the XDC header and QC chain from `--light.checkpoint`. It never did: nothing installed the checkpoint anchor or applied headers to the light chain, and `--light.upstream` was used only for `eth_getProof`. A light node therefore stayed at block 0, `eth_syncing` stayed true, and the RPC view returned the tip header (or `NoCheckpoint`) for every request.

geth-XDC also accepts `--syncmode light`. xone refuses it instead of starting a node that never advances.

`--light.checkpoint` and `--light.upstream` still parse, so an old start script gets the error above rather than an unknown-flag error. They are deleted, together with the light RPC service, one release later.

Use `--syncmode snap` (state at a proven pivot, then execution) or `--syncmode full` (execution from genesis). `xone verify stateless --follow` checks headers and seals from a trusted anchor without a datadir; it is separate from this mode.
