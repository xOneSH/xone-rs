# Execution engine (`--exec.backend`)

The block executor runs plain EVM transactions on one of two engines:

- `evm2` (evm2 1.0.0): the default on every network, the XDC networks (`--network mainnet`,
  `apothem`, the devnets) and Ethereum chains (`--chain`) alike, in a build with the
  `evm2-backend` feature, which release builds carry.
- `revm` (revm 43.0.3): selected with `--exec.backend revm` (config `exec.backend = "revm"`), and the
  only engine of a build without the feature.

Both engines run the same block state. On every case and block checked so far they gave the same
state, receipts and roots, and the evidence is a sample, not a proof. System calls,
special transactions (XDPoS sign, randomize and XDCx transactions), EIP-8141 frame transactions,
traced runs, `eth_simulateV1` and any transaction evm2 refuses or the wide-balance guard flags run
on revm under either setting. A transaction evm2 rejects that revm runs is logged as a divergence.

## XDC networks

evm2 has been the XDC default since 6 Dec 2026. **An existing XDC node, a validator included,
changes engine at its next restart** unless it sets `--exec.backend revm`; the start-up log says so
(a warning on every start without the flag). On XDC mainnet, execution is slower on evm2 than on
revm for now; roots were identical on the checked sample. Work on the gap continues. An operator who wants
the earlier speed starts the node with `--exec.backend revm`; the datadir is the same for both
engines and can be switched between restarts (the test `exec_backend_switch` writes one datadir on
revm, reopens it on evm2, writes on, and reopens it on revm; it runs on a dev chain, not on an XDC
datadir).

This page makes no other performance claim.
