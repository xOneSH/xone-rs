# JSON-RPC reference

Generated index of the served methods. The currency tests in `crates/xone-rpc/tests/rpc_doc.rs` fail when a method is added or removed.

- [All methods](methods.md)
- [OpenRPC document](openrpc.json)

## Namespaces

- [`eth`](eth.md): Ethereum methods, the XDC extensions served under `eth_`, and the state-heal status
- [`xdc`](xdc.md): the `xdc_` prefix geth-XDC serves for the eth block-chain methods
- [`net`](net.md): network identity and peer count
- [`web3`](web3.md): client version
- [`txpool`](txpool.md): the transaction pool
- [`admin`](admin.md): node and peer administration (never enabled by default)
- [`perm`](perm.md): node and account allowlist permissioning (IPC by default, never on public HTTP unless listed)
- [`debug`](debug.md): raw data and tracers (never enabled by default)
- [`xdpos`](xdpos.md): XDPoS consensus state (`XDPoS_` methods)
- [`ots`](ots.md): Otterscan methods (never enabled by default)
- [`overlay`](overlay.md): Erigon and Nethermind `overlay_*`: past blocks re-run with replaced contract code, never stored (never enabled by default)
- [`erigon`](erigon.md): Erigon extension methods explorers call: headers, blocks by timestamp, logs, receipts, balance changes, forks, node info (never enabled by default)
- [`reth`](reth.md): Reth extension method `reth_getBalanceChangesInBlock` (never enabled by default)
- [`proof`](proof.md): Nethermind `proof_*`: transactions, receipts, calls and account proofs with their Merkle-Patricia proofs
- [`mev`](mev.md): `mev_sendBundle`, refused: this node relays no bundles to a builder
- [`flashbots`](flashbots.md): Reth relay block validation `flashbots_validateBuilderSubmissionV*`: a builder's block executed on its parent state, never stored (never enabled by default)
- [`health`](health.md): Nethermind `health_nodeStatus`: the `/readyz` verdict and its causes
- [`miner`](miner.md): block production knobs: start, stop, minimum tip, gas limit target (never enabled by default)
- [`parity`](parity.md): the `parity_` reads Nethermind and Erigon serve: block receipts, storage keys, pending transactions, peers, enode (never enabled by default)
- [`personal`](personal.md): `personal_listAccounts` only (`[]`: no RPC accounts; never enabled by default)
- [`trace`](trace.md): Parity-style flat call traces (never enabled by default)
