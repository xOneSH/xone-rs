# RPC vectors

The answers of the geth-XDC archives (Apothem `$XONE_ARCHIVE_SSH:21105`, net2040 `$XONE_ARCHIVE_SSH:10071`, read-only, 4 HTTP requests per second, at most 5 calls per request, geth-XDC at `conformance/PIN`) to every in-scope method, at 50 blocks per network spread over the fork rows, the V1 to V2 switch and the epoch switches, plus the "live" calls (head, node, peers, probes) once. One file per method, `<network>/<method>.jsonl`, one line per call: `{network, block, class, request, response}`. The `response` is the archive's JSON verbatim, errors included; a response over 1 MiB is not stored (`omitted`). Read by `conformance/rpc-parity`. Never edit a vector by hand: run `built/build.py` again.

Apothem also holds eight blocks of the replayed window that carry transactions (`build.py apothem 16,17,...`), because the sweep can only compare receipts, transactions and traces on blocks the harness has executed.

Replay: `cargo run -p xone-rpc-parity -- --network apothem|net2040|all`; the machine-readable report is local output, written to `target/rpc-parity/<network>.json` (change it with `--out`).

## Calls with their state (`built/prestate.py`)

`eth_call`, `eth_estimateGas` and `eth_createAccessList` need the state of their block, which the sweep holds for no net2040 block. `prestate.py <network> <method> [--overrides]` records each call with the archive's answer, the `prestateTracer` answer of `debug_traceCall` for the same call (every account, code and slot it reads) and `debug_getRawHeader` of the block, in `<network>/calls-<method>[-overrides].jsonl`. The sweep replays each such line on that state alone. Net2040 carries no user transactions, so the calls are fixed templates (validator-contract reads, a transfer, contract creations that read state, call a precompile, halt or revert, out of gas) at 8 blocks from before Berlin to the head.

`prestate.py net2040 debug_traceCall` records the struct logger (the default tracer) the same way: 96 calls, compared byte for byte. Two gaps are left out of the recording and stay open with the struct-logger work: from net2040's Amsterdam rows the gas above 2^24 is a reservoir that the GAS opcode, the CALL costs and the result `gas` show differently from geth, and the `gasCost` of a step that runs out of gas is the attempted cost in geth. The calls therefore give 10,000,000 gas and the out-of-gas template is not recorded.

`prestate.py net2040 eth_call --overrides`, `eth_estimateGas --overrides` and `debug_traceCall --overrides` record state and block overrides (14 templates at 8 blocks, 112 calls each, one with the `feeRecipient` block override and one with `coinbase`, which the pinned geth ignores as an unknown field). `debug_traceCall:callTracer` and `debug_traceCall:prestateTracer` record the two native tracers on the 96 plain calls. All compare equal.

`debug_traceCall:flatCallTracer`, `:flatCallTracer-parity` (`convertParityErrors`) and `:flatCallTracer-precompiles` (`includePrecompiles`) record the flat tracer on the 96 plain calls; all equal.

Apothem carries the same `prestate.py` recordings at nine blocks (901 and one after each fork row up to 85,000,000; `BLOCKS["apothem"]`): `eth_call`/`eth_estimateGas` with overrides (126 each), `eth_createAccessList` (117), `debug_traceCall` with the struct logger (2 blocks, 24 calls, `--blocks 901,84333001`), with overrides (3 blocks, 42 calls), `callTracer`, `prestateTracer`, `flatCallTracer` and `flatCallTracer-parity` (108 each). The struct-log files are limited to a few blocks because a trace of the 0x88 reads is large (36 MB at nine blocks). All compare equal.
