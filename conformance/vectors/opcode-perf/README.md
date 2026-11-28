# Adversarial opcode and precompile performance corpus (#483)

Deterministic fixtures for `xone evm opcode-perf`. Each fixture has a correctness
oracle (expected output, gas used, and success). The command times cold and warm
runs, reports gas-normalized latency, variance across repeats, the input shape,
and machine/build provenance.

Timings are for the machine and build that produced them. No cross-client or
cross-chain speed claim is made. Do not copy results from one host onto another.

```
xone evm opcode-perf --corpus conformance/vectors/opcode-perf/corpus.json --repeats 5
```
