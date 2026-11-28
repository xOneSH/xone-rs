# xone evm opcode-perf

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run the adversarial opcode and precompile corpus: check each fixture's correctness oracle, then print cold/warm gas-normalized timings, variance, input shape, and machine/build provenance. No cross-chain speed claim is made (#483).

Usage: xone evm opcode-perf [OPTIONS]

Options:
      --corpus <corpus.json>
          [default: conformance/vectors/opcode-perf/corpus.json]

      --repeats <n>
          Timed runs per fixture in each of the cold and warm modes

          [default: 5]

  -h, --help
          Print help
```
