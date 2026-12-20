# xone evm statetest

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run a GeneralStateTests / EEST state_test fixture and print geth's [{name,pass,fork,stateRoot}] line. With --state.eth, Istanbul and later run under Ethereum rules. Exit 1 if a case fails or none ran.

Usage: xone evm statetest [OPTIONS] <fixture.json>

Arguments:
  <fixture.json>


Options:
      --state.chainid <value>
          [default: 1]

      --state.eth
          Use Ethereum fork rules (EIP-2028 at Istanbul, EIP-2929 at Berlin, no XDCx precompiles) so official EEST fixtures can run.

      --json
          Print the EIP-3155 trace of each case to stderr, one JSON object per opcode, then {"output","gasUsed"} and {"stateRoot"}, as geth's `evm statetest --json` (the goevmlab xone driver).

      --exec.backend <revm|evm2>
          Execution engine. revm (default) runs the block executor as before. evm2 runs each case through xone_evm::api::run_tx on evm2 1.0.0, Ethereum and XDC rules (a wide balance is refused); it needs a build with `--features evm2-backend` and is a startup error otherwise. Here evm2 covers the api::run_tx path; `xone evm blocktest` and `xone bench sync` take --exec.backend for the block executor, and the node, t8n and every other command stay on revm.

          [default: revm]
          [possible values: revm, evm2]

      --exec.api
          Run each case through xone_evm::api::run_tx (one transaction on the prestate, no block rules) instead of the block executor. Implied by --exec.backend evm2 and --exec.diff.

      --exec.diff
          With the api path, run each case on both revm and evm2 and report every case whose result, logs or state root differ; exit 1 on any divergence. An EIP-8141 frame transaction (type 6) has no api form: it runs on the block executor on both engines and its state root, logs hash and rejection are compared. Needs `--features evm2-backend`.

      --exec.block
          Run each case on the block executor (the default path) with the --exec.backend engine, as `xone evm blocktest --exec.backend` does. evm2 needs `--features evm2-backend`.

      --exec.trace <call>
          With the api path, trace each case with the executor's callTracer (withLog; 4byteTracer reads the same tree); with --exec.diff, a tree that differs between the engines is a divergence. A case evm2 hands to revm (wide balance) is traced on revm.

          [possible values: call]

      --exec.trace.out <file.jsonl>
          With --exec.trace, write each case's traces on the first engine as one JSON line {name, fork, index, callTrace, prestate, prestateDiff} (the tracers' debug form), for comparison with a reference client.

  -h, --help
          Print help
```
