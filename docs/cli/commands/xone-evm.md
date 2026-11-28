# xone evm

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
EVM tools on the xOneRS executor.

Usage: xone evm <COMMAND>

Commands:
  t8n          geth's state transition tool (t8n): apply the transactions of --input.txs to --input.alloc in the block of --input.env and write the result and the post alloc in geth's formats. Frontier to ConstantinopleFix, txs.rlp input (issue #230 part 1). Exit codes as geth: 2 EVM, 3 config, 10 JSON, 11 IO, 12 RLP.
  statetest    Run a GeneralStateTests / EEST state_test fixture and print geth's [{name,pass,fork,stateRoot}] line. With --state.eth, Istanbul and later run under Ethereum rules (#10). Exit 1 if a case fails or none ran.
  blocktest    Run a BlockchainTests fixture and print geth's [{name,pass,fork}] line. With --state.eth, Istanbul and later run under Ethereum rules. Block RLP uses this client's header encoding. Exit 1 if a case fails or none ran.
  t9n          Run EEST transaction_tests fixtures (geth evm t9n): per fork, decode the bytes, recover the sender, compute the hash and intrinsic gas, apply the fork's validity rules and compare with the fixture (#2632). One JSON row per case on stdout; exit 1 when a case fails. [alias: transaction]
  run          Run EVM bytecode under the rules of a network and block (or an Ethereum fork) and print the return data, the gas used and the status; --trace prints each step, --bench times repeated runs (geth evm run, #2603).
  witness      Export a block execution witness or replay a block from one, without the original database (#467).
  opcode-perf  Run the adversarial opcode and precompile corpus: check each fixture's correctness oracle, then print cold/warm gas-normalized timings, variance, input shape, and machine/build provenance. No cross-chain speed claim is made (#483).
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
