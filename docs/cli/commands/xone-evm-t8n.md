# xone evm t8n

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
geth's state transition tool (t8n): apply the transactions of --input.txs to --input.alloc in the block of --input.env and write the result and the post alloc in geth's formats. Frontier to ConstantinopleFix, txs.rlp input (the standalone EVM tool issue part 1). Exit codes as geth: 2 EVM, 3 config, 10 JSON, 11 IO, 12 RLP.

Usage: xone evm t8n [OPTIONS]

Options:
      --input.alloc <value>
          [default: alloc.json]

      --input.env <value>
          [default: env.json]

      --input.txs <value>
          [default: txs.rlp]

      --state.fork <value>
          [default: GrayGlacier]

      --state.chainid <value>
          [default: 1]

      --state.reward <value>
          [default: 0]

      --output.basedir <value>
          [default: ""]

      --output.result <value>
          [default: result.json]

      --output.alloc <value>
          [default: alloc.json]

      --state.eth
          Use Ethereum fork rules so official EEST fixtures can run.

  -h, --help
          Print help
```
