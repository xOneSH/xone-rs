# xone verify

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Verify chain blocks without holding the state (#2613).

Usage: xone verify <COMMAND>

Commands:
  stateless  Check a range of blocks from RPC endpoints: fetch each block and its debug_executionWitness, execute it on the witness only, compare the state root, receipts root, gas used and bloom with the header, and check that the headers link by parent hash from a trusted anchor hash and that the validators made them (XDPoS V1 seals, V2 quorum certificates and leader signatures, from the masternodes of the anchor's epoch). One JSON line per block in --report; a failed block is recorded and the run goes on. Exit 0 when every block is ok, 1 when one failed, 2 on a bad argument or an unusable endpoint. No code cache or --follow yet.
  help       Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
