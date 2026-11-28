# xone network shadowfork

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write a private network like init whose genesis holds the head state of a stopped source datadir (#2587): every account, its code and storage, except the protocol contracts, which come from the devnet genesis so the 0x88 candidate list names the local masternodes. New chain id; static peers only, no bootnodes. Refuses a running source (datadir lock) and chain ids 50 and 51. Every account and slot needs its stored preimage. To fork at an earlier block, unwind a copy of the source first (xone db unwind).

Usage: xone network shadowfork [OPTIONS] --source <datadir> --out <dir> --chain-id <n>

Options:
      --source <datadir>


      --out <dir>


      --masternodes <n>
          [default: 4]

      --period <n>
          [default: 2]

      --chain-id <n>


      --base-port <n>
          [default: 30303]

  -h, --help
          Print help
```
