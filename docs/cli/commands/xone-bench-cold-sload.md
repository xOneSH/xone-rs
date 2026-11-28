# xone bench cold-sload

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Execute blocks of cold SLOADs on a datadir written by xone db bloat (#2589): each block is calls that read slots no earlier block of the run read, up to the block gas limit. Every block runs on the head state and nothing is committed. Prints one JSON object: open time, p50/p99/max block time, Mgas/s, slots read and bytes read from disk. Takes its own --datadir; the network flags are not used.

Usage: xone bench cold-sload [OPTIONS] --datadir <dir>

Options:
      --datadir <dir>


      --blocks <n>
          [default: 10]

  -h, --help
          Print help
```
