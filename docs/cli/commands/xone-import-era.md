# xone import-era

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Import pre-merge history from era1 files (a directory, or an http(s) URL whose index lists them) into the datadir of an Ethereum network (--chain). Every file is verified (chain links, total difficulty, accumulator root against the root in its name and --accumulators), then each block goes through the node's block validation and durable commit.

Usage: xone import-era [OPTIONS] <dir|url>

Arguments:
  <dir|url>


Options:
      --download.max-size <size>
          Largest era file to download, in bytes or with a K, M, G or T suffix (default 4GiB); it applies to every download.

      --accumulators <file>
          Known accumulator roots, one 0x root per line in era order; a file whose root differs is refused. Mainnet has a built-in table of the 1,896 full epochs.

  -h, --help
          Print help
```
