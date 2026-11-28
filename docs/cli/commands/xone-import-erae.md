# xone import-erae

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Import pre- and post-merge history from EraE noproofs files (.ere / .erae) in a directory into the datadir of an Ethereum network (--chain). With --remote-url, missing epoch files are downloaded from that https mirror (or http on a loopback host) first, checked against --checksums or the mirror's checksums_sha256.txt, and an interrupted download resumes on the next run. Every file is verified (layout, chain links, total difficulty and accumulator when present, and sha256 against --checksums or the directory's checksums_sha256.txt when that file exists), then each block goes through the node's block validation and durable commit. Proof-profile files are refused.

Usage: xone import-erae [OPTIONS] <dir>

Arguments:
  <dir>


Options:
      --download.max-size <size>
          Largest era file to download, in bytes or with a K, M, G or T suffix (default 4GiB); it applies to every download.

      --from <block>


      --to <block>
          Last block included (0 or omitted: no bound).

      --checksums <file>
          A pinned checksum list (`<sha256> <filename>` per line) used instead of the directory's or the mirror's checksums_sha256.txt.

      --remote-url <url>
          Download missing EraE files from this mirror before the import.

  -h, --help
          Print help
```
