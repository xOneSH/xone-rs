# xone download-era

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Download era1 history files from a mirror (an https URL, or http on a loopback host, whose index lists them) into a directory. Each file is checked against the sha256 of --checksums or of the mirror's checksums.txt, and a file without one is refused. An interrupted download resumes on the next run. With --import (and --chain) the files are then imported as by import-era.

Usage: xone download-era [OPTIONS] <url> <dir>

Arguments:
  <url>


  <dir>


Options:
      --download.max-size <size>
          Largest era file to download, in bytes or with a K, M, G or T suffix (default 4GiB); it applies to every download.

      --epoch <range>
          Eras to fetch: a..b, a.., ..b or n (inclusive).

      --block <range>
          Fetch the eras that hold these blocks (8192 blocks an era).

      --checksums <file>
          A pinned checksum list (`<sha256> <name>` per line, or one digest per file in listing order) used instead of the mirror's.

      --import
          Import the files after the download.

  -h, --help
          Print help
```
