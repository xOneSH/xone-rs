# xone snapshot manifest

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Write a BitTorrent metainfo (.torrent: BEP-3 SHA-1 pieces, BEP-19 url-list web seeds) for a snapshot file, so a node can fetch it piece by piece from plain HTTP hosts. A tracker is not written by this command; a metainfo from another tool may carry one.

Usage: xone snapshot manifest [OPTIONS] --in <file> --out <file> --url <url>

Options:
      --in <file>
          Snapshot file. Its name may hold only ASCII letters, digits, '.', '_' and '-'.

      --out <file>
          The .torrent file to write.

      --url <url>
          Web seed URL of the whole file; a URL ending in / gets the file name appended. Repeat for more seeds.

      --piece-len <bytes>
          Piece length (default 4194304, at most 67108864).

  -h, --help
          Print help
```
