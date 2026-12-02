# xone snapshot fetch

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Download a snapshot from the web seeds of a .torrent with HTTP Range requests and from BitTorrent peers (HTTP tracker announce, BEP-3 peer wire, download only; no upload, no DHT). A missing piece comes from whichever source has it. Each piece is checked against its SHA-1 before it is written; a peer that sends a bad piece is banned and a bad piece is refused; a rerun resumes. The assembled file is then verified like `snapshot verify`. Nothing is installed.

Usage: xone snapshot fetch [OPTIONS] --torrent <file|url> --out <file> --pins <file> --network <network>

Options:
      --torrent <file|url>
          Metainfo file, or an https:// URL (http:// only on loopback).

      --info-hash <hex>
          Pinned info-hash (40 hex digits, from the publisher). A metainfo with another info-hash is refused before anything is downloaded.

      --out <file>
          Where the verified snapshot is written.

      --pins <file>


      --staging <dir>
          Directory for the temporary copy of the chunks read (default: the system temporary directory).

      --max-age-cap <seconds>


      --download.max-size <size>
          Largest snapshot to download, in bytes or with a K, M, G or T suffix (default 2 TiB); it applies to every download.

      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040]

  -h, --help
          Print help
```
