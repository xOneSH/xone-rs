# xone snapshot seed

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Seed a snapshot file to BitTorrent peers. The file is checked against the piece hashes of the .torrent first and nothing is served on a mismatch. Only handshakes for that info-hash are answered. Requests outside the file or above 16 KiB drop the peer. Upload is limited per peer and in total; only a few peers are unchoked. With --announce-staging the seeder tells the trackers of the .torrent that it has the whole file (event=completed, left=0) and repeats every 30 minutes. Runs until stopped. Off unless this command is run.

Usage: xone snapshot seed [OPTIONS] --torrent <file> --file <file>

Options:
      --torrent <file>
          Metainfo file.

      --file <file>
          The snapshot file to serve.

      --listen <addr>
          TCP address to listen on.

          [default: 0.0.0.0:6881]

      --max-conns <n>
          Peer connections at once.

          [default: 20]

      --unchoke <n>
          Peers unchoked at once.

          [default: 4]

      --peer-rate <bytes/s>
          Upload limit per peer (0: none).

          [default: 4194304]

      --total-rate <bytes/s>
          Upload limit in total (0: none).

          [default: 16777216]

      --announce-staging <dir>
          Announce to the trackers of the .torrent; this directory holds the reply.

  -h, --help
          Print help
```
