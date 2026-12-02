# xone snapshot

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Export, export-genesis, import, verify, publish, serve, manifest, fetch, or compare checkpoint providers for an anchored snapshot.

Usage: xone snapshot <COMMAND>

Commands:
  export-genesis  Write the state at --at as a reusable XDC genesis JSON for a new private chain. Requires a new --chain-id and --validators. The source state root is recomputed and checked before writing. The fork table is written next to the genesis file, or to --forks-out.
  export          Write an anchored snapshot of the datadir's own state at --at (default: the latest committed epoch switch, on V1 the highest sealed block).
  import          Verify a snapshot against the pins and install it into an empty datadir; an interrupted run resumes. --seed fetches closed XSEG history chunks from one or more HTTP seeds first.
  publish         Stream an authenticated snapshot of the datadir to object storage, verify the uploaded bytes, then write catalog metadata and a latest pointer. Importers must still pass the immutable archive URL and --checksum plus --pins; do not trust latest alone.
  serve           Serve a finalized snapshot and its signed manifest over HTTP, with a bearer token, Range resume and a concurrent-download limit. Plaintext is allowed only on loopback.
  checkpoint      Query an allowlist of HTTPS checkpoint providers, compare their signed anchors, and print the pinned or quorum-matching checkpoint. Dynamic discovery is off by default. A health response alone cannot select a checkpoint.
  verify          Verify a snapshot against the pins (anchor, checksums, trailer, proofs, state root) and install nothing. Touches no datadir; exit 0 only when every check passes.
  manifest        Write a BitTorrent metainfo (.torrent: BEP-3 SHA-1 pieces, BEP-19 url-list web seeds) for a snapshot file, so a node can fetch it piece by piece from plain HTTP hosts. A tracker is not written by this command; a metainfo from another tool may carry one.
  seed            Seed a snapshot file to BitTorrent peers. The file is checked against the piece hashes of the .torrent first and nothing is served on a mismatch. Only handshakes for that info-hash are answered. Requests outside the file or above 16 KiB drop the peer. Upload is limited per peer and in total; only a few peers are unchoked. With --announce-staging the seeder tells the trackers of the .torrent that it has the whole file (event=completed, left=0) and repeats every 30 minutes. Runs until stopped. Off unless this command is run.
  fetch           Download a snapshot from the web seeds of a .torrent with HTTP Range requests and from BitTorrent peers (HTTP tracker announce, BEP-3 peer wire, download only; no upload, no DHT). A missing piece comes from whichever source has it. Each piece is checked against its SHA-1 before it is written; a peer that sends a bad piece is banned and a bad piece is refused; a rerun resumes. The assembled file is then verified like `snapshot verify`. Nothing is installed.
  help            Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
