# xone snapshot

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Export, export-genesis, import, verify, publish, serve, or compare checkpoint providers for an anchored snapshot (issues #38, #712, #1199, #1201 and #1203).

Usage: xone snapshot <COMMAND>

Commands:
  export-genesis  Write the state at --at as a reusable XDC genesis JSON for a new private chain (#1203). Requires a new --chain-id and --validators. The source state root is recomputed and checked before writing. The fork table is written next to the genesis file, or to --forks-out.
  export          Write an anchored snapshot of the datadir's own state at --at (default: the latest committed epoch switch, on V1 the highest sealed block).
  import          Verify a snapshot against the pins and install it into an empty datadir; an interrupted run resumes. --seed fetches closed XSEG history chunks from one or more HTTP seeds first (#195).
  publish         Stream an authenticated snapshot of the datadir to object storage, verify the uploaded bytes, then write catalog metadata and a latest pointer (#712). Importers must still pass the immutable archive URL and --checksum plus --pins; do not trust latest alone.
  serve           Serve a finalized snapshot and its signed manifest over HTTP, with a bearer token, Range resume and a concurrent-download limit (#1199). Plaintext is allowed only on loopback.
  checkpoint      Query an allowlist of HTTPS checkpoint providers, compare their signed anchors, and print the pinned or quorum-matching checkpoint (#1201). Dynamic discovery is off by default. A health response alone cannot select a checkpoint.
  verify          Verify a snapshot against the pins (anchor, checksums, trailer, proofs, state root) and install nothing. Touches no datadir; exit 0 only when every check passes.
  help            Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
