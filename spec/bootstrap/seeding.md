# Seeded XSEG history distribution

A closed history chunk is an immutable XSEG file (`static/<segment>/<first>.seg`)
with a CRC per frame and a keccak256 of the whole file. The active chunk and
the MDBX store are never part of this protocol. BitTorrent is out of scope
(plan #1 B3.7). Issue #195.

## Manifest

A seed serves `GET /manifest` as JSON, version `XSM1`:

```json
{
  "version": "XSM1",
  "pin": { "number": 900, "hash": "0x…" },
  "chunks": [
    { "segment": "headers", "first": 0, "last": 99999, "keccak": "0x…", "bytes": 123 }
  ]
}
```

Each chunk is a closed file: `(segment, first_block, last_block, keccak256(file))`.
The `pin` names a checkpoint. The manifest is data. The importer's pins file
(`<number> <0x hash>` lines, `spec/bootstrap-anchor.md`) is the authority: a
manifest whose `pin` is not in that list is refused.

The pins file also binds the chunks (#3122): one
`chunk <segment> <first> <last> <0x keccak256>` line per chunk. Every chunk of
the manifest must match one such line exactly. A chunk with no line, another
`first`/`last` or another digest refuses the whole manifest, and so does a
chunk listed twice. The digests the importer checks therefore come from the
pins, not from the seed.

## Serving

`--history.serve <addr>` starts a read-only HTTP listener, off by default.

- `GET /manifest`
- `GET /chunk/<segment>/<first>.seg` with `Range: bytes=` support

`--history.serve-pin <number>=<0x hash>` (or `<datadir>/history.pin`) is the
checkpoint written into the manifest. Per-IP token buckets from
`xone_primitives::limits` bound the response rate. No import-p99 figure is
claimed.

## Import

`xone snapshot import --seed <url> --seed <url> --pins <file>` fetches each
seed's manifest, keeps the first whose checkpoint and chunks match the pins, assigns chunks
round-robin, resumes with `Range`, and verifies keccak256 against the
pinned digest before renaming the file into the datadir. A seed that sends one
bad chunk, or that drops the connection, is not used again. After three
failed seeds for a chunk the import stops with a typed error.
