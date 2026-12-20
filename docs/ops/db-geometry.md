# MDBX capacity and growth (`--db.max-size`, `--db.growth-step`)

`chain.mdbx` (under `<datadir>/xone`) is an MDBX memory map with an upper bound and a growth step.

| flag | default | bounds |
|---|---|---|
| `--db.max-size` | `1TB` | `16MB` ..= `8TB` (MDBX's limit with 4 KiB pages) |
| `--db.growth-step` | `64MB` | `1MB` ..= `--db.max-size` |

Sizes are bytes or a number with `KB`/`MB`/`GB`/`TB` (also `KiB`..`TiB`); every suffix is a power
of 1024. The TOML keys are `[sync] db_max_size` and `db_growth_step`, in bytes; `xone dumpconfig`
prints them.

- Startup validates both values and refuses an existing `mdbx.dat` larger than `--db.max-size`,
  naming the file and the flag, before the database opens.
- Raising `--db.max-size` on an existing database keeps every row: restart with the new value.
- When the map is full a write fails with an `MDBX_MAP_FULL` error that names `--db.max-size`; the
  failed transaction aborts and committed data is intact. Restart with a larger maximum.
- Durability (`SyncMode`, group commit) is independent of the geometry.
- A larger step means fewer remaps under heavy import; a smaller one means a smaller file on disk.

## Automatic compaction

`--db.autocompact` (off by default) rewrites `chain.mdbx` at the next start after prune or finalization, only when `--db.autocompact.interval` (default 24h) has passed. The live database is never replaced while it is open. The foreground command is `xone db compact`, with `--if-due` to skip the work when the interval has not passed.

`xone import <file>` into a datadir compacts `chain.mdbx` itself once the import has finished and the database is closed, when it added blocks. A bulk import commits one block at a time and the rewritten pages stay in the file as free pages, so the file ends several times larger than its rows; compaction gives them back. The step uses the same swap as `xone db compact`, so a stop at any point leaves the old or the new database whole. It is skipped, with a note on stderr, when fewer than 64 MiB are free pages or the volume cannot hold the copy beside the old file (the live rows, an eighth more, and one growth step). `xone import --no-compact` leaves the file as the import wrote it. A skipped or failed compaction does not change the exit code.

## Unclean stop of a group-commit node

A node that does not sign commits without fsync (`SafeNoSync`). After `kill -9`, a crash or a
full disk, every read-only `xone db` command (`stats`, `metadata`, `copy`, `compact`,
`segments verify`) fails with `MDBX_WANNA_RECOVERY`: MDBX must finish a recovery step that a
read-only open cannot do. With the node stopped, run `xone db recover --datadir <dir>`. It takes
the datadir lock, opens `chain.mdbx` read-write with the default geometry, its maximum raised
to fit a larger `mdbx.dat`, lets MDBX recover to the last commit it keeps, and closes. It does not sync,
replay or use the network. Then retry the command. It needs one growth step (64 MiB) of free
space and refuses with "free some space first" below that: on a full filesystem the read-write
open would die. A datadir run with a non-default `--db.max-size` or `--db.growth-step` has them
re-applied by the node on its next start.
