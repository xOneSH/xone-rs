# Historical state reconstruction (`xone db reconstruct`)

Issue: historical state reconstruction. Rebuilds a historical-state frontier from a complete retained block history.

The node must be stopped: the command takes the datadir lock.

```
xone db reconstruct --datadir <dir> [--from N] [--to N] [--batch N]
```

- `--from` defaults to 0 (genesis).
- `--to` defaults to the current head.
- `--batch` defaults to 64 blocks per atomic commit.

## What it does

1. Refuses a range whose block history is incomplete (a missing header is an error, not a skip).
2. Starts from the nearest verified post-state at or below `--from` (genesis, an archive row, or a live head state the store still holds).
3. Replays in bounded batches and writes `datadir/xone/reconstruct.v1.json` after every successful batch (temp file + rename, so a crash cannot leave a half-written frontier).
4. On restart, work resumes from that frontier. A request that would move the frontier backward is refused.

The frontier records the last reconstructed block and its post-state root. A later run with a lower `--to` is rejected.

## What it is not

This command does not rewrite MDBX history tables or change the live head. It walks the retained chain, checks every block is present, and records a resumable frontier of header post-state roots. Serving historical state at an arbitrary block still requires the node to hold that state (archive history or a retained window).
