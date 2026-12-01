# Apothem datadir size comparison

The Apothem datadir size issue already recorded a size table on 2026-11-14. This change does not restated or invent a new measurement.

`ops/bench/datadir-breakdown.sh <datadir>` prints a per-directory and large-file breakdown so an operator can reproduce that comparison on a follower datadir (xOneRS, geth-XDC, and other forks on the same host and the same head).

## Checklist

1. Sync each client to the same Apothem head (or record the head each one has).
2. Run `ops/bench/datadir-breakdown.sh` on each datadir and keep the markdown.
3. Compare components (MDBX, ancient/segment history, logs, snapshots). Use the 2026-11-14 table on the issue as the prior baseline, not as a result of this commit.
4. Any waste-fix that follows belongs in a separate code change, with a new measured table.
