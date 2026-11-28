# Troubleshooting a new node, by symptom (#682)

Each entry: the symptom, one command that detects it, the result that confirms it, and the
recovery. Recovery never deletes or replaces key material (`keystore/`, the node key, the
signer safety record `<datadir>/xone/safety`) and never disables block or state validation:
no step here turns off checks to "get past" an error. When in doubt, stop the node and ask.

| # | Symptom | Detect | Confirms it | Recovery |
|---|---|---|---|---|
| 1 | Node exits at start with `XONE-E00n` | read the second stderr line | `[XONE-E00n] …` | follow [errors.md](errors.md) for that id |
| 2 | Start refused: setting invalid | `xone checkconfig <same flags>` | exit 2 and the key named | fix that flag, env var or config key; re-run checkconfig |
| 3 | `datadir … in use by another process (locked)` | `pgrep -a xone` | a second xone on the same `--datadir` | stop the other one; never delete `LOCK` of a running node |
| 4 | `datadir was initialised for chain …` | `cat <datadir>/xone-chain.json` | its chain id/genesis differ from the start flags | use the matching `--network`, or a new `--datadir` for the other chain |
| 5 | Port already taken | `ss -ltnup \| grep <port>` | another process holds it | stop it, or plan ports: `ops/xone-ports.sh plan <instance>` |
| 6 | 0 peers after 10 minutes | `xone p2p check --network <net> --datadir <dir>` | no `ok` line | act on the first failing word (`unresolved`, `refused`, `unreachable`, …); open P2P TCP+UDP (`ops/xone-firewall.sh`) |
| 7 | Head does not move | `xone sync-status --count 3 --interval 20` | `stale` or no progress | check peers (row 6) and disk (row 8); the reason is printed |
| 8 | Disk nearly full / import stopped | `xone db usage --datadir <dir>` and `df -h <dir>` | free space under the stop line | grow the volume or move the datadir; do not delete files inside it |
| 9 | Blocks rejected as from the future, late seals | `xone doctor` | `clock` is `warn` or `fail` | [clock.md](clock.md): enable a time service; xone never sets the clock |
| 10 | Too few file descriptors / OOM kills | `xone doctor` | `open files` or `cgroup memory` `fail` | raise `LimitNOFILE` / the memory limit as the line says |
| 11 | RPC not reachable from an app | `xone wait-ready --rpc http://127.0.0.1:8545 --timeout 10` on the node host | exit 0 locally | it is local-only by design: use `ops/xone-tunnel.sh`; check `ops/xone-exposure.sh` before exposing anything |
| 12 | Service restarts again and again | `ops/xone-logs.sh <instance> --since 30m` | the same error before each start | fix that error (rows 1–10); `systemctl reset-failed xone@<instance>` after |
| 13 | Upgraded, but the node reports the old version | `ops/xone-version.sh <instance>` | `stale` or `mismatch` | restart the instance; roll back with [upgrade-rollback.md](../../ops/upgrade-rollback.md) if needed |
| 14 | Container cannot write `/data` | `docker logs <name> 2>&1 \| grep -i 'permission denied'` | `Permission denied` | `ops/prepare-datadir.sh <host dir>` then `--apply` |
| 15 | OS unsupported or reboot pending | `xone doctor` | `os` or `reboot` `warn` | upgrade the OS / reboot at a time you choose, before a long sync |

Collecting help: attach `xone --version`, `xone doctor`, `xone checkconfig`, `xone db metadata --datadir <dir>` output and the last
`ops/xone-logs.sh <instance> --since 1h` (secrets are redacted by the script). Never attach
`keystore/`, the node key, password files or the safety record.

## Compare two datadirs (#843)

`xone db diff --left A --right B [--table NAME ...] [--from HEX] [--to HEX] [--max-diffs 100]`
compares the `chain.mdbx` rows of two datadirs, read-only. Output is JSON lines: first `sides`
(path, schema, genesis hash and committed-head row of each), then one line per `changed`,
`missing_right` or `extra_right` row (table, hex key, the first 64 bytes of each value and its
length), then `summary`. Exit 0: identical; 1: differences (or an error); 3: `incompatible`
(different schema or genesis, nothing compared). Rows are read 1024 at a time from each side
and merged by key, so memory does not grow with the table. Each side is read in one MDBX read
transaction (a coherent snapshot); on a running node that holds back page reuse for the length
of the run, so prefer a stopped node or a copy. The same database cannot be both sides.
