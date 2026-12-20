# Upgrade N to N+1, and back

Hosts: followers first. A producer (signer) host is upgraded only with the owner present, one at a time.
Stamps below are `xone --version`. Do every step on one host, then repeat. The rehearsal that proves these
steps on a loopback devnet is in `docs/ops/release-rehearsal.md`.
For a signing node, `ci/drill-upgrade-rollback.sh` walks sections A, B2 and B3 on a 4-masternode loopback chain
(`REL_N=<old xone> REL_N1=<new xone>`; `DRILL_V2=1` starts the chain in V2 with `network init --v2`, so the safety record carries V2 votes, timeouts and QC rounds; both binaries must include the V2 genesis fix, an older release stalls at block 0. A V1 `network init` chain of more than one masternode halts after the first checkpoint, block 900, unless `--switch-block 900` starts V2 there) and checks that the keystore and node
key are unchanged, the safety record never drops, and the node seals again after each step.

## Rules that decide the path

1. **Datadir format version (ADR-005 section 12).** The binary refuses a datadir whose format version it
   does not know: `FormatVersion(found)` (D5). An older datadir under a newer binary needs a migration
   (`xone db migrate`, offline, resumable, the manifest is written last). A newer datadir under an older
   binary is **always refused**: there is no in-place downgrade. So the release notes of N+1 must say
   "datadir format: unchanged" or "datadir format: N -> N+1, migration required". Read that line first.
   - Format unchanged: rollback is "install the old binary and start".
   - Format changed: rollback is "restore the backup taken before the upgrade". Without a backup there is no
     way back except a resync.
2. **Safety record (ADR-010 section 5).** `datadir/xone/safety/` is the anti-equivocation record; it only
   rises. A rollback **never lowers it**: do not delete `datadir/xone/safety/`, do not restore it from a backup,
   do not copy it between hosts. The restore in step B3 skips `xone/safety/` when the host signs. After a
   chain rollback the signer may refuse to vote in rounds it re-visits; that is the intended cost. Any
   restore that would bring back an older `xone/safety/` is an operator action outside the node and the node
   treats the next start as unproven (ADR-010 section 8). On a follower there is no signer and no record.
3. One signer at a time. Never start the old and the new unit together on one datadir (the `flock` on
   the `flock` on `datadir/xone/safety/safety.rec` stops a second process on one host; it does not stop two hosts).

Installed from a package (ops/install.md)? Upgrade is `systemctl stop xone@<net>`, the backup of step A3, then
`apt install ./xone_<N+1>_amd64.deb` (or `dnf upgrade`); rollback is `apt install xone=<N>` (or `dnf downgrade xone`)
with the same format rule 1. The package keeps `/etc/xone` and the datadir and never restarts the unit: start it
yourself after the stamp check. The package runs `systemctl daemon-reload` (when systemd is running), so a
changed `xone@.service` is used at that start; on a host where it could not, run `systemctl daemon-reload` first.

`ops/xone-install.sh list` shows the installed versions with their binary hashes, and `use <V>` switches the active
one atomically. A switch to an older version is refused unless you pass `--format-unchanged` (the release notes say
so, rule 1) or `--backup DIR` (the pre-upgrade datadir backup). It replaces the `mv /opt/xone` steps below.

A validator cannot use the staged `xone upgrade run` (`XONE_SUPERVISE=1`): with a staged plan it refuses a node
that mines (`--mine`, `XONE_MINE`/`GETH_MINE` or `mine` in the `--config` file, with the node's own precedence)
and exits 78, since the node refuses `--halt.block` with `--mine`. The systemd and podman units do not restart on
78; Docker compose (`restart: unless-stopped`) cannot exclude an exit code and restarts into the same refusal, so
remove the staged plan or `XONE_SUPERVISE` there. To switch a validator at a fork
height, stop it at that height and do steps A3-A4 by hand, or run a binary whose own fork gate activates the rule.
Letting a supervised validator stop sealing at the halt is an open owner option.

## A. Upgrade

```bash
V=<N+1>                                            # e.g. 0.2.0
# A1 verify the new release exactly as in ops/install.md steps 1-5, in a scratch directory
# A2 note the state before
curl -s -X POST -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' 127.0.0.1:8545
/opt/xone/xone --version                           # the stamp of N
# A3 stop, back up, swap
systemctl stop xone@apothem                        # exit 0 within 15 s; check: systemctl is-active xone@apothem
cp -a /data/xone/apothem /data/xone/apothem.pre-$V # whole datadir, node stopped (xone/safety/ included on a signer)
mv /opt/xone /opt/xone.N && install -d /opt/xone && cp -r xone-$V-linux-x86_64/. /opt/xone/
/opt/xone/xone --version                           # the stamp of N+1
# A4 start and prove
systemctl start xone@apothem
journalctl -u xone@apothem -n 20                   # no FormatVersion, no refused datadir
# head is at or above the value in A2, and rises; web3_clientVersion equals the new stamp
```

The backup needs the same free space as the datadir. Keep `/opt/xone.N` and the backup until N+1 has run
one epoch.

## B. Rollback

```bash
# B1 stop the new binary
systemctl stop xone@apothem
# B2 format unchanged: put the old binary back and start
rm -r /opt/xone && mv /opt/xone.N /opt/xone && systemctl start xone@apothem
# B3 format changed (the new binary migrated): restore the pre-upgrade copy instead
#   the helper stages the copy, keeps the CURRENT safety record (never lowered), keeps apothem.failed, and stops with
#   an error before the swap if any safety file is missing, unreadable or fails to copy. Nothing after && runs then.
ops/tools/xone-rollback-restore.sh /data/xone/apothem /data/xone/apothem.pre-$V && \
  rm -r /opt/xone && mv /opt/xone.N /opt/xone && systemctl start xone@apothem
# B4 prove: stamp of N, head resumes and rises, no xone/safety/ file is older than before the upgrade
```

The follower datadir keeps `xone-chain.json` (chain id and genesis hash) and `xone/` (segments, `head.json`,
checkpoints). A restart after B2 or B3 replays from the newest checkpoint that belongs to the stored chain
and catches up by peers; it never starts again at block 0 on a datadir that holds blocks.

## C. When to stop and ask

* `FormatVersion` on start of N+1: the datadir is older than N+1 knows and no migration ran. Do B2/B3, then
  read the release notes.
* `FormatVersion` on start of N after rollback: the datadir is newer. Use B3. Do not edit the manifest.
* The head does not rise after 5 minutes with peers connected: roll back (B), keep the failed datadir
  (`apothem.failed`) and the journal for the engineers.
* Any step that would lower, delete or replace `xone/safety/`: stop. Ask the owner.

## D. Check list (record each upgrade)

| Item | Value |
|---|---|
| Host, network | |
| Stamp N, head before | |
| Stamp N+1, datadir format line from the notes | |
| Backup path and size | |
| Head after start, after 10 minutes | |
| Rollback tried (yes/no), result | |
| `xone/safety/` unchanged or higher (signer only) | |

## Reclaiming old images

Each upgrade leaves the previous image behind. `ops/xone-images.sh` previews which xone images
(label `org.opencontainers.image.title=xone`) can go: every image a container uses is kept, and
so are the `--keep` newest unused ones (default 2) for rollback. `--apply` removes the rest with
a plain `docker rmi` (no `--force`). Other applications' images, volumes, containers and the
build cache are never touched. `DOCKER=podman` works too.

## Is the new version actually running?

After replacing the binary or image, `ops/xone-version.sh <instance>` (or `--pid`, or
`--container <name>`) compares the installed `xone --version`, the running process (a deleted
or newer-than-the-process executable means it still runs the old build) and the node's
`web3_clientVersion`. Exit 0 when all match, 1 on a mismatch or stale process (restart it),
3 when a stamp could not be read. It only reads; it never restarts anything.

## Resync a follower from empty, keeping its identity

`ops/xone-resync.sh /data/xone/apothem --instance apothem` lists every item as `chain` (chain
database, history segments, chain marker) or `keep` (nodekey, keystore, jwt.hex, static/trusted
nodes, `*.toml`, the safety record `xone/safety`). `--apply` stops `xone@apothem` if it runs,
then moves the chain items into `DATADIR/.resync-quarantine-<time>/`, one rename each, after
writing their list there. An interruption leaves each item in place or in the quarantine;
`--restore <quarantine>` puts them back. Nothing is deleted and the node is not restarted. A
signer (`--mine`/`--unlock` in `/etc/xone/<instance>.env`) is refused. Segments on another disk
(`--datadir.ancient`) are not moved.

## Follower backup and restore rehearsal

With the follower stopped, `ops/xone-follower-backup.sh backup /data/xone/apothem /backup/ap`
writes `chain.tar` (chain data only: nodekey, keystore, jwt.hex, `*.toml` and safety records are
excluded) and a `MANIFEST` (chain id, genesis hash, size, sha256). It refuses a running node and a
signer datadir. `rehearse /backup/ap /data/rehearsal` checks size and digest before extracting, so
a truncated archive stops with nothing restored. It restores into the new directory only, checks
the chain marker, and leaves the original untouched; then start a test node there and watch it
resume.

## Supervised fork-height upgrade

For coordinated upgrades at a target block height without manual stop timing:

1. Stage and verify the new binary before the fork height. Pass the raw release binary (`xone-rs-v<version>-linux-<amd64|arm64>`) and the release `SHA256SUMS`; `prepare` checks `SHA256SUMS.minisig` next to it (or `--sig <file>`) with `minisign` against the two pinned release keys built into `xone`, the primary `keys/xone-release.minisign.pub` and the first key `keys/xone-release-2026-v1.minisign.pub`; a signature by either is accepted (`--pubkey <file>` uses that key file instead of both). A missing signature, a missing `minisign`, a signature by another key, a changed `SHA256SUMS` or a binary not listed in it is refused and nothing is staged. A packager GPG signature is accepted only with `--gpg --sig <file> [--keyring <pub.gpg>]`.

   ```bash
   xone upgrade prepare /path/to/xone-rs-v1.2.0-linux-amd64 \
     --at 90000000 \
     --sums /path/to/SHA256SUMS \
     --datadir /data/xone/apothem
   ```

   This writes the verified executable under `<datadir>/upgrades/block-90000000/xone` and `<datadir>/upgrades/upgrade-plan.json` (`status: "staged"`).

2. Start the node under the upgrade supervisor (`XONE_SUPERVISE=1 ops/run-xone.sh` or `xone upgrade run --datadir /data/xone/apothem -- <node flags>`). The supervisor launches the binary that runs now with `--halt.block <at>`: the plan's `previousBinary` (recorded by `prepare` as the active, or rolled-back-to, binary), or `--bin` for a first upgrade with none recorded, when it also records `--bin` as `previousBinary`. If the recorded `previousBinary` is missing, `run` stops with an error: restore that file, or remove `<datadir>/upgrades/upgrade-plan.json` and run `prepare` again. Stage each upgrade under a new `--name`; `prepare` refuses a name whose binary is the `previousBinary`. When the chain reaches `<at>`, the node exits `6` (the halt exit code), the supervisor updates `<datadir>/upgrades/current`, and starts the staged binary without `--halt.block`. A binary from before the halt exit code (v0.2.12 and older) exits `0` at the halt, so an exit `0` also counts as the halt when the head in the node's datadir (`xone db metadata`, read after the node exited, from the node's own `--datadir`, config or environment) is at or above `<at>`. Any other exit `0` (a stop below the halt, or a head that cannot be read) leaves the plan staged. The supervisor forwards SIGTERM and SIGINT to the node and waits for it. A node killed by a signal (kill -9, OOM) is not rolled back by `--auto-rollback`; the supervisor logs the signal and exits `128 + signal`.

3. Check state or roll back (never lowers `xone/safety/`):

   ```bash
   xone upgrade status --datadir /data/xone/apothem
   xone upgrade rollback --datadir /data/xone/apothem
   ```

   Pass `--auto-rollback` to `xone upgrade run` to fall back to `previousBinary` automatically if the newly activated binary exits non-zero.

## Drill

`ci/upgrade-drill.sh OLD_XONE NEW_XONE` rehearses A and B on a temp directory (no host, no network): the
installer's `use` switch, a `--dev` datadir with its node key, keystore key and safety record, then the
datadir, keys and safety record are asserted after the upgrade, after the rollback, and after a start on each side.

`ci/drill-installer-upgrade-rollback.sh` runs the installer path: `install.sh apothem --binary --version OLD --no-service --mode full`,
`one.sh update --version NEW`, `one.sh rollback`, `one.sh restart`, and the rollback again, on a syncing Apothem follower with
the node account (default installer: https://xone.sh/install.sh; `--installer FILE` for one that is not published). After each
step it asserts the release stamp and the pin in `.one-node`, the keystore, password file, node key and safety record
byte for byte, every other `.one-node` setting, the node's command line (`--mine` stays on), `xone db metadata` (chain id,
genesis, schema), the hash of a block from the step before, and a head that keeps rising. It was run
on 5 Dec 2026 (`--no-service`) and on 7 Dec 2026 (systemd user unit).

With the installer, `one.sh update --version V` needs `minisign` on the host, to check that release's signed `SHA256SUMS`;
it refuses without it, while the install of the pinned release only warns. Install minisign before the first upgrade.
v0.2.12 cannot snap sync Apothem (the unit restart-loops at "the source does not serve a required block below its
head"): build a datadir from empty with v0.2.13, or full sync.

Steps the drill does not cover and that need a real test host (not a production or fleet host):

1. Package install of a signed release (`ops/install.md` steps 1-5, signature and checksum verification).
2. The systemd unit: `systemctl stop` exits 0 within 15 s, `start`, `journalctl` clean. Covered for the installer's systemd user unit on a
   full-sync datadir by the 7 Dec run; not at the tip, and not for
   the system-level `xone@<net>` unit of steps A3 and A4.
3. A datadir with real history on a real network (follow a testnet), with the head rising after each swap. Still open: the
   tip run of 7 Dec did not pass.
4. A format change with a migration (`xone db migrate`) and the restore of the pre-upgrade backup (B3).
5. A signer host: the owner-present swap, one signer at a time, the safety record kept, no double start.
6. `web3_clientVersion` equals the new stamp after A4 and the old stamp after B2.
