#!/usr/bin/env bash
# Step B3 of ops/upgrade-rollback.md as one checked command.
#   ops/tools/xone-rollback-restore.sh DATADIR BACKUPDIR
# Run with the node stopped. The current datadir is moved to DATADIR.failed (kept); the backup is staged in
# DATADIR.restore first, and the CURRENT safety record replaces the backup's one before anything is swapped.
# Every failure stops the script before the swap, so the caller never reaches `systemctl start` with a lower or
# missing record. It never starts a service, never deletes DATADIR or DATADIR.failed, and refuses a second run
# while DATADIR.failed or DATADIR.restore exist. Set CP to override the copy command (tests).
set -euo pipefail
D=${1:?datadir}; B=${2:?backup dir}; CP=${CP:-cp}
F="$D.failed"; R="$D.restore"
# the record lives where the node opens it: <datadir>/xone/safety (producer.rs)
S=xone/safety
die() { echo "xone-rollback-restore: $*" >&2; exit 1; }
if [ ! -d "$D" ] || [ ! -d "$B" ]; then die "datadir and backup must exist"; fi
if [ -e "$F" ] || [ -e "$R" ]; then die "$F or $R exists; keep both, review, and move one aside by hand"; fi
if [ -d "$D/$S" ]; then
  # Signer. The record must be complete and readable, and the node must not hold the lock.
  [ -n "$(ls -A "$D/$S")" ] || die "current safety record is empty"
  [ -z "$(find "$D/$S" ! -readable 2>/dev/null)" ] || die "current safety record has unreadable files"
  # the node takes an exclusive flock on safety.rec itself (FileSafety::open)
  for l in "$D/$S/safety.rec" "$D/$S/LOCK"; do
    if [ -e "$l" ]; then flock -n "$l" true || die "the node still holds $l; stop it first"; fi
  done
  SIGNER=1
else
  # Follower. A backup that carries a record while the current datadir has none means the record went missing.
  [ ! -d "$B/$S" ] || die "backup has $S but the current datadir has none; the current record is missing. Stop and ask the owner"
  SIGNER=0
fi
"$CP" -a "$B" "$R" || die "copy of the backup failed; nothing was changed"
if [ "$SIGNER" = 1 ]; then
  mv "$R/$S" "$R/$S.from-backup" 2>/dev/null || true
  mkdir -p "$(dirname "$R/$S")"
  "$CP" -a "$D/$S" "$R/$S" || die "copy of the current safety record failed; nothing was swapped (staging in $R)"
  diff -r "$D/$S" "$R/$S" >/dev/null || die "staged safety record differs from the current one; nothing was swapped"
  rm -r "$R/$S.from-backup" 2>/dev/null || true
fi
mv "$D" "$F"
mv "$R" "$D"
echo "restored: $D from $B; failed data kept in $F; signer=$SIGNER. Start the node yourself after the stamp check."
