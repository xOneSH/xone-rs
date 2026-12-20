# Leaf log of a stateful PQ signing key

Lab builds only (`pq-profiles-lab`). A default or release build has no leaf log and no restore command. Whether the restore command ships outside lab builds is still a decision of the project owner.

A stateful post-quantum signature scheme (leanXMSS) signs each message with a one-time leaf. A leaf that signs two messages breaks the key. The leaf log `pq-leaf.log` is the node's record of every leaf it used. A signer writes a leaf into the log, and syncs it, before it signs.

## Where it lives

`pq-leaf.log` is in the directory of the safety record. The node holds an exclusive lock on it while it runs. The file is text, with a header line (the pair, a digest of the public key and the leaf range) and one line per record.

## What to back up

Back up `pq-leaf.log` with the key file, but know what a backup is: a copy of the log from one moment. Any leaf the signer used after that moment is not in the copy.

## Why a plain file copy is unsafe

Put an old copy back in place and the signer opens it as normal: the log is valid, only old. The signer then picks leaves that the lost log had already used, and it signs a second message with them. Nothing in the file shows this. The same holds for a cloned machine and a restored disk or VM snapshot: the clone starts from the log of the snapshot, and the original keeps signing. Do not copy the log back by hand, do not start a clone of a signing machine, and do not run two nodes on one key.

## Restore

The restore adds a floor to the log: the highest round the chain has certified. The signer then refuses every round at or below the floor plus one, so no leaf of those rounds is used again. The floor is the largest of the chain floor you give, the highest round recorded in the backup, and any floor the backup already has.

1. Stop the node. Keep the damaged or old log, and the backup, where they are. The command writes nothing over them.
2. Get the chain floor. Either give the command a node of the same chain with `--rpc` (the command checks the node's chain id against the genesis, refuses while `eth_syncing` is not `false`, and takes the round of the head block, which is at or above the round the head's quorum certificate certifies), or read the highest round of a verified vote or timeout certificate yourself and give it with `--floor-round`. With `--floor-round` the command cannot check that the node was synced or that the number is right: a floor that is too low leaves the signer open to reuse. Run the restore only after the old signer has stopped and the chain has made a block since: a round the old signer signed is then below the head round.
3. Run one of:

```
xone pq profile-leaf-restore --genesis genesis.json --backup pq-leaf.log.backup \
  --rpc http://127.0.0.1:8545 --out pq-leaf.log.restored
xone pq profile-leaf-restore --genesis genesis.json --backup pq-leaf.log.backup \
  --floor-round <round> --out pq-leaf.log.restored
```

   It needs no key and no password. It refuses a backup that a signer would refuse to open, a backup whose key no row of the genesis names, a leaf outside the row's range, and an `--out` that exists. It prints one JSON object with the key row address, the floor written (`floor`) and the counts of the restored log, and `chainFloorFrom`: the flag the chain floor came from, and with `--rpc` the head number, hash, round and quorum certificate round it read.
4. Put `pq-leaf.log.restored` in place of `pq-leaf.log` and start the node. The file is created with mode 0600.
5. Check with `xone pq profile-leaf-audit --genesis genesis.json --log pq-leaf.log`: `floor` is the number the restore printed.

A restart keeps the floor, because it is a line of the log. A reserved leaf that the backup never signed is burned by the restore, as it is at any start.

## Start check

At start the profile signer compares each key set's leaf log with the safety record. Every message is written to the log before it is signed, so when the record has signed a round that no log line covers (the highest recorded round, or the restore floor plus one), the log is older than the signer's state: a copy put back by hand, or a restored disk. Lab builds refuse that start (`LeafLogBehind`) until the log is restored with a chain floor that covers the record. `--mine.pq-leaf-log-strict=false` starts and logs a warning that names both rounds. When the safety record has signed a vote, a proposal, or a timeout of that round's own epoch, and that key set's log holds no record, the start is refused in both modes (`LeafLogLost`). That includes a log removed while an older key set's log still has lines, and a log file that is present but empty. A crash between the record and the first log line of a round looks the same as an old log, so the default refuses that start too; restore the log with the chain floor and start again. The check reads no new file and writes nothing: a log stays readable by older builds, and the flag can be set false again.

The check needs the safety record. A restored disk or snapshot that brings back an old record with the old log is not detected; the chain floor of a restore is the only guard there.

## Not covered

- The node does not run the restore. A log copied back by hand is refused at start when the safety record is newer than the log. `--mine.pq-leaf-log-strict=false` opens it and warns.
- `--rpc` trusts the node it reads: use a node you run. It does not verify the head's certificate.
- Two hosts that hold the same key (cross-host fencing) stay with the custody design.

## EIP-8559 Signing Protection Interchange (Version 6)

Stateful `leanXMSS` keys support EIP-8559 version `"6"` JSON interchange (`used_leaf_ranges`) via `xone_pq_profile::interchange` and `LeafLog::export_interchange` / `LeafLog::import_interchange`:

- **Chain identity mapping:** `metadata.genesis_validators_root` carries the XDC chain's 32-byte `genesis_hash`.
- **Stopped-only:** export and import open `pq-leaf.log` under its exclusive file lock (`FileStore::open`), failing closed with `Refusal::Fenced` if the signer or node is running.
- **Export halts local signing:** exporting appends an `E` record to `pq-leaf.log`, causing the local signer to refuse further signatures (`Refusal::Exported`) until history is imported back.
- **Monotonic import:** importing appends `I <first> <last>` records and never lowers protection; any leaf inside an imported range is refused (`Refusal::LeafImported`).
- **Key generation:** `xone pq profile-keygen` writes `interchange.json` containing leaf `0` (proof of possession) for each generated `leanXMSS` key.
