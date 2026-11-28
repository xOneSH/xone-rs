# xone db

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Inspect the datadir's database.

Usage: xone db <COMMAND>

Commands:
  stats            Per-table entries, pages and bytes of chain.mdbx, and the sizes of the segment, journal and checkpoint directories. Read-only; works while the node runs.
  metadata         Print what a datadir holds: chain id, network, genesis, schema, head, committed block, finalized and safe hashes, stage checkpoints, archive or full, state window, transaction index floor and frozen segment ranges (#2692). Read-only; works while the node runs. A value the datadir does not record prints as unknown.
  dump             Write the head state as geth dump --iterative JSONL, the input of xone init-state (#2688): a {"root"} line, then one account per line in hashed-key order with balance, nonce, root, codeHash, code and storage. Keyed by address and slot where the preimage is stored, else by the hashed key. Read-only; one read transaction (stop the node for a large state).
  bloat            Write a large synthetic state into an empty datadir on the disk-state store (#2589): a dev chain (id 1337) whose genesis holds --accounts reader contracts of --slots-per-account storage slots each, all derived from --seed, so the same flags give the same state and genesis hash. The plan is kept in bloat.json for xone bench cold-sload. The genesis is built in memory (about 100 bytes per slot).
  segments         List or check the frozen history files (headers, bodies, receipts; #2686). Read-only; works while the node runs.
  inspect          Dump rows of one chain.mdbx table as hex key/value lines (#176). Read-only; works while the node runs.
  checksum         Print a content checksum of one chain.mdbx table (#1151), so two hosts can compare a table without copying a datadir. Read-only; works while the node runs. The digest is keccak256 of length-prefixed key/value rows in key order over the selected range.
  get              Print the value of one key in a chain.mdbx table as hex (#176). Exit 1 if the key is missing. Read-only; works while the node runs.
  compact-history  Rewrite closed history segment files below the committed floor as zstd-compressed XSEG v2 (#194). The node must not be running.
  compact          Rewrite chain.mdbx without free pages (#176, #1202). Takes the datadir lock: the node must be stopped. Replaces the database in place; --keep-old leaves the previous copy as chain.mdbx.old. --if-due skips the work when the last compaction is still within the interval. This is the foreground alternative to --db.autocompact.
  copy             Make a coherent physical copy of chain data for recovery (#844). Copies chain.mdbx (compacted) and non-custody files under <datadir>/xone to <to>/xone, then writes COPY.manifest last. Custody files (nodekey, keystore, safety, jwt, passwords) are not copied, so the destination can be opened as a follower. The node must be stopped, or pass --online for a hot copy.
  backup           Send a chain-data copy made by `db copy` to an object store through the commands of an adapter file (put, get, optional list; $FILE and $NAME in the environment). Files go in sha256-named parts, stored once, so a rerun resumes; MANIFEST.json goes last. No cloud SDK is linked; samples are in ops/backup-adapters/.
  restore          Rebuild a copy from an object store through an adapter file: each part is checked against its sha256 before it is written, then the copy is checked as by verify-copy. A changed byte stops the restore.
  verify-copy      Verify a physical chain-data copy (#844): read <datadir>/xone/COPY.manifest and check every listed file's length and keccak256 digest. Exit 1 if the copy is incomplete or altered.
  compact-code     Rewrite large Bytecodes rows as bounded compressed records (#865). Legacy and raw rows still read. The node must not be running.
  analyze-code     Write or refresh persisted jumpdest analysis for every Bytecodes row (#863), so a restart can load analysed code without repeating the scan. Damaged code rows are skipped. The node must not be running.
  unwind           Roll a stopped node's chain head back to block N (#1019). Uses the same unwind as a peer reorg (Core::unwind_to). Refuses to go below the committed block or above the current head. The node must not be running.
  reconstruct      Rebuild historical post-states from a complete retained block history (#1200). Starts at the nearest verified state, replays in bounded batches, writes a versioned frontier atomically, and refuses a gap or a request that would move the frontier backward. The node must be stopped.
  prune            Delete bodies, receipts and (via receipts) logs below the configured retention of a stopped datadir (#177). Floors cannot rise into the consensus lookback. The node must not be running.
  stage-run        Reproduce one sync stage over a block range on a copy of the datadir (#851). Refuses the original, a live lock, a signer safety record, a missing prerequisite, or a checkpoint that is not from-1. Copies --datadir to --copy first, then runs the stage on the copy.
  ots-index        The address-appearance index behind --ots.index (#2663).
  scrub            Offline cryptographic check of stored state rows (#522): every HashedAccounts and HashedStorages value is decoded, keys have the expected length, and a damaged row is reported. Read-only; works while the node runs. Exit 1 if any row fails.
  re-execute       Run a stored block range again in parallel chunks, each from the state of its first block's parent, and compare gas used and every receipt with the stored ones (#2583). Prints one JSON line per bad block and a summary. Stops at the first bad block unless --keep-going. Exit 1 if any block is bad. The node must be stopped.
  shadow-replay    Run stored blocks under a candidate chain spec and report what its rules would change (#2586). Each block runs on the same parent state with the datadir's spec (control, which must reproduce the stored receipts) and with the candidate; the control result is carried forward. Per transaction it compares status, halt reason, return data and logs, per block the net state change without the senders' and fee recipient's balances; gas-only differences are counted. Prints one JSON line per finding and a summary. With --expect, a finding that a rule of the expectations file matches is marked with that rule's id and counted as expected, every other finding is `unexplained`; the summary's findings counts the unexplained ones. Nothing is written. The node must be stopped.
  verify-state     Recompute the head state root from the stored HashedAccounts and HashedStorages rows and compare it with the head header's state root (#2684). Opens the store read-only. Exit 1 on a mismatch or an unreadable row.
  orphans          Count storage rows whose account is not in the account table (issue #516); with --code also the bytecode rows no account of the head state names. Read-only, bounded, removes nothing; works while the node runs.
  usage            All node-related disk use in one report (#651): the datadir, its parts, the external segment tree and any extra --path (staging, logs, volumes), with apparent and allocated bytes; missing or unreadable paths are named. Read-only.
  preimages        Export or import the address and slot preimages (#511), independently of chain data: a versioned file of length-prefixed records, each checked against its keccak.
  inspect-trie     Shape of the persisted state tries (#525), read-only and streamed: account-trie nodes per depth with their bytes, storage-trie totals, and the contracts with the largest storage tries. Memory is bounded by --top whatever the state size; works while the node runs.
  trie-stored      TrieNodes as stored (#2851), read-only: its layout (DUP_SORT or unique keys), its rows, the rows stored as packed branches (mask and hashes), and the bytes of the stored values. One JSON line; works while the node runs.
  changes          Changes of one account, or one storage slot with --slot, over a block range (#524), read-only: one JSON line per changing block with the value before and after it, then a summary. Reads the archive history index when the datadir has one, else the retained changesets; works while the node runs.
  diff             Compare the rows of two datadirs' chain.mdbx (#843), read-only: one JSON line per changed, missing_right or extra_right row, then a summary. Different schema or genesis gives one incompatible line and exit 3; differences exit 1; identical exit 0.
  help             Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
