# Parallel, resumable leanxmss160 keygen (15 Dec 2026)

A full 2^32-leaf 160-bit key takes about three days to build on one thread without progress or resume support.
This change is **not** for the 18 Dec 2026 chain 5060 cutover: the keys of that cutover are built on the fleet
with the binary already staged there, and nothing here touches them.

## What changed

- The lab pin `lean_xmss_160` (`crates/xone-pq-profile/Cargo.toml`) uses [leanVM’s 160-bit change](https://github.com/leanEthereum/leanVM/pull/1182) at `54f18e6c` plus one commit,
  `0f4c99b4d19dfaec289f8710a3f31c48d5b82474`, on the fork branch `AnilChinchawaleXDC/leanVM` `xmss-parallel-keygen`.
  That commit adds `LeanXmssExpandedSecretKey::pruned_parallel` and changes nothing else: verification, the
  signature, the public key and the cache are those of `54f18e6c` (SOURCE-READ: the diff adds `build.rs`, two
  functions in `tree.rs` and one in `scheme.rs`; no existing line of `verify`, `sign` or `wots.rs` changes).
- `pruned_parallel` hashes each node of the tree's cached level (one per 2^10 leaves, 2^22 of them for a full key)
  on one of `threads` workers and the levels above as `pruned` does, so the key is the same byte for byte.
- Resume: after each batch a callback gets the progress and checkpoint bytes: a tag, the public parameter, the
  range, the finished nodes and a Keccak-256 checksum. The public parameter is SHAKE256 of the seed and the range,
  so a checkpoint of another key is refused. On resume the first, middle and last nodes are hashed again from the
  seed. The finished key checks that the one-time keys at its first, middle and last leaf reach its root. None of
  these checks signs, so no leaf is used.
- `xone pq profile-keygen`:
  - `--key-threads n` (leanxmss160, 1 to 256): threads per key, beside `--jobs` keys at once.
  - progress on stderr in whole percents (`v0 key set 1: 58% (76416 of 131072 blocks of 1,024 leaves, 1 s)`).
  - `--resume`: `resume.json` (public settings), each key's seed (`pq-profile-key.seed`, 0600, as secret as
    `validator.key` beside it) and `pq-profile-key.cache.progress` (public nodes, written every 5 minutes) stay in
    `--out` until the key files are written; `--out` is kept when the run fails; the same command with `--resume`
    continues with the same password, validator keys and seeds. Other settings are refused. On success the seed,
    progress and resume files are removed; the keystore holds the seed.
  - the proof of possession of a new 160-bit key (leaf 0, never handed out by the row) is verified before the key
    is written: the sign and verify check at the end of a build.

## Measurements

Box: 8 vCPU, shared with other work (load 3 to 9 during the runs). Release build of this branch's code commit
(`--features pq-profiles-lab`), `--validators 1 --first-leaf 1`, standard scrypt keystore.

| Run | Result | Label |
|---|---|---|
| 2^22 leaves, `--key-threads 1` | 111.4 s | MEASURED |
| 2^22 leaves, `--key-threads 8` | 14.8 s (7.5x) | MEASURED |
| 2^27 leaves, `--key-threads 8 --resume`, stopped by SIGTERM at 420 s | 84% done (110,160 of 131,072 blocks); progress file at 58% (76,416 blocks, written at 300 s) | MEASURED |
| same command again, `--resume` | continued at 58%, finished in 200.5 s, key files written, seed and progress files gone | MEASURED |
| rate at 8 threads (2^27 run) | about 263 blocks/s, about 270,000 leaves/s | ARITHMETIC from MEASURED |
| full 2^32-leaf key at 8 threads on this box | about 4.4 h (2^32 / 270,000 s); 5.2 h from the earlier 2^26 prototype run | ARITHMETIC |
| full 2^32-leaf key on one thread | about 31 h (111.4 s x 1,024) | ARITHMETIC |
| full-key progress file | 16 + 20 + 8 + 20 x 2^22 + 32 = 83,886,156 bytes at the end | ARITHMETIC |

Unit tests (MEASURED, all pass on the batch head): the leanVM crate tests `parallel_build_is_the_pruned_key`
(aligned, unaligned, short, top-of-tree and one-leaf ranges, 1 to 8 threads), `stopped_build_resumes_to_the_same_key`
and `foreign_or_damaged_checkpoints_are_refused`; `xone-pq-profile` `lean160_parallel_build_is_the_pruned_key_and_resumes`
(also signs at leaves 1,023, 1,024 and the last, verified by `PqPair::EcdsaLeanXmss160`); keygen
`key_threads_build_the_one_thread_builders_key`, `an_interrupted_resumable_run_continues_to_the_same_key` and
`key_threads_and_resume_are_for_leanxmss160_only`.

## Cross-check against the merged upstream code (16 Dec 2026)

A scratch binary (not committed) built the same 2^20-leaf pruned key (seed `[7; 32]`, leaves 0 to 2^20 - 1), serially,
with three pins: the 144-bit `c61a17c4`, the lab's 160-bit fork commit `0f4c99b4` and leanVM's merge commit
`f8e8dad1`. It ran on a fleet server (i5-13500, 20 threads) at nice 19, while the host load was 45 to 50, three interleaved
repetitions (MEASURED):

| Repetition | 144-bit `c61a17c4` | 160-bit fork `0f4c99b4` | 160-bit upstream `f8e8dad1` | 160-bit public keys equal |
|---|---|---|---|---|
| 1 | 88.8 s | 93.9 s | 78.1 s | yes |
| 2 | 61.7 s | 76.1 s | 80.1 s | yes |
| 3 | 59.8 s | 83.3 s | 70.6 s | yes |

- The fork commit and the merge commit give the same 160-bit public key (MEASURED, 3 of 3).
- The times are not usable for the per-permutation gap between 144 and 160 bits. On a host this loaded, one pin's
  spread (61.7 to 88.8 s) is wider than the differences between the pins. The merge commit replaces per-element
  volatile wiping with `fill` plus `black_box`, and secret chain steps with the plain batched hash (SOURCE-READ). Whether
  that closes part of the gap is OPEN until it runs on a quiet host.

## Not changed

- The consensus verify path, the signature (2,264 bytes), the public key (40 bytes), the cache format and the node's
  key loading.
- The total work: every one of the 2^32 one-time keys is still hashed once. More threads shorten the wall time only.
- The 144-bit pair (`leanxmss`, pin `c61a17c4`): one thread per key, no `--resume`.

## Open

- OPEN: the leanVM change is on a fork branch; an upstream pull request is drafted, not sent. Move the pin back to
  `leanEthereum/leanVM` once it or a successor merges.
- 16 Dec 2026: The upstream 160-bit change linked above merged on 15 Dec 2026 as `f8e8dad1` (head `1c463adf`). Its `lean_xmss` diff from
  `54f18e6c` is secret wiping and a `hash_secret` refactor; the known-answer and test files are byte-identical, and they
  pass on the pin (`conformance/pq-sig/leanxmss160/`, SOURCE-READ). Moving the pin to the merge commit is a separate
  change; it needs the parallel build upstream or the fork commit rebased onto the merge commit.
- OPEN: a crash between two progress writes loses up to 5 minutes of work; a stop of the machine before the first
  write (5 minutes) restarts the key from the seed.
