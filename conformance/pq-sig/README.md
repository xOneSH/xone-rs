# Shared post-quantum signature corpus (G1)

One file per candidate. Every client runs every row and must return the row's verdict. A row that is
skipped is a failure, not a pass.

| File | Candidate | Rows | Runners |
|---|---|---|---|
| `mldsa65.tsv` | ECDSA + ML-DSA-65 (profile pair `EcdsaMlDsa65`) | 24 | `labs/pq/b0/tests/mldsa65.rs` `b0_mldsa65_shared_corpus` (hybrid rule, `fips204` 0.5.0 and `ml-dsa` 0.1.2); `crates/xone-pq-profile/tests/pq_sig_corpus.rs` (post-quantum half, the node's `PqPair::verify` and `fips204`) |

| `leanxmss.tsv` | ECDSA + leanXMSS (profile pair `EcdsaLeanXmss`, leanVM `c61a17c4`) | 21 | `labs/pq/b0/tests/leanxmss.rs` `b0_leanxmss_shared_corpus` (hybrid rule and the B0 leaf rule); `crates/xone-pq-profile/tests/pq_sig_corpus.rs` (the node's `PqPair::verify` and leaf rule); `labs/pq/xcheck/leanxmss/run.sh` (the `prim` column through a Solidity reference verifier written from the specification) |

The leanXMSS file has its own columns and rule (below), since leanXMSS has no context string and its
verdict depends on the leaf.

## Columns (tab separated, `#` starts the header)

`id kind ctx_hex signer pk_hex msg36_hex item_hex pq hybrid note`

- `kind`: `vote`, `timeout` or `seal`. `ctx_hex` is the context string of that kind; a runner checks it
  against its own constant, so the context convention cannot drift between clients.
- `msg36_hex`: the 36-byte typed message (keccak256 of the preimage, then the trailer `58 44 01 <kind>`).
- `item_hex`: one profile signature item, the ECDSA half (65 bytes, `r || s || v`) then the ML-DSA-65
  half (3,309 bytes). No length byte, no algorithm id.
- `signer`: the 20-byte address the ECDSA half must recover. `pk_hex`: the ML-DSA-65 key of the row.
- `pq`: the verdict of the post-quantum half alone. `hybrid`: the verdict of the whole item.

## Verdict rule (the ML-DSA-65 convention)

1. Pure ML-DSA (FIPS 204 ML-DSA.Verify, not HashML-DSA). The message is the 36-byte typed message.
2. The context string is the kind's tag: `xone-pq/v1/vote`, `xone-pq/v1/timeout`, `xone-pq/v1/seal`.
   An empty context or another kind's context is a reject.
3. A signer signs hedged (fresh randomness for each signature). A verifier accepts any randomness, so a
   deterministic signature also verifies (row `V05`), and two signatures of one message differ (`V04`).
4. The message trailer must name the row's kind before any signature work (row `N12`).
5. Hybrid: the item is exactly 3,374 bytes, the ECDSA half recovers `signer` from the first 32 message
   bytes, and the post-quantum half passes. One valid half is a reject (rows `N04`, `N05`, `N06`).

Malformed-signature classes covered: bit flips in c-tilde, z and the hints; a repeated hint index
(`N13`); a hint count above omega (`N14`); z outside its bound (`N15`); wrong lengths; all zero bytes;
another key, chain id, epoch and fork id.

## leanXMSS file (`leanxmss.tsv`)

`id kind round signer pk_hex msg36_hex item_hex leaf prim pq hybrid note`

- `round`: the round of the row's typed message. `leaf`: the leaf the stride-3 lab rule gives that kind and
  round (`1 + 3 * (round - 1790) + slot`; slot 0 vote, 1 timeout, 2 seal), or `-` when the rule refuses.
  A runner computes it with its own rule and must get the same value.
- `item_hex`: the ECDSA half (65 bytes) then the leanXMSS half (1,894 bytes). Keys are pruned over
  leaves 0 to 63, so their public keys are not specification keys.
- `prim`: the leanXMSS primitive alone over the 36-byte message. An independent verifier of the primitive
  must give this verdict. `pq`: the trailer names the row's kind, the primitive passes, and the carried
  leaf is the `leaf` column. `hybrid`: the item is exactly 1,959 bytes, the ECDSA half recovers `signer`
  from the first 32 message bytes, and `pq` holds.

Classes: a valid signature at the wrong leaf (`N01`) and at leaf 0 (`N02`); a changed leaf index field
(`N03`); bit flips in the randomizer, a chain value and the path; one half valid (`N07`, `N08`, `N09`);
wrong lengths; another kind's trailer with valid leanXMSS bytes (`N12`); another key; all zero bytes;
another chain id, epoch and fork id; a round before the key's first round (`N18`).

Rebuild: `cd labs/pq/b0 && B0_UPDATE_KAT=1 cargo test --release --test leanxmss -- b0_leanxmss_shared_corpus`.

## Rebuild

The rows are rebuilt from fixed seeds (RFC 6979 ECDSA, ML-DSA with `rnd` from the row id), so a rebuild
is byte for byte this file:

```
cd labs/pq/b0
B0_UPDATE_KAT=1 cargo test --release --test mldsa65 -- b0_mldsa65_shared_corpus
```

Without `B0_UPDATE_KAT` the test fails if the file and the generator differ.

NIST ACVP ML-DSA-65 vectors: `acvp/`, run by `crates/xone-pq-profile/tests/mldsa65_acvp.rs`; pin, digests and not-run groups in `labs/pq/b0/README.md`.

## Cross-client differential

One host command compares the clients that are present. `nightly.sh` runs that command for the checkouts already on the machine and fails when any client is absent. A `--receipt` passed to the script is kept, and that file is the one the absent-client check reads. It does not clone or dial out. This repository does not schedule that run.

```
python3 conformance/pq-sig/differential.py
```

The command checks `mldsa65.tsv` and `leanxmss.tsv` against the pinned sha256 sums below. A copy that differs stops the run. It then runs the xOneRS runners in this repository and each other client whose checkout or built program you pass. It compares every decided verdict, one row and one field at a time. A decided verdict is `accept` or `reject`. `unsupported`, `unpinned` and `skipped` each have their own count. A row is a pass only when every scheme field that runner covers is a decided match with the file. An unsupported, unpinned, skipped or partial row is not a pass.

The receipt records the commit, the command and those counts for each client that ran. A client with no path is absent. The command writes no verdict for an absent client.

Pinned sums:

| File | sha256 | Rows |
|---|---|---|
| `mldsa65.tsv` | `69e776c87a126606c73d7512788327dd2e18bd87c1a7e85958499bb7c6acd209` | 24 |
| `leanxmss.tsv` | `5251d28bf17d76d702717ed1fc8aae5afd513af90f0cb7cee24d6b6b1c89d909` | 21 |

xOneRS runs two runners. The node test `pq_sig_corpus` checks `pq` on `mldsa65.tsv` and `prim` plus `pq` on `leanxmss.tsv`. The B0 tests check `hybrid` as well. `--no-xone-rs` and `--no-b0` leave one of those out. The command drops `B0_UPDATE_KAT` from the environment, so the run does not rewrite the files.

Pass a checkout or a built program for another client:

| Flag | What it runs |
|---|---|
| `--xonego DIR` | `go test ./pkg/crypto/pqverify/ -run TestSharedPQSigVectors` |
| `--xonets DIR` | `bun test conformance/pq-sig/src/corpus.test.ts` |
| `--xonepy DIR` | `python3 -m unittest packages/primitives/tests/test_pq_sig.py` |
| `--xonec-bin pq_sig_test` | that program, with the corpus directory appended |
| `--go-ethereum DIR` | the default build of XDCIndia/go-ethereum |
| `--go-ethereum-tag` | the same checkout again with `-tags leanxmss` |
| `--xdposchain DIR` | `go test` in that checkout's `conformance/pq-sig` |
| `--check-copy DIR` | hash check only; the files must match the pins |
| `--receipt FILE` | write the same receipt the command prints |

The same checkout paths can be given as `PQSIG_XONEGO`, `PQSIG_XONETS`, `PQSIG_XONEPY`, `PQSIG_XONEC_BIN`, `PQSIG_GO_ETHEREUM`, `PQSIG_XDPOSCHAIN`. `PQSIG_GO_ETHEREUM_TAG=leanxmss` adds the tagged build.

A built program that is not one of those checkouts is `--runner NAME@KIND=COMMAND`. `KIND` is `verdict`, `summary`, `go-ethereum`, `xdposchain` or `xonec`. A `verdict` program prints one tab-separated line per cell:

```
VERDICT	mldsa65.tsv	ROW	pq	accept
```

The last column is `accept`, `reject`, `unsupported`, `unpinned` or `skipped`. The process environment includes `PQSIG_CORPUS`, the directory of the two files. A `verdict` program is held to every scheme field of both files. A cell it does not report is skipped, and a skipped cell fails the run. A runner that decides no scheme cell fails. The files do not pin an expected ECDSA result, so a decided ECDSA value is unpinned, not a pass. `summary` reads the pass, fail and unsupported lines the client tests already print. `xonec` is that summary form, and the corpus directory is appended to the command.

```
conformance/pq-sig/nightly.sh
```

The script passes its arguments through to the command. A caller `--receipt` replaces the script's own file, so the absent-client check reads the file the caller keeps. The run fails when a client is absent and when the differential itself fails. For that run, `PQSIG_GO_ETHEREUM_TAG=leanxmss` is required: without it the tagged build is absent and the run fails.
