# Nine post-quantum signature networks

Chains 5051 to 5059. Each runs XDPoS 2.0 with a 2 second block target. This page compares the signature scheme, the header bytes, the activation heights, the fee rule, and what a public read showed on 16 Dec 2026. It selects no fork. The profile adopted for the next signature network on 16 Dec 2026, which follows the Ethereum drafts already recorded in this repository, is [eth-aligned-network-proposal.md](eth-aligned-network-proposal.md).

## How to read a number

| Mark | Meaning |
|---|---|
| MEASURED | Read from a public endpoint on 16 Dec 2026. The block number and the block timestamp are in the same sentence or the same row. |
| SOURCE | Taken from a file in this repository. The path is in the same sentence or the same row. |
| ARITHMETIC | Computed from a MEASURED or SOURCE number named beside it. |
| UNKNOWN | Not in the files read for this note, and not returned by the calls below. |

The read window is 2026-12-16T12:35:40Z through 2026-12-16T12:42:36Z. That is 18:05:40 to 18:12:36 IST (ARITHMETIC, UTC+5:30). Calls were `eth_chainId`, `eth_blockNumber`, `eth_syncing`, `net_peerCount`, `eth_getBlockByNumber`, `XDPoS_getPqSchedule`, `XDPoS_getConfig`, `eth_getPqPrecompiles`, and `xdc_pqPolicy`. No transaction was sent.

Endpoints: `https://rpc.xone.sh/<chain id>` and `https://<chain id>.xone.sh`. Chain 5051 answered on `https://rpc.xone.sh/5051`. `https://5051.xone.sh` returned HTTP 502 on `eth_chainId` and on the block read, so every 5051 figure below is from `https://rpc.xone.sh/5051`.

`extraData` on a V2 header is the version byte `2` followed by the RLP of round and quorum certificate (SOURCE: `crates/xone-primitives/src/v2.rs`, `ExtraFieldsV2`). The seal is the header field `validator` (SOURCE: `crates/xone-primitives/src/header.rs`). Lengths below are the decoded byte strings, after the hex is decoded and after the V2 extra is decoded.

## What is common

| Fact | Value | Mark |
|---|---|---|
| Consensus | XDPoS 2.0 | SOURCE: `labs/pq/signet/README.md`; MEASURED: `XDPoS_getConfig` lists `XDPoSV2` on 5052 to 5059. Chain 5051 does not serve that method. |
| Block target | 2 seconds | SOURCE: `period` 2 in `crates/xone-chainspec/genesis/qnet.json`. MEASURED: 30 consecutive blocks span 60 seconds on 5051 (275478 at 12:34:39Z to 275508 at 12:35:39Z), 5052 (117987 at 12:35:03Z to 118017 at 12:36:03Z), 5053 (118024 at 12:35:16Z to 118054 at 12:36:16Z), 5058 (113006 at 12:37:52Z to 113036 at 12:38:52Z), and 5059 (119288 to 119318, timestamps 60 seconds apart at 12:41:34Z). |
| Epoch | 900 blocks | SOURCE: `epoch` 900 in `crates/xone-chainspec/genesis/qnet.json`. |
| Chain id | 5051 is `0x13bb` through 5059 is `0x13c3` | MEASURED: `eth_chainId` on each `https://rpc.xone.sh/<id>`. |
| Early blocks | Block 0 extra 177 bytes, size 689, on every chain, timestamp 2025-12-07T20:03:03Z | MEASURED. The V2 samples below start in Dec 2026, so this timestamp is the genesis header's own timestamp. |
| V1 header at block 899 | extra 97 bytes, `validator` length 0, size 612 | MEASURED on every chain. 97 = 32 + 65 (ARITHMETIC). SOURCE: vanity 32 in `crates/xone-consensus/src/verify/header.rs`, seal constant 65 in `crates/xone-primitives/src/seal.rs` (`EXTRA_SEAL`). |
| V1 checkpoint at block 900 | extra 177 bytes, size 708 | MEASURED on every chain. 177 − 97 = 80, and 80 = 4 × 20 (ARITHMETIC). |
| First V2 block | 901 | MEASURED: version byte 2, round 1, QC signature count 0, `validators` field 80 bytes. |
| Gas limit after the early blocks | 60,000,000 | MEASURED from block 899 onward on every chain sampled. Block 0 is 4,700,000. |
| Base fee from block 1801 | 625,000,000,000 wei (625 gwei, ARITHMETIC) | MEASURED on every chain at block 1801 and at each head below. |
| Masternodes at block 901 | 4 | MEASURED: `validators` is 80 bytes. ARITHMETIC: 80 / 20. SOURCE: `labs/pq/signet/README.md` records 4 masternodes and 2 followers for these runs. |

Sampled transactions are type `0x0`, sent to `0x0000000000000000000000000000000000000089`, value 0, declared gas 200,000 (`0x30d40`), input 68 bytes. The block `gasUsed` on those blocks is 0. Example: chain 5051 block 275476 at 2026-12-16T12:34:35Z, 13 such transactions, `gasUsed` 0 (MEASURED). No type `0x06` and no type `0x50` transaction appeared in the sampled blocks (the latest 40 blocks, plus blocks 2000, 2500, 5000, 20000, 50000, 80000, and 110000 where the head had passed them). Presence outside that sample is UNKNOWN.

## Scheme sizes

These are specification sizes. The measured seal and QC item lengths are in the next section. A hybrid consensus item is the 65-byte ECDSA signature followed by the post-quantum signature, with no length byte between them (SOURCE: `docs/pq/hybrid.md`; for the profile pairs, `crates/xone-consensus/src/v2/profile.rs`).

| Scheme | NIST category | Public key | Signature | Where |
|---|---|---|---|---|
| ML-DSA-44 | 2 | 1,312 | 2,420 | SOURCE: `docs/pq/scheme-registry.md`, `docs/pq/algorithm-ids.md` (FIPS 204) |
| ML-DSA-65 | 3 | 1,952 | 3,309 | SOURCE: same files |
| ML-DSA-87 | 5 | 2,592 | 4,627 | SOURCE: same files |
| SLH-DSA-SHA2-128s | 1 | 32 | 7,856 | SOURCE: same files (FIPS 205) |
| Falcon-512 | 1 | 897 | 666 | SOURCE: `docs/pq/scheme-registry.md`. FIPS 206 is not final (SOURCE: `docs/pq/algorithm-ids.md`). |
| leanXMSS 144-bit profile | no category in the policy table | 36 | 1,894 | SOURCE: `crates/xone-pq-profile/tests/pair.rs` (`(36, 1_894)`), `docs/pq/algorithm-ids.md`. This is a different scheme from registry id `0x0006` (32-byte key, 2,404-byte signature). |
| leanXMSS 160-bit profile | no category recorded | 40 | 2,264 | SOURCE: `docs/pq/algorithm-ids.md`. Running chain 5052 uses the 144-bit length, measured below. |
| leanSPHINCS 144 | no NIST category in `docs/pq/algorithm-ids.md` | 36 | 5,646 | SOURCE: `docs/pq/leansphincs-160-profile.md`. Hegota devnet-0 and EIP-8141 at `2a8d5a46` use this set. |
| leanSPHINCS 160 | same, named by hash length | 40 | 6,772 | SOURCE: `docs/pq/leansphincs-160-profile.md`. No built-in network selects it. |

Hybrid item length, ARITHMETIC from the signature column plus 65:

| Pair | Item bytes |
|---|---|
| ECDSA + ML-DSA-65 | 3,374 |
| ECDSA + ML-DSA-87 | 4,692 |
| ECDSA + leanXMSS 144 | 1,959 |
| ECDSA + Falcon-512 | 731 |
| ECDSA + revealed SLH-DSA-SHA2-128s key | 65 + 32 + 7,856 = 7,953 (SOURCE of the layout: `crates/xone-consensus/src/v2/hybrid.rs`, `BACKUP_SIG`) |

The twelve SLH-DSA rows in the scheme table, for chain 5059's account list (SOURCE: `docs/pq/scheme-registry.md`):

| Id | Set | Category | Key | Signature | Devnet verify gas in that table |
|---|---|---|---|---|---|
| `0x0004` | SHA2-128s | 1 | 32 | 7,856 | 60,000 + 6 / word |
| `0x000b` | SHA2-128f | 1 | 32 | 17,088 | 170,000 + 6 / word, placeholder |
| `0x000c` | SHA2-192s | 3 | 48 | 16,224 | 85,000 + 6 / word, placeholder |
| `0x000d` | SHA2-192f | 3 | 48 | 35,664 | 250,000 + 6 / word, placeholder |
| `0x000e` | SHA2-256s | 5 | 64 | 29,792 | 125,000 + 6 / word, placeholder |
| `0x000f` | SHA2-256f | 5 | 64 | 49,856 | 255,000 + 6 / word, placeholder |
| `0x0010` | SHAKE-128s | 1 | 32 | 7,856 | 159,000 + 6 / word, measured in that file's source note |
| `0x0011` | SHAKE-128f | 1 | 32 | 17,088 | 170,000 + 6 / word, placeholder |
| `0x0012` | SHAKE-192s | 3 | 48 | 16,224 | 227,000 + 6 / word, measured |
| `0x0013` | SHAKE-192f | 3 | 48 | 35,664 | 250,000 + 6 / word, placeholder |
| `0x0014` | SHAKE-256s | 5 | 64 | 29,792 | 331,000 + 6 / word, measured |
| `0x0015` | SHAKE-256f | 5 | 64 | 49,856 | 649,000 + 6 / word, measured |

`labs/pq/signet/README.md` lists chain 5059 account schemes as `[4, 11..21]`. That is these twelve ids (ARITHMETIC: id 4 plus ids 11 through 21). The live method `xdc_pqPolicy` is absent on every endpoint (MEASURED: error code `-32601`), so the live account list was not read back. The consensus bytes measured on 5059 match ML-DSA-65, which is the consensus pair that file records for 5059.

## Heads on 16 Dec 2026

Empty blocks (`gasUsed` 0, transaction count 0) except where noted. `validator` is the decoded seal. QC is the decoded signature list inside `extraData`.

| Chain | Head | Block time (UTC) | Hash | Size | extraData | Seal | QC |
|---|---:|---|---|---:|---:|---:|---|
| 5051 | 275,508 | 12:35:39 | `0x92beb748e0905620addea57193f0eb7e602910027ad0360e2af105c81c860521` | 34,352 | 30,453 | 3,374 | 9 × 3,374 |
| 5052 | 118,017 | 12:36:03 | `0x5adb1f17eef74924e5226a8178d0879f8b96f174738b69e764a6ef3fcacb8536` | 8,430 | 5,946 | 1,959 | 3 × 1,959 |
| 5053 | 118,054 | 12:36:16 | `0x7adb61b776081ecefcdacb027d13aaf942d01e16cf26bd7e3409372aef44e9f6` | 3,518 | 2,262 | 731 | 3 × 731 |
| 5054 | 117,907 | 12:36:31 | `0x5588b8ef157f5905ba2d08faa140f3e6f4fa599d322c7bac38673cc9ae1a4fb8` | 847 | 258 | 65 | 3 × 65 |
| 5055 | 117,996 | 12:37:21 | `0xd948d1caabd83501a87ab438034aa49a3ebba680f18844f4dfae5f1a5f6a3ec7` | 847 | 258 | 65 | 3 × 65 |
| 5056 | 119,159 | 12:37:35 | `0x421f67d376ca0bb9081c7fc1fcd04a053277592fc052b8534bc4073d6f626893` | 14,090 | 10,191 | 3,374 | 3 × 3,374 |
| 5057 | 117,979 | 12:38:33 | `0xdab47ba5da01c6f24347823da0dcb5341ad486882b80c6f078423756bbc0814c` | 19,362 | 14,145 | 4,692 | 3 × 4,692 |
| 5058 | 113,036 | 12:38:52 | `0xc17d355e14137859ba90416c99877e770c0d5855245d592310f0323804e57bd2` | 27,827 | 23,928 | 3,374 | 3 × 7,953 |
| 5059 | 119,318 | 12:41:34 | `0xe01db28e61764085f31cf2efff5cea3e036932dc02833c34a23c9988da827cdc` | 14,090 | 10,191 | 3,374 | 3 × 3,374 |

All nine rows are MEASURED. Chain 5059's `eth_blockNumber` timed out during the first pass. `XDPoS_getPqSchedule` on that pass returned head `0x1d1fb` (119,291, ARITHMETIC). The row above is the follow-up read at 12:41:34Z.

Bytes above the 5054 head, ARITHMETIC from the size column: 5052 is 7,583 bytes larger, 5053 is 2,671 larger, 5056 and 5059 are 13,243 larger, 5057 is 18,515 larger, 5058 is 26,980 larger, and 5051 is 33,505 larger. The 5051 gap is wider because that head carries 9 certificate signatures. At 3 signatures, chain 5051 block 10,000 (2026-12-08T23:46:59Z) is 14,085 bytes, 13,238 above the 5054 head (ARITHMETIC).

An empty block of the measured head size, repeated at the 2 second target (43,200 blocks per day, ARITHMETIC from 86,400 / 2):

| Chain | Bytes per day | Mark |
|---|---:|---|
| 5054 and 5055 | 36,590,400 | ARITHMETIC from size 847 |
| 5053 | 151,977,600 | ARITHMETIC from size 3,518 |
| 5052 | 364,176,000 | ARITHMETIC from size 8,430 |
| 5056 and 5059 | 608,688,000 | ARITHMETIC from size 14,090 |
| 5057 | 836,438,400 | ARITHMETIC from size 19,362 |
| 5058 | 1,202,126,400 | ARITHMETIC from size 27,827 |
| 5051 at this head | 1,484,006,400 | ARITHMETIC from size 34,352 |

These totals are the empty-header cost. A block that carries transactions is larger. They also assume the head shape stays fixed. Chain 5051 does not: see its signer-count samples below.

The RLP item of a 65-byte seal is 66 bytes (ARITHMETIC: a byte string shorter than 56 bytes has a one-byte length prefix, and `validator` is a byte string in `crates/xone-primitives/src/header.rs`). The decoded field measured on 5054 and 5055 is 65 bytes, which is `EXTRA_SEAL`.

## Activation

`xdc_pqPolicy` is not served (MEASURED, `-32601` on every chain). The policy height 3600 is SOURCE from `labs/pq/signet/README.md` and from `MLDSA87_POLICY_ROW` in `crates/xone-node/src/netgen.rs`. `docs/pq/policy.md` records that those activation heights are checked and hashed, and that a switch at those heights is not built. The header bytes agree with that: block 3600 matches block 3599 and block 3601 in seal length and QC item length on 5051 and on 5056 to 5059 (MEASURED).

| Chain | What the header does | Mark |
|---|---|---|
| 5051 | Genesis file sets `pqBlock` 1801 and `pqConsensusBlock` 2700, and no `pqTxBlock` (SOURCE: `crates/xone-chainspec/genesis/qnet.json`). Seal is 65 bytes at block 2699 and 3,374 at block 2700 (2026-12-08T19:43:39Z). QC items are 65 bytes at block 2700 and 3,374 at block 2701 (19:43:41Z). | SOURCE and MEASURED |
| 5052 | Profile in the genesis. `XDPoS_getPqSchedule` returns null for `pqBlock`, `pqConsensusBlock`, and `pqTxBlock`, and `pqDevnetBuild` false (MEASURED, head `0x1cd01`). Seal is 1,959 bytes at block 901 (2026-12-13T19:31:46Z). QC signature count there is 0. Block 1801 has 3 items of 1,959 bytes. Block 2700 and block 3600 stay at 1,959. | MEASURED |
| 5053 | Same schedule shape as 5052 (MEASURED). Seal is 731 bytes at block 901 (2026-12-13T19:31:08Z). Block 1801 has 3 items of 731. Block 2700 and block 3600 stay at 731. | MEASURED |
| 5054, 5055 | Schedule rows null, `pqDevnetBuild` false (MEASURED). Seal stays 65 from block 901 through the head. Block 2700 and block 3600 stay at 65-byte QC items. | MEASURED |
| 5056, 5058, 5059 | Schedule: `pqBlock` `0x709` (1801), `pqConsensusBlock` `0xa8c` (2700), `pqTxBlock` `0x70a` (1802), `pqFixedVerifyBlock` null, `pqDevnetBuild` true (MEASURED). 5058 also has `pqBackupSwitchBlock` `0x1518` (5400). Seal becomes 3,374 at block 2700. QC items become 3,374 at block 2701. Block 3600 does not change those lengths. | MEASURED. The hex conversions are ARITHMETIC. |
| 5057 | Same schedule heights as 5056 (MEASURED). Seal becomes 4,692 at block 2700 (2026-12-13T20:34:50Z). QC items become 4,692 at block 2701 (20:34:52Z). | MEASURED |
| 5058 backup | Block 5399 (2026-12-13T22:05:35Z) still has 3 QC items of 3,374. Block 5400 (2026-12-14T00:50:58Z) still has 3 items of 3,374, and its seal is 3,374. Block 5401 (00:51:00Z) has 3 items of 7,953, and the seal stays 3,374. The head is the same shape. | MEASURED. Matches `BACKUP_SIG` and the rule that seals stay ML-DSA-65 (SOURCE: `crates/xone-consensus/src/v2/hybrid.rs`). |

`pqFixedVerifyBlock` is null on every chain that serves the schedule (MEASURED). `eth_getPqPrecompiles` on 5051 and on 5056 to 5059 returns two entries, both with `gasIsPlaceholder` true (MEASURED):

| Name | Address | Alg id | Key bytes | Signature bytes | Base gas |
|---|---|---|---|---|---|
| `VERIFY_MLDSA65` | `0x0113` | `0x2` | 1,952 | 3,309 | 16,000 |
| `VERIFY_SLHDSA_SHA2_128S` | `0x0115` | `0x4` | 32 | 7,856 | 60,000 |

The hex fields were decoded (ARITHMETIC). Chains 5052 to 5055 do not serve `eth_getPqPrecompiles` (MEASURED, `-32601`), which matches `pqDevnetBuild` false. Address `0x0026` is absent from every list that was returned.

## Chain 5051 signer count

The certificate length follows the number of signatures, each 3,374 bytes (MEASURED):

| Block | Time (UTC) | QC signatures | extraData | Block size |
|---:|---|---:|---:|---:|
| 10,000 | 2026-12-08T23:46:59 | 3 | 10,187 | 14,085 |
| 45,000 | sampled with the head read | 3 | 10,187 | 14,085 |
| 54,000 | same pass | 4 | 13,564 | 17,462 |
| 63,000 | same pass | 5 | 16,941 | 20,839 |
| 72,000 | same pass | 7 | 23,699 | 27,598 |
| 81,000 | same pass | 13 | 43,961 | 47,860 |
| 90,000 | same pass | 13 | 43,961 | 47,860 |
| 108,000 | same pass | 11 | 37,207 | 41,106 |
| 180,000 | same pass | 11 | 37,207 | 41,106 |
| 270,000 | same pass | 9 | 30,453 | 34,352 |
| 275,508 | 2026-12-16T12:35:39 | 9 | 30,453 | 34,352 |

The block where the count changes inside each gap is UNKNOWN. The largest sample is 13 signatures and 47,860 bytes at block 81,000. A later epoch can be smaller, as 270,000 shows.

## Chain 5058 pause

Block 5399 is 2026-12-13T22:05:35Z. Block 5400 is 2026-12-14T00:50:58Z. The difference is 9,923 seconds (ARITHMETIC). The round field goes from 4,499 to 4,501. Block 5401 is 2 seconds after block 5400. Later samples (5450, 5500, 6000, 8000, 10,000, 20,000, 50,000, 100,000, and the head) stay on a 2 second spacing (MEASURED). The head at 113,036 is 107,636 blocks past 5,400 (ARITHMETIC). The pause sits on the backup-switch block. This note does not assign a cause beyond that timing.

## Fee rule

| Chain | Rule | Mark |
|---|---|---|
| 5054 | Genesis key `xdcFrameFeeRule` value `burn`: the base fee is burned and the priority fee is credited to the block coinbase. | SOURCE: `labs/pq/signet/README.md`; credit rule in `crates/xone-evm/src/frame_exec.rs`. |
| 5055 | Same key, value `coinbase`: the whole fee except the blob fee is credited to the coinbase owner. The signet record says this is also the value used when the key is absent. | SOURCE: same files. |
| 5051 to 5053 and 5056 to 5059 | No frame-fee key is recorded for them in that guide. | SOURCE: `labs/pq/signet/README.md`. |

The key is not a header field (SOURCE: that guide). This read found no frame transaction, so the live balance change was not measured. UNKNOWN from the public calls.

`XDPoS_getConfig` on 5052 to 5059 lists Amsterdam, Prague, Osaka, and `XDPoSV2` among the active forks at the head. The fork-name function in `crates/xone-rpc/src/xdpos_config.rs` has no Bogota name, so a missing Bogota entry does not say whether `bogotaTime` has passed. The signet record sets `bogotaTime` 4,000 seconds after the start for 5054 and 5055 (SOURCE). The live timestamp of that fork is UNKNOWN from these calls.

## Verify cost recorded in the repository

These times were not re-run for this note. They are lab records, on the hosts named in those files, and they are not a gas schedule for a public network.

| Scheme | Record | Figure |
|---|---|---|
| ML-DSA-65 verify | `docs/pq/verify-gas-bench-2026-12-15.md`, box, three p50 values 190,002 / 189,021 / 189,356 ns | Highest paired ECRECOVER-rate gas in that file: 15,982, proposed 16,000. The live precompile gas measured above is 16,000 and is marked placeholder. |
| SLH-DSA-SHA2-128s verify | same file, box p50 about 291,000 ns | Proposed 25,000 in that file. The live precompile gas measured above is 60,000. `docs/pq/precompile-lab.md` records about 105,000 on a host without SHA-NI and about 22,200 on a host with SHA-NI, and leaves 60,000 in place. |
| leanXMSS 144 | same bench, box p50 27,497 / 26,151 / 25,852 ns | Proposed verify gas 3,000. The file says this is a consensus signature with no precompile price. |
| leanXMSS 160 | same bench, box p50 25,467 / 25,582 / 25,559 ns | Proposed 3,000. Same caveat. |
| leanSPHINCS 144 | same bench, box p50 57,154 / 55,940 / 56,083 ns | Native proposal 5,000. The frame verifier price in that file stays 21,200. |
| leanSPHINCS 160 | same bench, box p50 65,056 / 63,820 / 63,863 ns | Native proposal 6,000. Frame price recorded there as 23,500, a target. |
| Falcon-1024 | same bench, box p50 about 35,000 ns | Proposed 3,000. This is the `fn-dsa` verifier, and the file says the devnet schoolbook verifier was not timed. |
| Falcon-512 verify time | | UNKNOWN in that bench. |
| ML-DSA-44 | `docs/pq/precompile-lab.md` section 10, 13 Dec 2026 | Highest paired gas 12,224, rounded to 13,000 from `pqFixedVerifyBlock`. Placeholder before that row: 12,000. The row is null on the nine chains (MEASURED). |
| ML-DSA-87 | same section | Highest paired gas 29,259, rounded to 30,000 from `pqFixedVerifyBlock`. Placeholder 24,000. p50 about 340,000 to 346,000 ns on that host. |
| Hybrid ML-DSA-65 QC | `docs/pq/qc-format.md`, one lab run on 18 Nov 2026 | About 175 µs per hybrid vote in that run. A 108-vote certificate in that file is 364,392 bytes (ARITHMETIC there: 108 × 3,374). |

## Sync

| Chain | `eth_syncing` | `net_peerCount` | Second URL at a past block |
|---|---|---|---|
| 5051 | Object, `currentBlock` = `highestBlock` = `0x43435`, `startingBlock` = `0x390f5`. `eth_blockNumber` at that moment was `0x43434`. | 17 (`0x11`) | `https://5051.xone.sh` returned HTTP 502. One endpoint only. |
| 5052 | `false` | 10 | Block 117,987 hash `0x1d79a86542a368393baa8c1112a003e17a134eff8cd23ac9efd7855508af9c93` on both URLs. |
| 5053 | `false` | 12 | Block 118,024 hash `0xb9a2955ce4fbfaac69add74ab27a4e2c1fb6324f2a8d9aa84da1a7ce0f0079b4` on both URLs. |
| 5054 | `false` | 11 | Block 117,877 hash `0x81054486965c81bf1a46a1434a1728b2155089de991b5a1480139952c67670e2` on both URLs. |
| 5055 | `false` | 12 | Block 117,966 hash `0xb8f2ccced604840c7f7417bbb581c3b37fb26bfd7ab6ab61fcbe19ed0ca2cd45` on both URLs. |
| 5056 | `false` | 13 | The first read of block 119,129 on `https://rpc.xone.sh/5056` returned no hash. A follow-up read of that same block returned `0xf0499b4c4a6c76879b4008e0fbfd878e51325fea35a14de0e8cffb912c0fc41e` on both URLs. |
| 5057 | `false` | 12 | Block 117,949 hash `0x5d457349e379fe5c0a7ffa421417f1fed90e26a29970460a8a056185b50afb78` on both URLs. |
| 5058 | `false` | 11 | Block 113,006 hash `0x4abf07417111f626b82783c7001cae75880d1c5198062202c40868e6d48991b5` on both URLs. |
| 5059 | Object on the first pass, `currentBlock` = `highestBlock` = `0x1d1fb`, `startingBlock` = `0x0`. | 12 | Blocks 119,318 and 119,288 matched across both URLs at 12:41:34Z. Hashes are in the head table and `0x03bd8fe77625d751089755552d782d5d00d2822e706642fe2bf33552f01db023`. |

Peer count is the count reported by the one endpoint that answered `net_peerCount`. It is not a count of operators. Agreement of six nodes at head minus 30 is UNKNOWN from these two URLs.

`docs/cli/flags.md` records that chain 5051 syncs in full mode, and that snap sync is refused until snap can anchor on the hybrid certificates. This read did not time a sync.

## Per network

### 5051, ML-DSA-65 consensus

Strength. FIPS 204 category 3, and the measured seal is the hybrid length 3,374 from block 2700 through a head past 275,000. The precompiles `0x0113` and `0x0115` answer at the head. The chain is the long run of the nine: V1 block 899 is 2026-12-08, and the head is still on a 2 second pace.

Risk. The certificate is in the header, so the block grows with the signer count. The samples go from 14,085 bytes at 3 signatures to 47,860 bytes at 13. User transactions stay ECDSA: the genesis has no `pqTxBlock` (SOURCE: `crates/xone-chainspec/genesis/qnet.json`), and the sampled head transactions are type `0x0`. Snap sync is refused in the flag text cited above.

### 5052, ECDSA + leanXMSS from the genesis profile

Strength. Smallest hash-based consensus header in the running set: 8,430 bytes at the head, with a 1,959-byte seal that matches 65 + 1,894. Verify time in the 15 Dec bench is the low end of that table (about 26 µs p50 on that box). The profile is active at the first V2 seal (block 901), so there is no second consensus switch at 2,700 or 3,600.

Risk. Stateful. A leaf used twice breaks the key (SOURCE: `labs/pq/signet/README.md`). The recorded key for this run is 1,200,000 leaves, about 9 days at 2 second rounds (SOURCE: that file). The policy table gives leanXMSS no NIST category and refuses it as an account scheme (SOURCE: `docs/pq/policy.md`). Registry id `0x0006` is a different size and is not this profile.

### 5053, ECDSA + Falcon-512 from the genesis profile

Strength. Smallest post-quantum header in the nine: 3,518 bytes at the head, seal 731, which is 65 + 666. The profile is active at block 901, same pattern as 5052. The public key and signature sizes are in the scheme table.

Risk. Category 1, and FIPS 206 is not final (SOURCE: `docs/pq/algorithm-ids.md`). The profile stores a 666-byte signature with header `0x29` and restores `0x39` before verification (SOURCE: `labs/pq/signet/README.md`). A Falcon-512 verify time for this profile is UNKNOWN in `docs/pq/verify-gas-bench-2026-12-15.md` (that file times Falcon-1024). The chain policy loader has no Falcon consensus pair (SOURCE: `crates/xone-chainspec/tests/pq_profile.rs` records that `ecdsa+falcon512` is refused there).

### 5054, leanSPHINCS accounts, base fee burned

Strength. Consensus headers stay at the ECDSA size: head 847 bytes, seal 65, three QC items of 65. That is the sync cost of a classical V2 block. The account plan is EIP-8141 under the Hegota profile, with the fee key `burn`, which matches Ethereum's base-fee rule (SOURCE: `labs/pq/signet/README.md`, `crates/xone-evm/src/frame_exec.rs`). There is no post-quantum consensus row in the live schedule (MEASURED).

Risk. Votes and seals stay ECDSA for the life of the chain, so a later break of that signature breaks finality. The frame-fee behaviour was not re-measured on a live transaction. Whether `bogotaTime` has passed is UNKNOWN from `XDPoS_getConfig`.

### 5055, leanSPHINCS accounts, fee credited to the coinbase

Strength. Same consensus bytes as 5054 (MEASURED: head size 847, seal 65, QC items 65). It is the control for the fee key.

Risk. The fee key `coinbase` credits the whole fee except the blob fee to the coinbase owner (SOURCE: `crates/xone-evm/src/frame_exec.rs`). That is a different fee rule from the burn rule on 5054. The same unknowns as 5054 apply to live frame transactions and to `bogotaTime`.

### 5056, ML-DSA-44 accounts, ML-DSA-65 consensus

Strength. Consensus matches the measured ML-DSA-65 hybrid path: seal 3,374 from block 2700, QC items 3,374 from block 2701, head 14,090 bytes at 3 signatures. Accounts can name ML-DSA-44, category 2, key 1,312 and signature 2,420 (SOURCE: the signet policy JSON, schemes `[8]`, `minCategory` 2). `pqTxActiveNext` is true (MEASURED).

Risk. Category 2 is below category 3. A policy with `minCategory` 3 refuses ML-DSA-44 (SOURCE: `docs/pq/policy.md`). The measured verify gas 13,000 and address `0x0101` wait on `pqFixedVerifyBlock`, which is null (MEASURED), so the live precompile list is still `0x0113` and `0x0115`. No type `0x50` transaction was in the sample.

### 5057, ML-DSA-87 consensus and accounts

Strength. Highest NIST category in the nine (5). The measured seal is 4,692 and the QC item is 4,692, which is 65 + 4,627. That identifies the pair even though `xdc_pqPolicy` is absent. EIP-8051's `VERIFY_MLDSA87` layout is the one recorded for address `0x0026` (SOURCE: `docs/pq/precompile-devnet.md`).

Risk. Largest lattice header at the same signer count: 19,362 bytes with 3 signatures. At the 13-signature count measured on 5051, the same item length would be larger still; that product was not measured here. `pqFixedVerifyBlock` is null, and `0x0026` is absent from the live precompile list (MEASURED). The signet record says 5057 has no `0x0026` until that row is set (SOURCE: `docs/pq/precompile-devnet.md`).

### 5058, ML-DSA-65 plus SLH-DSA backup votes

Strength. Two families. Before block 5401 the QC matches 5056 (3,374-byte items). From block 5401 the QC items are 7,953 bytes and the seal stays 3,374, which is the backup layout: ECDSA, the 32-byte key, and SLH-DSA-SHA2-128s. The schedule returns `pqBackupSwitchBlock` 5400 (MEASURED). SLH-DSA-SHA2-128s is FIPS 205 category 1, with a 32-byte public key.

Risk. The head block is 27,827 bytes with only 3 signatures. The chain paused 9,923 seconds between blocks 5399 and 5400, on the switch block, and then resumed. A vote item of 7,953 bytes is the largest consensus item in the nine. The 15 Dec bench puts one SHA2-128s verify near 291 µs on that box, so a single verify fits in a 2 second round; the header bytes and the pause are the recorded costs.

### 5059, SLH-DSA account matrix, ML-DSA-65 consensus

Strength. The account list in the signet record covers every SLH-DSA row in the scheme table (twelve ids). Consensus headers match 5056: head 14,090 bytes, seal 3,374, three QC items of 3,374 (MEASURED). The large signatures stay off the certificate unless a transaction carries them. `pqTxActiveNext` is true (MEASURED).

Risk. `minCategory` 1 in that record admits category 1 sets, including signatures of 49,856 bytes (SOURCE: `docs/pq/scheme-registry.md`). Several verify-gas figures in that table are placeholders. The live policy was not read back. No type `0x50` transaction was in the sample, so the account matrix was not observed on a public block in this read.

## Advice

Use the chains as separate instruments.

For a long consensus run on a finished lattice standard, 5051 is the one with a head past 275,000 and a measured hybrid seal since block 2700. Budget the header for the signer count, not for the 3-signature lab shape. The 13-signature sample is 47,860 bytes.

For the smallest post-quantum consensus header that is already running, 5053 is the one (3,518 bytes). Treat Falcon-512 as a size experiment: category 1, FIPS 206 not final, and the policy loader refuses that pair.

For a hash-based consensus vote with a measured verify near the bottom of the bench, 5052 is the running chain. Plan the leaf range before the 1,200,000-leaf key runs out. Chain 5052 runs the 144-bit profile. The 160-bit profile is the one in `docs/pq/algorithm-ids.md`.

For account experiments that must keep today's header size, 5054 and 5055 are the pair. They match each other on every measured consensus byte. Pick 5054 when the base fee should burn. Pick 5055 when the fee should be credited to the coinbase owner.

For ML-DSA account categories, 5056 is category 2 and 5057 is category 5. 5057 is also the consensus cost of putting category 5 on every vote. 5059 is the SLH-DSA account matrix on an ML-DSA-65 certificate.

Leave SLH-DSA off the hot vote path until the 9,923 second pause at block 5400 has an explained cause. The measured backup certificate is already 27,827 bytes at 3 signers.

Block 3600 keeps the signature lengths already measured at block 2701 on the ML-DSA chains, and the lengths measured at block 901 on the two profile chains. The hybrid seal length is in place at block 2700, and the hybrid certificate length is in place at block 2701.

None of the nine is the Ethereum-aligned profile in the next page. 5054 has the account and fee shape and keeps ECDSA votes. 5052 has leanXMSS votes and has no frame accounts. 5057 has ML-DSA-87 on the vote, which is the byte cost EIP-8051 does not require of a consensus certificate.
