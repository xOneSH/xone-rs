# leanXMSS 160-bit known answers (leanVM, merged)

Two files copied unchanged from `crates/lean_xmss/tests/lean_xmss/` of
[leanEthereum/leanVM](https://github.com/leanEthereum/leanVM) at the merge commit of leanEthereum/leanVM#1182
("leanXMSS and leanSPHINCS at 160 bits"):

- merge commit `f8e8dad18eee9f80a6f8db914330e2791a1de0e0` on `main`, merged 15 Dec 2026 20:42 IST;
- pull request head `1c463adf958ad4c92903022507043f9f0e426c92` (the same `crates/lean_xmss` tree as the merge commit).

Licence: MIT or Apache-2.0, as leanVM (`LICENSE-MIT`, `LICENSE-APACHE` at that commit).

| File | sha256 | Content |
|---|---|---|
| `known_answer.hex` | `39da75d1c8236de164219ae5950586bd870d4b8748174095040894cc08868245` | line 1: 40-byte public key; line 2: 2,264-byte signature at leaf `0xA5C37E19` of the message whose byte i is 7 i + 3 |
| `known_answer_rejects.hex` | `a04d5dedf46fe5a916da5e1ff43fa33827d4c10cf60aec6520da32dc7951c074` | 11 cases, each a name then public key, message and signature; every case must be refused |

The same two files, byte for byte, are in the fork commit that `crates/xone-pq-profile` pins as `lean_xmss_160`
(`AnilChinchawaleXDC/leanVM` `0f4c99b4`) and in leanEthereum/leanVM#1182 at `54f18e6c` (SOURCE-READ, `git diff`).

Runner: `crates/xone-pq-profile/tests/leanxmss160_upstream_kat.rs`
(`cargo test -p xone-pq-profile --test leanxmss160_upstream_kat`). It also checks the four pinned pruned public keys of
upstream's `pruned_public_keys_are_pinned` through the serial and the parallel key build.

The known answer's root is over a made-up level of the tree (upstream builds it so that no test hashes all 2^32
one-time keys), so it is a verification vector, not a key a node could sign with.
