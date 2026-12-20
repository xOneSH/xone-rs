# PQSB introspection signatures: what they are and what they mean for xOne (lab, 6 Dec 2026)

Lab only. Nothing here activates an algorithm id, changes a consensus rule or a wire byte, or is deployed.
`never_active` and `labs/pq/tests/no_ship.rs` are unchanged. No claim of quantum resistance is made.

Source: Espresso Systems, PQSB paper, *Introspection Signatures* (Dec 2026),
`github.com/EspressoSystems/PQSB` `Paper/introspection-pqsb.pdf`. Section numbers below are the paper's.

## 1. The scheme in plain words

Bitcoin Script cannot read the transaction it guards (section 2.2, Figure 1). It only learns whether an
ECDSA signature is valid for the transaction's digest. So a normal hash-based one-time signature, where
the message digest picks which secrets to reveal, cannot be checked by Script.

PQSB turns the one-time signature around (section 2.2, "Reversing the one-time signature"; section 3.2,
Construction 1). The owner commits to many secrets. To spend, the owner chooses which secrets to open and
keeps re-choosing until a puzzle that mixes the opened secrets with the transaction digest passes. Script
checks the openings against the commitments and checks the puzzle through ECDSA relations
(section 5, the distance predicate of section 5.2). With k slots and pass probability p, signing costs
about k/p puzzle tries and a forger who has the released openings needs about p^-k tries, because it can
only change the message, and that changes all k puzzles at once (section 3, Remark 1; Theorem 1).
Unspent coins reveal nothing and keep about 150-bit security; the forgery window is only while a spend is
in flight (section 8.3).

## 2. Why the EVM does not need the puzzle

EVM code can read its calldata and hash it (`CALLDATACOPY`, `KECCAK256`), and `CHAINID` / `ADDRESS` bind
the chain and the vault. The verifier sees the message, which is exactly what Script lacks. A plain
Winternitz one-time signature (the section 2.1 idea, w = 16) therefore verifies directly in a contract,
with no signer search, using only opcodes XDC mainnet already runs.

## 3. What the lab builds

| File | What |
|---|---|
| `labs/pq/src/introspection.rs` | Construction 1 (section 3.2) with an h-of-N "signer chooses the subset" base scheme and the section 3.1 hash puzzle |
| `labs/pq/src/evm_wots.rs` | W-OTS (keccak256 chains, 67 chains, 2,144-byte signature, 32-byte root) and hand-assembled runtime bytecode of a one-time-key vault: verify, rotate slot 0 to the next root named in the signed payload, send `value`. An ECDSA vault with the same payload is the reference row |
| `labs/pq/tests/pqsb.rs` | Correctness, tampering, replay, chain-id binding, forger rate, and the measurements below. The vault runs under XDC mainnet EVM rules (`xone_chainspec::mainnet()`, block 99,000,000) in an in-memory database through `XdcHandler` |

Run: `cargo test -p pq-lab --release --test pqsb -- --include-ignored --nocapture --test-threads=1`.
Raw output: `labs/pq/results/2026-12-06/pqsb.txt`.

## 4. Measured (lab host: 8-vCPU Intel Xeon VM, rustc 1.100.1, release build, base: main of 6 Dec 2026)

Construction 1, 5 signatures per row:

| k | log2(1/p) | puzzle term | trials per sign (k/p) | sign | verify | sig | pk (full list) |
|---|---|---|---|---|---|---|---|
| 4 | 8 | 2^-32 | 819 (1,024) | 0.4 ms | 5.6 us | 1,088 B | 4,096 B |
| 8 | 16 | 2^-128 | 444,232 (524,288) | 242 ms | 8.8 us | 2,144 B | 8,192 B |
| 6 | 20 | 2^-120 | 7,016,518 (6,291,456) | 3.65 s | 4.1 us | 1,616 B | 6,144 B |

Forger with the released openings, k = 2, p = 2^-4: 255 of 65,536 tries passed (p^k predicts 256).

EVM vaults, 200 spends each with distinct keys (gas is `tx_gas_used`, including the 21,000 base):

| Rules | Vault | tx gas min / median / max | of which calldata gas (mean) | calldata | code | EVM run (mean) |
|---|---|---|---|---|---|---|
| XDC mainnet, block 99,000,000 | W-OTS | 236,023 / 248,290 / 259,152 | 148,116 | 2,240 B | 4,410 B | 77 us |
| XDC mainnet, block 99,000,000 | ECDSA | 44,003 / 44,131 / 44,131 | 5,424 | 192 B | 100 B | 36 us |
| Same spec with the Prague row at 0 (in-memory lab spec only) | W-OTS | 123,235 / 135,346 / 145,792 | 35,052 | 2,240 B | 4,410 B | 58 us |
| Same, Prague row at 0 | ECDSA | 40,311 / 40,335 / 40,335 | 1,641 | 192 B | 100 B | 36 us |

W-OTS native: keygen of two keys (current and next) 0.72-0.82 ms, sign 12.8-14.4 us.

The tables are the recorded run in `labs/pq/results/2026-12-06/pqsb.txt`. The lab host is shared: an earlier
run of the same build gave 207 ms and 3.33 s for the two larger signing rows and 55 us for the W-OTS EVM run.
Gas, sizes and trial counts were identical in both runs.

Reading: on XDC mainnet today a W-OTS vault spend costs about 5.6x the ECDSA vault. About 60% of it is
calldata, because XDC charges 68 gas per non-zero calldata byte until its Prague row
(`ChainSpec::is_pre_eip2028_calldata`, geth `XDCPreEIP2028Calldata`). With the Prague calldata price the
same spend is about 135,000 gas.

Arithmetic, not measured: an ML-DSA-44 signature is 2,420 bytes, so at 68 gas per non-zero byte its
calldata alone can reach about 164,600 gas before the EIP-8355 base of 6,500
(`labs/pq/src/precompile.rs` `MLDSA44`), and that precompile needs a fork.

## 5. Mapping to xOne and XDC

- Transactions: an XDC account is protected by secp256k1 at the protocol level, like a Bitcoin output.
  The PQSB move that carries over is "lock value under a hash commitment that needs no fork". On XDC that is
  a contract, not a Script trick. The W-OTS vault is that contract.
- Dormant backup keys: a 32-byte W-OTS root is option (b) of that issue (one commitment, nothing
  revealed until use) and can already be held in contract state today without a registry change.
- PQ precompiles (EIP-8355 rows, BEP-736 rows, SLH-DSA): they verify a full PQ signature but need a
  governed fork. The vault needs none, but each key signs once.
- XDPoS votes, timeouts and QCs (`crates/xone-consensus/src/v2/cert.rs`): the verifier sees the message,
  so introspection does not apply; PQ there stays with the leanXMSS / hybrid track.
- Hybrid RLPx: key exchange, not signatures; no overlap.

## 6. Limits

- One-time keys: every spend must name the next root, and a lost next key locks the vault.
- The relayer that sends the transaction still signs with secp256k1. A forged relayer key can only resend
  the same signed payload; it cannot change it.
- The paper's Script-specific parts (sections 4-7: distance predicate, pins, FindAndDelete) have no EVM use.
- The vault bytecode is a lab artifact: no audit, no deployment.
