# leanSPHINCS 160-bit profile (next devnet)

Status: lab and devnet only. No built-in network selects it. Not a compliance claim.

## What changed upstream (SOURCE-READ)

[The leanSPHINCS move to 20-byte hashes with FORS 17×10](https://github.com/ethereum/lean-sphincs/pull/90) at `b8baf1bf` (14 Dec 2026)
moved the scheme to a 160-bit set. ethereum/EIPs EIP-8141 at `2a8d5a46` still pins the old sizes, and
hegota-devnet-0 runs the old set.

| | 144 (devnet-0, EIP-8141 `2a8d5a46`) | 160 (lean-sphincs `b8baf1bf`) |
|---|---|---|
| hash length n | 18 | 20 |
| hypertree heights (bottom first) | 5, 5, 18 (28) | 5, 5, 20 (30) |
| FORS k × a | 16 × 10 | 17 × 10 |
| WOTS+C v / w / T | 36 / 16 / 340 | 40 / 16 / 375 |
| context | `leanSPHINCS:n18:h5.5.18:k16a10w16v36T340` (40 B) | `leanSPHINCS:160-v1` (18 B) |
| public key / message / signature | 36 / 36 / 5,646 B | 40 / 40 / 6,772 B |
| digest: FORS bytes, tree bits | 20 B, 23 bits from 3 bytes | 22 B, 25 bits from 4 bytes |
| upstream EVM reference contract | — | ≤ 91,330 gas (Cancun, warm call; `evm/gas.json`) |

Sources: `evm/sphincs.py`, `evm/gas.json`, `evm/gen.py` and `README.md` at `b8baf1bf`. The README marks the
scheme as under audit and subject to change.

## What xOneRS does

- `crates/xone-evm/src/frame_sphincs.rs` is one verifier over a parameter table, `Params`, with
  `LEAN_SPHINCS_144` and `LEAN_SPHINCS_160`. `verify` (and `PUBLIC_KEY_LEN`, `SIGNATURE_LEN`) keep the
  devnet-0 set, so the devnet-0 fixtures and every existing caller are unchanged.
- `xone_evm::frame::Profile` gains `Hegota0Lean160`: the devnet-0 frame and wire rules with the 160-bit
  set behind the leanSPHINCS verifier. `Profile::lean_sphincs()` gives the set and its gas; the verifier
  gas, the input length and the proof-frame counters read it from there.
- A genesis selects the set with the custom config key `xoneLeanSphincsSet`: `"144"` (default) or
  `"160"`. It needs `bogotaTime` and is refused on chain ids 50 and 51 and for any other value. Ethereum
  and XDC genesis files both take it. It is not a header field, so the genesis hash does not change.
- The verifier address table (`0x81a1`, `0x81a3`) stays the devnet-0 table in `frame_claim.rs`; the
  160-bit profile uses the same addresses until EIP-8141 says otherwise.

## OPEN

- **Protocol gas (TARGET).** `gas::LEANSPHINCS_160_VERIFIER` = 23,500: the devnet-0 rule (Keccak
  permutations × 25.5, rounded up to a hundred) applied to the 160-bit set (ARITHMETIC):
  1 (key check) + 1 (H_msg) + 17 × 11 (FORS) + 3 (FORS roots) + 3 × (1 encoding + 225 chain steps
  worst case + 7 for the WOTS public key of 842 B) + 30 (tree nodes) = 921 permutations; 921 × 25.5 =
  23,485.5. The same count for the 144-bit set gives 830 and 21,200, the devnet-0 figure. EIP-8141 has
  not set a 160-bit price; change this when it does.
- **Message mapping.** The 160-bit scheme signs 40 bytes. This tree appends eight zero bytes to the 32-byte
  claim message, as devnet-0 appends four to make 36. EIP-8141 does not say yet.
- **Address.** A next devnet may move the verifier; it stays `0x81a3` here.
- **No signer.** The lab signer (`labs/pq/src/lean_sphincs_sign.rs`) still signs the 144-bit set only.

## Tests (MEASURED on the box)

- `frame_sphincs::tests::the_upstream_160_bit_vectors_verify_as_upstream_says`: the 37 vectors of
  lean-sphincs `b8baf1bf` `evm/test/LeanSphincs.t.sol` (10 accepted; 27 refused: a digit sum one below or
  above the target on each layer, or a root one bit away), copied to
  `crates/xone-evm/testdata/lean_sphincs_160_vectors.tsv`. The upstream Python verifier (`evm/sphincs.py`)
  gives the same 37 verdicts on that file. Every vector is refused by the 144-bit set; flipped signature
  bytes, a changed message and short inputs are refused.
- `the_known_answer_verifies_and_a_flipped_bit_does_not`: the devnet-0 known answer, unchanged.
- `frame_claim::tests::the_leansphincs_verifier_follows_the_profile_set` and
  `spec::ethereum_rules_tests::bogota_runs_the_hegota0_frame_profile`: gas, input length and profile
  selection from the genesis key.
