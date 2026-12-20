# leanSPHINCS lab test data

- `ethlib-c4474ed4.tsv`: EthLib `c4474ed4` verify cases (see `ethlib-tsv.py`).
- `older-61b63f1a.tsv`: one vector of the scheme before EthLib `dce7a2de`, from nconsigny/SPHINCs-
  `61b63f1a` (MIT, Copyright (c) 2026 Nicolas Consigny). A verifier for `c4474ed4` must reject it.
- `verifier-e249d5cf.runtime.hex`: the runtime bytecode of `LeanSphincsVerifier` from slice-so/wallet
  `e249d5cfbfffc68c87df14a96e4b5aac553bfc7e` (`packages/contracts/src/verifiers/LeanSphincsVerifier.sol`),
  compiled with solc 0.8.36, optimizer 1,000,000 runs, EVM version osaka (the profile in
  `../../xcheck/lean-sphincs/foundry.toml`). Test data only: nothing in a shipping crate uses it.
  The source is MIT, Copyright (c) Slice, and the licence text is
  <https://github.com/slice-so/wallet/blob/e249d5cfbfffc68c87df14a96e4b5aac553bfc7e/LICENSE-MIT>.
  Rebuild: `../../xcheck/frame-account/build-verifier.sh`; the test pins keccak256 of the bytes.
