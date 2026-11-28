# ethereum/tests gate (#2668)

The hand-written blockchain tests that predate EEST: bad headers, uncle rules, side chains and
fork choice, DAO and Homestead switches, invalid RLP. geth (`tests/init_test.go`), Nethermind
(`Ethereum.Legacy.*`) and the Hive `ethereum/consensus` simulator run them.

- `PIN`: ethereum/tests commit (tag v17.2) and its `LegacyTests` submodule commit, with the sha256
  of each GitHub tarball. `fetch.sh` downloads both, checks the hashes and extracts
  `fixtures/BlockchainTests`, `fixtures/LegacyTests/{Constantinople,Cancun}/BlockchainTests` and
  `fixtures/LegacyTests/Constantinople/GeneralStateTests`. Nothing is vendored.
- `run.py <xone> [--update] [--jobs N]`: `xone evm blocktest --state.eth` per file and
  `xone evm statetest --state.eth` per directory. It runs locally and nightly (`ethtests` job in
  `.github/workflows/ci.yml`). Same rules as `conformance/eest/ci.py`: it fails
  on a suite with no case, fewer passes than `baseline.json`, a failed case no `allow` entry covers
  (`match` is a substring of `<file>::<case>`, each entry cites an open issue), an entry no failure
  uses, or more entries than `allow_max`.

How the runner reads these files, as geth's `tests/block_test_util.go` does:

- A block without `blockHeader` is to fail. Its exception names (`expectException`,
  `expectException<Fork>`, `expectExceptionALL`) are of the older retesteth form, such as
  `TR_IntrinsicGas`; there is no mapper for them, so any rejection is the expected one. EEST names
  (`TransactionException.*`, `BlockException.*`) are still matched exactly.
- Blocks form a tree. Each runs on its parent's post-state, with its own branch's BLOCKHASH
  window and ommer ancestors, and `lastblockhash` is compared with the head of geth's fork choice
  (higher total difficulty; at equal difficulty the lower block; from the Merge every new block).
- Skipped, never passed: `sealEngine` `Ethash` (proof-of-work seals are not checked) and the
  `Constantinople` network (EIP-1283 SSTORE metering, removed by Petersburg before either reached
  mainnet; revm has no EIP-1283 spec). Transition networks the runner does not build (such as
  `FrontierToHomesteadAt5`) are skipped with `unsupported fork`.
- The files geth lists as "Broken tests" (`tests/block_test.go`: `RevertInCreateInInit*`,
  `InitCollisionParis`, `dynamicAccountOverwriteEmpty_Paris`, `create2collisionStorageParis`) are
  run, not skipped: with EIP-7610 (#2890) all 75 of their cases pass.
- An invalid-transaction block that ethereum/tests fills under the header of the block without that
  transaction fails the body rules first (transaction root). The runner then runs its transactions
  without the body rules, and the transaction must be refused for the named reason.

Evidence for the `Constantinople` skip (#2668): of the 10,577 `Constantinople` entries in
`LegacyTests/Constantinople/GeneralStateTests`, 6,538 expect a different state from the
`ConstantinopleFix` (Petersburg) entry with the same indexes, and 4,031 expect the same. Petersburg
is Constantinople without EIP-1283 (EIP-1716). Both halves were run as Petersburg: the 6,538 all
fail, and 4,025 of the 4,031 pass. The 5 that failed are EIP-7610 cases, fixed by #2890; the sixth
(`randomStatetest101`, BLOCKHASH 0) failed to load before the state-test block hashes were added. So every
Constantinople-only difference is the EIP-1283 SSTORE metering.

Allowlist (`baseline.json`): the EIP-7610 cases (`InitCollision`, `create2collisionStorage`,
`dynamicAccountOverwriteEmpty`, and the Constantinople state tests `RevertInCreateInInit` and
`RevertInCreateInInitCreate2`) fail
because revm's create-collision check does not look at storage (#2890).

State tests carry no block hashes. As in geth (`vmTestBlockHash`), BLOCKHASH of block `n` is
keccak256 of the decimal string of `n`, for the 256 blocks before `currentNumber`.
