# Ethereum genesis and chain-spec sources

Fetched 2026-11-16 (Asia/Calcutta). Do not invent hashes or fork times.

- Fork schedules: [ethereum/go-ethereum](https://github.com/ethereum/go-ethereum) `params/chainspecs/{mainnet,sepolia,hoodi}.json` (master on that date). Copies kept as `geth-*-config.json`.
- Official genesis hashes (geth `params/config.go`):
  - mainnet `0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3`
  - sepolia `0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9`
  - hoodi `0xbbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b`
- Hoodi and Sepolia header + alloc: [eth-clients/hoodi](https://github.com/eth-clients/hoodi) and [eth-clients/sepolia](https://github.com/eth-clients/sepolia) `metadata/genesis.json`.
- Mainnet header + alloc: [Nethermind `Chains/foundation.json`](https://github.com/NethermindEth/nethermind/blob/master/src/Nethermind/Chains/foundation.json) (standard Ethereum genesis alloc; 8893 accounts). Config rows are from geth, not Nethermind.
- Hoodi EL state root (eth-clients/hoodi README): `0xda87d7f5f91c51508791bbcbd4aa5baf04917830b86985eeb9ad3d5bfb657576`.

A unit test in `crates/xone-chainspec` must recompute each genesis hash from these files and assert the official values.

Hoodi `amsterdamTime` 1797361944 (Tue, 15 Dec 2026, 19:12:24 UTC) was added on 2026-11-28 from
[eth-clients/hoodi#35](https://github.com/eth-clients/hoodi/pull/35) and the matching client
changes: Besu #12058 (merged), geth #36247, reth #28782, nethermind #16447. No Amsterdam
`blobSchedule` entry: the BPO2 schedule stays in force, as on Sepolia and in those PRs.
