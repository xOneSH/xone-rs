# XDC subnet genesis and block import

xOneRS can load an official-style XDC-Subnet genesis file (XinFinOrg/XDC-Subnet, pin `5f9d76693293`) and, when `config.XDPoS.networkName` is set, import and seal blocks in the official header layout ([#2387](https://github.com/XDCIndia/xOneRS/issues/2387), first slices of [#2376](https://github.com/XDCIndia/xOneRS/issues/2376)).

## How a file is detected

The file is a geth-style genesis. When `config.XDPoS.networkName` is a non-empty string, xOneRS treats the chain as a subnet:

- Genesis and later headers use the official subnet RLP tail: `validator`, then address lists for `validators`, `nextValidators` and `penalties`. There are no trailing Ethereum optional fields.
- Decode those headers with `Header::decode_spec(buf, true)` or `Header::decode_as(..., HeaderLayout::XdcSubnet)`. Default `Header::decode` still only distinguishes the XDC and Ethereum layouts, so chain 50/51 is unchanged.
- The seal is recovered over official `engine_v2.sigHash`: the 15 standard fields, then the validators list and the penalties list. That digest is not `HashNoValidator`, which inserts an empty string between the two lists. `Validator` and `nextValidators` are in neither hash.
- Epoch switch is `block % epoch == 0`. Current validators are set only on a switch block. `nextValidators` and `penalties` are set only on the gap-plus-one block (block 1, or `number % epoch == epoch - gap + 1`), from the snapshot of the gap (parent) block.
- Checkpoint rewards use the same epoch-switch rule. The first V2 block (`switchBlock + 1`) still pays nothing, as official HookReward does.
- Official puppeth files may omit later EVM and XDC TIP rows, and list only the slim V2 timeout and certificate fields. Missing rows stay never-active. The mainnet-only V2 fields default so the file can load.
- Top-level `nextValidators` is stored on the genesis object. Official `ToBlock` leaves the genesis header lists empty; the initial masternodes stay in `extraData`. A genesis snapshot is kept in memory, keyed by the genesis hash.

`--network mainnet` and `--network apothem` are unchanged. A genesis that sets `networkName` on chain id 50 or 51 is refused.

## Two-node local check

`cargo test -p xone-node --test subnet_import two_local_nodes_follow_a_produced_subnet_block` starts two local xOneRS nodes from one official-style genesis (chain id 63473, `networkName` set). One node imports a sealed official-layout block; the other follows it over a local link. Both heads and `eth_blockNumber` / `eth_getBlockByNumber` match. The test refuses chain id 50 or 51 and refuses a packed XDC decode of the produced header.

A Nethermind `engine.XDPoSSubnet` chainspec can be passed as `--chainspec` or as `--override.genesis`. Period, epoch, gap, reward and V2 timeout fields map onto `XdposConfig` with `subnet = true`. Chain id 50 and 51 are refused. Official geth-style genesis loading is unchanged. Subnet snapshots stay in memory and are rebuilt as gap blocks are imported again; the packed mainnet `ConsensusSnapshot` table is not used.
