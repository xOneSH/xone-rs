# rpc-prestate vectors

XDC mainnet and Apothem transactions captured by `xone-sweep rpc-fetch` from public
archive RPCs (`earpc.xinfin.network`, `earpc.apothem.network`) on 5 Dec 2026: the block, the
transaction, its receipt, and every account in its `eth_createAccessList` set plus sender,
recipient, block creator, fee owner and created address, read at the parent block. There is no
post-state: `diff_pre` and `diff_post` are empty and the archive check is the receipt only
(gasUsed, status, contract address, logs).

A transaction that is not first in its block runs on the parent state, so it can end differently
from its receipt or be refused (an earlier transaction of the same block moved its nonce);
both engines get the same input, so that never hides an engine divergence.

Windows: mainnet blocks near 1M, 10M, 20M, 30M, 38.4M (XDCx), 66M, 76M, 80.4M (XDPoS 2.0),
86M, 95M, 101M, 109M; Apothem near 15M, 45M, 66M, 76M, 86M. Up to three transactions per
block, special and XDCx transactions excluded (the first blocks of the mainnet 45M and 56M and
the Apothem 30M and 56.83M windows held only those). Five mainnet cases over 500 KB (one
contract at 76M) were run but are not committed.

`cargo test -p xone-sweep --features evm2-backend --test rpc_prestate` and
`xone-sweep diff-dir <dir>` replay them on revm and evm2.
