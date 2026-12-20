# Public RPC link: rpc.xone.sh/<chainId>

Every public xOne network is reachable at one URL pattern: `https://rpc.xone.sh/<chainId>`. Each chain id maps to a
pool of one or more xOne nodes behind one gateway, so wallets, SkyNet, docs and tests reach a real xOne node without
knowing hosts or ports. Lab and devnet chains are not production services; this page makes no mainnet reliability
claim and no claim about quantum resistance.

## Chains

Measured from outside on 16 Dec 2026 at 08:45 IST (UTC+5:30) with `ops/tools/xone-public-rpc-check.py` (MEASURED):

| Path | Network | Result | Latest block age |
|---|---|---|---|
| `/50` | XDC mainnet | pass | 1.2 s |
| `/51` | XDC Apothem | pass | 2.1 s |
| `/5051` | QNet (ML-DSA-65 devnet) | pass | 1.5 s |
| `/5052` to `/5059` | signature devnets | pass, all eight | 0.5 to 2.3 s |
| `/5060` | leanXMSS 160-bit devnet | pass | 2.4 s |
| `/5061` | ECDSA + Falcon-1024 lab | not served (HTTP 404), as expected | |

Pass means: `eth_chainId` equals the path, the latest block is at most 30 s old and `web3_clientVersion` names xOne.
`/50` and `/51` are single-node pools: good enough for a listing, not for a reliability claim.

## Check

The public gateway requires TLS 1.3. If the checker reports `TLSV1_ALERT_PROTOCOL_VERSION`,
check that the Python interpreter running it reports `True` for `ssl.HAS_TLSv1_3`.

```text
python3 -c 'import ssl; print(ssl.HAS_TLSv1_3)'
python3 ops/tools/xone-public-rpc-check.py                       # 50, 51, 5051-5060 served; 5061 expected unserved
python3 ops/tools/xone-public-rpc-check.py --chains 5060 --expect-unserved '' --json
```

Four read-only calls per chain (`eth_chainId`, `eth_blockNumber`, `eth_getBlockByNumber("latest")`, `web3_clientVersion`).
Exit 0 when every chain passes, 1 otherwise. A chain listed in `--expect-unserved` passes only while it does not answer
with its own chain id; move it to `--chains` the day it is served. Test: `ci/tests/test_ops_public_rpc_check.py`.

## Adding a chain

1. Start the node with its HTTP RPC on loopback only (`--http.addr 127.0.0.1`).
2. Bring the RPC port to the gateway's loopback (an SSH tunnel unit on the node's host, or a relay where the gateway
   cannot log in to the node's host).
3. On the gateway, add the pool with its reload helper; it runs `nginx -t` and rolls back on failure. Then run its
   check of all pools.
4. Probe from outside with `ops/tools/xone-public-rpc-check.py --chains <id>` and update the table above.
5. Listing on external registries (chainlist) and changes to the mainnet pool stay with the owner.

Gateway hosts, ports and tunnel units are fleet details and are kept out of this page.

## Open

- `/5061`: needs a 5061 node the gateway can reach.
- `/50`: a second backend so one node is not a single point of failure (owner decision).
