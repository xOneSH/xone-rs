# P2P live checks for the owner

These rows need a host, a network or a second client. Each check lists the command, the output that
means pass, and the issue row it closes. Run them on the host the owner assigned, as a read-only
follower: no validator key, no `--mine`. Replace `$D` with a new empty directory and `$BIN` with the
release `xone` binary. Nothing here touches a running validator.

Record the result (date, `$BIN --version`, host, pass or fail) in the issue.

## External address and NAT

1. Public host, no `--nat` flag (default `any`):

   ```
   $BIN --network apothem --datadir $D --syncmode snap --http --http.addr 127.0.0.1 --http.port 8545 &
   ```

   Wait up to 2 minutes, then:

   ```
   curl -s -H 'content-type: application/json' --data '{"jsonrpc":"2.0","id":1,"method":"admin_nodeInfo","params":[]}' http://127.0.0.1:8545
   ```

   Pass: the enode in the answer holds the host's public IP, not `127.0.0.1`. The node log holds
   `advertised address now <ip> (discovery)` once three or more peers agree. Row: "advertises its
   public IP within 2 minutes".
2. Unknown value:

   ```
   $BIN --network apothem --datadir $D --nat bogus
   ```

   Pass: exit status 1 at start, a message that names the accepted values (`any`, `none`,
   `extip:<IP>`), no datadir change. Row: "unknown --nat value fails at start".
3. UPnP and NAT-PMP are refused today (`--nat upnp`, `--nat pmp`): the same exit status 1 with
   "not supported yet". They stay refused until the owner decides on a port-mapping dependency.

## Devp2p tools and bootnode

1. Key and enode:

   ```
   $BIN p2p key generate --out $D/nodekey
   $BIN p2p key enode --nodekey $D/nodekey --ip 203.0.113.7 --port 30303
   ```

   Pass: the second command prints one `enode://<128 hex>@203.0.113.7:30303` line; the same key
   gives the same line on a second run.
2. Probe given peers (`the peer diagnosis issue`):

   ```
   $BIN p2p check --network apothem <enode-url> [<enode-url> ...]
   ```

   Pass: one line per peer that says `ok` or the reason (bad enode, unresolved name, port refused,
   handshake failed, incompatible protocol); exit 0 when at least one is `ok`. Nothing is written.
3. Discovery-only bootnode: start it with `$BIN p2p bootnode` (flags: `$BIN p2p bootnode --help`), point a second
   follower at its enode with `--bootnodes <enode>`. Pass: the follower's `admin_peers` lists peers
   found through the bootnode within 5 minutes.
4. Not on main (no live row to run): the ENR inspect tool and the crawler.

## Node permissioning

1. Write `$D/allowed.json`, a JSON array with the enode URLs of the nodes that may connect, and
   start with `--permissions.nodes $D/allowed.json`.
2. A node that is not listed dials in: pass if `admin_peers` never lists it and the log shows the
   refusal. The same node as a static or trusted peer of this node: pass if start fails because every
   static and trusted node must be listed.
3. Runtime `perm_*` (`perm_getNodesAllowlist`, `perm_addNodesToAllowlist`, `perm_removeNodesFromAllowlist`) is on IPC by default. Confirm a `perm_removeNodesFromAllowlist` disconnects the peer within one second.

## Interop and wire checks

Each row needs the other client built and running on the same host (loopback or a private network
id). Pass for a cell: Status handshake completes, then headers, bodies and receipts of blocks 1 to 20
are requested and answered (`admin_peers` shows the peer, `eth_blockNumber` follows).

| Cell | How |
| --- | --- |
| geth-XDC, eth/101 | `XONE_GETH_BIN=<geth-xdc> crates/xone-net/tests/local-geth/run.sh` (MODE=prepare once, then serve), then `cargo test --release -p xone-net --test local_geth -- --ignored --test-threads=1` |
| legacy XDPoSChain v2.x, eth/100 | the same, with the legacy binary; `admin_peers` must show version 100 |
| XDPoSChain `main` (XDC166/165/164/100) | expected `admin_peers` version 100; see `docs/ops/xdc-eth-versions.md` |
| besu-xdc, xdc-nethermind, xOneGo | start the client on a private network id with `--netrestrict 127.0.0.0/8`, add its enode with `--bootnodes`, and compare `eth_getBlockByNumber` for blocks 1 to 20 |

Other rows:

- Apothem discovery probe: run section the external address and NAT issue step 1 with `--syncmode snap` and count `admin_peers`
  after 5 minutes. Pass: 8 or more peers, found from the built-in bootnodes only.
- Shutdown with 50 peers: with `--maxpeers 50`, send SIGTERM to the exact pid and time it. Pass: exit
  within 5 seconds, p99 over 100 trials.
- Decoder fuzz of 1 hour with 0 panics and the 6-node BFT dedup run are separate jobs; they need the
  fuzz harness and a devnet, and are not run from this list.
