# Measuring receive versus head flip

The late net2040 head report reported that xOneRS flipped its net2040 head 0.28–0.58 s later than geth-XDC and the forks on the same host. This change does not treat that range as a new result.

`ops/bench/measure-head-lag.sh` samples `eth_getBlockByNumber("latest")` on `XONE_RPC` and, when `XONE_PEER_RPC` is set, records dt_peer_minus_local_s, the first time the second client showed the same or a higher number minus the first time the local node did. A negative value means the peer was already at or past that block when the local head flipped.

## Checklist

1. Run both clients on the same host, following the same network, with RPC enabled.
2. `XONE_RPC=<xOneRS> XONE_PEER_RPC=<geth-XDC> ops/bench/measure-head-lag.sh`
3. Keep the markdown with the evidence pack. Any performance fix is a separate change and must ship its own new table.
